from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import func
from sqlalchemy.orm import Session, joinedload

from .audit.rules import RULE_CATALOG
from .audit.wifi_optimizer import analyze_site_wifi
from .auth import authenticate_user, create_access_token, ensure_default_admin, get_current_user, require_role
from .config import get_settings
from .crypto import SecretVault, redact_secrets
from .database import Base, SessionLocal, engine, ensure_schema_migrations, get_db
from .exporters import HtmlWhiteLabelExporter, MarkdownDocumentationExporter
from .exporters.webhook import dispatch_webhooks
from .models import (
    AuditRun,
    ChangeJob,
    Client,
    ClientEvent,
    ConfigTemplate,
    Connector,
    Finding,
    FirmwareBaseline,
    FirmwareRolloutPlan,
    IspMetricSample,
    PolicyProfile,
    Site,
    SiteMetricSample,
    Snapshot,
    SnapshotDiff,
    User,
    Waiver,
    WebhookTarget,
)
from .providers import build_provider
from .schemas import (
    ChangeJobOut,
    ClientEventOut,
    ClientOut,
    ClientPolicyUpdate,
    ConfigTemplateCreate,
    ConfigTemplateOut,
    ConnectorCreate,
    ConnectorOut,
    ConnectorScheduleUpdate,
    DeviceRestartOut,
    FindingOut,
    FirmwareBaselineOut,
    FirmwareBaselineUpsert,
    FirmwareMatrixOut,
    FirmwareRolloutPlanCreate,
    FirmwareRolloutPlanOut,
    FirmwareWaveActionRequest,
    FirmwareWaveVerifyRequest,
    FleetSummaryOut,
    IspMetricSampleOut,
    LoginRequest,
    NormalizedSiteSnapshot,
    PolicyProfileCreate,
    PolicyProfileOut,
    RuleCatalogItem,
    SiteClientOut,
    SiteClientsOut,
    SiteDetailOut,
    SiteMetricSampleOut,
    SiteSummaryOut,
    SiteTelemetryOut,
    SiteTelemetrySummaryOut,
    SnapshotDiffOut,
    TemplatePreviewRequest,
    TokenResponse,
    UserOut,
    WaiverCreate,
    WaiverOut,
    WebhookCreate,
    WebhookOut,
    WifiOptimizerOut,
)
from .services.change_engine import (
    apply_change_job,
    ensure_starter_templates,
    preview_template_push,
    rollback_change_job,
)
from .services.firmware_service import (
    build_firmware_matrix,
    create_rollout_plan,
    restart_site_device,
    to_rollout_plan_out,
    update_rollout_wave_action,
    verify_rollout_wave,
)
from .services.protect_service import fetch_protect_camera_snapshot
from .services.scheduler import ConnectorScheduler
from .services.sync_service import (
    cancel_background_sync,
    clear_sync_state,
    ensure_default_policy,
    get_all_sync_statuses,
    get_effective_policy,
    get_sync_status,
    re_audit_site_from_latest_snapshot,
    seed_demo_fleet_if_empty,
    start_background_sync,
    sync_connector,
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    Base.metadata.create_all(bind=engine)
    ensure_schema_migrations(engine)
    db = SessionLocal()
    try:
        ensure_default_admin(db)
        ensure_default_policy(db)
        if settings.seed_demo:
            await seed_demo_fleet_if_empty(db)
            ensure_starter_templates(db)
    finally:
        db.close()

    scheduler = ConnectorScheduler()
    app.state.scheduler = scheduler
    if settings.env != "test":
        scheduler.start()
    try:
        yield
    finally:
        await scheduler.stop()


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="NetPosture API",
        version="0.1.0",
        description="Open-source (Apache 2.0) multi-site security, configuration, and health auditor for UniFi fleets.",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # ---------- Health & Auth ----------

    @app.get("/api/health")
    def health():
        return {"status": "ok", "version": "0.1.0", "brand": settings.brand_name}

    @app.post("/api/auth/login", response_model=TokenResponse)
    def login(body: LoginRequest, db: Session = Depends(get_db)):
        user = authenticate_user(db, body.email, body.password)
        if not user:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password")
        token = create_access_token(user)
        return TokenResponse(access_token=token, user=UserOut.model_validate(user))

    @app.get("/api/auth/me", response_model=UserOut)
    def me(user: User = Depends(get_current_user)):
        return UserOut.model_validate(user)

    # ---------- Fleet & Sites ----------

    def _to_site_summary(site: Site) -> SiteSummaryOut:
        return SiteSummaryOut(
            id=site.id,
            client_id=site.client_id,
            client_name=site.client.name,
            connector_id=site.connector_id,
            connector_name=site.connector.name,
            external_site_id=site.external_site_id,
            name=site.name,
            timezone=site.timezone,
            last_audited_at=site.last_audited_at,
            latest_score=site.latest_score,
            latest_grade=site.latest_grade,
            device_count=site.device_count,
            finding_counts=site.finding_counts_json or {},
        )

    @app.get("/api/fleet/summary", response_model=FleetSummaryOut)
    def fleet_summary(
        _user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ):
        sites = (
            db.query(Site)
            .options(joinedload(Site.client), joinedload(Site.connector))
            .all()
        )
        clients = db.query(Client).count()
        scores = [s.latest_score for s in sites if s.latest_score is not None]
        avg_score = round(sum(scores) / len(scores), 1) if scores else 0.0
        totals = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "waived": 0}
        for s in sites:
            for k, v in (s.finding_counts_json or {}).items():
                totals[k] = totals.get(k, 0) + int(v)

        summaries = [_to_site_summary(s) for s in sorted(sites, key=lambda x: (x.latest_score or 0, x.name))]
        return FleetSummaryOut(
            total_clients=clients,
            total_sites=len(sites),
            total_devices=sum(s.device_count for s in sites),
            average_score=avg_score,
            severity_totals=totals,
            sites=summaries,
        )

    @app.get("/api/sites/{site_id}", response_model=SiteDetailOut)
    def site_detail(
        site_id: int,
        _user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ):
        site = db.get(Site, site_id)
        if not site:
            raise HTTPException(status_code=404, detail="Site not found")

        latest_run = (
            db.query(AuditRun)
            .filter(AuditRun.site_id == site.id)
            .order_by(AuditRun.ran_at.desc(), AuditRun.id.desc())
            .first()
        )
        latest_snap = (
            db.query(Snapshot)
            .filter(Snapshot.site_id == site.id)
            .order_by(Snapshot.captured_at.desc(), Snapshot.id.desc())
            .first()
        )
        diffs = (
            db.query(SnapshotDiff)
            .filter(SnapshotDiff.site_id == site.id)
            .order_by(SnapshotDiff.created_at.desc(), SnapshotDiff.id.desc())
            .limit(10)
            .all()
        )
        waivers = db.query(Waiver).filter(Waiver.site_id == site.id).order_by(Waiver.created_at.desc()).all()

        findings = (
            [FindingOut.model_validate(f) for f in latest_run.findings]
            if latest_run
            else []
        )

        return SiteDetailOut(
            site=_to_site_summary(site),
            category_scores=latest_run.category_scores_json if latest_run else {},
            findings=findings,
            waivers=[WaiverOut.model_validate(w) for w in waivers],
            recent_diffs=[SnapshotDiffOut.model_validate(d) for d in diffs],
            latest_snapshot=latest_snap.normalized_payload_json if latest_snap else None,
        )

    @app.get("/api/sites/{site_id}/wifi-optimizer", response_model=WifiOptimizerOut)
    def site_wifi_optimizer(
        site_id: int,
        _user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ):
        site = db.get(Site, site_id)
        if not site:
            raise HTTPException(status_code=404, detail="Site not found")

        latest_snap = (
            db.query(Snapshot)
            .filter(Snapshot.site_id == site.id)
            .order_by(Snapshot.captured_at.desc(), Snapshot.id.desc())
            .first()
        )
        _, policy = get_effective_policy(db, site.client)
        if latest_snap:
            normalized = NormalizedSiteSnapshot.model_validate(latest_snap.normalized_payload_json)
        else:
            normalized = NormalizedSiteSnapshot(
                external_site_id=site.external_site_id,
                client_name=site.client.name,
                site_name=site.name,
            )
        report = analyze_site_wifi(normalized, policy)
        return WifiOptimizerOut.model_validate(report)

    @app.get("/api/sites/{site_id}/clients", response_model=SiteClientsOut)
    def site_clients(
        site_id: int,
        _user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ):
        site = db.get(Site, site_id)
        if not site:
            raise HTTPException(status_code=404, detail="Site not found")

        latest_snap = (
            db.query(Snapshot)
            .filter(Snapshot.site_id == site.id)
            .order_by(Snapshot.captured_at.desc(), Snapshot.id.desc())
            .first()
        )
        clients_out: list[SiteClientOut] = []
        if latest_snap:
            normalized = NormalizedSiteSnapshot.model_validate(latest_snap.normalized_payload_json)
            dev_names = {d.id: d.name for d in normalized.devices}
            for cli in normalized.clients:
                clients_out.append(
                    SiteClientOut(
                        **cli.model_dump(),
                        uplink_device_name=dev_names.get(cli.uplink_device_id) if cli.uplink_device_id else None,
                    )
                )

        recent_events = (
            db.query(ClientEvent)
            .filter(ClientEvent.site_id == site.id)
            .order_by(ClientEvent.occurred_at.desc(), ClientEvent.id.desc())
            .limit(100)
            .all()
        )
        return SiteClientsOut(
            clients=clients_out,
            recent_events=[ClientEventOut.model_validate(ev) for ev in recent_events],
        )

    @app.get("/api/sites/{site_id}/telemetry", response_model=SiteTelemetryOut)
    def site_telemetry(
        site_id: int,
        _user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ):
        site = db.get(Site, site_id)
        if not site:
            raise HTTPException(status_code=404, detail="Site not found")

        site_samples = list(
            reversed(
                db.query(SiteMetricSample)
                .filter(SiteMetricSample.site_id == site.id)
                .order_by(SiteMetricSample.captured_at.desc(), SiteMetricSample.id.desc())
                .limit(100)
                .all()
            )
        )
        isp_samples = list(
            reversed(
                db.query(IspMetricSample)
                .filter(IspMetricSample.site_id == site.id)
                .order_by(IspMetricSample.metric_time.desc(), IspMetricSample.id.desc())
                .limit(288)
                .all()
            )
        )

        avg_lats = [m.avg_latency_ms for m in isp_samples if m.avg_latency_ms is not None]
        max_lats = [m.max_latency_ms for m in isp_samples if m.max_latency_ms is not None]
        losses = [m.packet_loss_pct for m in isp_samples if m.packet_loss_pct is not None]
        isp_name = next((m.isp_name for m in reversed(isp_samples) if m.isp_name), "")
        isp_asn = next((m.isp_asn for m in reversed(isp_samples) if m.isp_asn), "")

        if not isp_name or not isp_asn:
            latest_snap = (
                db.query(Snapshot)
                .filter(Snapshot.site_id == site.id)
                .order_by(Snapshot.captured_at.desc(), Snapshot.id.desc())
                .first()
            )
            if latest_snap:
                wans = (latest_snap.normalized_payload_json or {}).get("wans") or []
                for wan in wans:
                    if not isp_name and wan.get("isp_name"):
                        isp_name = str(wan["isp_name"])
                    if not isp_asn and wan.get("isp_asn"):
                        isp_asn = str(wan["isp_asn"])

        summary = SiteTelemetrySummaryOut(
            isp_name=isp_name,
            isp_asn=isp_asn,
            avg_latency_ms=round(sum(avg_lats) / len(avg_lats), 2) if avg_lats else None,
            max_latency_ms=round(max(max_lats), 2) if max_lats else None,
            avg_packet_loss_pct=round(sum(losses) / len(losses), 2) if losses else None,
            total_downtime_sec=sum(int(m.downtime_sec or 0) for m in isp_samples),
            outage_periods=sum(1 for m in isp_samples if (m.downtime_sec or 0) > 0),
        )

        return SiteTelemetryOut(
            site_metrics=[SiteMetricSampleOut.model_validate(s) for s in site_samples],
            isp_metrics=[IspMetricSampleOut.model_validate(m) for m in isp_samples],
            summary=summary,
        )

    @app.get("/api/sites/{site_id}/timeline", response_model=list[SnapshotDiffOut])
    def site_timeline(
        site_id: int,
        _user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ):
        site = db.get(Site, site_id)
        if not site:
            raise HTTPException(status_code=404, detail="Site not found")

        diffs = (
            db.query(SnapshotDiff)
            .filter(SnapshotDiff.site_id == site.id)
            .order_by(SnapshotDiff.created_at.desc(), SnapshotDiff.id.desc())
            .limit(50)
            .all()
        )
        return [SnapshotDiffOut.model_validate(d) for d in diffs]

    # ---------- Waivers ----------

    @app.post("/api/sites/{site_id}/waivers", response_model=WaiverOut, status_code=201)
    def create_waiver(
        site_id: int,
        body: WaiverCreate,
        user: User = Depends(require_role("tech")),
        db: Session = Depends(get_db),
    ):
        site = db.get(Site, site_id)
        if not site:
            raise HTTPException(status_code=404, detail="Site not found")

        waiver = Waiver(
            site_id=site.id,
            rule_id=body.rule_id,
            resource_id=body.resource_id,
            reason=body.reason,
            created_by=user.email,
            expires_at=body.expires_at,
        )
        db.add(waiver)
        db.commit()
        db.refresh(waiver)
        re_audit_site_from_latest_snapshot(db, site)
        return WaiverOut.model_validate(waiver)

    @app.delete("/api/waivers/{waiver_id}", status_code=204)
    def delete_waiver(
        waiver_id: int,
        _user: User = Depends(require_role("tech")),
        db: Session = Depends(get_db),
    ):
        waiver = db.get(Waiver, waiver_id)
        if not waiver:
            raise HTTPException(status_code=404, detail="Waiver not found")
        site = waiver.site
        db.delete(waiver)
        db.commit()
        re_audit_site_from_latest_snapshot(db, site)
        return Response(status_code=204)

    # ---------- Connectors & Sync ----------

    @app.get("/api/connectors", response_model=list[ConnectorOut])
    def list_connectors(
        _user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ):
        return [ConnectorOut.model_validate(c) for c in db.query(Connector).order_by(Connector.id).all()]

    @app.post("/api/connectors", response_model=ConnectorOut, status_code=201)
    def create_connector(
        body: ConnectorCreate,
        _user: User = Depends(require_role("admin")),
        db: Session = Depends(get_db),
    ):
        vault = SecretVault(get_settings().encryption_key)
        conn = Connector(
            name=body.name,
            provider_type=body.provider_type,
            base_url=body.base_url,
            encrypted_credentials=vault.encrypt_dict(body.credentials),
            verify_tls=body.verify_tls,
            enabled=body.enabled,
            sync_interval_minutes=body.sync_interval_minutes,
        )
        db.add(conn)
        db.commit()
        db.refresh(conn)
        return ConnectorOut.model_validate(conn)

    @app.patch("/api/connectors/{connector_id}/schedule", response_model=ConnectorOut)
    def update_connector_schedule(
        connector_id: int,
        body: ConnectorScheduleUpdate,
        _user: User = Depends(require_role("admin")),
        db: Session = Depends(get_db),
    ):
        conn = db.get(Connector, connector_id)
        if not conn:
            raise HTTPException(status_code=404, detail="Connector not found")
        conn.sync_interval_minutes = body.sync_interval_minutes
        db.commit()
        db.refresh(conn)
        return ConnectorOut.model_validate(conn)

    @app.get("/api/connectors/sync-status")
    def list_connector_sync_statuses(
        _user: User = Depends(get_current_user),
    ):
        return get_all_sync_statuses()

    @app.get("/api/connectors/{connector_id}/sync/status")
    def get_connector_sync_status(
        connector_id: int,
        _user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ):
        conn = db.get(Connector, connector_id)
        if not conn:
            raise HTTPException(status_code=404, detail="Connector not found")
        return get_sync_status(connector_id)

    @app.post("/api/connectors/{connector_id}/sync")
    async def trigger_sync(
        connector_id: int,
        background: bool = False,
        user: User = Depends(require_role("tech")),
        db: Session = Depends(get_db),
    ):
        conn = db.get(Connector, connector_id)
        if not conn:
            raise HTTPException(status_code=404, detail="Connector not found")
        if background:
            return start_background_sync(conn.id, actor=f"manual:{user.email}")
        try:
            return await sync_connector(db, conn, actor=f"manual:{user.email}")
        except Exception as exc:
            raise HTTPException(status_code=502, detail=f"Sync failed: {exc}") from exc

    @app.post("/api/connectors/{connector_id}/sync/cancel")
    def cancel_sync(
        connector_id: int,
        _user: User = Depends(require_role("tech")),
        db: Session = Depends(get_db),
    ):
        conn = db.get(Connector, connector_id)
        if not conn:
            raise HTTPException(status_code=404, detail="Connector not found")
        return cancel_background_sync(connector_id)

    @app.post("/api/connectors/{connector_id}/test")
    async def test_connector(
        connector_id: int,
        _user: User = Depends(require_role("tech")),
        db: Session = Depends(get_db),
    ):
        conn = db.get(Connector, connector_id)
        if not conn:
            raise HTTPException(status_code=404, detail="Connector not found")
        vault = SecretVault(get_settings().encryption_key)
        try:
            creds = vault.decrypt_dict(conn.encrypted_credentials) if conn.encrypted_credentials else {}
            provider = build_provider(
                provider_type=conn.provider_type,
                base_url=conn.base_url,
                credentials=creds,
                verify_tls=conn.verify_tls,
                sync_counter=conn.sync_counter,
            )
            result = await provider.test_connection()
            return {
                "ok": True,
                "sites_discovered": result["sites_discovered"],
                "devices_discovered": result["devices_discovered"],
            }
        except Exception as exc:
            raise HTTPException(status_code=502, detail=f"Connection test failed: {exc}") from exc

    @app.delete("/api/connectors/{connector_id}", status_code=204)
    def delete_connector(
        connector_id: int,
        _user: User = Depends(require_role("admin")),
        db: Session = Depends(get_db),
    ):
        conn = db.get(Connector, connector_id)
        if not conn:
            raise HTTPException(status_code=404, detail="Connector not found")
        clear_sync_state(connector_id)
        site_ids = [s.id for s in conn.sites]
        client_ids = {s.client_id for s in conn.sites}
        if site_ids:
            run_ids = [
                r[0]
                for r in db.query(AuditRun.id).filter(AuditRun.site_id.in_(site_ids)).all()
            ]
            if run_ids:
                db.query(Finding).filter(Finding.audit_run_id.in_(run_ids)).delete(synchronize_session=False)
            db.query(AuditRun).filter(AuditRun.site_id.in_(site_ids)).delete(synchronize_session=False)
            db.query(SnapshotDiff).filter(SnapshotDiff.site_id.in_(site_ids)).delete(synchronize_session=False)
        db.delete(conn)
        db.flush()
        if client_ids:
            remaining_counts = dict(
                db.query(Site.client_id, func.count(Site.id))
                .filter(Site.client_id.in_(client_ids))
                .group_by(Site.client_id)
                .all()
            )
            orphan_client_ids = [cid for cid in client_ids if remaining_counts.get(cid, 0) == 0]
            if orphan_client_ids:
                db.query(Client).filter(Client.id.in_(orphan_client_ids)).delete(synchronize_session=False)
        db.commit()
        return Response(status_code=204)

    # ---------- Clients & Rule Catalog ----------

    @app.get("/api/rules", response_model=list[RuleCatalogItem])
    def list_rules(_user: User = Depends(get_current_user)):
        return [RuleCatalogItem(**r) for r in RULE_CATALOG]

    @app.get("/api/clients", response_model=list[ClientOut])
    def list_clients(
        _user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ):
        clients = db.query(Client).order_by(Client.name).all()
        site_counts = dict(
            db.query(Site.client_id, func.count(Site.id)).group_by(Site.client_id).all()
        )
        return [
            ClientOut(
                id=c.id,
                name=c.name,
                external_ref=c.external_ref,
                policy_profile_id=c.policy_profile_id,
                site_count=int(site_counts.get(c.id, 0)),
            )
            for c in clients
        ]

    @app.patch("/api/clients/{client_id}/policy", response_model=ClientOut)
    def assign_client_policy(
        client_id: int,
        body: ClientPolicyUpdate,
        _user: User = Depends(require_role("admin")),
        db: Session = Depends(get_db),
    ):
        client = db.get(Client, client_id)
        if not client:
            raise HTTPException(status_code=404, detail="Client not found")
        if body.policy_profile_id is not None and not db.get(PolicyProfile, body.policy_profile_id):
            raise HTTPException(status_code=404, detail="Policy profile not found")
        client.policy_profile_id = body.policy_profile_id
        db.commit()
        db.refresh(client)
        for site in client.sites:
            re_audit_site_from_latest_snapshot(db, site)
        return ClientOut(
            id=client.id,
            name=client.name,
            external_ref=client.external_ref,
            policy_profile_id=client.policy_profile_id,
            site_count=len(client.sites),
        )

    # ---------- Policy Profiles ----------

    @app.get("/api/policies", response_model=list[PolicyProfileOut])
    def list_policies(
        _user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ):
        return [PolicyProfileOut.model_validate(p) for p in db.query(PolicyProfile).order_by(PolicyProfile.id).all()]

    @app.post("/api/policies", response_model=PolicyProfileOut, status_code=201)
    def create_policy(
        body: PolicyProfileCreate,
        _user: User = Depends(require_role("admin")),
        db: Session = Depends(get_db),
    ):
        if body.is_default:
            db.query(PolicyProfile).update({PolicyProfile.is_default: False})
        profile = PolicyProfile(
            name=body.name,
            description=body.description,
            is_default=body.is_default,
            settings_json=body.settings.model_dump(),
        )
        db.add(profile)
        db.commit()
        db.refresh(profile)
        return PolicyProfileOut.model_validate(profile)

    @app.put("/api/policies/{policy_id}", response_model=PolicyProfileOut)
    def update_policy(
        policy_id: int,
        body: PolicyProfileCreate,
        _user: User = Depends(require_role("admin")),
        db: Session = Depends(get_db),
    ):
        profile = db.get(PolicyProfile, policy_id)
        if not profile:
            raise HTTPException(status_code=404, detail="Policy profile not found")
        profile.name = body.name
        profile.description = body.description
        profile.settings_json = body.settings.model_dump()
        db.commit()
        db.refresh(profile)
        # Re-audit all sites using this profile
        for site in db.query(Site).all():
            if site.client.policy_profile_id == profile.id or (site.client.policy_profile_id is None and profile.is_default):
                re_audit_site_from_latest_snapshot(db, site)
        return PolicyProfileOut.model_validate(profile)

    # ---------- Webhooks ----------

    @app.get("/api/webhooks", response_model=list[WebhookOut])
    def list_webhooks(
        _user: User = Depends(require_role("admin")),
        db: Session = Depends(get_db),
    ):
        return [WebhookOut.model_validate(w) for w in db.query(WebhookTarget).order_by(WebhookTarget.id).all()]

    @app.post("/api/webhooks", response_model=WebhookOut, status_code=201)
    def create_webhook(
        body: WebhookCreate,
        _user: User = Depends(require_role("admin")),
        db: Session = Depends(get_db),
    ):
        vault = SecretVault(get_settings().encryption_key)
        wh = WebhookTarget(
            name=body.name,
            url=body.url,
            encrypted_secret=vault.encrypt_dict({"secret": body.secret}) if body.secret else "",
            events_json=body.events,
            enabled=body.enabled,
        )
        db.add(wh)
        db.commit()
        db.refresh(wh)
        return WebhookOut.model_validate(wh)

    @app.delete("/api/webhooks/{webhook_id}", status_code=204)
    def delete_webhook(
        webhook_id: int,
        _user: User = Depends(require_role("admin")),
        db: Session = Depends(get_db),
    ):
        wh = db.get(WebhookTarget, webhook_id)
        if not wh:
            raise HTTPException(status_code=404, detail="Webhook not found")
        db.delete(wh)
        db.commit()
        return Response(status_code=204)

    @app.post("/api/webhooks/{webhook_id}/test")
    async def test_webhook(
        webhook_id: int,
        _user: User = Depends(require_role("admin")),
        db: Session = Depends(get_db),
    ):
        wh = db.get(WebhookTarget, webhook_id)
        if not wh:
            raise HTTPException(status_code=404, detail="Webhook not found")
        vault = SecretVault(get_settings().encryption_key)
        event_name = (wh.events_json or ["audit.completed"])[0]
        results = await dispatch_webhooks(
            [wh],
            vault,
            event_name,
            {
                "test": True,
                "message": "NetPosture webhook connectivity verification",
                "client": "Test Client",
                "site": "Lab Verification Site",
                "score": 94,
                "grade": "A",
            },
        )
        return results[0] if results else {"target": wh.name, "status_code": 0, "ok": False, "error": "Webhook disabled"}

    # ---------- Config Templates & Change Jobs ----------

    def _sanitize_ops_for_response(ops: list[dict] | None) -> list[dict]:
        cleaned: list[dict] = []
        for op in ops or []:
            if isinstance(op, dict):
                stripped = {k: v for k, v in op.items() if k != "encrypted_previous_state"}
                cleaned.append(redact_secrets(stripped))
            else:
                cleaned.append(redact_secrets(op))
        return cleaned

    def _to_change_job_out(job: ChangeJob) -> ChangeJobOut:
        site_name = job.site.name if job.site else ""
        client_name = job.site.client.name if (job.site and job.site.client) else ""
        return ChangeJobOut(
            id=job.id,
            template_id=job.template_id,
            template_name=job.template_name,
            site_id=job.site_id,
            site_name=site_name,
            client_name=client_name,
            status=job.status,
            planned_ops_json=_sanitize_ops_for_response(job.planned_ops_json),
            pre_change_snapshot_json=redact_secrets(job.pre_change_snapshot_json or {}),
            applied_ops_json=_sanitize_ops_for_response(job.applied_ops_json),
            error_message=job.error_message,
            created_by=job.created_by,
            created_at=job.created_at,
            applied_at=job.applied_at,
            rolled_back_at=job.rolled_back_at,
        )

    @app.get("/api/templates", response_model=list[ConfigTemplateOut])
    def list_templates(
        user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ):
        rows = db.query(ConfigTemplate).order_by(ConfigTemplate.id.asc()).all()
        results: list[ConfigTemplateOut] = []
        for t in rows:
            out = ConfigTemplateOut.model_validate(t)
            if user.role != "admin":
                out = out.model_copy(update={"payload_json": redact_secrets(out.payload_json)})
            results.append(out)
        return results

    @app.post("/api/templates", response_model=ConfigTemplateOut, status_code=201)
    def create_template(
        body: ConfigTemplateCreate,
        user: User = Depends(require_role("admin")),
        db: Session = Depends(get_db),
    ):
        clean_name = body.name.strip()
        if not clean_name:
            raise HTTPException(status_code=422, detail="Template name cannot be empty")
        if db.query(ConfigTemplate).filter(ConfigTemplate.name == clean_name).first():
            raise HTTPException(status_code=409, detail=f"Template '{clean_name}' already exists")
        tpl = ConfigTemplate(
            name=clean_name,
            description=body.description.strip(),
            resource_type=body.resource_type,
            payload_json=body.payload_json,
            created_by=user.email,
        )
        db.add(tpl)
        db.commit()
        db.refresh(tpl)
        return ConfigTemplateOut.model_validate(tpl)

    @app.put("/api/templates/{template_id}", response_model=ConfigTemplateOut)
    def update_template(
        template_id: int,
        body: ConfigTemplateCreate,
        _user: User = Depends(require_role("admin")),
        db: Session = Depends(get_db),
    ):
        tpl = db.get(ConfigTemplate, template_id)
        if not tpl:
            raise HTTPException(status_code=404, detail="Template not found")
        clean_name = body.name.strip()
        if not clean_name:
            raise HTTPException(status_code=422, detail="Template name cannot be empty")
        dup = (
            db.query(ConfigTemplate)
            .filter(ConfigTemplate.name == clean_name, ConfigTemplate.id != template_id)
            .first()
        )
        if dup:
            raise HTTPException(status_code=409, detail=f"Template '{clean_name}' already exists")
        tpl.name = clean_name
        tpl.description = body.description.strip()
        tpl.resource_type = body.resource_type
        tpl.payload_json = body.payload_json
        db.commit()
        db.refresh(tpl)
        return ConfigTemplateOut.model_validate(tpl)

    @app.delete("/api/templates/{template_id}", status_code=204)
    def delete_template(
        template_id: int,
        _user: User = Depends(require_role("admin")),
        db: Session = Depends(get_db),
    ):
        tpl = db.get(ConfigTemplate, template_id)
        if not tpl:
            raise HTTPException(status_code=404, detail="Template not found")
        db.query(ChangeJob).filter(ChangeJob.template_id == template_id).update(
            {ChangeJob.template_id: None}, synchronize_session=False
        )
        db.delete(tpl)
        db.commit()
        return Response(status_code=204)

    @app.post("/api/templates/{template_id}/preview", response_model=list[ChangeJobOut], status_code=201)
    def preview_template(
        template_id: int,
        body: TemplatePreviewRequest,
        user: User = Depends(require_role("admin")),
        db: Session = Depends(get_db),
    ):
        tpl = db.get(ConfigTemplate, template_id)
        if not tpl:
            raise HTTPException(status_code=404, detail="Template not found")
        if not body.site_ids:
            raise HTTPException(status_code=400, detail="Select at least one target site")
        jobs = preview_template_push(db, tpl, body.site_ids, user.email)
        if not jobs:
            raise HTTPException(status_code=404, detail="No valid target sites found")
        return [_to_change_job_out(j) for j in jobs]

    @app.get("/api/changes", response_model=list[ChangeJobOut])
    def list_changes(
        _user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ):
        jobs = (
            db.query(ChangeJob)
            .order_by(ChangeJob.created_at.desc(), ChangeJob.id.desc())
            .limit(100)
            .all()
        )
        return [_to_change_job_out(j) for j in jobs]

    @app.post("/api/changes/{job_id}/apply", response_model=ChangeJobOut)
    async def apply_change(
        job_id: int,
        user: User = Depends(require_role("admin")),
        db: Session = Depends(get_db),
    ):
        job = db.get(ChangeJob, job_id)
        if not job:
            raise HTTPException(status_code=404, detail="Change job not found")
        try:
            updated = await apply_change_job(db, job, user.email)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return _to_change_job_out(updated)

    @app.post("/api/changes/{job_id}/rollback", response_model=ChangeJobOut)
    async def rollback_change(
        job_id: int,
        user: User = Depends(require_role("admin")),
        db: Session = Depends(get_db),
    ):
        job = db.get(ChangeJob, job_id)
        if not job:
            raise HTTPException(status_code=404, detail="Change job not found")
        try:
            updated = await rollback_change_job(db, job, user.email)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return _to_change_job_out(updated)

    # ---------- Firmware Rollout Matrix & Orchestration ----------

    @app.get("/api/firmware/matrix", response_model=FirmwareMatrixOut)
    def get_firmware_matrix(
        site_id: int | None = None,
        model: str | None = None,
        device_type: str | None = None,
        status_filter: str | None = None,
        _user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ):
        return build_firmware_matrix(
            db,
            site_id=site_id,
            model=model,
            device_type=device_type,
            status_filter=status_filter,
        )

    @app.get("/api/firmware/baselines", response_model=list[FirmwareBaselineOut])
    def list_firmware_baselines(
        _user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ):
        rows = db.query(FirmwareBaseline).order_by(FirmwareBaseline.model.asc()).all()
        return [FirmwareBaselineOut.model_validate(r) for r in rows]

    @app.put("/api/firmware/baselines", response_model=FirmwareBaselineOut)
    def upsert_firmware_baseline(
        body: FirmwareBaselineUpsert,
        user: User = Depends(require_role("admin")),
        db: Session = Depends(get_db),
    ):
        model_name = body.model.strip()
        existing = db.query(FirmwareBaseline).filter(FirmwareBaseline.model == model_name).first()
        if existing:
            existing.pinned_version = body.pinned_version.strip()
            existing.notes = body.notes.strip()
            existing.updated_by = user.email
            db.commit()
            db.refresh(existing)
            return FirmwareBaselineOut.model_validate(existing)
        row = FirmwareBaseline(
            model=model_name,
            pinned_version=body.pinned_version.strip(),
            notes=body.notes.strip(),
            updated_by=user.email,
        )
        db.add(row)
        db.commit()
        db.refresh(row)
        return FirmwareBaselineOut.model_validate(row)

    @app.delete("/api/firmware/baselines/{baseline_id}", status_code=204)
    def delete_firmware_baseline(
        baseline_id: int,
        _user: User = Depends(require_role("admin")),
        db: Session = Depends(get_db),
    ):
        row = db.get(FirmwareBaseline, baseline_id)
        if not row:
            raise HTTPException(status_code=404, detail="Firmware baseline not found")
        db.delete(row)
        db.commit()
        return Response(status_code=204)

    @app.get("/api/firmware/plans", response_model=list[FirmwareRolloutPlanOut])
    def list_firmware_plans(
        _user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ):
        plans = (
            db.query(FirmwareRolloutPlan)
            .order_by(FirmwareRolloutPlan.created_at.desc(), FirmwareRolloutPlan.id.desc())
            .limit(100)
            .all()
        )
        return [to_rollout_plan_out(p) for p in plans]

    @app.post("/api/firmware/plans", response_model=FirmwareRolloutPlanOut, status_code=201)
    def create_firmware_plan(
        body: FirmwareRolloutPlanCreate,
        user: User = Depends(require_role("admin")),
        db: Session = Depends(get_db),
    ):
        try:
            plan = create_rollout_plan(db, body, user.email)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return to_rollout_plan_out(plan)

    @app.delete("/api/firmware/plans/{plan_id}", status_code=204)
    def delete_firmware_plan(
        plan_id: int,
        _user: User = Depends(require_role("admin")),
        db: Session = Depends(get_db),
    ):
        plan = db.get(FirmwareRolloutPlan, plan_id)
        if not plan:
            raise HTTPException(status_code=404, detail="Firmware rollout plan not found")
        db.delete(plan)
        db.commit()
        return Response(status_code=204)

    @app.post("/api/firmware/plans/{plan_id}/waves/{wave_number}/action", response_model=FirmwareRolloutPlanOut)
    def firmware_wave_action(
        plan_id: int,
        wave_number: int,
        body: FirmwareWaveActionRequest,
        _user: User = Depends(require_role("admin")),
        db: Session = Depends(get_db),
    ):
        plan = db.get(FirmwareRolloutPlan, plan_id)
        if not plan:
            raise HTTPException(status_code=404, detail="Firmware rollout plan not found")
        try:
            updated = update_rollout_wave_action(db, plan, wave_number, body.action, body.notes)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return to_rollout_plan_out(updated)

    @app.post("/api/firmware/plans/{plan_id}/waves/{wave_number}/verify", response_model=FirmwareRolloutPlanOut)
    async def firmware_wave_verify(
        plan_id: int,
        wave_number: int,
        body: FirmwareWaveVerifyRequest,
        user: User = Depends(require_role("admin")),
        db: Session = Depends(get_db),
    ):
        plan = db.get(FirmwareRolloutPlan, plan_id)
        if not plan:
            raise HTTPException(status_code=404, detail="Firmware rollout plan not found")
        try:
            updated = await verify_rollout_wave(
                db,
                plan,
                wave_number,
                sync_first=body.sync_first,
                actor=user.email,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return to_rollout_plan_out(updated)

    @app.post("/api/sites/{site_id}/devices/{device_id}/restart", response_model=DeviceRestartOut)
    async def restart_device_endpoint(
        site_id: int,
        device_id: str,
        user: User = Depends(require_role("admin")),
        db: Session = Depends(get_db),
    ):
        site = db.get(Site, site_id)
        if not site:
            raise HTTPException(status_code=404, detail="Site not found")
        try:
            return await restart_site_device(db, site, device_id, user.email)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

    # ---------- UniFi Protect Cameras & NVR ----------

    @app.get("/api/sites/{site_id}/protect/cameras/{camera_id}/snapshot")
    async def get_protect_camera_snapshot(
        site_id: int,
        camera_id: str,
        high_quality: bool = False,
        _user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ):
        site = db.get(Site, site_id)
        if not site:
            raise HTTPException(status_code=404, detail="Site not found")
        try:
            content, media_type = await fetch_protect_camera_snapshot(
                db, site, camera_id, high_quality=high_quality
            )
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        return Response(
            content=content,
            media_type=media_type,
            headers={"Cache-Control": "no-store"},
        )

    # ---------- Report Exporters ----------

    def _build_export_context(db: Session, site_id: int) -> dict:
        site = db.get(Site, site_id)
        if not site:
            raise HTTPException(status_code=404, detail="Site not found")
        run = (
            db.query(AuditRun)
            .filter(AuditRun.site_id == site.id)
            .order_by(AuditRun.ran_at.desc(), AuditRun.id.desc())
            .first()
        )
        snap = (
            db.query(Snapshot)
            .filter(Snapshot.site_id == site.id)
            .order_by(Snapshot.captured_at.desc(), Snapshot.id.desc())
            .first()
        )
        if not run:
            raise HTTPException(status_code=404, detail="No audit run found for site")

        cfg = get_settings()
        return {
            "brand_name": cfg.brand_name,
            "brand_accent_color": cfg.brand_accent_color,
            "site": {
                "id": site.id,
                "name": site.name,
                "client_name": site.client.name,
                "timezone": site.timezone,
            },
            "audit": {
                "score": run.score,
                "grade": run.grade,
                "ran_at": run.ran_at.isoformat(),
                "category_scores": run.category_scores_json,
            },
            "findings": [FindingOut.model_validate(f).model_dump() for f in run.findings],
            "snapshot": snap.normalized_payload_json if snap else {},
        }

    @app.get("/api/sites/{site_id}/export/markdown")
    def export_markdown(
        site_id: int,
        _user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ):
        ctx = _build_export_context(db, site_id)
        exporter = MarkdownDocumentationExporter()
        content = exporter.render(ctx)
        filename = f"netposture-site-{site_id}.md"
        return Response(
            content=content,
            media_type=exporter.content_type,
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    @app.get("/api/sites/{site_id}/export/html")
    def export_html(
        site_id: int,
        _user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ):
        ctx = _build_export_context(db, site_id)
        exporter = HtmlWhiteLabelExporter()
        content = exporter.render(ctx)
        return Response(content=content, media_type=exporter.content_type)

    # ---------- Serve Built React SPA in Production / Docker ----------

    static_dir = Path(__file__).resolve().parent.parent / "static"
    if static_dir.exists() and (static_dir / "index.html").exists():
        assets_dir = static_dir / "assets"
        if assets_dir.exists():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        @app.get("/{full_path:path}", include_in_schema=False)
        def serve_spa(full_path: str):
            if full_path.startswith("api/"):
                raise HTTPException(status_code=404, detail="API endpoint not found")
            return FileResponse(static_dir / "index.html")

    return app


app = create_app()

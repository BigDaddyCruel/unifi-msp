from __future__ import annotations

import asyncio
import logging
import re
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func
from sqlalchemy.orm import Session

from .. import database
from ..audit.drift import compute_snapshot_hash, diff_snapshots
from ..audit.engine import evaluate_site
from ..config import get_settings
from ..crypto import SecretVault
from ..exporters.webhook import dispatch_webhook_batch
from ..models import (
    AuditRun,
    Client,
    ClientEvent,
    Connector,
    Finding,
    IspMetricSample,
    PolicyProfile,
    Site,
    SiteMetricSample,
    Snapshot,
    SnapshotDiff,
    Waiver,
    WebhookTarget,
)
from ..providers import build_provider
from ..schemas import (
    NormalizedClient,
    NormalizedIspMetricPoint,
    NormalizedSiteSnapshot,
    PolicySettings,
)

logger = logging.getLogger(__name__)

_SYNC_STATES: dict[int, dict[str, Any]] = {}
_SYNC_TASKS: dict[int, asyncio.Task[None]] = {}


def _utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _default_sync_state(connector_id: int) -> dict[str, Any]:
    return {
        "connector_id": connector_id,
        "status": "idle",
        "stage": "idle",
        "message": "",
        "consoles_done": 0,
        "consoles_total": 0,
        "sites_total": 0,
        "sites_saved": 0,
        "started_at": None,
        "updated_at": None,
        "finished_at": None,
        "error": None,
        "result": None,
    }


def _update_sync_state(connector_id: int, **updates: Any) -> dict[str, Any]:
    state = _SYNC_STATES.setdefault(connector_id, _default_sync_state(connector_id))
    state.update(updates)
    state["updated_at"] = _utc_iso()
    return dict(state)


def get_sync_status(connector_id: int) -> dict[str, Any]:
    state = _SYNC_STATES.get(connector_id)
    if state is None:
        return _default_sync_state(connector_id)
    return dict(state)


def get_all_sync_statuses() -> dict[int, dict[str, Any]]:
    return {cid: dict(state) for cid, state in _SYNC_STATES.items()}


def clear_sync_state(connector_id: int) -> None:
    task = _SYNC_TASKS.pop(connector_id, None)
    if task is not None and not task.done():
        task.cancel()
    _SYNC_STATES.pop(connector_id, None)


def start_background_sync(connector_id: int, actor: str = "system") -> dict[str, Any]:
    existing_task = _SYNC_TASKS.get(connector_id)
    if existing_task is not None and not existing_task.done():
        return get_sync_status(connector_id)

    now = _utc_iso()
    state = _update_sync_state(
        connector_id,
        status="running",
        stage="discovering",
        message="Starting sync...",
        consoles_done=0,
        consoles_total=0,
        sites_total=0,
        sites_saved=0,
        started_at=now,
        finished_at=None,
        error=None,
        result=None,
    )

    async def _runner() -> None:
        db = database.SessionLocal()
        try:
            conn = db.get(Connector, connector_id)
            if not conn:
                _update_sync_state(
                    connector_id,
                    status="failed",
                    stage="failed",
                    message="Connector not found.",
                    error="Connector not found",
                    finished_at=_utc_iso(),
                )
                return
            await sync_connector(db, conn, actor=actor)
        except asyncio.CancelledError:
            db.rollback()
            _update_sync_state(
                connector_id,
                status="cancelled",
                stage="cancelled",
                message="Sync cancelled by user.",
                finished_at=_utc_iso(),
            )
            raise
        except Exception as exc:
            logger.exception("Background sync failed for connector %s", connector_id)
            db.rollback()
            _update_sync_state(
                connector_id,
                status="failed",
                stage="failed",
                message=f"Sync failed: {exc}",
                error=str(exc),
                finished_at=_utc_iso(),
            )
        finally:
            db.close()
            if _SYNC_TASKS.get(connector_id) is asyncio.current_task():
                _SYNC_TASKS.pop(connector_id, None)

    _SYNC_TASKS[connector_id] = asyncio.create_task(_runner())
    return state


def cancel_background_sync(connector_id: int) -> dict[str, Any]:
    task = _SYNC_TASKS.get(connector_id)
    if task is not None and not task.done():
        task.cancel()
        return _update_sync_state(
            connector_id,
            status="cancelled",
            stage="cancelled",
            message="Cancelling sync...",
            finished_at=_utc_iso(),
        )
    return get_sync_status(connector_id)


def _norm_mac(value: str | None) -> str:
    if not value:
        return ""
    return re.sub(r"[^0-9a-f]", "", value.lower())


def record_client_events(
    db: Session,
    site_id: int,
    prev_snap_dict: dict[str, Any] | None,
    new_snap_model: NormalizedSiteSnapshot,
) -> list[ClientEvent]:
    """Compare previous vs current client lists and persist roam, reconnect, connect, and disconnect events."""
    if not prev_snap_dict:
        return []

    dev_names: dict[str, str] = {}
    for d in prev_snap_dict.get("devices") or []:
        did = str(d.get("id") or "")
        if did:
            dev_names[did] = str(d.get("name") or did)
    for d in new_snap_model.devices:
        if d.id:
            dev_names[d.id] = d.name or d.id

    prev_clients: dict[str, dict[str, Any]] = {}
    for raw in prev_snap_dict.get("clients") or []:
        key = _norm_mac(raw.get("mac")) or str(raw.get("id") or "")
        if key:
            prev_clients[key] = raw

    new_clients: dict[str, NormalizedClient] = {}
    for cli in new_snap_model.clients:
        key = _norm_mac(cli.mac) or str(cli.id or "")
        if key:
            new_clients[key] = cli

    events: list[ClientEvent] = []
    for key, new_cli in new_clients.items():
        new_up = (new_cli.uplink_device_id or "").strip() or None
        new_conn = (new_cli.connected_at or "").strip() or None
        mac_str = (new_cli.mac or "").strip().lower() or str(new_cli.id or key)
        name_str = (new_cli.name or "").strip() or mac_str

        if key in prev_clients:
            old_cli = prev_clients[key]
            old_up = str(old_cli.get("uplink_device_id") or "").strip() or None
            old_conn = str(old_cli.get("connected_at") or "").strip() or None

            if old_up and new_up and old_up != new_up:
                events.append(
                    ClientEvent(
                        site_id=site_id,
                        client_mac=mac_str,
                        client_name=name_str,
                        event_type="roam",
                        from_device_id=old_up,
                        from_device_name=dev_names.get(old_up),
                        to_device_id=new_up,
                        to_device_name=dev_names.get(new_up),
                        ip_address=new_cli.ip or str(old_cli.get("ip") or ""),
                    )
                )
            elif old_conn and new_conn and old_conn != new_conn:
                events.append(
                    ClientEvent(
                        site_id=site_id,
                        client_mac=mac_str,
                        client_name=name_str,
                        event_type="reconnect",
                        from_device_id=old_up,
                        from_device_name=dev_names.get(old_up) if old_up else None,
                        to_device_id=new_up,
                        to_device_name=dev_names.get(new_up) if new_up else None,
                        ip_address=new_cli.ip or str(old_cli.get("ip") or ""),
                    )
                )
        else:
            events.append(
                ClientEvent(
                    site_id=site_id,
                    client_mac=mac_str,
                    client_name=name_str,
                    event_type="connect",
                    from_device_id=None,
                    from_device_name=None,
                    to_device_id=new_up,
                    to_device_name=dev_names.get(new_up) if new_up else None,
                    ip_address=new_cli.ip or "",
                )
            )

    for key, old_cli in prev_clients.items():
        if key in new_clients:
            continue
        old_up = str(old_cli.get("uplink_device_id") or "").strip() or None
        mac_str = str(old_cli.get("mac") or "").strip().lower() or str(old_cli.get("id") or key)
        name_str = str(old_cli.get("name") or "").strip() or mac_str
        events.append(
            ClientEvent(
                site_id=site_id,
                client_mac=mac_str,
                client_name=name_str,
                event_type="disconnect",
                from_device_id=old_up,
                from_device_name=dev_names.get(old_up) if old_up else None,
                to_device_id=None,
                to_device_name=None,
                ip_address=str(old_cli.get("ip") or ""),
            )
        )

    if events:
        db.add_all(events)
        db.flush()
    return events


def ensure_default_policy(db: Session) -> PolicyProfile:
    existing = db.query(PolicyProfile).filter(PolicyProfile.is_default.is_(True)).first()
    if existing:
        return existing
    default_settings = PolicySettings()
    profile = PolicyProfile(
        name="MSP Standard Baseline",
        description="Default security, VLAN hygiene, firmware, and wireless baseline for managed UniFi sites.",
        is_default=True,
        settings_json=default_settings.model_dump(),
    )
    db.add(profile)
    db.commit()
    db.refresh(profile)
    return profile


def get_effective_policy(db: Session, client: Client) -> tuple[PolicyProfile, PolicySettings]:
    profile = client.policy_profile or ensure_default_policy(db)
    return profile, PolicySettings.model_validate(profile.settings_json or {})


def re_audit_site_from_latest_snapshot(db: Session, site: Site) -> AuditRun | None:
    latest_snap = (
        db.query(Snapshot)
        .filter(Snapshot.site_id == site.id)
        .order_by(Snapshot.captured_at.desc(), Snapshot.id.desc())
        .first()
    )
    if not latest_snap:
        return None

    latest_diff = (
        db.query(SnapshotDiff)
        .filter(SnapshotDiff.to_snapshot_id == latest_snap.id)
        .first()
    )
    drift_changes = []
    if latest_diff and not str(latest_diff.actor or "").startswith(("template:", "rollback:")):
        from ..schemas import DriftChange
        drift_changes = [DriftChange.model_validate(c) for c in (latest_diff.changes_json or [])]

    profile, policy = get_effective_policy(db, site.client)
    waivers = db.query(Waiver).filter(Waiver.site_id == site.id).all()
    normalized = NormalizedSiteSnapshot.model_validate(latest_snap.normalized_payload_json)
    result = evaluate_site(normalized, policy, waivers=waivers, drift_changes=drift_changes)

    run = AuditRun(
        site_id=site.id,
        snapshot_id=latest_snap.id,
        policy_profile_id=profile.id,
        score=result.score,
        grade=result.grade,
        category_scores_json=result.category_scores,
    )
    db.add(run)
    db.flush()

    for ef in result.findings:
        db.add(
            Finding(
                audit_run_id=run.id,
                rule_id=ef.raw.rule_id,
                category=ef.raw.category,
                severity=ef.raw.severity,
                status=ef.status,
                resource_type=ef.raw.resource_type,
                resource_id=ef.raw.resource_id,
                resource_name=ef.raw.resource_name,
                title=ef.raw.title,
                description=ef.raw.description,
                remediation_steps=ef.raw.remediation_steps,
                evidence_json=ef.raw.evidence_json,
            )
        )

    site.last_audited_at = datetime.now(timezone.utc)
    site.latest_score = result.score
    site.latest_grade = result.grade
    site.device_count = len(normalized.devices)
    site.finding_counts_json = result.severity_counts
    db.commit()
    db.refresh(run)
    return run


def _extract_wan_telemetry(snap_model: NormalizedSiteSnapshot) -> tuple[float | None, float | None]:
    """Compute average WAN latency and packet loss from active WAN interfaces, falling back to ISP metrics."""
    active_wans = [w for w in snap_model.wans if w.enabled] or snap_model.wans
    lats = [w.avg_latency_ms for w in active_wans if w.avg_latency_ms is not None]
    losses = [w.packet_loss_pct for w in active_wans if w.packet_loss_pct is not None]

    avg_lat = round(sum(lats) / len(lats), 2) if lats else None
    avg_loss = round(sum(losses) / len(losses), 2) if losses else None

    if (avg_lat is None or avg_loss is None) and snap_model.isp_metrics:
        latest_isp = max(snap_model.isp_metrics, key=lambda p: p.metric_time)
        if avg_lat is None and latest_isp.avg_latency_ms is not None:
            avg_lat = round(latest_isp.avg_latency_ms, 2)
        if avg_loss is None and latest_isp.packet_loss_pct is not None:
            avg_loss = round(latest_isp.packet_loss_pct, 2)

    return avg_lat, avg_loss


def _persist_isp_metrics(
    db: Session,
    site_id: int,
    points: list[NormalizedIspMetricPoint],
) -> None:
    """Insert new ISP telemetry intervals, deduplicating by (site_id, metric_time)."""
    if not points:
        return

    existing_times = {
        row[0]
        for row in db.query(IspMetricSample.metric_time)
        .filter(IspMetricSample.site_id == site_id)
        .all()
    }
    new_rows: list[IspMetricSample] = []
    for pt in points:
        metric_time = (pt.metric_time or "").strip()
        if not metric_time or metric_time in existing_times:
            continue
        existing_times.add(metric_time)
        new_rows.append(
            IspMetricSample(
                site_id=site_id,
                metric_time=metric_time,
                isp_name=pt.isp_name,
                isp_asn=pt.isp_asn,
                avg_latency_ms=pt.avg_latency_ms,
                max_latency_ms=pt.max_latency_ms,
                packet_loss_pct=pt.packet_loss_pct,
                downtime_sec=pt.downtime_sec,
                uptime_pct=pt.uptime_pct,
                download_kbps=pt.download_kbps,
                upload_kbps=pt.upload_kbps,
            )
        )
    if new_rows:
        db.add_all(new_rows)
        db.flush()


_MAX_SNAPSHOTS_PER_SITE = 20
_MAX_AUDIT_RUNS_PER_SITE = 20
_MAX_DIFFS_PER_SITE = 50
_MAX_CLIENT_EVENTS_PER_SITE = 500
_MAX_SITE_METRICS_PER_SITE = 500
_MAX_ISP_METRICS_PER_SITE = 1000
_WEBHOOK_CONSOLIDATE_THRESHOLD = 20


def _prune_site_history(db: Session, site_id: int) -> None:
    """Keep per-site historical rows bounded so SQLite stays fast on large fleets."""
    # 1. Trim old AuditRuns (and their Findings)
    old_run_ids = [
        r[0]
        for r in db.query(AuditRun.id)
        .filter(AuditRun.site_id == site_id)
        .order_by(AuditRun.ran_at.desc(), AuditRun.id.desc())
        .offset(_MAX_AUDIT_RUNS_PER_SITE)
        .all()
    ]
    if old_run_ids:
        db.query(Finding).filter(Finding.audit_run_id.in_(old_run_ids)).delete(synchronize_session=False)
        db.query(AuditRun).filter(AuditRun.id.in_(old_run_ids)).delete(synchronize_session=False)

    # 2. Trim old SnapshotDiffs
    old_diff_ids = [
        r[0]
        for r in db.query(SnapshotDiff.id)
        .filter(SnapshotDiff.site_id == site_id)
        .order_by(SnapshotDiff.created_at.desc(), SnapshotDiff.id.desc())
        .offset(_MAX_DIFFS_PER_SITE)
        .all()
    ]
    if old_diff_ids:
        db.query(SnapshotDiff).filter(SnapshotDiff.id.in_(old_diff_ids)).delete(synchronize_session=False)

    # 3. Trim old Snapshots while preserving any still referenced by remaining AuditRuns or SnapshotDiffs
    candidate_snap_ids = [
        r[0]
        for r in db.query(Snapshot.id)
        .filter(Snapshot.site_id == site_id)
        .order_by(Snapshot.captured_at.desc(), Snapshot.id.desc())
        .offset(_MAX_SNAPSHOTS_PER_SITE)
        .all()
    ]
    if candidate_snap_ids:
        referenced_ids: set[int] = {
            r[0]
            for r in db.query(AuditRun.snapshot_id)
            .filter(AuditRun.site_id == site_id, AuditRun.snapshot_id.in_(candidate_snap_ids))
            .all()
        }
        diff_refs = (
            db.query(SnapshotDiff.from_snapshot_id, SnapshotDiff.to_snapshot_id)
            .filter(SnapshotDiff.site_id == site_id)
            .all()
        )
        for from_id, to_id in diff_refs:
            referenced_ids.add(from_id)
            referenced_ids.add(to_id)
        deletable_snap_ids = [sid for sid in candidate_snap_ids if sid not in referenced_ids]
        if deletable_snap_ids:
            db.query(Snapshot).filter(Snapshot.id.in_(deletable_snap_ids)).delete(synchronize_session=False)

    # 4. Trim old ClientEvents, SiteMetricSamples, and IspMetricSamples
    old_ev_ids = [
        r[0]
        for r in db.query(ClientEvent.id)
        .filter(ClientEvent.site_id == site_id)
        .order_by(ClientEvent.occurred_at.desc(), ClientEvent.id.desc())
        .offset(_MAX_CLIENT_EVENTS_PER_SITE)
        .all()
    ]
    if old_ev_ids:
        db.query(ClientEvent).filter(ClientEvent.id.in_(old_ev_ids)).delete(synchronize_session=False)

    old_metric_ids = [
        r[0]
        for r in db.query(SiteMetricSample.id)
        .filter(SiteMetricSample.site_id == site_id)
        .order_by(SiteMetricSample.captured_at.desc(), SiteMetricSample.id.desc())
        .offset(_MAX_SITE_METRICS_PER_SITE)
        .all()
    ]
    if old_metric_ids:
        db.query(SiteMetricSample).filter(SiteMetricSample.id.in_(old_metric_ids)).delete(synchronize_session=False)

    old_isp_ids = [
        r[0]
        for r in db.query(IspMetricSample.id)
        .filter(IspMetricSample.site_id == site_id)
        .order_by(IspMetricSample.metric_time.desc(), IspMetricSample.id.desc())
        .offset(_MAX_ISP_METRICS_PER_SITE)
        .all()
    ]
    if old_isp_ids:
        db.query(IspMetricSample).filter(IspMetricSample.id.in_(old_isp_ids)).delete(synchronize_session=False)


def _prune_stale_sites(
    db: Session,
    connector_id: int,
    seen_external_site_ids: set[str],
) -> int:
    """Remove decommissioned sites no longer returned by a full connector sync, plus orphaned clients."""
    stale_sites = (
        db.query(Site)
        .filter(
            Site.connector_id == connector_id,
            ~Site.external_site_id.in_(seen_external_site_ids),
        )
        .all()
    )
    if not stale_sites:
        return 0

    stale_site_ids = [s.id for s in stale_sites]
    affected_client_ids = {s.client_id for s in stale_sites}

    run_ids = [
        r[0] for r in db.query(AuditRun.id).filter(AuditRun.site_id.in_(stale_site_ids)).all()
    ]
    if run_ids:
        db.query(Finding).filter(Finding.audit_run_id.in_(run_ids)).delete(synchronize_session=False)
    db.query(AuditRun).filter(AuditRun.site_id.in_(stale_site_ids)).delete(synchronize_session=False)
    db.query(SnapshotDiff).filter(SnapshotDiff.site_id.in_(stale_site_ids)).delete(synchronize_session=False)
    for stale_site in stale_sites:
        db.delete(stale_site)
    db.flush()

    if affected_client_ids:
        remaining_counts = dict(
            db.query(Site.client_id, func.count(Site.id))
            .filter(Site.client_id.in_(affected_client_ids))
            .group_by(Site.client_id)
            .all()
        )
        orphan_client_ids = [cid for cid in affected_client_ids if remaining_counts.get(cid, 0) == 0]
        if orphan_client_ids:
            db.query(Client).filter(Client.id.in_(orphan_client_ids)).delete(synchronize_session=False)

    logger.info("Pruned %d stale site(s) from connector %s.", len(stale_sites), connector_id)
    return len(stale_sites)


async def sync_connector(
    db: Session,
    connector: Connector,
    actor: str = "system",
    target_external_site_ids: set[str] | None = None,
) -> dict:
    settings = get_settings()
    vault = SecretVault(settings.encryption_key)
    default_policy = ensure_default_policy(db)
    connector_id = connector.id

    existing = _SYNC_STATES.get(connector_id)
    started_at = existing.get("started_at") if existing and existing.get("status") == "running" else _utc_iso()
    _update_sync_state(
        connector_id,
        status="running",
        stage="discovering",
        message="Connecting to UniFi API...",
        started_at=started_at,
        finished_at=None,
        error=None,
        result=None,
    )

    def _on_progress(payload: dict[str, Any]) -> None:
        _update_sync_state(connector_id, status="running", **payload)

    try:
        creds = vault.decrypt_dict(connector.encrypted_credentials) if connector.encrypted_credentials else {}
        provider = build_provider(
            provider_type=connector.provider_type,
            base_url=connector.base_url,
            credentials=creds,
            verify_tls=connector.verify_tls,
            sync_counter=connector.sync_counter,
        )
        snapshots = await provider.fetch_snapshots(
            on_progress=_on_progress,
            target_external_site_ids=target_external_site_ids,
        )
    except asyncio.CancelledError:
        _update_sync_state(
            connector_id,
            status="cancelled",
            stage="cancelled",
            message="Sync cancelled.",
            finished_at=_utc_iso(),
        )
        raise
    except Exception as exc:
        connector.last_error = str(exc)
        db.commit()
        _update_sync_state(
            connector_id,
            status="failed",
            stage="failed",
            message=f"Sync failed: {exc}",
            error=str(exc),
            finished_at=_utc_iso(),
        )
        raise

    synced_sites = 0
    drift_events = 0
    total_snaps = len(snapshots)
    webhooks = db.query(WebhookTarget).filter(WebhookTarget.enabled.is_(True)).all()
    queued_audit_events: list[tuple[str, dict[str, Any]]] = []
    queued_drift_events: list[tuple[str, dict[str, Any]]] = []
    seen_external_site_ids: set[str] = set()
    fleet_scores: list[int] = []
    fleet_severity_totals: dict[str, int] = {}

    _update_sync_state(
        connector_id,
        status="running",
        stage="saving",
        sites_total=total_snaps,
        sites_saved=0,
        message=f"Auditing and saving sites (0/{total_snaps})...",
    )

    for snap_model in snapshots:
        seen_external_site_ids.add(snap_model.external_site_id)
        client = db.query(Client).filter(Client.name == snap_model.client_name).first()
        if not client:
            client = Client(name=snap_model.client_name, policy_profile_id=default_policy.id)
            db.add(client)
            db.flush()

        site = (
            db.query(Site)
            .filter(
                Site.connector_id == connector.id,
                Site.external_site_id == snap_model.external_site_id,
            )
            .first()
        )
        if not site:
            site = Site(
                client_id=client.id,
                connector_id=connector.id,
                external_site_id=snap_model.external_site_id,
                name=snap_model.site_name,
                timezone=snap_model.timezone,
            )
            db.add(site)
            db.flush()
        else:
            old_client_id = site.client_id
            site.client_id = client.id
            site.name = snap_model.site_name
            site.timezone = snap_model.timezone
            db.flush()
            if old_client_id != client.id:
                old_client = db.get(Client, old_client_id)
                if old_client and db.query(Site).filter(Site.client_id == old_client_id).count() == 0:
                    db.delete(old_client)

        prev_score = site.latest_score

        prev_snap = (
            db.query(Snapshot)
            .filter(Snapshot.site_id == site.id)
            .order_by(Snapshot.captured_at.desc(), Snapshot.id.desc())
            .first()
        )

        payload_dict = snap_model.model_dump()
        snap_hash = compute_snapshot_hash(payload_dict)

        new_snap = Snapshot(
            site_id=site.id,
            normalized_payload_json=payload_dict,
            summary_hash=snap_hash,
        )
        db.add(new_snap)
        db.flush()

        drift_changes = []
        if prev_snap:
            record_client_events(db, site.id, prev_snap.normalized_payload_json, snap_model)
        if prev_snap and prev_snap.summary_hash != snap_hash:
            drift_changes = diff_snapshots(prev_snap.normalized_payload_json, payload_dict)

        profile, policy = get_effective_policy(db, client)
        waivers = db.query(Waiver).filter(Waiver.site_id == site.id).all()
        result = evaluate_site(snap_model, policy, waivers=waivers, drift_changes=drift_changes)

        if drift_changes and prev_snap is not None:
            drift_events += 1
            diff_row = SnapshotDiff(
                site_id=site.id,
                from_snapshot_id=prev_snap.id,
                to_snapshot_id=new_snap.id,
                added_count=sum(1 for c in drift_changes if c.change_type == "added"),
                removed_count=sum(1 for c in drift_changes if c.change_type == "removed"),
                changed_count=sum(1 for c in drift_changes if c.change_type == "changed"),
                score_before=prev_score,
                score_after=result.score,
                actor=actor,
                changes_json=[c.model_dump() for c in drift_changes],
            )
            db.add(diff_row)
            db.flush()

        retry_vals = [
            d.tx_retry_pct
            for d in snap_model.devices
            if d.device_type == "ap" and d.tx_retry_pct is not None
        ]
        wan_latency_ms, wan_packet_loss_pct = _extract_wan_telemetry(snap_model)
        db.add(
            SiteMetricSample(
                site_id=site.id,
                captured_at=new_snap.captured_at,
                score=result.score,
                open_crit_high=int(result.severity_counts.get("critical", 0))
                + int(result.severity_counts.get("high", 0)),
                devices_online=sum(1 for d in snap_model.devices if d.status == "online"),
                devices_total=len(snap_model.devices),
                client_count=len(snap_model.clients),
                wireless_client_count=sum(
                    1 for c in snap_model.clients if c.client_type == "wireless"
                ),
                max_tx_retry_pct=max(retry_vals) if retry_vals else None,
                wan_latency_ms=wan_latency_ms,
                wan_packet_loss_pct=wan_packet_loss_pct,
            )
        )
        _persist_isp_metrics(db, site.id, snap_model.isp_metrics)
        db.flush()

        run = AuditRun(
            site_id=site.id,
            snapshot_id=new_snap.id,
            policy_profile_id=profile.id,
            score=result.score,
            grade=result.grade,
            category_scores_json=result.category_scores,
        )
        db.add(run)
        db.flush()

        for ef in result.findings:
            db.add(
                Finding(
                    audit_run_id=run.id,
                    rule_id=ef.raw.rule_id,
                    category=ef.raw.category,
                    severity=ef.raw.severity,
                    status=ef.status,
                    resource_type=ef.raw.resource_type,
                    resource_id=ef.raw.resource_id,
                    resource_name=ef.raw.resource_name,
                    title=ef.raw.title,
                    description=ef.raw.description,
                    remediation_steps=ef.raw.remediation_steps,
                    evidence_json=ef.raw.evidence_json,
                )
            )

        site.last_audited_at = datetime.now(timezone.utc)
        site.latest_score = result.score
        site.latest_grade = result.grade
        site.device_count = len(snap_model.devices)
        site.finding_counts_json = result.severity_counts
        synced_sites += 1

        _prune_site_history(db, site.id)

        if synced_sites % 5 == 0 or synced_sites == total_snaps:
            db.commit()
        _update_sync_state(
            connector_id,
            status="running",
            stage="saving",
            sites_total=total_snaps,
            sites_saved=synced_sites,
            message=f"Auditing and saving sites ({synced_sites}/{total_snaps})...",
        )
        await asyncio.sleep(0)

        if webhooks:
            fleet_scores.append(result.score)
            for sev_k, sev_v in result.severity_counts.items():
                fleet_severity_totals[sev_k] = fleet_severity_totals.get(sev_k, 0) + int(sev_v)
            if total_snaps <= _WEBHOOK_CONSOLIDATE_THRESHOLD:
                queued_audit_events.append(
                    (
                        "audit.completed",
                        {
                            "client": client.name,
                            "site": site.name,
                            "score": result.score,
                            "grade": result.grade,
                            "severity_counts": result.severity_counts,
                        },
                    )
                )
            if drift_changes:
                queued_drift_events.append(
                    (
                        "drift.detected",
                        {
                            "client": client.name,
                            "site": site.name,
                            "change_count": len(drift_changes),
                            "changes": [c.model_dump() for c in drift_changes],
                        },
                    )
                )

    if target_external_site_ids is None and seen_external_site_ids:
        _prune_stale_sites(db, connector.id, seen_external_site_ids)

    connector.sync_counter += 1
    connector.last_sync_at = datetime.now(timezone.utc)
    connector.last_error = None
    db.commit()

    if webhooks:
        batch_events: list[tuple[str, dict[str, Any]]] = []
        if total_snaps > _WEBHOOK_CONSOLIDATE_THRESHOLD:
            avg_score = round(sum(fleet_scores) / len(fleet_scores), 1) if fleet_scores else 0.0
            batch_events.append(
                (
                    "audit.completed",
                    {
                        "connector": connector.name,
                        "synced_sites": synced_sites,
                        "drift_events": drift_events,
                        "average_score": avg_score,
                        "severity_counts": fleet_severity_totals,
                    },
                )
            )
        else:
            batch_events.extend(queued_audit_events)
        batch_events.extend(queued_drift_events)
        if batch_events:
            await dispatch_webhook_batch(webhooks, vault, batch_events)

    sync_result = {
        "connector_id": connector.id,
        "synced_sites": synced_sites,
        "drift_events": drift_events,
        "sync_counter": connector.sync_counter,
    }
    _update_sync_state(
        connector_id,
        status="completed",
        stage="completed",
        sites_total=total_snaps,
        sites_saved=synced_sites,
        message=f"Sync complete: {synced_sites} site(s), {drift_events} drift event(s).",
        finished_at=_utc_iso(),
        error=None,
        result=sync_result,
    )
    logger.info(
        "Connector %s (%s) sync complete: %d site(s), %d drift event(s).",
        connector.id,
        connector.name,
        synced_sites,
        drift_events,
    )
    return sync_result


async def seed_demo_fleet_if_empty(db: Session) -> None:
    if db.query(Connector).count() > 0:
        return
    settings = get_settings()
    vault = SecretVault(settings.encryption_key)
    demo_conn = Connector(
        name="Demo MSP Fleet (Safe Sandbox)",
        provider_type="demo",
        base_url="demo://local-msp-fleet",
        encrypted_credentials=vault.encrypt_dict({"mode": "demo"}),
        verify_tls=True,
        enabled=True,
    )
    db.add(demo_conn)
    db.commit()
    db.refresh(demo_conn)
    await sync_connector(db, demo_conn)

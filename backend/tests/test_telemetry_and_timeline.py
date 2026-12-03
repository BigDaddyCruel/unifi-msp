import asyncio
import os
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from app.auth import hash_password
from app.crypto import SecretVault
from app.database import Base, ensure_schema_migrations
from app.models import (
    Connector,
    IspMetricSample,
    Site,
    SiteMetricSample,
    SnapshotDiff,
    User,
)
from app.providers.base import BaseProvider
from app.schemas import NormalizedSiteSnapshot, NormalizedWLAN
from app.services.scheduler import ConnectorScheduler
from app.services.sync_service import sync_connector


def test_ensure_schema_migrations_is_idempotent_on_legacy_sqlite():
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "legacy.db"
        engine = create_engine(f"sqlite:///{db_path}", future=True)
        try:
            with engine.begin() as conn:
                conn.execute(
                    text(
                        """
                        CREATE TABLE connectors (
                            id INTEGER PRIMARY KEY,
                            name VARCHAR(255) NOT NULL UNIQUE,
                            provider_type VARCHAR(64) NOT NULL,
                            base_url VARCHAR(512) NOT NULL DEFAULT '',
                            encrypted_credentials TEXT NOT NULL,
                            verify_tls BOOLEAN NOT NULL DEFAULT 1,
                            enabled BOOLEAN NOT NULL DEFAULT 1,
                            sync_counter INTEGER NOT NULL DEFAULT 0,
                            last_sync_at DATETIME,
                            last_error TEXT,
                            created_at DATETIME NOT NULL
                        )
                        """
                    )
                )
                conn.execute(
                    text(
                        """
                        CREATE TABLE snapshot_diffs (
                            id INTEGER PRIMARY KEY,
                            site_id INTEGER NOT NULL,
                            from_snapshot_id INTEGER NOT NULL,
                            to_snapshot_id INTEGER NOT NULL,
                            created_at DATETIME NOT NULL,
                            added_count INTEGER NOT NULL DEFAULT 0,
                            removed_count INTEGER NOT NULL DEFAULT 0,
                            changed_count INTEGER NOT NULL DEFAULT 0,
                            changes_json TEXT NOT NULL DEFAULT '[]'
                        )
                        """
                    )
                )
                conn.execute(
                    text(
                        """
                        INSERT INTO connectors (id, name, provider_type, encrypted_credentials, created_at)
                        VALUES (1, 'Legacy Demo', 'demo', 'enc', '2026-11-27T00:00:00Z')
                        """
                    )
                )
                conn.execute(
                    text(
                        """
                        INSERT INTO snapshot_diffs (id, site_id, from_snapshot_id, to_snapshot_id, created_at)
                        VALUES (1, 1, 1, 2, '2026-11-27T00:00:00Z')
                        """
                    )
                )

            Base.metadata.create_all(bind=engine)
            ensure_schema_migrations(engine)
            # Second invocation must be completely idempotent
            ensure_schema_migrations(engine)

            with engine.begin() as conn:
                conn_cols = {
                    row[1]
                    for row in conn.execute(text("PRAGMA table_info(connectors)")).fetchall()
                }
                diff_cols = {
                    row[1]
                    for row in conn.execute(text("PRAGMA table_info(snapshot_diffs)")).fetchall()
                }
                tables = {
                    row[0]
                    for row in conn.execute(
                        text("SELECT name FROM sqlite_master WHERE type='table'")
                    ).fetchall()
                }
                interval_val = conn.execute(
                    text("SELECT sync_interval_minutes FROM connectors WHERE id = 1")
                ).scalar_one()
                actor_val = conn.execute(
                    text("SELECT actor FROM snapshot_diffs WHERE id = 1")
                ).scalar_one()

            assert "sync_interval_minutes" in conn_cols
            assert {"score_before", "score_after", "actor"}.issubset(diff_cols)
            assert {"site_metric_samples", "isp_metric_samples"}.issubset(tables)
            assert interval_val == 0
            assert actor_val == "system"
        finally:
            engine.dispose()


def test_sync_persists_metrics_deduplicates_isp_and_attributes_diff():
    engine = create_engine("sqlite:///:memory:", future=True)
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    vault = SecretVault("dev-only-change-me-32-byte-base64-key-placeholder")

    with SessionLocal() as db:
        conn = Connector(
            name="Demo Fleet",
            provider_type="demo",
            base_url="demo://local-msp-fleet",
            encrypted_credentials=vault.encrypt_dict({"mode": "demo"}),
            enabled=True,
        )
        db.add(conn)
        db.commit()
        db.refresh(conn)

        asyncio.run(sync_connector(db, conn, actor="scheduler"))

        acme_site = db.query(Site).filter(Site.external_site_id == "demo-acme-main").one()
        summit_site = db.query(Site).filter(Site.external_site_id == "demo-summit-hq").one()
        first_score = acme_site.latest_score
        assert first_score is not None

        acme_samples_1 = db.query(SiteMetricSample).filter(SiteMetricSample.site_id == acme_site.id).all()
        assert len(acme_samples_1) == 1
        s1 = acme_samples_1[0]
        assert s1.score == first_score
        assert s1.open_crit_high >= 1
        assert s1.devices_total == 4
        assert s1.devices_online == 4
        assert s1.client_count == 3
        assert s1.wireless_client_count == 2
        assert s1.max_tx_retry_pct == 21.4
        assert s1.wan_latency_ms == 92.4
        assert s1.wan_packet_loss_pct == 2.8

        acme_isp_1 = db.query(IspMetricSample).filter(IspMetricSample.site_id == acme_site.id).all()
        summit_isp_1 = db.query(IspMetricSample).filter(IspMetricSample.site_id == summit_site.id).all()
        assert len(acme_isp_1) == 12
        assert len(summit_isp_1) == 12
        assert any(pt.downtime_sec == 15 for pt in acme_isp_1)
        assert all(pt.downtime_sec == 0 and pt.packet_loss_pct == 0.0 for pt in summit_isp_1)

        # Second sync introduces drift on Acme Main and must deduplicate ISP samples
        asyncio.run(sync_connector(db, conn, actor="manual:admin@msp.local"))

        acme_samples_2 = db.query(SiteMetricSample).filter(SiteMetricSample.site_id == acme_site.id).all()
        acme_isp_2 = db.query(IspMetricSample).filter(IspMetricSample.site_id == acme_site.id).all()
        assert len(acme_samples_2) == 2
        assert len(acme_isp_2) == 12

        diffs = db.query(SnapshotDiff).filter(SnapshotDiff.site_id == acme_site.id).all()
        assert len(diffs) == 1
        diff = diffs[0]
        assert diff.score_before == first_score
        assert diff.score_after == acme_site.latest_score
        assert diff.actor == "manual:admin@msp.local"


def test_score_delta_attribution_tracks_negative_and_positive_deltas(monkeypatch):
    class SequenceProvider(BaseProvider):
        def __init__(self, counter: int) -> None:
            self.counter = counter

        async def fetch_snapshots(self) -> list[NormalizedSiteSnapshot]:
            wlans = [
                NormalizedWLAN(
                    id="w-corp",
                    name="Corp-WiFi",
                    enabled=True,
                    security="wpa3",
                    wpa_mode="wpa3",
                    is_guest=False,
                )
            ]
            if self.counter == 1:
                wlans.append(
                    NormalizedWLAN(
                        id="w-rogue",
                        name="Temp-Open",
                        enabled=True,
                        security="open",
                        wpa_mode="open",
                        is_guest=False,
                    )
                )
            return [
                NormalizedSiteSnapshot(
                    external_site_id="seq-site-1",
                    client_name="Delta Client",
                    site_name="Branch",
                    wlans=wlans,
                )
            ]

    monkeypatch.setattr(
        "app.services.sync_service.build_provider",
        lambda **kwargs: SequenceProvider(kwargs.get("sync_counter", 0)),
    )

    engine = create_engine("sqlite:///:memory:", future=True)
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    vault = SecretVault("dev-only-change-me-32-byte-base64-key-placeholder")

    with SessionLocal() as db:
        conn = Connector(
            name="Seq",
            provider_type="demo",
            encrypted_credentials=vault.encrypt_dict({"mode": "demo"}),
            enabled=True,
        )
        db.add(conn)
        db.commit()
        db.refresh(conn)

        asyncio.run(sync_connector(db, conn, actor="scheduler"))
        site = db.query(Site).filter(Site.external_site_id == "seq-site-1").one()
        assert site.latest_score == 100

        # Sync 2 adds open corporate SSID -> negative score delta
        asyncio.run(sync_connector(db, conn, actor="scheduler"))
        assert site.latest_score < 100
        score_mid = site.latest_score

        # Sync 3 removes open corporate SSID -> positive score delta
        asyncio.run(sync_connector(db, conn, actor="manual:tech@msp.local"))
        assert site.latest_score > score_mid

        diffs = (
            db.query(SnapshotDiff)
            .filter(SnapshotDiff.site_id == site.id)
            .order_by(SnapshotDiff.id.asc())
            .all()
        )
        assert len(diffs) == 2
        assert diffs[0].score_before == 100
        assert diffs[0].score_after == score_mid
        assert diffs[0].score_after < diffs[0].score_before
        assert diffs[0].actor == "scheduler"

        assert diffs[1].score_before == score_mid
        assert diffs[1].score_after == site.latest_score
        assert diffs[1].score_after > diffs[1].score_before
        assert diffs[1].actor == "manual:tech@msp.local"


def test_scheduler_runs_due_connectors_and_stops_instantly():
    engine = create_engine("sqlite:///:memory:", future=True)
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    vault = SecretVault("dev-only-change-me-32-byte-base64-key-placeholder")

    with SessionLocal() as db:
        now = datetime.now(timezone.utc)
        c_manual = Connector(
            name="Manual",
            provider_type="demo",
            encrypted_credentials=vault.encrypt_dict({"mode": "demo"}),
            enabled=True,
            sync_interval_minutes=0,
        )
        c_disabled = Connector(
            name="Disabled",
            provider_type="demo",
            encrypted_credentials=vault.encrypt_dict({"mode": "demo"}),
            enabled=False,
            sync_interval_minutes=15,
        )
        c_not_due = Connector(
            name="Recent",
            provider_type="demo",
            encrypted_credentials=vault.encrypt_dict({"mode": "demo"}),
            enabled=True,
            sync_interval_minutes=60,
            last_sync_at=now - timedelta(minutes=10),
        )
        c_due = Connector(
            name="Due",
            provider_type="demo",
            encrypted_credentials=vault.encrypt_dict({"mode": "demo"}),
            enabled=True,
            sync_interval_minutes=15,
            last_sync_at=None,
        )
        db.add_all([c_manual, c_disabled, c_not_due, c_due])
        db.commit()
        due_id = c_due.id
        manual_id = c_manual.id
        disabled_id = c_disabled.id
        not_due_id = c_not_due.id

    scheduler = ConnectorScheduler(session_factory=SessionLocal, poll_interval_seconds=60.0)
    asyncio.run(scheduler.run_due_syncs())

    with SessionLocal() as db:
        assert db.get(Connector, due_id).sync_counter == 1
        assert db.get(Connector, due_id).last_sync_at is not None
        assert db.get(Connector, manual_id).sync_counter == 0
        assert db.get(Connector, disabled_id).sync_counter == 0
        assert db.get(Connector, not_due_id).sync_counter == 0

    async def exercise_start_stop():
        sched = ConnectorScheduler(session_factory=SessionLocal, poll_interval_seconds=60.0)
        sched.start()
        await asyncio.sleep(0.02)
        t0 = time.monotonic()
        await sched.stop()
        elapsed = time.monotonic() - t0
        assert elapsed < 0.5

    asyncio.run(exercise_start_stop())


def test_schedule_telemetry_and_timeline_api_endpoints():
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "api_slice_d.db"
        os.environ["NETPOSTURE_DATABASE_URL"] = f"sqlite:///{db_path}"
        os.environ["NETPOSTURE_SEED_DEMO"] = "true"
        os.environ["NETPOSTURE_ADMIN_EMAIL"] = "admin@msp.local"
        os.environ["NETPOSTURE_ADMIN_PASSWORD"] = "test-pass-123"

        from app import config, database, main

        config.get_settings.cache_clear()
        test_engine = database.build_engine(f"sqlite:///{db_path}")
        database.engine = test_engine
        database.SessionLocal.configure(bind=test_engine)
        main.engine = test_engine

        app = main.create_app()
        try:
            with TestClient(app) as client:
                # Unauthenticated rejected
                assert client.get("/api/sites/1/telemetry").status_code == 401
                assert client.get("/api/sites/1/timeline").status_code == 401
                assert client.patch("/api/connectors/1/schedule", json={"sync_interval_minutes": 15}).status_code == 401

                # Add a non-admin tech user to test RBAC on schedule endpoint
                with database.SessionLocal() as db:
                    tech = User(
                        email="tech@msp.local",
                        full_name="Tech User",
                        password_hash=hash_password("tech-pass-123"),
                        role="tech",
                        is_active=True,
                    )
                    db.add(tech)
                    db.commit()

                admin_token = client.post(
                    "/api/auth/login",
                    json={"email": "admin@msp.local", "password": "test-pass-123"},
                ).json()["access_token"]
                tech_token = client.post(
                    "/api/auth/login",
                    json={"email": "tech@msp.local", "password": "tech-pass-123"},
                ).json()["access_token"]

                admin_headers = {"Authorization": f"Bearer {admin_token}"}
                tech_headers = {"Authorization": f"Bearer {tech_token}"}

                connectors = client.get("/api/connectors", headers=admin_headers).json()
                assert len(connectors) == 1
                conn_id = connectors[0]["id"]
                assert connectors[0]["sync_interval_minutes"] == 0

                # Tech rejected on admin-only schedule update
                assert (
                    client.patch(
                        f"/api/connectors/{conn_id}/schedule",
                        headers=tech_headers,
                        json={"sync_interval_minutes": 15},
                    ).status_code
                    == 403
                )

                # Invalid negative or > 10080 rejected with 422
                assert (
                    client.patch(
                        f"/api/connectors/{conn_id}/schedule",
                        headers=admin_headers,
                        json={"sync_interval_minutes": -5},
                    ).status_code
                    == 422
                )
                assert (
                    client.patch(
                        f"/api/connectors/{conn_id}/schedule",
                        headers=admin_headers,
                        json={"sync_interval_minutes": 20000},
                    ).status_code
                    == 422
                )

                # Admin schedule update succeeds
                sched_resp = client.patch(
                    f"/api/connectors/{conn_id}/schedule",
                    headers=admin_headers,
                    json={"sync_interval_minutes": 60},
                )
                assert sched_resp.status_code == 200
                assert sched_resp.json()["sync_interval_minutes"] == 60

                # Trigger manual sync as admin -> attributes actor & adds second metric sample
                fleet_before = client.get("/api/fleet/summary", headers=admin_headers).json()
                acme_before = next(s for s in fleet_before["sites"] if s["external_site_id"] == "demo-acme-main")

                sync_resp = client.post(f"/api/connectors/{conn_id}/sync", headers=admin_headers)
                assert sync_resp.status_code == 200

                fleet = client.get("/api/fleet/summary", headers=admin_headers).json()
                by_ext = {s["external_site_id"]: s["id"] for s in fleet["sites"]}
                acme_id = by_ext["demo-acme-main"]
                summit_id = by_ext["demo-summit-hq"]
                acme_after = next(s for s in fleet["sites"] if s["external_site_id"] == "demo-acme-main")

                # 404 checks
                assert client.get("/api/sites/999999/telemetry", headers=admin_headers).status_code == 404
                assert client.get("/api/sites/999999/timeline", headers=admin_headers).status_code == 404
                assert (
                    client.patch(
                        "/api/connectors/999999/schedule",
                        headers=admin_headers,
                        json={"sync_interval_minutes": 15},
                    ).status_code
                    == 404
                )

                # Acme Main telemetry
                acme_tel_resp = client.get(f"/api/sites/{acme_id}/telemetry", headers=admin_headers)
                assert acme_tel_resp.status_code == 200
                acme_tel = acme_tel_resp.json()
                assert len(acme_tel["site_metrics"]) == 2
                assert len(acme_tel["isp_metrics"]) == 12
                # Ascending time order
                isp_times = [p["metric_time"] for p in acme_tel["isp_metrics"]]
                assert isp_times == sorted(isp_times)
                summary = acme_tel["summary"]
                assert summary["isp_name"] == "Spectrum Business"
                assert summary["isp_asn"] == "20115"
                assert summary["total_downtime_sec"] == 15
                assert summary["outage_periods"] == 1
                assert summary["avg_latency_ms"] > 0
                assert summary["max_latency_ms"] >= 300
                assert summary["avg_packet_loss_pct"] > 0

                # Summit CPA telemetry
                summit_tel = client.get(f"/api/sites/{summit_id}/telemetry", headers=admin_headers).json()
                assert len(summit_tel["isp_metrics"]) == 12
                assert summit_tel["summary"]["isp_name"] == "AT&T Fiber"
                assert summit_tel["summary"]["total_downtime_sec"] == 0
                assert summit_tel["summary"]["outage_periods"] == 0
                assert summit_tel["summary"]["avg_packet_loss_pct"] == 0.0

                # Change control timeline
                tl_resp = client.get(f"/api/sites/{acme_id}/timeline", headers=admin_headers)
                assert tl_resp.status_code == 200
                timeline = tl_resp.json()
                assert len(timeline) == 1
                entry = timeline[0]
                assert entry["actor"] == "manual:admin@msp.local"
                assert entry["score_before"] == acme_before["latest_score"]
                assert entry["score_after"] == acme_after["latest_score"]
                assert entry["added_count"] >= 2
        finally:
            test_engine.dispose()

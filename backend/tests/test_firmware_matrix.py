from __future__ import annotations

import copy
import tempfile
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from app import config, database, main as main_module
from app.auth import hash_password
from app.database import Base, build_engine
from app.models import Snapshot, User
from app.services.firmware_service import compare_versions, parse_version_tuple


def test_firmware_version_parsing_and_comparison():
    assert parse_version_tuple("6.6.77") == (6, 6, 77)
    assert parse_version_tuple("7.1.26.15869") == (7, 1, 26, 15869)
    assert parse_version_tuple("UVC.S2LM.v4.75.66.67.9cdac69.260331.1630") == (4, 75, 66, 67)
    assert compare_versions("6.5.64", "6.6.77") == -1
    assert compare_versions("6.6.77", "6.6.77") == 0
    assert compare_versions("6.6.77", "6.5.64") == 1
    assert compare_versions(
        "UVC.S2LM.v4.70.12.67.aaa",
        "UVC.S2LM.v4.75.66.67.bbb",
    ) == -1


def test_firmware_matrix_baselines_staged_rollout_and_restart_e2e(monkeypatch):
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "test_firmware.db"
        monkeypatch.setenv("NETPOSTURE_DATABASE_URL", f"sqlite:///{db_path.as_posix()}")
        monkeypatch.setenv("NETPOSTURE_SEED_DEMO", "true")
        monkeypatch.setenv("NETPOSTURE_ADMIN_EMAIL", "admin@msp.local")
        monkeypatch.setenv("NETPOSTURE_ADMIN_PASSWORD", "fw-admin-pass-123")
        config.get_settings.cache_clear()

        test_engine = build_engine(f"sqlite:///{db_path.as_posix()}")
        TestSession = sessionmaker(bind=test_engine, autoflush=False, autocommit=False, expire_on_commit=False)
        Base.metadata.create_all(bind=test_engine)

        orig_engine = database.engine
        orig_session = database.SessionLocal
        orig_main_engine = main_module.engine
        orig_main_session = main_module.SessionLocal

        database.engine = test_engine
        database.SessionLocal = TestSession
        main_module.engine = test_engine
        main_module.SessionLocal = TestSession

        try:
            app = main_module.create_app()

            def _override_db():
                db = TestSession()
                try:
                    yield db
                finally:
                    db.close()

            app.dependency_overrides[database.get_db] = _override_db

            with TestClient(app) as client:
                # Add a non-admin tech user to verify RBAC
                with TestSession() as db:
                    db.add(
                        User(
                            email="tech@msp.local",
                            full_name="Tech User",
                            password_hash=hash_password("tech-pass-123"),
                            role="tech",
                            is_active=True,
                        )
                    )
                    db.commit()

                admin_tok = client.post(
                    "/api/auth/login",
                    json={"email": "admin@msp.local", "password": "fw-admin-pass-123"},
                ).json()["access_token"]
                tech_tok = client.post(
                    "/api/auth/login",
                    json={"email": "tech@msp.local", "password": "tech-pass-123"},
                ).json()["access_token"]

                admin_h = {"Authorization": f"Bearer {admin_tok}"}
                tech_h = {"Authorization": f"Bearer {tech_tok}"}

                # 1. Fetch fleet firmware matrix
                m_resp = client.get("/api/firmware/matrix", headers=tech_h)
                assert m_resp.status_code == 200
                matrix = m_resp.json()
                assert matrix["summary"]["total_devices"] >= 4
                assert matrix["summary"]["total_models"] >= 2
                assert len(matrix["models"]) == matrix["summary"]["total_models"]
                assert len(matrix["devices"]) == matrix["summary"]["total_devices"]

                # Pick an online, non-EOL model to pin a baseline higher than current version
                sample_dev = next(
                    d for d in matrix["devices"] if not d["is_eol"] and d["status"] == "online"
                )
                pin_model = sample_dev["model"]

                # Tech cannot upsert baseline (admin-only)
                r_forbid = client.put(
                    "/api/firmware/baselines",
                    headers=tech_h,
                    json={"model": pin_model, "pinned_version": "99.0.0", "notes": "Golden"},
                )
                assert r_forbid.status_code == 403

                # Admin pins baseline -> devices of that model become behind_pin
                r_pin = client.put(
                    "/api/firmware/baselines",
                    headers=admin_h,
                    json={"model": pin_model, "pinned_version": "99.0.0", "notes": "MSP Golden Q4"},
                )
                assert r_pin.status_code == 200
                baseline_id = r_pin.json()["id"]

                m_pinned = client.get(
                    f"/api/firmware/matrix?model={pin_model}&status_filter=behind_pin",
                    headers=admin_h,
                ).json()
                assert m_pinned["summary"]["behind_pin_count"] >= 1
                assert all(d["compliance_state"] == "behind_pin" for d in m_pinned["devices"])
                assert m_pinned["models"][0]["pinned_version"] == "99.0.0"

                # 2. Create staged rollout plan targeting all eligible devices
                plan_resp = client.post(
                    "/api/firmware/plans",
                    headers=admin_h,
                    json={
                        "name": "Q4 Fleet Firmware Rollout",
                        "description": "Staged canary -> prod",
                        "maintenance_window": "Sun 02:00-04:00 EST",
                        "wave_count": 3,
                    },
                )
                assert plan_resp.status_code == 201
                plan = plan_resp.json()
                assert plan["status"] == "draft"
                assert plan["total_targets"] >= 1
                assert len(plan["waves"]) >= 1
                wave1 = plan["waves"][0]

                # Start Wave 1
                act_resp = client.post(
                    f"/api/firmware/plans/{plan['id']}/waves/{wave1['wave_number']}/action",
                    headers=admin_h,
                    json={"action": "start", "notes": "Kickoff canary window"},
                )
                assert act_resp.status_code == 200
                assert act_resp.json()["status"] == "in_progress"
                assert act_resp.json()["waves"][0]["status"] == "in_progress"

                # Verify Wave 1 before upgrade -> unchanged
                ver_before = client.post(
                    f"/api/firmware/plans/{plan['id']}/waves/{wave1['wave_number']}/verify",
                    headers=admin_h,
                    json={"sync_first": False},
                )
                assert ver_before.status_code == 200
                assert ver_before.json()["waves"][0]["status"] == "in_progress"
                assert ver_before.json()["verified_targets"] == 0

                # Simulate devices in Wave 1 upgrading to target_version in latest snapshot
                with TestSession() as db:
                    for t in wave1["targets"]:
                        snap = (
                            db.query(Snapshot)
                            .filter(Snapshot.site_id == t["site_id"])
                            .order_by(Snapshot.captured_at.desc(), Snapshot.id.desc())
                            .first()
                        )
                        assert snap is not None
                        payload = copy.deepcopy(snap.normalized_payload_json)
                        for dev in payload["devices"]:
                            if str(dev["id"]) == str(t["device_id"]):
                                dev["firmware_version"] = t["target_version"] or "99.0.0"
                                dev["firmware_upgradable"] = False
                                dev["firmware_available_version"] = None
                        snap.normalized_payload_json = payload
                    db.commit()

                # Verify Wave 1 again -> verified!
                ver_after = client.post(
                    f"/api/firmware/plans/{plan['id']}/waves/{wave1['wave_number']}/verify",
                    headers=admin_h,
                    json={"sync_first": False},
                )
                assert ver_after.status_code == 200
                updated_wave1 = ver_after.json()["waves"][0]
                assert updated_wave1["status"] == "verified"
                assert all(t["verified"] is True for t in updated_wave1["targets"])

                # 3. Official device restart action (demo mode + RBAC)
                restart_target = next(d for d in matrix["devices"] if d["device_type"] != "camera")
                assert (
                    client.post(
                        f"/api/sites/{restart_target['site_id']}/devices/{restart_target['device_id']}/restart",
                        headers=tech_h,
                    ).status_code
                    == 403
                )
                rst_resp = client.post(
                    f"/api/sites/{restart_target['site_id']}/devices/{restart_target['device_id']}/restart",
                    headers=admin_h,
                )
                assert rst_resp.status_code == 200
                assert rst_resp.json()["ok"] is True
                assert rst_resp.json()["provider_type"] == "demo"

                # 4. Cleanup baseline & plan
                assert client.delete(f"/api/firmware/baselines/{baseline_id}", headers=admin_h).status_code == 204
                assert client.delete(f"/api/firmware/plans/{plan['id']}", headers=admin_h).status_code == 204

                # 5. Also verify DELETE /api/connectors/{id} succeeds with AuditRuns present
                conns = client.get("/api/connectors", headers=admin_h).json()
                assert len(conns) >= 1
                assert client.delete(f"/api/connectors/{conns[0]['id']}", headers=admin_h).status_code == 204
        finally:
            database.engine = orig_engine
            database.SessionLocal = orig_session
            main_module.engine = orig_main_engine
            main_module.SessionLocal = orig_main_session
            config.get_settings.cache_clear()
            test_engine.dispose()

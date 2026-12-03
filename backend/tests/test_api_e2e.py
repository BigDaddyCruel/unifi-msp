import os
import tempfile
from pathlib import Path

from fastapi.testclient import TestClient


def test_end_to_end_demo_workflow():
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "test.db"
        os.environ["NETPOSTURE_DATABASE_URL"] = f"sqlite:///{db_path}"
        os.environ["NETPOSTURE_SEED_DEMO"] = "true"
        os.environ["NETPOSTURE_ADMIN_EMAIL"] = "admin@msp.local"
        os.environ["NETPOSTURE_ADMIN_PASSWORD"] = "test-pass-123"

        # Reset cached settings & engine for isolated test run
        from app import config, database, main

        config.get_settings.cache_clear()
        test_engine = database.build_engine(f"sqlite:///{db_path}")
        database.engine = test_engine
        database.SessionLocal.configure(bind=test_engine)
        main.engine = test_engine

        app = main.create_app()
        try:
            with TestClient(app) as client:
                # 1. Health check
                assert client.get("/api/health").status_code == 200

                # 2. Login
                login_resp = client.post(
                    "/api/auth/login",
                    json={"email": "admin@msp.local", "password": "test-pass-123"},
                )
                assert login_resp.status_code == 200
                token = login_resp.json()["access_token"]
                headers = {"Authorization": f"Bearer {token}"}

                # 3. Fleet summary populated by demo seed
                fleet = client.get("/api/fleet/summary", headers=headers).json()
                assert fleet["total_clients"] == 3
                assert fleet["total_sites"] == 4
                assert fleet["total_devices"] >= 10

                # 4. Trigger second sync to generate config drift
                connectors = client.get("/api/connectors", headers=headers).json()
                assert len(connectors) == 1
                sync_resp = client.post(f"/api/connectors/{connectors[0]['id']}/sync", headers=headers)
                assert sync_resp.status_code == 200
                assert sync_resp.json()["drift_events"] >= 1

                # 5. Inspect site detail & exports
                site_id = fleet["sites"][0]["id"]
                detail = client.get(f"/api/sites/{site_id}", headers=headers).json()
                assert len(detail["findings"]) > 0
                assert len(detail["recent_diffs"]) >= 1

                md_resp = client.get(f"/api/sites/{site_id}/export/markdown", headers=headers)
                assert md_resp.status_code == 200
                assert "IT Glue Ready" in md_resp.text

                html_resp = client.get(f"/api/sites/{site_id}/export/html", headers=headers)
                assert html_resp.status_code == 200
                assert "Network Security &amp; Posture Report" in html_resp.text

                # 6. Rule catalog, connector test, client policy assignment, and webhook CRUD
                rules_resp = client.get("/api/rules", headers=headers)
                assert rules_resp.status_code == 200
                assert len(rules_resp.json()) >= 20

                test_conn = client.post(f"/api/connectors/{connectors[0]['id']}/test", headers=headers)
                assert test_conn.status_code == 200
                assert test_conn.json()["ok"] is True
                assert test_conn.json()["sites_discovered"] == 4

                clients = client.get("/api/clients", headers=headers).json()
                assert len(clients) == 3
                new_pol = client.post(
                    "/api/policies",
                    headers=headers,
                    json={"name": "Strict Healthcare", "description": "HIPAA baseline", "is_default": False},
                )
                assert new_pol.status_code == 201
                assign = client.patch(
                    f"/api/clients/{clients[0]['id']}/policy",
                    headers=headers,
                    json={"policy_profile_id": new_pol.json()["id"]},
                )
                assert assign.status_code == 200
                assert assign.json()["policy_profile_id"] == new_pol.json()["id"]

                wh = client.post(
                    "/api/webhooks",
                    headers=headers,
                    json={"name": "HaloPSA Test", "url": "https://example.invalid/hook", "secret": "s3cr3t"},
                )
                assert wh.status_code == 201
                assert client.delete(f"/api/webhooks/{wh.json()['id']}", headers=headers).status_code == 204
        finally:
            test_engine.dispose()

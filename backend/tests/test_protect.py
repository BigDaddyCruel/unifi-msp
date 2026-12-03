from __future__ import annotations

import asyncio
import tempfile
from pathlib import Path
from typing import Any

import httpx
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from app import config, database, main as main_module
from app.audit.rules import RULE_CATALOG, rule_protect_health
from app.database import Base, build_engine
from app.providers.unifi_site_manager import UniFiSiteManagerProvider
from app.schemas import (
    NormalizedProtectCamera,
    NormalizedProtectNVR,
    NormalizedSiteSnapshot,
    PolicySettings,
)


def test_protect_normalizers_and_audit_rules():
    catalog_ids = {r["rule_id"] for r in RULE_CATALOG}
    assert {"PROT-001", "PROT-002"}.issubset(catalog_ids)

    nvr = UniFiSiteManagerProvider._normalize_protect_nvr(
        {
            "id": "nvr-1",
            "modelKey": "nvr",
            "name": {"value": "HQ-UNVR"},
            "storageStats": {"usedSpace": 9_500_000_000_000, "totalSize": 10_000_000_000_000},
            "isRecordingDisabled": False,
        },
        meta_info={"applicationVersion": "5.3.45"},
    )
    assert nvr.name == "HQ-UNVR"
    assert nvr.application_version == "5.3.45"
    assert nvr.storage_used_pct == 95.0

    cam = UniFiSiteManagerProvider._normalize_protect_camera(
        {
            "id": "cam-uuid-1",
            "modelKey": "camera",
            "name": "G3 Pro",
            "state": "DISCONNECTED",
            "isMicEnabled": True,
            "micVolume": 80,
            "videoMode": "default",
            "hdrType": "auto",
            "smartDetectSettings": {"objectTypes": ["person", "vehicle"]},
            "osdSettings": {"isNameEnabled": True, "isDateEnabled": True},
            "ledSettings": {"isEnabled": True},
        },
        cloud_dev={"model": "G3 Pro", "mac": "74:ac:b9:aa:bb:cc", "ip": "10.0.0.230", "version": "UVC.v4.75.66"},
    )
    assert cam.id == "cam-uuid-1"
    assert cam.model == "G3 Pro"
    assert cam.ip == "10.0.0.230"
    assert cam.smart_detect_types == ["person", "vehicle"]

    snap = NormalizedSiteSnapshot(
        external_site_id="s-prot",
        client_name="Test",
        site_name="Protect Site",
        protect_nvr=nvr,
        protect_cameras=[cam],
    )
    findings = rule_protect_health(snap, PolicySettings())
    ids = {f.rule_id for f in findings}
    assert "PROT-001" in ids
    assert "PROT-002" in ids

    # Recording disabled also triggers PROT-002 as high severity
    snap2 = NormalizedSiteSnapshot(
        external_site_id="s-prot2",
        client_name="Test",
        site_name="Protect Site 2",
        protect_nvr=NormalizedProtectNVR(id="nvr-2", name="NVR-2", is_recording_disabled=True),
        protect_cameras=[NormalizedProtectCamera(id="c2", name="OK Cam", state="CONNECTED")],
    )
    f2 = rule_protect_health(snap2, PolicySettings())
    assert len(f2) == 1
    assert f2[0].rule_id == "PROT-002"
    assert f2[0].severity == "high"


def test_site_manager_fetches_protect_nvr_and_cameras(monkeypatch):
    def api_handler(request: httpx.Request) -> httpx.Response:
        p = request.url.path
        if p == "/v1/hosts":
            return httpx.Response(
                200,
                json={
                    "data": [
                        {
                            "id": "host-1",
                            "reportedState": {
                                "name": "Sample Branch",
                                "controllers": [
                                    {
                                        "name": "protect",
                                        "controllerStatus": "READY",
                                        "releaseChannel": "beta",
                                        "version": "7.4.102",
                                        "updateAvailable": "7.4.110",
                                    }
                                ],
                            },
                        }
                    ]
                },
            )
        if p == "/v1/sites":
            return httpx.Response(
                200,
                json={"data": [{"siteId": "site-1", "hostId": "host-1", "meta": {"name": "default", "desc": "default"}}]},
            )
        if p == "/v1/devices":
            return httpx.Response(
                200,
                json={
                    "data": [
                        {
                            "hostId": "host-1",
                            "devices": [
                                {
                                    "id": "cloud-cam-1",
                                    "name": "G3 Pro",
                                    "mac": "74:ac:b9:11:22:33",
                                    "model": "G3 Pro",
                                    "ip": "10.0.0.230",
                                    "productLine": "protect",
                                    "status": "online",
                                    "version": "UVC.S2LM.v4.75.66",
                                }
                            ],
                        }
                    ]
                },
            )
        if p == "/ea/isp-metrics/5m":
            return httpx.Response(200, json={"data": []})
        if p.endswith("/network/integration/v1/sites"):
            return httpx.Response(200, json={"data": [{"id": "ns-1", "internalReference": "default"}]})
        if p.endswith("/network/integration/v1/pending-devices"):
            return httpx.Response(200, json={"data": []})
        if "/network/integration/v1/sites/ns-1/" in p:
            return httpx.Response(200, json={"data": []})
        if p.endswith("/protect/integration/v1/meta/info"):
            return httpx.Response(200, json={"applicationVersion": "5.3.48"})
        if p.endswith("/protect/integration/v1/nvrs"):
            return httpx.Response(
                200,
                json={
                    "id": "nvr-ucg",
                    "modelKey": "nvr",
                    "name": "UCG Max Protect",
                    "type": "UCGMAX",
                    "mac": "74ACB9001122",
                    "armMode": {"status": "disabled", "breachEventCount": 0},
                },
            )
        if p.endswith("/protect/integration/v1/cameras"):
            return httpx.Response(
                200,
                json=[
                    {
                        "id": "prot-cam-uuid-99",
                        "modelKey": "camera",
                        "name": "G3 Pro",
                        "state": "CONNECTED",
                        "isMicEnabled": True,
                        "micVolume": 85,
                        "videoMode": "default",
                        "hdrType": "auto",
                    }
                ],
            )
        return httpx.Response(404)

    real_async_client = httpx.AsyncClient

    def patched_async_client(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        kwargs["transport"] = httpx.MockTransport(api_handler)
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", patched_async_client)

    provider = UniFiSiteManagerProvider(credentials={"api_key": "secret-key"})
    snaps = asyncio.run(provider.fetch_snapshots())
    assert len(snaps) == 1
    assert snaps[0].protect_nvr is not None
    assert snaps[0].protect_nvr.name == "UCG Max Protect"
    assert snaps[0].protect_nvr.nvr_type == "UCGMAX"
    assert snaps[0].protect_nvr.mac == "74:ac:b9:00:11:22"
    assert snaps[0].protect_nvr.application_version == "5.3.48"
    assert snaps[0].protect_nvr.update_available == "7.4.110"
    assert snaps[0].protect_nvr.release_channel == "beta"
    assert snaps[0].protect_nvr.controller_status == "READY"
    assert snaps[0].protect_nvr.arm_mode_status == "disabled"
    assert len(snaps[0].protect_cameras) == 1
    cam = snaps[0].protect_cameras[0]
    assert cam.id == "prot-cam-uuid-99"
    assert cam.model == "G3 Pro"
    assert cam.ip == "10.0.0.230"
    assert cam.mac == "74:ac:b9:11:22:33"


def test_protect_snapshot_endpoint_demo_e2e(monkeypatch):
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "test_protect.db"
        monkeypatch.setenv("NETPOSTURE_DATABASE_URL", f"sqlite:///{db_path.as_posix()}")
        monkeypatch.setenv("NETPOSTURE_SEED_DEMO", "true")
        monkeypatch.setenv("NETPOSTURE_ADMIN_EMAIL", "admin@msp.local")
        monkeypatch.setenv("NETPOSTURE_ADMIN_PASSWORD", "prot-admin-123")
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
                tok = client.post(
                    "/api/auth/login",
                    json={"email": "admin@msp.local", "password": "prot-admin-123"},
                ).json()["access_token"]
                headers = {"Authorization": f"Bearer {tok}"}

                fleet = client.get("/api/fleet/summary", headers=headers).json()
                hq = next(s for s in fleet["sites"] if "Acme" in s["client_name"] and "Main" in s["name"])
                detail = client.get(f"/api/sites/{hq['id']}", headers=headers).json()
                snap = detail["latest_snapshot"]
                assert snap["protect_nvr"]["name"] == "ACME-HQ-UDM-Pro"
                assert len(snap["protect_cameras"]) == 2

                cam_id = snap["protect_cameras"][0]["id"]
                img_resp = client.get(
                    f"/api/sites/{hq['id']}/protect/cameras/{cam_id}/snapshot?high_quality=true",
                    headers=headers,
                )
                assert img_resp.status_code == 200
                assert "image/svg+xml" in img_resp.headers["content-type"]
                assert b"Front Lobby G5 Dome" in img_resp.content

                missing = client.get(
                    f"/api/sites/{hq['id']}/protect/cameras/does-not-exist/snapshot",
                    headers=headers,
                )
                assert missing.status_code == 404
        finally:
            database.engine = orig_engine
            database.SessionLocal = orig_session
            main_module.engine = orig_main_engine
            main_module.SessionLocal = orig_main_session
            config.get_settings.cache_clear()
            test_engine.dispose()

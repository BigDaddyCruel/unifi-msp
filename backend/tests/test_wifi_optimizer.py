import asyncio
import os
import tempfile
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.audit.wifi_optimizer import analyze_site_wifi
from app.database import Base
from app.models import Client, ClientEvent, Connector, Site
from app.providers.demo import DemoFleetProvider
from app.schemas import (
    NormalizedClient,
    NormalizedDevice,
    NormalizedSiteSnapshot,
    NormalizedWLAN,
    PolicySettings,
)
from app.services.sync_service import record_client_events


def test_analyze_site_wifi_detects_channel_width_tx_power_retry_load_and_ssid_issues():
    snap = NormalizedSiteSnapshot(
        external_site_id="site-rf-issues",
        client_name="Test Clinic",
        site_name="Main",
        devices=[
            NormalizedDevice(
                id="ap-lobby",
                name="AP-Lobby",
                mac="74:ac:b9:00:00:01",
                model="U6-Pro",
                device_type="ap",
                ip="10.0.1.11",
                status="online",
                radio_24_channel=6,
                radio_24_width=40,
                radio_24_tx_power_mode="high",
                radio_5_channel=36,
                radio_5_width=80,
                tx_retry_pct=21.0,
            ),
            NormalizedDevice(
                id="ap-office",
                name="AP-Office",
                mac="74:ac:b9:00:00:02",
                model="U6-Pro",
                device_type="ap",
                ip="10.0.1.12",
                status="online",
                radio_24_channel=6,
                radio_24_width=20,
                radio_24_tx_power_mode="medium",
                radio_5_channel=36,
                radio_5_width=80,
                tx_retry_pct=5.0,
            ),
            NormalizedDevice(
                id="ap-offline",
                name="AP-Warehouse-Offline",
                mac="74:ac:b9:00:00:03",
                model="U6-Mesh",
                device_type="ap",
                ip="10.0.1.13",
                status="offline",
                radio_24_channel=11,
                radio_24_width=20,
            ),
        ],
        wlans=[
            NormalizedWLAN(
                id="wlan-open",
                name="Corp-Open",
                enabled=True,
                security="open",
                wpa_mode="open",
                is_guest=False,
            ),
            NormalizedWLAN(
                id="wlan-wpa1",
                name="Legacy-Scanner",
                enabled=True,
                security="wpapsk",
                wpa_mode="wpa1",
                is_guest=False,
            ),
            NormalizedWLAN(
                id="wlan-guest",
                name="Guest-WiFi",
                enabled=True,
                security="wpa2",
                wpa_mode="wpa2",
                is_guest=True,
                client_isolation=True,
            ),
        ],
        clients=[
            NormalizedClient(
                id=f"c-{i}",
                name=f"Laptop-{i}",
                mac=f"00:11:22:33:44:0{i}",
                ip=f"10.0.10.{10 + i}",
                client_type="wireless",
                uplink_device_id="ap-lobby",
            )
            for i in range(1, 5)
        ],
    )

    report = analyze_site_wifi(snap, PolicySettings())

    assert 0 <= report["wireless_health_score"] < 70
    assert report["grade"] in {"D", "F"}
    assert set(report["sub_scores"].keys()) == {
        "channel_plan",
        "width_hygiene",
        "retry_health",
        "security",
        "ap_load_balance",
    }
    for val in report["sub_scores"].values():
        assert 0 <= val < 100

    # Only online APs appear in ap_summaries
    assert len(report["ap_summaries"]) == 2
    by_ap = {a["id"]: a for a in report["ap_summaries"]}
    assert by_ap["ap-lobby"]["wireless_client_count"] == 4
    assert by_ap["ap-lobby"]["load_share_pct"] == 100.0
    assert by_ap["ap-office"]["wireless_client_count"] == 0
    assert by_ap["ap-office"]["load_share_pct"] == 0.0

    recs = report["recommendations"]
    assert len(recs) >= 7

    # Prioritized order: high -> medium -> low
    sev_rank = {"high": 0, "medium": 1, "low": 2}
    ranks = [sev_rank[r["severity"]] for r in recs]
    assert ranks == sorted(ranks)

    # Specific recommendations & exact UniFi UI paths
    assert any(
        r["ap_id"] == "ap-lobby"
        and r["band"] == "2.4GHz"
        and "20 MHz" in r["recommended_value"]
        and r["unifi_ui_path"] == "UniFi Network > UniFi Devices > AP-Lobby > Settings > Radios > 2.4 GHz"
        for r in recs
    )
    assert any(
        r["band"] == "2.4GHz"
        and any(ch in r["recommended_value"] for ch in ("1", "11"))
        and "UniFi Network > UniFi Devices >" in r["unifi_ui_path"]
        for r in recs
    )
    assert any(
        r["band"] == "5GHz"
        and any(ch in r["recommended_value"] for ch in ("44", "149", "157", "52", "60", "100", "108"))
        and "36" not in r["recommended_value"]
        and "Radios > 5 GHz" in r["unifi_ui_path"]
        for r in recs
    )
    assert any(
        r["ap_id"] == "ap-lobby"
        and r["band"] == "2.4GHz"
        and ("Low" in r["recommended_value"] or "Medium" in r["recommended_value"])
        for r in recs
    )
    assert any(
        r["ap_id"] == "ap-lobby"
        and ("retry" in r["issue"].lower() or "retries" in r["issue"].lower())
        for r in recs
    )
    assert any(
        r["ap_id"] == "ap-lobby"
        and ("load" in r["issue"].lower() or "balance" in r["issue"].lower() or "client" in r["issue"].lower())
        for r in recs
    )
    assert any(
        r["band"] == "SSID"
        and r["ap_name"] == "Corp-Open"
        and r["unifi_ui_path"] == "UniFi Network > Settings > WiFi > Corp-Open"
        for r in recs
    )
    assert any(
        r["band"] == "SSID"
        and r["ap_name"] == "Legacy-Scanner"
        and r["unifi_ui_path"] == "UniFi Network > Settings > WiFi > Legacy-Scanner"
        for r in recs
    )
    assert not any(r["ap_name"] == "Guest-WiFi" for r in recs)


def test_analyze_site_wifi_non_standard_channel_summit_100_and_empty_aps():
    # Non-1/6/11 2.4 GHz channel gets fixed to 1, 6, or 11
    non_std_snap = NormalizedSiteSnapshot(
        external_site_id="s-ch3",
        client_name="Client",
        site_name="Warehouse",
        devices=[
            NormalizedDevice(
                id="ap-1",
                name="AP-Dock",
                mac="00:11:22:33:44:55",
                model="U6-Mesh",
                device_type="ap",
                status="online",
                radio_24_channel=3,
                radio_24_width=20,
                radio_5_channel=149,
                radio_5_width=80,
                tx_retry_pct=4.0,
            )
        ],
    )
    non_std_report = analyze_site_wifi(non_std_snap, PolicySettings())
    assert non_std_report["sub_scores"]["channel_plan"] < 100
    assert any(
        r["ap_id"] == "ap-1"
        and r["band"] == "2.4GHz"
        and any(ch in r["recommended_value"] for ch in ("1", "6", "11"))
        for r in non_std_report["recommendations"]
    )

    # Healthy Summit CPA scores 100 with zero recommendations
    summit_snap = asyncio.run(DemoFleetProvider(sync_counter=0).fetch_snapshots())[3]
    summit_report = analyze_site_wifi(summit_snap, PolicySettings())
    assert summit_report["wireless_health_score"] == 100
    assert summit_report["grade"] == "A"
    assert summit_report["sub_scores"] == {
        "channel_plan": 100,
        "width_hygiene": 100,
        "retry_health": 100,
        "security": 100,
        "ap_load_balance": 100,
    }
    assert summit_report["recommendations"] == []
    assert len(summit_report["ap_summaries"]) == 2

    # Zero online APs handles safely
    empty_snap = NormalizedSiteSnapshot(
        external_site_id="s-empty",
        client_name="Client",
        site_name="No-APs",
    )
    empty_report = analyze_site_wifi(empty_snap, PolicySettings())
    assert empty_report["wireless_health_score"] == 100
    assert empty_report["ap_summaries"] == []


def test_record_client_events_detects_roam_reconnect_connect_and_disconnect():
    engine = create_engine("sqlite:///:memory:", future=True)
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)

    with SessionLocal() as db:
        client = Client(name="Acme")
        conn = Connector(name="Demo", provider_type="demo", encrypted_credentials="x")
        db.add_all([client, conn])
        db.flush()
        site = Site(
            client_id=client.id,
            connector_id=conn.id,
            external_site_id="s-1",
            name="HQ",
        )
        db.add(site)
        db.flush()

        prev_snap = NormalizedSiteSnapshot(
            external_site_id="s-1",
            client_name="Acme",
            site_name="HQ",
            devices=[
                NormalizedDevice(id="ap-1", name="AP-North", mac="aa:00:00:00:00:01", model="U6-Pro", device_type="ap"),
                NormalizedDevice(id="ap-2", name="AP-South", mac="aa:00:00:00:00:02", model="U6-Pro", device_type="ap"),
                NormalizedDevice(id="sw-1", name="Core-SW", mac="aa:00:00:00:00:03", model="USW-24", device_type="switch"),
            ],
            clients=[
                NormalizedClient(
                    id="c-roam",
                    name="iPad-01",
                    mac="00:11:22:33:44:01",
                    ip="10.0.0.11",
                    client_type="wireless",
                    uplink_device_id="ap-1",
                    connected_at="2026-11-27T08:00:00Z",
                ),
                NormalizedClient(
                    id="c-reconn",
                    name="Laptop-02",
                    mac="00:11:22:33:44:02",
                    ip="10.0.0.12",
                    client_type="wireless",
                    uplink_device_id="ap-1",
                    connected_at="2026-11-27T08:00:00Z",
                ),
                NormalizedClient(
                    id="c-disc",
                    name="Printer-03",
                    mac="00:11:22:33:44:03",
                    ip="10.0.0.13",
                    client_type="wired",
                    uplink_device_id="sw-1",
                    connected_at="2026-11-27T07:00:00Z",
                ),
            ],
        ).model_dump()

        new_snap = NormalizedSiteSnapshot(
            external_site_id="s-1",
            client_name="Acme",
            site_name="HQ",
            devices=[
                NormalizedDevice(id="ap-1", name="AP-North", mac="aa:00:00:00:00:01", model="U6-Pro", device_type="ap"),
                NormalizedDevice(id="ap-2", name="AP-South", mac="aa:00:00:00:00:02", model="U6-Pro", device_type="ap"),
                NormalizedDevice(id="sw-1", name="Core-SW", mac="aa:00:00:00:00:03", model="USW-24", device_type="switch"),
            ],
            clients=[
                NormalizedClient(
                    id="c-roam",
                    name="iPad-01",
                    mac="00:11:22:33:44:01",
                    ip="10.0.0.11",
                    client_type="wireless",
                    uplink_device_id="ap-2",
                    connected_at="2026-11-27T08:00:00Z",
                ),
                NormalizedClient(
                    id="c-reconn",
                    name="Laptop-02",
                    mac="00:11:22:33:44:02",
                    ip="10.0.0.12",
                    client_type="wireless",
                    uplink_device_id="ap-1",
                    connected_at="2026-11-27T09:15:00Z",
                ),
                NormalizedClient(
                    id="c-conn",
                    name="Phone-04",
                    mac="00:11:22:33:44:04",
                    ip="10.0.0.14",
                    client_type="wireless",
                    uplink_device_id="ap-2",
                    connected_at="2026-11-27T09:20:00Z",
                ),
            ],
        )

        record_client_events(db, site.id, prev_snap, new_snap)
        db.commit()

        events = db.query(ClientEvent).filter(ClientEvent.site_id == site.id).all()
        by_mac = {e.client_mac: e for e in events}
        assert set(by_mac.keys()) == {
            "00:11:22:33:44:01",
            "00:11:22:33:44:02",
            "00:11:22:33:44:03",
            "00:11:22:33:44:04",
        }

        assert by_mac["00:11:22:33:44:01"].event_type == "roam"
        assert by_mac["00:11:22:33:44:01"].from_device_id == "ap-1"
        assert by_mac["00:11:22:33:44:01"].from_device_name == "AP-North"
        assert by_mac["00:11:22:33:44:01"].to_device_id == "ap-2"
        assert by_mac["00:11:22:33:44:01"].to_device_name == "AP-South"

        assert by_mac["00:11:22:33:44:02"].event_type == "reconnect"
        assert by_mac["00:11:22:33:44:02"].to_device_name == "AP-North"

        assert by_mac["00:11:22:33:44:03"].event_type == "disconnect"
        assert by_mac["00:11:22:33:44:03"].from_device_id == "sw-1"
        assert by_mac["00:11:22:33:44:03"].from_device_name == "Core-SW"
        assert by_mac["00:11:22:33:44:03"].to_device_id is None

        assert by_mac["00:11:22:33:44:04"].event_type == "connect"
        assert by_mac["00:11:22:33:44:04"].from_device_id is None
        assert by_mac["00:11:22:33:44:04"].to_device_id == "ap-2"
        assert by_mac["00:11:22:33:44:04"].to_device_name == "AP-South"


def test_wifi_optimizer_and_clients_endpoints_after_two_demo_syncs():
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "test.db"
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
                # Unauthenticated requests rejected
                assert client.get("/api/sites/1/wifi-optimizer").status_code == 401
                assert client.get("/api/sites/1/clients").status_code == 401

                login_resp = client.post(
                    "/api/auth/login",
                    json={"email": "admin@msp.local", "password": "test-pass-123"},
                )
                headers = {"Authorization": f"Bearer {login_resp.json()['access_token']}"}

                fleet = client.get("/api/fleet/summary", headers=headers).json()
                by_ext = {s["external_site_id"]: s["id"] for s in fleet["sites"]}
                acme_id = by_ext["demo-acme-main"]
                summit_id = by_ext["demo-summit-hq"]

                # 404 on unknown site
                assert client.get("/api/sites/999999/wifi-optimizer", headers=headers).status_code == 404
                assert client.get("/api/sites/999999/clients", headers=headers).status_code == 404

                # Wi-Fi optimizer on Acme Main and Summit CPA
                acme_wifi = client.get(f"/api/sites/{acme_id}/wifi-optimizer", headers=headers)
                assert acme_wifi.status_code == 200
                acme_data = acme_wifi.json()
                assert acme_data["wireless_health_score"] < 90
                assert len(acme_data["ap_summaries"]) == 2
                assert any("AP-Lobby-U6Pro" in r["unifi_ui_path"] for r in acme_data["recommendations"])

                summit_wifi = client.get(f"/api/sites/{summit_id}/wifi-optimizer", headers=headers)
                assert summit_wifi.status_code == 200
                assert summit_wifi.json()["wireless_health_score"] == 100
                assert summit_wifi.json()["grade"] == "A"
                assert summit_wifi.json()["recommendations"] == []

                # Trigger second demo sync -> should produce real roam event on Acme Main
                connectors = client.get("/api/connectors", headers=headers).json()
                sync_resp = client.post(f"/api/connectors/{connectors[0]['id']}/sync", headers=headers)
                assert sync_resp.status_code == 200

                clients_resp = client.get(f"/api/sites/{acme_id}/clients", headers=headers)
                assert clients_resp.status_code == 200
                clients_payload = clients_resp.json()
                assert len(clients_payload["clients"]) >= 3
                assert all(c["uplink_device_name"] for c in clients_payload["clients"])

                roam_events = [e for e in clients_payload["recent_events"] if e["event_type"] == "roam"]
                assert len(roam_events) >= 1
                assert any(
                    e["from_device_id"] == "dev-acme-ap1"
                    and e["to_device_id"] == "dev-acme-ap2"
                    and e["from_device_name"] == "AP-Lobby-U6Pro"
                    and e["to_device_name"] == "AP-Operatory-U6Pro"
                    for e in roam_events
                )
        finally:
            test_engine.dispose()

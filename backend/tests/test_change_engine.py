import asyncio
import json
import os
import tempfile
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.auth import hash_password
from app.crypto import SecretVault
from app.database import Base
from app.models import (
    AuditRun,
    ChangeJob,
    Client,
    ConfigTemplate,
    Connector,
    Site,
    Snapshot,
    SnapshotDiff,
    User,
)
from app.schemas import NormalizedSiteSnapshot
from app.services.change_engine import (
    apply_change_job,
    build_planned_ops,
    preview_template_push,
    rollback_change_job,
)
from app.services.sync_service import sync_connector


def _setup_in_memory_demo():
    engine = create_engine("sqlite:///:memory:", future=True)
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    vault = SecretVault("dev-only-change-me-32-byte-base64-key-placeholder")
    db = SessionLocal()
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
    asyncio.run(sync_connector(db, conn, actor="seed"))
    return engine, db


def test_demo_preview_apply_rollback_lifecycle_and_secret_redaction():
    engine, db = _setup_in_memory_demo()
    try:
        acme = db.query(Site).filter(Site.external_site_id == "demo-acme-main").one()
        orig_score = acme.latest_score
        orig_snap = (
            db.query(Snapshot)
            .filter(Snapshot.site_id == acme.id)
            .order_by(Snapshot.id.desc())
            .first()
        )
        assert orig_snap is not None
        orig_payload = orig_snap.normalized_payload_json

        # 1. CREATE op: push MSP Standard Guest DNS Block (resolves NET-005 on Acme Main!)
        fw_tpl = ConfigTemplate(
            name="MSP Standard Guest DNS Block",
            description="Block outbound 53/853 from Hotspot to External",
            resource_type="firewall_policy",
            payload_json={
                "name": "MSP Block Untrusted Outbound DNS",
                "enabled": True,
                "action": {"type": "BLOCK"},
                "source": {"zoneId": "Hotspot"},
                "destination": {
                    "zoneId": "External",
                    "portFilter": {"type": "PORT", "items": [{"value": 53}, {"value": 853}]},
                },
                "ipProtocolScope": {"protocolFilter": {"protocol": {"name": "tcp_udp"}}},
                "loggingEnabled": True,
                "index": 15,
            },
            created_by="admin@msp.local",
        )
        db.add(fw_tpl)
        db.commit()
        db.refresh(fw_tpl)

        jobs = preview_template_push(db, fw_tpl, [acme.id], actor_email="admin@msp.local")
        assert len(jobs) == 1
        job = jobs[0]
        assert job.status == "preview"
        assert len(job.planned_ops_json) == 1
        assert job.planned_ops_json[0]["action"] == "CREATE"
        assert job.planned_ops_json[0]["method"] == "POST"
        assert job.planned_ops_json[0]["endpoint"] == "firewall/policies"

        # Preview cannot be rolled back directly
        with pytest.raises(ValueError):
            asyncio.run(rollback_change_job(db, job, "admin@msp.local"))

        # Apply on demo site
        applied = asyncio.run(apply_change_job(db, job, "admin@msp.local"))
        assert applied.status == "applied"
        assert applied.applied_at is not None
        assert len(applied.applied_ops_json) == 1
        created_id = applied.applied_ops_json[0]["created_id"]
        assert created_id

        # Applying again must fail
        with pytest.raises(ValueError):
            asyncio.run(apply_change_job(db, applied, "admin@msp.local"))

        db.refresh(acme)
        assert acme.latest_score is not None
        latest_run_after = (
            db.query(AuditRun)
            .filter(AuditRun.site_id == acme.id)
            .order_by(AuditRun.id.desc())
            .first()
        )
        assert latest_run_after is not None
        assert "NET-005" not in {f.rule_id for f in latest_run_after.findings if f.status == "open"}

        after_apply_snap = (
            db.query(Snapshot)
            .filter(Snapshot.site_id == acme.id)
            .order_by(Snapshot.id.desc())
            .first()
        )
        assert after_apply_snap is not None
        assert any(r["id"] == created_id for r in after_apply_snap.normalized_payload_json["firewall_rules"])

        apply_diff = (
            db.query(SnapshotDiff)
            .filter(SnapshotDiff.to_snapshot_id == after_apply_snap.id)
            .one()
        )
        assert apply_diff.actor == "template:admin@msp.local"
        assert apply_diff.score_before == orig_score
        assert apply_diff.score_after == acme.latest_score
        assert apply_diff.added_count >= 1

        # Rollback restores original snapshot, findings & score
        rolled = asyncio.run(rollback_change_job(db, applied, "admin@msp.local"))
        assert rolled.status == "rolled_back"
        assert rolled.rolled_back_at is not None

        # Cannot rollback twice
        with pytest.raises(ValueError):
            asyncio.run(rollback_change_job(db, rolled, "admin@msp.local"))

        db.refresh(acme)
        assert acme.latest_score == orig_score
        latest_run_rb = (
            db.query(AuditRun)
            .filter(AuditRun.site_id == acme.id)
            .order_by(AuditRun.id.desc())
            .first()
        )
        assert latest_run_rb is not None
        assert "NET-005" in {f.rule_id for f in latest_run_rb.findings if f.status == "open"}
        post_rb_snap = (
            db.query(Snapshot)
            .filter(Snapshot.site_id == acme.id)
            .order_by(Snapshot.id.desc())
            .first()
        )
        assert post_rb_snap is not None
        assert post_rb_snap.normalized_payload_json == orig_payload

        rb_diff = (
            db.query(SnapshotDiff)
            .filter(SnapshotDiff.to_snapshot_id == post_rb_snap.id)
            .one()
        )
        assert rb_diff.actor == "rollback:admin@msp.local"
        assert rb_diff.score_after == orig_score
        assert rb_diff.removed_count >= 1

        # 1b. Score delta & exact score restoration on Summit (starts at 100)
        summit = db.query(Site).filter(Site.external_site_id == "demo-summit-hq").one()
        assert summit.latest_score == 100
        bad_net_tpl = ConfigTemplate(
            name="Unisolated IoT Test",
            description="",
            resource_type="network",
            payload_json={
                "name": "Temp Unisolated IoT",
                "purpose": "iot",
                "vlanId": 88,
                "isolationEnabled": False,
                "ipv4Configuration": {
                    "hostIpAddress": "10.88.88.1",
                    "prefixLength": 24,
                    "dhcpConfiguration": {"dnsServerIpAddressesOverride": ["4.2.2.2"]},
                },
            },
            created_by="admin@msp.local",
        )
        db.add(bad_net_tpl)
        db.commit()
        s_job = preview_template_push(db, bad_net_tpl, [summit.id], "admin@msp.local")[0]
        s_applied = asyncio.run(apply_change_job(db, s_job, "admin@msp.local"))
        db.refresh(summit)
        assert summit.latest_score < 100
        s_rb = asyncio.run(rollback_change_job(db, s_applied, "admin@msp.local"))
        assert s_rb.status == "rolled_back"
        db.refresh(summit)
        assert summit.latest_score == 100

        # 2. UPDATE op + secret redaction on Wi-Fi broadcast
        wifi_tpl = ConfigTemplate(
            name="Harden Patient Wi-Fi",
            description="Secure guest SSID with WPA2 and client isolation",
            resource_type="wifi",
            payload_json={
                "name": "Acme-Patient-WiFi",
                "enabled": True,
                "securityConfiguration": {
                    "type": "WPA2_PERSONAL",
                    "passphrase": "SuperSecretGuestPassword!2026",
                },
                "clientIsolationEnabled": True,
            },
            created_by="admin@msp.local",
        )
        db.add(wifi_tpl)
        db.commit()
        db.refresh(wifi_tpl)

        wifi_jobs = preview_template_push(db, wifi_tpl, [acme.id], actor_email="admin@msp.local")
        wjob = wifi_jobs[0]
        assert wjob.planned_ops_json[0]["action"] == "UPDATE"
        assert wjob.planned_ops_json[0]["method"] == "PUT"
        assert wjob.planned_ops_json[0]["endpoint"] == "wifi/broadcasts/wlan-acme-guest"
        assert wjob.planned_ops_json[0]["previous_state"]["wpa_mode"] == "open"
        # Passphrase must be redacted in persisted ChangeJob JSON
        serialized_job = json.dumps(wjob.planned_ops_json)
        assert "SuperSecretGuestPassword!2026" not in serialized_job
        assert "***REDACTED***" in serialized_job

        w_applied = asyncio.run(apply_change_job(db, wjob, "admin@msp.local"))
        assert w_applied.status == "applied"
        assert "SuperSecretGuestPassword!2026" not in json.dumps(w_applied.applied_ops_json)
        assert "SuperSecretGuestPassword!2026" not in json.dumps(w_applied.pre_change_snapshot_json)

        w_after_snap = (
            db.query(Snapshot)
            .filter(Snapshot.site_id == acme.id)
            .order_by(Snapshot.id.desc())
            .first()
        )
        guest_after = next(w for w in w_after_snap.normalized_payload_json["wlans"] if w["id"] == "wlan-acme-guest")
        assert guest_after["wpa_mode"] == "wpa2"
        assert guest_after["client_isolation"] is True
        assert guest_after["is_guest"] is True
        assert guest_after["network_id"] == "net-acme-guest"

        w_rolled = asyncio.run(rollback_change_job(db, w_applied, "admin@msp.local"))
        assert w_rolled.status == "rolled_back"
        w_rb_snap = (
            db.query(Snapshot)
            .filter(Snapshot.site_id == acme.id)
            .order_by(Snapshot.id.desc())
            .first()
        )
        guest_rb = next(w for w in w_rb_snap.normalized_payload_json["wlans"] if w["id"] == "wlan-acme-guest")
        assert guest_rb["wpa_mode"] == "open"
        assert guest_rb["client_isolation"] is False
        assert guest_rb["is_guest"] is True
        assert guest_rb["network_id"] == "net-acme-guest"
        db.refresh(acme)
        assert acme.latest_score == orig_score

        # 3. Partial Integration v1 network update must preserve omitted normalized attributes
        net_tpl = ConfigTemplate(
            name="Isolate Patient Guest VLAN",
            description="Partial v1 update enabling isolation only",
            resource_type="network",
            payload_json={
                "name": "Patient Guest",
                "isolationEnabled": True,
            },
            created_by="admin@msp.local",
        )
        db.add(net_tpl)
        db.commit()
        net_job = preview_template_push(db, net_tpl, [acme.id], actor_email="admin@msp.local")[0]
        assert net_job.planned_ops_json[0]["action"] == "UPDATE"
        net_applied = asyncio.run(apply_change_job(db, net_job, "admin@msp.local"))
        assert net_applied.status == "applied"

        n_after_snap = (
            db.query(Snapshot)
            .filter(Snapshot.site_id == acme.id)
            .order_by(Snapshot.id.desc())
            .first()
        )
        guest_net = next(n for n in n_after_snap.normalized_payload_json["networks"] if n["id"] == "net-acme-guest")
        assert guest_net["client_isolation"] is True
        assert guest_net["network_isolation"] is True
        assert guest_net["vlan_id"] == 20
        assert guest_net["subnet"] == "10.10.20.0/24"
        assert guest_net["purpose"] == "guest"
        assert guest_net["firewall_zone"] == "Hotspot"
        assert guest_net["mdns_enabled"] is True
        assert guest_net["dhcp_dns_servers"] == ["1.1.1.1", "9.9.9.9"]

        net_rolled = asyncio.run(rollback_change_job(db, net_applied, "admin@msp.local"))
        assert net_rolled.status == "rolled_back"
        n_rb_snap = (
            db.query(Snapshot)
            .filter(Snapshot.site_id == acme.id)
            .order_by(Snapshot.id.desc())
            .first()
        )
        guest_net_rb = next(n for n in n_rb_snap.normalized_payload_json["networks"] if n["id"] == "net-acme-guest")
        assert guest_net_rb["client_isolation"] is False
        assert guest_net_rb["network_isolation"] is False
    finally:
        db.close()
        engine.dispose()


def test_build_planned_ops_matches_dns_policy_by_domain():
    tpl = ConfigTemplate(
        name="Override Imaging DNS",
        description="",
        resource_type="dns_policy",
        payload_json={
            "name": "Renamed Policy",
            "domain": "imaging-cloud.example",
            "record_type": "FORWARD_DOMAIN",
            "target": "1.1.1.1",
            "enabled": True,
        },
        created_by="admin@msp.local",
    )
    snap = {
        "dns_policies": [
            {
                "id": "dns-acme-1",
                "name": "Unapproved Imaging Forwarder",
                "enabled": True,
                "record_type": "FORWARD_DOMAIN",
                "domain": "imaging-cloud.example",
                "target": "4.2.2.2",
                "ttl": 300,
            }
        ]
    }
    site = Site(client_id=1, connector_id=1, external_site_id="s1", name="Main")
    ops = build_planned_ops(tpl, site, snap)
    assert len(ops) == 1
    assert ops[0]["action"] == "UPDATE"
    assert ops[0]["method"] == "PUT"
    assert ops[0]["endpoint"] == "dns/policies/dns-acme-1"
    assert ops[0]["resource_id"] == "dns-acme-1"
    assert ops[0]["previous_state"]["target"] == "4.2.2.2"


def test_live_unifi_site_manager_create_update_and_rollback_with_mock_transport():
    engine = create_engine("sqlite:///:memory:", future=True)
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    vault = SecretVault("dev-only-change-me-32-byte-base64-key-placeholder")
    db = SessionLocal()

    try:
        conn = Connector(
            name="Prod Site Manager",
            provider_type="unifi_site_manager",
            base_url="https://api.ui.com",
            encrypted_credentials=vault.encrypt_dict({"api_key": "live-secret-api-key-999"}),
            enabled=True,
        )
        client_row = Client(name="Live Client")
        db.add_all([conn, client_row])
        db.flush()

        site = Site(
            client_id=client_row.id,
            connector_id=conn.id,
            external_site_id="site-manager-uuid-1",
            name="HQ",
        )
        db.add(site)
        db.flush()

        snap = Snapshot(
            site_id=site.id,
            normalized_payload_json=NormalizedSiteSnapshot(
                external_site_id="site-manager-uuid-1",
                client_name="Live Client",
                site_name="HQ",
                networks=[
                    {
                        "id": "net-existing-10",
                        "name": "Existing Corp",
                        "purpose": "corporate",
                        "vlan_id": 10,
                        "subnet": "10.0.10.0/24",
                    }
                ],
            ).model_dump(),
            summary_hash="abc123",
        )
        db.add(snap)
        db.commit()

        recorded_calls: list[tuple[str, str, dict | None, str | None]] = []

        def mock_handler(request: httpx.Request) -> httpx.Response:
            body_json = json.loads(request.content.decode("utf-8")) if request.content else None
            api_key_hdr = request.headers.get("X-API-KEY")
            recorded_calls.append((request.method, request.url.path, body_json, api_key_hdr))

            if request.method == "GET" and request.url.path == "/v1/sites":
                return httpx.Response(
                    200,
                    json={
                        "data": [
                            {
                                "siteId": "site-manager-uuid-1",
                                "hostId": "console-abc-123",
                                "meta": {"name": "default", "desc": "HQ"},
                            }
                        ]
                    },
                )
            if (
                request.method == "GET"
                and request.url.path == "/v1/connector/consoles/console-abc-123/proxy/network/integration/v1/sites"
            ):
                return httpx.Response(
                    200,
                    json={"data": [{"id": "integ-site-xyz", "internalReference": "default"}]},
                )
            if (
                request.method == "POST"
                and request.url.path
                == "/v1/connector/consoles/console-abc-123/proxy/network/integration/v1/sites/integ-site-xyz/networks"
            ):
                return httpx.Response(201, json={"id": "net-created-555", "name": body_json["name"]})
            if (
                request.method == "DELETE"
                and request.url.path
                == "/v1/connector/consoles/console-abc-123/proxy/network/integration/v1/sites/integ-site-xyz/networks/net-created-555"
            ):
                return httpx.Response(204)
            if (
                request.method == "GET"
                and request.url.path
                == "/v1/connector/consoles/console-abc-123/proxy/network/integration/v1/sites/integ-site-xyz/networks/net-existing-10"
            ):
                return httpx.Response(
                    200,
                    json={"id": "net-existing-10", "name": "Existing Corp", "vlanId": 10},
                )
            if (
                request.method == "PUT"
                and request.url.path
                == "/v1/connector/consoles/console-abc-123/proxy/network/integration/v1/sites/integ-site-xyz/networks/net-existing-10"
            ):
                return httpx.Response(200, json={"id": "net-existing-10", **(body_json or {})})
            return httpx.Response(404, json={"error": "unexpected path"})

        # Test 1: CREATE -> POST on apply -> DELETE on rollback
        create_tpl = ConfigTemplate(
            name="IoT VLAN Push",
            description="",
            resource_type="network",
            payload_json={"name": "IoT VLAN", "vlanId": 30, "isolationEnabled": True},
            created_by="admin@msp.local",
        )
        db.add(create_tpl)
        db.commit()

        create_job = preview_template_push(db, create_tpl, [site.id], "admin@msp.local")[0]
        assert create_job.planned_ops_json[0]["method"] == "POST"

        async def run_live_tests():
            async with httpx.AsyncClient(transport=httpx.MockTransport(mock_handler)) as http_client:
                applied_create = await apply_change_job(db, create_job, "admin@msp.local", http_client=http_client)
                assert applied_create.status == "applied"
                assert applied_create.applied_ops_json[0]["created_id"] == "net-created-555"

                rolled_create = await rollback_change_job(db, applied_create, "admin@msp.local", http_client=http_client)
                assert rolled_create.status == "rolled_back"

                # Test 2: UPDATE -> PUT on apply -> PUT previous_state on rollback
                update_tpl = ConfigTemplate(
                    name="Update Corp VLAN",
                    description="",
                    resource_type="network",
                    payload_json={"name": "Existing Corp", "vlanId": 10, "mdnsForwardingEnabled": False},
                    created_by="admin@msp.local",
                )
                db.add(update_tpl)
                db.commit()

                update_job = preview_template_push(db, update_tpl, [site.id], "admin@msp.local")[0]
                assert update_job.planned_ops_json[0]["method"] == "PUT"
                assert update_job.planned_ops_json[0]["endpoint"] == "networks/net-existing-10"

                applied_update = await apply_change_job(db, update_job, "admin@msp.local", http_client=http_client)
                assert applied_update.status == "applied"

                rolled_update = await rollback_change_job(db, applied_update, "admin@msp.local", http_client=http_client)
                assert rolled_update.status == "rolled_back"

        asyncio.run(run_live_tests())

        write_calls = [(m, p, b) for m, p, b, _ in recorded_calls if m in {"POST", "PUT", "DELETE"}]
        assert write_calls[0][:2] == (
            "POST",
            "/v1/connector/consoles/console-abc-123/proxy/network/integration/v1/sites/integ-site-xyz/networks",
        )
        assert write_calls[1][:2] == (
            "DELETE",
            "/v1/connector/consoles/console-abc-123/proxy/network/integration/v1/sites/integ-site-xyz/networks/net-created-555",
        )
        assert write_calls[2][:2] == (
            "PUT",
            "/v1/connector/consoles/console-abc-123/proxy/network/integration/v1/sites/integ-site-xyz/networks/net-existing-10",
        )
        assert write_calls[3][0] == "PUT"
        assert write_calls[3][1] == "/v1/connector/consoles/console-abc-123/proxy/network/integration/v1/sites/integ-site-xyz/networks/net-existing-10"
        assert write_calls[3][2] == {"id": "net-existing-10", "name": "Existing Corp", "vlanId": 10}
        assert all(hdr == "live-secret-api-key-999" for _, _, _, hdr in recorded_calls)

        # Ensure API key never appears anywhere in persisted ChangeJobs
        all_jobs = db.query(ChangeJob).all()
        for j in all_jobs:
            blob = json.dumps(
                {
                    "planned": j.planned_ops_json,
                    "applied": j.applied_ops_json,
                    "snap": j.pre_change_snapshot_json,
                    "err": j.error_message,
                }
            )
            assert "live-secret-api-key-999" not in blob

        # Test 3: Partial failure records applied_ops_json and allows rollback
        fail_tpl = ConfigTemplate(
            name="Failing Net",
            description="",
            resource_type="network",
            payload_json={"name": "Will Fail", "vlanId": 99},
            created_by="admin@msp.local",
        )
        db.add(fail_tpl)
        db.commit()
        fail_job = preview_template_push(db, fail_tpl, [site.id], "admin@msp.local")[0]
        # Add a second op so op 1 succeeds and op 2 fails
        fail_job.planned_ops_json = [
            {
                "action": "CREATE",
                "method": "POST",
                "resource_type": "network",
                "endpoint": "networks",
                "resource_id": None,
                "resource_name": "Part1",
                "payload": {"name": "Part1", "vlanId": 98},
                "previous_state": None,
            },
            {
                "action": "CREATE",
                "method": "POST",
                "resource_type": "network",
                "endpoint": "networks",
                "resource_id": None,
                "resource_name": "Part2",
                "payload": {"name": "Part2", "vlanId": 99},
                "previous_state": None,
            },
        ]
        db.commit()

        partial_calls: list[tuple[str, str]] = []

        def partial_fail_handler(request: httpx.Request) -> httpx.Response:
            partial_calls.append((request.method, request.url.path))
            if request.url.path == "/v1/sites":
                return httpx.Response(
                    200,
                    json={"data": [{"siteId": "site-manager-uuid-1", "hostId": "console-abc-123", "meta": {"name": "default"}}]},
                )
            if request.url.path.endswith("/integration/v1/sites"):
                return httpx.Response(200, json={"data": [{"id": "integ-site-xyz", "internalReference": "default"}]})
            if request.method == "POST" and request.url.path.endswith("/networks"):
                payload = json.loads(request.content.decode("utf-8"))
                if payload["name"] == "Part1":
                    return httpx.Response(201, json={"id": "net-partial-1"})
                return httpx.Response(500, json={"error": "gateway rejected"})
            if request.method == "DELETE" and request.url.path.endswith("/networks/net-partial-1"):
                return httpx.Response(204)
            return httpx.Response(404)

        async def run_partial_failure():
            async with httpx.AsyncClient(transport=httpx.MockTransport(partial_fail_handler)) as http_client:
                failed_res = await apply_change_job(db, fail_job, "admin@msp.local", http_client=http_client)
                assert failed_res.status == "failed"
                assert failed_res.error_message and "500" in failed_res.error_message
                assert len(failed_res.applied_ops_json) == 1
                assert failed_res.applied_ops_json[0]["created_id"] == "net-partial-1"

                rb = await rollback_change_job(db, failed_res, "admin@msp.local", http_client=http_client)
                assert rb.status == "rolled_back"

        asyncio.run(run_partial_failure())
        assert ("DELETE", "/v1/connector/consoles/console-abc-123/proxy/network/integration/v1/sites/integ-site-xyz/networks/net-partial-1") in partial_calls

        # Test 4: Live UPDATE fails cleanly when pre-update GET fails (no PUT executed)
        missing_net_snap = Snapshot(
            site_id=site.id,
            normalized_payload_json=NormalizedSiteSnapshot(
                external_site_id="site-manager-uuid-1",
                client_name="Live Client",
                site_name="HQ",
                networks=[
                    {
                        "id": "net-missing-999",
                        "name": "Stale Network",
                        "purpose": "corporate",
                        "vlan_id": 99,
                        "subnet": "10.0.99.0/24",
                    }
                ],
            ).model_dump(),
            summary_hash="stale999",
        )
        db.add(missing_net_snap)
        db.commit()

        missing_tpl = ConfigTemplate(
            name="Update Stale Network",
            description="",
            resource_type="network",
            payload_json={"name": "Stale Network", "vlanId": 99},
            created_by="admin@msp.local",
        )
        db.add(missing_tpl)
        db.commit()
        missing_job = preview_template_push(db, missing_tpl, [site.id], "admin@msp.local")[0]
        assert missing_job.planned_ops_json[0]["action"] == "UPDATE"

        missing_calls: list[tuple[str, str]] = []

        def missing_get_handler(request: httpx.Request) -> httpx.Response:
            missing_calls.append((request.method, request.url.path))
            if request.url.path == "/v1/sites":
                return httpx.Response(
                    200,
                    json={"data": [{"siteId": "site-manager-uuid-1", "hostId": "console-abc-123", "meta": {"name": "default"}}]},
                )
            if request.url.path.endswith("/integration/v1/sites"):
                return httpx.Response(200, json={"data": [{"id": "integ-site-xyz", "internalReference": "default"}]})
            return httpx.Response(404, json={"error": "not found"})

        async def run_missing_get():
            async with httpx.AsyncClient(transport=httpx.MockTransport(missing_get_handler)) as http_client:
                res = await apply_change_job(db, missing_job, "admin@msp.local", http_client=http_client)
                assert res.status == "failed"
                assert res.error_message and "Pre-update GET failed" in res.error_message

        asyncio.run(run_missing_get())
        assert not any(m == "PUT" for m, _ in missing_calls)
    finally:
        db.close()
        engine.dispose()


def test_live_wifi_update_encrypted_rollback_and_post_sync_resilience(monkeypatch):
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "api_live_wifi.db"
        os.environ["NETPOSTURE_DATABASE_URL"] = f"sqlite:///{db_path}"
        os.environ["NETPOSTURE_SEED_DEMO"] = "false"
        os.environ["NETPOSTURE_ADMIN_EMAIL"] = "admin@msp.local"
        os.environ["NETPOSTURE_ADMIN_PASSWORD"] = "test-pass-123"

        from app import config, database, main
        from app.services import change_engine

        config.get_settings.cache_clear()
        test_engine = database.build_engine(f"sqlite:///{db_path}")
        database.engine = test_engine
        database.SessionLocal.configure(bind=test_engine)
        main.engine = test_engine

        vault = SecretVault(config.get_settings().encryption_key)
        live_calls: list[tuple[str, str, dict | None]] = []

        def live_wifi_handler(request: httpx.Request) -> httpx.Response:
            body_json = json.loads(request.content.decode("utf-8")) if request.content else None
            live_calls.append((request.method, request.url.path, body_json))
            if request.url.path == "/v1/sites":
                return httpx.Response(
                    200,
                    json={"data": [{"siteId": "live-site-1", "hostId": "console-1", "meta": {"name": "default"}}]},
                )
            if request.url.path == "/v1/connector/consoles/console-1/proxy/network/integration/v1/sites":
                return httpx.Response(200, json={"data": [{"id": "integ-1", "internalReference": "default"}]})
            if request.url.path == "/v1/connector/consoles/console-1/proxy/network/integration/v1/sites/integ-1/wifi/broadcasts/wifi-1":
                if request.method == "GET":
                    return httpx.Response(
                        200,
                        json={
                            "id": "wifi-1",
                            "name": "Office-WiFi",
                            "enabled": True,
                            "securityConfiguration": {
                                "type": "WPA2_PERSONAL",
                                "passphrase": "OriginalLiveWifiPass!99",
                            },
                            "clientIsolationEnabled": False,
                        },
                    )
                if request.method == "PUT":
                    return httpx.Response(200, json={"id": "wifi-1", **(body_json or {})})
            return httpx.Response(404)

        real_async_client = httpx.AsyncClient

        def patched_async_client(*args, **kwargs):
            kwargs["transport"] = httpx.MockTransport(live_wifi_handler)
            return real_async_client(*args, **kwargs)

        monkeypatch.setattr(httpx, "AsyncClient", patched_async_client)

        sync_actors: list[str] = []

        async def fake_sync_connector(db, connector, actor="system"):
            sync_actors.append(actor)
            if actor.startswith("rollback:"):
                raise RuntimeError("transient post-rollback sync error")
            return {"connector_id": connector.id, "synced_sites": 1, "drift_events": 0, "sync_counter": 1}

        monkeypatch.setattr(change_engine, "sync_connector", fake_sync_connector)

        app = main.create_app()
        try:
            with TestClient(app) as client:
                with database.SessionLocal() as db:
                    conn = Connector(
                        name="Live UniFi",
                        provider_type="unifi_site_manager",
                        base_url="https://api.ui.com",
                        encrypted_credentials=vault.encrypt_dict({"api_key": "live-key-secret"}),
                        enabled=True,
                    )
                    cli = Client(name="Live Corp")
                    db.add_all([conn, cli])
                    db.flush()
                    site = Site(
                        client_id=cli.id,
                        connector_id=conn.id,
                        external_site_id="live-site-1",
                        name="HQ",
                    )
                    db.add(site)
                    db.flush()
                    db.add(
                        Snapshot(
                            site_id=site.id,
                            normalized_payload_json=NormalizedSiteSnapshot(
                                external_site_id="live-site-1",
                                client_name="Live Corp",
                                site_name="HQ",
                                wlans=[
                                    {
                                        "id": "wifi-1",
                                        "name": "Office-WiFi",
                                        "enabled": True,
                                        "security": "wpapsk",
                                        "wpa_mode": "wpa2",
                                        "is_guest": False,
                                        "client_isolation": False,
                                    }
                                ],
                            ).model_dump(),
                            summary_hash="wifi1",
                        )
                    )
                    db.add(
                        User(
                            email="tech@msp.local",
                            full_name="Tech",
                            password_hash=hash_password("tech-pass-123"),
                            role="tech",
                            is_active=True,
                        )
                    )
                    db.commit()
                    site_id = site.id

                admin_token = client.post(
                    "/api/auth/login", json={"email": "admin@msp.local", "password": "test-pass-123"}
                ).json()["access_token"]
                tech_token = client.post(
                    "/api/auth/login", json={"email": "tech@msp.local", "password": "tech-pass-123"}
                ).json()["access_token"]
                admin_h = {"Authorization": f"Bearer {admin_token}"}
                tech_h = {"Authorization": f"Bearer {tech_token}"}

                tpl_resp = client.post(
                    "/api/templates",
                    headers=admin_h,
                    json={
                        "name": "Rotate Office Wi-Fi PSK",
                        "description": "Rotate passphrase",
                        "resource_type": "wifi",
                        "payload_json": {
                            "name": "Office-WiFi",
                            "enabled": True,
                            "securityConfiguration": {
                                "type": "WPA2_WPA3_PERSONAL",
                                "passphrase": "NewRotatedWifiPass!2026",
                            },
                            "clientIsolationEnabled": True,
                        },
                    },
                )
                assert tpl_resp.status_code == 201
                tpl_id = tpl_resp.json()["id"]

                # Non-admin GET /api/templates must redact secrets in payload_json
                tech_tpls = client.get("/api/templates", headers=tech_h).json()
                assert tech_tpls[0]["payload_json"]["securityConfiguration"]["passphrase"] == "***REDACTED***"
                admin_tpls = client.get("/api/templates", headers=admin_h).json()
                assert admin_tpls[0]["payload_json"]["securityConfiguration"]["passphrase"] == "NewRotatedWifiPass!2026"

                prev_resp = client.post(
                    f"/api/templates/{tpl_id}/preview",
                    headers=admin_h,
                    json={"site_ids": [site_id]},
                )
                assert prev_resp.status_code == 201
                job_id = prev_resp.json()[0]["id"]

                # Apply via API (http_client=None -> triggers live_get, PUT with unredacted new PSK, and sync_connector)
                apply_resp = client.post(f"/api/changes/{job_id}/apply", headers=admin_h)
                assert apply_resp.status_code == 200
                assert apply_resp.json()["status"] == "applied"

                # GET /api/changes must redact secrets and NEVER expose encrypted_previous_state
                changes = client.get("/api/changes", headers=admin_h).json()
                job_json = changes[0]
                op_out = job_json["applied_ops_json"][0]
                assert "encrypted_previous_state" not in op_out
                assert op_out["payload"]["securityConfiguration"]["passphrase"] == "***REDACTED***"
                assert op_out["previous_state"]["securityConfiguration"]["passphrase"] == "***REDACTED***"
                serialized_resp = json.dumps(changes)
                assert "OriginalLiveWifiPass!99" not in serialized_resp
                assert "NewRotatedWifiPass!2026" not in serialized_resp

                # Rollback via API (even with post-rollback sync raising, job still finishes rolled_back and restores real passphrase!)
                rb_resp = client.post(f"/api/changes/{job_id}/rollback", headers=admin_h)
                assert rb_resp.status_code == 200
                assert rb_resp.json()["status"] == "rolled_back"

                put_calls = [(p, b) for m, p, b in live_calls if m == "PUT"]
                assert len(put_calls) == 2
                # Apply PUT sent the new passphrase
                assert put_calls[0][1]["securityConfiguration"]["passphrase"] == "NewRotatedWifiPass!2026"
                # Rollback PUT sent the REAL original passphrase decrypted from encrypted_previous_state
                assert put_calls[1][1]["securityConfiguration"]["passphrase"] == "OriginalLiveWifiPass!99"
                assert sync_actors == ["template:admin@msp.local", "rollback:admin@msp.local"]
        finally:
            test_engine.dispose()


def test_templates_and_changes_api_rbac_and_e2e():
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "api_slice_e.db"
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
                assert client.get("/api/templates").status_code == 401
                assert client.get("/api/changes").status_code == 401
                assert client.post("/api/templates", json={}).status_code == 401

                # Seed tech and viewer users
                with database.SessionLocal() as db:
                    db.add_all(
                        [
                            User(
                                email="tech@msp.local",
                                full_name="Tech User",
                                password_hash=hash_password("tech-pass-123"),
                                role="tech",
                                is_active=True,
                            ),
                            User(
                                email="viewer@msp.local",
                                full_name="Viewer User",
                                password_hash=hash_password("view-pass-123"),
                                role="viewer",
                                is_active=True,
                            ),
                        ]
                    )
                    db.commit()

                admin_token = client.post(
                    "/api/auth/login", json={"email": "admin@msp.local", "password": "test-pass-123"}
                ).json()["access_token"]
                tech_token = client.post(
                    "/api/auth/login", json={"email": "tech@msp.local", "password": "tech-pass-123"}
                ).json()["access_token"]
                viewer_token = client.post(
                    "/api/auth/login", json={"email": "viewer@msp.local", "password": "view-pass-123"}
                ).json()["access_token"]

                admin_h = {"Authorization": f"Bearer {admin_token}"}
                tech_h = {"Authorization": f"Bearer {tech_token}"}
                viewer_h = {"Authorization": f"Bearer {viewer_token}"}

                # Starter templates seeded on startup
                seeded = client.get("/api/templates", headers=viewer_h)
                assert seeded.status_code == 200
                assert len(seeded.json()) >= 2
                starter_id = seeded.json()[0]["id"]

                fleet = client.get("/api/fleet/summary", headers=admin_h).json()
                acme_id = next(s["id"] for s in fleet["sites"] if s["external_site_id"] == "demo-acme-main")

                # Admin creates a template, previews it
                create_resp = client.post(
                    "/api/templates",
                    headers=admin_h,
                    json={
                        "name": "API Test ACL Block",
                        "description": "Deny telnet",
                        "resource_type": "acl_rule",
                        "payload_json": {
                            "name": "Block Telnet",
                            "enabled": True,
                            "action": "block",
                            "source": "any",
                            "destination": "any",
                            "protocol": "tcp",
                            "index": 10,
                        },
                    },
                )
                assert create_resp.status_code == 201
                tpl_id = create_resp.json()["id"]

                # Update template
                upd_resp = client.put(
                    f"/api/templates/{tpl_id}",
                    headers=admin_h,
                    json={
                        "name": "API Test ACL Block v2",
                        "description": "Updated desc",
                        "resource_type": "acl_rule",
                        "payload_json": {
                            "name": "Block Telnet",
                            "enabled": True,
                            "action": "block",
                            "source": "any",
                            "destination": "any",
                            "protocol": "tcp",
                            "index": 11,
                        },
                    },
                )
                assert upd_resp.status_code == 200
                assert upd_resp.json()["name"] == "API Test ACL Block v2"

                # Preview as admin
                prev_resp = client.post(
                    f"/api/templates/{tpl_id}/preview",
                    headers=admin_h,
                    json={"site_ids": [acme_id]},
                )
                assert prev_resp.status_code == 201
                job_id = prev_resp.json()[0]["id"]
                assert prev_resp.json()[0]["site_name"] != ""
                assert prev_resp.json()[0]["client_name"] == "Acme Dental Group"

                # RBAC: tech and viewer MUST get 403 on create, update, delete, preview, apply, rollback
                for non_admin_h in (tech_h, viewer_h):
                    assert (
                        client.post(
                            "/api/templates",
                            headers=non_admin_h,
                            json={
                                "name": "Nope",
                                "description": "",
                                "resource_type": "network",
                                "payload_json": {"name": "X"},
                            },
                        ).status_code
                        == 403
                    )
                    assert (
                        client.put(
                            f"/api/templates/{tpl_id}",
                            headers=non_admin_h,
                            json={
                                "name": "Nope",
                                "description": "",
                                "resource_type": "acl_rule",
                                "payload_json": {"name": "X"},
                            },
                        ).status_code
                        == 403
                    )
                    assert client.delete(f"/api/templates/{tpl_id}", headers=non_admin_h).status_code == 403
                    assert (
                        client.post(
                            f"/api/templates/{starter_id}/preview",
                            headers=non_admin_h,
                            json={"site_ids": [acme_id]},
                        ).status_code
                        == 403
                    )
                    assert client.post(f"/api/changes/{job_id}/apply", headers=non_admin_h).status_code == 403
                    assert client.post(f"/api/changes/{job_id}/rollback", headers=non_admin_h).status_code == 403

                # Tech & viewer CAN read /api/changes
                assert client.get("/api/changes", headers=tech_h).status_code == 200
                assert client.get("/api/changes", headers=viewer_h).status_code == 200

                # Admin applies & rolls back
                apply_resp = client.post(f"/api/changes/{job_id}/apply", headers=admin_h)
                assert apply_resp.status_code == 200
                assert apply_resp.json()["status"] == "applied"

                rb_resp = client.post(f"/api/changes/{job_id}/rollback", headers=admin_h)
                assert rb_resp.status_code == 200
                assert rb_resp.json()["status"] == "rolled_back"

                # Deleting a template that has ChangeJobs must succeed cleanly
                assert client.delete(f"/api/templates/{tpl_id}", headers=admin_h).status_code == 204
                changes_after = client.get("/api/changes", headers=admin_h).json()
                assert any(c["id"] == job_id and c["template_id"] is None for c in changes_after)
        finally:
            test_engine.dispose()

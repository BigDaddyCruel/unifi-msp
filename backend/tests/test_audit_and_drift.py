import asyncio
from typing import Any

import httpx

from app.audit.drift import diff_snapshots
from app.audit.engine import evaluate_site
from app.audit.rules import RULE_CATALOG
from app.models import Waiver
from app.providers.demo import DemoFleetProvider
from app.providers.unifi_site_manager import UniFiSiteManagerProvider
from app.schemas import (
    NormalizedACLRule,
    NormalizedDNSPolicy,
    NormalizedDevice,
    NormalizedFirewallRule,
    NormalizedIspMetricPoint,
    NormalizedNetwork,
    NormalizedPendingDevice,
    NormalizedPort,
    NormalizedSiteSettings,
    NormalizedSiteSnapshot,
    NormalizedWAN,
    PolicySettings,
)


def test_demo_fleet_audit_scoring_and_waivers():
    snapshots = asyncio.run(DemoFleetProvider(sync_counter=0).fetch_snapshots())
    assert len(snapshots) == 4

    acme_main = snapshots[0]
    summit = snapshots[3]
    policy = PolicySettings()

    acme_res = evaluate_site(acme_main, policy)
    summit_res = evaluate_site(summit, policy)

    assert summit_res.score == 100
    assert summit_res.grade == "A"
    assert acme_res.score < 60
    assert acme_res.severity_counts["critical"] >= 1

    # Waiving FW-003 (high-risk WAN allow rule) should mark waived and improve score
    waiver = Waiver(
        site_id=1,
        rule_id="FW-003",
        resource_id="fw-acme-2",
        reason="Temporary migration window",
        created_by="admin@msp.local",
    )
    waived_res = evaluate_site(acme_main, policy, waivers=[waiver])
    assert waived_res.severity_counts["waived"] == 1
    assert waived_res.score >= acme_res.score


def test_config_drift_detection():
    snap_v0 = asyncio.run(DemoFleetProvider(sync_counter=0).fetch_snapshots())[0].model_dump()
    snap_v1 = asyncio.run(DemoFleetProvider(sync_counter=1).fetch_snapshots())[0].model_dump()

    changes = diff_snapshots(snap_v0, snap_v1)
    assert len(changes) >= 3
    sections = {c.section for c in changes}
    assert {"firewall_rules", "wlans", "settings"}.issubset(sections)


def test_site_manager_cloud_connector_normalization_and_rules():
    # 1. Device classification + radio + live txRetriesPct + Site Manager updateAvailable
    ap = UniFiSiteManagerProvider._normalize_integration_device(
        overview={
            "id": "ap-1",
            "name": "U6 Pro",
            "model": "U6 Pro",
            "macAddress": "74:ac:b9:aa:00:12",
            "ipAddress": "10.0.0.160",
            "state": "ONLINE",
            "supported": True,
            "firmwareVersion": "8.8.16",
            "firmwareUpdatable": False,
            "features": ["accessPoint"],
        },
        detail={
            "interfaces": {
                "radios": [
                    {"frequencyGHz": 2.4, "channel": 1, "channelWidthMHz": 20, "txPowerMode": "AUTO"},
                    {"frequencyGHz": 5, "channel": 104, "channelWidthMHz": 40, "txPowerMode": "AUTO"},
                ]
            }
        },
        stats={
            "interfaces": {
                "radios": [
                    {"frequencyGHz": 2.4, "txRetriesPct": 9.6},
                    {"frequencyGHz": 5, "txRetriesPct": 0.0},
                ]
            }
        },
        cloud_dev={"firmwareStatus": "updateAvailable", "updateAvailable": "8.9.1"},
    )
    assert ap.device_type == "ap"
    assert ap.radio_24_channel == 1
    assert ap.radio_5_channel == 104
    assert ap.tx_retry_pct == 9.6
    assert ap.firmware_upgradable is True
    assert ap.firmware_available_version == "8.9.1"

    assert UniFiSiteManagerProvider._classify_cloud_device({"model": "US 8 60W", "shortname": "US8P60"}) == "switch"
    assert UniFiSiteManagerProvider._classify_cloud_device({"model": "G3 Pro", "productLine": "protect"}) == "camera"

    # 2. Network detail with Zone & DHCP DNS override
    zones = {"z-dmz": "Dmz", "z-ext": "External", "z-int": "Internal"}
    net = UniFiSiteManagerProvider._normalize_integration_network(
        {
            "id": "net-1",
            "name": "Public VLAN",
            "vlanId": 30,
            "zoneId": "z-dmz",
            "isolationEnabled": False,
            "mdnsForwardingEnabled": True,
            "ipv4Configuration": {
                "hostIpAddress": "172.16.2.1",
                "prefixLength": 24,
                "dhcpConfiguration": {"dnsServerIpAddressesOverride": ["192.168.0.5"]},
            },
        },
        zones,
    )
    assert net.vlan_id == 30
    assert net.subnet == "172.16.2.1/24"
    assert net.firewall_zone == "Dmz"
    assert net.network_isolation is True
    assert net.dhcp_dns_servers == ["192.168.0.5"]

    # 3. WiFi broadcast
    wifi = UniFiSiteManagerProvider._normalize_integration_wifi(
        {
            "id": "w-1",
            "name": "Office-WiFi",
            "enabled": True,
            "securityConfiguration": {"type": "WPA2_WPA3_PERSONAL"},
            "clientIsolationEnabled": False,
            "bandSteeringEnabled": True,
        },
        {},
    )
    assert wifi.security == "wpa2-wpa3"
    assert wifi.band_steering == "prefer_5g"

    # 4. Firewall policy (USER_DEFINED External -> Internal RDP allow) + FW-006 IPS disabled
    fw = UniFiSiteManagerProvider._normalize_integration_firewall_policies(
        [
            {
                "id": "pol-1",
                "name": "Temp Vendor RDP",
                "enabled": True,
                "metadata": {"origin": "USER_DEFINED"},
                "action": {"type": "ALLOW"},
                "source": {"zoneId": "z-ext"},
                "destination": {"zoneId": "z-int", "portFilter": {"items": [{"value": 3389}]}},
            }
        ],
        zones,
    )
    assert len(fw) == 1
    assert fw[0].ruleset == "WAN_IN"
    assert fw[0].dst_port == "3389"

    snap = NormalizedSiteSnapshot(
        external_site_id="site-1",
        client_name="Sample Client",
        site_name="Main Office",
        devices=[ap],
        networks=[net],
        wlans=[wifi],
        firewall_rules=fw,
        settings=NormalizedSiteSettings(ips_mode="disabled", auto_backup_enabled=True),
    )
    res = evaluate_site(snap, PolicySettings())
    rule_ids = {f.raw.rule_id for f in res.findings}
    assert {"FW-003", "FW-006", "DEV-003"}.issubset(rule_ids)


def test_snapshot_backward_compatibility():
    legacy_payload = {
        "external_site_id": "legacy-site-1",
        "client_name": "Legacy Client",
        "site_name": "Main",
        "unknown_root_field": "ignored",
        "devices": [
            {
                "id": "d1",
                "name": "GW",
                "mac": "00:11:22:33:44:55",
                "model": "UDM-Pro",
                "device_type": "gateway",
                "extra_dev_field": 123,
            }
        ],
        "networks": [
            {
                "id": "n1",
                "name": "LAN",
                "purpose": "corporate",
                "subnet": "192.168.1.0/24",
                "dhcp_dns_servers": ["1.1.1.1"],
                "extra_net_field": True,
            }
        ],
        "wlans": [
            {
                "id": "w1",
                "name": "Corp",
                "extra_wlan_field": "x",
            }
        ],
        "firewall_rules": [
            {
                "id": "f1",
                "name": "Allow",
                "ruleset": "LAN_IN",
                "action": "accept",
                "extra_fw_field": "y",
            }
        ],
        "settings": {"ips_mode": "ips", "extra_setting": 42},
    }
    snap = NormalizedSiteSnapshot.model_validate(legacy_payload)
    assert snap.external_site_id == "legacy-site-1"
    assert snap.devices[0].ports == []
    assert snap.devices[0].cpu_pct is None
    assert snap.firewall_rules[0].origin == "USER_DEFINED"
    assert snap.firewall_rules[0].logging_enabled is None
    assert snap.firewall_rules[0].is_return_traffic is False
    assert snap.firewall_zones == []
    assert snap.acl_rules == []
    assert snap.dns_policies == []
    assert snap.wans == []
    assert snap.vpns == []
    assert snap.lags == []
    assert snap.pending_devices == []
    assert snap.clients == []
    assert snap.isp_metrics == []


def test_unifi_site_manager_new_normalizers():
    # Device with uplink, stats, cpu/mem/uptime, and ports
    sw = UniFiSiteManagerProvider._normalize_integration_device(
        overview={
            "id": "sw-1",
            "name": "Core Switch",
            "model": "USW-Pro-24-PoE",
            "macAddress": "74:ac:b9:00:00:02",
            "ipAddress": "10.0.0.2",
            "state": "ONLINE",
            "features": ["switching"],
        },
        detail={
            "uplink": {"deviceId": "gw-1"},
            "interfaces": {
                "ports": [
                    {
                        "idx": 1,
                        "state": "UP",
                        "connector": "RJ45",
                        "maxSpeedMbps": 1000,
                        "speedMbps": 100,
                        "poe": {"enabled": True, "state": "UP", "standard": "802.3at"},
                    },
                    {
                        "idx": 25,
                        "state": "UP",
                        "connector": "SFPPLUS",
                        "maxSpeedMbps": 10000,
                        "speedMbps": 10000,
                    },
                ]
            },
        },
        stats={
            "cpuUtilizationPct": 42.5,
            "memoryUtilizationPct": 61.0,
            "uptimeSec": 86400,
            "uplink": {"txRateBps": 1250000, "rxRateBps": 3400000},
        },
    )
    assert sw.uplink_device_id == "gw-1"
    assert sw.uplink_tx_bps == 1250000
    assert sw.uplink_rx_bps == 3400000
    assert sw.cpu_pct == 42.5
    assert sw.mem_pct == 61.0
    assert sw.uptime_sec == 86400
    assert len(sw.ports) == 2
    assert sw.ports[0].idx == 1
    assert sw.ports[0].speed_mbps == 100
    assert sw.ports[0].poe_enabled is True
    assert sw.ports[0].poe_standard == "802.3at"
    assert sw.ports[1].connector == "SFPPLUS"

    # Firewall policy new fields
    zones = {"z-ext": "External", "z-int": "Internal"}
    fw = UniFiSiteManagerProvider._normalize_integration_firewall_policies(
        [
            {
                "id": "p-ret",
                "name": "Return Traffic",
                "enabled": True,
                "index": 10,
                "loggingEnabled": False,
                "connectionStateFilter": ["ESTABLISHED", "RELATED"],
                "metadata": {"origin": "USER_DEFINED"},
                "action": {"type": "ALLOW"},
                "source": {"zoneId": "z-ext"},
                "destination": {"zoneId": "z-int"},
            },
            {
                "id": "p-allow",
                "name": "Web In",
                "enabled": True,
                "index": 20,
                "loggingEnabled": False,
                "metadata": {"origin": "USER_DEFINED"},
                "action": {"type": "ALLOW"},
                "source": {"zoneId": "z-ext"},
                "destination": {"zoneId": "z-int", "portFilter": {"items": [{"value": 443}]}},
            },
        ],
        zones,
    )
    assert fw[0].is_return_traffic is True
    assert fw[0].index == 10
    assert fw[0].src_zone == "External"
    assert fw[0].dst_zone == "Internal"
    assert fw[1].is_return_traffic is False
    assert fw[1].logging_enabled is False
    assert fw[1].origin == "USER_DEFINED"

    # Client normalizer
    c_wired = UniFiSiteManagerProvider._normalize_integration_client(
        {
            "id": "c-1",
            "name": "Reception-PC",
            "macAddress": "aa:bb:cc:dd:ee:01",
            "ipAddress": "10.0.10.50",
            "type": "WIRED",
            "uplinkDeviceId": "sw-1",
            "connectedAt": "2026-01-01T10:00:00Z",
            "access": {"type": "DEFAULT"},
        }
    )
    assert c_wired.client_type == "wired"
    assert c_wired.uplink_device_id == "sw-1"
    assert c_wired.access_type == "DEFAULT"

    c_wifi = UniFiSiteManagerProvider._normalize_integration_client(
        {
            "id": "c-2",
            "name": "Guest-Phone",
            "macAddress": "aa:bb:cc:dd:ee:02",
            "ipAddress": "10.0.20.99",
            "type": "WIRELESS",
            "uplinkDeviceId": "ap-1",
            "access": {"type": "GUEST"},
            "signalDbm": -58,
            "txRateMbps": 433.3,
        }
    )
    assert c_wifi.client_type == "wireless"
    assert c_wifi.signal_dbm == -58
    assert c_wifi.tx_rate_mbps == 433.3

    # ACL rule normalizer
    acl = UniFiSiteManagerProvider._normalize_acl_rule(
        {
            "id": "acl-1",
            "name": "Allow All",
            "enabled": True,
            "action": {"type": "ALLOW"},
            "sourceFilter": {"type": "ANY"},
            "destinationFilter": {"type": "ANY"},
            "protocolFilter": [],
            "index": 5,
        }
    )
    assert acl.action == "allow"
    assert acl.source == "any"
    assert acl.destination == "any"
    assert acl.protocol == "all"
    assert acl.index == 5

    # DNS policy normalizer
    dns_a = UniFiSiteManagerProvider._normalize_dns_policy(
        {
            "id": "dns-1",
            "name": "External Override",
            "enabled": True,
            "type": "A_RECORD",
            "domain": "erp.internal",
            "ipv4Address": "4.2.2.2",
            "ttlSeconds": 300,
        }
    )
    assert dns_a.record_type == "A"
    assert dns_a.domain == "erp.internal"
    assert dns_a.target == "4.2.2.2"
    assert dns_a.ttl == 300

    dns_fwd = UniFiSiteManagerProvider._normalize_dns_policy(
        {
            "id": "dns-2",
            "enabled": True,
            "type": "FORWARD_DOMAIN",
            "domain": "partner.org",
            "ipAddress": "8.8.8.8",
        }
    )
    assert dns_fwd.record_type == "FORWARD_DOMAIN"
    assert dns_fwd.target == "8.8.8.8"

    # ISP metrics normalizer (including >48 truncation)
    periods = [
        {
            "metricTime": f"2026-01-01T{i // 12:02d}:{(i % 12) * 5:02d}:00Z",
            "data": {
                "wan": {
                    "avgLatency": 10.0 + i,
                    "maxLatency": 20.0 + i,
                    "packetLoss": 0.5,
                    "downtime": 0,
                    "uptime": 100.0,
                    "download_kbps": 500000,
                    "upload_kbps": 100000,
                    "ispName": "Comcast",
                    "ispAsn": "7922",
                }
            },
        }
        for i in range(60)
    ]
    isp_points = UniFiSiteManagerProvider._normalize_isp_metrics(
        [
            {"hostId": "host-other", "periods": periods[:2]},
            {"hostId": "host-1", "periods": periods},
        ],
        host_id="host-1",
    )
    assert len(isp_points) == 48
    assert isp_points[-1].avg_latency_ms == 69.0
    assert isp_points[-1].isp_name == "Comcast"

    # WAN normalizer merged with latest ISP
    wan = UniFiSiteManagerProvider._normalize_wan(
        {"id": "wan-1", "name": "WAN1", "enabled": True, "ipAddress": "198.51.100.10"},
        isp_points[-1],
    )
    assert wan.ip == "198.51.100.10"
    assert wan.avg_latency_ms == 69.0
    assert wan.isp_asn == "7922"

    # VPN normalizer
    vpn = UniFiSiteManagerProvider._normalize_vpn(
        {"id": "vpn-1", "name": "Branch Tunnel", "enabled": True, "remoteSubnet": "10.99.0.0/24", "status": "UP"},
        "site_to_site",
    )
    assert vpn.vpn_type == "site_to_site"
    assert vpn.remote_subnet == "10.99.0.0/24"
    assert vpn.status == "up"

    # LAG normalizer
    lag = UniFiSiteManagerProvider._normalize_lag(
        {"id": "lag-1", "name": "Uplink Trunk", "deviceId": "sw-1", "portIndices": [25, 26], "mode": "LACP"}
    )
    assert lag.port_indices == [25, 26]
    assert lag.mode == "lacp"

    # Pending device normalizer
    pdev = UniFiSiteManagerProvider._normalize_pending_device(
        {"id": "pd-1", "macAddress": "74:ac:b9:ff:00:01", "model": "U6-Lite", "ipAddress": "10.0.10.220", "firmwareVersion": "6.6.77"}
    )
    assert pdev.model == "U6-Lite"
    assert pdev.ip == "10.0.10.220"


def test_unifi_site_manager_429_retry_and_endpoint_403_handling(monkeypatch):
    sleep_calls: list[float] = []

    async def fake_sleep(delay: float, result: Any = None) -> Any:
        sleep_calls.append(delay)
        return result

    monkeypatch.setattr(asyncio, "sleep", fake_sleep)

    attempts = {"count": 0}

    def retry_handler(request: httpx.Request) -> httpx.Response:
        attempts["count"] += 1
        if attempts["count"] == 1:
            return httpx.Response(429, headers={"Retry-After": "1.5"})
        if attempts["count"] == 2:
            return httpx.Response(429, headers={"Retry-After": "60"})  # Should cap at 5.0
        if attempts["count"] == 3:
            return httpx.Response(429)  # Should fall back to 0.5 * 2**2 = 2.0
        return httpx.Response(200, json={"ok": True})

    def fallback_retry_handler(request: httpx.Request) -> httpx.Response:
        attempts["count"] += 1
        if attempts["count"] <= 3:
            return httpx.Response(429)
        return httpx.Response(200, json={"ok": True})

    async def run_retry_test():
        sem = asyncio.Semaphore(4)
        async with httpx.AsyncClient(transport=httpx.MockTransport(retry_handler)) as client:
            resp = await UniFiSiteManagerProvider._request_with_retry(
                client, "GET", "https://api.ui.com/test", sem, max_retries=3
            )
            assert resp.status_code == 200
            assert attempts["count"] == 4
            assert sleep_calls == [1.5, 5.0, 2.0]

        sleep_calls.clear()
        attempts["count"] = 0
        async with httpx.AsyncClient(transport=httpx.MockTransport(fallback_retry_handler)) as client:
            resp = await UniFiSiteManagerProvider._request_with_retry(
                client, "GET", "https://api.ui.com/test", sem, max_retries=3
            )
            assert resp.status_code == 200
            assert attempts["count"] == 4
            assert sleep_calls == [0.5, 1.0, 2.0]

    asyncio.run(run_retry_test())

    # Full fetch_snapshots with graceful 403/404 on optional v11 endpoints and populated ISP metrics
    def api_handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/v1/hosts":
            return httpx.Response(200, json={"data": [{"id": "h1", "reportedState": {"name": "Test Client"}}]})
        if path == "/v1/sites":
            return httpx.Response(200, json={"data": [{"siteId": "s1", "hostId": "h1", "meta": {"name": "default", "desc": "Default"}}]})
        if path == "/v1/devices":
            return httpx.Response(200, json={"data": [{"hostId": "h1", "devices": []}]})
        if path == "/ea/isp-metrics/5m":
            return httpx.Response(
                200,
                json={
                    "data": [
                        {
                            "hostId": "h1",
                            "periods": [
                                {
                                    "metricTime": "2026-01-01T12:00:00Z",
                                    "data": {"wan": {"avgLatency": 11.2, "packetLoss": 0.0, "ispName": "FiberCo"}},
                                }
                            ],
                        }
                    ]
                },
            )
        if path.endswith("/proxy/network/integration/v1/sites"):
            return httpx.Response(200, json={"data": [{"id": "ns1", "internalReference": "default"}]})
        if path.endswith("/devices"):
            return httpx.Response(200, json={"data": []})
        if path.endswith("/networks"):
            return httpx.Response(200, json={"data": []})
        if path.endswith("/wifi/broadcasts"):
            return httpx.Response(200, json={"data": []})
        if path.endswith("/firewall/zones"):
            return httpx.Response(200, json={"data": [{"id": "z1", "name": "Internal", "networkIds": []}]})
        if path.endswith("/firewall/policies"):
            return httpx.Response(200, json={"data": []})
        if path.endswith("/wans"):
            return httpx.Response(200, json={"data": [{"id": "wan1", "name": "WAN1", "ipAddress": "198.51.100.2"}]})
        if path.endswith("/pending-devices"):
            return httpx.Response(200, json={"data": [{"id": "pd1", "model": "U6-Pro", "macAddress": "aa:bb:cc:00:00:01"}]})
        if path.endswith(("/acl-rules", "/dns/policies", "/vpn/servers", "/vpn/site-to-site-tunnels", "/switching/lags", "/clients")):
            return httpx.Response(403, json={"error": "forbidden"})
        return httpx.Response(404)

    real_async_client = httpx.AsyncClient

    def patched_async_client(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        kwargs["transport"] = httpx.MockTransport(api_handler)
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", patched_async_client)

    provider = UniFiSiteManagerProvider(credentials={"api_key": "secret-key"})
    snaps = asyncio.run(provider.fetch_snapshots())
    assert len(snaps) == 1
    assert len(snaps[0].firewall_zones) == 1
    assert len(snaps[0].pending_devices) == 1
    assert len(snaps[0].wans) == 1
    assert snaps[0].wans[0].avg_latency_ms == 11.2
    assert len(snaps[0].isp_metrics) == 1
    assert snaps[0].acl_rules == []
    assert snaps[0].clients == []


def test_rule_catalog_count_and_all_new_rules():
    assert len(RULE_CATALOG) >= 37
    catalog_ids = {item["rule_id"] for item in RULE_CATALOG}
    expected_new = {
        "FW-007",
        "FW-008",
        "FW-009",
        "FW-010",
        "NET-005",
        "NET-006",
        "NET-007",
        "NET-008",
        "NET-009",
        "NET-010",
        "NET-011",
        "DEV-006",
        "DEV-007",
        "DEV-008",
        "DEV-009",
        "WIFI-009",
    }
    assert expected_new.issubset(catalog_ids)

    policy = PolicySettings()

    # FW-007 (shadowed) & FW-008 (conflicting) & FW-009 (unlogged WAN allow) & FW-010 (stale disabled)
    fw_snap = NormalizedSiteSnapshot(
        external_site_id="s-fw",
        client_name="C",
        site_name="S",
        firewall_rules=[
            NormalizedFirewallRule(
                id="ret",
                name="Return",
                enabled=True,
                ruleset="WAN_IN",
                src_zone="External",
                dst_zone="Internal",
                action="accept",
                source="any",
                destination="any",
                dst_port="any",
                protocol="all",
                index=1,
                is_return_traffic=True,
            ),
            NormalizedFirewallRule(
                id="wan-allow",
                name="Unlogged WAN HTTPS",
                enabled=True,
                ruleset="WAN_IN",
                src_zone="External",
                dst_zone="Internal",
                action="accept",
                source="any",
                destination="any",
                dst_port="443",
                protocol="tcp",
                index=2,
                origin="USER_DEFINED",
                logging_enabled=False,
            ),
            NormalizedFirewallRule(
                id="shadow-master",
                name="Allow All Internal->External",
                enabled=True,
                ruleset="ZONE:Internal->External",
                src_zone="Internal",
                dst_zone="External",
                action="accept",
                source="any",
                destination="any",
                dst_port="any",
                protocol="all",
                index=10,
                origin="USER_DEFINED",
            ),
            NormalizedFirewallRule(
                id="shadowed-conflict",
                name="Block All Internal->External",
                enabled=True,
                ruleset="ZONE:Internal->External",
                src_zone="Internal",
                dst_zone="External",
                action="drop",
                source="any",
                destination="any",
                dst_port="any",
                protocol="all",
                index=20,
                origin="USER_DEFINED",
            ),
            NormalizedFirewallRule(
                id="stale-disabled",
                name="Old Rule",
                enabled=False,
                ruleset="LAN_IN",
                action="drop",
                origin="USER_DEFINED",
            ),
        ],
    )
    fw_ids = {f.raw.rule_id for f in evaluate_site(fw_snap, policy).findings}
    assert {"FW-007", "FW-008", "FW-009", "FW-010"}.issubset(fw_ids)
    # Return rule at index 1 must NOT shadow wan-allow at index 2
    fw007_res = [f.raw.resource_id for f in evaluate_site(fw_snap, policy).findings if f.raw.rule_id == "FW-007"]
    assert fw007_res == ["shadowed-conflict"]

    # NET-005..NET-011
    net_snap = NormalizedSiteSnapshot(
        external_site_id="s-net",
        client_name="C",
        site_name="S",
        networks=[
            NormalizedNetwork(
                id="corp-1",
                name="Corp",
                purpose="corporate",
                vlan_id=10,
                subnet="10.50.0.0/16",
                firewall_zone="Internal",
                dhcp_dns_servers=[],  # NET-007
            ),
            NormalizedNetwork(
                id="guest-1",
                name="Guest",
                purpose="guest",
                vlan_id=20,
                subnet="10.50.20.0/24",  # NET-008 overlaps 10.50.0.0/16
                firewall_zone="Internal",  # NET-010
                client_isolation=True,
                network_isolation=True,
                dhcp_dns_servers=["1.1.1.1"],
            ),
        ],
        firewall_rules=[
            NormalizedFirewallRule(
                id="leak-1",
                name="Hotspot to Internal Any",
                enabled=True,
                ruleset="ZONE:Hotspot->Internal",
                src_zone="Hotspot",
                dst_zone="Internal",
                action="accept",
                dst_port="any",
                origin="USER_DEFINED",
            )  # triggers NET-009 and (because user rules exist without port 53/853 block) NET-005
        ],
        acl_rules=[
            NormalizedACLRule(id="acl-open", name="Open ACL", enabled=True, action="allow", source="any", destination="any", protocol="all")
        ],
        dns_policies=[
            NormalizedDNSPolicy(id="dp-bad", name="Rogue DNS", enabled=True, record_type="FORWARD_DOMAIN", domain="corp.local", target="4.2.2.2"),
            NormalizedDNSPolicy(id="dp-priv", name="Local AD", enabled=True, record_type="A", domain="ad.local", target="10.50.0.5"),
            NormalizedDNSPolicy(id="dp-ok", name="Approved", enabled=True, record_type="A", domain="ok.local", target="1.1.1.1"),
        ],
    )
    net_findings = evaluate_site(net_snap, policy).findings
    net_ids = {f.raw.rule_id for f in net_findings}
    assert {"NET-005", "NET-006", "NET-007", "NET-008", "NET-009", "NET-010", "NET-011"}.issubset(net_ids)
    # NET-006 should only flag dp-bad, not dp-priv or dp-ok
    assert [f.raw.resource_id for f in net_findings if f.raw.rule_id == "NET-006"] == ["dp-bad"]

    # Adding explicit DNS drop clears NET-005
    net_snap.firewall_rules.append(
        NormalizedFirewallRule(
            id="dns-blk",
            name="Block DNS Bypass",
            enabled=True,
            ruleset="ZONE:Hotspot->External",
            src_zone="Hotspot",
            dst_zone="External",
            action="drop",
            dst_port="53,853",
            origin="USER_DEFINED",
        )
    )
    net_ids_after = {f.raw.rule_id for f in evaluate_site(net_snap, policy).findings}
    assert "NET-005" not in net_ids_after

    # DEV-006..DEV-009 & WIFI-009
    dev_snap = NormalizedSiteSnapshot(
        external_site_id="s-dev",
        client_name="C",
        site_name="S",
        devices=[
            NormalizedDevice(
                id="sw-hot",
                name="Hot Switch",
                mac="00:11:22:33:44:01",
                model="USW-24",
                device_type="switch",
                status="online",
                stp_enabled=True,
                cpu_pct=88.0,  # DEV-007
                ports=[
                    NormalizedPort(idx=1, state="UP", max_speed_mbps=1000, speed_mbps=100),  # DEV-008
                    NormalizedPort(idx=2, state="DOWN", max_speed_mbps=1000, speed_mbps=0),
                ],
            ),
            NormalizedDevice(
                id="ap-1",
                name="AP-1",
                mac="00:11:22:33:44:02",
                model="U6-Pro",
                device_type="ap",
                status="online",
                radio_24_channel=1,
                radio_24_width=20,
                radio_24_tx_power_mode="high",  # WIFI-009
                radio_5_channel=36,
            ),
            NormalizedDevice(
                id="ap-2",
                name="AP-2",
                mac="00:11:22:33:44:03",
                model="U6-Pro",
                device_type="ap",
                status="online",
                radio_24_channel=11,
                radio_24_width=20,
                radio_24_tx_power_mode="auto",  # WIFI-009
                radio_5_channel=149,
            ),
        ],
        pending_devices=[NormalizedPendingDevice(id="pd-1", model="U6-Mesh", mac="00:11:22:33:44:99")],
        wans=[NormalizedWAN(id="wan-1", name="WAN1", enabled=True, packet_loss_pct=2.5, avg_latency_ms=45.0)],
    )
    dev_ids = {f.raw.rule_id for f in evaluate_site(dev_snap, policy).findings}
    assert {"DEV-006", "DEV-007", "DEV-008", "DEV-009", "WIFI-009"}.issubset(dev_ids)

    # DEV-008 should NOT falsely flag a 100 Mbps active PoE switch port explained by an attached Protect camera
    cam_snap = NormalizedSiteSnapshot(
        external_site_id="s-cam",
        client_name="C",
        site_name="S",
        devices=[
            NormalizedDevice(
                id="sw-poe",
                name="US-8-60W",
                mac="00:11:22:33:44:10",
                model="US 8 60W",
                device_type="switch",
                status="online",
                ports=[
                    NormalizedPort(
                        idx=6,
                        state="UP",
                        connector="RJ45",
                        max_speed_mbps=1000,
                        speed_mbps=100,
                        poe_enabled=True,
                        poe_state="UP",
                        poe_standard="802.3af",
                    ),
                ],
            ),
            NormalizedDevice(
                id="cam-g3",
                name="G3 Pro",
                mac="74:83:c2:2f:da:bc",
                model="G3 Pro",
                device_type="camera",
                status="online",
                uplink_device_id="sw-poe",
            ),
        ],
    )
    cam_rule_ids = {f.raw.rule_id for f in evaluate_site(cam_snap, policy).findings}
    assert "DEV-008" not in cam_rule_ids


def test_demo_fleet_enriched_fields():
    snaps = asyncio.run(DemoFleetProvider(sync_counter=0).fetch_snapshots())
    acme_main = snaps[0]
    summit = snaps[3]

    assert len(acme_main.firewall_zones) >= 2
    assert len(acme_main.wans) >= 1
    assert len(acme_main.isp_metrics) >= 1
    assert len(acme_main.clients) >= 2
    assert len(acme_main.pending_devices) >= 1
    assert len(acme_main.acl_rules) >= 1
    assert len(acme_main.dns_policies) >= 1
    assert any(len(d.ports) > 0 for d in acme_main.devices)
    assert any(d.uplink_device_id for d in acme_main.devices)

    assert len(summit.firewall_zones) >= 2
    assert len(summit.wans) >= 1
    assert len(summit.clients) >= 1
    assert any(len(d.ports) > 0 for d in summit.devices)
    assert any(d.uplink_device_id for d in summit.devices)
    assert any("53" in r.dst_port and r.action == "drop" for r in summit.firewall_rules)


def test_unifi_site_manager_list_fields_pagination_and_fast_test(monkeypatch):
    # Regression: UniFi Integration API v1 returns "interfaces": ["ports", "radios"] on list endpoints.
    # If detail fetch fails or omits interfaces (e.g. offline device), normalization must not raise
    # "'list' object has no attribute 'get'".
    offline_dev = UniFiSiteManagerProvider._normalize_integration_device(
        overview={
            "id": "dev-offline-1",
            "name": "Branch Switch",
            "model": "USW-24-PoE",
            "macAddress": "74:ac:b9:11:22:33",
            "state": "OFFLINE",
            "features": ["switching"],
            "interfaces": ["ports"],
        },
        detail={},
        stats={"interfaces": ["ports"], "uplink": []},
    )
    assert offline_dev.status == "offline"
    assert offline_dev.device_type == "switch"
    assert offline_dev.ports == []

    # Regression: Firewall policy with null protocolFilter or list trafficFilter / string action
    fw_rules = UniFiSiteManagerProvider._normalize_integration_firewall_policies(
        [
            {
                "id": "p-odd",
                "name": "Odd Policy",
                "metadata": {"origin": "USER_DEFINED"},
                "action": "ALLOW",
                "source": {"zoneId": "z1", "trafficFilter": []},
                "destination": {"zoneId": "z2", "portFilter": [], "trafficFilter": None},
                "ipProtocolScope": {"protocolFilter": None},
            }
        ],
        {"z1": "Internal", "z2": "External"},
    )
    assert len(fw_rules) == 1
    assert fw_rules[0].action == "accept"
    assert fw_rules[0].protocol == "all"

    # Regression: ISP metrics where period.data.wan is a list of WAN entries
    isp_pts = UniFiSiteManagerProvider._normalize_isp_metrics(
        [
            {
                "hostId": "h1",
                "periods": [
                    {
                        "metricTime": "2026-02-01T00:00:00Z",
                        "data": {"wan": [{"avgLatency": 15.5, "packetLoss": 0.1, "ispName": "Comcast"}]},
                    }
                ],
            }
        ],
        host_id="h1",
    )
    assert len(isp_pts) == 1
    assert isp_pts[0].avg_latency_ms == 15.5

    # Regression: nextToken cursor pagination + per-console proxy fallback + lightweight test_connection()
    seen_paths: list[str] = []

    def api_handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        token = request.url.params.get("nextToken")
        seen_paths.append(path)

        if path == "/v1/hosts":
            return httpx.Response(
                200,
                json={
                    "data": [
                        {"id": "h1", "reportedState": {"name": "Client One"}},
                        {"id": "h2", "reportedState": {"name": "Client Two"}},
                    ]
                },
            )
        if path == "/v1/sites":
            if not token:
                return httpx.Response(
                    200,
                    json={
                        "data": [{"siteId": "s1", "hostId": "h1", "meta": {"name": "default", "desc": "Default"}}],
                        "nextToken": "page-2",
                    },
                )
            return httpx.Response(
                200,
                json={"data": [{"siteId": "s2", "hostId": "h2", "meta": {"name": "default", "desc": "Default"}}]},
            )
        if path == "/v1/devices":
            return httpx.Response(
                200,
                json={
                    "data": [
                        {"hostId": "h1", "devices": [{"id": "d1", "name": "AP-1", "mac": "aa:bb:cc:00:00:01", "model": "U6 Pro"}]},
                        {"hostId": "h2", "devices": [{"id": "d2", "name": "GW-2", "mac": "aa:bb:cc:00:00:02", "model": "UDM Pro"}]},
                    ]
                },
            )
        if path == "/ea/isp-metrics/5m":
            return httpx.Response(200, json=[])
        # Console h1 succeeds, returning a device overview with list `interfaces` and 404 detail
        if path == "/v1/connector/consoles/h1/proxy/network/integration/v1/sites":
            return httpx.Response(200, json=[{"id": "ns1", "internalReference": "default"}])
        if path == "/v1/connector/consoles/h1/proxy/network/integration/v1/sites/ns1/devices":
            return httpx.Response(
                200,
                json={
                    "data": [
                        {
                            "id": "d1",
                            "name": "AP-1",
                            "model": "U6 Pro",
                            "macAddress": "aa:bb:cc:00:00:01",
                            "state": "OFFLINE",
                            "interfaces": ["ports", "radios"],
                        }
                    ]
                },
            )
        if path.startswith("/v1/connector/consoles/h1/proxy/network/integration/v1/"):
            return httpx.Response(404)
        # Console h2 fails with 502 on Cloud Connector proxy -> must fall back to cloud devices cleanly
        if path.startswith("/v1/connector/consoles/h2/"):
            return httpx.Response(502, json={"error": "bad gateway"})
        return httpx.Response(404)

    real_async_client = httpx.AsyncClient

    def patched_async_client(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        kwargs["transport"] = httpx.MockTransport(api_handler)
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", patched_async_client)

    provider = UniFiSiteManagerProvider(credentials={"api_key": "work-key"})

    # 1. test_connection() must discover both paginated sites without hitting console proxies
    seen_paths.clear()
    test_res = asyncio.run(provider.test_connection())
    assert test_res == {"sites_discovered": 2, "devices_discovered": 2}
    assert not any("/v1/connector/consoles/" in p for p in seen_paths)

    # 2. fetch_snapshots() must succeed for both consoles (h1 offline list interfaces + h2 502 fallback)
    progress_events: list[dict[str, Any]] = []
    snaps = asyncio.run(provider.fetch_snapshots(on_progress=progress_events.append))
    assert len(snaps) == 2
    by_site = {s.external_site_id: s for s in snaps}
    assert by_site["s1"].devices[0].name == "AP-1"
    assert by_site["s2"].devices[0].name == "GW-2"
    assert any(ev.get("stage") == "fetching_consoles" and ev.get("consoles_done") == 2 for ev in progress_events)


def test_unifi_site_manager_skips_offline_consoles_and_non_protect_probes(monkeypatch):
    requested_paths: list[str] = []

    def api_handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        requested_paths.append(path)
        if path == "/v1/hosts":
            return httpx.Response(
                200,
                json={
                    "data": [
                        {
                            "id": "h-online-net-only",
                            "reportedState": {
                                "name": "Online Branch",
                                "state": "connected",
                                "controllers": [{"name": "network", "state": "active"}],
                            },
                        },
                        {
                            "id": "h-offline",
                            "reportedState": {
                                "name": "Offline Branch",
                                "state": "disconnected",
                                "controllers": [{"name": "network", "state": "inactive"}],
                            },
                        },
                    ]
                },
            )
        if path == "/v1/sites":
            return httpx.Response(
                200,
                json={
                    "data": [
                        {"siteId": "s-on", "hostId": "h-online-net-only", "meta": {"name": "default", "desc": "Default"}},
                        {"siteId": "s-off", "hostId": "h-offline", "meta": {"name": "default", "desc": "Default"}},
                    ]
                },
            )
        if path == "/v1/devices":
            return httpx.Response(
                200,
                json={
                    "data": [
                        {"hostId": "h-online-net-only", "devices": []},
                        {"hostId": "h-offline", "devices": [{"id": "gw-off", "name": "Offline UDM", "mac": "aa:bb:cc:11:22:33", "model": "UDM Pro", "status": "offline"}]},
                    ]
                },
            )
        if path == "/ea/isp-metrics/5m":
            return httpx.Response(200, json={"data": []})
        if path == "/v1/connector/consoles/h-online-net-only/proxy/network/integration/v1/sites":
            return httpx.Response(200, json={"data": [{"id": "ns-on", "internalReference": "default"}]})
        if path == "/v1/connector/consoles/h-online-net-only/proxy/network/integration/v1/sites/ns-on/devices":
            return httpx.Response(
                200,
                json={
                    "data": [
                        {
                            "id": "dev-off",
                            "name": "Offline AP",
                            "model": "U6-Lite",
                            "macAddress": "aa:bb:cc:44:55:66",
                            "state": "OFFLINE",
                            "interfaces": ["ports", "radios"],
                        }
                    ]
                },
            )
        return httpx.Response(404)

    real_async_client = httpx.AsyncClient

    def patched_async_client(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        kwargs["transport"] = httpx.MockTransport(api_handler)
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", patched_async_client)

    provider = UniFiSiteManagerProvider(credentials={"api_key": "work-key"})
    snaps = asyncio.run(provider.fetch_snapshots())
    assert len(snaps) == 2

    # Offline console must skip proxy calls completely
    assert not any("/consoles/h-offline/" in p for p in requested_paths)
    # Online console without Protect controller or Protect cloud devices must skip Protect proxy calls
    assert not any("/proxy/protect/" in p for p in requested_paths)
    # Offline device must skip /statistics/latest
    assert not any(p.endswith("/devices/dev-off/statistics/latest") for p in requested_paths)


def test_unifi_multisite_fallback_no_duplication_and_isp_pagination(monkeypatch):
    def api_handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        token = request.url.params.get("nextToken")
        if path == "/v1/hosts":
            return httpx.Response(
                200,
                json={"data": [{"id": "h-shared", "reportedState": {"name": "MSP Cloud Console", "state": "disconnected"}}]},
            )
        if path == "/v1/sites":
            return httpx.Response(
                200,
                json={
                    "data": [
                        {"siteId": "s-default", "hostId": "h-shared", "meta": {"name": "default", "desc": "Default"}},
                        {"siteId": "s-branch-a", "hostId": "h-shared", "meta": {"name": "branch-a", "desc": "Branch A"}},
                        {"siteId": "s-branch-b", "hostId": "h-shared", "meta": {"name": "branch-b", "desc": "Branch B"}},
                    ]
                },
            )
        if path == "/v1/devices":
            return httpx.Response(
                200,
                json={
                    "data": [
                        {
                            "hostId": "h-shared",
                            "devices": [
                                {"id": "d1", "name": "Core Switch", "mac": "aa:bb:cc:00:11:22", "model": "USW-Pro-24"},
                                {"id": "d2", "name": "Lobby AP", "mac": "aa:bb:cc:00:11:23", "model": "U6 Pro"},
                            ],
                        }
                    ]
                },
            )
        if path == "/ea/isp-metrics/5m":
            if not token:
                return httpx.Response(
                    200,
                    json={
                        "data": [{"hostId": "h-other", "periods": []}],
                        "nextToken": "isp-p2",
                    },
                )
            return httpx.Response(
                200,
                json={
                    "data": [
                        {
                            "hostId": "h-shared",
                            "periods": [
                                {"metricTime": "2026-03-01T00:00:00Z", "data": {"wan": {"avgLatency": 14.2, "packetLoss": 0.0}}}
                            ],
                        }
                    ]
                },
            )
        return httpx.Response(404)

    real_async_client = httpx.AsyncClient

    def patched_async_client(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        kwargs["transport"] = httpx.MockTransport(api_handler)
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", patched_async_client)

    provider = UniFiSiteManagerProvider(credentials={"api_key": "work-key"})

    # 1. Full fetch: shared host cloud devices must only attach once (to 'default'), not 3x
    snaps = asyncio.run(provider.fetch_snapshots())
    assert len(snaps) == 3
    by_site = {s.external_site_id: s for s in snaps}
    assert len(by_site["s-default"].devices) == 2
    assert len(by_site["s-branch-a"].devices) == 0
    assert len(by_site["s-branch-b"].devices) == 0
    # ISP metrics from page 2 must be ingested
    assert len(by_site["s-default"].isp_metrics) == 1
    assert by_site["s-default"].isp_metrics[0].avg_latency_ms == 14.2

    # 2. Targeted fetch: only returns requested external_site_ids
    targeted = asyncio.run(provider.fetch_snapshots(target_external_site_ids={"s-branch-a"}))
    assert [s.external_site_id for s in targeted] == ["s-branch-a"]

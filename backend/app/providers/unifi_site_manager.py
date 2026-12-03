from __future__ import annotations

import asyncio
import re
from typing import Any

import httpx

from ..schemas import (
    NormalizedACLRule,
    NormalizedClient,
    NormalizedDNSPolicy,
    NormalizedDevice,
    NormalizedFirewallRule,
    NormalizedFirewallZone,
    NormalizedIspMetricPoint,
    NormalizedLAG,
    NormalizedNetwork,
    NormalizedPendingDevice,
    NormalizedPort,
    NormalizedProtectCamera,
    NormalizedProtectNVR,
    NormalizedSiteSettings,
    NormalizedSiteSnapshot,
    NormalizedVPN,
    NormalizedWAN,
    NormalizedWLAN,
)
from .base import BaseProvider


def _norm_mac(value: str | None) -> str:
    if not value:
        return ""
    return re.sub(r"[^0-9a-f]", "", value.lower())


def _extract_traffic_endpoint(value: Any) -> str:
    """Normalize UniFi ACL/policy source/destination filter objects or strings."""
    if value is None:
        return "any"
    if isinstance(value, str):
        return value.strip().lower() or "any"
    if isinstance(value, dict):
        filter_type = str(value.get("type") or "").strip()
        if not filter_type or filter_type.upper() == "ANY":
            return "any"
        for key in ("networkId", "ipAddress", "subnet", "value"):
            if value.get(key):
                return str(value[key])
        for list_key in ("networkIds", "ipAddresses", "values"):
            items = value.get(list_key)
            if isinstance(items, list) and items:
                return ",".join(str(x) for x in items)
        return filter_type.lower()
    return str(value).lower()


def _extract_protocol(value: Any) -> str:
    """Normalize ACL protocol specifications to lowercase strings or 'all'."""
    if value is None or value == "" or value == []:
        return "all"
    if isinstance(value, list):
        items = [str(x).strip().lower() for x in value if x]
        if not items or "all" in items or "any" in items:
            return "all"
        return ",".join(items)
    if isinstance(value, dict):
        proto = str(value.get("type") or value.get("name") or "all").strip().lower()
        return "all" if proto in {"", "any", "all"} else proto
    proto_str = str(value).strip().lower()
    return "all" if proto_str in {"", "any", "all"} else proto_str


class UniFiSiteManagerProvider(BaseProvider):
    """Official read-only UniFi Site Manager + Cloud Connector Network Integration API client.

    Uses `https://api.ui.com` with a single `X-API-KEY`:
    - Site Manager v1 (`/v1/hosts`, `/v1/sites`, `/v1/devices`, `/ea/isp-metrics/5m`) for fleet
      discovery, console OS updates, cloud backup status, IPS mode, ISP telemetry, and Protect devices.
    - Site Manager Cloud Connector Proxy
      (`/v1/connector/consoles/{consoleId}/proxy/network/integration/v1/...`)
      for full Network v11+ auditing (Devices, Radios/RF, Live TX Retries, Ports/PoE,
      Networks/VLANs, DHCP DNS, Wi-Fi Broadcasts, Firewall Zones & Policies, ACLs, DNS Policies,
      WANs, VPNs, LAGs, Clients, and Pending Devices).
    Requires UniFi OS 5.0.3+.
    """

    def __init__(
        self,
        base_url: str = "https://api.ui.com",
        credentials: dict[str, Any] | None = None,
        verify_tls: bool = True,
        timeout_seconds: float = 25.0,
    ) -> None:
        self.base_url = (base_url or "https://api.ui.com").rstrip("/")
        self.credentials = credentials or {}
        self.verify_tls = verify_tls
        self.timeout = timeout_seconds

    @staticmethod
    async def _request_with_retry(
        client: httpx.AsyncClient,
        method: str,
        url: str,
        sem: asyncio.Semaphore | None = None,
        max_retries: int = 3,
    ) -> httpx.Response:
        """Execute an HTTP request under a concurrency semaphore with 429 Retry-After backoff."""
        for attempt in range(max_retries + 1):
            if sem is not None:
                async with sem:
                    resp = await client.request(method, url)
            else:
                resp = await client.request(method, url)

            if resp.status_code != 429 or attempt >= max_retries:
                return resp

            retry_after = resp.headers.get("Retry-After")
            fallback = min(0.5 * (2**attempt), 5.0)
            if retry_after is not None:
                try:
                    delay = min(float(retry_after), 5.0)
                except ValueError:
                    delay = fallback
            else:
                delay = fallback
            await asyncio.sleep(max(0.0, delay))

        return resp  # pragma: no cover

    async def _get_paginated(
        self,
        client: httpx.AsyncClient,
        url: str,
        limit: int = 200,
        sem: asyncio.Semaphore | None = None,
    ) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        offset = 0
        while True:
            sep = "&" if "?" in url else "?"
            resp = await self._request_with_retry(
                client, "GET", f"{url}{sep}limit={limit}&offset={offset}", sem
            )
            if resp.status_code in (404, 400, 501, 403):
                return items
            resp.raise_for_status()
            body = resp.json()
            page = body.get("data", []) if isinstance(body, dict) else (body if isinstance(body, list) else [])
            items.extend(page)
            total = body.get("totalCount") if isinstance(body, dict) else None
            if not page or len(page) < limit or (total is not None and len(items) >= int(total)):
                break
            offset += len(page)
        return items

    @staticmethod
    def _classify_cloud_device(d: dict[str, Any]) -> str:
        product_line = str(d.get("productLine") or "").lower()
        model = str(d.get("model") or "").lower()
        shortname = str(d.get("shortname") or "").lower()
        features = [str(f).lower() for f in (d.get("features") or [])]

        if product_line == "protect" or shortname.startswith("uvc") or model.startswith(("g3 ", "g4 ", "g5 ", "ai ")):
            return "camera"
        if (
            bool(d.get("isConsole"))
            or "gateway" in features
            or any(k in model for k in ("udm", "uxg", "ucg", "ugw", "udr", "udw", "efg"))
            or shortname.startswith(("udm", "uxg", "ucg", "ugw", "udr", "udw", "efg"))
        ):
            return "gateway"
        if (
            "switching" in features
            or "switch" in features
            or "usw" in model
            or "switch" in model
            or "switch" in product_line
            or model.startswith(("us ", "us-", "usl"))
            or shortname.startswith(("usw", "us8", "us16", "us24", "us48", "usl", "usf"))
        ):
            return "switch"
        if (
            "accesspoint" in features
            or any(k in model for k in ("u6", "u7", "uap", "nanohd", "flexhd", "ac pro", "ac lite", "ac lr", "iw "))
            or shortname.startswith(("uap", "u6", "u7"))
        ):
            return "ap"
        return "other"

    @staticmethod
    def _normalize_integration_device(
        overview: dict[str, Any],
        detail: dict[str, Any] | None,
        stats: dict[str, Any] | None,
        cloud_dev: dict[str, Any] | None = None,
    ) -> NormalizedDevice:
        d = {**overview, **(detail or {})}
        raw_state = str(d.get("state") or "ONLINE").upper()
        status = "online" if raw_state == "ONLINE" else ("offline" if raw_state == "OFFLINE" else "adopting")

        interfaces = d.get("interfaces") or {}
        radios = interfaces.get("radios") or []
        r24 = next((r for r in radios if float(r.get("frequencyGHz") or 0) < 3.0), {})
        r5 = next((r for r in radios if 4.5 <= float(r.get("frequencyGHz") or 0) < 6.0), {})

        stat_radios = (((stats or {}).get("interfaces") or {}).get("radios") or [])
        retry_vals = [float(r["txRetriesPct"]) for r in stat_radios if r.get("txRetriesPct") is not None]
        tx_retry_pct = round(max(retry_vals), 1) if retry_vals else None

        avail_ver = str((cloud_dev or {}).get("updateAvailable") or "").strip() or None
        fw_upgradable = bool(d.get("firmwareUpdatable", False)) or bool(avail_ver)
        if cloud_dev and str(cloud_dev.get("firmwareStatus") or "").lower() == "updateavailable":
            fw_upgradable = True

        supported = d.get("supported")
        is_eol = supported is False

        uplink_info = d.get("uplink") or {}
        uplink_device_id = str(uplink_info["deviceId"]) if uplink_info.get("deviceId") else None

        stat_uplink = (stats or {}).get("uplink") or {}
        uplink_tx_bps = int(stat_uplink["txRateBps"]) if stat_uplink.get("txRateBps") is not None else None
        uplink_rx_bps = int(stat_uplink["rxRateBps"]) if stat_uplink.get("rxRateBps") is not None else None
        cpu_pct = float(stats["cpuUtilizationPct"]) if stats and stats.get("cpuUtilizationPct") is not None else None
        mem_pct = float(stats["memoryUtilizationPct"]) if stats and stats.get("memoryUtilizationPct") is not None else None
        uptime_sec = int(stats["uptimeSec"]) if stats and stats.get("uptimeSec") is not None else None

        ports: list[NormalizedPort] = []
        for pos, rp in enumerate(interfaces.get("ports") or []):
            if not isinstance(rp, dict):
                continue
            poe = rp.get("poe") or {}
            ports.append(
                NormalizedPort(
                    idx=int(rp["idx"]) if rp.get("idx") is not None else pos + 1,
                    state=str(rp.get("state") or "DOWN").upper(),
                    connector=str(rp.get("connector") or "RJ45"),
                    max_speed_mbps=int(rp["maxSpeedMbps"]) if rp.get("maxSpeedMbps") is not None else None,
                    speed_mbps=int(rp["speedMbps"]) if rp.get("speedMbps") is not None else None,
                    poe_enabled=bool(poe.get("enabled", False)),
                    poe_state=str(poe["state"]) if poe.get("state") is not None else None,
                    poe_standard=str(poe["standard"]) if poe.get("standard") is not None else None,
                )
            )

        return NormalizedDevice(
            id=str(d.get("id") or d.get("macAddress") or d.get("name")),
            name=str(d.get("name") or d.get("model") or "Unnamed Device"),
            mac=str(d.get("macAddress") or (cloud_dev or {}).get("mac") or "").lower(),
            model=str(d.get("model") or "Unknown"),
            device_type=UniFiSiteManagerProvider._classify_cloud_device(d),  # type: ignore[arg-type]
            ip=str(d.get("ipAddress") or (cloud_dev or {}).get("ip") or ""),
            status=status,  # type: ignore[arg-type]
            firmware_version=str(d.get("firmwareVersion") or (cloud_dev or {}).get("version") or ""),
            firmware_available_version=avail_ver,
            firmware_upgradable=fw_upgradable,
            is_eol=is_eol,
            radio_24_channel=int(r24["channel"]) if str(r24.get("channel", "")).isdigit() else None,
            radio_24_width=int(r24["channelWidthMHz"]) if str(r24.get("channelWidthMHz", "")).isdigit() else None,
            radio_24_tx_power_mode=str(r24.get("txPowerMode")).lower() if r24.get("txPowerMode") else None,
            radio_5_channel=int(r5["channel"]) if str(r5.get("channel", "")).isdigit() else None,
            radio_5_width=int(r5["channelWidthMHz"]) if str(r5.get("channelWidthMHz", "")).isdigit() else None,
            tx_retry_pct=tx_retry_pct,
            uplink_device_id=uplink_device_id,
            uplink_tx_bps=uplink_tx_bps,
            uplink_rx_bps=uplink_rx_bps,
            cpu_pct=cpu_pct,
            mem_pct=mem_pct,
            uptime_sec=uptime_sec,
            ports=ports,
        )

    @staticmethod
    def _normalize_integration_network(
        raw: dict[str, Any],
        zones_by_id: dict[str, str],
    ) -> NormalizedNetwork:
        name = str(raw.get("name") or "Unnamed Network")
        zone_id = str(raw.get("zoneId") or "")
        zone_name = zones_by_id.get(zone_id)
        zone_lower = (zone_name or "").lower()

        if zone_lower == "hotspot" or "guest" in name.lower():
            purpose = "guest"
        elif any(tok in name.lower() for tok in ("iot", "camera", "ot")):
            purpose = "iot"
        elif zone_lower == "external":
            purpose = "wan"
        else:
            purpose = "corporate"

        ipv4 = raw.get("ipv4Configuration") or {}
        host_ip = str(ipv4.get("hostIpAddress") or "")
        prefix = ipv4.get("prefixLength")
        subnet = f"{host_ip}/{prefix}" if host_ip and prefix is not None else ""
        dhcp = ipv4.get("dhcpConfiguration") or {}
        dns_servers = [str(x) for x in (dhcp.get("dnsServerIpAddressesOverride") or []) if x]

        zone_isolated = zone_lower in {"dmz", "hotspot"}
        iso = bool(raw.get("isolationEnabled", False))

        return NormalizedNetwork(
            id=str(raw.get("id") or name),
            name=name,
            purpose=purpose,  # type: ignore[arg-type]
            vlan_id=int(raw["vlanId"]) if str(raw.get("vlanId", "")).isdigit() else None,
            subnet=subnet,
            firewall_zone=zone_name,
            client_isolation=iso,
            network_isolation=bool(iso or zone_isolated or raw.get("internetAccessEnabled") is False),
            mdns_enabled=bool(raw.get("mdnsForwardingEnabled", False)),
            dhcp_dns_servers=dns_servers,
        )

    @staticmethod
    def _normalize_integration_wifi(
        raw: dict[str, Any],
        net_purpose_by_id: dict[str, str],
    ) -> NormalizedWLAN:
        sec_cfg = raw.get("securityConfiguration") or {}
        sec_type = str(sec_cfg.get("type") or "WPA2_PERSONAL").upper()

        if sec_type == "OPEN":
            security, wpa_mode = "open", "open"
        elif "WEP" in sec_type:
            security, wpa_mode = "wep", "wep"
        elif "WPA2_WPA3" in sec_type:
            security, wpa_mode = "wpa2-wpa3", "wpa2-wpa3"
        elif "WPA3" in sec_type:
            security, wpa_mode = "wpa3", "wpa3"
        elif "ENTERPRISE" in sec_type:
            security, wpa_mode = "wpaeap", "wpa2"
        elif "WPA1" in sec_type:
            security, wpa_mode = "wpapsk", "wpa1"
        else:
            security, wpa_mode = "wpapsk", "wpa2"

        net_ref = raw.get("network") or {}
        net_id = str(net_ref.get("networkId") or "") or None
        is_guest = (
            bool(raw.get("hotspotConfiguration"))
            or (net_id is not None and net_purpose_by_id.get(net_id) == "guest")
            or "guest" in str(raw.get("name") or "").lower()
        )

        return NormalizedWLAN(
            id=str(raw.get("id") or raw.get("name")),
            name=str(raw.get("name") or "Unnamed SSID"),
            enabled=bool(raw.get("enabled", True)),
            security=security,
            wpa_mode=wpa_mode,
            is_guest=is_guest,
            client_isolation=bool(raw.get("clientIsolationEnabled", False)),
            network_id=net_id,
            band_steering="prefer_5g" if raw.get("bandSteeringEnabled") else None,
        )

    @staticmethod
    def _normalize_firewall_zone(raw: dict[str, Any]) -> NormalizedFirewallZone:
        origin = str((raw.get("metadata") or {}).get("origin") or raw.get("origin") or "SYSTEM_DEFINED").upper()
        net_ids = [str(nid) for nid in (raw.get("networkIds") or raw.get("network_ids") or []) if nid]
        return NormalizedFirewallZone(
            id=str(raw.get("id") or raw.get("name") or "unknown"),
            name=str(raw.get("name") or "Unknown"),
            origin=origin,
            network_ids=net_ids,
        )

    @staticmethod
    def _normalize_integration_client(raw: dict[str, Any]) -> NormalizedClient:
        raw_type = str(raw.get("type") or "").upper()
        client_type = "wired" if raw_type == "WIRED" else ("wireless" if raw_type == "WIRELESS" else "other")
        access_type = str((raw.get("access") or {}).get("type") or "DEFAULT")
        return NormalizedClient(
            id=str(raw.get("id") or raw.get("macAddress") or raw.get("ipAddress") or raw.get("name") or "unknown"),
            name=str(raw.get("name") or raw.get("hostname") or raw.get("macAddress") or ""),
            mac=str(raw.get("macAddress") or raw.get("mac") or "").lower(),
            ip=str(raw.get("ipAddress") or raw.get("ip") or ""),
            client_type=client_type,  # type: ignore[arg-type]
            uplink_device_id=str(raw["uplinkDeviceId"]) if raw.get("uplinkDeviceId") else None,
            connected_at=str(raw["connectedAt"]) if raw.get("connectedAt") else None,
            access_type=access_type,
            signal_dbm=int(raw["signalDbm"]) if raw.get("signalDbm") is not None else None,
            tx_rate_mbps=float(raw["txRateMbps"]) if raw.get("txRateMbps") is not None else None,
        )

    @staticmethod
    def _normalize_acl_rule(raw: dict[str, Any]) -> NormalizedACLRule:
        raw_action = raw.get("action")
        if isinstance(raw_action, dict):
            action = str(raw_action.get("type") or "block").strip().lower()
        else:
            action = str(raw_action or "block").strip().lower()
        source = _extract_traffic_endpoint(raw.get("source") if raw.get("source") is not None else raw.get("sourceFilter"))
        destination = _extract_traffic_endpoint(
            raw.get("destination") if raw.get("destination") is not None else raw.get("destinationFilter")
        )
        protocol = _extract_protocol(raw.get("protocol") if raw.get("protocol") is not None else raw.get("protocolFilter"))
        rule_id = str(raw.get("id") or raw.get("name") or "acl-unknown")
        return NormalizedACLRule(
            id=rule_id,
            name=str(raw.get("name") or f"ACL {rule_id}"),
            enabled=bool(raw.get("enabled", True)),
            action=action,
            source=source,
            destination=destination,
            protocol=protocol,
            index=int(raw["index"]) if raw.get("index") is not None else 0,
        )

    @staticmethod
    def _normalize_dns_policy(raw: dict[str, Any]) -> NormalizedDNSPolicy:
        raw_type = str(raw.get("recordType") or raw.get("record_type") or raw.get("type") or "A").strip().upper()
        type_map = {
            "A_RECORD": "A",
            "AAAA_RECORD": "AAAA",
            "CNAME_RECORD": "CNAME",
            "MX_RECORD": "MX",
            "TXT_RECORD": "TXT",
            "SRV_RECORD": "SRV",
        }
        record_type = type_map.get(raw_type, raw_type)
        domain = str(raw.get("domain") or raw.get("domainName") or raw.get("key") or "")
        target = str(
            raw.get("target")
            or raw.get("ipv4Address")
            or raw.get("ipAddress")
            or raw.get("forwardAddress")
            or raw.get("dnsServerIpAddress")
            or raw.get("value")
            or ""
        )
        if not target and isinstance(raw.get("ipAddresses"), list) and raw["ipAddresses"]:
            target = str(raw["ipAddresses"][0])
        ttl_raw = raw.get("ttlSeconds") if raw.get("ttlSeconds") is not None else raw.get("ttl")
        return NormalizedDNSPolicy(
            id=str(raw.get("id") or raw.get("name") or domain or "dns-unknown"),
            name=str(raw.get("name") or domain or raw.get("id") or ""),
            enabled=bool(raw.get("enabled", True)),
            record_type=record_type,
            domain=domain,
            target=target,
            ttl=int(ttl_raw) if ttl_raw is not None else None,
        )

    @staticmethod
    def _normalize_wan(
        raw: dict[str, Any],
        latest_isp: NormalizedIspMetricPoint | dict[str, Any] | None = None,
    ) -> NormalizedWAN:
        isp_dict = latest_isp.model_dump() if isinstance(latest_isp, NormalizedIspMetricPoint) else (latest_isp or {})

        def _pick(raw_key: str, isp_key: str, alt_isp_key: str | None = None) -> Any:
            if raw.get(raw_key) is not None:
                return raw[raw_key]
            if isp_dict.get(isp_key) is not None:
                return isp_dict[isp_key]
            if alt_isp_key and isp_dict.get(alt_isp_key) is not None:
                return isp_dict[alt_isp_key]
            return None

        avg_lat = _pick("avgLatencyMs", "avg_latency_ms", "avgLatency")
        max_lat = _pick("maxLatencyMs", "max_latency_ms", "maxLatency")
        pkt_loss = _pick("packetLossPct", "packet_loss_pct", "packetLoss")
        uptime = _pick("uptimePct", "uptime_pct", "uptime")
        dl_kbps = _pick("downloadKbps", "download_kbps")
        ul_kbps = _pick("uploadKbps", "upload_kbps")
        isp_name = _pick("ispName", "isp_name", "ispName") or ""
        isp_asn = _pick("ispAsn", "isp_asn", "ispAsn") or ""

        return NormalizedWAN(
            id=str(raw.get("id") or raw.get("name") or "wan"),
            name=str(raw.get("name") or "WAN"),
            enabled=bool(raw.get("enabled", True)),
            ip=str(raw.get("ipAddress") or raw.get("ip") or (raw.get("ipv4Configuration") or {}).get("ipAddress") or ""),
            isp_name=str(isp_name),
            isp_asn=str(isp_asn),
            avg_latency_ms=float(avg_lat) if avg_lat is not None else None,
            max_latency_ms=float(max_lat) if max_lat is not None else None,
            packet_loss_pct=float(pkt_loss) if pkt_loss is not None else None,
            uptime_pct=float(uptime) if uptime is not None else None,
            download_kbps=int(dl_kbps) if dl_kbps is not None else None,
            upload_kbps=int(ul_kbps) if ul_kbps is not None else None,
        )

    @staticmethod
    def _normalize_vpn(raw: dict[str, Any], vpn_type: str = "server") -> NormalizedVPN:
        raw_subnet = raw.get("remoteSubnet") or raw.get("remoteSubnets") or raw.get("subnet")
        if not raw_subnet:
            raw_subnet = (raw.get("ipv4Configuration") or {}).get("subnet") or ""
        if isinstance(raw_subnet, list):
            remote_subnet = ", ".join(str(x) for x in raw_subnet if x)
        else:
            remote_subnet = str(raw_subnet or "")
        return NormalizedVPN(
            id=str(raw.get("id") or raw.get("name") or "vpn"),
            name=str(raw.get("name") or "VPN"),
            vpn_type=str(vpn_type or raw.get("type") or "server"),
            enabled=bool(raw.get("enabled", True)),
            remote_subnet=remote_subnet,
            status=str(raw.get("status") or raw.get("state") or "unknown").lower(),
        )

    @staticmethod
    def _normalize_lag(raw: dict[str, Any]) -> NormalizedLAG:
        raw_ports = raw.get("portIndices") or raw.get("ports") or raw.get("port_indices") or []
        port_indices: list[int] = []
        for p in raw_ports:
            if isinstance(p, dict) and p.get("idx") is not None:
                port_indices.append(int(p["idx"]))
            elif str(p).isdigit():
                port_indices.append(int(p))
        return NormalizedLAG(
            id=str(raw.get("id") or raw.get("name") or "lag"),
            name=str(raw.get("name") or "LAG"),
            device_id=str(raw.get("deviceId") or raw.get("device_id") or ""),
            port_indices=port_indices,
            mode=str(raw.get("mode") or raw.get("aggregationMode") or "lacp").lower(),
        )

    @staticmethod
    def _normalize_pending_device(raw: dict[str, Any]) -> NormalizedPendingDevice:
        return NormalizedPendingDevice(
            id=str(raw.get("id") or raw.get("macAddress") or raw.get("mac") or "pending"),
            mac=str(raw.get("macAddress") or raw.get("mac") or "").lower(),
            model=str(raw.get("model") or raw.get("shortname") or ""),
            ip=str(raw.get("ipAddress") or raw.get("ip") or ""),
            firmware_version=str(raw.get("firmwareVersion") or raw.get("version") or ""),
        )

    @staticmethod
    def _normalize_isp_metrics(
        raw_entries: list[dict[str, Any]],
        host_id: str | None = None,
    ) -> list[NormalizedIspMetricPoint]:
        points: list[NormalizedIspMetricPoint] = []
        for entry in raw_entries:
            entry_host = str(entry.get("hostId") or "")
            if host_id and entry_host and entry_host != str(host_id):
                continue
            for period in (entry.get("periods") or []):
                if not isinstance(period, dict):
                    continue
                wan = ((period.get("data") or {}).get("wan") or {})
                metric_time = str(period.get("metricTime") or wan.get("metricTime") or "")
                if not metric_time and not wan:
                    continue
                points.append(
                    NormalizedIspMetricPoint(
                        metric_time=metric_time,
                        avg_latency_ms=float(wan["avgLatency"]) if wan.get("avgLatency") is not None else None,
                        max_latency_ms=float(wan["maxLatency"]) if wan.get("maxLatency") is not None else None,
                        packet_loss_pct=float(wan["packetLoss"]) if wan.get("packetLoss") is not None else None,
                        downtime_sec=int(wan["downtime"]) if wan.get("downtime") is not None else 0,
                        uptime_pct=float(wan["uptime"]) if wan.get("uptime") is not None else None,
                        download_kbps=int(wan["download_kbps"]) if wan.get("download_kbps") is not None else None,
                        upload_kbps=int(wan["upload_kbps"]) if wan.get("upload_kbps") is not None else None,
                        isp_name=str(wan.get("ispName") or ""),
                        isp_asn=str(wan.get("ispAsn") or ""),
                    )
                )
        points.sort(key=lambda p: p.metric_time)
        return points[-48:]

    @staticmethod
    def _normalize_integration_firewall_policies(
        raw_policies: list[dict[str, Any]],
        zones_by_id: dict[str, str],
    ) -> list[NormalizedFirewallRule]:
        rules: list[NormalizedFirewallRule] = []
        for idx, p in enumerate(raw_policies):
            origin = str((p.get("metadata") or {}).get("origin") or "USER_DEFINED").upper()
            src = p.get("source") or {}
            dst = p.get("destination") or {}
            src_zone = zones_by_id.get(str(src.get("zoneId") or ""), "Unknown")
            dst_zone = zones_by_id.get(str(dst.get("zoneId") or ""), "Unknown")
            raw_action = str((p.get("action") or {}).get("type") or "BLOCK").upper()
            action = "accept" if raw_action == "ALLOW" else ("reject" if raw_action == "REJECT" else "drop")
            conn_filter = [str(c).upper() for c in (p.get("connectionStateFilter") or [])]
            is_return = set(conn_filter).issubset({"ESTABLISHED", "RELATED"}) and bool(conn_filter)

            # Include all USER_DEFINED policies + any SYSTEM_DEFINED External ALLOW that isn't return-only
            if origin == "SYSTEM_DEFINED" and not (src_zone.lower() == "external" and action == "accept" and not is_return):
                continue

            if src_zone.lower() == "external":
                ruleset = "WAN_LOCAL" if dst_zone.lower() == "gateway" else "WAN_IN"
            elif src_zone.lower() == "internal" and dst_zone.lower() == "internal":
                ruleset = "LAN_IN"
            else:
                ruleset = f"ZONE:{src_zone}->{dst_zone}"

            port_filter = dst.get("portFilter") or {}
            ports = port_filter.get("items") or []
            if ports:
                dst_port = ",".join(
                    str(item.get("value") or f"{item.get('start')}-{item.get('stop')}")
                    for item in ports
                    if isinstance(item, dict)
                )
            else:
                dst_port = "any"

            src_filter = src.get("trafficFilter") or {}
            dst_filter = dst.get("trafficFilter") or {}
            source_str = str(src_filter.get("type") or "any").lower()
            dest_str = str(dst_filter.get("type") or "any").lower()
            proto = str((p.get("ipProtocolScope") or {}).get("protocolFilter", {}).get("protocol", {}).get("name") or "all").lower()

            name = str(p.get("name") or f"{src_zone} -> {dst_zone}")
            if is_return and "established" not in name.lower():
                name = f"{name} (Established/Related)"

            rule_index = int(p["index"]) if p.get("index") is not None else idx
            raw_logging = p.get("loggingEnabled")
            logging_enabled = None if raw_logging is None else bool(raw_logging)

            rules.append(
                NormalizedFirewallRule(
                    id=str(p.get("id") or name),
                    name=name,
                    enabled=bool(p.get("enabled", True)),
                    ruleset=ruleset,
                    action=action,
                    source=source_str,
                    destination=dest_str,
                    dst_port=dst_port or "any",
                    protocol=proto,
                    src_zone=src_zone,
                    dst_zone=dst_zone,
                    index=rule_index,
                    origin=origin,
                    logging_enabled=logging_enabled,
                    is_return_traffic=is_return,
                )
            )
        return rules

    @staticmethod
    def _normalize_protect_nvr(
        raw: dict[str, Any],
        meta_info: dict[str, Any] | None = None,
        protect_ctrl: dict[str, Any] | None = None,
    ) -> NormalizedProtectNVR:
        raw_name = raw.get("name")
        if isinstance(raw_name, dict):
            name = str(raw_name.get("value") or raw_name.get("name") or "UniFi Protect NVR")
        else:
            name = str(raw_name or "UniFi Protect NVR")

        storage = raw.get("storageStats") or raw.get("storageInfo") or {}
        used_b: int | None = None
        total_b: int | None = None
        used_pct: float | None = None
        if isinstance(storage, dict):
            if storage.get("utilization") is not None:
                try:
                    used_pct = round(float(storage["utilization"]), 1)
                except (TypeError, ValueError):
                    pass
            used_raw = storage.get("usedSpace") or storage.get("totalSpaceUsed")
            total_raw = storage.get("totalSize") or storage.get("totalSpace")
            if used_raw is not None:
                try:
                    used_b = int(used_raw)
                except (TypeError, ValueError):
                    pass
            if total_raw is not None:
                try:
                    total_b = int(total_raw)
                except (TypeError, ValueError):
                    pass
            if used_pct is None and used_b is not None and total_b and total_b > 0:
                used_pct = round((used_b / total_b) * 100.0, 1)

        ctrl = protect_ctrl if isinstance(protect_ctrl, dict) else {}
        app_ver = None
        if isinstance(meta_info, dict) and meta_info.get("applicationVersion"):
            app_ver = str(meta_info["applicationVersion"])
        elif ctrl.get("version"):
            app_ver = str(ctrl["version"])
        elif raw.get("version"):
            app_ver = str(raw["version"])

        upd_avail = str(ctrl.get("updateAvailable") or "").strip() or None
        if upd_avail and app_ver and upd_avail == app_ver:
            upd_avail = None

        arm = raw.get("armMode") if isinstance(raw.get("armMode"), dict) else {}
        arm_status = str(arm.get("status") or "").strip() or None
        try:
            breach_count = int(arm.get("breachEventCount") or 0)
        except (TypeError, ValueError):
            breach_count = 0

        raw_mac = str(raw.get("mac") or "").strip().lower()
        if len(raw_mac) == 12 and ":" not in raw_mac:
            raw_mac = ":".join(raw_mac[i : i + 2] for i in range(0, 12, 2))

        ctrl_status = (
            str(ctrl.get("controllerStatus") or ctrl.get("status") or ctrl.get("state") or "").strip() or None
        )
        rel_channel = str(ctrl.get("releaseChannel") or "").strip() or None

        return NormalizedProtectNVR(
            id=str(raw.get("id") or "nvr"),
            name=name,
            model_key=str(raw.get("modelKey") or "nvr"),
            nvr_type=str(raw.get("type") or ""),
            mac=raw_mac,
            application_version=app_ver,
            update_available=upd_avail,
            release_channel=rel_channel,
            controller_status=ctrl_status,
            arm_mode_status=arm_status,
            breach_event_count=breach_count,
            storage_used_bytes=used_b,
            storage_total_bytes=total_b,
            storage_used_pct=used_pct,
            camera_capacity_pct=(
                round(float(storage["capacity"]), 1)
                if isinstance(storage, dict) and storage.get("capacity") is not None
                else None
            ),
            recording_retention_mode=(
                str(raw["recordingRetentionMode"]) if raw.get("recordingRetentionMode") else None
            ),
            is_recording_disabled=bool(raw.get("isRecordingDisabled", False)),
        )

    @staticmethod
    def _normalize_protect_camera(
        raw: dict[str, Any],
        cloud_dev: dict[str, Any] | None = None,
        net_dev: NormalizedDevice | None = None,
    ) -> NormalizedProtectCamera:
        raw_state = str(raw.get("state") or "CONNECTED").upper()
        osd = raw.get("osdSettings") if isinstance(raw.get("osdSettings"), dict) else {}
        led = raw.get("ledSettings") if isinstance(raw.get("ledSettings"), dict) else {}
        smart = raw.get("smartDetectSettings") if isinstance(raw.get("smartDetectSettings"), dict) else {}
        smart_types_raw = smart.get("objectTypes") or smart.get("audioTypes") or []
        smart_types = [str(t) for t in smart_types_raw if t]

        mic_vol: int | None = None
        if raw.get("micVolume") is not None:
            try:
                mic_vol = int(raw["micVolume"])
            except (TypeError, ValueError):
                mic_vol = None

        patrol_slot: int | None = None
        if raw.get("activePatrolSlot") is not None:
            try:
                patrol_slot = int(raw["activePatrolSlot"])
            except (TypeError, ValueError):
                patrol_slot = None

        return NormalizedProtectCamera(
            id=str(raw.get("id") or (cloud_dev or {}).get("id") or raw.get("name") or "camera"),
            name=str(raw.get("name") or (cloud_dev or {}).get("name") or "Protect Camera"),
            model_key=str(raw.get("modelKey") or "camera"),
            model=str(
                raw.get("type")
                or (cloud_dev or {}).get("model")
                or (net_dev.model if net_dev else "")
                or "UniFi Camera"
            ),
            mac=str(raw.get("mac") or (cloud_dev or {}).get("mac") or (net_dev.mac if net_dev else "")).lower(),
            ip=str(raw.get("host") or (cloud_dev or {}).get("ip") or (net_dev.ip if net_dev else "")),
            state=raw_state,
            firmware_version=str(
                raw.get("firmwareVersion")
                or (cloud_dev or {}).get("version")
                or (net_dev.firmware_version if net_dev else "")
            ),
            uplink_device_id=net_dev.uplink_device_id if net_dev else None,
            is_mic_enabled=bool(raw["isMicEnabled"]) if raw.get("isMicEnabled") is not None else None,
            mic_volume=mic_vol,
            video_mode=str(raw["videoMode"]) if raw.get("videoMode") else None,
            hdr_type=str(raw["hdrType"]) if raw.get("hdrType") else None,
            smart_detect_types=smart_types,
            osd_name_enabled=bool(osd["isNameEnabled"]) if osd.get("isNameEnabled") is not None else None,
            osd_date_enabled=bool(osd["isDateEnabled"]) if osd.get("isDateEnabled") is not None else None,
            led_enabled=bool(led["isEnabled"]) if led.get("isEnabled") is not None else None,
            active_patrol_slot=patrol_slot,
            snapshot_supported=True,
        )

    async def _fetch_console_protect_data(
        self,
        client: httpx.AsyncClient,
        console_id: str,
        sem: asyncio.Semaphore,
        cloud_devices: list[dict[str, Any]],
        protect_net_devices: list[NormalizedDevice],
        protect_ctrl: dict[str, Any] | None = None,
    ) -> tuple[NormalizedProtectNVR | None, list[NormalizedProtectCamera]]:
        """Pull official UniFi Protect Integration v1 NVR & camera inventory (no sensors)."""
        protect_proxy = f"{self.base_url}/v1/connector/consoles/{console_id}/proxy/protect/integration/v1"

        async def _safe_protect_get(path: str) -> Any:
            try:
                r = await self._request_with_retry(client, "GET", f"{protect_proxy}{path}", sem)
                if not r.is_success:
                    return None
                return r.json()
            except Exception:
                return None

        meta_body, nvr_body, cams_body = await asyncio.gather(
            _safe_protect_get("/meta/info"),
            _safe_protect_get("/nvrs"),
            _safe_protect_get("/cameras"),
        )

        # Extract NVR object (may be a single dict, a list of dicts, or {data: [...]})
        nvr_obj: dict[str, Any] | None = None
        if isinstance(nvr_body, dict):
            if isinstance(nvr_body.get("data"), list) and nvr_body["data"]:
                nvr_obj = nvr_body["data"][0]
            elif nvr_body.get("id") or nvr_body.get("name"):
                nvr_obj = nvr_body
        elif isinstance(nvr_body, list) and nvr_body and isinstance(nvr_body[0], dict):
            nvr_obj = nvr_body[0]

        nvr = (
            self._normalize_protect_nvr(
                nvr_obj,
                meta_body if isinstance(meta_body, dict) else None,
                protect_ctrl,
            )
            if nvr_obj
            else None
        )

        raw_cams: list[dict[str, Any]] = []
        if isinstance(cams_body, list):
            raw_cams = [c for c in cams_body if isinstance(c, dict)]
        elif isinstance(cams_body, dict) and isinstance(cams_body.get("data"), list):
            raw_cams = [c for c in cams_body["data"] if isinstance(c, dict)]

        protect_cloud = [
            cd for cd in cloud_devices if str(cd.get("productLine") or "").lower() == "protect"
        ]
        cloud_by_mac = {_norm_mac(str(cd.get("mac") or "")): cd for cd in protect_cloud if _norm_mac(str(cd.get("mac") or ""))}
        cloud_by_name = {str(cd.get("name") or "").strip().lower(): cd for cd in protect_cloud if cd.get("name")}
        net_by_mac = {_norm_mac(d.mac): d for d in protect_net_devices if _norm_mac(d.mac)}
        net_by_name = {d.name.strip().lower(): d for d in protect_net_devices if d.name}

        cameras: list[NormalizedProtectCamera] = []
        for rc in raw_cams:
            mac_k = _norm_mac(str(rc.get("mac") or ""))
            name_k = str(rc.get("name") or "").strip().lower()
            matched_cloud = (cloud_by_mac.get(mac_k) if mac_k else None) or (cloud_by_name.get(name_k) if name_k else None)
            matched_net = (net_by_mac.get(mac_k) if mac_k else None) or (net_by_name.get(name_k) if name_k else None)
            cameras.append(self._normalize_protect_camera(rc, matched_cloud, matched_net))

        return nvr, cameras

    async def _fetch_console_network_data(
        self,
        client: httpx.AsyncClient,
        console_id: str,
        cloud_devices: list[dict[str, Any]],
        latest_isp: NormalizedIspMetricPoint | None = None,
        protect_ctrl: dict[str, Any] | None = None,
    ) -> dict[str, dict[str, Any]]:
        """Pull full Network Integration v1 data for a UniFi OS 5.0.3+ console via Site Manager Cloud Connector."""
        sem = asyncio.Semaphore(4)
        proxy = f"{self.base_url}/v1/connector/consoles/{console_id}/proxy/network/integration/v1"
        sites_resp, raw_pending = await asyncio.gather(
            self._request_with_retry(client, "GET", f"{proxy}/sites?limit=100", sem),
            self._get_paginated(client, f"{proxy}/pending-devices", sem=sem),
        )
        if not sites_resp.is_success:
            return {}

        pending_devices = [self._normalize_pending_device(pd) for pd in raw_pending]

        cloud_by_mac = {
            _norm_mac(str(cd.get("mac") or cd.get("id"))): cd
            for cd in cloud_devices
            if _norm_mac(str(cd.get("mac") or cd.get("id")))
        }
        protect_devices = [
            NormalizedDevice(
                id=str(cd.get("id") or cd.get("mac") or cd.get("model")),
                name=str(cd.get("name") or cd.get("model") or "Camera"),
                mac=str(cd.get("mac") or "").lower(),
                model=str(cd.get("model") or cd.get("shortname") or "Camera"),
                device_type="camera",
                ip=str(cd.get("ip") or ""),
                status="online" if str(cd.get("status") or "online").lower() in {"online", "connected"} else "offline",
                firmware_version=str(cd.get("version") or ""),
                firmware_available_version=str(cd.get("updateAvailable") or "").strip() or None,
                firmware_upgradable=str(cd.get("firmwareStatus") or "").lower() == "updateavailable",
            )
            for cd in cloud_devices
            if str(cd.get("productLine") or "").lower() == "protect"
        ]

        net_sites = sites_resp.json().get("data", [])
        has_default_site = any(
            str(s.get("internalReference") or s.get("name") or "").lower() == "default"
            for s in net_sites
        )

        results_by_ref: dict[str, dict[str, Any]] = {}
        for site_idx, net_site in enumerate(net_sites):
            ns_id = str(net_site.get("id") or "")
            internal_ref = str(net_site.get("internalReference") or net_site.get("name") or "default").lower()
            if not ns_id:
                continue

            # Fetch top-level site collections concurrently under per-console semaphore
            (
                dev_overviews,
                net_overviews,
                wifi_overviews,
                raw_zones,
                raw_policies,
                raw_acls,
                raw_dns,
                raw_wans,
                raw_vpn_servers,
                raw_vpn_s2s,
                raw_lags,
                raw_clients,
            ) = await asyncio.gather(
                self._get_paginated(client, f"{proxy}/sites/{ns_id}/devices", sem=sem),
                self._get_paginated(client, f"{proxy}/sites/{ns_id}/networks", sem=sem),
                self._get_paginated(client, f"{proxy}/sites/{ns_id}/wifi/broadcasts", sem=sem),
                self._get_paginated(client, f"{proxy}/sites/{ns_id}/firewall/zones", sem=sem),
                self._get_paginated(client, f"{proxy}/sites/{ns_id}/firewall/policies", sem=sem),
                self._get_paginated(client, f"{proxy}/sites/{ns_id}/acl-rules", sem=sem),
                self._get_paginated(client, f"{proxy}/sites/{ns_id}/dns/policies", sem=sem),
                self._get_paginated(client, f"{proxy}/sites/{ns_id}/wans", sem=sem),
                self._get_paginated(client, f"{proxy}/sites/{ns_id}/vpn/servers", sem=sem),
                self._get_paginated(client, f"{proxy}/sites/{ns_id}/vpn/site-to-site-tunnels", sem=sem),
                self._get_paginated(client, f"{proxy}/sites/{ns_id}/switching/lags", sem=sem),
                self._get_paginated(client, f"{proxy}/sites/{ns_id}/clients", sem=sem),
            )

            zones_by_id = {str(z.get("id") or ""): str(z.get("name") or "Unknown") for z in raw_zones if z.get("id")}

            async def _safe_get(path: str) -> dict[str, Any]:
                r = await self._request_with_retry(client, "GET", f"{proxy}{path}", sem)
                return r.json() if r.is_success else {}

            # Fetch device details + latest stats, network details, and wifi details concurrently
            dev_detail_tasks = [_safe_get(f"/sites/{ns_id}/devices/{d['id']}") for d in dev_overviews if d.get("id")]
            dev_stat_tasks = [_safe_get(f"/sites/{ns_id}/devices/{d['id']}/statistics/latest") for d in dev_overviews if d.get("id")]
            net_detail_tasks = [_safe_get(f"/sites/{ns_id}/networks/{n['id']}") for n in net_overviews if n.get("id")]
            wifi_detail_tasks = [_safe_get(f"/sites/{ns_id}/wifi/broadcasts/{w['id']}") for w in wifi_overviews if w.get("id")]

            dev_details, dev_stats, net_details, wifi_details = await asyncio.gather(
                asyncio.gather(*dev_detail_tasks),
                asyncio.gather(*dev_stat_tasks),
                asyncio.gather(*net_detail_tasks),
                asyncio.gather(*wifi_detail_tasks),
            )

            devices: list[NormalizedDevice] = []
            for idx, ov in enumerate(dev_overviews):
                det = dev_details[idx] if idx < len(dev_details) else {}
                st = dev_stats[idx] if idx < len(dev_stats) else {}
                mac_key = _norm_mac(str(ov.get("macAddress") or det.get("macAddress") or ""))
                devices.append(self._normalize_integration_device(ov, det, st, cloud_by_mac.get(mac_key)))

            attach_console_extras = (
                internal_ref == "default"
                or len(net_sites) == 1
                or (site_idx == 0 and not has_default_site)
            )
            if attach_console_extras:
                devices.extend(protect_devices)

            networks = [
                self._normalize_integration_network({**net_overviews[i], **(net_details[i] if i < len(net_details) else {})}, zones_by_id)
                for i in range(len(net_overviews))
            ]
            net_purpose_by_id = {n.id: n.purpose for n in networks}

            wlans = [
                self._normalize_integration_wifi(
                    {**wifi_overviews[i], **(wifi_details[i] if i < len(wifi_details) else {})},
                    net_purpose_by_id,
                )
                for i in range(len(wifi_overviews))
            ]
            fw_rules = self._normalize_integration_firewall_policies(raw_policies, zones_by_id)
            fw_zones = [self._normalize_firewall_zone(z) for z in raw_zones]
            acl_rules = [self._normalize_acl_rule(a) for a in raw_acls]
            dns_policies = [self._normalize_dns_policy(dp) for dp in raw_dns]
            wans = [
                self._normalize_wan(w, latest_isp if idx == 0 else None)
                for idx, w in enumerate(raw_wans)
            ]
            vpns = [self._normalize_vpn(v, "server") for v in raw_vpn_servers] + [
                self._normalize_vpn(v, "site_to_site") for v in raw_vpn_s2s
            ]
            lags = [self._normalize_lag(lg) for lg in raw_lags]
            clients = [self._normalize_integration_client(c) for c in raw_clients]

            # Correlate Protect cameras to their real switch/gateway uplink via wired clients table
            if attach_console_extras and protect_devices and clients:
                client_by_mac = {_norm_mac(c.mac): c for c in clients if _norm_mac(c.mac) and c.uplink_device_id}
                client_by_ip = {c.ip: c for c in clients if c.ip and c.uplink_device_id}
                for dev in devices:
                    if dev.device_type == "camera" and not dev.uplink_device_id:
                        matched = client_by_mac.get(_norm_mac(dev.mac)) or (client_by_ip.get(dev.ip) if dev.ip else None)
                        if matched and matched.uplink_device_id:
                            dev.uplink_device_id = matched.uplink_device_id

            protect_nvr: NormalizedProtectNVR | None = None
            protect_cameras: list[NormalizedProtectCamera] = []
            if attach_console_extras:
                protect_nvr, protect_cameras = await self._fetch_console_protect_data(
                    client,
                    console_id,
                    sem,
                    cloud_devices,
                    [d for d in devices if d.device_type == "camera"],
                    protect_ctrl=protect_ctrl,
                )

            results_by_ref[internal_ref] = {
                "devices": devices,
                "networks": networks,
                "wlans": wlans,
                "firewall_rules": fw_rules,
                "firewall_zones": fw_zones,
                "acl_rules": acl_rules,
                "dns_policies": dns_policies,
                "wans": wans,
                "vpns": vpns,
                "lags": lags,
                "pending_devices": pending_devices if attach_console_extras else [],
                "clients": clients,
                "protect_nvr": protect_nvr,
                "protect_cameras": protect_cameras,
            }

        return results_by_ref

    async def fetch_snapshots(self) -> list[NormalizedSiteSnapshot]:
        api_key = self.credentials.get("api_key")
        if not api_key:
            raise ValueError("UniFiSiteManagerProvider requires 'api_key' in credentials.")

        headers = {"X-API-KEY": str(api_key), "Accept": "application/json"}
        snapshots: list[NormalizedSiteSnapshot] = []
        top_sem = asyncio.Semaphore(4)

        async with httpx.AsyncClient(verify=self.verify_tls, timeout=self.timeout, headers=headers) as client:
            hosts_resp, sites_resp, devices_resp, isp_resp = await asyncio.gather(
                self._request_with_retry(client, "GET", f"{self.base_url}/v1/hosts", top_sem),
                self._request_with_retry(client, "GET", f"{self.base_url}/v1/sites", top_sem),
                self._request_with_retry(client, "GET", f"{self.base_url}/v1/devices", top_sem),
                self._request_with_retry(client, "GET", f"{self.base_url}/ea/isp-metrics/5m", top_sem),
            )
            sites_resp.raise_for_status()
            devices_resp.raise_for_status()

            hosts_by_id: dict[str, dict[str, Any]] = {}
            if hosts_resp.is_success:
                for h in hosts_resp.json().get("data", []):
                    hid = str(h.get("id") or "")
                    if hid:
                        hosts_by_id[hid] = h

            raw_isp_entries: list[dict[str, Any]] = []
            if isp_resp.is_success:
                isp_body = isp_resp.json()
                raw_isp_entries = (
                    isp_body.get("data", [])
                    if isinstance(isp_body, dict)
                    else (isp_body if isinstance(isp_body, list) else [])
                )

            cloud_devices_by_host: dict[str, list[dict[str, Any]]] = {}
            host_name_from_devices: dict[str, str] = {}
            for group in devices_resp.json().get("data", []):
                host_id = str(group.get("hostId") or "")
                if group.get("hostName"):
                    host_name_from_devices[host_id] = str(group["hostName"])
                cloud_devices_by_host[host_id] = list(group.get("devices") or [])

            sites_data = sites_resp.json().get("data", [])
            unique_host_ids = sorted({str(s.get("hostId") or "") for s in sites_data if s.get("hostId")})

            isp_by_host = {
                hid: self._normalize_isp_metrics(raw_isp_entries, hid)
                for hid in unique_host_ids
            }

            def _extract_protect_ctrl(hid: str) -> dict[str, Any] | None:
                rs = (hosts_by_id.get(hid) or {}).get("reportedState") or {}
                for ctrl in rs.get("controllers") or []:
                    if isinstance(ctrl, dict) and str(ctrl.get("name") or "").lower() == "protect":
                        return ctrl
                return None

            # Fetch full Network Integration v1 data per console via Cloud Connector
            connector_results = await asyncio.gather(
                *[
                    self._fetch_console_network_data(
                        client,
                        hid,
                        cloud_devices_by_host.get(hid, []),
                        latest_isp=isp_by_host[hid][-1] if isp_by_host.get(hid) else None,
                        protect_ctrl=_extract_protect_ctrl(hid),
                    )
                    for hid in unique_host_ids
                ]
            )
            network_by_host = dict(zip(unique_host_ids, connector_results))

            for site in sites_data:
                site_id = str(site.get("siteId") or site.get("id"))
                host_id = str(site.get("hostId") or "")
                meta = site.get("meta") or {}
                stats = site.get("statistics") or {}
                raw_site_name = str(meta.get("desc") or meta.get("name") or site_id).strip()
                site_ref = str(meta.get("name") or "default").lower()
                tz = str(meta.get("timezone") or "UTC")

                host_info = hosts_by_id.get(host_id, {})
                reported = host_info.get("reportedState") or {}
                host_name = str(
                    reported.get("name")
                    or host_name_from_devices.get(host_id)
                    or reported.get("hostname")
                    or ""
                ).strip()

                if raw_site_name.lower() == "default" and host_name:
                    client_name, site_name = host_name, host_name
                elif host_name:
                    client_name, site_name = host_name, raw_site_name
                else:
                    client_name, site_name = raw_site_name, raw_site_name

                auto_backup = bool(host_info.get("latestBackupTime")) if host_info else True
                gw_stats = stats.get("gateway") or {}
                ips_mode = str(gw_stats.get("ipsMode") or "unknown").lower()
                gw_mac = str(meta.get("gatewayMac") or reported.get("mac") or "").strip().lower() or None

                host_net = network_by_host.get(host_id, {})
                site_net = host_net.get(site_ref) or (next(iter(host_net.values())) if len(host_net) == 1 else None)
                host_isp_points = isp_by_host.get(host_id, [])

                if site_net:
                    devices = site_net["devices"]
                    networks = site_net["networks"]
                    wlans = site_net["wlans"]
                    fw_rules = site_net["firewall_rules"]
                    fw_zones = site_net["firewall_zones"]
                    acl_rules = site_net["acl_rules"]
                    dns_policies = site_net["dns_policies"]
                    wans = site_net["wans"]
                    vpns = site_net["vpns"]
                    lags = site_net["lags"]
                    pending_devices = site_net["pending_devices"]
                    clients = site_net["clients"]
                    protect_nvr = site_net.get("protect_nvr")
                    protect_cameras = site_net.get("protect_cameras", [])
                else:
                    # Fallback if console is offline during sync
                    devices = [
                        NormalizedDevice(
                            id=str(d.get("id") or d.get("mac") or d.get("model")),
                            name=str(d.get("name") or d.get("model") or "Unnamed"),
                            mac=str(d.get("mac") or "").lower(),
                            model=str(d.get("model") or d.get("shortname") or "Unknown"),
                            device_type=self._classify_cloud_device(d),  # type: ignore[arg-type]
                            ip=str(d.get("ip") or ""),
                            status="online" if str(d.get("status") or "online").lower() in {"online", "connected"} else "offline",
                            firmware_version=str(d.get("version") or ""),
                            firmware_available_version=str(d.get("updateAvailable") or "").strip() or None,
                            firmware_upgradable=str(d.get("firmwareStatus") or "").lower() == "updateavailable",
                        )
                        for d in cloud_devices_by_host.get(host_id, [])
                    ]
                    networks, wlans, fw_rules = [], [], []
                    fw_zones, acl_rules, dns_policies, wans, vpns, lags, pending_devices, clients = (
                        [], [], [], [], [], [], [], []
                    )
                    protect_nvr = None
                    protect_cameras = []

                snapshots.append(
                    NormalizedSiteSnapshot(
                        external_site_id=site_id,
                        client_name=client_name,
                        site_name=site_name,
                        timezone=tz,
                        gateway_mac=gw_mac,
                        devices=devices,
                        networks=networks,
                        wlans=wlans,
                        firewall_rules=fw_rules,
                        settings=NormalizedSiteSettings(
                            ips_mode=ips_mode,
                            remote_access_enabled=True,
                            auto_backup_enabled=auto_backup,
                        ),
                        firewall_zones=fw_zones,
                        acl_rules=acl_rules,
                        dns_policies=dns_policies,
                        wans=wans,
                        vpns=vpns,
                        lags=lags,
                        pending_devices=pending_devices,
                        clients=clients,
                        isp_metrics=host_isp_points,
                        protect_nvr=protect_nvr,
                        protect_cameras=protect_cameras,
                    )
                )

        return snapshots

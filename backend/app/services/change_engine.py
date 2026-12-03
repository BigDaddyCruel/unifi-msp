from __future__ import annotations

import copy
import logging
import uuid
from typing import Any

import httpx
from sqlalchemy.orm import Session

from ..audit.drift import compute_snapshot_hash, diff_snapshots
from ..config import get_settings
from ..crypto import SecretVault, redact_secrets
from ..models import ChangeJob, ConfigTemplate, Site, Snapshot, SnapshotDiff, utcnow
from ..providers.unifi_site_manager import UniFiSiteManagerProvider, _as_dict, _extract_data_list
from ..schemas import (
    NormalizedACLRule,
    NormalizedDNSPolicy,
    NormalizedFirewallRule,
    NormalizedFirewallZone,
    NormalizedNetwork,
    NormalizedSiteSnapshot,
    NormalizedWLAN,
)
from .sync_service import re_audit_site_from_latest_snapshot, sync_connector

logger = logging.getLogger(__name__)

RESOURCE_ENDPOINTS: dict[str, str] = {
    "network": "networks",
    "wifi": "wifi/broadcasts",
    "firewall_zone": "firewall/zones",
    "firewall_policy": "firewall/policies",
    "acl_rule": "acl-rules",
    "dns_policy": "dns/policies",
}

SNAPSHOT_SECTION_MAP: dict[str, str] = {
    "network": "networks",
    "wifi": "wlans",
    "firewall_zone": "firewall_zones",
    "firewall_policy": "firewall_rules",
    "acl_rule": "acl_rules",
    "dns_policy": "dns_policies",
}

STARTER_TEMPLATES: list[dict[str, Any]] = [
    {
        "name": "MSP Standard Guest DNS Block",
        "description": "Block untrusted Hotspot/Guest clients from bypassing gateway DNS via external TCP/UDP ports 53 and 853.",
        "resource_type": "firewall_policy",
        "payload_json": {
            "name": "MSP Block Untrusted Outbound DNS",
            "enabled": True,
            "action": {"type": "BLOCK"},
            "source": {"zoneId": "Hotspot"},
            "destination": {
                "zoneId": "External",
                "portFilter": {"type": "PORT", "items": [{"value": 53}, {"value": 853}]},
            },
            "ipProtocolScope": {"ipVersion": "IPv4", "protocolFilter": {"protocol": {"name": "tcp_udp"}}},
            "loggingEnabled": True,
            "index": 15,
        },
    },
    {
        "name": "MSP Corporate IoT VLAN",
        "description": "Isolated VLAN 40 segment with mDNS disabled and approved MSP external DNS resolvers.",
        "resource_type": "network",
        "payload_json": {
            "name": "MSP Isolated IoT VLAN",
            "purpose": "iot",
            "vlanId": 40,
            "isolationEnabled": True,
            "mdnsForwardingEnabled": False,
            "internetAccessEnabled": True,
            "ipv4Configuration": {
                "hostIpAddress": "10.99.40.1",
                "prefixLength": 24,
                "dhcpConfiguration": {
                    "mode": "DHCP_SERVER",
                    "dnsServerIpAddressesOverride": ["1.1.1.1", "9.9.9.9"],
                },
            },
        },
    },
]


def ensure_starter_templates(db: Session) -> None:
    if db.query(ConfigTemplate).count() > 0:
        return
    for item in STARTER_TEMPLATES:
        db.add(
            ConfigTemplate(
                name=item["name"],
                description=item["description"],
                resource_type=item["resource_type"],
                payload_json=item["payload_json"],
                created_by="system",
            )
        )
    db.commit()


def _latest_site_snapshot(db: Session, site_id: int) -> Snapshot | None:
    return (
        db.query(Snapshot)
        .filter(Snapshot.site_id == site_id)
        .order_by(Snapshot.captured_at.desc(), Snapshot.id.desc())
        .first()
    )


def _empty_snapshot_dict(site: Site) -> dict[str, Any]:
    return NormalizedSiteSnapshot(
        external_site_id=site.external_site_id,
        client_name=site.client.name if site.client else "",
        site_name=site.name,
        timezone=site.timezone,
    ).model_dump()


def _extract_resource_name(resource_type: str, payload: dict[str, Any], fallback: str) -> str:
    if resource_type == "dns_policy":
        return str(payload.get("name") or payload.get("domain") or payload.get("domainName") or fallback)
    return str(payload.get("name") or fallback)


def _find_matching_item(
    resource_type: str,
    payload: dict[str, Any],
    items: list[dict[str, Any]],
) -> dict[str, Any] | None:
    target_name = str(payload.get("name") or "").strip().lower()
    if resource_type == "dns_policy":
        target_domain = str(payload.get("domain") or payload.get("domainName") or "").strip().lower()
        if target_domain:
            for item in items:
                if str(item.get("domain") or "").strip().lower() == target_domain:
                    return item
    if target_name:
        for item in items:
            if str(item.get("name") or "").strip().lower() == target_name:
                return item
    return None


def build_planned_ops(
    template: ConfigTemplate,
    site: Site,
    latest_snapshot: dict[str, Any] | None,
) -> list[dict[str, Any]]:
    resource_type = template.resource_type
    path = RESOURCE_ENDPOINTS.get(resource_type)
    if not path:
        raise ValueError(f"Unsupported resource_type '{resource_type}'")

    section_key = SNAPSHOT_SECTION_MAP[resource_type]
    payload = copy.deepcopy(template.payload_json or {})
    resource_name = _extract_resource_name(resource_type, payload, template.name)
    items = (latest_snapshot or {}).get(section_key) or []
    existing = _find_matching_item(resource_type, payload, items)

    if existing and existing.get("id"):
        existing_id = str(existing["id"])
        return [
            {
                "action": "UPDATE",
                "method": "PUT",
                "resource_type": resource_type,
                "endpoint": f"{path}/{existing_id}",
                "resource_id": existing_id,
                "resource_name": resource_name,
                "payload": payload,
                "previous_state": copy.deepcopy(existing),
            }
        ]

    return [
        {
            "action": "CREATE",
            "method": "POST",
            "resource_type": resource_type,
            "endpoint": path,
            "resource_id": None,
            "resource_name": resource_name,
            "payload": payload,
            "previous_state": None,
        }
    ]


def preview_template_push(
    db: Session,
    template: ConfigTemplate,
    site_ids: list[int],
    actor_email: str,
) -> list[ChangeJob]:
    seen_ids: set[int] = set()
    jobs: list[ChangeJob] = []

    for site_id in site_ids:
        if site_id in seen_ids:
            continue
        seen_ids.add(site_id)

        site = db.get(Site, site_id)
        if not site:
            continue

        latest_snap = _latest_site_snapshot(db, site.id)
        snap_payload = latest_snap.normalized_payload_json if latest_snap else _empty_snapshot_dict(site)
        planned_ops = build_planned_ops(template, site, snap_payload)

        job = ChangeJob(
            template_id=template.id,
            template_name=template.name,
            site_id=site.id,
            status="preview",
            planned_ops_json=redact_secrets(planned_ops),
            pre_change_snapshot_json=redact_secrets(copy.deepcopy(snap_payload)),
            applied_ops_json=[],
            created_by=actor_email,
        )
        db.add(job)
        jobs.append(job)

    db.commit()
    for job in jobs:
        db.refresh(job)
    return jobs


def _normalize_demo_item(
    resource_type: str,
    item_id: str,
    payload: dict[str, Any],
    snap_dict: dict[str, Any],
    existing: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Convert either Integration v1 or normalized template JSON into a NormalizedSiteSnapshot item dict."""
    merged_raw = {**(existing or {}), **payload, "id": item_id}
    zones_by_id = {
        str(z.get("id")): str(z.get("name"))
        for z in (snap_dict.get("firewall_zones") or [])
        if z.get("id") and z.get("name")
    }
    net_purpose_by_id = {
        str(n.get("id")): str(n.get("purpose") or "corporate")
        for n in (snap_dict.get("networks") or [])
        if n.get("id")
    }

    if resource_type == "network":
        has_v1_keys = any(k in payload for k in ("ipv4Configuration", "vlanId", "isolationEnabled", "mdnsForwardingEnabled", "zoneId", "internetAccessEnabled"))
        if has_v1_keys:
            norm = UniFiSiteManagerProvider._normalize_integration_network(merged_raw, zones_by_id)
            data = norm.model_dump()
            if existing:
                if "purpose" not in payload and "zoneId" not in payload and existing.get("purpose"):
                    data["purpose"] = existing["purpose"]
                if "vlan_id" not in payload and "vlanId" not in payload and "vlan_id" in existing:
                    data["vlan_id"] = existing["vlan_id"]
                has_v1_ipv4 = isinstance(payload.get("ipv4Configuration"), dict)
                has_v1_subnet = has_v1_ipv4 and bool(payload["ipv4Configuration"].get("hostIpAddress"))
                if "subnet" not in payload and not has_v1_subnet and "subnet" in existing:
                    data["subnet"] = existing["subnet"]
                if "firewall_zone" not in payload and "zoneId" not in payload and "firewall_zone" in existing:
                    data["firewall_zone"] = existing["firewall_zone"]
                if "client_isolation" not in payload and "isolationEnabled" not in payload and "client_isolation" in existing:
                    data["client_isolation"] = bool(existing["client_isolation"])
                if (
                    "network_isolation" not in payload
                    and not any(k in payload for k in ("isolationEnabled", "internetAccessEnabled", "zoneId"))
                    and "network_isolation" in existing
                ):
                    data["network_isolation"] = bool(existing["network_isolation"])
                if "mdns_enabled" not in payload and "mdnsForwardingEnabled" not in payload and "mdns_enabled" in existing:
                    data["mdns_enabled"] = bool(existing["mdns_enabled"])
                has_v1_dns = (
                    has_v1_ipv4
                    and isinstance(payload["ipv4Configuration"].get("dhcpConfiguration"), dict)
                    and "dnsServerIpAddressesOverride" in payload["ipv4Configuration"]["dhcpConfiguration"]
                )
                if "dhcp_dns_servers" not in payload and not has_v1_dns and isinstance(existing.get("dhcp_dns_servers"), list):
                    data["dhcp_dns_servers"] = list(existing["dhcp_dns_servers"])

            if payload.get("purpose") in {"corporate", "guest", "iot", "wan", "vlan-only", "other"}:
                data["purpose"] = payload["purpose"]
            if "vlan_id" in payload:
                data["vlan_id"] = payload["vlan_id"]
            if payload.get("subnet"):
                data["subnet"] = str(payload["subnet"])
            if "client_isolation" in payload:
                data["client_isolation"] = bool(payload["client_isolation"])
            if "network_isolation" in payload:
                data["network_isolation"] = bool(payload["network_isolation"])
            if "mdns_enabled" in payload:
                data["mdns_enabled"] = bool(payload["mdns_enabled"])
            if "dhcp_dns_servers" in payload and isinstance(payload["dhcp_dns_servers"], list):
                data["dhcp_dns_servers"] = [str(x) for x in payload["dhcp_dns_servers"]]
            if "firewall_zone" in payload:
                data["firewall_zone"] = payload["firewall_zone"]
            return NormalizedNetwork.model_validate(data).model_dump()
        return NormalizedNetwork.model_validate(merged_raw).model_dump()

    if resource_type == "wifi":
        has_v1_keys = any(k in payload for k in ("securityConfiguration", "clientIsolationEnabled", "bandSteeringEnabled", "hotspotConfiguration", "network"))
        if has_v1_keys:
            norm = UniFiSiteManagerProvider._normalize_integration_wifi(merged_raw, net_purpose_by_id)
            data = norm.model_dump()
            if existing:
                if "enabled" not in payload and "enabled" in existing:
                    data["enabled"] = bool(existing["enabled"])
                if "securityConfiguration" not in payload:
                    if "security" not in payload and "security" in existing:
                        data["security"] = existing["security"]
                    if "wpa_mode" not in payload and "wpa_mode" in existing:
                        data["wpa_mode"] = existing["wpa_mode"]
                if "is_guest" not in payload and "hotspotConfiguration" not in payload and "is_guest" in existing:
                    data["is_guest"] = bool(existing["is_guest"])
                if "client_isolation" not in payload and "clientIsolationEnabled" not in payload and "client_isolation" in existing:
                    data["client_isolation"] = bool(existing["client_isolation"])
                if "network_id" not in payload and "network" not in payload and "network_id" in existing:
                    data["network_id"] = existing["network_id"]
                if "band_steering" not in payload and "bandSteeringEnabled" not in payload and "band_steering" in existing:
                    data["band_steering"] = existing["band_steering"]

            for k in ("is_guest", "client_isolation", "network_id", "band_steering", "security", "wpa_mode"):
                if k in payload:
                    data[k] = payload[k]
            return NormalizedWLAN.model_validate(data).model_dump()
        return NormalizedWLAN.model_validate(merged_raw).model_dump()

    if resource_type == "firewall_zone":
        if "networkIds" in payload and "network_ids" not in payload:
            merged_raw["network_ids"] = [str(nid) for nid in (payload.get("networkIds") or [])]
        if "origin" not in merged_raw:
            merged_raw["origin"] = "USER_DEFINED"
        return NormalizedFirewallZone.model_validate(merged_raw).model_dump()

    if resource_type == "firewall_policy":
        has_v1_keys = isinstance(payload.get("action"), dict) or isinstance(payload.get("source"), dict) or isinstance(payload.get("destination"), dict)
        if has_v1_keys:
            src_obj = payload.get("source") if isinstance(payload.get("source"), dict) else {}
            dst_obj = payload.get("destination") if isinstance(payload.get("destination"), dict) else {}
            src_zid = str(src_obj.get("zoneId") or "")
            dst_zid = str(dst_obj.get("zoneId") or "")
            zone_lookup = {**zones_by_id}
            if src_zid and src_zid not in zone_lookup:
                zone_lookup[src_zid] = src_zid
            if dst_zid and dst_zid not in zone_lookup:
                zone_lookup[dst_zid] = dst_zid
            v1_obj = {
                **payload,
                "id": item_id,
                "metadata": payload.get("metadata") or {"origin": "USER_DEFINED"},
            }
            norm_list = UniFiSiteManagerProvider._normalize_integration_firewall_policies([v1_obj], zone_lookup)
            if norm_list:
                return norm_list[0].model_dump()
        return NormalizedFirewallRule.model_validate(merged_raw).model_dump()

    if resource_type == "acl_rule":
        has_v1_keys = isinstance(payload.get("action"), dict) or any(
            k in payload for k in ("sourceFilter", "destinationFilter", "protocolFilter")
        )
        if has_v1_keys:
            return UniFiSiteManagerProvider._normalize_acl_rule(merged_raw).model_dump()
        return NormalizedACLRule.model_validate(merged_raw).model_dump()

    if resource_type == "dns_policy":
        has_v1_keys = any(
            k in payload for k in ("recordType", "domainName", "ipv4Address", "forwardAddress", "ttlSeconds")
        )
        if has_v1_keys:
            return UniFiSiteManagerProvider._normalize_dns_policy(merged_raw).model_dump()
        return NormalizedDNSPolicy.model_validate(merged_raw).model_dump()

    raise ValueError(f"Unsupported resource_type '{resource_type}'")


def _apply_op_to_demo_snapshot(
    snap_dict: dict[str, Any],
    op: dict[str, Any],
    payload: dict[str, Any],
) -> tuple[dict[str, Any], str | None]:
    resource_type = op["resource_type"]
    section_key = SNAPSHOT_SECTION_MAP[resource_type]
    items = list(snap_dict.get(section_key) or [])

    if op["action"] == "CREATE":
        created_id = f"tpl-{resource_type}-{uuid.uuid4().hex[:8]}"
        new_item = _normalize_demo_item(resource_type, created_id, payload, snap_dict)
        items.append(new_item)
        snap_dict[section_key] = items
        return snap_dict, created_id

    target_id = str(op.get("resource_id") or "")
    replaced = False
    for idx, item in enumerate(items):
        if str(item.get("id") or "") == target_id:
            items[idx] = _normalize_demo_item(resource_type, target_id, payload, snap_dict, existing=item)
            replaced = True
            break
    if not replaced and target_id:
        items.append(_normalize_demo_item(resource_type, target_id, payload, snap_dict, existing=op.get("previous_state")))
    snap_dict[section_key] = items
    return snap_dict, None


def _rollback_op_on_demo_snapshot(snap_dict: dict[str, Any], op: dict[str, Any]) -> dict[str, Any]:
    resource_type = op["resource_type"]
    section_key = SNAPSHOT_SECTION_MAP[resource_type]
    items = list(snap_dict.get(section_key) or [])

    if op.get("action") == "CREATE" and op.get("created_id"):
        cid = str(op["created_id"])
        snap_dict[section_key] = [item for item in items if str(item.get("id") or "") != cid]
        return snap_dict

    if op.get("action") == "UPDATE" and op.get("resource_id") and op.get("previous_state") is not None:
        rid = str(op["resource_id"])
        prev_item = copy.deepcopy(op["previous_state"])
        for idx, item in enumerate(items):
            if str(item.get("id") or "") == rid:
                items[idx] = prev_item
                break
        else:
            items.append(prev_item)
        snap_dict[section_key] = items
    return snap_dict


def _persist_demo_snapshot_and_reaudit(
    db: Session,
    site: Site,
    prev_snap: Snapshot | None,
    prev_snap_dict: dict[str, Any],
    next_snap_dict: dict[str, Any],
    actor: str,
) -> None:
    score_before = site.latest_score
    validated = NormalizedSiteSnapshot.model_validate(next_snap_dict).model_dump()
    snap_hash = compute_snapshot_hash(validated)
    new_snap = Snapshot(
        site_id=site.id,
        normalized_payload_json=validated,
        summary_hash=snap_hash,
    )
    db.add(new_snap)
    db.flush()

    diff_row: SnapshotDiff | None = None
    if prev_snap is not None:
        changes = diff_snapshots(prev_snap_dict, validated)
        diff_row = SnapshotDiff(
            site_id=site.id,
            from_snapshot_id=prev_snap.id,
            to_snapshot_id=new_snap.id,
            added_count=sum(1 for c in changes if c.change_type == "added"),
            removed_count=sum(1 for c in changes if c.change_type == "removed"),
            changed_count=sum(1 for c in changes if c.change_type == "changed"),
            score_before=score_before,
            score_after=None,
            actor=actor,
            changes_json=[c.model_dump() for c in changes],
        )
        db.add(diff_row)
        db.flush()

    run = re_audit_site_from_latest_snapshot(db, site)
    if diff_row is not None:
        diff_row.score_after = run.score if run else site.latest_score
        db.commit()


def _unredact_from_template(op_payload: dict[str, Any], template_payload: dict[str, Any] | None) -> dict[str, Any]:
    """Restore redacted secret values in memory for live API calls when the template still exists."""
    if not isinstance(op_payload, dict) or not isinstance(template_payload, dict):
        return copy.deepcopy(op_payload)
    merged = copy.deepcopy(op_payload)
    for key, val in merged.items():
        if val == "***REDACTED***" and key in template_payload:
            merged[key] = copy.deepcopy(template_payload[key])
        elif isinstance(val, dict) and isinstance(template_payload.get(key), dict):
            merged[key] = _unredact_from_template(val, template_payload[key])
    return merged


def _extract_created_id(body: Any) -> str | None:
    if not isinstance(body, dict):
        return None
    if body.get("id"):
        return str(body["id"])
    data = body.get("data")
    if isinstance(data, dict) and data.get("id"):
        return str(data["id"])
    if isinstance(data, list) and data and isinstance(data[0], dict) and data[0].get("id"):
        return str(data[0]["id"])
    return None


def _sanitize_error(message: str, api_key: str) -> str:
    if api_key and api_key in message:
        return message.replace(api_key, "***REDACTED***")
    return message


def _site_manager_auth(site: Site) -> tuple[str, str, dict[str, str]]:
    vault = SecretVault(get_settings().encryption_key)
    creds = vault.decrypt_dict(site.connector.encrypted_credentials) if site.connector.encrypted_credentials else {}
    api_key = str(creds.get("api_key") or "")
    base_url = (site.connector.base_url or "https://api.ui.com").rstrip("/")
    headers = {
        "X-API-KEY": api_key,
        "Accept": "application/json",
        "Content-Type": "application/json",
    }
    return api_key, base_url, headers


def _mark_job_failed(
    db: Session,
    job: ChangeJob,
    message: str,
    api_key: str = "",
    applied_ops: list[dict[str, Any]] | None = None,
) -> ChangeJob:
    if applied_ops is not None:
        job.applied_ops_json = redact_secrets(applied_ops)
    job.status = "failed"
    job.error_message = _sanitize_error(message, api_key)
    db.commit()
    db.refresh(job)
    return job


async def _fetch_all_site_manager_sites(
    client: httpx.AsyncClient,
    base_url: str,
    headers: dict[str, str],
) -> list[dict[str, Any]]:
    from urllib.parse import quote

    sites_data: list[dict[str, Any]] = []
    seen_tokens: set[str] = set()
    next_token: str | None = None

    for _ in range(100):
        url = f"{base_url}/v1/sites" if not next_token else f"{base_url}/v1/sites?nextToken={quote(next_token, safe='')}"
        sites_resp = await client.request("GET", url, headers=headers)
        if not sites_resp.is_success:
            raise RuntimeError(f"Failed to query /v1/sites (HTTP {sites_resp.status_code})")
        body = sites_resp.json()
        sites_data.extend(_extract_data_list(body))
        if not isinstance(body, dict):
            break
        token = str(body.get("nextToken") or "").strip()
        if not token or token in seen_tokens:
            break
        seen_tokens.add(token)
        next_token = token

    return sites_data


async def _resolve_site_proxy_url(
    client: httpx.AsyncClient,
    base_url: str,
    headers: dict[str, str],
    external_site_id: str,
) -> str:
    sites_data = await _fetch_all_site_manager_sites(client, base_url, headers)
    matched_site = next(
        (s for s in sites_data if str(s.get("siteId") or s.get("id")) == str(external_site_id)),
        None,
    )
    if not matched_site:
        raise RuntimeError(f"Site '{external_site_id}' not found in /v1/sites")

    console_id = str(matched_site.get("hostId") or "")
    if not console_id:
        raise RuntimeError(f"Missing hostId/consoleId for site '{external_site_id}'")

    site_ref = str(_as_dict(matched_site.get("meta")).get("name") or "default").lower()
    proxy_base = f"{base_url}/v1/connector/consoles/{console_id}/proxy/network/integration/v1"
    integ_resp = await client.request("GET", f"{proxy_base}/sites?limit=100", headers=headers)
    if not integ_resp.is_success:
        raise RuntimeError(f"Failed to query integration sites (HTTP {integ_resp.status_code})")

    net_sites = _extract_data_list(integ_resp.json())
    matched_ns = next(
        (
            ns
            for ns in net_sites
            if str(ns.get("internalReference") or ns.get("name") or "").lower() == site_ref
            or str(ns.get("id") or "") == str(external_site_id)
        ),
        None,
    )
    if not matched_ns and len(net_sites) == 1:
        matched_ns = net_sites[0]
    if not matched_ns or not matched_ns.get("id"):
        raise RuntimeError(f"Integration site '{site_ref}' not found on console '{console_id}'")

    integration_site_id = str(matched_ns["id"])
    return f"{proxy_base}/sites/{integration_site_id}"


async def apply_change_job(
    db: Session,
    job: ChangeJob,
    actor_email: str,
    http_client: httpx.AsyncClient | None = None,
) -> ChangeJob:
    if job.status != "preview":
        raise ValueError(f"Change job {job.id} cannot be applied from status '{job.status}'")

    site = job.site or db.get(Site, job.site_id)
    if not site:
        raise ValueError(f"Target site {job.site_id} not found")

    prev_snap = _latest_site_snapshot(db, site.id)
    prev_snap_dict = copy.deepcopy(prev_snap.normalized_payload_json) if prev_snap else _empty_snapshot_dict(site)
    job.pre_change_snapshot_json = redact_secrets(copy.deepcopy(prev_snap_dict))

    template_payload = job.template.payload_json if job.template else None
    planned_ops = list(job.planned_ops_json or [])

    if site.connector.provider_type == "demo":
        next_snap_dict = copy.deepcopy(prev_snap_dict)
        applied_ops: list[dict[str, Any]] = []
        for op in planned_ops:
            exec_payload = _unredact_from_template(op.get("payload") or {}, template_payload)
            next_snap_dict, created_id = _apply_op_to_demo_snapshot(next_snap_dict, op, exec_payload)
            applied_ops.append(
                {
                    **op,
                    "created_id": created_id,
                    "status_code": 201 if op.get("action") == "CREATE" else 200,
                }
            )

        _persist_demo_snapshot_and_reaudit(
            db,
            site,
            prev_snap,
            prev_snap_dict,
            next_snap_dict,
            actor=f"template:{actor_email}",
        )
        job.applied_ops_json = redact_secrets(applied_ops)
        job.status = "applied"
        job.applied_at = utcnow()
        job.error_message = None
        db.commit()
        db.refresh(job)
        return job

    if site.connector.provider_type == "unifi_site_manager":
        api_key, base_url, headers = _site_manager_auth(site)
        if not api_key:
            return _mark_job_failed(db, job, "UniFi Site Manager connector is missing 'api_key'.")

        vault = SecretVault(get_settings().encryption_key)
        applied_ops = []
        owns_client = http_client is None
        client = http_client or httpx.AsyncClient(verify=site.connector.verify_tls, timeout=25.0, headers=headers)
        try:
            site_proxy_url = await _resolve_site_proxy_url(client, base_url, headers, site.external_site_id)

            for op in planned_ops:
                method = str(op.get("method") or ("POST" if op.get("action") == "CREATE" else "PUT")).upper()
                endpoint = str(op.get("endpoint") or "")
                url = f"{site_proxy_url}/{endpoint}"

                prev_state = op.get("previous_state")
                encrypted_prev_state: str | None = None
                if op.get("action") == "UPDATE":
                    if not endpoint:
                        return _mark_job_failed(
                            db,
                            job,
                            "Live UPDATE op is missing target resource endpoint.",
                            api_key=api_key,
                            applied_ops=applied_ops,
                        )
                    live_get = await client.request("GET", url, headers=headers)
                    if not live_get.is_success:
                        return _mark_job_failed(
                            db,
                            job,
                            f"Pre-update GET failed (HTTP {live_get.status_code}) on {endpoint}: {live_get.text[:300]}",
                            api_key=api_key,
                            applied_ops=applied_ops,
                        )
                    live_body = live_get.json() if live_get.content else None
                    raw_prev = (
                        live_body.get("data")
                        if isinstance(live_body, dict) and isinstance(live_body.get("data"), dict)
                        else live_body
                    )
                    if not isinstance(raw_prev, dict) or not raw_prev:
                        return _mark_job_failed(
                            db,
                            job,
                            f"Pre-update GET on {endpoint} returned an empty or invalid resource payload.",
                            api_key=api_key,
                            applied_ops=applied_ops,
                        )
                    prev_state = raw_prev
                    encrypted_prev_state = vault.encrypt_dict(raw_prev)

                send_payload = _unredact_from_template(op.get("payload") or {}, template_payload)
                resp = await client.request(method, url, json=send_payload, headers=headers)
                if not resp.is_success:
                    return _mark_job_failed(
                        db,
                        job,
                        f"HTTP {resp.status_code} on {method} {endpoint}: {resp.text[:300]}",
                        api_key=api_key,
                        applied_ops=applied_ops,
                    )

                resp_body = resp.json() if resp.content else {}
                created_id = _extract_created_id(resp_body) if op.get("action") == "CREATE" else None
                applied_entry: dict[str, Any] = {
                    **op,
                    "previous_state": prev_state,
                    "created_id": created_id,
                    "status_code": resp.status_code,
                }
                if encrypted_prev_state is not None:
                    applied_entry["encrypted_previous_state"] = encrypted_prev_state
                applied_ops.append(applied_entry)

            job.applied_ops_json = redact_secrets(applied_ops)
            job.status = "applied"
            job.applied_at = utcnow()
            job.error_message = None
            db.commit()

            if http_client is None:
                try:
                    await sync_connector(db, site.connector, actor=f"template:{actor_email}")
                except Exception:
                    logger.warning(
                        "Post-apply sync failed for connector %s (job %s)",
                        site.connector_id,
                        job.id,
                        exc_info=True,
                    )
                    try:
                        db.rollback()
                    except Exception:
                        pass

            db.refresh(job)
            return job
        except Exception as exc:
            return _mark_job_failed(db, job, str(exc), api_key=api_key, applied_ops=applied_ops)
        finally:
            if owns_client:
                await client.aclose()

    raise ValueError(f"Unsupported connector provider_type '{site.connector.provider_type}'")


async def rollback_change_job(
    db: Session,
    job: ChangeJob,
    actor_email: str,
    http_client: httpx.AsyncClient | None = None,
) -> ChangeJob:
    if job.status not in {"applied", "failed"} or not job.applied_ops_json:
        raise ValueError(
            f"Change job {job.id} cannot be rolled back from status '{job.status}'"
        )

    site = job.site or db.get(Site, job.site_id)
    if not site:
        raise ValueError(f"Target site {job.site_id} not found")

    applied_ops = list(job.applied_ops_json or [])

    if site.connector.provider_type == "demo":
        prev_snap = _latest_site_snapshot(db, site.id)
        prev_snap_dict = copy.deepcopy(prev_snap.normalized_payload_json) if prev_snap else _empty_snapshot_dict(site)
        next_snap_dict = copy.deepcopy(prev_snap_dict)

        for op in reversed(applied_ops):
            next_snap_dict = _rollback_op_on_demo_snapshot(next_snap_dict, op)

        _persist_demo_snapshot_and_reaudit(
            db,
            site,
            prev_snap,
            prev_snap_dict,
            next_snap_dict,
            actor=f"rollback:{actor_email}",
        )
        job.status = "rolled_back"
        job.rolled_back_at = utcnow()
        job.error_message = None
        db.commit()
        db.refresh(job)
        return job

    if site.connector.provider_type == "unifi_site_manager":
        api_key, base_url, headers = _site_manager_auth(site)
        if not api_key:
            return _mark_job_failed(db, job, "UniFi Site Manager connector is missing 'api_key'.")

        vault = SecretVault(get_settings().encryption_key)
        owns_client = http_client is None
        client = http_client or httpx.AsyncClient(verify=site.connector.verify_tls, timeout=25.0, headers=headers)
        try:
            site_proxy_url = await _resolve_site_proxy_url(client, base_url, headers, site.external_site_id)

            for op in reversed(applied_ops):
                path = RESOURCE_ENDPOINTS.get(str(op.get("resource_type") or ""))
                if not path:
                    continue
                if op.get("action") == "CREATE" and op.get("created_id"):
                    endpoint = f"{path}/{op['created_id']}"
                    resp = await client.request("DELETE", f"{site_proxy_url}/{endpoint}", headers=headers)
                    if not resp.is_success:
                        return _mark_job_failed(
                            db,
                            job,
                            f"Rollback HTTP {resp.status_code} on DELETE {endpoint}: {resp.text[:300]}",
                            api_key=api_key,
                        )
                elif op.get("action") == "UPDATE" and op.get("resource_id"):
                    endpoint = f"{path}/{op['resource_id']}"
                    if op.get("encrypted_previous_state"):
                        rollback_payload = vault.decrypt_dict(str(op["encrypted_previous_state"]))
                    elif op.get("previous_state") is not None:
                        rollback_payload = op["previous_state"]
                    else:
                        return _mark_job_failed(
                            db,
                            job,
                            f"Rollback aborted on PUT {endpoint}: missing pre-change state.",
                            api_key=api_key,
                        )
                    resp = await client.request(
                        "PUT",
                        f"{site_proxy_url}/{endpoint}",
                        json=rollback_payload,
                        headers=headers,
                    )
                    if not resp.is_success:
                        return _mark_job_failed(
                            db,
                            job,
                            f"Rollback HTTP {resp.status_code} on PUT {endpoint}: {resp.text[:300]}",
                            api_key=api_key,
                        )

            job.status = "rolled_back"
            job.rolled_back_at = utcnow()
            job.error_message = None
            db.commit()

            if http_client is None:
                try:
                    await sync_connector(db, site.connector, actor=f"rollback:{actor_email}")
                except Exception:
                    logger.warning(
                        "Post-rollback sync failed for connector %s (job %s)",
                        site.connector_id,
                        job.id,
                        exc_info=True,
                    )
                    try:
                        db.rollback()
                    except Exception:
                        pass

            db.refresh(job)
            return job
        except Exception as exc:
            return _mark_job_failed(db, job, str(exc), api_key=api_key)
        finally:
            if owns_client:
                await client.aclose()

    raise ValueError(f"Unsupported connector provider_type '{site.connector.provider_type}'")

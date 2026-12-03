from __future__ import annotations

import hashlib
import json
from typing import Any

from ..schemas import DriftChange


def compute_snapshot_hash(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def diff_snapshots(previous: dict[str, Any], current: dict[str, Any]) -> list[DriftChange]:
    """Compare two normalized UniFi site snapshots across all key configuration sections."""
    changes: list[DriftChange] = []

    list_sections = [
        ("devices", "id", "name", {"status", "firmware_version", "ip", "stp_enabled", "radio_24_channel", "radio_5_channel"}),
        ("networks", "id", "name", {"vlan_id", "subnet", "client_isolation", "network_isolation", "mdns_enabled", "dhcp_dns_servers"}),
        ("wlans", "id", "name", {"enabled", "security", "wpa_mode", "is_guest", "client_isolation", "network_id"}),
        ("firewall_rules", "id", "name", {"enabled", "ruleset", "action", "source", "destination", "dst_port", "protocol"}),
        ("firewall_zones", "id", "name", {"origin", "network_ids"}),
        ("acl_rules", "id", "name", {"enabled", "action", "source", "destination", "protocol"}),
        ("dns_policies", "id", "name", {"enabled", "record_type", "domain", "target", "ttl"}),
    ]

    for section, id_key, name_key, tracked_fields in list_sections:
        prev_items = {str(item[id_key]): item for item in previous.get(section, [])}
        curr_items = {str(item[id_key]): item for item in current.get(section, [])}

        for item_id, item in curr_items.items():
            if item_id not in prev_items:
                changes.append(
                    DriftChange(
                        section=section,
                        change_type="added",
                        resource_id=item_id,
                        resource_name=str(item.get(name_key) or item_id),
                        details={"after": item},
                    )
                )
            else:
                old = prev_items[item_id]
                field_diffs: dict[str, Any] = {}
                for field in tracked_fields:
                    if old.get(field) != item.get(field):
                        field_diffs[field] = {"before": old.get(field), "after": item.get(field)}
                if field_diffs:
                    changes.append(
                        DriftChange(
                            section=section,
                            change_type="changed",
                            resource_id=item_id,
                            resource_name=str(item.get(name_key) or item_id),
                            details=field_diffs,
                        )
                    )

        for item_id, old in prev_items.items():
            if item_id not in curr_items:
                changes.append(
                    DriftChange(
                        section=section,
                        change_type="removed",
                        resource_id=item_id,
                        resource_name=str(old.get(name_key) or item_id),
                        details={"before": old},
                    )
                )

    # Site settings comparison
    prev_settings = previous.get("settings", {})
    curr_settings = current.get("settings", {})
    settings_diff: dict[str, Any] = {}
    for key in set(prev_settings.keys()) | set(curr_settings.keys()):
        if prev_settings.get(key) != curr_settings.get(key):
            settings_diff[key] = {"before": prev_settings.get(key), "after": curr_settings.get(key)}
    if settings_diff:
        changes.append(
            DriftChange(
                section="settings",
                change_type="changed",
                resource_id="site_settings",
                resource_name="Global Site Settings",
                details=settings_diff,
            )
        )

    return changes

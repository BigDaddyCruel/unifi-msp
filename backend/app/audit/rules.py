from __future__ import annotations

import ipaddress
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Callable

from ..schemas import NormalizedFirewallRule, NormalizedSiteSnapshot, PolicySettings


@dataclass
class RawFinding:
    rule_id: str
    category: str  # network_vlan | firewall_mgmt | device_firmware | wireless_rf | config_drift
    severity: str  # critical | high | medium | low | info
    resource_type: str
    resource_id: str
    resource_name: str
    title: str
    description: str
    remediation_steps: str
    evidence_json: dict[str, Any] = field(default_factory=dict)


RuleFunc = Callable[[NormalizedSiteSnapshot, PolicySettings], list[RawFinding]]


# ---------- Pack 1: Network & VLAN Hygiene ----------

def rule_guest_vlan_isolation(snap: NormalizedSiteSnapshot, _policy: PolicySettings) -> list[RawFinding]:
    findings: list[RawFinding] = []
    for net in snap.networks:
        if net.purpose == "guest" and (not net.client_isolation or not net.network_isolation):
            findings.append(
                RawFinding(
                    rule_id="NET-001",
                    category="network_vlan",
                    severity="high",
                    resource_type="network",
                    resource_id=net.id,
                    resource_name=net.name,
                    title=f"Guest network '{net.name}' lacks full isolation",
                    description="Guest networks should enforce both Layer-2 client isolation and network/VLAN isolation to prevent lateral access into corporate subnets.",
                    remediation_steps=(
                        f"In UniFi Network > Settings > Networks > {net.name}: enable 'Isolate Network' "
                        "and confirm client isolation is enabled on the associated Guest SSID."
                    ),
                    evidence_json={
                        "vlan_id": net.vlan_id,
                        "client_isolation": net.client_isolation,
                        "network_isolation": net.network_isolation,
                    },
                )
            )
    return findings


def rule_iot_vlan_isolation(snap: NormalizedSiteSnapshot, _policy: PolicySettings) -> list[RawFinding]:
    findings: list[RawFinding] = []
    for net in snap.networks:
        if net.purpose == "iot" and not net.network_isolation:
            findings.append(
                RawFinding(
                    rule_id="NET-002",
                    category="network_vlan",
                    severity="high",
                    resource_type="network",
                    resource_id=net.id,
                    resource_name=net.name,
                    title=f"IoT/OT network '{net.name}' is not isolated from corporate VLANs",
                    description="IoT, camera, and imaging networks frequently run unpatched embedded firmware and must be segmented from corporate workstations and servers.",
                    remediation_steps=(
                        f"In UniFi Network > Settings > Networks > {net.name}: enable 'Isolate Network' "
                        "or place the VLAN in an isolated Firewall Zone with explicit allow rules only for required management hosts."
                    ),
                    evidence_json={"vlan_id": net.vlan_id, "subnet": net.subnet},
                )
            )
    return findings


def rule_mdns_on_untrusted_vlan(snap: NormalizedSiteSnapshot, _policy: PolicySettings) -> list[RawFinding]:
    findings: list[RawFinding] = []
    for net in snap.networks:
        if net.purpose == "guest" and net.mdns_enabled:
            findings.append(
                RawFinding(
                    rule_id="NET-003",
                    category="network_vlan",
                    severity="medium",
                    resource_type="network",
                    resource_id=net.id,
                    resource_name=net.name,
                    title=f"mDNS reflection enabled on guest network '{net.name}'",
                    description="Reflecting mDNS onto guest networks leaks internal device names/services (printers, AirPlay, workstations) to untrusted visitors.",
                    remediation_steps=f"In UniFi Network > Settings > Networks > {net.name}: disable mDNS / multicast DNS reflection.",
                    evidence_json={"vlan_id": net.vlan_id, "mdns_enabled": True},
                )
            )
    return findings


def rule_unapproved_dns_resolvers(snap: NormalizedSiteSnapshot, policy: PolicySettings) -> list[RawFinding]:
    findings: list[RawFinding] = []
    approved = set(policy.approved_dns_servers)
    if not approved:
        return findings

    for net in snap.networks:
        unapproved = [
            dns for dns in net.dhcp_dns_servers
            if dns not in approved and not _is_rfc1918(dns)
        ]
        if unapproved:
            findings.append(
                RawFinding(
                    rule_id="NET-004",
                    category="network_vlan",
                    severity="medium",
                    resource_type="network",
                    resource_id=net.id,
                    resource_name=net.name,
                    title=f"Unapproved external DNS resolvers on '{net.name}'",
                    description=f"DHCP hands out external DNS servers ({', '.join(unapproved)}) that are outside the MSP Policy Profile.",
                    remediation_steps=(
                        f"In UniFi Network > Settings > Networks > {net.name} > DHCP Service Management: "
                        f"set DNS servers to approved MSP resolvers ({', '.join(sorted(approved))}) or internal AD/DNS servers."
                    ),
                    evidence_json={"unapproved_dns": unapproved, "approved_dns": sorted(approved)},
                )
            )
    return findings


def _is_rfc1918(ip: str) -> bool:
    return ip.startswith("10.") or ip.startswith("192.168.") or any(
        ip.startswith(f"172.{octet}.") for octet in range(16, 32)
    )


def _is_public_ipv4(value: str) -> bool:
    try:
        addr = ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    return (
        addr.version == 4
        and not addr.is_private
        and not addr.is_loopback
        and not addr.is_link_local
        and not addr.is_reserved
        and not addr.is_multicast
        and not addr.is_unspecified
    )


def _is_return_rule(rule: NormalizedFirewallRule) -> bool:
    return rule.is_return_traffic or "established" in rule.name.lower() or "related" in rule.name.lower()


def _zone_pair_key(rule: NormalizedFirewallRule) -> tuple[str, str]:
    if rule.src_zone or rule.dst_zone:
        return ((rule.src_zone or rule.ruleset).strip().lower(), (rule.dst_zone or "").strip().lower())
    if rule.ruleset.upper().startswith("ZONE:") and "->" in rule.ruleset:
        pair = rule.ruleset[5:].split("->", 1)
        return (pair[0].strip().lower(), pair[1].strip().lower())
    return (rule.ruleset.strip().lower(), "")


def _parse_ports(dst_port: str) -> set[str]:
    return {p.strip() for p in (dst_port or "").split(",") if p.strip()}


def rule_untrusted_dns_bypass(snap: NormalizedSiteSnapshot, _policy: PolicySettings) -> list[RawFinding]:
    untrusted_nets = [n for n in snap.networks if n.purpose in {"guest", "iot"}]
    if not untrusted_nets:
        return []
    has_user_rules = any(r.origin.upper() == "USER_DEFINED" for r in snap.firewall_rules) or len(snap.acl_rules) > 0
    if not has_user_rules:
        return []

    for rule in snap.firewall_rules:
        if not rule.enabled:
            continue
        ports = _parse_ports(rule.dst_port)
        if ("53" in ports or "853" in ports) and rule.action.strip().lower() in {"drop", "reject", "block"}:
            src_z, dst_z = _zone_pair_key(rule)
            if src_z != "external" and dst_z in {"", "external", "any"}:
                return []

    return [
        RawFinding(
            rule_id="NET-005",
            category="network_vlan",
            severity="medium",
            resource_type="network",
            resource_id=snap.external_site_id,
            resource_name=snap.site_name,
            title="Untrusted VLANs lack outbound DNS (53/853) bypass block",
            description=(
                "Guest or IoT networks exist alongside custom firewall/ACL rules without an explicit "
                "rule blocking direct outbound DNS (ports 53/853) to External resolvers."
            ),
            remediation_steps=(
                "Create an enabled Zone-Based Firewall policy blocking TCP/UDP ports 53 and 853 from "
                "Guest/Hotspot/IoT/DMZ zones to External, or enforce gateway DNS interception."
            ),
            evidence_json={"untrusted_networks": [n.name for n in untrusted_nets]},
        )
    ]


def rule_unapproved_dns_policies(snap: NormalizedSiteSnapshot, policy: PolicySettings) -> list[RawFinding]:
    findings: list[RawFinding] = []
    approved = set(policy.approved_dns_servers)
    for dp in snap.dns_policies:
        if not dp.enabled:
            continue
        if dp.record_type.strip().upper() not in {"A", "A_RECORD", "FORWARD_DOMAIN"}:
            continue
        target = dp.target.strip()
        if _is_public_ipv4(target) and target not in approved:
            findings.append(
                RawFinding(
                    rule_id="NET-006",
                    category="network_vlan",
                    severity="medium",
                    resource_type="dns_policy",
                    resource_id=dp.id,
                    resource_name=dp.name or dp.domain or dp.id,
                    title=f"Unapproved external DNS policy override '{dp.name or dp.domain}'",
                    description=f"DNS policy ({dp.record_type}) for '{dp.domain}' targets unapproved public IP '{target}'.",
                    remediation_steps=(
                        f"Update DNS policy '{dp.name or dp.domain}' to point to an approved MSP resolver "
                        "or internal DNS server."
                    ),
                    evidence_json={"record_type": dp.record_type, "domain": dp.domain, "target": target},
                )
            )
    return findings


def rule_corporate_missing_dhcp_dns(snap: NormalizedSiteSnapshot, _policy: PolicySettings) -> list[RawFinding]:
    findings: list[RawFinding] = []
    for net in snap.networks:
        if net.purpose == "corporate" and len(net.dhcp_dns_servers) == 0 and net.subnet != "":
            findings.append(
                RawFinding(
                    rule_id="NET-007",
                    category="network_vlan",
                    severity="low",
                    resource_type="network",
                    resource_id=net.id,
                    resource_name=net.name,
                    title=f"Corporate VLAN '{net.name}' missing explicit DHCP DNS servers",
                    description="No explicit DHCP DNS servers are configured; clients fall back to gateway/ISP defaults.",
                    remediation_steps=f"In UniFi Network > Settings > Networks > {net.name}: configure explicit internal or approved DHCP DNS servers.",
                    evidence_json={"vlan_id": net.vlan_id, "subnet": net.subnet},
                )
            )
    return findings


def rule_overlapping_vlan_subnets(snap: NormalizedSiteSnapshot, _policy: PolicySettings) -> list[RawFinding]:
    parsed: list[tuple[Any, ipaddress.IPv4Network | ipaddress.IPv6Network]] = []
    for net in snap.networks:
        if net.purpose == "wan" or not net.subnet.strip():
            continue
        try:
            parsed.append((net, ipaddress.ip_network(net.subnet.strip(), strict=False)))
        except ValueError:
            continue

    findings: list[RawFinding] = []
    for i in range(len(parsed)):
        net1, cidr1 = parsed[i]
        for j in range(i + 1, len(parsed)):
            net2, cidr2 = parsed[j]
            if net1.id == net2.id or cidr1.version != cidr2.version:
                continue
            if cidr1.overlaps(cidr2):
                findings.append(
                    RawFinding(
                        rule_id="NET-008",
                        category="network_vlan",
                        severity="high",
                        resource_type="network",
                        resource_id=f"{net1.id}::{net2.id}",
                        resource_name=f"{net1.name} / {net2.name}",
                        title=f"Overlapping VLAN subnets between '{net1.name}' and '{net2.name}'",
                        description=f"Subnets {cidr1} and {cidr2} overlap, causing routing ambiguity and VPN conflicts.",
                        remediation_steps="Renumber one of the overlapping VLANs to a disjoint RFC1918 CIDR block.",
                        evidence_json={
                            "network_1": net1.name,
                            "subnet_1": str(cidr1),
                            "network_2": net2.name,
                            "subnet_2": str(cidr2),
                        },
                    )
                )
    return findings


def rule_cross_zone_leakage(snap: NormalizedSiteSnapshot, _policy: PolicySettings) -> list[RawFinding]:
    findings: list[RawFinding] = []
    untrusted_zones = {"hotspot", "guest", "dmz", "iot"}
    for rule in snap.firewall_rules:
        if not rule.enabled or _is_return_rule(rule):
            continue
        if rule.action.strip().lower() not in {"accept", "allow"}:
            continue
        src_z, dst_z = _zone_pair_key(rule)
        if src_z in untrusted_zones and dst_z == "internal" and rule.dst_port.strip().lower() == "any":
            findings.append(
                RawFinding(
                    rule_id="NET-009",
                    category="network_vlan",
                    severity="critical",
                    resource_type="firewall_rule",
                    resource_id=rule.id,
                    resource_name=rule.name,
                    title=f"Unrestricted cross-zone leakage '{rule.name}' ({src_z} -> internal)",
                    description=f"Policy '{rule.name}' allows unrestricted traffic on all ports from untrusted zone '{src_z}' into Internal.",
                    remediation_steps="Remove this broad cross-zone allow rule or restrict it to explicit host IPs and required ports.",
                    evidence_json={"src_zone": src_z, "dst_zone": dst_z, "dst_port": rule.dst_port},
                )
            )
    return findings


def rule_untrusted_vlan_in_internal_zone(snap: NormalizedSiteSnapshot, _policy: PolicySettings) -> list[RawFinding]:
    findings: list[RawFinding] = []
    for net in snap.networks:
        if net.purpose in {"guest", "iot"} and (net.firewall_zone or "").strip().lower() == "internal":
            findings.append(
                RawFinding(
                    rule_id="NET-010",
                    category="network_vlan",
                    severity="high",
                    resource_type="network",
                    resource_id=net.id,
                    resource_name=net.name,
                    title=f"Untrusted {net.purpose.upper()} VLAN '{net.name}' placed in Internal zone",
                    description=f"Network '{net.name}' ({net.purpose}) is assigned to the Internal firewall zone, granting implicit east-west trust.",
                    remediation_steps=f"Move '{net.name}' into a dedicated Hotspot, IoT, or DMZ firewall zone.",
                    evidence_json={"purpose": net.purpose, "firewall_zone": net.firewall_zone, "vlan_id": net.vlan_id},
                )
            )
    return findings


def rule_permissive_acl_rules(snap: NormalizedSiteSnapshot, _policy: PolicySettings) -> list[RawFinding]:
    findings: list[RawFinding] = []
    for acl in snap.acl_rules:
        if not acl.enabled:
            continue
        if (
            acl.action.strip().lower() in {"allow", "accept"}
            and acl.source.strip().lower() == "any"
            and acl.destination.strip().lower() == "any"
            and acl.protocol.strip().lower() in {"all", "any"}
        ):
            findings.append(
                RawFinding(
                    rule_id="NET-011",
                    category="network_vlan",
                    severity="high",
                    resource_type="acl_rule",
                    resource_id=acl.id,
                    resource_name=acl.name,
                    title=f"Overly permissive Any-to-Any ACL rule '{acl.name}'",
                    description="An enabled L2/L3 ACL allows all protocols from Any source to Any destination, bypassing segmentation.",
                    remediation_steps=f"Restrict or delete ACL rule '{acl.name}' to enforce least-privilege VLAN/host access.",
                    evidence_json=acl.model_dump(),
                )
            )
    return findings


# ---------- Pack 2: Firewall & Management Exposure ----------

def rule_ips_disabled(snap: NormalizedSiteSnapshot, _policy: PolicySettings) -> list[RawFinding]:
    mode = (snap.settings.ips_mode or "").lower()
    if mode not in {"disabled", "off", "none"}:
        return []
    return [
        RawFinding(
            rule_id="FW-006",
            category="firewall_mgmt",
            severity="medium",
            resource_type="site_settings",
            resource_id=snap.external_site_id,
            resource_name=snap.site_name,
            title="Gateway Intrusion Prevention (IPS/IDS) is disabled",
            description="Gateway threat detection/prevention is turned off, reducing visibility and blocking of known exploit signatures and C2 traffic.",
            remediation_steps="In UniFi Network > Settings > Security > Protection: enable Suspicious Activity (IPS or IDS) on the client gateway.",
            evidence_json={"ips_mode": snap.settings.ips_mode},
        )
    ]


def rule_broad_firewall_allows(snap: NormalizedSiteSnapshot, _policy: PolicySettings) -> list[RawFinding]:
    findings: list[RawFinding] = []
    risky_ports = {"22", "23", "3389", "445", "5900"}
    for rule in snap.firewall_rules:
        if not rule.enabled or rule.action != "accept":
            continue
        if rule.ruleset in {"WAN_IN", "WAN_LOCAL"}:
            ports = {p.strip() for p in rule.dst_port.split(",") if p.strip()}
            if "established" in rule.name.lower() or "related" in rule.name.lower():
                continue
            if rule.source == "any" and (rule.dst_port == "any" or ports.intersection(risky_ports)):
                findings.append(
                    RawFinding(
                        rule_id="FW-003",
                        category="firewall_mgmt",
                        severity="critical",
                        resource_type="firewall_rule",
                        resource_id=rule.id,
                        resource_name=rule.name,
                        title=f"High-risk inbound WAN rule '{rule.name}'",
                        description=f"Rule '{rule.name}' allows inbound {rule.ruleset} traffic from ANY source to sensitive port(s) '{rule.dst_port}'.",
                        remediation_steps=(
                            f"In UniFi Network > Settings > Security > Firewall: remove or restrict '{rule.name}' "
                            "to explicit source IPs, or replace direct port exposure with VPN/Zero-Trust access."
                        ),
                        evidence_json=rule.model_dump(),
                    )
                )
        elif rule.ruleset == "LAN_IN" and rule.source == "any" and rule.destination == "any" and rule.dst_port == "any":
            findings.append(
                RawFinding(
                    rule_id="FW-004",
                    category="firewall_mgmt",
                    severity="high",
                    resource_type="firewall_rule",
                    resource_id=rule.id,
                    resource_name=rule.name,
                    title=f"Overly broad LAN_IN Any-to-Any allow rule '{rule.name}'",
                    description="An explicit Any->Any accept rule on LAN_IN can bypass VLAN segmentation and shadow downstream deny rules.",
                    remediation_steps=f"Audit firewall rule '{rule.name}' and scope source/destination networks and ports to least privilege.",
                    evidence_json=rule.model_dump(),
                )
            )
    return findings


def rule_auto_backup_disabled(snap: NormalizedSiteSnapshot, _policy: PolicySettings) -> list[RawFinding]:
    if snap.settings.auto_backup_enabled:
        return []
    return [
        RawFinding(
            rule_id="FW-005",
            category="firewall_mgmt",
            severity="medium",
            resource_type="site_settings",
            resource_id=snap.external_site_id,
            resource_name=snap.site_name,
            title="Automatic controller/console backups are disabled",
            description="Without scheduled backups, hardware failure or accidental misconfiguration requires rebuilding VLANs and firewall policies from scratch.",
            remediation_steps="In UniFi OS / Network > Settings > System > Backups: enable automated weekly cloud/local backups and document recovery keys in IT Glue.",
            evidence_json={"auto_backup_enabled": False},
        )
    ]


def rule_shadowed_firewall_policies(snap: NormalizedSiteSnapshot, _policy: PolicySettings) -> list[RawFinding]:
    groups: dict[tuple[str, str], list[NormalizedFirewallRule]] = defaultdict(list)
    for rule in snap.firewall_rules:
        if rule.enabled:
            groups[_zone_pair_key(rule)].append(rule)

    findings: list[RawFinding] = []
    for rules in groups.values():
        ordered = sorted(rules, key=lambda r: r.index)
        shadowing_rule: NormalizedFirewallRule | None = None
        for rule in ordered:
            if shadowing_rule is not None:
                findings.append(
                    RawFinding(
                        rule_id="FW-007",
                        category="firewall_mgmt",
                        severity="medium",
                        resource_type="firewall_rule",
                        resource_id=rule.id,
                        resource_name=rule.name,
                        title=f"Firewall policy '{rule.name}' is shadowed by '{shadowing_rule.name}'",
                        description=(
                            f"Earlier enabled rule '{shadowing_rule.name}' (index {shadowing_rule.index}) matches "
                            f"any/any/all traffic in the same zone pair, making '{rule.name}' (index {rule.index}) unreachable."
                        ),
                        remediation_steps=(
                            f"Move '{rule.name}' above '{shadowing_rule.name}' or tighten the broad rule's match criteria."
                        ),
                        evidence_json={
                            "shadowed_rule_id": rule.id,
                            "shadowed_index": rule.index,
                            "shadowing_rule_id": shadowing_rule.id,
                            "shadowing_rule_name": shadowing_rule.name,
                            "shadowing_index": shadowing_rule.index,
                        },
                    )
                )
                continue

            if (
                not _is_return_rule(rule)
                and rule.source.strip().lower() == "any"
                and rule.destination.strip().lower() == "any"
                and rule.dst_port.strip().lower() == "any"
                and rule.protocol.strip().lower() in {"all", "any"}
            ):
                shadowing_rule = rule
    return findings


def rule_conflicting_firewall_policies(snap: NormalizedSiteSnapshot, _policy: PolicySettings) -> list[RawFinding]:
    groups: dict[tuple[str, str, str, str, str, str], list[NormalizedFirewallRule]] = defaultdict(list)
    for rule in snap.firewall_rules:
        if not rule.enabled or _is_return_rule(rule) or rule.origin.upper() != "USER_DEFINED":
            continue
        sz, dz = _zone_pair_key(rule)
        key = (
            sz,
            dz,
            rule.source.strip().lower(),
            rule.destination.strip().lower(),
            rule.dst_port.strip().lower(),
            rule.protocol.strip().lower(),
        )
        groups[key].append(rule)

    findings: list[RawFinding] = []
    for rules in groups.values():
        ordered = sorted(rules, key=lambda r: r.index)
        allows = [r for r in ordered if r.action.strip().lower() in {"accept", "allow"}]
        denies = [r for r in ordered if r.action.strip().lower() in {"drop", "reject", "block"}]
        if allows and denies:
            first, target = ordered[0], ordered[-1]
            findings.append(
                RawFinding(
                    rule_id="FW-008",
                    category="firewall_mgmt",
                    severity="high",
                    resource_type="firewall_rule",
                    resource_id=target.id,
                    resource_name=target.name,
                    title=f"Conflicting firewall policies '{first.name}' and '{target.name}'",
                    description=(
                        f"Enabled user-defined policies '{first.name}' ({first.action}) and '{target.name}' ({target.action}) "
                        "match identical selectors with opposing actions."
                    ),
                    remediation_steps="Review both conflicting policies and remove or scope the unintended rule.",
                    evidence_json={
                        "allow_rule_ids": [r.id for r in allows],
                        "deny_rule_ids": [r.id for r in denies],
                    },
                )
            )
    return findings


def rule_unlogged_wan_allows(snap: NormalizedSiteSnapshot, _policy: PolicySettings) -> list[RawFinding]:
    findings: list[RawFinding] = []
    for rule in snap.firewall_rules:
        if not rule.enabled or _is_return_rule(rule) or rule.origin.upper() != "USER_DEFINED":
            continue
        is_external = rule.ruleset in {"WAN_IN", "WAN_LOCAL"} or (rule.src_zone or "").strip().lower() == "external"
        if is_external and rule.action.strip().lower() in {"accept", "allow"} and rule.logging_enabled is False:
            findings.append(
                RawFinding(
                    rule_id="FW-009",
                    category="firewall_mgmt",
                    severity="low",
                    resource_type="firewall_rule",
                    resource_id=rule.id,
                    resource_name=rule.name,
                    title=f"External/WAN allow policy '{rule.name}' has logging disabled",
                    description="Inbound External/WAN allow rules without syslog/traffic logging reduce forensic visibility during incident response.",
                    remediation_steps=f"Enable logging on firewall policy '{rule.name}'.",
                    evidence_json={"ruleset": rule.ruleset, "src_zone": rule.src_zone, "logging_enabled": False},
                )
            )
    return findings


def rule_disabled_firewall_policies(snap: NormalizedSiteSnapshot, _policy: PolicySettings) -> list[RawFinding]:
    findings: list[RawFinding] = []
    for rule in snap.firewall_rules:
        if rule.origin.upper() == "USER_DEFINED" and rule.enabled is False:
            findings.append(
                RawFinding(
                    rule_id="FW-010",
                    category="firewall_mgmt",
                    severity="info",
                    resource_type="firewall_rule",
                    resource_id=rule.id,
                    resource_name=rule.name,
                    title=f"Stale disabled firewall policy '{rule.name}'",
                    description="Disabled custom firewall policies add clutter and risk accidental re-enablement.",
                    remediation_steps=f"Verify if '{rule.name}' is still needed; if obsolete, document and delete it.",
                    evidence_json={"ruleset": rule.ruleset, "enabled": False},
                )
            )
    return findings


# ---------- Pack 3: Device & Firmware Compliance ----------

def rule_offline_devices(snap: NormalizedSiteSnapshot, _policy: PolicySettings) -> list[RawFinding]:
    findings: list[RawFinding] = []
    for dev in snap.devices:
        if dev.status != "online":
            findings.append(
                RawFinding(
                    rule_id="DEV-001",
                    category="device_firmware",
                    severity="high",
                    resource_type="device",
                    resource_id=dev.id,
                    resource_name=dev.name,
                    title=f"Device '{dev.name}' is {dev.status}",
                    description=f"{dev.model} ({dev.mac}) is currently reporting status '{dev.status}'.",
                    remediation_steps=f"Verify power/PoE and uplink cabling for '{dev.name}' ({dev.ip}) and confirm whether it was intentionally decommissioned.",
                    evidence_json={"model": dev.model, "mac": dev.mac, "status": dev.status, "ip": dev.ip},
                )
            )
    return findings


def rule_firmware_and_eol(snap: NormalizedSiteSnapshot, policy: PolicySettings) -> list[RawFinding]:
    findings: list[RawFinding] = []
    for dev in snap.devices:
        if dev.is_eol:
            findings.append(
                RawFinding(
                    rule_id="DEV-002",
                    category="device_firmware",
                    severity="high",
                    resource_type="device",
                    resource_id=dev.id,
                    resource_name=dev.name,
                    title=f"End-of-Life hardware detected: '{dev.name}' ({dev.model})",
                    description="EOL hardware no longer receives security patches and creates lifecycle risk for the client.",
                    remediation_steps=f"Add hardware refresh quote for '{dev.name}' ({dev.model}) to the client's upcoming QBR / HaloPSA opportunity.",
                    evidence_json={"model": dev.model, "firmware": dev.firmware_version, "is_eol": True},
                )
            )
        if dev.firmware_upgradable:
            avail_suffix = f" -> {dev.firmware_available_version}" if dev.firmware_available_version else ""
            overdue = dev.firmware_age_days >= policy.max_firmware_age_days
            findings.append(
                RawFinding(
                    rule_id="DEV-003",
                    category="device_firmware",
                    severity="medium" if overdue else "low",
                    resource_type="device",
                    resource_id=dev.id,
                    resource_name=dev.name,
                    title=(
                        f"Outdated firmware on '{dev.name}' ({dev.firmware_version}{avail_suffix})"
                        if overdue
                        else f"Firmware update available on '{dev.name}' ({dev.firmware_version or 'unknown'}{avail_suffix})"
                    ),
                    description=(
                        f"Device firmware has an available update and exceeds the {policy.max_firmware_age_days}-day policy threshold ({dev.firmware_age_days} days old)."
                        if overdue
                        else f"A newer UniFi firmware release{f' ({dev.firmware_available_version})' if dev.firmware_available_version else ''} is available for '{dev.name}' ({dev.model})."
                    ),
                    remediation_steps=f"Schedule a maintenance window and upgrade '{dev.name}' ({dev.model}) to the latest stable UniFi release after taking a fresh backup.",
                    evidence_json={
                        "firmware_version": dev.firmware_version,
                        "firmware_available_version": dev.firmware_available_version,
                        "firmware_age_days": dev.firmware_age_days,
                        "threshold_days": policy.max_firmware_age_days,
                    },
                )
            )
    return findings


def rule_switch_poe_and_stp(snap: NormalizedSiteSnapshot, policy: PolicySettings) -> list[RawFinding]:
    findings: list[RawFinding] = []
    for dev in snap.devices:
        if dev.device_type != "switch":
            continue
        if dev.stp_enabled is False:
            findings.append(
                RawFinding(
                    rule_id="DEV-004",
                    category="device_firmware",
                    severity="high",
                    resource_type="device",
                    resource_id=dev.id,
                    resource_name=dev.name,
                    title=f"STP/RSTP disabled on switch '{dev.name}'",
                    description="Disabling Spanning Tree exposes the client LAN to broadcast storms from accidental patch cable loops.",
                    remediation_steps=f"In UniFi Devices > {dev.name} > Settings > Services: enable RSTP and verify root bridge priority hierarchy.",
                    evidence_json={"stp_enabled": False},
                )
            )
        if dev.poe_budget_watts and dev.poe_consumed_watts is not None:
            used_pct = round((dev.poe_consumed_watts / dev.poe_budget_watts) * 100.0, 1)
            headroom = round(100.0 - used_pct, 1)
            if headroom < policy.min_poe_headroom_pct:
                findings.append(
                    RawFinding(
                        rule_id="DEV-005",
                        category="device_firmware",
                        severity="medium",
                        resource_type="device",
                        resource_id=dev.id,
                        resource_name=dev.name,
                        title=f"Low PoE budget headroom on '{dev.name}' ({used_pct}% used)",
                        description=f"Switch is consuming {dev.poe_consumed_watts}W of {dev.poe_budget_watts}W ({headroom}% headroom left, below the {policy.min_poe_headroom_pct}% policy minimum).",
                        remediation_steps="Redistribute PoE loads across switches or plan a higher-budget PoE switch upgrade to avoid AP/phone brownouts during boot spikes.",
                        evidence_json={
                            "poe_consumed_watts": dev.poe_consumed_watts,
                            "poe_budget_watts": dev.poe_budget_watts,
                            "used_pct": used_pct,
                        },
                    )
                )
    return findings


def rule_pending_devices(snap: NormalizedSiteSnapshot, _policy: PolicySettings) -> list[RawFinding]:
    findings: list[RawFinding] = []
    for pdev in snap.pending_devices:
        name = pdev.model or pdev.mac or pdev.id
        findings.append(
            RawFinding(
                rule_id="DEV-006",
                category="device_firmware",
                severity="medium",
                resource_type="pending_device",
                resource_id=pdev.id,
                resource_name=name,
                title=f"Unadopted pending UniFi device '{name}'",
                description=f"Pending device {pdev.model} ({pdev.mac}, IP {pdev.ip or 'unknown'}) is awaiting adoption or rogue-check.",
                remediation_steps="Adopt the pending device in UniFi Network if authorized, or disconnect and block its switch port if unexpected.",
                evidence_json=pdev.model_dump(),
            )
        )
    return findings


def rule_high_device_utilization(snap: NormalizedSiteSnapshot, _policy: PolicySettings) -> list[RawFinding]:
    findings: list[RawFinding] = []
    for dev in snap.devices:
        if dev.status != "online":
            continue
        high_cpu = dev.cpu_pct is not None and dev.cpu_pct >= 85.0
        high_mem = dev.mem_pct is not None and dev.mem_pct >= 85.0
        if high_cpu or high_mem:
            findings.append(
                RawFinding(
                    rule_id="DEV-007",
                    category="device_firmware",
                    severity="medium",
                    resource_type="device",
                    resource_id=dev.id,
                    resource_name=dev.name,
                    title=f"High resource utilization on '{dev.name}' (CPU {dev.cpu_pct or '-'}% / Mem {dev.mem_pct or '-'}%)",
                    description="Sustained CPU or memory utilization at or above 85% risks packet drops, UI instability, or unexpected reboots.",
                    remediation_steps=f"Inspect active traffic, IPS load, and connected client count on '{dev.name}' or schedule hardware sizing review.",
                    evidence_json={"cpu_pct": dev.cpu_pct, "mem_pct": dev.mem_pct},
                )
            )
    return findings


def rule_degraded_port_speed(snap: NormalizedSiteSnapshot, _policy: PolicySettings) -> list[RawFinding]:
    findings: list[RawFinding] = []
    # Most UniFi Protect cameras (G3/G4/G5) only have 10/100 Mbps PoE NICs
    cameras_by_uplink: dict[str, int] = defaultdict(int)
    for d in snap.devices:
        if d.device_type == "camera" and d.uplink_device_id:
            cameras_by_uplink[d.uplink_device_id] += 1

    for dev in snap.devices:
        raw_degraded = [
            p
            for p in dev.ports
            if p.state.strip().upper() == "UP"
            and p.max_speed_mbps is not None
            and p.max_speed_mbps >= 1000
            and p.speed_mbps is not None
            and 0 < p.speed_mbps <= 100
        ]
        if not raw_degraded:
            continue

        cam_allowance = cameras_by_uplink.get(dev.id, 0) if dev.device_type == "switch" else 0
        degraded = []
        for p in raw_degraded:
            is_sfp = "SFP" in (p.connector or "").upper()
            is_active_poe_100m = (
                p.speed_mbps == 100
                and not is_sfp
                and ((p.poe_state or "").strip().upper() == "UP" or p.poe_enabled)
            )
            if is_active_poe_100m and cam_allowance > 0:
                cam_allowance -= 1
                continue
            degraded.append(p)

        if degraded:
            severe = any(
                (p.speed_mbps is not None and p.speed_mbps <= 10)
                or dev.device_type == "gateway"
                or "SFP" in (p.connector or "").upper()
                for p in degraded
            )
            port_list = ", ".join(f"Port {p.idx} ({p.speed_mbps}/{p.max_speed_mbps} Mbps)" for p in degraded)
            findings.append(
                RawFinding(
                    rule_id="DEV-008",
                    category="device_firmware",
                    severity="medium" if severe else "low",
                    resource_type="device",
                    resource_id=dev.id,
                    resource_name=dev.name,
                    title=f"Degraded link speed on '{dev.name}': {port_list}",
                    description=(
                        "One or more Gigabit+ ports are negotiating at <=100 Mbps. On uplinks/trunks or at 10 Mbps this usually indicates a damaged Cat5e/Cat6 termination; "
                        "on switch access ports it may also be a native 10/100 endpoint (camera, printer, VoIP phone, or IoT hub)."
                    ),
                    remediation_steps=(
                        f"Verify the connected device on {port_list} for '{dev.name}'. "
                        "If it is a Gigabit device or uplink, re-terminate or replace the patch cable; if it is a native 10/100 endpoint, add a waiver."
                    ),
                    evidence_json={
                        "ports": [
                            {"idx": p.idx, "speed_mbps": p.speed_mbps, "max_speed_mbps": p.max_speed_mbps}
                            for p in degraded
                        ]
                    },
                )
            )
    return findings


def rule_wan_isp_degradation(snap: NormalizedSiteSnapshot, _policy: PolicySettings) -> list[RawFinding]:
    findings: list[RawFinding] = []
    for wan in snap.wans:
        if not wan.enabled:
            continue
        bad_loss = wan.packet_loss_pct is not None and wan.packet_loss_pct >= 2.0
        bad_lat = wan.avg_latency_ms is not None and wan.avg_latency_ms >= 80.0
        if bad_loss or bad_lat:
            findings.append(
                RawFinding(
                    rule_id="DEV-009",
                    category="device_firmware",
                    severity="medium",
                    resource_type="wan",
                    resource_id=wan.id,
                    resource_name=wan.name,
                    title=f"WAN ISP degradation on '{wan.name}' ({wan.isp_name or 'ISP'})",
                    description=(
                        f"WAN link shows degraded ISP telemetry (avg latency {wan.avg_latency_ms} ms, "
                        f"packet loss {wan.packet_loss_pct}%)."
                    ),
                    remediation_steps="Check modem/ONT signal levels, verify WAN cabling, and open an ISP carrier ticket if degradation persists.",
                    evidence_json={
                        "isp_name": wan.isp_name,
                        "avg_latency_ms": wan.avg_latency_ms,
                        "packet_loss_pct": wan.packet_loss_pct,
                    },
                )
            )
    return findings


# ---------- Pack 4: Wireless Security & Baseline RF ----------

def rule_wlan_security(snap: NormalizedSiteSnapshot, _policy: PolicySettings) -> list[RawFinding]:
    findings: list[RawFinding] = []
    for wlan in snap.wlans:
        if not wlan.enabled:
            continue
        sec = wlan.security.lower()
        mode = wlan.wpa_mode.lower()
        if sec == "open" and not wlan.is_guest:
            findings.append(
                RawFinding(
                    rule_id="WIFI-001",
                    category="wireless_rf",
                    severity="critical",
                    resource_type="wlan",
                    resource_id=wlan.id,
                    resource_name=wlan.name,
                    title=f"Unencrypted non-guest SSID '{wlan.name}'",
                    description="A non-guest SSID is broadcasting with Open security, exposing internal network access without authentication or encryption.",
                    remediation_steps=f"Immediately disable '{wlan.name}' or configure WPA2/WPA3 encryption and verify VLAN assignment.",
                    evidence_json={"security": wlan.security, "is_guest": wlan.is_guest},
                )
            )
        elif sec == "wep" or mode == "wpa1":
            findings.append(
                RawFinding(
                    rule_id="WIFI-002",
                    category="wireless_rf",
                    severity="high",
                    resource_type="wlan",
                    resource_id=wlan.id,
                    resource_name=wlan.name,
                    title=f"Legacy/weak Wi-Fi security ({wlan.wpa_mode.upper()}) on SSID '{wlan.name}'",
                    description="WEP and WPA1/TKIP are cryptographically broken and should be retired in favor of WPA2-AES or WPA3.",
                    remediation_steps=f"Upgrade SSID '{wlan.name}' to WPA2/WPA3 (AES). If legacy medical/OT devices require WPA2-only, isolate them on a dedicated VLAN.",
                    evidence_json={"security": wlan.security, "wpa_mode": wlan.wpa_mode},
                )
            )
        if wlan.is_guest and not wlan.client_isolation:
            findings.append(
                RawFinding(
                    rule_id="WIFI-003",
                    category="wireless_rf",
                    severity="medium",
                    resource_type="wlan",
                    resource_id=wlan.id,
                    resource_name=wlan.name,
                    title=f"Guest SSID '{wlan.name}' missing client isolation",
                    description="Guest wireless clients can communicate directly with each other over the shared SSID.",
                    remediation_steps=f"In UniFi Network > Settings > WiFi > {wlan.name}: enable 'Client Device Isolation'.",
                    evidence_json={"is_guest": True, "client_isolation": False},
                )
            )
    return findings


def rule_rf_baseline(snap: NormalizedSiteSnapshot, policy: PolicySettings) -> list[RawFinding]:
    findings: list[RawFinding] = []
    aps = [d for d in snap.devices if d.device_type == "ap" and d.status == "online"]

    ch24_map: dict[int, list[str]] = defaultdict(list)
    ch5_map: dict[int, list[str]] = defaultdict(list)

    for ap in aps:
        if ap.radio_24_width and ap.radio_24_width not in policy.allowed_24ghz_widths:
            findings.append(
                RawFinding(
                    rule_id="WIFI-004",
                    category="wireless_rf",
                    severity="medium",
                    resource_type="device",
                    resource_id=ap.id,
                    resource_name=ap.name,
                    title=f"AP '{ap.name}' uses {ap.radio_24_width} MHz width on 2.4 GHz",
                    description="40 MHz channels on 2.4 GHz cause severe adjacent-channel interference and degrade reliability.",
                    remediation_steps=f"In UniFi Devices > {ap.name} > Radios > 2.4 GHz: set Channel Width to 20 MHz.",
                    evidence_json={"radio_24_width": ap.radio_24_width, "channel": ap.radio_24_channel},
                )
            )
        if ap.radio_24_channel and ap.radio_24_channel not in {1, 6, 11}:
            findings.append(
                RawFinding(
                    rule_id="WIFI-005",
                    category="wireless_rf",
                    severity="medium",
                    resource_type="device",
                    resource_id=ap.id,
                    resource_name=ap.name,
                    title=f"AP '{ap.name}' uses non-standard 2.4 GHz channel {ap.radio_24_channel}",
                    description="Channels other than 1, 6, and 11 overlap neighboring channels and increase co-channel contention.",
                    remediation_steps=f"Set '{ap.name}' 2.4 GHz radio to channel 1, 6, or 11.",
                    evidence_json={"radio_24_channel": ap.radio_24_channel},
                )
            )
        if ap.tx_retry_pct is not None and ap.tx_retry_pct >= policy.max_tx_retry_pct:
            findings.append(
                RawFinding(
                    rule_id="WIFI-006",
                    category="wireless_rf",
                    severity="medium",
                    resource_type="device",
                    resource_id=ap.id,
                    resource_name=ap.name,
                    title=f"High wireless retry rate on '{ap.name}' ({ap.tx_retry_pct}%)",
                    description=f"TX retries exceed the {policy.max_tx_retry_pct}% threshold, typically caused by channel interference, sticky clients, or excessive transmit power.",
                    remediation_steps=f"Inspect RF environment on '{ap.name}', lower 2.4 GHz TX power (Low/Medium), and verify channel separation from neighboring APs.",
                    evidence_json={"tx_retry_pct": ap.tx_retry_pct, "threshold_pct": policy.max_tx_retry_pct},
                )
            )

        if ap.radio_24_channel:
            ch24_map[ap.radio_24_channel].append(ap.name)
        if ap.radio_5_channel:
            ch5_map[ap.radio_5_channel].append(ap.name)

    for ch, names in ch24_map.items():
        if len(names) >= 2:
            findings.append(
                RawFinding(
                    rule_id="WIFI-007",
                    category="wireless_rf",
                    severity="low",
                    resource_type="site_rf",
                    resource_id=f"{snap.external_site_id}-24g-ch{ch}",
                    resource_name=f"2.4 GHz Channel {ch}",
                    title=f"Multiple APs sharing 2.4 GHz channel {ch}",
                    description=f"{len(names)} APs ({', '.join(names)}) are assigned to 2.4 GHz channel {ch}, risking co-channel interference in dense floorplans.",
                    remediation_steps="Stagger adjacent AP 2.4 GHz assignments across channels 1, 6, and 11 and set 2.4 GHz TX power to Low/Medium.",
                    evidence_json={"band": "2.4GHz", "channel": ch, "aps": names},
                )
            )

    for ch, names in ch5_map.items():
        if len(names) >= 2:
            findings.append(
                RawFinding(
                    rule_id="WIFI-008",
                    category="wireless_rf",
                    severity="low",
                    resource_type="site_rf",
                    resource_id=f"{snap.external_site_id}-5g-ch{ch}",
                    resource_name=f"5 GHz Channel {ch}",
                    title=f"Multiple APs sharing 5 GHz channel {ch}",
                    description=f"{len(names)} APs ({', '.join(names)}) share 5 GHz channel {ch}.",
                    remediation_steps="Assign non-overlapping 5 GHz channels across nearby APs (e.g., 36, 44, 149, 157 or DFS channels where clean).",
                    evidence_json={"band": "5GHz", "channel": ch, "aps": names},
                )
            )

    if len(aps) >= 2:
        for ap in aps:
            tx_mode = (ap.radio_24_tx_power_mode or "").strip().lower()
            if tx_mode in {"high", "auto"}:
                findings.append(
                    RawFinding(
                        rule_id="WIFI-009",
                        category="wireless_rf",
                        severity="low",
                        resource_type="device",
                        resource_id=ap.id,
                        resource_name=ap.name,
                        title=f"Excessive 2.4 GHz TX power ('{tx_mode}') on '{ap.name}'",
                        description=f"In a multi-AP deployment ({len(aps)} APs), setting 2.4 GHz TX power to '{tx_mode}' causes sticky clients and co-channel interference.",
                        remediation_steps=f"In UniFi Devices > {ap.name} > Radios > 2.4 GHz: set Transmit Power to Low or Medium.",
                        evidence_json={"radio_24_tx_power_mode": ap.radio_24_tx_power_mode, "ap_count": len(aps)},
                    )
                )

    return findings


def rule_protect_health(snap: NormalizedSiteSnapshot, _policy: PolicySettings) -> list[RawFinding]:
    """PROT-001: Disconnected Protect cameras; PROT-002: NVR storage full (>=90%) or recording disabled."""
    findings: list[RawFinding] = []
    for cam in snap.protect_cameras:
        state_upper = (cam.state or "").upper()
        if state_upper != "CONNECTED":
            findings.append(
                RawFinding(
                    rule_id="PROT-001",
                    category="device_firmware",
                    severity="high",
                    resource_type="protect_camera",
                    resource_id=cam.id,
                    resource_name=cam.name,
                    title=f"Protect camera '{cam.name}' is {state_upper or 'DISCONNECTED'}",
                    description=(
                        f"UniFi Protect reports camera '{cam.name}' ({cam.model or cam.model_key}) "
                        f"in state '{state_upper or 'DISCONNECTED'}', indicating lost video recording or PoE link failure."
                    ),
                    remediation_steps=(
                        f"Check PoE switch port health for '{cam.name}' ({cam.ip or cam.mac or 'unknown IP'}), "
                        "power-cycle PoE if needed, and verify connectivity in UniFi Protect > UniFi Devices."
                    ),
                    evidence_json={
                        "camera_id": cam.id,
                        "state": state_upper,
                        "model": cam.model,
                        "ip": cam.ip,
                        "mac": cam.mac,
                    },
                )
            )

    nvr = snap.protect_nvr
    if nvr is not None:
        if nvr.is_recording_disabled:
            findings.append(
                RawFinding(
                    rule_id="PROT-002",
                    category="device_firmware",
                    severity="high",
                    resource_type="protect_nvr",
                    resource_id=nvr.id,
                    resource_name=nvr.name,
                    title=f"Protect NVR '{nvr.name}' has recording disabled",
                    description="UniFi Protect NVR recording is disabled, preventing video retention across cameras.",
                    remediation_steps=f"Open UniFi Protect > Settings > System on '{nvr.name}' and verify drive health and recording schedule.",
                    evidence_json={"nvr_id": nvr.id, "is_recording_disabled": True},
                )
            )
        elif nvr.storage_used_pct is not None and nvr.storage_used_pct >= 90.0:
            findings.append(
                RawFinding(
                    rule_id="PROT-002",
                    category="device_firmware",
                    severity="medium",
                    resource_type="protect_nvr",
                    resource_id=nvr.id,
                    resource_name=nvr.name,
                    title=f"Protect NVR '{nvr.name}' storage utilization high ({nvr.storage_used_pct:.1f}%)",
                    description=(
                        f"NVR storage utilization is {nvr.storage_used_pct:.1f}%, which may compress retention "
                        "below client compliance requirements if drives are undersized."
                    ),
                    remediation_steps=f"Review retention settings and drive capacity on '{nvr.name}' in UniFi Protect > Settings > Storage.",
                    evidence_json={
                        "nvr_id": nvr.id,
                        "storage_used_pct": nvr.storage_used_pct,
                        "storage_used_bytes": nvr.storage_used_bytes,
                        "storage_total_bytes": nvr.storage_total_bytes,
                    },
                )
            )

    return findings


RULE_CATALOG: list[dict[str, str]] = [
    {"rule_id": "NET-001", "category": "network_vlan", "default_severity": "high", "title": "Guest network lacks full L2/network isolation"},
    {"rule_id": "NET-002", "category": "network_vlan", "default_severity": "high", "title": "IoT/OT VLAN not isolated from corporate networks"},
    {"rule_id": "NET-003", "category": "network_vlan", "default_severity": "medium", "title": "mDNS reflection enabled on guest network"},
    {"rule_id": "NET-004", "category": "network_vlan", "default_severity": "medium", "title": "Unapproved external DHCP DNS resolvers"},
    {"rule_id": "NET-005", "category": "network_vlan", "default_severity": "medium", "title": "Untrusted zone DNS bypass risk (port 53/853 unblocked)"},
    {"rule_id": "NET-006", "category": "network_vlan", "default_severity": "medium", "title": "Unapproved external DNS policy override"},
    {"rule_id": "NET-007", "category": "network_vlan", "default_severity": "low", "title": "Corporate VLAN missing explicit DHCP DNS servers"},
    {"rule_id": "NET-008", "category": "network_vlan", "default_severity": "high", "title": "Overlapping VLAN subnets detected"},
    {"rule_id": "NET-009", "category": "network_vlan", "default_severity": "critical", "title": "Cross-zone leakage (untrusted zone -> Internal any port)"},
    {"rule_id": "NET-010", "category": "network_vlan", "default_severity": "high", "title": "Untrusted Guest/IoT VLAN assigned to Internal firewall zone"},
    {"rule_id": "NET-011", "category": "network_vlan", "default_severity": "high", "title": "Overly permissive Any-to-Any ACL rule"},
    {"rule_id": "FW-003", "category": "firewall_mgmt", "default_severity": "critical", "title": "High-risk inbound WAN / External Zone allow rule"},
    {"rule_id": "FW-004", "category": "firewall_mgmt", "default_severity": "high", "title": "Overly broad LAN / Internal Any-to-Any allow rule"},
    {"rule_id": "FW-005", "category": "firewall_mgmt", "default_severity": "medium", "title": "Automatic console cloud backups disabled"},
    {"rule_id": "FW-006", "category": "firewall_mgmt", "default_severity": "medium", "title": "Gateway Intrusion Prevention (IPS/IDS) disabled"},
    {"rule_id": "FW-007", "category": "firewall_mgmt", "default_severity": "medium", "title": "Shadowed firewall policy unreachable behind broad rule"},
    {"rule_id": "FW-008", "category": "firewall_mgmt", "default_severity": "high", "title": "Conflicting firewall policies with opposing actions"},
    {"rule_id": "FW-009", "category": "firewall_mgmt", "default_severity": "low", "title": "Unlogged External/WAN allow policy"},
    {"rule_id": "FW-010", "category": "firewall_mgmt", "default_severity": "info", "title": "Stale disabled user-defined firewall policy"},
    {"rule_id": "DEV-001", "category": "device_firmware", "default_severity": "high", "title": "Device offline or stuck adopting"},
    {"rule_id": "DEV-002", "category": "device_firmware", "default_severity": "high", "title": "End-of-Life (EOL) hardware detected"},
    {"rule_id": "DEV-003", "category": "device_firmware", "default_severity": "medium", "title": "Outdated firmware exceeding age policy"},
    {"rule_id": "DEV-004", "category": "device_firmware", "default_severity": "high", "title": "STP/RSTP disabled on managed switch"},
    {"rule_id": "DEV-005", "category": "device_firmware", "default_severity": "medium", "title": "Low PoE budget headroom on switch"},
    {"rule_id": "DEV-006", "category": "device_firmware", "default_severity": "medium", "title": "Unadopted pending UniFi device detected"},
    {"rule_id": "DEV-007", "category": "device_firmware", "default_severity": "medium", "title": "High device CPU or memory utilization (>=85%)"},
    {"rule_id": "DEV-008", "category": "device_firmware", "default_severity": "medium", "title": "Degraded Gigabit switch/gateway link speed (<=100 Mbps)"},
    {"rule_id": "DEV-009", "category": "device_firmware", "default_severity": "medium", "title": "WAN ISP latency or packet loss degradation"},
    {"rule_id": "PROT-001", "category": "device_firmware", "default_severity": "high", "title": "UniFi Protect camera disconnected"},
    {"rule_id": "PROT-002", "category": "device_firmware", "default_severity": "medium", "title": "UniFi Protect NVR storage critical or recording disabled"},
    {"rule_id": "WIFI-001", "category": "wireless_rf", "default_severity": "critical", "title": "Unencrypted Open non-guest SSID"},
    {"rule_id": "WIFI-002", "category": "wireless_rf", "default_severity": "high", "title": "Legacy/weak Wi-Fi security (WEP/WPA1)"},
    {"rule_id": "WIFI-003", "category": "wireless_rf", "default_severity": "medium", "title": "Guest SSID missing client device isolation"},
    {"rule_id": "WIFI-004", "category": "wireless_rf", "default_severity": "medium", "title": "Disallowed 2.4 GHz channel width (e.g., 40 MHz)"},
    {"rule_id": "WIFI-005", "category": "wireless_rf", "default_severity": "medium", "title": "Non-standard 2.4 GHz channel (outside 1/6/11)"},
    {"rule_id": "WIFI-006", "category": "wireless_rf", "default_severity": "medium", "title": "High wireless TX retry rate on AP"},
    {"rule_id": "WIFI-007", "category": "wireless_rf", "default_severity": "low", "title": "Multiple APs sharing same 2.4 GHz channel"},
    {"rule_id": "WIFI-008", "category": "wireless_rf", "default_severity": "low", "title": "Multiple APs sharing same 5 GHz channel"},
    {"rule_id": "WIFI-009", "category": "wireless_rf", "default_severity": "low", "title": "Excessive 2.4 GHz TX power (high/auto) in multi-AP site"},
    {"rule_id": "DRIFT-001", "category": "config_drift", "default_severity": "medium", "title": "Configuration drift detected between snapshots"},
]

ALL_RULES: list[RuleFunc] = [
    rule_guest_vlan_isolation,
    rule_iot_vlan_isolation,
    rule_mdns_on_untrusted_vlan,
    rule_unapproved_dns_resolvers,
    rule_untrusted_dns_bypass,
    rule_unapproved_dns_policies,
    rule_corporate_missing_dhcp_dns,
    rule_overlapping_vlan_subnets,
    rule_cross_zone_leakage,
    rule_untrusted_vlan_in_internal_zone,
    rule_permissive_acl_rules,
    rule_ips_disabled,
    rule_broad_firewall_allows,
    rule_auto_backup_disabled,
    rule_shadowed_firewall_policies,
    rule_conflicting_firewall_policies,
    rule_unlogged_wan_allows,
    rule_disabled_firewall_policies,
    rule_offline_devices,
    rule_firmware_and_eol,
    rule_switch_poe_and_stp,
    rule_pending_devices,
    rule_high_device_utilization,
    rule_degraded_port_speed,
    rule_wan_isp_degradation,
    rule_wlan_security,
    rule_rf_baseline,
    rule_protect_health,
]

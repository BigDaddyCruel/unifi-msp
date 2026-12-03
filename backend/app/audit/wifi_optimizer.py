from __future__ import annotations

from collections import defaultdict
from typing import Any

from ..schemas import NormalizedDevice, NormalizedSiteSnapshot, PolicySettings
from .engine import score_to_grade

_CHANNELS_24 = [1, 6, 11]
_CHANNELS_5 = [36, 44, 149, 157, 52, 60, 100, 108]
_BLOCK_80_OF_5 = {
    36: 36,
    40: 36,
    44: 36,
    48: 36,
    52: 52,
    56: 52,
    60: 52,
    64: 52,
    100: 100,
    104: 100,
    108: 100,
    112: 100,
    149: 149,
    153: 149,
    157: 149,
    161: 149,
}
_SEV_RANK = {"high": 0, "medium": 1, "low": 2}


def _ui_radio_path(ap_name: str, band_label: str | None = None) -> str:
    base = f"UniFi Network > UniFi Devices > {ap_name} > Settings > Radios"
    return f"{base} > {band_label}" if band_label else base


def _stagger_24ghz(online_aps: list[NormalizedDevice]) -> tuple[list[dict[str, Any]], int]:
    """Recommend non-overlapping 2.4 GHz channels in [1, 6, 11] using least-used staggering."""
    aps_24 = [ap for ap in online_aps if ap.radio_24_channel is not None]
    assigned: dict[int, int] = {ch: 0 for ch in _CHANNELS_24}
    seen_valid: set[int] = set()
    reassign: list[NormalizedDevice] = []

    for ap in aps_24:
        ch = ap.radio_24_channel
        assert ch is not None
        if ch in _CHANNELS_24 and ch not in seen_valid:
            seen_valid.add(ch)
            assigned[ch] += 1
        else:
            reassign.append(ap)

    recs: list[dict[str, Any]] = []
    deduction = 0
    for ap in reassign:
        cur_ch = ap.radio_24_channel
        assert cur_ch is not None
        best_ch = min(
            _CHANNELS_24,
            key=lambda c: (assigned[c], 0 if c != cur_ch else 1, _CHANNELS_24.index(c)),
        )
        is_non_standard = cur_ch not in _CHANNELS_24
        improves_balance = assigned[best_ch] < assigned.get(cur_ch, 999)

        if is_non_standard or (best_ch != cur_ch and improves_balance):
            assigned[best_ch] += 1
            deduction += 20 if is_non_standard else 15
            issue = (
                f"Non-standard 2.4 GHz channel {cur_ch} overlaps adjacent channels"
                if is_non_standard
                else f"Multiple APs share 2.4 GHz channel {cur_ch}"
            )
            rationale = (
                "Only channels 1, 6, and 11 are non-overlapping in 2.4 GHz; other channels suffer severe adjacent-channel interference."
                if is_non_standard
                else f"Staggering neighboring APs across [1, 6, 11] reduces co-channel contention; channel {best_ch} is least used on this site."
            )
            recs.append(
                {
                    "id": f"rec-{ap.id}-24g-chan",
                    "ap_id": ap.id,
                    "ap_name": ap.name,
                    "band": "2.4GHz",
                    "severity": "medium",
                    "issue": issue,
                    "current_value": f"Channel {cur_ch}",
                    "recommended_value": f"Channel {best_ch}",
                    "rationale": rationale,
                    "unifi_ui_path": _ui_radio_path(ap.name, "2.4 GHz"),
                }
            )
        else:
            if cur_ch in assigned:
                assigned[cur_ch] += 1

    return recs, deduction


def _stagger_5ghz(online_aps: list[NormalizedDevice]) -> tuple[list[dict[str, Any]], int]:
    """Recommend non-overlapping staggered 5 GHz channels when APs collide."""
    aps_5 = [ap for ap in online_aps if ap.radio_5_channel is not None]
    assigned: dict[int, int] = defaultdict(int)
    assigned_blocks: dict[int, int] = defaultdict(int)
    seen: set[int] = set()
    reassign: list[NormalizedDevice] = []

    for ap in aps_5:
        ch = ap.radio_5_channel
        assert ch is not None
        if ch not in seen:
            seen.add(ch)
            assigned[ch] += 1
            assigned_blocks[_BLOCK_80_OF_5.get(ch, ch)] += 1
        else:
            reassign.append(ap)

    recs: list[dict[str, Any]] = []
    deduction = 0
    for ap in reassign:
        cur_ch = ap.radio_5_channel
        assert cur_ch is not None
        wide_80 = (ap.radio_5_width or 80) >= 80
        if wide_80:
            best_ch = min(
                _CHANNELS_5,
                key=lambda c: (
                    assigned_blocks[_BLOCK_80_OF_5.get(c, c)],
                    assigned[c],
                    0 if c != cur_ch else 1,
                    _CHANNELS_5.index(c),
                ),
            )
            improves = (
                assigned_blocks[_BLOCK_80_OF_5.get(best_ch, best_ch)]
                < assigned_blocks[_BLOCK_80_OF_5.get(cur_ch, cur_ch)]
            ) or (assigned[best_ch] < assigned[cur_ch])
        else:
            best_ch = min(
                _CHANNELS_5,
                key=lambda c: (assigned[c], 0 if c != cur_ch else 1, _CHANNELS_5.index(c)),
            )
            improves = assigned[best_ch] < assigned[cur_ch]

        if best_ch != cur_ch and improves:
            assigned[best_ch] += 1
            assigned_blocks[_BLOCK_80_OF_5.get(best_ch, best_ch)] += 1
            deduction += 10
            recs.append(
                {
                    "id": f"rec-{ap.id}-5g-chan",
                    "ap_id": ap.id,
                    "ap_name": ap.name,
                    "band": "5GHz",
                    "severity": "medium",
                    "issue": f"Multiple APs share 5 GHz channel {cur_ch}",
                    "current_value": f"Channel {cur_ch} ({ap.radio_5_width or 80} MHz)",
                    "recommended_value": f"Channel {best_ch}",
                    "rationale": f"Separating 5 GHz radios onto non-overlapping channels prevents co-channel contention and improves roaming throughput.",
                    "unifi_ui_path": _ui_radio_path(ap.name, "5 GHz"),
                }
            )
        else:
            assigned[cur_ch] += 1
            assigned_blocks[_BLOCK_80_OF_5.get(cur_ch, cur_ch)] += 1

    return recs, deduction


def analyze_site_wifi(snapshot: NormalizedSiteSnapshot, policy: PolicySettings) -> dict[str, Any]:
    """Compute wireless health score, 5 RF/security sub-scores, AP matrix, and prioritized recommendations."""
    online_aps = [d for d in snapshot.devices if d.device_type == "ap" and d.status == "online"]

    client_counts: dict[str, int] = defaultdict(int)
    wireless_counts: dict[str, int] = defaultdict(int)
    for cli in snapshot.clients:
        if not cli.uplink_device_id:
            continue
        client_counts[cli.uplink_device_id] += 1
        if cli.client_type == "wireless":
            wireless_counts[cli.uplink_device_id] += 1

    total_wireless = sum(wireless_counts.get(ap.id, 0) for ap in online_aps)

    ap_summaries: list[dict[str, Any]] = []
    for ap in online_aps:
        ap_wireless = wireless_counts.get(ap.id, 0)
        load_share = round((ap_wireless / total_wireless) * 100.0, 1) if total_wireless > 0 else 0.0
        ap_summaries.append(
            {
                "id": ap.id,
                "name": ap.name,
                "model": ap.model,
                "ip": ap.ip,
                "radio_24_channel": ap.radio_24_channel,
                "radio_24_width": ap.radio_24_width,
                "radio_24_tx_power_mode": ap.radio_24_tx_power_mode,
                "radio_5_channel": ap.radio_5_channel,
                "radio_5_width": ap.radio_5_width,
                "tx_retry_pct": ap.tx_retry_pct,
                "client_count": client_counts.get(ap.id, 0),
                "wireless_client_count": ap_wireless,
                "load_share_pct": load_share,
            }
        )

    recommendations: list[dict[str, Any]] = []
    channel_deduction = 0
    width_deduction = 0
    retry_deduction = 0
    security_deduction = 0
    load_deduction = 0

    # 1. Channel staggering (2.4 GHz & 5 GHz)
    recs_24, ded_24 = _stagger_24ghz(online_aps)
    recs_5, ded_5 = _stagger_5ghz(online_aps)
    recommendations.extend(recs_24)
    recommendations.extend(recs_5)
    channel_deduction += ded_24 + ded_5

    allowed_24_widths = policy.allowed_24ghz_widths or [20]
    target_24_width = min(allowed_24_widths)

    for ap, summary in zip(online_aps, ap_summaries):
        # 2. 2.4 GHz channel width
        if ap.radio_24_width is not None and ap.radio_24_width not in allowed_24_widths:
            width_deduction += 25
            recommendations.append(
                {
                    "id": f"rec-{ap.id}-24g-width",
                    "ap_id": ap.id,
                    "ap_name": ap.name,
                    "band": "2.4GHz",
                    "severity": "medium",
                    "issue": f"2.4 GHz channel width is {ap.radio_24_width} MHz",
                    "current_value": f"{ap.radio_24_width} MHz",
                    "recommended_value": f"{target_24_width} MHz",
                    "rationale": "40 MHz bonding on 2.4 GHz overlaps neighboring 1/6/11 channels and worsens co-channel interference.",
                    "unifi_ui_path": _ui_radio_path(ap.name, "2.4 GHz"),
                }
            )

        # 3. Multi-AP 2.4 GHz TX power
        if len(online_aps) >= 2:
            tx_mode = (ap.radio_24_tx_power_mode or "").strip().lower()
            if tx_mode in {"high", "auto"}:
                channel_deduction += 10
                recommendations.append(
                    {
                        "id": f"rec-{ap.id}-24g-tx",
                        "ap_id": ap.id,
                        "ap_name": ap.name,
                        "band": "2.4GHz",
                        "severity": "medium" if tx_mode == "high" else "low",
                        "issue": f"2.4 GHz TX power set to '{tx_mode}' on multi-AP site",
                        "current_value": tx_mode.capitalize(),
                        "recommended_value": "Low / Medium",
                        "rationale": "Excessive 2.4 GHz transmit power keeps clients clinging to distant APs ('sticky clients') and raises co-channel noise.",
                        "unifi_ui_path": _ui_radio_path(ap.name, "2.4 GHz"),
                    }
                )

        # 4. TX Retry Rate
        if ap.tx_retry_pct is not None and ap.tx_retry_pct >= policy.max_tx_retry_pct:
            retry_deduction += min(50, int(round(20 + (ap.tx_retry_pct - policy.max_tx_retry_pct))))
            recommendations.append(
                {
                    "id": f"rec-{ap.id}-retries",
                    "ap_id": ap.id,
                    "ap_name": ap.name,
                    "band": "2.4GHz",
                    "severity": "high",
                    "issue": f"Elevated wireless TX retry rate ({ap.tx_retry_pct:.1f}%)",
                    "current_value": f"{ap.tx_retry_pct:.1f}% (max {policy.max_tx_retry_pct:.0f}%)",
                    "recommended_value": "Run RF Scan, lower 2.4 GHz TX power, separate channels",
                    "rationale": "High TX retries indicate RF interference, asymmetric link power, or poor SNR forcing repeated packet retransmissions.",
                    "unifi_ui_path": _ui_radio_path(ap.name),
                }
            )

        # 5. AP client load imbalance
        if len(online_aps) >= 2 and total_wireless >= 4 and summary["load_share_pct"] >= 70.0:
            load_deduction = max(load_deduction, min(50, int(round(summary["load_share_pct"] - 45))))
            recommendations.append(
                {
                    "id": f"rec-{ap.id}-load",
                    "ap_id": ap.id,
                    "ap_name": ap.name,
                    "band": "5GHz",
                    "severity": "low",
                    "issue": f"AP carries {summary['load_share_pct']}% of site wireless clients",
                    "current_value": f"{summary['wireless_client_count']}/{total_wireless} clients ({summary['load_share_pct']}%)",
                    "recommended_value": "Enable Band Steering & rebalance TX power (< 70%)",
                    "rationale": "Uneven client distribution starves airtime on one AP while neighboring APs sit idle; tune TX power and minimum RSSI.",
                    "unifi_ui_path": _ui_radio_path(ap.name),
                }
            )

    # 6. SSID Security
    for wlan in snapshot.wlans:
        if not wlan.enabled:
            continue
        sec = wlan.security.lower()
        mode = wlan.wpa_mode.lower()
        ssid_path = f"UniFi Network > Settings > WiFi > {wlan.name}"
        if sec == "open" and not wlan.is_guest:
            security_deduction += 40
            recommendations.append(
                {
                    "id": f"rec-{wlan.id}-sec",
                    "ap_id": wlan.id,
                    "ap_name": wlan.name,
                    "band": "SSID",
                    "severity": "high",
                    "issue": f"Non-guest SSID '{wlan.name}' is Open (unencrypted)",
                    "current_value": "Open",
                    "recommended_value": "WPA2/WPA3-Personal",
                    "rationale": "Unencrypted non-guest SSIDs expose corporate traffic and allow unauthorized LAN association.",
                    "unifi_ui_path": ssid_path,
                }
            )
        elif sec == "wep" or mode == "wpa1":
            security_deduction += 25
            recommendations.append(
                {
                    "id": f"rec-{wlan.id}-sec",
                    "ap_id": wlan.id,
                    "ap_name": wlan.name,
                    "band": "SSID",
                    "severity": "high",
                    "issue": f"SSID '{wlan.name}' uses weak legacy encryption ({(wlan.wpa_mode or wlan.security).upper()})",
                    "current_value": (wlan.wpa_mode or wlan.security).upper(),
                    "recommended_value": "WPA2/WPA3-Personal (AES)",
                    "rationale": "WEP and WPA1/TKIP are cryptographically broken and force legacy data rates that slow the entire BSS.",
                    "unifi_ui_path": ssid_path,
                }
            )

    sub_scores = {
        "channel_plan": max(0, 100 - min(100, channel_deduction)),
        "width_hygiene": max(0, 100 - min(100, width_deduction)),
        "retry_health": max(0, 100 - min(100, retry_deduction)),
        "security": max(0, 100 - min(100, security_deduction)),
        "ap_load_balance": max(0, 100 - min(100, load_deduction)),
    }

    overall_score = round(
        sub_scores["channel_plan"] * 0.25
        + sub_scores["width_hygiene"] * 0.15
        + sub_scores["retry_health"] * 0.25
        + sub_scores["security"] * 0.20
        + sub_scores["ap_load_balance"] * 0.15
    )

    recommendations.sort(key=lambda r: (_SEV_RANK.get(r["severity"], 9), r["ap_name"], r["band"], r["id"]))

    return {
        "wireless_health_score": overall_score,
        "grade": score_to_grade(overall_score),
        "sub_scores": sub_scores,
        "ap_summaries": ap_summaries,
        "recommendations": recommendations,
    }

from __future__ import annotations

import copy
import re
from collections import defaultdict
from typing import Any

import httpx
from sqlalchemy import func
from sqlalchemy.orm import Session, joinedload

from ..models import Connector, FirmwareBaseline, FirmwareRolloutPlan, Site, Snapshot, utcnow
from ..schemas import (
    DeviceRestartOut,
    FirmwareDeviceRowOut,
    FirmwareMatrixOut,
    FirmwareMatrixSummaryOut,
    FirmwareModelRowOut,
    FirmwareRolloutPlanCreate,
    FirmwareRolloutPlanOut,
    FirmwareRolloutWaveOut,
    FirmwareVersionBucketOut,
    FirmwareWaveTargetOut,
)
from .change_engine import _resolve_site_proxy_url, _sanitize_error, _site_manager_auth
from .sync_service import sync_connector

# Edge-inward rollout order within any wave: APs/cameras first, then switches, gateways last
# so management uplinks stay up while downstream devices reboot.
_DEVICE_TIER_ORDER: dict[str, int] = {
    "ap": 1,
    "camera": 2,
    "other": 3,
    "switch": 4,
    "gateway": 5,
}


def parse_version_tuple(version: str | None) -> tuple[int, ...]:
    """Extract comparable numeric semver tuple from UniFi OS / Network / Protect firmware strings.

    Handles standard versions ('6.6.77', '7.1.26.15869') as well as Protect strings
    ('UVC.S2LM.v4.75.66.67.9cdac69.260331.1630' -> (4, 75, 66, 67)).
    """
    raw = (version or "").strip()
    if not raw:
        return ()
    v_match = re.search(r"(?:^|[.\-_])v(\d+(?:\.\d+)*)(?=[.\-_]|$)", raw, flags=re.IGNORECASE)
    if v_match:
        return tuple(int(p) for p in v_match.group(1).split("."))
    lead_match = re.search(r"(?:^|[.\-_])(\d+(?:\.\d+)+)(?=[.\-_]|$)", raw)
    if lead_match:
        return tuple(int(p) for p in lead_match.group(1).split("."))
    digits = re.findall(r"\d+", raw)
    return tuple(int(d) for d in digits[:4]) if digits else ()


def compare_versions(a: str | None, b: str | None) -> int:
    """Return -1 if a < b, 0 if equal, 1 if a > b using numeric version tuples."""
    ta = parse_version_tuple(a)
    tb = parse_version_tuple(b)
    if not ta and not tb:
        sa, sb = (a or "").strip(), (b or "").strip()
        return -1 if sa < sb else (1 if sa > sb else 0)
    max_len = max(len(ta), len(tb))
    pa = ta + (0,) * (max_len - len(ta))
    pb = tb + (0,) * (max_len - len(tb))
    return -1 if pa < pb else (1 if pa > pb else 0)


def _latest_snapshots_by_site(db: Session, sites: list[Site]) -> dict[int, dict[str, Any]]:
    if not sites:
        return {}
    site_ids = [s.id for s in sites]
    # Fetch latest snapshot ID per site in a single grouped query (instead of N per-site queries)
    latest_id_rows = (
        db.query(Snapshot.site_id, func.max(Snapshot.id))
        .filter(Snapshot.site_id.in_(site_ids))
        .group_by(Snapshot.site_id)
        .all()
    )
    latest_ids = [int(row[1]) for row in latest_id_rows if row[1] is not None]
    if not latest_ids:
        return {}
    snaps = db.query(Snapshot).filter(Snapshot.id.in_(latest_ids)).all()
    result: dict[int, dict[str, Any]] = {}
    for snap in snaps:
        if isinstance(snap.normalized_payload_json, dict):
            result[snap.site_id] = snap.normalized_payload_json
    return result


def _unifi_device_path(site_name: str, device_name: str, device_type: str) -> str:
    if device_type == "camera":
        return f"Site Manager -> {site_name} -> UniFi Protect -> UniFi Devices -> {device_name} -> Update"
    return f"Site Manager -> {site_name} -> UniFi Network -> UniFi Devices -> {device_name} -> Click to Update"


def _compute_compliance_state(
    *,
    status: str,
    is_eol: bool,
    firmware_version: str,
    firmware_available_version: str | None,
    firmware_upgradable: bool,
    pinned_version: str | None,
) -> str:
    if status == "offline":
        return "offline"
    if is_eol:
        return "eol"
    if pinned_version:
        cmp_val = compare_versions(firmware_version, pinned_version)
        if cmp_val < 0:
            return "behind_pin"
        if cmp_val > 0:
            return "ahead_of_pin"
        return "current"
    if firmware_upgradable:
        return "update_available"
    if firmware_available_version and firmware_version and compare_versions(firmware_version, firmware_available_version) < 0:
        return "update_available"
    return "current"


def build_firmware_matrix(
    db: Session,
    *,
    site_id: int | None = None,
    model: str | None = None,
    device_type: str | None = None,
    status_filter: str | None = None,
) -> FirmwareMatrixOut:
    """Aggregate fleet-wide device firmware inventory, model drift matrix, and MSP baseline compliance."""
    site_q = (
        db.query(Site)
        .options(joinedload(Site.client), joinedload(Site.connector))
        .order_by(Site.name.asc())
    )
    if site_id is not None:
        site_q = site_q.filter(Site.id == site_id)
    sites = site_q.all()

    snaps = _latest_snapshots_by_site(db, sites)
    baselines = {b.model: b for b in db.query(FirmwareBaseline).all()}

    all_devices: list[FirmwareDeviceRowOut] = []
    for site in sites:
        payload = snaps.get(site.id)
        if not payload:
            continue
        client_name = site.client.name if site.client else ""
        connector_type = site.connector.provider_type if site.connector else ""
        for raw in payload.get("devices") or []:
            if not isinstance(raw, dict):
                continue
            dev_model = str(raw.get("model") or "Unknown").strip() or "Unknown"
            dev_type = str(raw.get("device_type") or "other").strip().lower()
            dev_status = str(raw.get("status") or "online").strip().lower()
            fw_ver = str(raw.get("firmware_version") or "").strip()
            fw_avail = str(raw.get("firmware_available_version") or "").strip() or None
            fw_upg = bool(raw.get("firmware_upgradable", False))
            is_eol = bool(raw.get("is_eol", False))
            baseline = baselines.get(dev_model)
            pinned = baseline.pinned_version if baseline else None
            dev_name = str(raw.get("name") or dev_model)

            compliance_state = _compute_compliance_state(
                status=dev_status,
                is_eol=is_eol,
                firmware_version=fw_ver,
                firmware_available_version=fw_avail,
                firmware_upgradable=fw_upg,
                pinned_version=pinned,
            )

            all_devices.append(
                FirmwareDeviceRowOut(
                    site_id=site.id,
                    site_name=site.name,
                    client_name=client_name,
                    connector_id=site.connector_id,
                    connector_type=connector_type,
                    device_id=str(raw.get("id") or raw.get("mac") or dev_name),
                    name=dev_name,
                    model=dev_model,
                    device_type=dev_type,
                    ip=str(raw.get("ip") or ""),
                    mac=str(raw.get("mac") or ""),
                    status=dev_status,
                    firmware_version=fw_ver,
                    firmware_available_version=fw_avail,
                    firmware_upgradable=fw_upg,
                    is_eol=is_eol,
                    uptime_sec=raw.get("uptime_sec"),
                    pinned_version=pinned,
                    compliance_state=compliance_state,  # type: ignore[arg-type]
                    unifi_path=_unifi_device_path(site.name, dev_name, dev_type),
                )
            )

    # Apply optional filters
    filtered_devices = all_devices
    if model:
        target_m = model.strip().lower()
        filtered_devices = [d for d in filtered_devices if d.model.lower() == target_m]
    if device_type:
        target_t = device_type.strip().lower()
        filtered_devices = [d for d in filtered_devices if d.device_type.lower() == target_t]

    # Build model matrix from model/type-filtered devices (before status filter so drift stays accurate)
    by_model: dict[str, list[FirmwareDeviceRowOut]] = defaultdict(list)
    for dev in filtered_devices:
        by_model[dev.model].append(dev)

    model_rows: list[FirmwareModelRowOut] = []
    drift_models: set[str] = set()
    for m_name, devs in sorted(by_model.items(), key=lambda kv: (-len(kv[1]), kv[0].lower())):
        version_sites: dict[str, list[str]] = defaultdict(list)
        version_counts: dict[str, int] = defaultdict(int)
        observed_versions: list[str] = []
        available_versions: list[str] = []

        for d in devs:
            v_label = d.firmware_version or "Unknown"
            version_counts[v_label] += 1
            if d.site_name not in version_sites[v_label]:
                version_sites[v_label].append(d.site_name)
            if d.firmware_version:
                observed_versions.append(d.firmware_version)
            if d.firmware_available_version:
                available_versions.append(d.firmware_available_version)

        distinct_known = {v for v in observed_versions if v}
        has_drift = len(distinct_known) > 1
        if has_drift:
            drift_models.add(m_name)

        latest_observed = (
            max(distinct_known, key=parse_version_tuple) if distinct_known else None
        )
        highest_avail = (
            max(set(available_versions), key=parse_version_tuple) if available_versions else None
        )
        baseline = baselines.get(m_name)
        recommended = (
            baseline.pinned_version
            if baseline
            else (
                highest_avail
                if highest_avail and (not latest_observed or compare_versions(highest_avail, latest_observed) > 0)
                else latest_observed
            )
        )

        buckets = [
            FirmwareVersionBucketOut(
                version=v,
                count=cnt,
                site_names=sorted(version_sites[v]),
            )
            for v, cnt in sorted(
                version_counts.items(),
                key=lambda kv: (-kv[1], tuple(-x for x in parse_version_tuple(kv[0]))),
            )
        ]

        # Dominant device_type for the model
        type_counts: dict[str, int] = defaultdict(int)
        for d in devs:
            type_counts[d.device_type] += 1
        dominant_type = max(type_counts.items(), key=lambda kv: kv[1])[0]

        model_rows.append(
            FirmwareModelRowOut(
                model=m_name,
                device_type=dominant_type,
                total_count=len(devs),
                upgradable_count=sum(
                    1 for d in devs if d.compliance_state in ("update_available", "behind_pin")
                ),
                eol_count=sum(1 for d in devs if d.is_eol),
                offline_count=sum(1 for d in devs if d.status == "offline"),
                has_version_drift=has_drift,
                latest_observed_version=latest_observed,
                recommended_target_version=recommended,
                pinned_version=baseline.pinned_version if baseline else None,
                pinned_notes=baseline.notes if baseline else "",
                baseline_id=baseline.id if baseline else None,
                versions=buckets,
            )
        )

    if status_filter and status_filter != "all":
        sf = status_filter.strip().lower()
        if sf == "outdated":
            filtered_devices = [
                d for d in filtered_devices if d.compliance_state in ("update_available", "behind_pin")
            ]
        elif sf == "drift":
            filtered_devices = [d for d in filtered_devices if d.model in drift_models]
        elif sf in ("current", "update_available", "behind_pin", "ahead_of_pin", "eol", "offline"):
            filtered_devices = [d for d in filtered_devices if d.compliance_state == sf]

    # Sort devices: actionable states first, then site/tier/name
    state_rank = {
        "eol": 0,
        "behind_pin": 1,
        "update_available": 2,
        "offline": 3,
        "ahead_of_pin": 4,
        "current": 5,
    }
    filtered_devices.sort(
        key=lambda d: (
            state_rank.get(d.compliance_state, 9),
            d.site_name.lower(),
            _DEVICE_TIER_ORDER.get(d.device_type, 9),
            d.name.lower(),
        )
    )

    total = len(all_devices) if not (model or device_type) else sum(m.total_count for m in model_rows)
    base_pool = all_devices if not (model or device_type) else [d for devs in by_model.values() for d in devs]
    up_to_date = sum(1 for d in base_pool if d.compliance_state in ("current", "ahead_of_pin"))
    upgradable = sum(1 for d in base_pool if d.compliance_state == "update_available")
    behind_pin = sum(1 for d in base_pool if d.compliance_state == "behind_pin")
    eol_cnt = sum(1 for d in base_pool if d.is_eol)
    offline_cnt = sum(1 for d in base_pool if d.status == "offline")
    compliance_pct = round((up_to_date / total) * 100) if total > 0 else 100

    summary = FirmwareMatrixSummaryOut(
        total_devices=total,
        up_to_date_count=up_to_date,
        upgradable_count=upgradable,
        behind_pin_count=behind_pin,
        eol_count=eol_cnt,
        offline_count=offline_cnt,
        drift_model_count=len(drift_models),
        total_models=len(model_rows),
        compliance_pct=compliance_pct,
    )

    return FirmwareMatrixOut(summary=summary, models=model_rows, devices=filtered_devices)


def _to_wave_target(dev: FirmwareDeviceRowOut, target_version: str | None) -> dict[str, Any]:
    resolved_target = target_version or dev.pinned_version or dev.firmware_available_version
    return FirmwareWaveTargetOut(
        site_id=dev.site_id,
        site_name=dev.site_name,
        client_name=dev.client_name,
        device_id=dev.device_id,
        device_name=dev.name,
        model=dev.model,
        device_type=dev.device_type,
        start_version=dev.firmware_version,
        target_version=resolved_target,
        current_version=dev.firmware_version,
        status="offline" if dev.status == "offline" else "pending",
        verified=False,
        unifi_path=dev.unifi_path,
    ).model_dump()


def _partition_into_waves(
    devices: list[FirmwareDeviceRowOut],
    *,
    wave_count: int,
    target_version: str | None,
) -> list[dict[str, Any]]:
    """Build staged Canary -> Pilot -> Production waves ordered edge-inward (AP/Cam -> Switch -> Gateway)."""
    if not devices:
        return []

    by_site: dict[int, list[FirmwareDeviceRowOut]] = defaultdict(list)
    for d in devices:
        by_site[d.site_id].append(d)

    # Order devices inside every group edge-inward (APs/cameras first, gateways last)
    def sort_edge_inward(devs: list[FirmwareDeviceRowOut]) -> list[FirmwareDeviceRowOut]:
        return sorted(
            devs,
            key=lambda d: (
                _DEVICE_TIER_ORDER.get(d.device_type, 3),
                d.site_name.lower(),
                d.name.lower(),
            ),
        )

    site_groups = sorted(by_site.values(), key=lambda g: (len(g), g[0].site_name.lower()))
    requested_waves = max(1, min(wave_count, 5))

    raw_buckets: list[tuple[str, str, list[FirmwareDeviceRowOut]]] = []

    if requested_waves == 1 or len(devices) == 1:
        raw_buckets.append(("Wave 1 — Full Target Batch", "production", sort_edge_inward(devices)))
    elif len(site_groups) >= 2:
        # Multi-site staged rollout: smallest site = Canary, next slice = Pilot, remainder = Production
        effective_waves = min(requested_waves, len(site_groups))
        canary_sites = [site_groups[0]]
        remaining_sites = site_groups[1:]
        raw_buckets.append(
            (
                f"Wave 1 — Canary ({canary_sites[0][0].site_name})",
                "canary",
                sort_edge_inward([d for g in canary_sites for d in g]),
            )
        )
        if effective_waves == 2:
            raw_buckets.append(
                (
                    f"Wave 2 — Production ({len(remaining_sites)} site(s))",
                    "production",
                    sort_edge_inward([d for g in remaining_sites for d in g]),
                )
            )
        else:
            # Split remaining_sites across (effective_waves - 1) waves
            rem_waves = effective_waves - 1
            for idx in range(rem_waves):
                start = (idx * len(remaining_sites)) // rem_waves
                end = ((idx + 1) * len(remaining_sites)) // rem_waves
                chunk = remaining_sites[start:end]
                if not chunk:
                    continue
                wave_num = len(raw_buckets) + 1
                is_last = idx == rem_waves - 1
                role = "production" if is_last else "pilot"
                label = (
                    f"Wave {wave_num} — Production ({len(chunk)} site(s))"
                    if is_last
                    else f"Wave {wave_num} — Pilot ({len(chunk)} site(s))"
                )
                raw_buckets.append((label, role, sort_edge_inward([d for g in chunk for d in g])))
    else:
        # Single-site staged rollout: separate Edge (APs/Cameras) -> Switching -> Gateway
        edge = sort_edge_inward([d for d in devices if d.device_type in ("ap", "camera", "other")])
        switches = sort_edge_inward([d for d in devices if d.device_type == "switch"])
        gateways = sort_edge_inward([d for d in devices if d.device_type == "gateway"])
        tiers = [
            ("Edge Access (APs / Cameras)", "canary", edge),
            ("Switching Layer", "pilot", switches),
            ("Gateway / Core Routing", "production", gateways),
        ]
        non_empty = [(lbl, role, grp) for lbl, role, grp in tiers if grp]
        if len(non_empty) == 1:
            # All same tier on one site: split 1 canary device + rest
            ordered = non_empty[0][2]
            raw_buckets.append(("Wave 1 — Canary Device", "canary", ordered[:1]))
            if len(ordered) > 1:
                raw_buckets.append(("Wave 2 — Remaining Devices", "production", ordered[1:]))
        else:
            for idx, (lbl, role, grp) in enumerate(non_empty, start=1):
                raw_buckets.append((f"Wave {idx} — {lbl}", role, grp))

    waves: list[dict[str, Any]] = []
    for idx, (w_name, role, grp) in enumerate(raw_buckets, start=1):
        waves.append(
            FirmwareRolloutWaveOut(
                wave_number=idx,
                name=w_name,
                role=role,  # type: ignore[arg-type]
                status="pending",
                started_at=None,
                verified_at=None,
                notes="",
                targets=[
                    FirmwareWaveTargetOut(**_to_wave_target(d, target_version))
                    for d in grp
                ],
            ).model_dump()
        )
    return waves


def to_rollout_plan_out(plan: FirmwareRolloutPlan) -> FirmwareRolloutPlanOut:
    waves = [FirmwareRolloutWaveOut(**w) for w in (plan.waves_json or [])]
    total_targets = sum(len(w.targets) for w in waves)
    verified_targets = sum(1 for w in waves for t in w.targets if t.verified)
    return FirmwareRolloutPlanOut(
        id=plan.id,
        name=plan.name,
        description=plan.description,
        model_filter=plan.model_filter,
        target_version=plan.target_version,
        maintenance_window=plan.maintenance_window,
        status=plan.status,
        waves=waves,
        total_targets=total_targets,
        verified_targets=verified_targets,
        created_by=plan.created_by,
        created_at=plan.created_at,
        updated_at=plan.updated_at,
        completed_at=plan.completed_at,
    )


def create_rollout_plan(
    db: Session,
    body: FirmwareRolloutPlanCreate,
    actor: str,
) -> FirmwareRolloutPlan:
    matrix = build_firmware_matrix(db, model=body.model_filter)
    candidates = matrix.devices

    if body.site_ids:
        site_set = set(body.site_ids)
        candidates = [d for d in candidates if d.site_id in site_set]

    if body.device_keys:
        key_set = set(body.device_keys)
        candidates = [d for d in candidates if f"{d.site_id}:{d.device_id}" in key_set]
    elif not body.include_current:
        if body.target_version:
            candidates = [
                d
                for d in candidates
                if not d.is_eol
                and (
                    not d.firmware_version
                    or compare_versions(d.firmware_version, body.target_version) < 0
                )
            ]
        else:
            candidates = [
                d
                for d in candidates
                if d.compliance_state in ("update_available", "behind_pin")
            ]

    if not candidates:
        raise ValueError(
            "No eligible devices matched the rollout plan criteria. Select devices explicitly or enable 'Include up-to-date devices'."
        )

    waves = _partition_into_waves(
        candidates,
        wave_count=body.wave_count,
        target_version=body.target_version,
    )

    plan = FirmwareRolloutPlan(
        name=body.name.strip(),
        description=body.description.strip(),
        model_filter=body.model_filter.strip() if body.model_filter else None,
        target_version=body.target_version.strip() if body.target_version else None,
        maintenance_window=body.maintenance_window.strip(),
        status="draft",
        waves_json=waves,
        created_by=actor,
    )
    db.add(plan)
    db.commit()
    db.refresh(plan)
    return plan


def update_rollout_wave_action(
    db: Session,
    plan: FirmwareRolloutPlan,
    wave_number: int,
    action: str,
    notes: str | None = None,
) -> FirmwareRolloutPlan:
    waves = copy.deepcopy(plan.waves_json or [])
    wave = next((w for w in waves if int(w.get("wave_number", 0)) == wave_number), None)
    if not wave:
        raise ValueError(f"Wave {wave_number} not found in plan #{plan.id}")

    now_iso = utcnow().isoformat()
    if notes is not None:
        wave["notes"] = notes

    if action == "start":
        wave["status"] = "in_progress"
        if not wave.get("started_at"):
            wave["started_at"] = now_iso
        if plan.status in ("draft", "paused"):
            plan.status = "in_progress"
    elif action == "pause":
        if wave.get("status") == "in_progress":
            wave["status"] = "pending"
        plan.status = "paused"
    elif action == "reset":
        wave["status"] = "pending"
        wave["started_at"] = None
        wave["verified_at"] = None
        for t in wave.get("targets") or []:
            t["verified"] = False
            t["status"] = "pending"
        if plan.status == "completed":
            plan.status = "in_progress"
            plan.completed_at = None
    else:
        raise ValueError(f"Unsupported wave action '{action}'")

    plan.waves_json = waves
    plan.updated_at = utcnow()
    db.commit()
    db.refresh(plan)
    return plan


async def verify_rollout_wave(
    db: Session,
    plan: FirmwareRolloutPlan,
    wave_number: int,
    *,
    sync_first: bool,
    actor: str,
) -> FirmwareRolloutPlan:
    waves = copy.deepcopy(plan.waves_json or [])
    wave = next((w for w in waves if int(w.get("wave_number", 0)) == wave_number), None)
    if not wave:
        raise ValueError(f"Wave {wave_number} not found in plan #{plan.id}")

    targets = wave.get("targets") or []
    if sync_first:
        site_ids = {int(t["site_id"]) for t in targets if t.get("site_id") is not None}
        ext_ids_by_connector: dict[int, set[str]] = defaultdict(set)
        for s in db.query(Site).filter(Site.id.in_(site_ids)).all():
            ext_ids_by_connector[s.connector_id].add(s.external_site_id)
        for cid, ext_ids in ext_ids_by_connector.items():
            conn = db.get(Connector, cid)
            if conn:
                await sync_connector(
                    db,
                    conn,
                    actor=f"firmware_verify:{actor}",
                    target_external_site_ids=ext_ids,
                )

    matrix = build_firmware_matrix(db)
    live_map = {(d.site_id, d.device_id): d for d in matrix.devices}

    all_verified = bool(targets)
    any_offline = False

    for t in targets:
        live = live_map.get((int(t["site_id"]), str(t["device_id"])))
        if not live:
            t["status"] = "offline"
            t["verified"] = False
            all_verified = False
            any_offline = True
            continue

        t["current_version"] = live.firmware_version
        if live.status == "offline":
            t["status"] = "offline"
            t["verified"] = False
            all_verified = False
            any_offline = True
            continue

        expected = t.get("target_version") or plan.target_version
        if expected:
            reached = bool(live.firmware_version) and compare_versions(live.firmware_version, expected) >= 0
        else:
            reached = (not live.firmware_upgradable) and (
                live.firmware_version != t.get("start_version") or not t.get("start_version")
            )
            if not live.firmware_upgradable and live.compliance_state == "current":
                reached = True

        if reached:
            t["status"] = "upgraded"
            t["verified"] = True
        else:
            t["status"] = "unchanged"
            t["verified"] = False
            all_verified = False

    now_iso = utcnow().isoformat()
    if not wave.get("started_at"):
        wave["started_at"] = now_iso

    if all_verified:
        wave["status"] = "verified"
        wave["verified_at"] = now_iso
    elif any_offline:
        wave["status"] = "blocked"
    else:
        wave["status"] = "in_progress"

    plan.waves_json = waves
    plan.updated_at = utcnow()
    if all(w.get("status") == "verified" for w in waves):
        plan.status = "completed"
        plan.completed_at = utcnow()
    elif plan.status == "draft":
        plan.status = "in_progress"

    db.commit()
    db.refresh(plan)
    return plan


async def restart_site_device(
    db: Session,
    site: Site,
    device_id: str,
    actor: str,
) -> DeviceRestartOut:
    """Issue official Network Integration v1 `POST /sites/{siteId}/devices/{deviceId}/actions` RESTART."""
    snap = (
        db.query(Snapshot)
        .filter(Snapshot.site_id == site.id)
        .order_by(Snapshot.captured_at.desc(), Snapshot.id.desc())
        .first()
    )
    payload = snap.normalized_payload_json if snap and isinstance(snap.normalized_payload_json, dict) else {}
    device = next(
        (d for d in (payload.get("devices") or []) if str(d.get("id")) == str(device_id)),
        None,
    )
    if not device:
        raise ValueError(f"Device '{device_id}' not found in latest snapshot for site '{site.name}'")

    dev_name = str(device.get("name") or device.get("model") or device_id)
    dev_type = str(device.get("device_type") or "other").lower()
    if dev_type == "camera":
        raise ValueError(
            "Protect cameras are not controllable via the official UniFi Network Integration v1 device action API."
        )

    provider_type = site.connector.provider_type if site.connector else ""
    if provider_type == "demo":
        return DeviceRestartOut(
            ok=True,
            site_id=site.id,
            device_id=device_id,
            device_name=dev_name,
            provider_type="demo",
            message=f"Simulated RESTART command queued for demo device '{dev_name}' by {actor}.",
        )

    if provider_type != "unifi_site_manager":
        raise ValueError(f"Unsupported connector provider '{provider_type}' for device restart")

    api_key, base_url, headers = _site_manager_auth(site)
    try:
        async with httpx.AsyncClient(verify=site.connector.verify_tls, timeout=25.0) as client:
            proxy_base = await _resolve_site_proxy_url(client, base_url, headers, site.external_site_id)
            resp = await client.request(
                "POST",
                f"{proxy_base}/devices/{device_id}/actions",
                headers=headers,
                json={"action": "RESTART"},
            )
            if not resp.is_success:
                detail = _sanitize_error(resp.text[:300], api_key)
                raise RuntimeError(f"UniFi API returned HTTP {resp.status_code}: {detail}")
    except Exception as exc:
        raise RuntimeError(_sanitize_error(str(exc), api_key)) from exc

    return DeviceRestartOut(
        ok=True,
        site_id=site.id,
        device_id=device_id,
        device_name=dev_name,
        provider_type=provider_type,
        message=f"RESTART action accepted by api.ui.com for '{dev_name}'.",
    )

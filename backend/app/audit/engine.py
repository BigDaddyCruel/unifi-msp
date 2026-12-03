from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from ..models import Waiver
from ..schemas import DriftChange, NormalizedSiteSnapshot, PolicySettings
from .rules import ALL_RULES, RawFinding

SEVERITY_DEDUCTION = {
    "critical": 20,
    "high": 10,
    "medium": 5,
    "low": 2,
    "info": 0,
}

CATEGORIES = [
    "network_vlan",
    "firewall_mgmt",
    "device_firmware",
    "wireless_rf",
    "config_drift",
]


@dataclass
class EvaluatedFinding:
    raw: RawFinding
    status: str  # open | waived


@dataclass
class AuditResult:
    score: int
    grade: str
    category_scores: dict[str, int | None]
    findings: list[EvaluatedFinding]
    severity_counts: dict[str, int]


def score_to_grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def _is_waiver_active(waiver: Waiver, now: datetime) -> bool:
    if waiver.expires_at is None:
        return True
    exp = waiver.expires_at
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    return exp > now


def evaluate_site(
    snapshot: NormalizedSiteSnapshot,
    policy: PolicySettings,
    waivers: list[Waiver] | None = None,
    drift_changes: list[DriftChange] | None = None,
) -> AuditResult:
    now = datetime.now(timezone.utc)
    disabled_rules = set(policy.disabled_rule_ids)
    active_waivers = {
        (w.rule_id, w.resource_id)
        for w in (waivers or [])
        if _is_waiver_active(w, now)
    }

    raw_findings: list[RawFinding] = []
    for rule_fn in ALL_RULES:
        for f in rule_fn(snapshot, policy):
            if f.rule_id not in disabled_rules:
                raw_findings.append(f)

    # Surface recent config drift as a dedicated Pack 5 finding when changes occurred
    if drift_changes and "DRIFT-001" not in disabled_rules:
        raw_findings.append(
            RawFinding(
                rule_id="DRIFT-001",
                category="config_drift",
                severity="medium" if len(drift_changes) >= 2 else "low",
                resource_type="site_drift",
                resource_id=snapshot.external_site_id,
                resource_name=snapshot.site_name,
                title=f"Configuration drift detected ({len(drift_changes)} change(s))",
                description="One or more UniFi configuration items changed since the previous snapshot. Review the Config Drift tab to confirm these changes were authorized.",
                remediation_steps="Verify each change against recent HaloPSA change tickets and update client documentation in IT Glue.",
                evidence_json={"changes": [c.model_dump() for c in drift_changes]},
            )
        )

    evaluated: list[EvaluatedFinding] = []
    category_deductions = {cat: 0 for cat in CATEGORIES}
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "waived": 0}

    for f in raw_findings:
        is_waived = (f.rule_id, f.resource_id) in active_waivers or (f.rule_id, "*") in active_waivers
        status = "waived" if is_waived else "open"
        evaluated.append(EvaluatedFinding(raw=f, status=status))

        if is_waived:
            severity_counts["waived"] += 1
        else:
            severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1
            deduction = SEVERITY_DEDUCTION.get(f.severity, 0)
            category_deductions[f.category] = category_deductions.get(f.category, 0) + deduction

    category_scores: dict[str, int | None] = {
        cat: max(0, 100 - min(100, category_deductions.get(cat, 0)))
        for cat in CATEGORIES
    }
    total_deduction = sum(min(40, d) for d in category_deductions.values())
    overall_score = max(0, 100 - total_deduction)

    return AuditResult(
        score=overall_score,
        grade=score_to_grade(overall_score),
        category_scores=category_scores,
        findings=evaluated,
        severity_counts=severity_counts,
    )

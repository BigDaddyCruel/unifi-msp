from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    full_name: Mapped[str] = mapped_column(String(255), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(512), nullable=False)
    role: Mapped[str] = mapped_column(String(32), default="tech", nullable=False)  # admin | tech | viewer
    oidc_sub: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class PolicyProfile(Base):
    __tablename__ = "policy_profiles"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    is_default: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    settings_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class Client(Base):
    __tablename__ = "clients"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    external_ref: Mapped[str | None] = mapped_column(String(128), nullable=True)  # Optional HaloPSA / IT Glue ID
    policy_profile_id: Mapped[int | None] = mapped_column(ForeignKey("policy_profiles.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    policy_profile: Mapped[PolicyProfile | None] = relationship()
    sites: Mapped[list[Site]] = relationship(back_populates="client", cascade="all, delete-orphan")


class Connector(Base):
    __tablename__ = "connectors"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    provider_type: Mapped[str] = mapped_column(String(64), nullable=False)  # demo | unifi_controller | unifi_site_manager
    base_url: Mapped[str] = mapped_column(String(512), default="", nullable=False)
    encrypted_credentials: Mapped[str] = mapped_column(Text, nullable=False)
    verify_tls: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    sync_counter: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    sync_interval_minutes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_sync_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    sites: Mapped[list[Site]] = relationship(back_populates="connector", cascade="all, delete-orphan")


class Site(Base):
    __tablename__ = "sites"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    client_id: Mapped[int] = mapped_column(ForeignKey("clients.id"), nullable=False, index=True)
    connector_id: Mapped[int] = mapped_column(ForeignKey("connectors.id"), nullable=False, index=True)
    external_site_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    timezone: Mapped[str] = mapped_column(String(64), default="UTC", nullable=False)
    last_audited_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    latest_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    latest_grade: Mapped[str | None] = mapped_column(String(4), nullable=True)
    device_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    finding_counts_json: Mapped[dict[str, int]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    client: Mapped[Client] = relationship(back_populates="sites")
    connector: Mapped[Connector] = relationship(back_populates="sites")
    snapshots: Mapped[list[Snapshot]] = relationship(back_populates="site", cascade="all, delete-orphan")
    audit_runs: Mapped[list[AuditRun]] = relationship(back_populates="site", cascade="all, delete-orphan")
    waivers: Mapped[list[Waiver]] = relationship(back_populates="site", cascade="all, delete-orphan")
    client_events: Mapped[list[ClientEvent]] = relationship(back_populates="site", cascade="all, delete-orphan")
    metric_samples: Mapped[list[SiteMetricSample]] = relationship(back_populates="site", cascade="all, delete-orphan")
    isp_samples: Mapped[list[IspMetricSample]] = relationship(back_populates="site", cascade="all, delete-orphan")
    change_jobs: Mapped[list[ChangeJob]] = relationship(back_populates="site", cascade="all, delete-orphan")


class Snapshot(Base):
    __tablename__ = "snapshots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    site_id: Mapped[int] = mapped_column(ForeignKey("sites.id"), nullable=False, index=True)
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    schema_version: Mapped[str] = mapped_column(String(32), default="1.0", nullable=False)
    normalized_payload_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    summary_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)

    site: Mapped[Site] = relationship(back_populates="snapshots")


class SnapshotDiff(Base):
    __tablename__ = "snapshot_diffs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    site_id: Mapped[int] = mapped_column(ForeignKey("sites.id"), nullable=False, index=True)
    from_snapshot_id: Mapped[int] = mapped_column(ForeignKey("snapshots.id"), nullable=False)
    to_snapshot_id: Mapped[int] = mapped_column(ForeignKey("snapshots.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    added_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    removed_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    changed_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    score_before: Mapped[int | None] = mapped_column(Integer, nullable=True)
    score_after: Mapped[int | None] = mapped_column(Integer, nullable=True)
    actor: Mapped[str] = mapped_column(String(128), default="system", nullable=False)
    changes_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)


class Waiver(Base):
    __tablename__ = "waivers"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    site_id: Mapped[int] = mapped_column(ForeignKey("sites.id"), nullable=False, index=True)
    rule_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    resource_id: Mapped[str] = mapped_column(String(255), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    created_by: Mapped[str] = mapped_column(String(255), nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    site: Mapped[Site] = relationship(back_populates="waivers")


class AuditRun(Base):
    __tablename__ = "audit_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    site_id: Mapped[int] = mapped_column(ForeignKey("sites.id"), nullable=False, index=True)
    snapshot_id: Mapped[int] = mapped_column(ForeignKey("snapshots.id"), nullable=False)
    policy_profile_id: Mapped[int | None] = mapped_column(ForeignKey("policy_profiles.id"), nullable=True)
    score: Mapped[int] = mapped_column(Integer, nullable=False)
    grade: Mapped[str] = mapped_column(String(4), nullable=False)
    category_scores_json: Mapped[dict[str, int]] = mapped_column(JSON, default=dict, nullable=False)
    ran_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    site: Mapped[Site] = relationship(back_populates="audit_runs")
    findings: Mapped[list[Finding]] = relationship(back_populates="audit_run", cascade="all, delete-orphan")


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    audit_run_id: Mapped[int] = mapped_column(ForeignKey("audit_runs.id"), nullable=False, index=True)
    rule_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)  # critical | high | medium | low | info
    status: Mapped[str] = mapped_column(String(16), default="open", nullable=False)  # open | waived
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_id: Mapped[str] = mapped_column(String(255), nullable=False)
    resource_name: Mapped[str] = mapped_column(String(255), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    remediation_steps: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)

    audit_run: Mapped[AuditRun] = relationship(back_populates="findings")


class WebhookTarget(Base):
    __tablename__ = "webhook_targets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    url: Mapped[str] = mapped_column(String(512), nullable=False)
    encrypted_secret: Mapped[str] = mapped_column(Text, default="", nullable=False)
    events_json: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class ClientEvent(Base):
    __tablename__ = "client_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    site_id: Mapped[int] = mapped_column(ForeignKey("sites.id"), nullable=False, index=True)
    client_mac: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    client_name: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    event_type: Mapped[str] = mapped_column(String(32), nullable=False)  # roam | reconnect | connect | disconnect
    from_device_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    from_device_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    to_device_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    to_device_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    ip_address: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    site: Mapped[Site] = relationship(back_populates="client_events")


class SiteMetricSample(Base):
    __tablename__ = "site_metric_samples"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    site_id: Mapped[int] = mapped_column(ForeignKey("sites.id"), nullable=False, index=True)
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    score: Mapped[int] = mapped_column(Integer, nullable=False)
    open_crit_high: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    devices_online: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    devices_total: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    client_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    wireless_client_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    max_tx_retry_pct: Mapped[float | None] = mapped_column(Float, nullable=True)
    wan_latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    wan_packet_loss_pct: Mapped[float | None] = mapped_column(Float, nullable=True)

    site: Mapped[Site] = relationship(back_populates="metric_samples")


class IspMetricSample(Base):
    __tablename__ = "isp_metric_samples"
    __table_args__ = (
        UniqueConstraint("site_id", "metric_time", name="uq_isp_metric_site_time"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    site_id: Mapped[int] = mapped_column(ForeignKey("sites.id"), nullable=False, index=True)
    metric_time: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    isp_name: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    isp_asn: Mapped[str] = mapped_column(String(32), default="", nullable=False)
    avg_latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    max_latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    packet_loss_pct: Mapped[float | None] = mapped_column(Float, nullable=True)
    downtime_sec: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    uptime_pct: Mapped[float | None] = mapped_column(Float, nullable=True)
    download_kbps: Mapped[int | None] = mapped_column(Integer, nullable=True)
    upload_kbps: Mapped[int | None] = mapped_column(Integer, nullable=True)

    site: Mapped[Site] = relationship(back_populates="isp_samples")


class ConfigTemplate(Base):
    __tablename__ = "config_templates"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    resource_type: Mapped[str] = mapped_column(String(32), nullable=False)
    payload_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_by: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class ChangeJob(Base):
    __tablename__ = "change_jobs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    template_id: Mapped[int | None] = mapped_column(
        ForeignKey("config_templates.id", ondelete="SET NULL"),
        nullable=True,
    )
    template_name: Mapped[str] = mapped_column(String(128), nullable=False)
    site_id: Mapped[int] = mapped_column(ForeignKey("sites.id"), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(32), default="preview", nullable=False)
    planned_ops_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    pre_change_snapshot_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    applied_ops_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    applied_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    rolled_back_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    site: Mapped[Site] = relationship(back_populates="change_jobs")
    template: Mapped[ConfigTemplate | None] = relationship()


class FirmwareBaseline(Base):
    __tablename__ = "firmware_baselines"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    model: Mapped[str] = mapped_column(String(128), unique=True, index=True, nullable=False)
    pinned_version: Mapped[str] = mapped_column(String(128), nullable=False)
    notes: Mapped[str] = mapped_column(Text, default="", nullable=False)
    updated_by: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class FirmwareRolloutPlan(Base):
    __tablename__ = "firmware_rollout_plans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    model_filter: Mapped[str | None] = mapped_column(String(128), nullable=True)
    target_version: Mapped[str | None] = mapped_column(String(128), nullable=True)
    maintenance_window: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="draft", nullable=False)  # draft | in_progress | completed | paused | cancelled
    waves_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    created_by: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

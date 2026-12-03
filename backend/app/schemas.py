from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field


# ---------- Normalized UniFi Snapshot Schema ----------


class NormalizedPort(BaseModel):
    model_config = {"extra": "ignore"}

    idx: int
    state: str = "DOWN"
    connector: str = "RJ45"
    max_speed_mbps: int | None = None
    speed_mbps: int | None = None
    poe_enabled: bool = False
    poe_state: str | None = None
    poe_standard: str | None = None


class NormalizedClient(BaseModel):
    model_config = {"extra": "ignore"}

    id: str
    name: str = ""
    mac: str = ""
    ip: str = ""
    client_type: Literal["wired", "wireless", "other"] = "other"
    uplink_device_id: str | None = None
    connected_at: str | None = None
    access_type: str = "DEFAULT"
    signal_dbm: int | None = None
    tx_rate_mbps: float | None = None


class NormalizedFirewallZone(BaseModel):
    model_config = {"extra": "ignore"}

    id: str
    name: str
    origin: str = "SYSTEM_DEFINED"
    network_ids: list[str] = Field(default_factory=list)


class NormalizedACLRule(BaseModel):
    model_config = {"extra": "ignore"}

    id: str
    name: str
    enabled: bool = True
    action: str = "block"
    source: str = "any"
    destination: str = "any"
    protocol: str = "all"
    index: int = 0


class NormalizedDNSPolicy(BaseModel):
    model_config = {"extra": "ignore"}

    id: str
    name: str = ""
    enabled: bool = True
    record_type: str = "A"
    domain: str = ""
    target: str = ""
    ttl: int | None = None


class NormalizedWAN(BaseModel):
    model_config = {"extra": "ignore"}

    id: str
    name: str
    enabled: bool = True
    ip: str = ""
    isp_name: str = ""
    isp_asn: str = ""
    avg_latency_ms: float | None = None
    max_latency_ms: float | None = None
    packet_loss_pct: float | None = None
    uptime_pct: float | None = None
    download_kbps: int | None = None
    upload_kbps: int | None = None


class NormalizedVPN(BaseModel):
    model_config = {"extra": "ignore"}

    id: str
    name: str
    vpn_type: str = "server"
    enabled: bool = True
    remote_subnet: str = ""
    status: str = "unknown"


class NormalizedLAG(BaseModel):
    model_config = {"extra": "ignore"}

    id: str
    name: str
    device_id: str = ""
    port_indices: list[int] = Field(default_factory=list)
    mode: str = "lacp"


class NormalizedPendingDevice(BaseModel):
    model_config = {"extra": "ignore"}

    id: str
    mac: str = ""
    model: str = ""
    ip: str = ""
    firmware_version: str = ""


class NormalizedIspMetricPoint(BaseModel):
    model_config = {"extra": "ignore"}

    metric_time: str
    avg_latency_ms: float | None = None
    max_latency_ms: float | None = None
    packet_loss_pct: float | None = None
    downtime_sec: int = 0
    uptime_pct: float | None = None
    download_kbps: int | None = None
    upload_kbps: int | None = None
    isp_name: str = ""
    isp_asn: str = ""


class NormalizedProtectNVR(BaseModel):
    model_config = {"extra": "ignore"}

    id: str
    name: str
    model_key: str = "nvr"
    nvr_type: str = ""
    mac: str = ""
    application_version: str | None = None
    update_available: str | None = None
    release_channel: str | None = None
    controller_status: str | None = None
    arm_mode_status: str | None = None
    breach_event_count: int = 0
    storage_used_bytes: int | None = None
    storage_total_bytes: int | None = None
    storage_used_pct: float | None = None
    camera_capacity_pct: float | None = None
    recording_retention_mode: str | None = None
    is_recording_disabled: bool = False


class NormalizedProtectCamera(BaseModel):
    model_config = {"extra": "ignore"}

    id: str
    name: str
    model_key: str = "camera"
    model: str = ""
    mac: str = ""
    ip: str = ""
    state: str = "CONNECTED"  # CONNECTED | CONNECTING | DISCONNECTED
    firmware_version: str = ""
    uplink_device_id: str | None = None
    is_mic_enabled: bool | None = None
    mic_volume: int | None = None
    video_mode: str | None = None
    hdr_type: str | None = None
    smart_detect_types: list[str] = Field(default_factory=list)
    osd_name_enabled: bool | None = None
    osd_date_enabled: bool | None = None
    led_enabled: bool | None = None
    active_patrol_slot: int | None = None
    snapshot_supported: bool = True


class NormalizedDevice(BaseModel):
    model_config = {"extra": "ignore"}

    id: str
    name: str
    mac: str
    model: str
    device_type: Literal["gateway", "switch", "ap", "camera", "other"] = "other"
    ip: str = ""
    status: Literal["online", "offline", "adopting", "unknown"] = "online"
    firmware_version: str = ""
    firmware_available_version: str | None = None
    firmware_upgradable: bool = False
    firmware_age_days: int = 0
    is_eol: bool = False
    stp_enabled: bool | None = None
    poe_budget_watts: float | None = None
    poe_consumed_watts: float | None = None
    radio_24_channel: int | None = None
    radio_24_width: int | None = None
    radio_24_tx_power_mode: str | None = None
    radio_5_channel: int | None = None
    radio_5_width: int | None = None
    tx_retry_pct: float | None = None
    uplink_device_id: str | None = None
    uplink_tx_bps: int | None = None
    uplink_rx_bps: int | None = None
    cpu_pct: float | None = None
    mem_pct: float | None = None
    uptime_sec: int | None = None
    ports: list[NormalizedPort] = Field(default_factory=list)


class NormalizedNetwork(BaseModel):
    model_config = {"extra": "ignore"}

    id: str
    name: str
    purpose: Literal["corporate", "guest", "iot", "wan", "vlan-only", "other"] = "corporate"
    vlan_id: int | None = None
    subnet: str = ""
    firewall_zone: str | None = None
    client_isolation: bool = False
    network_isolation: bool = False
    mdns_enabled: bool = False
    dhcp_dns_servers: list[str] = Field(default_factory=list)


class NormalizedWLAN(BaseModel):
    model_config = {"extra": "ignore"}

    id: str
    name: str
    enabled: bool = True
    security: str = "wpapsk"  # open | wep | wpapsk | wpa2 | wpa3 | wpa2-wpa3 | wpaeap
    wpa_mode: str = "wpa2"
    is_guest: bool = False
    client_isolation: bool = False
    network_id: str | None = None
    band_steering: str | None = None


class NormalizedFirewallRule(BaseModel):
    model_config = {"extra": "ignore"}

    id: str
    name: str
    enabled: bool = True
    ruleset: str = "LAN_IN"  # WAN_IN | WAN_LOCAL | LAN_IN | GUEST_IN | ZONE
    action: str = "drop"  # accept | drop | reject
    source: str = "any"
    destination: str = "any"
    dst_port: str = "any"
    protocol: str = "all"
    src_zone: str | None = None
    dst_zone: str | None = None
    index: int = 0
    origin: str = "USER_DEFINED"
    logging_enabled: bool | None = None
    is_return_traffic: bool = False


class NormalizedSiteSettings(BaseModel):
    model_config = {"extra": "ignore"}

    ips_mode: str = "ips"  # ips | ids | disabled | unknown
    remote_access_enabled: bool = True
    auto_backup_enabled: bool = True
    wan_dns_servers: list[str] = Field(default_factory=list)


class NormalizedSiteSnapshot(BaseModel):
    model_config = {"extra": "ignore"}

    external_site_id: str
    client_name: str
    site_name: str
    timezone: str = "America/Chicago"
    gateway_mac: str | None = None
    devices: list[NormalizedDevice] = Field(default_factory=list)
    networks: list[NormalizedNetwork] = Field(default_factory=list)
    wlans: list[NormalizedWLAN] = Field(default_factory=list)
    firewall_rules: list[NormalizedFirewallRule] = Field(default_factory=list)
    settings: NormalizedSiteSettings = Field(default_factory=NormalizedSiteSettings)
    firewall_zones: list[NormalizedFirewallZone] = Field(default_factory=list)
    acl_rules: list[NormalizedACLRule] = Field(default_factory=list)
    dns_policies: list[NormalizedDNSPolicy] = Field(default_factory=list)
    wans: list[NormalizedWAN] = Field(default_factory=list)
    vpns: list[NormalizedVPN] = Field(default_factory=list)
    lags: list[NormalizedLAG] = Field(default_factory=list)
    pending_devices: list[NormalizedPendingDevice] = Field(default_factory=list)
    clients: list[NormalizedClient] = Field(default_factory=list)
    isp_metrics: list[NormalizedIspMetricPoint] = Field(default_factory=list)
    protect_nvr: NormalizedProtectNVR | None = None
    protect_cameras: list[NormalizedProtectCamera] = Field(default_factory=list)


# ---------- API Request / Response Schemas ----------

class LoginRequest(BaseModel):
    email: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut


class UserOut(BaseModel):
    id: int
    email: str
    full_name: str
    role: str
    is_active: bool

    model_config = {"from_attributes": True}


class PolicySettings(BaseModel):
    approved_dns_servers: list[str] = Field(
        default_factory=lambda: ["1.1.1.1", "1.0.0.1", "9.9.9.9", "8.8.8.8", "8.8.4.4"]
    )
    max_firmware_age_days: int = 90
    min_poe_headroom_pct: float = 20.0
    max_tx_retry_pct: float = 15.0
    allowed_24ghz_widths: list[int] = Field(default_factory=lambda: [20])
    disabled_rule_ids: list[str] = Field(default_factory=list)


class PolicyProfileCreate(BaseModel):
    name: str
    description: str = ""
    is_default: bool = False
    settings: PolicySettings = Field(default_factory=PolicySettings)


class PolicyProfileOut(BaseModel):
    id: int
    name: str
    description: str
    is_default: bool
    settings_json: dict[str, Any]

    model_config = {"from_attributes": True}


class ConnectorCreate(BaseModel):
    name: str
    provider_type: Literal["demo", "unifi_site_manager"]
    base_url: str = "https://api.ui.com"
    credentials: dict[str, Any] = Field(default_factory=dict)
    verify_tls: bool = True
    enabled: bool = True
    sync_interval_minutes: int = Field(default=0, ge=0, le=10080)


class ConnectorScheduleUpdate(BaseModel):
    sync_interval_minutes: int = Field(..., ge=0, le=10080)


class ConnectorOut(BaseModel):
    id: int
    name: str
    provider_type: str
    base_url: str
    verify_tls: bool
    enabled: bool
    sync_counter: int
    sync_interval_minutes: int = 0
    last_sync_at: datetime | None
    last_error: str | None

    model_config = {"from_attributes": True}


class WaiverCreate(BaseModel):
    rule_id: str
    resource_id: str
    reason: str
    expires_at: datetime | None = None


class WaiverOut(BaseModel):
    id: int
    site_id: int
    rule_id: str
    resource_id: str
    reason: str
    created_by: str
    expires_at: datetime | None
    created_at: datetime

    model_config = {"from_attributes": True}


class FindingOut(BaseModel):
    id: int
    rule_id: str
    category: str
    severity: str
    status: str
    resource_type: str
    resource_id: str
    resource_name: str
    title: str
    description: str
    remediation_steps: str
    evidence_json: dict[str, Any]

    model_config = {"from_attributes": True}


class DriftChange(BaseModel):
    section: str
    change_type: Literal["added", "removed", "changed"]
    resource_id: str
    resource_name: str
    details: dict[str, Any] = Field(default_factory=dict)


class SnapshotDiffOut(BaseModel):
    id: int
    site_id: int
    from_snapshot_id: int
    to_snapshot_id: int
    created_at: datetime
    added_count: int
    removed_count: int
    changed_count: int
    score_before: int | None = None
    score_after: int | None = None
    actor: str = "system"
    changes_json: list[dict[str, Any]]

    model_config = {"from_attributes": True}


class SiteSummaryOut(BaseModel):
    id: int
    client_id: int
    client_name: str
    connector_id: int
    connector_name: str
    external_site_id: str
    name: str
    timezone: str
    last_audited_at: datetime | None
    latest_score: int | None
    latest_grade: str | None
    device_count: int
    finding_counts: dict[str, int]


class SiteDetailOut(BaseModel):
    site: SiteSummaryOut
    category_scores: dict[str, int | None]
    findings: list[FindingOut]
    waivers: list[WaiverOut]
    recent_diffs: list[SnapshotDiffOut]
    latest_snapshot: dict[str, Any] | None


class FleetSummaryOut(BaseModel):
    total_clients: int
    total_sites: int
    total_devices: int
    average_score: float
    severity_totals: dict[str, int]
    sites: list[SiteSummaryOut]


class WebhookCreate(BaseModel):
    name: str
    url: str
    secret: str = ""
    events: list[str] = Field(default_factory=lambda: ["audit.completed", "drift.detected"])
    enabled: bool = True


class WebhookOut(BaseModel):
    id: int
    name: str
    url: str
    events_json: list[str]
    enabled: bool

    model_config = {"from_attributes": True}


class ClientOut(BaseModel):
    id: int
    name: str
    external_ref: str | None
    policy_profile_id: int | None
    site_count: int = 0


class ClientPolicyUpdate(BaseModel):
    policy_profile_id: int | None = None


class RuleCatalogItem(BaseModel):
    rule_id: str
    category: str
    default_severity: str
    title: str


class WifiRecommendationOut(BaseModel):
    id: str
    ap_id: str
    ap_name: str
    band: Literal["2.4GHz", "5GHz", "SSID"]
    severity: Literal["high", "medium", "low"]
    issue: str
    current_value: str
    recommended_value: str
    rationale: str
    unifi_ui_path: str


class WifiApSummaryOut(BaseModel):
    id: str
    name: str
    model: str
    ip: str
    radio_24_channel: int | None = None
    radio_24_width: int | None = None
    radio_24_tx_power_mode: str | None = None
    radio_5_channel: int | None = None
    radio_5_width: int | None = None
    tx_retry_pct: float | None = None
    client_count: int = 0
    wireless_client_count: int = 0
    load_share_pct: float = 0.0


class WifiOptimizerOut(BaseModel):
    wireless_health_score: int
    grade: str
    sub_scores: dict[str, int]
    ap_summaries: list[WifiApSummaryOut]
    recommendations: list[WifiRecommendationOut]


class ClientEventOut(BaseModel):
    id: int
    site_id: int
    client_mac: str
    client_name: str
    event_type: str
    from_device_id: str | None = None
    from_device_name: str | None = None
    to_device_id: str | None = None
    to_device_name: str | None = None
    ip_address: str = ""
    occurred_at: datetime

    model_config = {"from_attributes": True}


class SiteClientOut(NormalizedClient):
    uplink_device_name: str | None = None


class SiteClientsOut(BaseModel):
    clients: list[SiteClientOut]
    recent_events: list[ClientEventOut]


class SiteMetricSampleOut(BaseModel):
    id: int
    site_id: int
    captured_at: datetime
    score: int
    open_crit_high: int
    devices_online: int
    devices_total: int
    client_count: int
    wireless_client_count: int
    max_tx_retry_pct: float | None = None
    wan_latency_ms: float | None = None
    wan_packet_loss_pct: float | None = None

    model_config = {"from_attributes": True}


class IspMetricSampleOut(BaseModel):
    id: int
    site_id: int
    metric_time: str
    isp_name: str
    isp_asn: str
    avg_latency_ms: float | None = None
    max_latency_ms: float | None = None
    packet_loss_pct: float | None = None
    downtime_sec: int = 0
    uptime_pct: float | None = None
    download_kbps: int | None = None
    upload_kbps: int | None = None

    model_config = {"from_attributes": True}


class SiteTelemetrySummaryOut(BaseModel):
    isp_name: str = ""
    isp_asn: str = ""
    avg_latency_ms: float | None = None
    max_latency_ms: float | None = None
    avg_packet_loss_pct: float | None = None
    total_downtime_sec: int = 0
    outage_periods: int = 0


class SiteTelemetryOut(BaseModel):
    site_metrics: list[SiteMetricSampleOut]
    isp_metrics: list[IspMetricSampleOut]
    summary: SiteTelemetrySummaryOut


TemplateResourceType = Literal[
    "network",
    "wifi",
    "firewall_zone",
    "firewall_policy",
    "acl_rule",
    "dns_policy",
]


class ConfigTemplateCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    description: str = ""
    resource_type: TemplateResourceType
    payload_json: dict[str, Any] = Field(default_factory=dict)


class ConfigTemplateOut(BaseModel):
    id: int
    name: str
    description: str
    resource_type: str
    payload_json: dict[str, Any]
    created_by: str
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class TemplatePreviewRequest(BaseModel):
    site_ids: list[int] = Field(default_factory=list)


class ChangeJobOut(BaseModel):
    id: int
    template_id: int | None
    template_name: str
    site_id: int
    site_name: str = ""
    client_name: str = ""
    status: str
    planned_ops_json: list[dict[str, Any]]
    pre_change_snapshot_json: dict[str, Any]
    applied_ops_json: list[dict[str, Any]]
    error_message: str | None = None
    created_by: str
    created_at: datetime
    applied_at: datetime | None = None
    rolled_back_at: datetime | None = None

    model_config = {"from_attributes": True}


# ---------- Firmware Rollout Matrix & Orchestration ----------


class FirmwareVersionBucketOut(BaseModel):
    version: str
    count: int
    site_names: list[str] = Field(default_factory=list)


class FirmwareModelRowOut(BaseModel):
    model: str
    device_type: str
    total_count: int
    upgradable_count: int
    eol_count: int
    offline_count: int
    has_version_drift: bool
    latest_observed_version: str | None = None
    recommended_target_version: str | None = None
    pinned_version: str | None = None
    pinned_notes: str = ""
    baseline_id: int | None = None
    versions: list[FirmwareVersionBucketOut] = Field(default_factory=list)


class FirmwareDeviceRowOut(BaseModel):
    site_id: int
    site_name: str
    client_name: str
    connector_id: int
    connector_type: str
    device_id: str
    name: str
    model: str
    device_type: str
    ip: str = ""
    mac: str = ""
    status: str = "online"
    firmware_version: str = ""
    firmware_available_version: str | None = None
    firmware_upgradable: bool = False
    is_eol: bool = False
    uptime_sec: int | None = None
    pinned_version: str | None = None
    compliance_state: Literal[
        "current",
        "update_available",
        "behind_pin",
        "ahead_of_pin",
        "eol",
        "offline",
    ] = "current"
    unifi_path: str = ""


class FirmwareMatrixSummaryOut(BaseModel):
    total_devices: int
    up_to_date_count: int
    upgradable_count: int
    behind_pin_count: int
    eol_count: int
    offline_count: int
    drift_model_count: int
    total_models: int
    compliance_pct: int


class FirmwareMatrixOut(BaseModel):
    summary: FirmwareMatrixSummaryOut
    models: list[FirmwareModelRowOut] = Field(default_factory=list)
    devices: list[FirmwareDeviceRowOut] = Field(default_factory=list)


class FirmwareBaselineUpsert(BaseModel):
    model: str = Field(..., min_length=1, max_length=128)
    pinned_version: str = Field(..., min_length=1, max_length=128)
    notes: str = ""


class FirmwareBaselineOut(BaseModel):
    id: int
    model: str
    pinned_version: str
    notes: str
    updated_by: str
    updated_at: datetime

    model_config = {"from_attributes": True}


class FirmwareWaveTargetOut(BaseModel):
    site_id: int
    site_name: str
    client_name: str
    device_id: str
    device_name: str
    model: str
    device_type: str
    start_version: str = ""
    target_version: str | None = None
    current_version: str = ""
    status: Literal["pending", "upgraded", "unchanged", "offline"] = "pending"
    verified: bool = False
    unifi_path: str = ""


class FirmwareRolloutWaveOut(BaseModel):
    wave_number: int
    name: str
    role: Literal["canary", "pilot", "production"] = "production"
    status: Literal["pending", "in_progress", "verified", "blocked"] = "pending"
    started_at: str | None = None
    verified_at: str | None = None
    notes: str = ""
    targets: list[FirmwareWaveTargetOut] = Field(default_factory=list)


class FirmwareRolloutPlanCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=160)
    description: str = ""
    model_filter: str | None = None
    target_version: str | None = None
    maintenance_window: str = ""
    site_ids: list[int] = Field(default_factory=list)
    device_keys: list[str] = Field(default_factory=list)
    wave_count: int = Field(default=3, ge=1, le=5)
    include_current: bool = False


class FirmwareRolloutPlanOut(BaseModel):
    id: int
    name: str
    description: str
    model_filter: str | None = None
    target_version: str | None = None
    maintenance_window: str = ""
    status: str
    waves: list[FirmwareRolloutWaveOut] = Field(default_factory=list)
    total_targets: int = 0
    verified_targets: int = 0
    created_by: str
    created_at: datetime
    updated_at: datetime
    completed_at: datetime | None = None


class FirmwareWaveActionRequest(BaseModel):
    action: Literal["start", "pause", "reset"]
    notes: str | None = None


class FirmwareWaveVerifyRequest(BaseModel):
    sync_first: bool = False


class DeviceRestartOut(BaseModel):
    ok: bool
    site_id: int
    device_id: str
    device_name: str
    provider_type: str
    message: str

export interface User {
  id: number;
  email: string;
  full_name: string;
  role: "admin" | "tech" | "viewer" | string;
  is_active: boolean;
}

export interface SiteSummary {
  id: number;
  client_id: number;
  client_name: string;
  connector_id: number;
  connector_name: string;
  external_site_id: string;
  name: string;
  timezone: string;
  last_audited_at: string | null;
  latest_score: number | null;
  latest_grade: string | null;
  device_count: number;
  finding_counts: Record<string, number>;
}

export interface FleetSummary {
  total_clients: number;
  total_sites: number;
  total_devices: number;
  average_score: number;
  severity_totals: Record<string, number>;
  sites: SiteSummary[];
}

export interface Finding {
  id: number;
  rule_id: string;
  category: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  status: "open" | "waived";
  resource_type: string;
  resource_id: string;
  resource_name: string;
  title: string;
  description: string;
  remediation_steps: string;
  evidence_json: Record<string, unknown>;
}

export interface Waiver {
  id: number;
  site_id: number;
  rule_id: string;
  resource_id: string;
  reason: string;
  created_by: string;
  expires_at: string | null;
  created_at: string;
}

export interface DriftChange {
  section: string;
  change_type: "added" | "removed" | "changed" | string;
  resource_id: string;
  resource_name: string;
  details: Record<string, unknown>;
}

export interface SnapshotDiff {
  id: number;
  site_id: number;
  from_snapshot_id: number;
  to_snapshot_id: number;
  created_at: string;
  added_count: number;
  removed_count: number;
  changed_count: number;
  score_before?: number | null;
  score_after?: number | null;
  actor?: string;
  changes_json: DriftChange[];
}

export interface SnapshotPort {
  idx: number;
  state: string;
  connector: string;
  max_speed_mbps?: number | null;
  speed_mbps?: number | null;
  poe_enabled: boolean;
  poe_state?: string | null;
  poe_standard?: string | null;
  [key: string]: unknown;
}

export interface SnapshotClient {
  id: string;
  name: string;
  mac: string;
  ip: string;
  client_type: "wired" | "wireless" | "other" | string;
  uplink_device_id?: string | null;
  connected_at?: string | null;
  access_type: string;
  signal_dbm?: number | null;
  tx_rate_mbps?: number | null;
  [key: string]: unknown;
}

export interface SnapshotFirewallZone {
  id: string;
  name: string;
  origin: string;
  network_ids: string[];
  [key: string]: unknown;
}

export interface SnapshotACLRule {
  id: string;
  name: string;
  enabled: boolean;
  action: string;
  source: string;
  destination: string;
  protocol: string;
  index: number;
  [key: string]: unknown;
}

export interface SnapshotDNSPolicy {
  id: string;
  name: string;
  enabled: boolean;
  record_type: string;
  domain: string;
  target: string;
  ttl?: number | null;
  [key: string]: unknown;
}

export interface SnapshotWAN {
  id: string;
  name: string;
  enabled: boolean;
  ip: string;
  isp_name: string;
  isp_asn: string;
  avg_latency_ms?: number | null;
  max_latency_ms?: number | null;
  packet_loss_pct?: number | null;
  uptime_pct?: number | null;
  download_kbps?: number | null;
  upload_kbps?: number | null;
  [key: string]: unknown;
}

export interface SnapshotVPN {
  id: string;
  name: string;
  vpn_type: string;
  enabled: boolean;
  remote_subnet: string;
  status: string;
  [key: string]: unknown;
}

export interface SnapshotLAG {
  id: string;
  name: string;
  device_id: string;
  port_indices: number[];
  mode: string;
  [key: string]: unknown;
}

export interface SnapshotPendingDevice {
  id: string;
  mac: string;
  model: string;
  ip: string;
  firmware_version: string;
  [key: string]: unknown;
}

export interface SnapshotIspMetricPoint {
  metric_time: string;
  avg_latency_ms?: number | null;
  max_latency_ms?: number | null;
  packet_loss_pct?: number | null;
  downtime_sec: number;
  uptime_pct?: number | null;
  download_kbps?: number | null;
  upload_kbps?: number | null;
  isp_name: string;
  isp_asn: string;
  [key: string]: unknown;
}

export interface SnapshotProtectNVR {
  id: string;
  name: string;
  model_key: string;
  nvr_type?: string;
  mac?: string;
  application_version?: string | null;
  update_available?: string | null;
  release_channel?: string | null;
  controller_status?: string | null;
  arm_mode_status?: string | null;
  breach_event_count?: number;
  storage_used_bytes?: number | null;
  storage_total_bytes?: number | null;
  storage_used_pct?: number | null;
  camera_capacity_pct?: number | null;
  recording_retention_mode?: string | null;
  is_recording_disabled?: boolean;
  [key: string]: unknown;
}

export interface SnapshotProtectCamera {
  id: string;
  name: string;
  model_key: string;
  model: string;
  mac: string;
  ip: string;
  state: "CONNECTED" | "CONNECTING" | "DISCONNECTED" | string;
  firmware_version: string;
  uplink_device_id?: string | null;
  is_mic_enabled?: boolean | null;
  mic_volume?: number | null;
  video_mode?: string | null;
  hdr_type?: string | null;
  smart_detect_types?: string[];
  osd_name_enabled?: boolean | null;
  osd_date_enabled?: boolean | null;
  led_enabled?: boolean | null;
  active_patrol_slot?: number | null;
  snapshot_supported?: boolean;
  [key: string]: unknown;
}

export interface SnapshotDevice {
  id: string;
  name: string;
  mac: string;
  model: string;
  device_type: string;
  ip: string;
  status: string;
  firmware_version: string;
  firmware_available_version?: string | null;
  firmware_upgradable?: boolean;
  firmware_age_days?: number;
  is_eol?: boolean;
  stp_enabled?: boolean | null;
  poe_budget_watts?: number | null;
  poe_consumed_watts?: number | null;
  radio_24_channel?: number | null;
  radio_24_width?: number | null;
  radio_24_tx_power_mode?: string | null;
  radio_5_channel?: number | null;
  radio_5_width?: number | null;
  tx_retry_pct?: number | null;
  uplink_device_id?: string | null;
  uplink_tx_bps?: number | null;
  uplink_rx_bps?: number | null;
  cpu_pct?: number | null;
  mem_pct?: number | null;
  uptime_sec?: number | null;
  ports?: SnapshotPort[];
  [key: string]: unknown;
}

export interface SnapshotNetwork {
  id: string;
  name: string;
  purpose: string;
  vlan_id?: number | null;
  subnet: string;
  firewall_zone?: string | null;
  client_isolation: boolean;
  network_isolation: boolean;
  mdns_enabled: boolean;
  dhcp_dns_servers: string[];
  [key: string]: unknown;
}

export interface SnapshotWLAN {
  id: string;
  name: string;
  enabled: boolean;
  security: string;
  wpa_mode: string;
  is_guest: boolean;
  client_isolation: boolean;
  network_id?: string | null;
  band_steering?: string | null;
  [key: string]: unknown;
}

export interface SnapshotFirewallRule {
  id: string;
  name: string;
  enabled: boolean;
  ruleset: string;
  action: string;
  source: string;
  destination: string;
  dst_port: string;
  protocol: string;
  src_zone?: string | null;
  dst_zone?: string | null;
  index?: number;
  origin?: string;
  logging_enabled?: boolean | null;
  is_return_traffic?: boolean;
  [key: string]: unknown;
}

export interface SiteDetail {
  site: SiteSummary;
  category_scores: Record<string, number | null>;
  findings: Finding[];
  waivers: Waiver[];
  recent_diffs: SnapshotDiff[];
  latest_snapshot: {
    external_site_id?: string;
    client_name?: string;
    site_name?: string;
    timezone?: string;
    audit_coverage?: "full" | "partial_cloud" | string;
    data_sources?: string[];
    gateway_mac?: string | null;
    devices?: SnapshotDevice[];
    networks?: SnapshotNetwork[];
    wlans?: SnapshotWLAN[];
    firewall_rules?: SnapshotFirewallRule[];
    settings?: Record<string, unknown>;
    firewall_zones?: SnapshotFirewallZone[];
    acl_rules?: SnapshotACLRule[];
    dns_policies?: SnapshotDNSPolicy[];
    wans?: SnapshotWAN[];
    vpns?: SnapshotVPN[];
    lags?: SnapshotLAG[];
    pending_devices?: SnapshotPendingDevice[];
    clients?: SnapshotClient[];
    isp_metrics?: SnapshotIspMetricPoint[];
    protect_nvr?: SnapshotProtectNVR | null;
    protect_cameras?: SnapshotProtectCamera[];
  } | null;
}

export interface Connector {
  id: number;
  name: string;
  provider_type: "demo" | "unifi_site_manager";
  base_url: string;
  verify_tls: boolean;
  enabled: boolean;
  sync_counter: number;
  sync_interval_minutes: number;
  last_sync_at: string | null;
  last_error: string | null;
}

export interface ConnectorSyncStatus {
  connector_id: number;
  status: "idle" | "running" | "completed" | "failed" | "cancelled";
  stage: string;
  message: string;
  consoles_done: number;
  consoles_total: number;
  sites_total: number;
  sites_saved: number;
  started_at: string | null;
  updated_at: string | null;
  finished_at: string | null;
  error: string | null;
  result: {
    connector_id: number;
    synced_sites: number;
    drift_events: number;
    sync_counter: number;
  } | null;
}

export interface PolicySettings {
  approved_dns_servers: string[];
  max_firmware_age_days: number;
  min_poe_headroom_pct: number;
  max_tx_retry_pct: number;
  allowed_24ghz_widths: number[];
  disabled_rule_ids: string[];
}

export interface PolicyProfile {
  id: number;
  name: string;
  description: string;
  is_default: boolean;
  settings_json: PolicySettings;
}

export interface ClientSummary {
  id: number;
  name: string;
  external_ref: string | null;
  policy_profile_id: number | null;
  site_count: number;
}

export interface RuleCatalogItem {
  rule_id: string;
  category: string;
  default_severity: string;
  title: string;
}

export interface WebhookTarget {
  id: number;
  name: string;
  url: string;
  events_json: string[];
  enabled: boolean;
}

export interface WifiRecommendation {
  id: string;
  ap_id: string;
  ap_name: string;
  band: "2.4GHz" | "5GHz" | "SSID" | string;
  severity: "high" | "medium" | "low" | string;
  issue: string;
  current_value: string;
  recommended_value: string;
  rationale: string;
  unifi_ui_path: string;
}

export interface WifiApSummary {
  id: string;
  name: string;
  model: string;
  ip: string;
  radio_24_channel: number | null;
  radio_24_width: number | null;
  radio_24_tx_power_mode: string | null;
  radio_5_channel: number | null;
  radio_5_width: number | null;
  tx_retry_pct: number | null;
  client_count: number;
  wireless_client_count: number;
  load_share_pct: number;
}

export interface WifiOptimizerReport {
  wireless_health_score: number;
  grade: string;
  sub_scores: {
    channel_plan: number;
    width_hygiene: number;
    retry_health: number;
    security: number;
    ap_load_balance: number;
    [key: string]: number;
  };
  ap_summaries: WifiApSummary[];
  recommendations: WifiRecommendation[];
}

export interface ClientEvent {
  id: number;
  site_id: number;
  client_mac: string;
  client_name: string;
  event_type: "roam" | "reconnect" | "connect" | "disconnect" | string;
  from_device_id: string | null;
  from_device_name: string | null;
  to_device_id: string | null;
  to_device_name: string | null;
  ip_address: string;
  occurred_at: string;
}

export interface EnrichedClient extends SnapshotClient {
  uplink_device_name?: string | null;
}

export interface SiteClientsResponse {
  clients: EnrichedClient[];
  recent_events: ClientEvent[];
}

export interface SiteMetricSample {
  id: number;
  site_id: number;
  captured_at: string;
  score: number;
  open_crit_high: number;
  devices_online: number;
  devices_total: number;
  client_count: number;
  wireless_client_count: number;
  max_tx_retry_pct: number | null;
  wan_latency_ms: number | null;
  wan_packet_loss_pct: number | null;
}

export interface IspMetricSample {
  id: number;
  site_id: number;
  metric_time: string;
  isp_name: string;
  isp_asn: string;
  avg_latency_ms: number | null;
  max_latency_ms: number | null;
  packet_loss_pct: number | null;
  downtime_sec: number;
  uptime_pct: number | null;
  download_kbps: number | null;
  upload_kbps: number | null;
}

export interface SiteTelemetrySummary {
  isp_name: string;
  isp_asn: string;
  avg_latency_ms: number | null;
  max_latency_ms: number | null;
  avg_packet_loss_pct: number | null;
  total_downtime_sec: number;
  outage_periods: number;
}

export interface SiteTelemetryResponse {
  site_metrics: SiteMetricSample[];
  isp_metrics: IspMetricSample[];
  summary: SiteTelemetrySummary;
}

export type AccentTheme = "blue" | "teal" | "amber" | "neutral";
export type DensityMode = "compact" | "comfortable";
export type InspectorPosition = "bottom" | "right";

export interface UiPrefs {
  accent: AccentTheme;
  density: DensityMode;
  inspectorPosition: InspectorPosition;
  showNavLabels: boolean;
  showSitePane: boolean;
  showInspectorPane: boolean;
  showStatusBar: boolean;
  groupSitesByClient: boolean;
}

export type TemplateResourceType =
  | "network"
  | "wifi"
  | "firewall_zone"
  | "firewall_policy"
  | "acl_rule"
  | "dns_policy";

export interface ConfigTemplate {
  id: number;
  name: string;
  description: string;
  resource_type: TemplateResourceType | string;
  payload_json: Record<string, unknown>;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface PlannedOp {
  action: "CREATE" | "UPDATE" | string;
  method: "POST" | "PUT" | "DELETE" | string;
  resource_type: string;
  endpoint: string;
  resource_id: string | null;
  resource_name: string;
  payload: Record<string, unknown>;
  previous_state: Record<string, unknown> | null;
  created_id?: string | null;
  status_code?: number;
}

export interface ChangeJob {
  id: number;
  template_id: number | null;
  template_name: string;
  site_id: number;
  site_name: string;
  client_name: string;
  status: "preview" | "applied" | "rolled_back" | "failed" | string;
  planned_ops_json: PlannedOp[];
  pre_change_snapshot_json: Record<string, unknown>;
  applied_ops_json: PlannedOp[];
  error_message: string | null;
  created_by: string;
  created_at: string;
  applied_at: string | null;
  rolled_back_at: string | null;
}

export type FirmwareComplianceState =
  | "current"
  | "update_available"
  | "behind_pin"
  | "ahead_of_pin"
  | "eol"
  | "offline";

export interface FirmwareVersionBucket {
  version: string;
  count: number;
  site_names: string[];
}

export interface FirmwareModelRow {
  model: string;
  device_type: string;
  total_count: number;
  upgradable_count: number;
  eol_count: number;
  offline_count: number;
  has_version_drift: boolean;
  latest_observed_version: string | null;
  recommended_target_version: string | null;
  pinned_version: string | null;
  pinned_notes: string;
  baseline_id: number | null;
  versions: FirmwareVersionBucket[];
}

export interface FirmwareDeviceRow {
  site_id: number;
  site_name: string;
  client_name: string;
  connector_id: number;
  connector_type: string;
  device_id: string;
  name: string;
  model: string;
  device_type: string;
  ip: string;
  mac: string;
  status: string;
  firmware_version: string;
  firmware_available_version: string | null;
  firmware_upgradable: boolean;
  is_eol: boolean;
  uptime_sec: number | null;
  pinned_version: string | null;
  compliance_state: FirmwareComplianceState;
  unifi_path: string;
}

export interface FirmwareMatrixSummary {
  total_devices: number;
  up_to_date_count: number;
  upgradable_count: number;
  behind_pin_count: number;
  eol_count: number;
  offline_count: number;
  drift_model_count: number;
  total_models: number;
  compliance_pct: number;
}

export interface FirmwareMatrix {
  summary: FirmwareMatrixSummary;
  models: FirmwareModelRow[];
  devices: FirmwareDeviceRow[];
}

export interface FirmwareBaseline {
  id: number;
  model: string;
  pinned_version: string;
  notes: string;
  updated_by: string;
  updated_at: string;
}

export interface FirmwareWaveTarget {
  site_id: number;
  site_name: string;
  client_name: string;
  device_id: string;
  device_name: string;
  model: string;
  device_type: string;
  start_version: string;
  target_version: string | null;
  current_version: string;
  status: "pending" | "upgraded" | "unchanged" | "offline";
  verified: boolean;
  unifi_path: string;
}

export interface FirmwareRolloutWave {
  wave_number: number;
  name: string;
  role: "canary" | "pilot" | "production";
  status: "pending" | "in_progress" | "verified" | "blocked";
  started_at: string | null;
  verified_at: string | null;
  notes: string;
  targets: FirmwareWaveTarget[];
}

export interface FirmwareRolloutPlan {
  id: number;
  name: string;
  description: string;
  model_filter: string | null;
  target_version: string | null;
  maintenance_window: string;
  status: "draft" | "in_progress" | "completed" | "paused" | "cancelled" | string;
  waves: FirmwareRolloutWave[];
  total_targets: number;
  verified_targets: number;
  created_by: string;
  created_at: string;
  updated_at: string;
  completed_at: string | null;
}

export interface DeviceRestartResult {
  ok: boolean;
  site_id: number;
  device_id: string;
  device_name: string;
  provider_type: string;
  message: string;
}

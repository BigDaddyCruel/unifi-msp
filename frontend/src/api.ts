import type {
  ChangeJob,
  ClientSummary,
  ConfigTemplate,
  Connector,
  ConnectorSyncStatus,
  DeviceRestartResult,
  FirmwareBaseline,
  FirmwareMatrix,
  FirmwareRolloutPlan,
  FleetSummary,
  PolicyProfile,
  PolicySettings,
  RuleCatalogItem,
  SiteClientsResponse,
  SiteDetail,
  SiteTelemetryResponse,
  SnapshotDiff,
  TemplateResourceType,
  User,
  WebhookTarget,
  WifiOptimizerReport,
} from "./types";

const TOKEN_KEY = "netposture_token";

export function getStoredToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}

export function setStoredToken(token: string | null): void {
  if (token) {
    localStorage.setItem(TOKEN_KEY, token);
  } else {
    localStorage.removeItem(TOKEN_KEY);
  }
}

async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = getStoredToken();
  const headers = new Headers(init.headers || {});
  if (!headers.has("Content-Type") && init.body) {
    headers.set("Content-Type", "application/json");
  }
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  const resp = await fetch(path, { ...init, headers });
  if (!resp.ok) {
    const text = await resp.text();
    let msg = `Request failed (${resp.status})`;
    try {
      const parsed = JSON.parse(text);
      if (parsed.detail) msg = String(parsed.detail);
    } catch {
      if (text) msg = text;
    }
    throw new Error(msg);
  }
  if (resp.status === 204) {
    return undefined as T;
  }
  return (await resp.json()) as T;
}

export async function login(email: string, password: string): Promise<{ access_token: string; user: User }> {
  return apiFetch("/api/auth/login", {
    method: "POST",
    body: JSON.stringify({ email, password }),
  });
}

export async function fetchMe(): Promise<User> {
  return apiFetch("/api/auth/me");
}

export async function fetchFleetSummary(): Promise<FleetSummary> {
  return apiFetch("/api/fleet/summary");
}

export async function fetchSiteDetail(siteId: number): Promise<SiteDetail> {
  return apiFetch(`/api/sites/${siteId}`);
}

export async function fetchSiteWifiOptimizer(
  siteId: number,
  signal?: AbortSignal
): Promise<WifiOptimizerReport> {
  return apiFetch(`/api/sites/${siteId}/wifi-optimizer`, { signal });
}

export async function fetchSiteClients(
  siteId: number,
  signal?: AbortSignal
): Promise<SiteClientsResponse> {
  return apiFetch(`/api/sites/${siteId}/clients`, { signal });
}

export async function fetchSiteTelemetry(
  siteId: number,
  signal?: AbortSignal
): Promise<SiteTelemetryResponse> {
  return apiFetch(`/api/sites/${siteId}/telemetry`, { signal });
}

export async function fetchSiteTimeline(
  siteId: number,
  signal?: AbortSignal
): Promise<SnapshotDiff[]> {
  return apiFetch(`/api/sites/${siteId}/timeline`, { signal });
}

export async function fetchConnectors(): Promise<Connector[]> {
  return apiFetch("/api/connectors");
}

export async function createConnector(payload: {
  name: string;
  provider_type: "demo" | "unifi_site_manager";
  base_url: string;
  credentials: Record<string, unknown>;
  verify_tls: boolean;
  enabled?: boolean;
}): Promise<Connector> {
  return apiFetch("/api/connectors", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function deleteConnector(connectorId: number): Promise<void> {
  await apiFetch(`/api/connectors/${connectorId}`, { method: "DELETE" });
}

export async function testConnector(
  connectorId: number
): Promise<{ ok: boolean; sites_discovered: number; devices_discovered: number }> {
  return apiFetch(`/api/connectors/${connectorId}/test`, { method: "POST" });
}

export async function syncConnector(
  connectorId: number
): Promise<{ connector_id: number; synced_sites: number; drift_events: number; sync_counter: number }> {
  return apiFetch(`/api/connectors/${connectorId}/sync`, { method: "POST" });
}

export async function startConnectorSync(connectorId: number): Promise<ConnectorSyncStatus> {
  return apiFetch(`/api/connectors/${connectorId}/sync?background=true`, { method: "POST" });
}

export async function fetchConnectorSyncStatuses(): Promise<Record<string, ConnectorSyncStatus>> {
  return apiFetch("/api/connectors/sync-status");
}

export async function cancelConnectorSync(connectorId: number): Promise<ConnectorSyncStatus> {
  return apiFetch(`/api/connectors/${connectorId}/sync/cancel`, { method: "POST" });
}

export async function updateConnectorSchedule(
  connectorId: number,
  syncIntervalMinutes: number
): Promise<Connector> {
  return apiFetch(`/api/connectors/${connectorId}/schedule`, {
    method: "PATCH",
    body: JSON.stringify({ sync_interval_minutes: syncIntervalMinutes }),
  });
}

export async function createWaiver(
  siteId: number,
  payload: { rule_id: string; resource_id: string; reason: string; expires_at?: string | null }
): Promise<void> {
  await apiFetch(`/api/sites/${siteId}/waivers`, {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function deleteWaiver(waiverId: number): Promise<void> {
  await apiFetch(`/api/waivers/${waiverId}`, { method: "DELETE" });
}

export async function fetchPolicies(): Promise<PolicyProfile[]> {
  return apiFetch("/api/policies");
}

export async function createPolicy(payload: {
  name: string;
  description: string;
  is_default: boolean;
  settings: PolicySettings;
}): Promise<PolicyProfile> {
  return apiFetch("/api/policies", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function updatePolicy(
  policyId: number,
  payload: {
    name: string;
    description: string;
    is_default: boolean;
    settings: PolicySettings;
  }
): Promise<PolicyProfile> {
  return apiFetch(`/api/policies/${policyId}`, {
    method: "PUT",
    body: JSON.stringify(payload),
  });
}

export async function fetchClients(): Promise<ClientSummary[]> {
  return apiFetch("/api/clients");
}

export async function assignClientPolicy(clientId: number, policyProfileId: number | null): Promise<ClientSummary> {
  return apiFetch(`/api/clients/${clientId}/policy`, {
    method: "PATCH",
    body: JSON.stringify({ policy_profile_id: policyProfileId }),
  });
}

export async function fetchRules(): Promise<RuleCatalogItem[]> {
  return apiFetch("/api/rules");
}

export async function fetchWebhooks(): Promise<WebhookTarget[]> {
  return apiFetch("/api/webhooks");
}

export async function createWebhook(payload: {
  name: string;
  url: string;
  secret: string;
  events: string[];
  enabled: boolean;
}): Promise<WebhookTarget> {
  return apiFetch("/api/webhooks", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function deleteWebhook(webhookId: number): Promise<void> {
  await apiFetch(`/api/webhooks/${webhookId}`, { method: "DELETE" });
}

export async function testWebhook(
  webhookId: number
): Promise<{ target: string; status_code: number; ok: boolean; error?: string }> {
  return apiFetch(`/api/webhooks/${webhookId}/test`, { method: "POST" });
}

export async function downloadSiteExport(siteId: number, kind: "markdown" | "html"): Promise<void> {
  const token = getStoredToken();
  const resp = await fetch(`/api/sites/${siteId}/export/${kind}`, {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  });
  if (!resp.ok) throw new Error(`Export failed (${resp.status})`);
  const text = await resp.text();
  const mime = kind === "html" ? "text/html;charset=utf-8" : "text/markdown;charset=utf-8";
  const blob = new Blob([text], { type: mime });
  const url = URL.createObjectURL(blob);
  if (kind === "html") {
    window.open(url, "_blank", "noopener,noreferrer");
  } else {
    const a = document.createElement("a");
    a.href = url;
    a.download = `netposture-site-${siteId}.md`;
    a.click();
  }
}

export async function fetchTemplates(): Promise<ConfigTemplate[]> {
  return apiFetch("/api/templates");
}

export async function createTemplate(payload: {
  name: string;
  description: string;
  resource_type: TemplateResourceType;
  payload_json: Record<string, unknown>;
}): Promise<ConfigTemplate> {
  return apiFetch("/api/templates", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function updateTemplate(
  templateId: number,
  payload: {
    name: string;
    description: string;
    resource_type: TemplateResourceType;
    payload_json: Record<string, unknown>;
  }
): Promise<ConfigTemplate> {
  return apiFetch(`/api/templates/${templateId}`, {
    method: "PUT",
    body: JSON.stringify(payload),
  });
}

export async function deleteTemplate(templateId: number): Promise<void> {
  await apiFetch(`/api/templates/${templateId}`, { method: "DELETE" });
}

export async function previewTemplatePush(templateId: number, siteIds: number[]): Promise<ChangeJob[]> {
  return apiFetch(`/api/templates/${templateId}/preview`, {
    method: "POST",
    body: JSON.stringify({ site_ids: siteIds }),
  });
}

export async function fetchChangeJobs(): Promise<ChangeJob[]> {
  return apiFetch("/api/changes");
}

export async function applyChangeJob(jobId: number): Promise<ChangeJob> {
  return apiFetch(`/api/changes/${jobId}/apply`, { method: "POST" });
}

export async function rollbackChangeJob(jobId: number): Promise<ChangeJob> {
  return apiFetch(`/api/changes/${jobId}/rollback`, { method: "POST" });
}

export async function fetchFirmwareMatrix(params?: {
  site_id?: number;
  model?: string;
  device_type?: string;
  status_filter?: string;
}): Promise<FirmwareMatrix> {
  const qs = new URLSearchParams();
  if (params?.site_id) qs.set("site_id", String(params.site_id));
  if (params?.model) qs.set("model", params.model);
  if (params?.device_type) qs.set("device_type", params.device_type);
  if (params?.status_filter) qs.set("status_filter", params.status_filter);
  const suffix = qs.toString() ? `?${qs.toString()}` : "";
  return apiFetch(`/api/firmware/matrix${suffix}`);
}

export async function upsertFirmwareBaseline(payload: {
  model: string;
  pinned_version: string;
  notes: string;
}): Promise<FirmwareBaseline> {
  return apiFetch("/api/firmware/baselines", {
    method: "PUT",
    body: JSON.stringify(payload),
  });
}

export async function deleteFirmwareBaseline(baselineId: number): Promise<void> {
  await apiFetch(`/api/firmware/baselines/${baselineId}`, { method: "DELETE" });
}

export async function fetchFirmwarePlans(): Promise<FirmwareRolloutPlan[]> {
  return apiFetch("/api/firmware/plans");
}

export async function createFirmwarePlan(payload: {
  name: string;
  description?: string;
  model_filter?: string | null;
  target_version?: string | null;
  maintenance_window?: string;
  site_ids?: number[];
  device_keys?: string[];
  wave_count?: number;
  include_current?: boolean;
}): Promise<FirmwareRolloutPlan> {
  return apiFetch("/api/firmware/plans", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function deleteFirmwarePlan(planId: number): Promise<void> {
  await apiFetch(`/api/firmware/plans/${planId}`, { method: "DELETE" });
}

export async function runFirmwareWaveAction(
  planId: number,
  waveNumber: number,
  action: "start" | "pause" | "reset",
  notes?: string
): Promise<FirmwareRolloutPlan> {
  return apiFetch(`/api/firmware/plans/${planId}/waves/${waveNumber}/action`, {
    method: "POST",
    body: JSON.stringify({ action, notes }),
  });
}

export async function verifyFirmwareWave(
  planId: number,
  waveNumber: number,
  syncFirst: boolean
): Promise<FirmwareRolloutPlan> {
  return apiFetch(`/api/firmware/plans/${planId}/waves/${waveNumber}/verify`, {
    method: "POST",
    body: JSON.stringify({ sync_first: syncFirst }),
  });
}

export async function restartSiteDevice(siteId: number, deviceId: string): Promise<DeviceRestartResult> {
  return apiFetch(`/api/sites/${siteId}/devices/${encodeURIComponent(deviceId)}/restart`, {
    method: "POST",
  });
}

export async function fetchProtectCameraSnapshotBlob(
  siteId: number,
  cameraId: string,
  highQuality = false,
  signal?: AbortSignal
): Promise<Blob> {
  const token = getStoredToken();
  const resp = await fetch(
    `/api/sites/${siteId}/protect/cameras/${encodeURIComponent(cameraId)}/snapshot?high_quality=${highQuality ? "true" : "false"}`,
    {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
      signal,
    }
  );
  if (!resp.ok) {
    const text = await resp.text();
    let msg = `Snapshot failed (${resp.status})`;
    try {
      const parsed = JSON.parse(text);
      if (parsed.detail) msg = String(parsed.detail);
    } catch {
      if (text) msg = text;
    }
    throw new Error(msg);
  }
  return resp.blob();
}

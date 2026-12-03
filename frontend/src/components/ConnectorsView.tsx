import { useState } from "react";
import { Play, Plus, RefreshCw, Square, Trash2 } from "lucide-react";
import type { Connector, ConnectorSyncStatus, User } from "../types";

interface Props {
  user: User;
  connectors: Connector[];
  syncStatuses: Record<number, ConnectorSyncStatus>;
  busy: boolean;
  onSync: (id: number) => Promise<void>;
  onCancelSync: (id: number) => Promise<void>;
  onTest: (id: number) => Promise<void>;
  onDelete: (id: number) => Promise<void>;
  onUpdateSchedule: (id: number, syncIntervalMinutes: number) => Promise<void>;
  onCreate: (payload: {
    name: string;
    provider_type: "demo" | "unifi_site_manager";
    base_url: string;
    credentials: Record<string, unknown>;
    verify_tls: boolean;
  }) => Promise<void>;
}

const SCHEDULE_OPTIONS: Array<{ value: number; label: string }> = [
  { value: 0, label: "Manual" },
  { value: 15, label: "15m" },
  { value: 60, label: "1h" },
  { value: 360, label: "6h" },
  { value: 1440, label: "24h" },
];

function formatScheduleLabel(minutes: number): string {
  const match = SCHEDULE_OPTIONS.find((opt) => opt.value === minutes);
  return match ? match.label : `${minutes}m`;
}

function computeSyncProgressPct(st: ConnectorSyncStatus): number | null {
  if (st.stage === "saving" && st.sites_total > 0) {
    return Math.min(100, Math.round(80 + (st.sites_saved / st.sites_total) * 20));
  }
  if (st.stage === "fetching_consoles" && st.consoles_total > 0) {
    return Math.min(80, Math.round(10 + (st.consoles_done / st.consoles_total) * 70));
  }
  if (st.stage === "discovering") {
    return 8;
  }
  return null;
}

export function ConnectorsView({
  user,
  connectors,
  syncStatuses,
  busy,
  onSync,
  onCancelSync,
  onTest,
  onDelete,
  onUpdateSchedule,
  onCreate,
}: Props) {
  const [name, setName] = useState("");
  const [providerType, setProviderType] = useState<"unifi_site_manager" | "demo">("unifi_site_manager");
  const [apiKey, setApiKey] = useState("");

  const isAdmin = user.role === "admin";
  const canSync = user.role === "admin" || user.role === "tech";

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!name.trim()) return;
    const credentials: Record<string, unknown> =
      providerType === "demo" ? { mode: "demo" } : { api_key: apiKey.trim() };

    await onCreate({
      name: name.trim(),
      provider_type: providerType,
      base_url: providerType === "demo" ? "demo://local-msp-fleet" : "https://api.ui.com",
      credentials,
      verify_tls: true,
    });
    setName("");
    setApiKey("");
  }

  return (
    <div className="flex-1 grid grid-cols-1 lg:grid-cols-12 min-h-0 overflow-hidden">
      {/* Left: Configured Connectors Table */}
      <div className="lg:col-span-7 xl:col-span-8 border-r-2 border-pane flex flex-col min-h-0 surface-canvas">
        <div className="px-3 py-2 border-b border-emerald-500/35 bg-gradient-to-r from-emerald-500/12 via-[#181f2e] to-[#181f2e] flex items-center justify-between">
          <div className="flex items-center gap-2 text-[12.5px] font-semibold text-[#f1f5f9]">
            <span className="h-2 w-2 rounded-full bg-emerald-400" />
            <span>
              UniFi Site Manager Connectors <span className="font-mono text-emerald-300/80 ml-1">({connectors.length})</span>
            </span>
          </div>
          <span className="text-[11px] font-mono text-[#94a0b4]">Official api.ui.com · AES-256-GCM at rest</span>
        </div>

        <div className="flex-1 overflow-auto">
          <table className="w-full text-left border-collapse">
            <thead className="sticky top-0 surface-sidebar border-b border-pane text-[11px] uppercase tracking-wider text-[#8896ad]">
              <tr>
                <th className="py-1.5 px-3">Connector</th>
                <th className="py-1.5 px-2">Provider</th>
                <th className="py-1.5 px-2">Syncs</th>
                <th className="py-1.5 px-2">Schedule</th>
                <th className="py-1.5 px-2">Last Sync / Status</th>
                <th className="py-1.5 px-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1b1e24]">
              {connectors.map((c) => {
                const interval = c.sync_interval_minutes ?? 0;
                const hasCustomOption = !SCHEDULE_OPTIONS.some((opt) => opt.value === interval);
                const syncSt = syncStatuses[c.id];
                const isSyncing = syncSt?.status === "running";
                const progressPct = isSyncing && syncSt ? computeSyncProgressPct(syncSt) : null;
                return (
                <tr key={c.id} className="hover:bg-[#15181e]">
                  <td className="py-2 px-3">
                    <div className="font-medium text-[#e4e7ec]">{c.name}</div>
                    <div className="font-mono text-[11px] text-[#7e8796] truncate max-w-[280px]">{c.base_url}</div>
                    {isSyncing && syncSt && (
                      <div className="mt-1.5 space-y-1 max-w-[360px]">
                        <div className="flex items-center justify-between gap-2 font-mono text-[10.5px] text-accent">
                          <span className="truncate">{syncSt.message || "Syncing..."}</span>
                          {progressPct !== null && <span className="shrink-0">{progressPct}%</span>}
                        </div>
                        <div className="h-1.5 w-full rounded-full bg-[#1e222a] overflow-hidden">
                          <div
                            className="h-full bg-accent transition-all duration-300"
                            style={{ width: `${progressPct ?? 15}%` }}
                          />
                        </div>
                      </div>
                    )}
                    {!isSyncing && c.last_error && (
                      <div className="font-mono text-[11px] text-red-400 mt-0.5">{c.last_error}</div>
                    )}
                  </td>
                  <td className="py-2 px-2 font-mono text-[11.5px] text-[#9ca3af]">{c.provider_type}</td>
                  <td className="py-2 px-2 font-mono text-[12px] text-[#d1d5db]">{c.sync_counter}</td>
                  <td className="py-2 px-2 font-mono text-[11.5px]">
                    {isAdmin ? (
                      <select
                        value={interval}
                        disabled={busy || isSyncing}
                        onChange={(e) => onUpdateSchedule(c.id, Number(e.target.value))}
                        aria-label={`Polling schedule for ${c.name}`}
                        className="rounded-md border border-[#2a2f38] bg-[#0d0e11] px-2 py-1 font-mono text-[11.5px] text-[#e4e7ec] focus-accent disabled:opacity-50"
                      >
                        {SCHEDULE_OPTIONS.map((opt) => (
                          <option key={opt.value} value={opt.value}>
                            {opt.label}
                          </option>
                        ))}
                        {hasCustomOption && <option value={interval}>{interval}m</option>}
                      </select>
                    ) : (
                      <span className="text-[#9ca3af]">{formatScheduleLabel(interval)}</span>
                    )}
                  </td>
                  <td className="py-2 px-2 font-mono text-[11px] text-[#8b93a0]">
                    {isSyncing ? (
                      <span className="text-accent">Syncing now...</span>
                    ) : c.last_sync_at ? (
                      new Date(c.last_sync_at).toLocaleString()
                    ) : (
                      "Never"
                    )}
                  </td>
                  <td className="py-2 px-3 text-right whitespace-nowrap">
                    <div className="inline-flex items-center gap-1">
                      {canSync && (
                        <>
                          <button
                            onClick={() => onTest(c.id)}
                            disabled={busy || isSyncing}
                            className="inline-flex items-center gap-1 rounded-md border border-[#2a2f38] bg-[#171a20] hover:bg-[#232730] disabled:opacity-50 px-2 py-1 text-[11.5px] text-[#d1d5db]"
                            title="Test read-only connectivity without saving snapshot"
                          >
                            <Play className="h-3 w-3" />
                            Test
                          </button>
                          {isSyncing ? (
                            <button
                              onClick={() => onCancelSync(c.id)}
                              className="inline-flex items-center gap-1 rounded-md border border-red-500/40 bg-red-500/15 hover:bg-red-500/25 px-2 py-1 text-[11.5px] font-medium text-red-300"
                              title="Cancel running sync"
                            >
                              <Square className="h-3 w-3" />
                              Cancel
                            </button>
                          ) : (
                            <button
                              onClick={() => onSync(c.id)}
                              disabled={busy}
                              className="inline-flex items-center gap-1 rounded-md bg-accent disabled:opacity-50 px-2 py-1 text-[11.5px] font-medium text-white"
                            >
                              <RefreshCw className="h-3 w-3" />
                              Sync
                            </button>
                          )}
                        </>
                      )}
                      {isAdmin && (
                        <button
                          onClick={() => onDelete(c.id)}
                          disabled={busy}
                          className="p-1 rounded-md text-[#7e8796] hover:text-red-400 hover:bg-[#1e222a]"
                          title="Delete connector and its cached sites"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Right: Add Connector Form */}
      <div className="lg:col-span-5 xl:col-span-4 surface-elevated overflow-y-auto p-4">
        <form onSubmit={handleSubmit} className="space-y-3">
          <div className="flex items-center gap-1.5 text-[13px] font-semibold text-[#f3f4f6] border-b border-emerald-500/35 pb-2">
            <Plus className="h-4 w-4 text-emerald-400" />
            Add UniFi Site Manager Key
          </div>

          <p className="text-[11.5px] text-[#8b93a0] leading-relaxed">
            Connects via Ubiquiti&apos;s official Site Manager &amp; Cloud Connector Proxy (<span className="font-mono text-[#d1d5db]">api.ui.com</span>) for full Devices, VLANs, Wi-Fi, RF, and Zone-Based Firewall auditing. Requires UniFi OS 5.0.3+.
          </p>

          <div>
            <label className="block text-[11.5px] text-[#9ca3af] mb-1">Display Name</label>
            <input
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g., MSP Production Site Manager or Home Lab"
              className="w-full rounded-md border border-[#2a2f38] bg-[#0d0e11] px-2.5 py-1.5 text-[12.5px] text-[#e4e7ec] focus-accent"
              required
            />
          </div>

          <div>
            <label className="block text-[11.5px] text-[#9ca3af] mb-1">Provider Type</label>
            <select
              value={providerType}
              onChange={(e) => setProviderType(e.target.value as typeof providerType)}
              className="w-full rounded-md border border-[#2a2f38] bg-[#0d0e11] px-2.5 py-1.5 text-[12.5px] text-[#e4e7ec] focus-accent"
            >
              <option value="unifi_site_manager">UniFi Site Manager + Cloud Connector (api.ui.com)</option>
              <option value="demo">Demo MSP Sandbox Fleet</option>
            </select>
          </div>

          {providerType === "unifi_site_manager" && (
            <div>
              <label className="block text-[11.5px] text-[#9ca3af] mb-1">
                Site Manager X-API-KEY (generate at unifi.ui.com)
              </label>
              <input
                type="password"
                value={apiKey}
                onChange={(e) => setApiKey(e.target.value)}
                placeholder="Paste Site Manager API key"
                className="w-full rounded-md border border-[#2a2f38] bg-[#0d0e11] px-2.5 py-1.5 text-[12px] font-mono text-[#e4e7ec] focus-accent"
                required
              />
            </div>
          )}

          <button
            type="submit"
            disabled={busy || !isAdmin}
            className="w-full rounded-md bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 py-2 text-[12.5px] font-medium text-white"
          >
            {isAdmin ? "Save Encrypted Connector" : "Admin Role Required"}
          </button>
        </form>
      </div>
    </div>
  );
}

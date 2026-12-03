import { useEffect, useState } from "react";
import { Plus, Save } from "lucide-react";
import type { ClientSummary, PolicyProfile, PolicySettings, RuleCatalogItem, User } from "../types";

interface Props {
  user: User;
  policies: PolicyProfile[];
  clients: ClientSummary[];
  rules: RuleCatalogItem[];
  busy: boolean;
  onUpdatePolicy: (
    policyId: number,
    payload: { name: string; description: string; is_default: boolean; settings: PolicySettings }
  ) => Promise<void>;
  onCreatePolicy: (payload: {
    name: string;
    description: string;
    is_default: boolean;
    settings: PolicySettings;
  }) => Promise<void>;
  onAssignClientPolicy: (clientId: number, policyProfileId: number | null) => Promise<void>;
}

export function PoliciesView({
  user,
  policies,
  clients,
  rules,
  busy,
  onUpdatePolicy,
  onCreatePolicy,
  onAssignClientPolicy,
}: Props) {
  const [selectedId, setSelectedId] = useState<number | null>(policies[0]?.id ?? null);
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [dnsCsv, setDnsCsv] = useState("");
  const [maxFwDays, setMaxFwDays] = useState(90);
  const [minPoePct, setMinPoePct] = useState(20);
  const [maxTxRetry, setMaxTxRetry] = useState(15);
  const [allow40Mhz, setAllow40Mhz] = useState(false);
  const [disabledRules, setDisabledRules] = useState<string[]>([]);

  const [showNewForm, setShowNewForm] = useState(false);
  const [newName, setNewName] = useState("");
  const [newDesc, setNewDesc] = useState("");

  const isAdmin = user.role === "admin";
  const selected = policies.find((p) => p.id === selectedId) ?? policies[0] ?? null;

  useEffect(() => {
    if (!selected) return;
    setSelectedId(selected.id);
    setName(selected.name);
    setDescription(selected.description);
    setDnsCsv((selected.settings_json.approved_dns_servers || []).join(", "));
    setMaxFwDays(selected.settings_json.max_firmware_age_days ?? 90);
    setMinPoePct(selected.settings_json.min_poe_headroom_pct ?? 20);
    setMaxTxRetry(selected.settings_json.max_tx_retry_pct ?? 15);
    setAllow40Mhz((selected.settings_json.allowed_24ghz_widths || [20]).includes(40));
    setDisabledRules(selected.settings_json.disabled_rule_ids || []);
  }, [selected?.id, policies]);

  function toggleRule(ruleId: string) {
    setDisabledRules((prev) => (prev.includes(ruleId) ? prev.filter((r) => r !== ruleId) : [...prev, ruleId]));
  }

  async function handleSave(e: React.FormEvent) {
    e.preventDefault();
    if (!selected) return;
    const approved = dnsCsv
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    await onUpdatePolicy(selected.id, {
      name: name.trim(),
      description: description.trim(),
      is_default: selected.is_default,
      settings: {
        approved_dns_servers: approved,
        max_firmware_age_days: Number(maxFwDays),
        min_poe_headroom_pct: Number(minPoePct),
        max_tx_retry_pct: Number(maxTxRetry),
        allowed_24ghz_widths: allow40Mhz ? [20, 40] : [20],
        disabled_rule_ids: disabledRules,
      },
    });
  }

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    if (!newName.trim()) return;
    await onCreatePolicy({
      name: newName.trim(),
      description: newDesc.trim(),
      is_default: false,
      settings: selected?.settings_json ?? {
        approved_dns_servers: ["1.1.1.1", "1.0.0.1", "9.9.9.9", "8.8.8.8", "8.8.4.4"],
        max_firmware_age_days: 90,
        min_poe_headroom_pct: 20,
        max_tx_retry_pct: 15,
        allowed_24ghz_widths: [20],
        disabled_rule_ids: [],
      },
    });
    setNewName("");
    setNewDesc("");
    setShowNewForm(false);
  }

  return (
    <div className="flex-1 grid grid-cols-1 lg:grid-cols-12 min-h-0 overflow-hidden">
      {/* Left Pane: Profiles + Client Assignments */}
      <div className="lg:col-span-3 border-r-2 border-pane surface-sidebar flex flex-col min-h-0 overflow-y-auto">
        <div className="px-3 py-2 border-b border-violet-500/35 bg-gradient-to-r from-violet-500/12 via-[#181f2e] to-[#181f2e] flex items-center justify-between">
          <span className="inline-flex items-center gap-1.5 text-[11px] font-mono uppercase text-violet-200 font-semibold">
            <span className="h-1.5 w-1.5 rounded-full bg-violet-400" />
            Policy Profiles
          </span>
          {isAdmin && (
            <button
              onClick={() => setShowNewForm((v) => !v)}
              className="inline-flex items-center gap-1 text-[11.5px] text-violet-300 hover:underline"
            >
              <Plus className="h-3.5 w-3.5" />
              New
            </button>
          )}
        </div>

        {showNewForm && (
          <form onSubmit={handleCreate} className="p-2.5 border-b border-[#232730] bg-[#16191f] space-y-2">
            <input
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              placeholder="Profile name (e.g., HIPAA Strict)"
              className="w-full rounded-md border border-[#2a2f38] bg-[#0d0e11] px-2 py-1 text-[12px] text-[#e4e7ec] focus-accent"
              required
            />
            <input
              value={newDesc}
              onChange={(e) => setNewDesc(e.target.value)}
              placeholder="Short description"
              className="w-full rounded-md border border-[#2a2f38] bg-[#0d0e11] px-2 py-1 text-[12px] text-[#e4e7ec] focus-accent"
            />
            <div className="flex justify-end gap-1.5">
              <button type="button" onClick={() => setShowNewForm(false)} className="text-[11.5px] text-[#8b93a0] px-2 py-1">
                Cancel
              </button>
              <button type="submit" disabled={busy} className="rounded-md bg-accent px-2.5 py-1 text-[11.5px] font-medium text-white">
                Create
              </button>
            </div>
          </form>
        )}

        <div className="divide-y divide-[#1b1e24]">
          {policies.map((p) => (
            <button
              key={p.id}
              onClick={() => setSelectedId(p.id)}
              className={`w-full text-left px-3 py-2 border-l-[3px] transition-colors ${
                selected?.id === p.id
                  ? "bg-violet-500/18 border-l-violet-400 text-violet-100"
                  : "border-l-transparent hover:bg-[#171f30] text-[#cbd5e1]"
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-medium text-[12.5px] truncate">{p.name}</span>
                {p.is_default && (
                  <span className="font-mono text-[10px] uppercase px-1.5 py-0.5 rounded border border-[#2a2f38] text-[#9ca3af]">
                    default
                  </span>
                )}
              </div>
              <div className="text-[11px] font-mono text-[#7e8796] mt-0.5">
                {p.settings_json.disabled_rule_ids?.length || 0} disabled rule(s)
              </div>
            </button>
          ))}
        </div>

        {/* Client Policy Assignment */}
        <div className="mt-4 border-t-2 border-pane">
          <div className="px-3 py-2 border-b border-pane surface-header text-[11px] font-mono uppercase text-[#cbd5e1]">
            Client Assignments ({clients.length})
          </div>
          <div className="divide-y divide-[#1b1e24]">
            {clients.map((c) => (
              <div key={c.id} className="px-3 py-2 space-y-1">
                <div className="flex items-center justify-between text-[12px]">
                  <span className="font-medium text-[#e4e7ec] truncate">{c.name}</span>
                  <span className="font-mono text-[10.5px] text-[#7e8796]">{c.site_count} site(s)</span>
                </div>
                <select
                  value={c.policy_profile_id ?? ""}
                  disabled={!isAdmin || busy}
                  onChange={(e) => onAssignClientPolicy(c.id, e.target.value ? Number(e.target.value) : null)}
                  className="w-full rounded-md border border-[#2a2f38] bg-[#0d0e11] px-2 py-1 text-[11.5px] text-[#d1d5db] focus-accent"
                >
                  <option value="">(Use Default Profile)</option>
                  {policies.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name}
                    </option>
                  ))}
                </select>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Right Pane: Thresholds + Rule Enable/Disable Matrix */}
      <div className="lg:col-span-9 surface-canvas flex flex-col min-h-0 overflow-hidden">
        {selected && (
          <form onSubmit={handleSave} className="flex-1 flex flex-col min-h-0">
            <div className="px-4 py-2 border-b border-violet-500/35 bg-gradient-to-r from-violet-500/12 via-[#181f2e] to-[#181f2e] flex items-center justify-between gap-3">
              <div>
                <div className="flex items-center gap-2 text-[13px] font-semibold text-[#f3f4f6]">
                  <span className="h-2 w-2 rounded-full bg-violet-400" />
                  <span>{selected.name}</span>
                </div>
                <div className="text-[11.5px] text-[#94a0b4]">{selected.description || "Custom policy baseline"}</div>
              </div>
              <button
                type="submit"
                disabled={busy || !isAdmin}
                className="inline-flex items-center gap-1.5 rounded-md bg-violet-600 hover:bg-violet-500 disabled:opacity-50 px-3 py-1.5 text-[12px] font-medium text-white"
              >
                <Save className="h-3.5 w-3.5" />
                Save &amp; Re-Score Sites
              </button>
            </div>

            <div className="flex-1 overflow-y-auto p-4 space-y-4">
              {/* Thresholds Grid */}
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3">
                <div className="md:col-span-2 lg:col-span-4">
                  <label className="block text-[11.5px] text-[#9ca3af] mb-1">
                    Approved External DNS Resolvers (comma-separated; RFC1918 internal AD/DNS always permitted)
                  </label>
                  <input
                    value={dnsCsv}
                    onChange={(e) => setDnsCsv(e.target.value)}
                    className="w-full rounded-md border border-[#2a2f38] bg-[#121418] px-2.5 py-1.5 text-[12px] font-mono text-[#e4e7ec] focus-accent"
                  />
                </div>
                <div>
                  <label className="block text-[11.5px] text-[#9ca3af] mb-1">Max Firmware Age (days)</label>
                  <input
                    type="number"
                    value={maxFwDays}
                    onChange={(e) => setMaxFwDays(Number(e.target.value))}
                    className="w-full rounded-md border border-[#2a2f38] bg-[#121418] px-2.5 py-1.5 text-[12px] font-mono text-[#e4e7ec] focus-accent"
                  />
                </div>
                <div>
                  <label className="block text-[11.5px] text-[#9ca3af] mb-1">Min PoE Headroom (%)</label>
                  <input
                    type="number"
                    value={minPoePct}
                    onChange={(e) => setMinPoePct(Number(e.target.value))}
                    className="w-full rounded-md border border-[#2a2f38] bg-[#121418] px-2.5 py-1.5 text-[12px] font-mono text-[#e4e7ec] focus-accent"
                  />
                </div>
                <div>
                  <label className="block text-[11.5px] text-[#9ca3af] mb-1">Max TX Retry Rate (%)</label>
                  <input
                    type="number"
                    value={maxTxRetry}
                    onChange={(e) => setMaxTxRetry(Number(e.target.value))}
                    className="w-full rounded-md border border-[#2a2f38] bg-[#121418] px-2.5 py-1.5 text-[12px] font-mono text-[#e4e7ec] focus-accent"
                  />
                </div>
                <div className="flex items-end pb-1.5">
                  <label className="flex items-center gap-2 text-[12px] text-[#d1d5db]">
                    <input type="checkbox" checked={allow40Mhz} onChange={(e) => setAllow40Mhz(e.target.checked)} />
                    Allow 40 MHz on 2.4 GHz
                  </label>
                </div>
              </div>

              {/* Per-Rule Toggle Matrix */}
              <div className="rounded-lg border border-[#232730] overflow-hidden">
                <div className="px-3 py-1.5 bg-[#14161a] border-b border-[#232730] flex items-center justify-between">
                  <span className="text-[11px] font-mono uppercase text-[#8b93a0]">
                    Audit Rule Catalog ({rules.length - disabledRules.length}/{rules.length} enabled)
                  </span>
                  <span className="text-[11px] text-[#7e8796]">Uncheck a rule to disable it for this profile</span>
                </div>
                <table className="w-full text-left border-collapse">
                  <thead className="bg-[#121418] border-b border-[#232730] text-[11px] uppercase text-[#7e8796]">
                    <tr>
                      <th className="py-1.5 px-3 w-12">On</th>
                      <th className="py-1.5 px-2 w-24">Rule ID</th>
                      <th className="py-1.5 px-2 w-32">Category</th>
                      <th className="py-1.5 px-2 w-24">Severity</th>
                      <th className="py-1.5 px-2">Check</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1b1e24]">
                    {rules.map((r) => {
                      const enabled = !disabledRules.includes(r.rule_id);
                      return (
                        <tr
                          key={r.rule_id}
                          onClick={() => isAdmin && toggleRule(r.rule_id)}
                          className={`cursor-pointer ${enabled ? "hover:bg-[#15181e]" : "opacity-55 hover:bg-[#15181e]"}`}
                        >
                          <td className="py-1.5 px-3">
                            <input
                              type="checkbox"
                              checked={enabled}
                              disabled={!isAdmin}
                              onChange={() => {}}
                            />
                          </td>
                          <td className="py-1.5 px-2 font-mono text-[12px] text-[#e4e7ec]">{r.rule_id}</td>
                          <td className="py-1.5 px-2 font-mono text-[11px] text-[#8b93a0]">{r.category}</td>
                          <td className="py-1.5 px-2 font-mono text-[11px] uppercase text-[#9ca3af]">{r.default_severity}</td>
                          <td className="py-1.5 px-2 text-[12.5px] text-[#d1d5db]">{r.title}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          </form>
        )}
      </div>
    </div>
  );
}

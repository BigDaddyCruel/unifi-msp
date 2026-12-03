import { useEffect, useMemo, useState } from "react";
import {
  Check,
  Code2,
  Eye,
  Play,
  Plus,
  RefreshCw,
  RotateCcw,
  Save,
  Trash2,
  X,
} from "lucide-react";
import type {
  ChangeJob,
  ConfigTemplate,
  PlannedOp,
  SiteSummary,
  TemplateResourceType,
  User,
} from "../types";
import { formatTimestamp } from "../utils/networkFormat";

interface Props {
  user: User;
  templates: ConfigTemplate[];
  changeJobs: ChangeJob[];
  sites: SiteSummary[];
  busy: boolean;
  onCreateTemplate: (payload: {
    name: string;
    description: string;
    resource_type: TemplateResourceType;
    payload_json: Record<string, unknown>;
  }) => Promise<ConfigTemplate | void>;
  onUpdateTemplate: (
    templateId: number,
    payload: {
      name: string;
      description: string;
      resource_type: TemplateResourceType;
      payload_json: Record<string, unknown>;
    }
  ) => Promise<ConfigTemplate | void>;
  onDeleteTemplate: (templateId: number) => Promise<void>;
  onPreviewPush: (templateId: number, siteIds: number[]) => Promise<ChangeJob[]>;
  onApplyJob: (jobId: number) => Promise<ChangeJob | void>;
  onRollbackJob: (jobId: number) => Promise<ChangeJob | void>;
  onRefreshChanges: () => Promise<void>;
}

const RESOURCE_TYPES: Array<{ value: TemplateResourceType; label: string; endpoint: string }> = [
  { value: "network", label: "Network / VLAN", endpoint: "networks" },
  { value: "wifi", label: "Wi-Fi Broadcast", endpoint: "wifi/broadcasts" },
  { value: "firewall_zone", label: "Firewall Zone", endpoint: "firewall/zones" },
  { value: "firewall_policy", label: "Firewall Policy", endpoint: "firewall/policies" },
  { value: "acl_rule", label: "ACL Rule", endpoint: "acl-rules" },
  { value: "dns_policy", label: "DNS Policy", endpoint: "dns/policies" },
];

const STARTER_PAYLOADS: Record<TemplateResourceType, Record<string, unknown>> = {
  network: {
    name: "MSP Isolated IoT VLAN",
    purpose: "iot",
    vlanId: 40,
    isolationEnabled: true,
    mdnsForwardingEnabled: false,
    internetAccessEnabled: true,
    ipv4Configuration: {
      hostIpAddress: "10.99.40.1",
      prefixLength: 24,
      dhcpConfiguration: {
        mode: "DHCP_SERVER",
        dnsServerIpAddressesOverride: ["1.1.1.1", "9.9.9.9"],
      },
    },
  },
  wifi: {
    name: "MSP-Staff-WiFi",
    enabled: true,
    securityConfiguration: {
      type: "WPA2_WPA3_PERSONAL",
      passphrase: "ChangeMe-StrongPassphrase-2026!",
    },
    clientIsolationEnabled: false,
    bandSteeringEnabled: true,
  },
  firewall_zone: {
    name: "IoT-Isolated",
    origin: "USER_DEFINED",
    networkIds: [],
  },
  firewall_policy: {
    name: "MSP Block Untrusted Outbound DNS",
    enabled: true,
    action: { type: "BLOCK" },
    source: { zoneId: "Hotspot" },
    destination: {
      zoneId: "External",
      portFilter: { type: "PORT", items: [{ value: 53 }, { value: 853 }] },
    },
    ipProtocolScope: { ipVersion: "IPv4", protocolFilter: { protocol: { name: "tcp_udp" } } },
    loggingEnabled: true,
    index: 15,
  },
  acl_rule: {
    name: "MSP Block Legacy Telnet",
    enabled: true,
    action: { type: "BLOCK" },
    sourceFilter: { type: "ANY" },
    destinationFilter: { type: "ANY" },
    protocolFilter: ["tcp"],
    index: 25,
  },
  dns_policy: {
    name: "MSP Approved Internal Forwarder",
    enabled: true,
    recordType: "FORWARD_DOMAIN",
    domain: "corp.internal",
    ipv4Address: "1.1.1.1",
    ttlSeconds: 300,
  },
};

function jobStatusBadgeClass(status: string): string {
  switch (status) {
    case "preview":
      return "border-amber-500/35 bg-amber-500/10 text-amber-300";
    case "applied":
      return "border-emerald-500/35 bg-emerald-500/10 text-emerald-400";
    case "failed":
      return "border-red-500/35 bg-red-500/10 text-red-400";
    default:
      return "border-[#2a2f38] bg-[#16191f] text-[#9ca3af]";
  }
}

function methodBadgeClass(method: string): string {
  switch (method.toUpperCase()) {
    case "POST":
      return "border-emerald-500/35 bg-emerald-500/10 text-emerald-400";
    case "PUT":
      return "border-amber-500/35 bg-amber-500/10 text-amber-300";
    case "DELETE":
      return "border-red-500/35 bg-red-500/10 text-red-400";
    default:
      return "border-[#2a2f38] bg-[#16191f] text-[#9ca3af]";
  }
}

function summarizeSnapshotCounts(snap: Record<string, unknown> | null | undefined): Array<[string, number]> {
  if (!snap || typeof snap !== "object") return [];
  const keys = ["networks", "wlans", "firewall_rules", "firewall_zones", "acl_rules", "dns_policies"];
  return keys.map((k) => [k, Array.isArray(snap[k]) ? (snap[k] as unknown[]).length : 0]);
}

export function TemplatesView({
  user,
  templates,
  changeJobs,
  sites,
  busy,
  onCreateTemplate,
  onUpdateTemplate,
  onDeleteTemplate,
  onPreviewPush,
  onApplyJob,
  onRollbackJob,
  onRefreshChanges,
}: Props) {
  const isAdmin = user.role === "admin";

  const [selectedTemplateId, setSelectedTemplateId] = useState<number | null>(templates[0]?.id ?? null);
  const [isCreatingNew, setIsCreatingNew] = useState(templates.length === 0);

  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [resourceType, setResourceType] = useState<TemplateResourceType>("firewall_policy");
  const [payloadText, setPayloadText] = useState(() => JSON.stringify(STARTER_PAYLOADS.firewall_policy, null, 2));

  const [selectedSiteIds, setSelectedSiteIds] = useState<number[]>([]);
  const [inspectedJobIds, setInspectedJobIds] = useState<number[]>([]);

  const selectedTemplate = useMemo(
    () => (isCreatingNew ? null : templates.find((t) => t.id === selectedTemplateId) ?? templates[0] ?? null),
    [isCreatingNew, templates, selectedTemplateId]
  );

  // Sync editor state when switching template selection
  useEffect(() => {
    if (isCreatingNew) return;
    if (!selectedTemplate) {
      if (templates.length === 0) {
        startNewTemplate();
      }
      return;
    }
    setSelectedTemplateId(selectedTemplate.id);
    setName(selectedTemplate.name);
    setDescription(selectedTemplate.description);
    const rt = (RESOURCE_TYPES.some((r) => r.value === selectedTemplate.resource_type)
      ? selectedTemplate.resource_type
      : "network") as TemplateResourceType;
    setResourceType(rt);
    setPayloadText(JSON.stringify(selectedTemplate.payload_json ?? {}, null, 2));
  }, [selectedTemplate?.id, isCreatingNew, templates.length]);

  const jsonValidation = useMemo<{ valid: boolean; parsed: Record<string, unknown> | null; error: string | null }>(() => {
    try {
      const parsed: unknown = JSON.parse(payloadText);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        return { valid: false, parsed: null, error: "Payload must be a JSON object ({ ... })" };
      }
      return { valid: true, parsed: parsed as Record<string, unknown>, error: null };
    } catch (err) {
      return {
        valid: false,
        parsed: null,
        error: err instanceof Error ? err.message : "Invalid JSON syntax",
      };
    }
  }, [payloadText]);

  const isDirty = useMemo(() => {
    if (isCreatingNew || !selectedTemplate) return true;
    if (name.trim() !== selectedTemplate.name) return true;
    if (description.trim() !== selectedTemplate.description) return true;
    if (resourceType !== selectedTemplate.resource_type) return true;
    if (!jsonValidation.valid) return true;
    return JSON.stringify(jsonValidation.parsed) !== JSON.stringify(selectedTemplate.payload_json);
  }, [isCreatingNew, selectedTemplate, name, description, resourceType, jsonValidation]);

  const inspectedJobs = useMemo(
    () =>
      inspectedJobIds
        .map((id) => changeJobs.find((j) => j.id === id))
        .filter((j): j is ChangeJob => Boolean(j)),
    [inspectedJobIds, changeJobs]
  );

  function startNewTemplate() {
    setIsCreatingNew(true);
    setSelectedTemplateId(null);
    setName("");
    setDescription("");
    setResourceType("network");
    setPayloadText(JSON.stringify(STARTER_PAYLOADS.network, null, 2));
  }

  function selectExistingTemplate(tpl: ConfigTemplate) {
    setIsCreatingNew(false);
    setSelectedTemplateId(tpl.id);
    setName(tpl.name);
    setDescription(tpl.description);
    const rt = (RESOURCE_TYPES.some((r) => r.value === tpl.resource_type)
      ? tpl.resource_type
      : "network") as TemplateResourceType;
    setResourceType(rt);
    setPayloadText(JSON.stringify(tpl.payload_json ?? {}, null, 2));
  }

  function loadStarterForType(rt: TemplateResourceType) {
    setPayloadText(JSON.stringify(STARTER_PAYLOADS[rt], null, 2));
  }

  function formatJson() {
    if (jsonValidation.valid && jsonValidation.parsed) {
      setPayloadText(JSON.stringify(jsonValidation.parsed, null, 2));
    }
  }

  async function handleSaveTemplate(e: React.FormEvent) {
    e.preventDefault();
    if (!isAdmin || !jsonValidation.valid || !jsonValidation.parsed || !name.trim()) return;
    const payload = {
      name: name.trim(),
      description: description.trim(),
      resource_type: resourceType,
      payload_json: jsonValidation.parsed,
    };
    if (isCreatingNew || !selectedTemplate) {
      const created = await onCreateTemplate(payload);
      if (created) {
        setIsCreatingNew(false);
        setSelectedTemplateId(created.id);
      }
    } else {
      await onUpdateTemplate(selectedTemplate.id, payload);
    }
  }

  function toggleSite(siteId: number) {
    setSelectedSiteIds((prev) =>
      prev.includes(siteId) ? prev.filter((id) => id !== siteId) : [...prev, siteId]
    );
  }

  async function handlePreviewPush() {
    if (!isAdmin || !selectedTemplate || selectedSiteIds.length === 0) return;
    const createdJobs = await onPreviewPush(selectedTemplate.id, selectedSiteIds);
    if (createdJobs.length > 0) {
      setInspectedJobIds(createdJobs.map((j) => j.id));
    }
  }

  function renderOpSummary(ops: PlannedOp[]): string {
    if (!ops || ops.length === 0) return "0 ops";
    const counts: Record<string, number> = {};
    for (const op of ops) {
      const m = (op.method || op.action || "OP").toUpperCase();
      counts[m] = (counts[m] || 0) + 1;
    }
    return Object.entries(counts)
      .map(([m, n]) => `${n} ${m}`)
      .join(", ");
  }

  return (
    <div className="flex-1 grid grid-cols-1 lg:grid-cols-12 min-h-0 overflow-hidden">
      {/* Left Column: Saved Templates (top) + Change Jobs & Rollback History (bottom) */}
      <div className="lg:col-span-5 border-r-2 border-pane surface-sidebar flex flex-col min-h-0 overflow-hidden">
        {/* Top Half: Config Templates */}
        <div className="flex-1 min-h-0 flex flex-col border-b-2 border-pane">
          <div className="px-3 py-2 border-b border-cyan-500/35 bg-gradient-to-r from-cyan-500/12 via-[#181f2e] to-[#181f2e] flex items-center justify-between shrink-0">
            <span className="inline-flex items-center gap-1.5 text-[11px] font-mono uppercase text-cyan-200 font-semibold">
              <span className="h-1.5 w-1.5 rounded-full bg-cyan-400" />
              Config Templates ({templates.length})
            </span>
            {isAdmin && (
              <button
                type="button"
                onClick={startNewTemplate}
                className="inline-flex items-center gap-1 text-[11.5px] text-cyan-300 hover:underline"
              >
                <Plus className="h-3.5 w-3.5" />
                New Template
              </button>
            )}
          </div>

          <div className="flex-1 overflow-y-auto divide-y divide-[#1b1e24]">
            {templates.length === 0 ? (
              <div className="p-4 text-[12px] text-[#8b93a0]">
                No config templates saved yet. Create one on the right to start pushing configs across sites.
              </div>
            ) : (
              templates.map((tpl) => {
                const active = !isCreatingNew && selectedTemplate?.id === tpl.id;
                return (
                  <div
                    key={tpl.id}
                    onClick={() => selectExistingTemplate(tpl)}
                    className={`px-3 py-2 border-l-[3px] cursor-pointer flex items-center justify-between gap-2 transition-colors ${
                      active
                        ? "bg-cyan-500/18 border-l-cyan-400 text-cyan-100"
                        : "border-l-transparent hover:bg-[#171f30] text-[#cbd5e1]"
                    }`}
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="text-[12.5px] font-medium truncate">{tpl.name}</span>
                        <span className="font-mono text-[10px] px-1.5 py-0.5 rounded border border-[#2a2f38] bg-[#16191f] text-[#9ca3af] shrink-0">
                          {tpl.resource_type}
                        </span>
                      </div>
                      {tpl.description && (
                        <div className="text-[11px] text-[#7e8796] truncate mt-0.5">{tpl.description}</div>
                      )}
                    </div>
                    {isAdmin && (
                      <button
                        type="button"
                        disabled={busy}
                        onClick={async (e) => {
                          e.stopPropagation();
                          await onDeleteTemplate(tpl.id);
                          if (selectedTemplateId === tpl.id) {
                            setSelectedTemplateId(null);
                          }
                        }}
                        className="p-1 rounded text-[#7e8796] hover:text-red-400 hover:bg-[#1e222a] shrink-0"
                        title={`Delete template '${tpl.name}'`}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    )}
                  </div>
                );
              })
            )}
          </div>
        </div>

        {/* Bottom Half: Change Jobs & Rollback History */}
        <div className="flex-1 min-h-0 flex flex-col">
          <div className="px-3 py-2 border-b border-pane surface-header flex items-center justify-between shrink-0">
            <span className="text-[11px] font-mono uppercase text-[#cbd5e1]">
              Change Jobs &amp; Rollback History ({changeJobs.length})
            </span>
            <button
              type="button"
              disabled={busy}
              onClick={onRefreshChanges}
              className="inline-flex items-center gap-1 text-[11px] font-mono text-[#8b93a0] hover:text-white"
              title="Refresh change jobs"
            >
              <RefreshCw className="h-3 w-3" />
              Refresh
            </button>
          </div>

          <div className="flex-1 overflow-auto bg-[#0d0e11]">
            {changeJobs.length === 0 ? (
              <div className="p-4 text-[12px] text-[#8b93a0]">
                No change jobs yet. Select target sites on the right and click <span className="font-mono text-[#d1d5db]">Preview Diff (Dry-Run)</span>.
              </div>
            ) : (
              <table className="w-full text-left border-collapse">
                <thead className="sticky top-0 bg-[#121418] border-b border-[#232730] text-[10.5px] uppercase text-[#7e8796]">
                  <tr>
                    <th className="py-1.5 px-2">Job #</th>
                    <th className="py-1.5 px-2">Site</th>
                    <th className="py-1.5 px-2">Template</th>
                    <th className="py-1.5 px-2">Ops</th>
                    <th className="py-1.5 px-2">Status</th>
                    <th className="py-1.5 px-2">By</th>
                    <th className="py-1.5 px-2 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1b1e24] text-[11.5px]">
                  {changeJobs.map((job) => {
                    const opsList = job.applied_ops_json.length > 0 ? job.applied_ops_json : job.planned_ops_json;
                    const canApply = isAdmin && job.status === "preview";
                    const canRollback =
                      isAdmin &&
                      (job.status === "applied" || (job.status === "failed" && job.applied_ops_json.length > 0));
                    const isInspected = inspectedJobIds.includes(job.id);
                    return (
                      <tr
                        key={job.id}
                        className={isInspected ? "bg-accent-soft" : "hover:bg-[#15181e]"}
                      >
                        <td className="py-1.5 px-2 font-mono text-[#e4e7ec] whitespace-nowrap">#{job.id}</td>
                        <td className="py-1.5 px-2 max-w-[140px]">
                          <div className="text-[#e4e7ec] truncate">{job.site_name || `Site #${job.site_id}`}</div>
                          {job.client_name && (
                            <div className="text-[10px] text-[#7e8796] truncate">{job.client_name}</div>
                          )}
                        </td>
                        <td className="py-1.5 px-2 text-[#d1d5db] max-w-[130px] truncate">{job.template_name}</td>
                        <td className="py-1.5 px-2 font-mono text-[11px] text-[#9ca3af] whitespace-nowrap">
                          {renderOpSummary(opsList)}
                        </td>
                        <td className="py-1.5 px-2 whitespace-nowrap">
                          <span
                            className={`inline-block font-mono text-[10px] uppercase px-1.5 py-0.5 rounded border ${jobStatusBadgeClass(
                              job.status
                            )}`}
                          >
                            {job.status}
                          </span>
                        </td>
                        <td className="py-1.5 px-2 font-mono text-[10.5px] text-[#7e8796] max-w-[100px] truncate">
                          {job.created_by}
                        </td>
                        <td className="py-1.5 px-2 text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-1">
                            {canApply && (
                              <button
                                type="button"
                                disabled={busy}
                                onClick={async () => {
                                  const updated = await onApplyJob(job.id);
                                  if (updated) setInspectedJobIds([updated.id]);
                                }}
                                className="inline-flex items-center gap-1 rounded bg-accent disabled:opacity-50 px-1.5 py-0.5 text-[10.5px] font-medium text-white"
                                title="Capture pre-change snapshot and apply"
                              >
                                <Play className="h-2.5 w-2.5" />
                                Apply
                              </button>
                            )}
                            {canRollback && (
                              <button
                                type="button"
                                disabled={busy}
                                onClick={async () => {
                                  const updated = await onRollbackJob(job.id);
                                  if (updated) setInspectedJobIds([updated.id]);
                                }}
                                className="inline-flex items-center gap-1 rounded border border-red-500/40 bg-red-500/10 hover:bg-red-500/20 disabled:opacity-50 px-1.5 py-0.5 text-[10.5px] font-medium text-red-300"
                                title="One-click rollback to pre-change state"
                              >
                                <RotateCcw className="h-2.5 w-2.5" />
                                Rollback
                              </button>
                            )}
                            <button
                              type="button"
                              onClick={() => setInspectedJobIds([job.id])}
                              className="inline-flex items-center gap-1 rounded border border-[#2a2f38] bg-[#16191f] hover:bg-[#232730] px-1.5 py-0.5 text-[10.5px] text-[#d1d5db]"
                              title="Inspect planned/applied ops and snapshot"
                            >
                              <Eye className="h-2.5 w-2.5" />
                              Inspect
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </div>
        </div>
      </div>

      {/* Right Column: Template Editor + Multi-Site Push Preview + Change Job Inspector Drawer */}
      <div className="lg:col-span-7 surface-canvas flex flex-col min-h-0 overflow-y-auto">
        <form onSubmit={handleSaveTemplate} className="border-b-2 border-pane">
          <div className="px-4 py-2 border-b border-cyan-500/35 bg-gradient-to-r from-cyan-500/12 via-[#181f2e] to-[#181f2e] flex items-center justify-between gap-3">
            <div>
              <div className="flex items-center gap-2 text-[13px] font-semibold text-[#f3f4f6]">
                <span className="h-2 w-2 rounded-full bg-cyan-400" />
                <span>
                  {isCreatingNew || !selectedTemplate
                    ? "New Golden-Config Template"
                    : `Edit Template: ${selectedTemplate.name}`}
                </span>
              </div>
              <div className="text-[11px] font-mono text-[#7e8796]">
                Official Network Integration v1 · /v1/connector/consoles/&#123;consoleId&#125;/proxy/network/integration/v1/sites/&#123;siteId&#125;/
                {RESOURCE_TYPES.find((r) => r.value === resourceType)?.endpoint ?? "networks"}
              </div>
            </div>
            <button
              type="submit"
              disabled={busy || !isAdmin || !jsonValidation.valid || !name.trim()}
              className="inline-flex items-center gap-1.5 rounded-md bg-accent disabled:opacity-50 px-3 py-1.5 text-[12px] font-medium text-white shrink-0"
            >
              <Save className="h-3.5 w-3.5" />
              {isCreatingNew || !selectedTemplate ? "Create Template" : "Save Template"}
            </button>
          </div>

          <div className="p-4 space-y-3">
            {!isAdmin && (
              <div className="rounded-md border border-[#2a2f38] bg-[#14161a] px-3 py-2 text-[11.5px] text-[#9ca3af]">
                Read-only view: <span className="font-mono text-[#e4e7ec]">admin</span> role is required to create/edit templates, run dry-run previews, apply changes, or rollback.
              </div>
            )}

            <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
              <div className="md:col-span-6">
                <label className="block text-[11.5px] text-[#9ca3af] mb-1">Template Name</label>
                <input
                  value={name}
                  disabled={!isAdmin}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="e.g., MSP Corporate IoT VLAN"
                  className="w-full rounded-md border border-[#2a2f38] bg-[#121418] px-2.5 py-1.5 text-[12.5px] text-[#e4e7ec] focus-accent disabled:opacity-60"
                  required
                />
              </div>
              <div className="md:col-span-6">
                <div className="flex items-center justify-between mb-1">
                  <label className="text-[11.5px] text-[#9ca3af]">Resource Type</label>
                  {isAdmin && (
                    <button
                      type="button"
                      onClick={() => loadStarterForType(resourceType)}
                      className="text-[11px] font-mono text-accent hover:underline"
                    >
                      Load Starter JSON
                    </button>
                  )}
                </div>
                <select
                  value={resourceType}
                  disabled={!isAdmin}
                  onChange={(e) => {
                    const rt = e.target.value as TemplateResourceType;
                    setResourceType(rt);
                    if (isCreatingNew) {
                      loadStarterForType(rt);
                    }
                  }}
                  className="w-full rounded-md border border-[#2a2f38] bg-[#121418] px-2.5 py-1.5 text-[12px] font-mono text-[#e4e7ec] focus-accent disabled:opacity-60"
                >
                  {RESOURCE_TYPES.map((rt) => (
                    <option key={rt.value} value={rt.value}>
                      {rt.value} — {rt.label} (/{rt.endpoint})
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div>
              <label className="block text-[11.5px] text-[#9ca3af] mb-1">Description</label>
              <input
                value={description}
                disabled={!isAdmin}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="MSP standard purpose & compliance intent"
                className="w-full rounded-md border border-[#2a2f38] bg-[#121418] px-2.5 py-1.5 text-[12px] text-[#e4e7ec] focus-accent disabled:opacity-60"
              />
            </div>

            <div>
              <div className="flex items-center justify-between mb-1">
                <div className="flex items-center gap-2">
                  <label className="text-[11.5px] text-[#9ca3af]">Payload JSON</label>
                  {jsonValidation.valid ? (
                    <span className="inline-flex items-center gap-1 font-mono text-[10.5px] text-emerald-400">
                      <Check className="h-3 w-3" />
                      VALID JSON
                    </span>
                  ) : (
                    <span className="font-mono text-[10.5px] text-red-400">
                      INVALID JSON: {jsonValidation.error}
                    </span>
                  )}
                </div>
                <button
                  type="button"
                  disabled={!jsonValidation.valid}
                  onClick={formatJson}
                  className="inline-flex items-center gap-1 text-[11px] font-mono text-[#9ca3af] hover:text-white disabled:opacity-40"
                >
                  <Code2 className="h-3 w-3" />
                  Format JSON
                </button>
              </div>
              <textarea
                value={payloadText}
                disabled={!isAdmin}
                onChange={(e) => setPayloadText(e.target.value)}
                rows={10}
                spellCheck={false}
                className={`w-full rounded-md border bg-[#121418] px-3 py-2 text-[12px] font-mono text-[#e4e7ec] focus-accent disabled:opacity-60 ${
                  jsonValidation.valid ? "border-[#2a2f38]" : "border-red-500/60"
                }`}
              />
            </div>
          </div>
        </form>

        {/* Push to Sites Section */}
        <div className="p-4 border-b border-[#232730] space-y-3 bg-[#121418]">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="text-[12.5px] font-semibold text-[#f3f4f6]">Push to Fleet Sites (Dry-Run Preview)</div>
              <div className="text-[11px] text-[#7e8796]">
                Select target sites to generate exact <span className="font-mono">POST</span>/<span className="font-mono">PUT</span> operations before taking a pre-change snapshot.
              </div>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={!isAdmin || sites.length === 0}
                onClick={() =>
                  setSelectedSiteIds(
                    selectedSiteIds.length === sites.length ? [] : sites.map((s) => s.id)
                  )
                }
                className="rounded-md border border-[#2a2f38] bg-[#16191f] hover:bg-[#232730] disabled:opacity-50 px-2 py-1 text-[11px] font-mono text-[#d1d5db]"
              >
                {selectedSiteIds.length === sites.length && sites.length > 0 ? "Clear All" : "Select All"}
              </button>
              <button
                type="button"
                disabled={
                  busy ||
                  !isAdmin ||
                  isCreatingNew ||
                  !selectedTemplate ||
                  selectedSiteIds.length === 0 ||
                  isDirty
                }
                onClick={handlePreviewPush}
                className="inline-flex items-center gap-1.5 rounded-md bg-accent disabled:opacity-50 px-3 py-1 text-[12px] font-medium text-white"
                title={
                  isDirty && !isCreatingNew
                    ? "Save template edits before running dry-run preview"
                    : "Run dry-run diff preview across selected sites"
                }
              >
                <Eye className="h-3.5 w-3.5" />
                Preview Diff (Dry-Run)
              </button>
            </div>
          </div>

          {isDirty && !isCreatingNew && selectedTemplate && (
            <div className="text-[11px] font-mono text-amber-300">
              Unsaved changes in template editor — save template before previewing push.
            </div>
          )}

          <div className="grid grid-cols-1 md:grid-cols-2 gap-1.5">
            {sites.map((s) => {
              const checked = selectedSiteIds.includes(s.id);
              return (
                <label
                  key={s.id}
                  className={`flex items-center justify-between gap-2 rounded-md border px-2.5 py-1.5 text-[12px] ${
                    !isAdmin ? "cursor-not-allowed opacity-70" : "cursor-pointer"
                  } ${
                    checked
                      ? "border-accent bg-accent-soft text-[#f3f4f6]"
                      : "border-[#232730] bg-[#0d0e11] text-[#d1d5db] hover:bg-[#16191f]"
                  }`}
                >
                  <div className="flex items-center gap-2 min-w-0">
                    <input
                      type="checkbox"
                      disabled={!isAdmin}
                      checked={checked}
                      onChange={() => toggleSite(s.id)}
                    />
                    <div className="min-w-0">
                      <div className="text-[10.5px] text-[#7e8796] truncate">{s.client_name}</div>
                      <div className="font-medium truncate">{s.name}</div>
                    </div>
                  </div>
                  <span className="font-mono text-[11px] text-[#8b93a0] shrink-0">
                    {s.latest_grade ?? "-"} {s.latest_score ?? "--"}
                  </span>
                </label>
              );
            })}
          </div>
        </div>

        {/* Preview / Apply / Rollback Drawer */}
        {inspectedJobs.length > 0 && (
          <div className="p-4 space-y-3">
            <div className="flex items-center justify-between border-b border-[#232730] pb-2">
              <div className="text-[12.5px] font-semibold text-[#f3f4f6]">
                Change Job Inspector &amp; Safe Apply / Rollback ({inspectedJobs.length})
              </div>
              <button
                type="button"
                onClick={() => setInspectedJobIds([])}
                className="text-[#8b93a0] hover:text-white p-1 rounded hover:bg-[#1e222a]"
                title="Close inspector drawer"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>

            {inspectedJobs.map((job) => {
              const ops = job.applied_ops_json.length > 0 ? job.applied_ops_json : job.planned_ops_json;
              const snapCounts = summarizeSnapshotCounts(job.pre_change_snapshot_json);
              const canApply = isAdmin && job.status === "preview";
              const canRollback =
                isAdmin &&
                (job.status === "applied" || (job.status === "failed" && job.applied_ops_json.length > 0));

              return (
                <div
                  key={job.id}
                  className="rounded-lg border border-[#232730] bg-[#121418] overflow-hidden"
                >
                  <div className="px-3 py-2 bg-[#14161a] border-b border-[#232730] flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-[12px] font-semibold text-[#f3f4f6]">Job #{job.id}</span>
                      <span
                        className={`font-mono text-[10px] uppercase px-1.5 py-0.5 rounded border ${jobStatusBadgeClass(
                          job.status
                        )}`}
                      >
                        {job.status}
                      </span>
                      <span className="text-[12px] text-[#e4e7ec]">
                        {job.client_name ? `${job.client_name} / ` : ""}
                        {job.site_name || `Site #${job.site_id}`}
                      </span>
                      <span className="font-mono text-[11px] text-[#7e8796]">· {job.template_name}</span>
                    </div>

                    <div className="flex items-center gap-1.5">
                      {canApply && (
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => onApplyJob(job.id)}
                          className="inline-flex items-center gap-1 rounded-md bg-accent disabled:opacity-50 px-2.5 py-1 text-[11.5px] font-medium text-white"
                        >
                          <Play className="h-3 w-3" />
                          Apply with Pre-Change Snapshot
                        </button>
                      )}
                      {canRollback && (
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => onRollbackJob(job.id)}
                          className="inline-flex items-center gap-1 rounded-md border border-red-500/40 bg-red-500/10 hover:bg-red-500/20 disabled:opacity-50 px-2.5 py-1 text-[11.5px] font-medium text-red-300"
                        >
                          <RotateCcw className="h-3 w-3" />
                          One-Click Rollback
                        </button>
                      )}
                    </div>
                  </div>

                  <div className="p-3 space-y-2.5">
                    <div className="flex flex-wrap gap-4 font-mono text-[10.5px] text-[#7e8796]">
                      <span>created: {formatTimestamp(job.created_at)}</span>
                      {job.applied_at && <span>applied: {formatTimestamp(job.applied_at)}</span>}
                      {job.rolled_back_at && <span>rolled_back: {formatTimestamp(job.rolled_back_at)}</span>}
                      <span>by: {job.created_by}</span>
                    </div>

                    {job.error_message && (
                      <div className="rounded-md border border-red-500/40 bg-red-500/10 px-2.5 py-1.5 font-mono text-[11px] text-red-300">
                        {job.error_message}
                      </div>
                    )}

                    {snapCounts.length > 0 && (
                      <div className="rounded-md border border-[#232730] bg-[#0d0e11] px-2.5 py-1.5 flex flex-wrap items-center gap-3 font-mono text-[10.5px] text-[#8b93a0]">
                        <span className="uppercase text-[#6b7280]">Pre-Change Snapshot:</span>
                        {snapCounts.map(([k, count]) => (
                          <span key={k}>
                            {k}={count}
                          </span>
                        ))}
                      </div>
                    )}

                    {ops.map((op, idx) => (
                      <div
                        key={idx}
                        className="rounded-md border border-[#232730] bg-[#0d0e11] p-2.5 space-y-2"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2 min-w-0">
                            <span
                              className={`font-mono text-[10.5px] font-semibold px-1.5 py-0.5 rounded border ${methodBadgeClass(
                                op.method
                              )}`}
                            >
                              {op.method}
                            </span>
                            <span className="font-mono text-[11.5px] text-[#e4e7ec] truncate">
                              /{op.endpoint}
                            </span>
                            <span className="text-[11.5px] text-[#9ca3af]">({op.resource_name})</span>
                          </div>
                          <div className="flex items-center gap-2 font-mono text-[10.5px] text-[#7e8796]">
                            {op.created_id && <span>created_id={op.created_id}</span>}
                            {op.resource_id && <span>resource_id={op.resource_id}</span>}
                            {op.status_code !== undefined && <span>HTTP {op.status_code}</span>}
                          </div>
                        </div>

                        <div className={op.previous_state ? "grid grid-cols-1 md:grid-cols-2 gap-2" : ""}>
                          <div className="rounded border border-[#1f232b] bg-[#121418] p-2">
                            <div className="font-mono text-[10px] uppercase text-[#7e8796] mb-1">
                              Target Payload ({op.action})
                            </div>
                            <pre className="font-mono text-[11px] text-[#d1d5db] overflow-x-auto whitespace-pre-wrap break-all">
                              {JSON.stringify(op.payload, null, 2)}
                            </pre>
                          </div>

                          {op.previous_state && (
                            <div className="rounded border border-[#1f232b] bg-[#121418] p-2">
                              <div className="font-mono text-[10px] uppercase text-[#7e8796] mb-1">
                                Previous State (Rollback Baseline)
                              </div>
                              <pre className="font-mono text-[11px] text-[#9ca3af] overflow-x-auto whitespace-pre-wrap break-all">
                                {JSON.stringify(op.previous_state, null, 2)}
                              </pre>
                            </div>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}

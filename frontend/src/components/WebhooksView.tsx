import { useState } from "react";
import { Plus, Send, Trash2 } from "lucide-react";
import type { User, WebhookTarget } from "../types";

interface Props {
  user: User;
  webhooks: WebhookTarget[];
  busy: boolean;
  onCreate: (payload: {
    name: string;
    url: string;
    secret: string;
    events: string[];
    enabled: boolean;
  }) => Promise<void>;
  onDelete: (id: number) => Promise<void>;
  onTest: (id: number) => Promise<void>;
}

const ALL_EVENTS = ["audit.completed", "drift.detected"] as const;

export function WebhooksView({ user, webhooks, busy, onCreate, onDelete, onTest }: Props) {
  const [name, setName] = useState("");
  const [url, setUrl] = useState("");
  const [secret, setSecret] = useState("");
  const [events, setEvents] = useState<string[]>(["audit.completed", "drift.detected"]);

  const isAdmin = user.role === "admin";

  function toggleEvent(ev: string) {
    setEvents((prev) => (prev.includes(ev) ? prev.filter((x) => x !== ev) : [...prev, ev]));
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!name.trim() || !url.trim() || events.length === 0) return;
    await onCreate({
      name: name.trim(),
      url: url.trim(),
      secret: secret.trim(),
      events,
      enabled: true,
    });
    setName("");
    setUrl("");
    setSecret("");
  }

  return (
    <div className="flex-1 grid grid-cols-1 lg:grid-cols-12 min-h-0 overflow-hidden">
      <div className="lg:col-span-7 xl:col-span-8 border-r-2 border-pane surface-canvas flex flex-col min-h-0">
        <div className="px-3 py-2 border-b border-rose-500/35 bg-gradient-to-r from-rose-500/12 via-[#181f2e] to-[#181f2e] flex items-center justify-between">
          <div className="flex items-center gap-2 text-[12.5px] font-semibold text-[#f1f5f9]">
            <span className="h-2 w-2 rounded-full bg-rose-400" />
            <span>
              Webhook Targets <span className="font-mono text-rose-300/80 ml-1">({webhooks.length})</span>
            </span>
          </div>
          <span className="text-[11px] font-mono text-[#94a0b4]">HMAC-SHA256 (X-NetPosture-Signature)</span>
        </div>

        <div className="flex-1 overflow-auto">
          {!isAdmin ? (
            <div className="p-6 text-[12.5px] text-[#8b93a0]">Admin role is required to view and manage webhooks.</div>
          ) : webhooks.length === 0 ? (
            <div className="p-6 text-[12.5px] text-[#8b93a0]">
              No webhook targets configured. Add a HaloPSA Runbook, Microsoft Teams, Slack, or n8n endpoint on the right.
            </div>
          ) : (
            <table className="w-full text-left border-collapse">
              <thead className="sticky top-0 surface-sidebar border-b border-pane text-[11px] uppercase tracking-wider text-[#8896ad]">
                <tr>
                  <th className="py-1.5 px-3">Target</th>
                  <th className="py-1.5 px-2">Events</th>
                  <th className="py-1.5 px-2">State</th>
                  <th className="py-1.5 px-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1b1e24]">
                {webhooks.map((w) => (
                  <tr key={w.id} className="hover:bg-[#15181e]">
                    <td className="py-2 px-3">
                      <div className="font-medium text-[#e4e7ec]">{w.name}</div>
                      <div className="font-mono text-[11px] text-[#7e8796] truncate max-w-[340px]">{w.url}</div>
                    </td>
                    <td className="py-2 px-2 font-mono text-[11px] text-[#9ca3af]">{w.events_json.join(", ")}</td>
                    <td className="py-2 px-2 font-mono text-[11px] uppercase">
                      <span className={w.enabled ? "text-emerald-400" : "text-[#6b7280]"}>
                        {w.enabled ? "enabled" : "disabled"}
                      </span>
                    </td>
                    <td className="py-2 px-3 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          onClick={() => onTest(w.id)}
                          disabled={busy}
                          className="inline-flex items-center gap-1 rounded-md border border-[#2a2f38] bg-[#171a20] hover:bg-[#232730] px-2 py-1 text-[11.5px] text-[#d1d5db]"
                        >
                          <Send className="h-3 w-3" />
                          Send Test
                        </button>
                        <button
                          onClick={() => onDelete(w.id)}
                          disabled={busy}
                          className="p-1 rounded-md text-[#7e8796] hover:text-red-400 hover:bg-[#1e222a]"
                          title="Delete webhook"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>

      <div className="lg:col-span-5 xl:col-span-4 surface-elevated p-4 overflow-y-auto">
        <form onSubmit={handleSubmit} className="space-y-3">
          <div className="flex items-center gap-1.5 text-[13px] font-semibold text-[#f3f4f6] border-b border-rose-500/35 pb-2">
            <Plus className="h-4 w-4 text-rose-400" />
            Add Webhook Target
          </div>

          <div>
            <label className="block text-[11.5px] text-[#9ca3af] mb-1">Target Name</label>
            <input
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g., HaloPSA Drift Runbook or #noc-alerts"
              className="w-full rounded-md border border-[#2a2f38] bg-[#0d0e11] px-2.5 py-1.5 text-[12.5px] text-[#e4e7ec] focus-accent"
              required
            />
          </div>

          <div>
            <label className="block text-[11.5px] text-[#9ca3af] mb-1">Endpoint URL</label>
            <input
              type="url"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://hooks.example.com/..."
              className="w-full rounded-md border border-[#2a2f38] bg-[#0d0e11] px-2.5 py-1.5 text-[12px] font-mono text-[#e4e7ec] focus-accent"
              required
            />
          </div>

          <div>
            <label className="block text-[11.5px] text-[#9ca3af] mb-1">HMAC Signing Secret (optional, encrypted at rest)</label>
            <input
              type="password"
              value={secret}
              onChange={(e) => setSecret(e.target.value)}
              placeholder="Shared secret for X-NetPosture-Signature"
              className="w-full rounded-md border border-[#2a2f38] bg-[#0d0e11] px-2.5 py-1.5 text-[12px] font-mono text-[#e4e7ec] focus-accent"
            />
          </div>

          <div>
            <label className="block text-[11.5px] text-[#9ca3af] mb-1">Subscribed Events</label>
            <div className="space-y-1.5">
              {ALL_EVENTS.map((ev) => (
                <label key={ev} className="flex items-center gap-2 text-[12px] font-mono text-[#d1d5db]">
                  <input type="checkbox" checked={events.includes(ev)} onChange={() => toggleEvent(ev)} />
                  {ev}
                </label>
              ))}
            </div>
          </div>

          <button
            type="submit"
            disabled={busy || !isAdmin || events.length === 0}
            className="w-full rounded-md bg-rose-600 hover:bg-rose-500 disabled:opacity-50 py-2 text-[12.5px] font-medium text-white"
          >
            Save Webhook Target
          </button>
        </form>
      </div>
    </div>
  );
}

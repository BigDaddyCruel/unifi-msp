import { useEffect, useMemo, useState } from "react";
import { ChevronDown, ChevronRight, Search, Users } from "lucide-react";
import type { EnrichedClient, SiteClientsResponse } from "../types";
import {
  clientEventBadgeClass,
  formatClientEventTransition,
  formatTimestamp,
  normMac,
} from "../utils/networkFormat";

interface Props {
  data: SiteClientsResponse | null;
  loading: boolean;
  error: string | null;
  rowPad: string;
  selectedKey: string | null;
  onInspectClient: (client: EnrichedClient) => void;
}

type ClientTypeFilter = "all" | "wireless" | "wired";

export function ClientsView({
  data,
  loading,
  error,
  rowPad,
  selectedKey,
  onInspectClient,
}: Props) {
  const [typeFilter, setTypeFilter] = useState<ClientTypeFilter>("all");
  const [search, setSearch] = useState("");
  const [showEvents, setShowEvents] = useState(true);
  const [page, setPage] = useState(1);
  const PAGE_SIZE = 100;

  const clients = data?.clients ?? [];
  const recentEvents = data?.recent_events ?? [];

  const eventCountByMac = useMemo(() => {
    const map = new Map<string, number>();
    for (const ev of recentEvents) {
      const k = normMac(ev.client_mac) || ev.client_mac.toLowerCase();
      map.set(k, (map.get(k) ?? 0) + 1);
    }
    return map;
  }, [recentEvents]);

  const counts = useMemo(() => {
    let wireless = 0;
    let wired = 0;
    for (const c of clients) {
      if (c.client_type === "wireless") wireless += 1;
      else if (c.client_type === "wired") wired += 1;
    }
    return { all: clients.length, wireless, wired };
  }, [clients]);

  const filteredClients = useMemo(() => {
    const q = search.trim().toLowerCase();
    return clients.filter((c) => {
      if (typeFilter !== "all" && c.client_type !== typeFilter) return false;
      if (q) {
        return (
          (c.name || "").toLowerCase().includes(q) ||
          (c.ip || "").toLowerCase().includes(q) ||
          (c.mac || "").toLowerCase().includes(q) ||
          (c.uplink_device_name || "").toLowerCase().includes(q) ||
          (c.uplink_device_id || "").toLowerCase().includes(q) ||
          (c.access_type || "").toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [clients, typeFilter, search]);

  useEffect(() => {
    setPage(1);
  }, [typeFilter, search, data]);

  const totalPages = Math.max(1, Math.ceil(filteredClients.length / PAGE_SIZE));
  const safePage = Math.min(page, totalPages);
  const pagedClients = useMemo(
    () => filteredClients.slice((safePage - 1) * PAGE_SIZE, safePage * PAGE_SIZE),
    [filteredClients, safePage]
  );

  const clientByMac = useMemo(() => {
    const map = new Map<string, EnrichedClient>();
    for (const c of clients) {
      const k = normMac(c.mac) || c.id;
      map.set(k, c);
    }
    return map;
  }, [clients]);

  if (loading && !data) {
    return (
      <div className="p-3">
        <div className="rounded-lg border border-[#232730] bg-[#121418] p-4 font-mono text-[12px] text-[#8b93a0]">
          Loading connected clients and roam history...
        </div>
      </div>
    );
  }

  if (error && !data) {
    return (
      <div className="p-3">
        <div className="rounded-lg border border-[#232730] bg-[#121418] p-4 text-[12px] text-red-400">
          Failed to load clients: {error}
        </div>
      </div>
    );
  }

  return (
    <div className="flex flex-col min-h-0">
      {/* Compact Client Filter Toolbar */}
      <div className="px-3 py-1.5 border-b border-[#1d2028] bg-[#101216] flex flex-wrap items-center justify-between gap-2 shrink-0">
        <div className="flex items-center gap-2">
          <div className="flex rounded-md border border-[#2a2f38] bg-[#0d0e11] p-0.5 text-[11px]">
            {(
              [
                ["all", "All", counts.all],
                ["wireless", "Wireless", counts.wireless],
                ["wired", "Wired", counts.wired],
              ] as const
            ).map(([mode, label, count]) => (
              <button
                key={mode}
                type="button"
                onClick={() => setTypeFilter(mode)}
                className={`px-2 py-0.5 rounded inline-flex items-center gap-1.5 ${
                  typeFilter === mode
                    ? "bg-[#232730] text-white"
                    : "text-[#8b93a0] hover:text-white"
                }`}
              >
                <span>{label}</span>
                <span className="font-mono text-[10.5px] opacity-80">{count}</span>
              </button>
            ))}
          </div>
        </div>

        <div className="flex items-center gap-2">
          <span className="font-mono text-[11px] text-[#7e8796]">
            {filteredClients.length} shown
          </span>
          <div className="relative">
            <Search className="h-3 w-3 text-[#6b7280] absolute left-2 top-1/2 -translate-y-1/2" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter name, IP, MAC, AP..."
              className="w-52 rounded-md border border-[#2a2f38] bg-[#0d0e11] pl-6 pr-2 py-1 text-[11.5px] text-[#e4e7ec] placeholder-[#6b7280] focus-accent"
            />
          </div>
        </div>
      </div>

      {/* Dense Clients Table */}
      <div className="overflow-x-auto">
        <table className="w-full text-left border-collapse">
          <thead className="sticky top-0 bg-[#14161a] border-b border-[#232730] text-[11px] uppercase tracking-wider text-[#7e8796] z-10">
            <tr>
              <th className="py-1.5 px-2.5">Client</th>
              <th className="py-1.5 px-2 w-24">Type</th>
              <th className="py-1.5 px-2">IP</th>
              <th className="py-1.5 px-2">MAC</th>
              <th className="py-1.5 px-2">Connected To (AP/Switch)</th>
              <th className="py-1.5 px-2 w-24">Access</th>
              <th className="py-1.5 px-2">Connected Since</th>
              <th className="py-1.5 px-2.5 w-20 text-right">Events</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#1b1e24]">
            {filteredClients.length === 0 ? (
              <tr>
                <td colSpan={8} className="p-5 text-center text-[12px] text-[#7e8796]">
                  <span className="inline-flex items-center gap-2">
                    <Users className="h-3.5 w-3.5" />
                    {clients.length === 0
                      ? "No active clients reported in the latest snapshot."
                      : "No clients match the current filter."}
                  </span>
                </td>
              </tr>
            ) : (
              pagedClients.map((cli) => {
                const selected = selectedKey === `client:${cli.id}`;
                const key = normMac(cli.mac) || cli.id.toLowerCase();
                const evCount = eventCountByMac.get(key) ?? 0;

                return (
                  <tr
                    key={cli.id}
                    onClick={() => onInspectClient(cli)}
                    className={`cursor-pointer ${
                      selected ? "bg-accent-soft text-[#f3f4f6]" : "hover:bg-[#15181e]"
                    }`}
                  >
                    <td className={`${rowPad} font-medium text-[#e4e7ec] whitespace-nowrap`}>
                      {cli.name || cli.mac || cli.id}
                    </td>
                    <td className={`${rowPad} font-mono text-[11px] uppercase whitespace-nowrap`}>
                      <span
                        className={
                          cli.client_type === "wireless" ? "text-accent" : "text-[#9ca3af]"
                        }
                      >
                        {cli.client_type}
                      </span>
                    </td>
                    <td className={`${rowPad} font-mono text-[11.5px] text-[#d1d5db] whitespace-nowrap`}>
                      {cli.ip || "-"}
                    </td>
                    <td className={`${rowPad} font-mono text-[11px] text-[#8b93a0] whitespace-nowrap`}>
                      {cli.mac || "-"}
                    </td>
                    <td className={`${rowPad} text-[12px] text-[#d1d5db] whitespace-nowrap`}>
                      {cli.uplink_device_name || cli.uplink_device_id || "-"}
                    </td>
                    <td className={`${rowPad} font-mono text-[11px] uppercase text-[#9ca3af] whitespace-nowrap`}>
                      {cli.access_type || "-"}
                    </td>
                    <td className={`${rowPad} font-mono text-[11px] text-[#8b93a0] whitespace-nowrap`}>
                      {formatTimestamp(cli.connected_at)}
                    </td>
                    <td className={`${rowPad} text-right font-mono text-[11.5px] whitespace-nowrap`}>
                      <span className={evCount > 0 ? "text-accent font-semibold" : "text-[#6b7280]"}>
                        {evCount}
                      </span>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
        {totalPages > 1 && (
          <div className="px-3 py-1.5 border-t border-[#1d2028] bg-[#101216] flex items-center justify-between font-mono text-[11px] text-[#8b93a0]">
            <span>
              Showing {(safePage - 1) * PAGE_SIZE + 1}–{Math.min(safePage * PAGE_SIZE, filteredClients.length)} of{" "}
              {filteredClients.length} clients
            </span>
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                disabled={safePage <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                className="rounded border border-[#2a2f38] bg-[#15181e] px-2 py-0.5 text-[#d1d5db] disabled:opacity-40"
              >
                Prev
              </button>
              <span>
                Page {safePage} / {totalPages}
              </span>
              <button
                type="button"
                disabled={safePage >= totalPages}
                onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                className="rounded border border-[#2a2f38] bg-[#15181e] px-2 py-0.5 text-[#d1d5db] disabled:opacity-40"
              >
                Next
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Compact Recent Site Roam & Connection Events Strip */}
      <div className="p-3">
        <section className="rounded-lg border border-[#232730] bg-[#121418] overflow-hidden">
          <button
            type="button"
            onClick={() => setShowEvents((v) => !v)}
            className="w-full px-3 py-1.5 border-b border-[#232730] bg-[#14161a] flex items-center justify-between gap-2 text-left hover:bg-[#181b21]"
          >
            <div className="flex items-center gap-2">
              {showEvents ? (
                <ChevronDown className="h-3.5 w-3.5 text-[#8b93a0]" />
              ) : (
                <ChevronRight className="h-3.5 w-3.5 text-[#8b93a0]" />
              )}
              <span className="text-[11.5px] font-semibold text-[#e4e7ec]">
                Recent Site Roam &amp; Connection Events
              </span>
              <span className="font-mono text-[11px] text-[#7e8796]">
                ({recentEvents.length})
              </span>
            </div>
            <span className="font-mono text-[10.5px] text-[#7e8796]">
              {recentEvents.filter((e) => e.event_type === "roam").length} roam(s)
            </span>
          </button>

          {showEvents && (
            <div className="overflow-x-auto">
              {recentEvents.length === 0 ? (
                <div className="px-3 py-2.5 text-[12px] text-[#7e8796]">
                  No roam or connection events recorded yet. Trigger <strong className="text-[#d1d5db]">Sync Now</strong> to detect AP roams, reconnects, connects, and disconnects across snapshots.
                </div>
              ) : (
                <table className="w-full text-left border-collapse">
                  <thead className="bg-[#14161a] border-b border-[#232730] text-[11px] uppercase tracking-wider text-[#7e8796]">
                    <tr>
                      <th className="py-1.5 px-2.5">Timestamp</th>
                      <th className="py-1.5 px-2 w-24">Event</th>
                      <th className="py-1.5 px-2">Client</th>
                      <th className="py-1.5 px-2">Transition</th>
                      <th className="py-1.5 px-2.5">IP</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1b1e24]">
                    {recentEvents.map((ev) => {
                      const matchedClient = clientByMac.get(normMac(ev.client_mac));
                      return (
                        <tr
                          key={ev.id}
                          onClick={() => matchedClient && onInspectClient(matchedClient)}
                          className={`${matchedClient ? "cursor-pointer hover:bg-[#15181e]" : ""}`}
                        >
                          <td className={`${rowPad} font-mono text-[11px] text-[#8b93a0] whitespace-nowrap`}>
                            {formatTimestamp(ev.occurred_at)}
                          </td>
                          <td className={`${rowPad} whitespace-nowrap`}>
                            <span
                              className={`inline-block font-mono text-[10px] uppercase px-1.5 py-0.5 rounded border ${clientEventBadgeClass(
                                ev.event_type
                              )}`}
                            >
                              {ev.event_type}
                            </span>
                          </td>
                          <td className={`${rowPad} whitespace-nowrap`}>
                            <span className="font-medium text-[#e4e7ec]">
                              {ev.client_name || ev.client_mac}
                            </span>
                            <span className="ml-2 font-mono text-[11px] text-[#7e8796]">
                              {ev.client_mac}
                            </span>
                          </td>
                          <td className={`${rowPad} font-mono text-[11.5px] text-[#d1d5db] whitespace-nowrap`}>
                            {formatClientEventTransition(ev)}
                          </td>
                          <td className={`${rowPad} font-mono text-[11.5px] text-[#9ca3af] whitespace-nowrap`}>
                            {ev.ip_address || "-"}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              )}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}

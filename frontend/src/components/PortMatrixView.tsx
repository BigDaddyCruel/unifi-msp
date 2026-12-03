import { useMemo, useState } from "react";
import { Cable, Search, Zap } from "lucide-react";
import type { SnapshotDevice, SnapshotLAG, SnapshotPort } from "../types";
import {
  formatConnector,
  formatPoeStandardShort,
  formatPortSpeed,
  isPortDegraded,
} from "../utils/networkFormat";

export interface InspectedPort extends SnapshotPort {
  device_id: string;
  device_name: string;
  device_model: string;
  lag_name: string | null;
  lag_mode: string | null;
}

interface PortEntry {
  key: string;
  device: SnapshotDevice;
  port: SnapshotPort;
  lag: SnapshotLAG | null;
  degraded: boolean;
}

interface Props {
  devices: SnapshotDevice[];
  lags: SnapshotLAG[];
  rowPad: string;
  selectedPortKey: string | null;
  onInspectPort: (item: InspectedPort) => void;
  onInspectDevice: (device: SnapshotDevice) => void;
}

type PortFilterMode = "all" | "up" | "down" | "poe" | "degraded";

const TYPE_RANK: Record<string, number> = {
  gateway: 0,
  switch: 1,
  ap: 2,
  camera: 3,
  other: 4,
};

function toInspectedPort(entry: PortEntry): InspectedPort {
  return {
    ...entry.port,
    device_id: entry.device.id,
    device_name: entry.device.name,
    device_model: entry.device.model,
    lag_name: entry.lag?.name ?? null,
    lag_mode: entry.lag?.mode ?? null,
  };
}

export function PortMatrixView({
  devices,
  lags,
  rowPad,
  selectedPortKey,
  onInspectPort,
  onInspectDevice,
}: Props) {
  const [deviceFilter, setDeviceFilter] = useState<string>("all");
  const [stateFilter, setStateFilter] = useState<PortFilterMode>("all");
  const [search, setSearch] = useState("");

  const devicesWithPorts = useMemo(() => {
    return [...devices]
      .filter((d) => (d.ports?.length ?? 0) > 0)
      .sort(
        (a, b) =>
          (TYPE_RANK[a.device_type] ?? 9) - (TYPE_RANK[b.device_type] ?? 9) ||
          a.name.localeCompare(b.name)
      );
  }, [devices]);

  const lagLookup = useMemo(() => {
    const map = new Map<string, SnapshotLAG>();
    for (const lag of lags) {
      for (const idx of lag.port_indices) {
        map.set(`${lag.device_id}:${idx}`, lag);
      }
    }
    return map;
  }, [lags]);

  const allEntries = useMemo<PortEntry[]>(() => {
    const list: PortEntry[] = [];
    for (const dev of devicesWithPorts) {
      const sortedPorts = [...(dev.ports ?? [])].sort((a, b) => a.idx - b.idx);
      for (const port of sortedPorts) {
        const key = `${dev.id}:${port.idx}`;
        list.push({
          key,
          device: dev,
          port,
          lag: lagLookup.get(key) ?? null,
          degraded: isPortDegraded(port),
        });
      }
    }
    return list;
  }, [devicesWithPorts, lagLookup]);

  const filteredEntries = useMemo(() => {
    const q = search.trim().toLowerCase();
    return allEntries.filter((entry) => {
      if (deviceFilter !== "all" && entry.device.id !== deviceFilter) return false;
      const isUp = entry.port.state.toUpperCase() === "UP";
      if (stateFilter === "up" && !isUp) return false;
      if (stateFilter === "down" && isUp) return false;
      if (stateFilter === "poe" && !entry.port.poe_enabled) return false;
      if (stateFilter === "degraded" && !entry.degraded) return false;
      if (q) {
        const portLabel = `#${entry.port.idx}`;
        const lagName = entry.lag?.name ?? "";
        const std = entry.port.poe_standard ?? "";
        return (
          entry.device.name.toLowerCase().includes(q) ||
          entry.device.model.toLowerCase().includes(q) ||
          portLabel.includes(q) ||
          String(entry.port.idx).includes(q) ||
          entry.port.connector.toLowerCase().includes(q) ||
          lagName.toLowerCase().includes(q) ||
          std.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [allEntries, deviceFilter, stateFilter, search]);

  if (devicesWithPorts.length === 0) {
    return (
      <div className="p-3">
        <div className="rounded-lg border border-[#232730] bg-[#121418] p-4 text-[12.5px] text-[#8b93a0] flex items-center gap-2">
          <Cable className="h-4 w-4 shrink-0 text-[#7e8796]" />
          <span>
            No switch or gateway port telemetry is available in the latest snapshot. Sync a UniFi OS 5.0.3+ site with Cloud Connector access to inspect port matrices.
          </span>
        </div>
      </div>
    );
  }

  return (
    <div className="p-3 space-y-3">
      {/* Visual Switch & Gateway Faceplates */}
      <div className="space-y-2.5">
        {devicesWithPorts.map((dev) => {
          const sortedPorts = [...(dev.ports ?? [])].sort((a, b) => a.idx - b.idx);
          const upCount = sortedPorts.filter((p) => p.state.toUpperCase() === "UP").length;
          const degradedCount = sortedPorts.filter(isPortDegraded).length;
          const poeActiveCount = sortedPorts.filter(
            (p) => p.poe_enabled && (p.poe_state || "").toUpperCase() === "UP"
          ).length;
          const poeEnabledCount = sortedPorts.filter((p) => p.poe_enabled).length;
          const devLags = lags.filter((l) => l.device_id === dev.id);
          const poePct =
            dev.poe_budget_watts && dev.poe_budget_watts > 0 && dev.poe_consumed_watts != null
              ? Math.round((dev.poe_consumed_watts / dev.poe_budget_watts) * 100)
              : null;

          return (
            <section
              key={dev.id}
              className="rounded-lg border border-[#232730] bg-[#121418] overflow-hidden"
            >
              {/* Faceplate Header */}
              <div className="px-3 py-1.5 border-b border-[#232730] bg-[#14161a] flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 min-w-0">
                  <span
                    className={`h-2 w-2 rounded-full shrink-0 ${
                      dev.status === "online" ? "bg-emerald-400" : "bg-red-400"
                    }`}
                  />
                  <button
                    onClick={() => onInspectDevice(dev)}
                    className="text-[12.5px] font-semibold text-[#f3f4f6] hover:text-accent truncate"
                    title="Inspect device details"
                  >
                    {dev.name}
                  </button>
                  <span className="font-mono text-[11px] text-[#8b93a0]">{dev.model}</span>
                  {dev.ip && (
                    <span className="font-mono text-[11px] text-[#6b7280] hidden sm:inline">
                      {dev.ip}
                    </span>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-2.5 font-mono text-[11px]">
                  <span className="text-[#d1d5db]">
                    <span className="text-emerald-400">{upCount}</span>
                    <span className="text-[#6b7280]">/{sortedPorts.length} UP</span>
                  </span>

                  {degradedCount > 0 && (
                    <span className="px-1.5 py-0.5 rounded border border-amber-500/30 bg-amber-500/10 text-amber-300 text-[10.5px]">
                      {degradedCount} &le;100M
                    </span>
                  )}

                  {poeEnabledCount > 0 && (
                    <span className="inline-flex items-center gap-1 text-[#9ca3af]">
                      <Zap className="h-3 w-3 text-amber-300" />
                      <span>
                        PoE {poeActiveCount}/{poeEnabledCount}
                      </span>
                    </span>
                  )}

                  {dev.poe_budget_watts ? (
                    <span
                      className={
                        poePct !== null && poePct >= 80 ? "text-amber-300" : "text-[#9ca3af]"
                      }
                    >
                      {dev.poe_consumed_watts ?? 0}/{dev.poe_budget_watts}W
                      {poePct !== null ? ` (${poePct}%)` : ""}
                    </span>
                  ) : null}

                  {devLags.map((lag) => (
                    <span
                      key={lag.id}
                      className="px-1.5 py-0.5 rounded border border-[#2a2f38] bg-[#181b21] text-[#9ca3af] text-[10.5px]"
                      title={`LAG ${lag.name} (${lag.mode.toUpperCase()})`}
                    >
                      LAG:{lag.name} [{lag.port_indices.join(",")}]
                    </span>
                  ))}
                </div>
              </div>

              {/* Symmetric Port Matrix Grid */}
              <div className="p-2.5 grid grid-cols-[repeat(auto-fill,minmax(84px,1fr))] gap-1.5">
                {sortedPorts.map((port) => {
                  const key = `${dev.id}:${port.idx}`;
                  const isUp = port.state.toUpperCase() === "UP";
                  const degraded = isPortDegraded(port);
                  const lag = lagLookup.get(key) ?? null;
                  const poeActive =
                    port.poe_enabled && (port.poe_state || "").toUpperCase() === "UP";
                  const speedText = isUp ? formatPortSpeed(port.speed_mbps) : "DOWN";
                  const maxText = formatPortSpeed(port.max_speed_mbps);
                  const connShort = formatConnector(port.connector);
                  const isSfp = connShort.includes("SFP");
                  const poeShort = formatPoeStandardShort(port.poe_standard);
                  const selected = selectedPortKey === key;

                  const borderTone = selected
                    ? "border-accent bg-accent-soft"
                    : !isUp
                    ? "border-[#232730] bg-[#101216] hover:border-[#343a46]"
                    : degraded
                    ? "border-amber-500/40 bg-[#171612] hover:border-amber-400/60"
                    : "border-emerald-500/30 bg-[#131917] hover:border-emerald-400/50";

                  const dotTone = !isUp
                    ? "bg-[#4b5260]"
                    : degraded
                    ? "bg-amber-400"
                    : "bg-emerald-400";

                  const speedTone = !isUp
                    ? "text-[#6b7280]"
                    : degraded
                    ? "text-amber-300"
                    : "text-emerald-400";

                  return (
                    <button
                      key={key}
                      type="button"
                      onClick={() =>
                        onInspectPort({
                          ...port,
                          device_id: dev.id,
                          device_name: dev.name,
                          device_model: dev.model,
                          lag_name: lag?.name ?? null,
                          lag_mode: lag?.mode ?? null,
                        })
                      }
                      title={`${dev.name} Port #${port.idx} · ${port.state} · ${speedText} (max ${maxText})${
                        port.poe_enabled
                          ? ` · PoE ${port.poe_state ?? "enabled"}${port.poe_standard ? ` (${port.poe_standard})` : ""}`
                          : ""
                      }${lag ? ` · LAG ${lag.name}` : ""}`}
                      className={`text-left rounded-md border px-2 py-1.5 flex flex-col gap-1 ${borderTone}`}
                    >
                      <div className="flex items-center justify-between gap-1">
                        <span className="font-mono text-[11.5px] font-semibold text-[#e4e7ec]">
                          #{port.idx}
                        </span>
                        <span className="flex items-center gap-1">
                          {isSfp && (
                            <span className="font-mono text-[9.5px] text-[#8b93a0]">
                              {connShort}
                            </span>
                          )}
                          <span className={`h-1.5 w-1.5 rounded-full ${dotTone}`} />
                        </span>
                      </div>

                      <div className="flex items-baseline justify-between gap-1 font-mono">
                        <span className={`text-[11px] font-semibold ${speedTone}`}>
                          {speedText === "-" ? "UP" : speedText}
                        </span>
                        {port.max_speed_mbps && isUp && speedText !== maxText && (
                          <span className="text-[9.5px] text-[#6b7280]">/{maxText}</span>
                        )}
                      </div>

                      <div className="flex items-center justify-between gap-1 min-h-[14px] font-mono text-[9.5px]">
                        {port.poe_enabled ? (
                          <span
                            className={`inline-flex items-center gap-0.5 px-1 rounded border ${
                              poeActive
                                ? "border-amber-500/35 bg-amber-500/10 text-amber-300"
                                : "border-[#2a2f38] bg-[#16191f] text-[#7e8796]"
                            }`}
                          >
                            PoE{poeShort ? `·${poeShort}` : ""}
                          </span>
                        ) : (
                          <span className="text-[#525866]">{isSfp ? "OPT" : "ETH"}</span>
                        )}
                        {lag && (
                          <span className="text-accent uppercase">LAG</span>
                        )}
                      </div>
                    </button>
                  );
                })}
              </div>
            </section>
          );
        })}
      </div>

      {/* Filterable Cross-Device Port Table */}
      <section className="rounded-lg border border-[#232730] bg-[#121418] overflow-hidden">
        <div className="px-3 py-1.5 border-b border-[#232730] bg-[#14161a] flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-[11px] font-mono uppercase tracking-wider text-[#8b93a0]">
              All Ports ({filteredEntries.length})
            </span>

            <div className="flex rounded-md border border-[#2a2f38] bg-[#0d0e11] p-0.5 text-[11px]">
              {(
                [
                  ["all", "All"],
                  ["up", "UP"],
                  ["down", "DOWN"],
                  ["poe", "PoE"],
                  ["degraded", "≤100M"],
                ] as const
              ).map(([mode, label]) => (
                <button
                  key={mode}
                  type="button"
                  onClick={() => setStateFilter(mode)}
                  className={`px-2 py-0.5 rounded ${
                    mode === "degraded" ? "font-mono " : ""
                  }${
                    stateFilter === mode
                      ? "bg-[#232730] text-white"
                      : "text-[#8b93a0] hover:text-white"
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>

            {devicesWithPorts.length > 1 && (
              <select
                value={deviceFilter}
                onChange={(e) => setDeviceFilter(e.target.value)}
                className="rounded-md border border-[#2a2f38] bg-[#0d0e11] px-2 py-1 text-[11.5px] text-[#d1d5db] focus-accent"
              >
                <option value="all">All Devices</option>
                {devicesWithPorts.map((d) => (
                  <option key={d.id} value={d.id}>
                    {d.name}
                  </option>
                ))}
              </select>
            )}
          </div>

          <div className="relative">
            <Search className="h-3 w-3 text-[#6b7280] absolute left-2 top-1/2 -translate-y-1/2" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter port, device, PoE, LAG..."
              className="w-52 rounded-md border border-[#2a2f38] bg-[#0d0e11] pl-6 pr-2 py-1 text-[11.5px] text-[#e4e7ec] placeholder-[#6b7280] focus-accent"
            />
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead className="bg-[#14161a] border-b border-[#232730] text-[11px] uppercase tracking-wider text-[#7e8796]">
              <tr>
                <th className="py-1.5 px-2.5">Device</th>
                <th className="py-1.5 px-2 w-16">Port</th>
                <th className="py-1.5 px-2 w-20">State</th>
                <th className="py-1.5 px-2 w-28">Speed / Max</th>
                <th className="py-1.5 px-2 w-24">Connector</th>
                <th className="py-1.5 px-2 w-32">PoE</th>
                <th className="py-1.5 px-2.5">LAG</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1b1e24]">
              {filteredEntries.length === 0 ? (
                <tr>
                  <td colSpan={7} className="p-5 text-center text-[12px] text-[#7e8796]">
                    No ports match the current filter.
                  </td>
                </tr>
              ) : (
                filteredEntries.map((entry) => {
                  const isUp = entry.port.state.toUpperCase() === "UP";
                  const selected = selectedPortKey === entry.key;
                  const speedStr = isUp ? formatPortSpeed(entry.port.speed_mbps) : "-";
                  const maxStr = formatPortSpeed(entry.port.max_speed_mbps);

                  return (
                    <tr
                      key={entry.key}
                      onClick={() => onInspectPort(toInspectedPort(entry))}
                      className={`cursor-pointer ${
                        selected ? "bg-accent-soft text-[#f3f4f6]" : "hover:bg-[#15181e]"
                      }`}
                    >
                      <td className={`${rowPad} whitespace-nowrap`}>
                        <span className="font-medium text-[#e4e7ec]">{entry.device.name}</span>
                        <span className="ml-2 font-mono text-[11px] text-[#7e8796]">
                          {entry.device.model}
                        </span>
                      </td>
                      <td className={`${rowPad} font-mono text-[12px] text-[#e4e7ec]`}>
                        #{entry.port.idx}
                      </td>
                      <td className={`${rowPad} font-mono text-[11px] uppercase`}>
                        <span
                          className={
                            !isUp
                              ? "text-[#6b7280]"
                              : entry.degraded
                              ? "text-amber-300"
                              : "text-emerald-400"
                          }
                        >
                          {entry.port.state}
                        </span>
                      </td>
                      <td className={`${rowPad} font-mono text-[11.5px] whitespace-nowrap`}>
                        <span
                          className={
                            !isUp
                              ? "text-[#6b7280]"
                              : entry.degraded
                              ? "text-amber-300 font-semibold"
                              : "text-[#e4e7ec]"
                          }
                        >
                          {speedStr}
                        </span>
                        <span className="text-[#6b7280]"> / {maxStr}</span>
                      </td>
                      <td className={`${rowPad} font-mono text-[11px] text-[#9ca3af]`}>
                        {formatConnector(entry.port.connector)}
                      </td>
                      <td className={`${rowPad} font-mono text-[11px] whitespace-nowrap`}>
                        {entry.port.poe_enabled ? (
                          <span
                            className={
                              (entry.port.poe_state || "").toUpperCase() === "UP"
                                ? "text-amber-300"
                                : "text-[#8b93a0]"
                            }
                          >
                            {(entry.port.poe_state || "READY").toUpperCase()}
                            {entry.port.poe_standard ? ` · ${entry.port.poe_standard}` : ""}
                          </span>
                        ) : (
                          <span className="text-[#525866]">-</span>
                        )}
                      </td>
                      <td className={`${rowPad} font-mono text-[11px] text-[#9ca3af]`}>
                        {entry.lag ? `${entry.lag.name} (${entry.lag.mode.toUpperCase()})` : "-"}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}

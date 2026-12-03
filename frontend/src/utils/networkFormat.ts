import type { ClientEvent, SnapshotPort } from "../types";

/** Normalize MAC address to lowercase hex digits for reliable comparison. */
export function normMac(mac: string | null | undefined): string {
  return (mac || "").toLowerCase().replace(/[^0-9a-f]/g, "");
}

/** Format an ISO timestamp concisely or return "-" when empty. */
export function formatTimestamp(iso: string | null | undefined): string {
  if (!iso) return "-";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString();
}

/** Format a client roam/connect/disconnect transition string. */
export function formatClientEventTransition(ev: ClientEvent): string {
  if (ev.from_device_name && ev.to_device_name) {
    return `${ev.from_device_name} -> ${ev.to_device_name}`;
  }
  if (ev.to_device_name) {
    return `-> ${ev.to_device_name}`;
  }
  if (ev.from_device_name) {
    return `${ev.from_device_name} -> offline`;
  }
  return "-";
}

/** Badge border/text classes for a client event type. */
export function clientEventBadgeClass(eventType: string): string {
  switch (eventType) {
    case "roam":
      return "border-accent bg-accent-soft text-accent";
    case "reconnect":
      return "border-amber-500/35 bg-amber-500/10 text-amber-300";
    case "disconnect":
      return "border-red-500/35 bg-red-500/10 text-red-400";
    default:
      return "border-emerald-500/35 bg-emerald-500/10 text-emerald-400";
  }
}

/** Format link speed in Mbps (e.g. 10000 -> "10G", 2500 -> "2.5G", 100 -> "100M"). */
export function formatPortSpeed(mbps: number | null | undefined): string {
  if (mbps == null || mbps <= 0) return "-";
  if (mbps >= 1000) {
    const g = mbps / 1000;
    return `${Number.isInteger(g) ? g : g.toFixed(1)}G`;
  }
  return `${mbps}M`;
}

/** Determine whether an UP port is running at degraded speed (> 0 and <= 100 Mbps). */
export function isPortDegraded(port: SnapshotPort): boolean {
  if (port.state.toUpperCase() !== "UP") return false;
  return port.speed_mbps != null && port.speed_mbps > 0 && port.speed_mbps <= 100;
}

/** Format connector name concisely for compact matrix tiles. */
export function formatConnector(connector: string): string {
  const upper = (connector || "RJ45").toUpperCase();
  if (upper === "SFPPLUS") return "SFP+";
  if (upper === "SFP28") return "SFP28";
  if (upper === "QSFP28") return "QSFP28";
  return upper;
}

/** Format PoE standard concisely (e.g. "802.3at" -> "at", fallback full). */
export function formatPoeStandardShort(std: string | null | undefined): string {
  if (!std) return "";
  const m = std.match(/802\.3([a-z]+)/i);
  return m ? m[1].toLowerCase() : std;
}

/** Format bits per second cleanly in Kbps/Mbps/Gbps for topology links. */
export function formatBps(bps: number | null | undefined): string {
  if (bps == null || bps < 0) return "-";
  if (bps >= 1_000_000_000) return `${(bps / 1_000_000_000).toFixed(1)}G`;
  if (bps >= 1_000_000) return `${(bps / 1_000_000).toFixed(1)}M`;
  if (bps >= 1_000) return `${Math.round(bps / 1_000)}K`;
  return `${bps}b`;
}

/** Format Kbps throughput with unit suffix (e.g. 500000 -> "500M", 500 -> "500K"). */
export function formatKbpsRate(kbps: number | null | undefined): string {
  if (kbps == null || kbps < 0) return "-";
  if (kbps < 1000) return `${kbps}K`;
  const mbps = kbps / 1000;
  return `${Number.isInteger(mbps) ? mbps : mbps.toFixed(1)}M`;
}

/** Format Kbps throughput numerically in Mbps (e.g. 500000 -> "500", 500 -> "0.5"). */
export function formatKbpsAsMbps(kbps: number | null | undefined): string {
  if (kbps == null || kbps < 0) return "-";
  const mbps = kbps / 1000;
  return `${Number.isInteger(mbps) ? mbps : mbps.toFixed(1)}`;
}

/** Format device uptime in seconds concisely (e.g. "14d 6h", "3h 22m", "18m"). */
export function formatUptime(seconds: number | null | undefined): string {
  if (seconds == null || seconds < 0) return "—";
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}

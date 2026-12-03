import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Maximize2, Minus, Network, Plus, RotateCcw } from "lucide-react";
import type {
  SnapshotClient,
  SnapshotDevice,
  SnapshotIspMetricPoint,
  SnapshotWAN,
} from "../types";
import { formatBps, formatKbpsRate, formatPortSpeed } from "../utils/networkFormat";

interface Props {
  devices: SnapshotDevice[];
  wans: SnapshotWAN[];
  clients: SnapshotClient[];
  ispMetrics: SnapshotIspMetricPoint[];
  selectedKey: string | null;
  onInspectDevice: (device: SnapshotDevice) => void;
  onInspectWan: (wan: SnapshotWAN) => void;
}

interface PlacedNode {
  key: string;
  kind: "wan" | "device";
  x: number;
  y: number;
  layer: number;
  wan?: SnapshotWAN;
  device?: SnapshotDevice;
  label: string;
  sublabel: string;
  roleTag: string;
  status: "online" | "offline" | "warn";
  badgeLeft: string;
  badgeRight: string;
}

interface Edge {
  key: string;
  fromX: number;
  fromY: number;
  toX: number;
  toY: number;
  inferred: boolean;
  anchorAtSource?: boolean;
  throughputLabel: string | null;
  speedBadge: string | null;
}

const NODE_W = 224;
const NODE_H = 82;
const H_GAP = 34;
const V_GAP = 76;
const PAD = 36;

const TYPE_ORDER: Record<string, number> = {
  gateway: 0,
  switch: 1,
  ap: 2,
  camera: 3,
  other: 4,
};

function compactFirmware(fw: string): string {
  const s = fw.trim();
  if (!s) return "-";
  if (s.length <= 14) return s;
  const verMatch = s.match(/v?\d+\.\d+\.\d+/i);
  if (verMatch) return verMatch[0];
  return `${s.slice(0, 13)}…`;
}

function truncateText(text: string, maxLen: number): string {
  return text.length > maxLen ? `${text.slice(0, maxLen - 1)}…` : text;
}

function deviceRoleTag(deviceType: string): string {
  switch (deviceType) {
    case "gateway":
      return "GW";
    case "switch":
      return "SW";
    case "ap":
      return "AP";
    case "camera":
      return "CAM";
    default:
      return "DEV";
  }
}

function inferUplinkSpeedBadge(
  child: SnapshotDevice,
  parent: SnapshotDevice | undefined
): string | null {
  const childUpPorts = (child.ports ?? []).filter((p) => p.state.toUpperCase() === "UP");
  if (childUpPorts.length === 0) return null;

  const childSfp = childUpPorts.filter((p) => p.connector.toUpperCase().includes("SFP"));
  if (childSfp.length === 1 && childSfp[0].speed_mbps) {
    return formatPortSpeed(childSfp[0].speed_mbps);
  }

  if (parent && parent.ports && parent.ports.length > 0) {
    const parentSfpSpeeds = new Set(
      parent.ports
        .filter((p) => p.state.toUpperCase() === "UP" && p.connector.toUpperCase().includes("SFP"))
        .map((p) => p.speed_mbps)
        .filter((v): v is number => v != null && v > 0)
    );
    const matchingSfp = childSfp.find((p) => p.speed_mbps != null && parentSfpSpeeds.has(p.speed_mbps));
    if (matchingSfp?.speed_mbps) return formatPortSpeed(matchingSfp.speed_mbps);
  }

  if (childUpPorts.length === 1 && childUpPorts[0].speed_mbps) {
    return formatPortSpeed(childUpPorts[0].speed_mbps);
  }
  return null;
}

export function TopologyView({
  devices,
  wans,
  clients,
  ispMetrics,
  selectedKey,
  onInspectDevice,
  onInspectWan,
}: Props) {
  const containerRef = useRef<HTMLDivElement>(null);
  const [containerSize, setContainerSize] = useState({ width: 960, height: 540 });
  const [measured, setMeasured] = useState(false);
  const [transform, setTransform] = useState({ x: 24, y: 24, scale: 1 });

  const dragRef = useRef<{
    active: boolean;
    startX: number;
    startY: number;
    origX: number;
    origY: number;
    moved: boolean;
  }>({ active: false, startX: 0, startY: 0, origX: 0, origY: 0, moved: false });

  const [isDragging, setIsDragging] = useState(false);

  const graph = useMemo(() => {
    const placed: PlacedNode[] = [];
    const edges: Edge[] = [];

    if (devices.length === 0 && wans.length === 0) {
      return {
        nodes: placed,
        edges,
        width: 400,
        height: 240,
        counts: { wans: 0, gateways: 0, switches: 0, aps: 0, others: 0, clients: 0 },
      };
    }

    const clientCountByDevice = new Map<string, { total: number; wired: number; wireless: number }>();
    for (const c of clients) {
      if (!c.uplink_device_id) continue;
      const cur = clientCountByDevice.get(c.uplink_device_id) ?? {
        total: 0,
        wired: 0,
        wireless: 0,
      };
      cur.total += 1;
      if (c.client_type === "wired") cur.wired += 1;
      else if (c.client_type === "wireless") cur.wireless += 1;
      clientCountByDevice.set(c.uplink_device_id, cur);
    }

    const sortedDevices = [...devices].sort(
      (a, b) =>
        (TYPE_ORDER[a.device_type] ?? 9) - (TYPE_ORDER[b.device_type] ?? 9) ||
        a.name.localeCompare(b.name)
    );
    const deviceById = new Map(sortedDevices.map((d) => [d.id, d]));

    const gateways = sortedDevices.filter((d) => d.device_type === "gateway");
    const switches = sortedDevices.filter((d) => d.device_type === "switch");

    // Resolve parent device id for each device
    const parentInfo = new Map<string, { parentId: string | null; inferred: boolean }>();
    for (const dev of sortedDevices) {
      if (dev.device_type === "gateway") {
        parentInfo.set(dev.id, { parentId: null, inferred: false });
        continue;
      }
      if (dev.uplink_device_id && deviceById.has(dev.uplink_device_id) && dev.uplink_device_id !== dev.id) {
        parentInfo.set(dev.id, { parentId: dev.uplink_device_id, inferred: false });
        continue;
      }
      if (dev.device_type === "switch") {
        parentInfo.set(dev.id, {
          parentId: gateways[0]?.id ?? null,
          inferred: Boolean(gateways[0]),
        });
      } else {
        const fallbackParent = switches[0]?.id ?? gateways[0]?.id ?? null;
        parentInfo.set(dev.id, {
          parentId: fallbackParent,
          inferred: Boolean(fallbackParent),
        });
      }
    }

    // Break any cycle safely so tree traversal always terminates
    const childrenMap = new Map<string, SnapshotDevice[]>();
    for (const dev of sortedDevices) {
      childrenMap.set(dev.id, []);
    }
    const roots: SnapshotDevice[] = [];
    for (const dev of sortedDevices) {
      const info = parentInfo.get(dev.id);
      if (!info?.parentId) {
        roots.push(dev);
        continue;
      }
      // Check ancestor chain for cycles
      let cur: string | null = info.parentId;
      const seen = new Set<string>([dev.id]);
      let cyclic = false;
      while (cur) {
        if (seen.has(cur)) {
          cyclic = true;
          break;
        }
        seen.add(cur);
        cur = parentInfo.get(cur)?.parentId ?? null;
      }
      if (cyclic) {
        parentInfo.set(dev.id, { parentId: null, inferred: false });
        roots.push(dev);
      } else {
        childrenMap.get(info.parentId)?.push(dev);
      }
    }

    // Compute deterministic layers:
    // Layer 0: WAN / Internet (always shown when WANs or gateways/devices exist)
    // Layer 1: Gateways (or top switches if no gateway)
    // Layer 2..k: Switches by depth
    // Last layer: APs / Cameras / Other endpoints
    const rawDepth = new Map<string, number>();
    function assignDepth(devId: string, depth: number) {
      rawDepth.set(devId, depth);
      for (const ch of childrenMap.get(devId) ?? []) {
        assignDepth(ch.id, depth + 1);
      }
    }
    for (const r of roots) {
      assignDepth(r.id, r.device_type === "gateway" ? 1 : gateways.length > 0 ? 2 : 1);
    }

    let maxSwitchLayer = gateways.length > 0 ? 1 : 0;
    for (const sw of switches) {
      const d = rawDepth.get(sw.id) ?? 2;
      if (d > maxSwitchLayer) maxSwitchLayer = d;
    }
    const baseEndpointLayer = Math.max(
      maxSwitchLayer + 1,
      gateways.length > 0 && switches.length > 0 ? 3 : 2
    );

    const layerMap = new Map<string, number>();
    function assignLayer(dev: SnapshotDevice, parentLayer: number | null) {
      let layer: number;
      if (parentLayer === null) {
        if (dev.device_type === "gateway") {
          layer = 1;
        } else if (dev.device_type === "switch") {
          layer = gateways.length > 0 ? 2 : 1;
        } else {
          layer = baseEndpointLayer;
        }
      } else {
        const minFromParent = parentLayer + 1;
        if (dev.device_type === "gateway") {
          layer = Math.max(1, minFromParent);
        } else if (dev.device_type === "switch") {
          layer = minFromParent;
        } else {
          layer = Math.max(baseEndpointLayer, minFromParent);
        }
      }
      layerMap.set(dev.id, layer);
      for (const ch of childrenMap.get(dev.id) ?? []) {
        assignLayer(ch, layer);
      }
    }
    for (const r of roots) {
      assignLayer(r, null);
    }

    // Subtree widths & deterministic horizontal placement
    const subtreeWidth = new Map<string, number>();
    function measure(devId: string): number {
      const ch = childrenMap.get(devId) ?? [];
      if (ch.length === 0) {
        subtreeWidth.set(devId, NODE_W);
        return NODE_W;
      }
      const total = ch.reduce((acc, c) => acc + measure(c.id), 0) + H_GAP * (ch.length - 1);
      const w = Math.max(NODE_W, total);
      subtreeWidth.set(devId, w);
      return w;
    }

    const totalDeviceWidth =
      roots.length > 0
        ? roots.reduce((acc, r) => acc + measure(r.id), 0) + H_GAP * (roots.length - 1)
        : NODE_W;

    const wanCount = Math.max(1, wans.length);
    const totalWanWidth = wanCount * NODE_W + (wanCount - 1) * H_GAP;
    const canvasInnerWidth = Math.max(totalDeviceWidth, totalWanWidth);

    const deviceCoords = new Map<string, { x: number; y: number; layer: number }>();
    function placeDevice(dev: SnapshotDevice, leftX: number) {
      const w = subtreeWidth.get(dev.id) ?? NODE_W;
      const layer = layerMap.get(dev.id) ?? 1;
      const x = leftX + w / 2 - NODE_W / 2;
      const y = PAD + layer * (NODE_H + V_GAP);
      deviceCoords.set(dev.id, { x, y, layer });

      const ch = childrenMap.get(dev.id) ?? [];
      if (ch.length > 0) {
        const chTotal = ch.reduce((acc, c) => acc + (subtreeWidth.get(c.id) ?? NODE_W), 0) + H_GAP * (ch.length - 1);
        let childCursor = leftX + (w - chTotal) / 2;
        for (const c of ch) {
          placeDevice(c, childCursor);
          childCursor += (subtreeWidth.get(c.id) ?? NODE_W) + H_GAP;
        }
      }
    }

    let rootCursor = PAD + (canvasInnerWidth - totalDeviceWidth) / 2;
    for (const r of roots) {
      placeDevice(r, rootCursor);
      rootCursor += (subtreeWidth.get(r.id) ?? NODE_W) + H_GAP;
    }

    // Place WAN node(s) centered on Row 0
    const latestIsp = ispMetrics.length > 0 ? ispMetrics[ispMetrics.length - 1] : null;
    const wanNodes: PlacedNode[] = [];
    const wanStartX =
      gateways.length === 1 && wanCount === 1
        ? deviceCoords.get(gateways[0].id)!.x
        : PAD + (canvasInnerWidth - totalWanWidth) / 2;

    if (wans.length > 0) {
      wans.forEach((wan, i) => {
        const x = wanStartX + i * (NODE_W + H_GAP);
        const y = PAD;
        const avgLat = wan.avg_latency_ms;
        const loss = wan.packet_loss_pct;
        const warn =
          !wan.enabled || (avgLat != null && avgLat >= 50) || (loss != null && loss > 0.5);
        const dl = formatKbpsRate(wan.download_kbps);
        const ul = formatKbpsRate(wan.upload_kbps);
        wanNodes.push({
          key: `wan:${wan.id}`,
          kind: "wan",
          x,
          y,
          layer: 0,
          wan,
          label: wan.isp_name || wan.name,
          sublabel: wan.ip || (wan.isp_asn ? `AS${wan.isp_asn}` : wan.name),
          roleTag: "WAN",
          status: !wan.enabled ? "offline" : warn ? "warn" : "online",
          badgeLeft: avgLat != null ? `${avgLat.toFixed(1)}ms` : "ISP",
          badgeRight:
            wan.download_kbps != null
              ? `↓${dl} ↑${ul}`
              : wan.uptime_pct != null
              ? `${wan.uptime_pct.toFixed(1)}%`
              : "UP",
        });
      });
    } else {
      wanNodes.push({
        key: "wan:internet",
        kind: "wan",
        x: wanStartX,
        y: PAD,
        layer: 0,
        label: latestIsp?.isp_name || "Internet / WAN",
        sublabel: latestIsp?.isp_asn ? `AS${latestIsp.isp_asn}` : "Upstream Transit",
        roleTag: "WAN",
        status:
          latestIsp &&
          ((latestIsp.avg_latency_ms != null && latestIsp.avg_latency_ms >= 50) ||
            (latestIsp.packet_loss_pct != null && latestIsp.packet_loss_pct > 0.5))
            ? "warn"
            : "online",
        badgeLeft:
          latestIsp?.avg_latency_ms != null ? `${latestIsp.avg_latency_ms.toFixed(1)}ms` : "ISP",
        badgeRight:
          latestIsp?.download_kbps != null
            ? `↓${formatKbpsRate(latestIsp.download_kbps)}`
            : "UP",
      });
    }

    placed.push(...wanNodes);

    // Connect WAN node(s) -> gateways (or root devices if no gateway)
    const wanTargets = gateways.length > 0 ? gateways : roots;
    const anchorWanAtSource = wanNodes.length > 1;
    for (const wn of wanNodes) {
      for (const target of wanTargets) {
        const tc = deviceCoords.get(target.id);
        if (!tc) continue;
        edges.push({
          key: `${wn.key}->${target.id}`,
          fromX: wn.x + NODE_W / 2,
          fromY: wn.y + NODE_H,
          toX: tc.x + NODE_W / 2,
          toY: tc.y,
          inferred: false,
          anchorAtSource: anchorWanAtSource,
          throughputLabel:
            wn.wan?.download_kbps != null || wn.wan?.upload_kbps != null
              ? `↓${formatKbpsRate(wn.wan?.download_kbps)} ↑${formatKbpsRate(wn.wan?.upload_kbps)}`
              : null,
          speedBadge: null,
        });
      }
    }

    // Create PlacedNodes and Edges for devices
    for (const dev of sortedDevices) {
      const coords = deviceCoords.get(dev.id);
      if (!coords) continue;
      const ports = dev.ports ?? [];
      const upPorts = ports.filter((p) => p.state.toUpperCase() === "UP").length;
      const cCount = clientCountByDevice.get(dev.id)?.total ?? 0;

      const topPortSpeed = ports
        .filter((p) => p.state.toUpperCase() === "UP" && p.speed_mbps != null)
        .reduce((max, p) => Math.max(max, p.speed_mbps ?? 0), 0);

      const badgeLeft =
        ports.length > 0
          ? `${upPorts}/${ports.length}P${topPortSpeed > 0 ? ` · ${formatPortSpeed(topPortSpeed)}` : ""}`
          : dev.tx_retry_pct != null
          ? `Retry ${dev.tx_retry_pct}%`
          : dev.cpu_pct != null
          ? `CPU ${Math.round(dev.cpu_pct)}%`
          : dev.status.toUpperCase();

      const badgeRight =
        cCount > 0
          ? `${cCount} client${cCount === 1 ? "" : "s"}`
          : dev.poe_budget_watts
          ? `${dev.poe_consumed_watts ?? 0}/${dev.poe_budget_watts}W`
          : compactFirmware(dev.firmware_version || "");

      const status: "online" | "offline" | "warn" =
        dev.status === "offline"
          ? "offline"
          : dev.status === "adopting" ||
            dev.is_eol ||
            (dev.tx_retry_pct != null && dev.tx_retry_pct > 15) ||
            (dev.cpu_pct != null && dev.cpu_pct > 85)
          ? "warn"
          : "online";

      placed.push({
        key: `device:${dev.id}`,
        kind: "device",
        x: coords.x,
        y: coords.y,
        layer: coords.layer,
        device: dev,
        label: dev.name,
        sublabel: `${dev.model}${dev.ip ? ` · ${dev.ip}` : ""}`,
        roleTag: deviceRoleTag(dev.device_type),
        status,
        badgeLeft,
        badgeRight,
      });

      const info = parentInfo.get(dev.id);
      if (info?.parentId) {
        const pc = deviceCoords.get(info.parentId);
        if (pc) {
          const hasRates = dev.uplink_tx_bps != null || dev.uplink_rx_bps != null;
          const throughputLabel = hasRates
            ? `↑${formatBps(dev.uplink_tx_bps)} ↓${formatBps(dev.uplink_rx_bps)}`
            : null;
          const speedBadge = inferUplinkSpeedBadge(dev, deviceById.get(info.parentId));
          edges.push({
            key: `${info.parentId}->${dev.id}`,
            fromX: pc.x + NODE_W / 2,
            fromY: pc.y + NODE_H,
            toX: coords.x + NODE_W / 2,
            toY: coords.y,
            inferred: info.inferred,
            throughputLabel,
            speedBadge,
          });
        }
      }
    }

    const maxX = Math.max(...placed.map((n) => n.x + NODE_W)) + PAD;
    const maxY = Math.max(...placed.map((n) => n.y + NODE_H)) + PAD;

    return {
      nodes: placed,
      edges,
      width: maxX,
      height: maxY,
      counts: {
        wans: wans.length,
        gateways: gateways.length,
        switches: switches.length,
        aps: sortedDevices.filter((d) => d.device_type === "ap").length,
        others: sortedDevices.filter(
          (d) => d.device_type !== "gateway" && d.device_type !== "switch" && d.device_type !== "ap"
        ).length,
        clients: clients.length,
      },
    };
  }, [devices, wans, clients, ispMetrics]);

  const fitToView = useCallback(() => {
    const { width: cw, height: ch } = containerSize;
    if (cw <= 0 || ch <= 0 || graph.width <= 0 || graph.height <= 0) return;
    const margin = 24;
    const availW = Math.max(180, cw - margin * 2);
    const availH = Math.max(160, ch - margin * 2);
    const nextScale = Math.min(1.15, Math.max(0.4, Math.min(availW / graph.width, availH / graph.height)));
    const nextX = (cw - graph.width * nextScale) / 2;
    const nextY = (ch - graph.height * nextScale) / 2;
    setTransform({ x: nextX, y: nextY, scale: nextScale });
  }, [containerSize, graph.width, graph.height]);

  const resetView = useCallback(() => {
    const { width: cw } = containerSize;
    const nextX = Math.max(16, (cw - graph.width) / 2);
    setTransform({ x: nextX, y: 20, scale: 1 });
  }, [containerSize, graph.width]);

  const hasGraph = devices.length > 0 || wans.length > 0;

  useEffect(() => {
    if (!hasGraph) {
      setMeasured(false);
      return;
    }
    const el = containerRef.current;
    if (!el) return;
    const update = () => {
      setContainerSize({ width: el.clientWidth, height: el.clientHeight });
      setMeasured(true);
    };
    update();
    const ro = new ResizeObserver(update);
    ro.observe(el);
    return () => ro.disconnect();
  }, [hasGraph]);

  const graphSignature = useMemo(
    () => `${devices.map((d) => d.id).join(",")}|${wans.map((w) => w.id).join(",")}`,
    [devices, wans]
  );

  useEffect(() => {
    if (measured) {
      fitToView();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [graphSignature, measured]);

  useEffect(() => {
    if (!hasGraph) return;
    const el = containerRef.current;
    if (!el) return;
    function onWheel(e: WheelEvent) {
      e.preventDefault();
      const rect = el!.getBoundingClientRect();
      const px = e.clientX - rect.left;
      const py = e.clientY - rect.top;
      const factor = e.deltaY < 0 ? 1.12 : 0.89;
      setTransform((prev) => {
        const nextScale = Math.min(2.2, Math.max(0.35, prev.scale * factor));
        const ratio = nextScale / prev.scale;
        return {
          scale: nextScale,
          x: px - (px - prev.x) * ratio,
          y: py - (py - prev.y) * ratio,
        };
      });
    }
    el.addEventListener("wheel", onWheel, { passive: false });
    return () => el.removeEventListener("wheel", onWheel);
  }, [hasGraph]);

  function zoomBy(factor: number) {
    const cx = containerSize.width / 2;
    const cy = containerSize.height / 2;
    setTransform((prev) => {
      const nextScale = Math.min(2.2, Math.max(0.35, prev.scale * factor));
      const ratio = nextScale / prev.scale;
      return {
        scale: nextScale,
        x: cx - (cx - prev.x) * ratio,
        y: cy - (cy - prev.y) * ratio,
      };
    });
  }

  function handlePointerDown(e: React.PointerEvent<SVGSVGElement>) {
    if (e.button !== 0) return;
    dragRef.current = {
      active: true,
      startX: e.clientX,
      startY: e.clientY,
      origX: transform.x,
      origY: transform.y,
      moved: false,
    };
    setIsDragging(true);
  }

  function handlePointerMove(e: React.PointerEvent<SVGSVGElement>) {
    if (!dragRef.current.active) return;
    const dx = e.clientX - dragRef.current.startX;
    const dy = e.clientY - dragRef.current.startY;
    if (Math.abs(dx) > 4 || Math.abs(dy) > 4) {
      dragRef.current.moved = true;
    }
    setTransform((prev) => ({
      ...prev,
      x: dragRef.current.origX + dx,
      y: dragRef.current.origY + dy,
    }));
  }

  function handlePointerUp() {
    dragRef.current.active = false;
    setIsDragging(false);
  }

  if (!hasGraph) {
    return (
      <div className="p-3">
        <div className="rounded-lg border border-[#232730] bg-[#121418] p-4 text-[12.5px] text-[#8b93a0] flex items-center gap-2">
          <Network className="h-4 w-4 shrink-0 text-[#7e8796]" />
          <span>No devices or WAN interfaces in the latest snapshot to render topology.</span>
        </div>
      </div>
    );
  }

  return (
    <div className="flex-1 flex flex-col min-h-0 bg-[#0d0e11]">
      {/* Compact Topology Controls Bar */}
      <div className="px-3 py-1.5 border-b border-[#232730] bg-[#121418] flex flex-wrap items-center justify-between gap-2 shrink-0">
        <div className="flex flex-wrap items-center gap-3 font-mono text-[11px] text-[#8b93a0]">
          <span>
            {graph.counts.wans || 1} WAN · {graph.counts.gateways} GW · {graph.counts.switches} SW ·{" "}
            {graph.counts.aps} AP{graph.counts.others > 0 ? ` · ${graph.counts.others} OTHER` : ""} ·{" "}
            {graph.counts.clients} CLIENTS
          </span>
          <span className="hidden md:inline-flex items-center gap-2 text-[#6b7280] border-l border-[#232730] pl-3">
            <span className="inline-flex items-center gap-1">
              <span className="inline-block w-4 border-t border-[#4b5363]" />
              <span>Confirmed uplink</span>
            </span>
            <span className="inline-flex items-center gap-1">
              <span className="inline-block w-4 border-t border-dashed border-[#4b5363]" />
              <span>Inferred</span>
            </span>
          </span>
        </div>

        <div className="flex items-center gap-1 font-mono text-[11px]">
          <button
            type="button"
            onClick={() => zoomBy(0.85)}
            className="p-1 rounded-md border border-[#2a2f38] bg-[#16191f] hover:bg-[#1e222a] text-[#d1d5db]"
            title="Zoom Out"
          >
            <Minus className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={resetView}
            className="px-2 py-1 rounded-md border border-[#2a2f38] bg-[#16191f] hover:bg-[#1e222a] text-[#d1d5db] min-w-[48px]"
            title="Reset to 100%"
          >
            {Math.round(transform.scale * 100)}%
          </button>
          <button
            type="button"
            onClick={() => zoomBy(1.18)}
            className="p-1 rounded-md border border-[#2a2f38] bg-[#16191f] hover:bg-[#1e222a] text-[#d1d5db]"
            title="Zoom In"
          >
            <Plus className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={fitToView}
            className="inline-flex items-center gap-1 px-2 py-1 rounded-md border border-[#2a2f38] bg-[#16191f] hover:bg-[#1e222a] text-[#d1d5db]"
            title="Fit Topology to View"
          >
            <Maximize2 className="h-3 w-3" />
            Fit
          </button>
          <button
            type="button"
            onClick={resetView}
            className="inline-flex items-center gap-1 px-2 py-1 rounded-md border border-[#2a2f38] bg-[#16191f] hover:bg-[#1e222a] text-[#8b93a0] hover:text-white"
            title="Reset Zoom & Pan"
          >
            <RotateCcw className="h-3 w-3" />
            Reset
          </button>
        </div>
      </div>

      {/* Pure-SVG Deterministic Interactive Canvas (Zero Ambient Animation) */}
      <div ref={containerRef} className="flex-1 min-h-0 relative overflow-hidden">
        <svg
          width="100%"
          height="100%"
          onPointerDown={handlePointerDown}
          onPointerMove={handlePointerMove}
          onPointerUp={handlePointerUp}
          onPointerLeave={handlePointerUp}
          className={`block w-full h-full select-none ${
            isDragging ? "cursor-grabbing" : "cursor-grab"
          }`}
        >
          <defs>
            <pattern id="topo-dot-grid" width="24" height="24" patternUnits="userSpaceOnUse">
              <circle cx="1" cy="1" r="1" fill="#1b1f27" />
            </pattern>
          </defs>
          <rect width="100%" height="100%" fill="url(#topo-dot-grid)" />

          <g transform={`translate(${transform.x}, ${transform.y}) scale(${transform.scale})`}>
            {/* Orthogonal Connectors */}
            {graph.edges.map((edge) => {
              const midY = edge.fromY + (edge.toY - edge.fromY) / 2;
              const d = `M ${edge.fromX} ${edge.fromY} L ${edge.fromX} ${midY} L ${edge.toX} ${midY} L ${edge.toX} ${edge.toY}`;
              const labelX = edge.anchorAtSource ? edge.fromX : edge.toX;
              const labelY = edge.anchorAtSource
                ? edge.fromY + (midY - edge.fromY) / 2
                : midY + (edge.toY - midY) / 2;
              const pillText = [edge.speedBadge, edge.throughputLabel].filter(Boolean).join(" · ");
              const pillW = Math.max(64, pillText.length * 6.4 + 14);

              return (
                <g key={edge.key}>
                  <path
                    d={d}
                    fill="none"
                    stroke={edge.inferred ? "#2c3240" : "#3a4254"}
                    strokeWidth={1.5}
                    strokeDasharray={edge.inferred ? "5 4" : undefined}
                  />
                  {pillText && (
                    <g transform={`translate(${labelX}, ${labelY})`}>
                      <rect
                        x={-pillW / 2}
                        y={-10}
                        width={pillW}
                        height={19}
                        rx={4}
                        fill="#101216"
                        stroke="#262b36"
                        strokeWidth={1}
                      />
                      <text
                        x={0}
                        y={3}
                        textAnchor="middle"
                        fill="#9ca3af"
                        fontSize={10}
                        fontFamily="Cascadia Mono, Consolas, monospace"
                      >
                        {pillText}
                      </text>
                    </g>
                  )}
                </g>
              );
            })}

            {/* Device & WAN Nodes */}
            {graph.nodes.map((node) => {
              const isSelected = selectedKey === node.key;
              const clickable = node.kind === "device" || Boolean(node.wan);
              const statusFill =
                node.status === "offline"
                  ? "#f87171"
                  : node.status === "warn"
                  ? "#fbbf24"
                  : "#34d399";

              const selectNode = () => {
                if (node.kind === "device" && node.device) {
                  onInspectDevice(node.device);
                } else if (node.kind === "wan" && node.wan) {
                  onInspectWan(node.wan);
                }
              };

              return (
                <g
                  key={node.key}
                  transform={`translate(${node.x}, ${node.y})`}
                  onClick={
                    clickable
                      ? () => {
                          if (!dragRef.current.moved) selectNode();
                        }
                      : undefined
                  }
                  onKeyDown={
                    clickable
                      ? (e) => {
                          if (e.key === "Enter" || e.key === " ") {
                            e.preventDefault();
                            selectNode();
                          }
                        }
                      : undefined
                  }
                  role={clickable ? "button" : undefined}
                  tabIndex={clickable ? 0 : undefined}
                  className={clickable ? "cursor-pointer focus:outline-none" : undefined}
                >
                  <rect
                    width={NODE_W}
                    height={NODE_H}
                    rx={8}
                    fill="#121418"
                    stroke={isSelected ? "var(--accent)" : "#282d38"}
                    strokeWidth={isSelected ? 1.75 : 1}
                  />
                  {isSelected && (
                    <rect
                      width={NODE_W}
                      height={NODE_H}
                      rx={8}
                      fill="var(--accent)"
                      fillOpacity={0.14}
                      pointerEvents="none"
                    />
                  )}

                  {/* Top Row: Status dot, Role Badge, Device/WAN Name */}
                  <circle cx={14} cy={18} r={3.5} fill={statusFill} />
                  <rect
                    x={24}
                    y={10}
                    width={30}
                    height={16}
                    rx={4}
                    fill="#1a1e26"
                    stroke="#2c3240"
                    strokeWidth={1}
                  />
                  <text
                    x={39}
                    y={21}
                    textAnchor="middle"
                    fill="#9ca3af"
                    fontSize={9.5}
                    fontWeight={600}
                    fontFamily="Cascadia Mono, Consolas, monospace"
                  >
                    {node.roleTag}
                  </text>
                  <text
                    x={61}
                    y={22}
                    fill="#f3f4f6"
                    fontSize={12}
                    fontWeight={600}
                    fontFamily="Segoe UI, system-ui, sans-serif"
                  >
                    {node.label.length > 20 ? `${node.label.slice(0, 19)}…` : node.label}
                  </text>

                  {/* Middle Row: Model & IP */}
                  <text
                    x={12}
                    y={42}
                    fill="#8b93a0"
                    fontSize={10.5}
                    fontFamily="Cascadia Mono, Consolas, monospace"
                  >
                    {node.sublabel.length > 29 ? `${node.sublabel.slice(0, 28)}…` : node.sublabel}
                  </text>

                  {/* Divider & Bottom Telemetry Chips */}
                  <line x1={10} y1={53} x2={NODE_W - 10} y2={53} stroke="#1f232c" strokeWidth={1} />
                  <text
                    x={12}
                    y={70}
                    fill="#9ca3af"
                    fontSize={10.5}
                    fontFamily="Cascadia Mono, Consolas, monospace"
                  >
                    {truncateText(node.badgeLeft, 14)}
                  </text>
                  <text
                    x={NODE_W - 12}
                    y={70}
                    textAnchor="end"
                    fill="#cbd5e1"
                    fontSize={10.5}
                    fontFamily="Cascadia Mono, Consolas, monospace"
                  >
                    {truncateText(node.badgeRight, 15)}
                  </text>
                </g>
              );
            })}
          </g>
        </svg>
      </div>
    </div>
  );
}

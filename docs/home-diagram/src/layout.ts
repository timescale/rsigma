// Geometry in flow coordinates. The viewport zoom maps the layout width onto
// the container, so these numbers are the diagram's design units. Edges and
// packets read their paths from here, so a packet always rides its wire.
import { IN_IDS, OUT_IDS, STAGES, TOP_IDS, type NodeId, type TopId } from "./content";

export type Rect = { x: number; y: number; w: number; h: number };
export type Point = { x: number; y: number };
export type StageBox = Rect & { cx: number; cy: number; column: boolean };

export type Layout = {
  name: "wide" | "narrow";
  w: number;
  h: number;
  r: number;
  nodes: Record<NodeId, Rect>;
  engine: Rect;
  /** Height of the engine's title row, in engine-local units. */
  head: number;
  stages: StageBox[];
  /** The internal bus: entry, the four stage centers, and the exit. */
  points: Point[];
  /** The status line, engine-local: x is its anchor, y its vertical center. */
  status: { x: number; y: number; anchor: "middle" | "start" };
  /** Where a top node's wire meets the engine's top edge. */
  topTarget: (id: TopId) => Point;
  inWire: (id: NodeId) => string;
  outWire: (id: NodeId) => string;
  topWire: (id: NodeId) => string;
};

// Container width (CSS px) below which the stacked layout replaces the wide one.
export const NARROW_MAX = 760;

function curveH(x1: number, y1: number, x2: number, y2: number) {
  const k = Math.max(18, (x2 - x1) * 0.5);
  return `M${x1},${y1} C${x1 + k},${y1} ${x2 - k},${y2} ${x2},${y2}`;
}

function curveV(x1: number, y1: number, x2: number, y2: number) {
  const k = Math.max(12, (y2 - y1) * 0.5);
  return `M${x1},${y1} C${x1},${y1 + k} ${x2},${y2 - k} ${x2},${y2}`;
}

const clamp = (v: number, lo: number, hi: number) => Math.min(hi, Math.max(lo, v));

// Wide: collectors left, rules top, sinks right, stages as columns.
export function wideLayout(): Layout {
  const nodes = {} as Record<NodeId, Rect>;
  const ys = [83, 159, 235, 311];
  IN_IDS.forEach((id, i) => { nodes[id] = { x: 12, y: ys[i], w: 200, h: 58 }; });
  OUT_IDS.forEach((id, i) => { nodes[id] = { x: 788, y: ys[i], w: 200, h: 58 }; });
  TOP_IDS.forEach((id, i) => { nodes[id] = { x: 206 + 200 * i, y: 14, w: 188, h: 54 }; });
  const E = { x: 300, y: 112, w: 400, h: 218 };
  const stages = STAGES.map((_, i) => {
    const x = 312 + 96 * i, y = 172, w = 88, h = 108;
    return { x, y, w, h, cx: x + w / 2, cy: y + 54, column: true };
  });
  const by = stages[0].cy;
  const entry = { x: E.x, y: by }, exit = { x: E.x + E.w, y: by };
  const topTarget = (id: TopId) => {
    const n = nodes[id];
    return { x: clamp(n.x + n.w / 2, E.x + 36, E.x + E.w - 36), y: E.y };
  };
  return {
    name: "wide", w: 1000, h: 396, r: 4.2, nodes, engine: E, head: 56, stages,
    points: [entry, ...stages.map((s) => ({ x: s.cx, y: by })), exit],
    status: { x: E.w / 2, y: 196, anchor: "middle" },
    topTarget,
    inWire: (id) => { const n = nodes[id]; return curveH(n.x + n.w, n.y + n.h / 2, entry.x, entry.y); },
    outWire: (id) => { const n = nodes[id]; return curveH(exit.x, exit.y, n.x, n.y + n.h / 2); },
    topWire: (id) => { const n = nodes[id], t = topTarget(id as TopId); return curveV(n.x + n.w / 2, n.y + n.h, t.x, t.y); },
  };
}

// Narrow: rules top, collectors left of the engine, stages as rows, sinks below.
export function narrowLayout(): Layout {
  // Nodes stay 58 units tall so they remain 40px tap targets at a 320px viewport.
  const nodes = {} as Record<NodeId, Rect>;
  TOP_IDS.forEach((id, i) => { nodes[id] = { x: 8 + 132 * i, y: 8, w: 120, h: 58 }; });
  IN_IDS.forEach((id, i) => { nodes[id] = { x: 8, y: 104 + 64 * i, w: 118, h: 58 }; });
  OUT_IDS.forEach((id, i) => { nodes[id] = { x: 8 + 98 * i, y: 392, w: 92, h: 58 }; });
  const E = { x: 156, y: 100, w: 236, h: 250 };
  const lane = E.x + 24;
  const stages = STAGES.map((_, i) => {
    const x = E.x + 10, y = 150 + 44 * i, w = E.w - 20, h = 38;
    return { x, y, w, h, cx: lane, cy: y + h / 2, column: false };
  });
  const entry = { x: E.x, y: stages[0].cy }, exit = { x: lane, y: E.y + E.h };
  const topTarget = (id: TopId) => {
    const n = nodes[id];
    return { x: clamp(n.x + n.w / 2, E.x + 24, E.x + E.w - 24), y: E.y };
  };
  return {
    name: "narrow", w: 400, h: 472, r: 4.4, nodes, engine: E, head: 46, stages,
    points: [entry, ...stages.map((s) => ({ x: lane, y: s.cy })), exit],
    status: { x: lane + 14 - E.x, y: 238, anchor: "start" },
    topTarget,
    inWire: (id) => { const n = nodes[id]; return curveH(n.x + n.w, n.y + n.h / 2, entry.x, entry.y); },
    outWire: (id) => { const n = nodes[id]; return curveV(exit.x, exit.y, n.x + n.w / 2, n.y); },
    topWire: (id) => { const n = nodes[id], t = topTarget(id as TopId); return curveV(n.x + n.w / 2, n.y + n.h, t.x, t.y); },
  };
}

/** A straight leg of the internal bus, from point `from` to point `to`. */
export function busLeg(L: Layout, from: number, to: number) {
  const a = L.points[from], b = L.points[to];
  return `M${a.x},${a.y} L${b.x},${b.y}`;
}

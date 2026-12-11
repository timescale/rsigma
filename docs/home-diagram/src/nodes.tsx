// Custom React Flow nodes and edges. Every box is a real <button>, so Tab,
// Enter, and Space work without React Flow's own node focus handling.
import { useLayoutEffect, useRef } from "react";
import { Handle, Position, type Edge, type EdgeProps, type Node, type NodeProps } from "@xyflow/react";
import { NODES, STAGES, type NodeId } from "./content";
import { useFlow } from "./context";
import { LOGO } from "./logo";
import { useSlice } from "./store";

export type BoxNode = Node<Record<string, never>, "box">;
export type EngineNode = Node<Record<string, never>, "engine">;
export type WireEdge = Edge<{ d: string; kind: "in" | "top" | "out" }, "wire">;

// scrollWidth rounds to whole pixels, but text-overflow reacts to fractions.
function overflows(el: HTMLElement): boolean {
  const range = document.createRange();
  range.selectNodeContents(el);
  return range.getBoundingClientRect().width - el.getBoundingClientRect().width > 0.05;
}

function fitText(el: HTMLElement, text: string) {
  el.textContent = text;
  if (!overflows(el)) return;
  const parts = text.split(" · ");
  while (parts.length > 1 && overflows(el)) {
    parts.pop();
    el.textContent = parts.join(" · ");
  }
}

// A one-line label that drops trailing " · item" segments until it fits; CSS
// adds an ellipsis if a single segment still overflows. React owns no children
// here, so writing textContent is safe.
function Fit({ text, className }: { text: string; className: string }) {
  const { store } = useFlow();
  const layout = useSlice(store, (s) => s.layout.name);
  const ref = useRef<HTMLSpanElement>(null);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    fitText(el, text);
    const refit = () => fitText(el, text);
    document.fonts?.addEventListener("loadingdone", refit);
    return () => document.fonts?.removeEventListener("loadingdone", refit);
  }, [text, layout]);
  return <span className={className} ref={ref} />;
}

function Box({ id }: NodeProps<BoxNode>) {
  const { sim, store } = useFlow();
  const narrow = useSlice(store, (s) => s.layout.name === "narrow");
  const selected = useSlice(store, (s) => s.selected === id);
  const n = NODES[id as NodeId];
  return (
    <>
      {n.col === "out" ? (
        <Handle type="target" position={narrow ? Position.Top : Position.Left} isConnectable={false} className="rsig-handle" />
      ) : (
        <Handle type="source" position={n.col === "top" ? Position.Bottom : Position.Right} isConnectable={false} className="rsig-handle" />
      )}
      <button
        type="button"
        className={`rsig-node rsig-node-${n.col} nodrag nopan${selected ? " is-selected" : ""}`}
        data-node={id}
        aria-label={`${n.label}: ${n.sub}. Inspect.`}
        aria-pressed={selected}
        ref={(el) => {
          if (!el) return;
          sim.reg.buttons.set(id, el);
          return () => { sim.reg.buttons.delete(id); };
        }}
        onClick={(e) => sim.activate(id as NodeId, e.detail === 0)}
      >
        <span className="rsig-node-accent" aria-hidden="true" />
        <Fit className="rsig-node-title" text={narrow ? n.nLabel : n.label} />
        <Fit className="rsig-node-sub" text={narrow ? n.nSub : n.sub} />
        <span
          className="rsig-hit"
          aria-hidden="true"
          ref={(el) => {
            if (!el) return;
            sim.reg.hits.set(id, el);
            return () => { sim.reg.hits.delete(id); };
          }}
        />
      </button>
    </>
  );
}

function Cells() {
  const { store } = useFlow();
  const win = useSlice(store, (s) => s.win);
  return (
    <span className="rsig-cells" aria-hidden="true">
      {[0, 1, 2].map((i) => (
        <span key={i} className={`rsig-cell${i < Math.min(win.n, 3) ? " is-full" : ""}${win.fired ? " is-fired" : ""}`} />
      ))}
    </span>
  );
}

function Engine() {
  const { sim, store } = useFlow();
  const L = useSlice(store, (s) => s.layout);
  const details = useSlice(store, (s) => s.details);
  const status = useSlice(store, (s) => s.status);
  const playing = useSlice(store, (s) => s.playing);
  const reloads = useSlice(store, (s) => s.reloads);
  const selected = useSlice(store, (s) => s.selected === "engine");
  const E = L.engine, narrow = L.name === "narrow";
  const bus = L.points.map((p) => ({ x: p.x - E.x, y: p.y - E.y }));
  return (
    <>
      <Handle type="target" position={Position.Left} isConnectable={false} className="rsig-handle" />
      <Handle type="source" position={narrow ? Position.Bottom : Position.Right} isConnectable={false} className="rsig-handle" />
      <button
        type="button"
        className={`rsig-engine nodrag nopan${selected ? " is-selected" : ""}`}
        data-node="engine"
        aria-label="RSigma engine: auto-detect and prefilter, rule evaluation, correlation window, enrich and alert. Inspect."
        aria-pressed={selected}
        ref={(el) => {
          if (!el) return;
          sim.reg.buttons.set("engine", el);
          return () => { sim.reg.buttons.delete("engine"); };
        }}
        onClick={(e) => sim.activate("engine", e.detail === 0)}
      >
        <span className="rsig-ring" aria-hidden="true" ref={(el) => { sim.reg.ring = el; }} />
        <span className="rsig-ripple" aria-hidden="true" ref={(el) => { sim.reg.ripple = el; }} />
        <span className="rsig-eh" style={{ height: L.head }}>
          <svg className="rsig-logo" viewBox="83 77 1000 693" aria-hidden="true" dangerouslySetInnerHTML={{ __html: LOGO }} />
          <span className="rsig-eh-text">
            <span className="rsig-engine-title">RSigma engine</span>
            <span className="rsig-engine-sub">{narrow ? "engine daemon" : "rsigma engine daemon"}</span>
          </span>
          <span className="rsig-eh-meta">
            <span className={`rsig-chip${playing ? " is-live" : ""}`}>{playing ? "● live" : "❚❚ paused"}</span>
            <span className="rsig-reloads">reloads: {reloads}</span>
          </span>
        </span>
        {L.stages.map((st, i) => {
          const def = STAGES[i];
          return (
            <span
              key={def.id}
              className="rsig-st"
              data-stage={def.id}
              style={{ left: st.x - E.x, top: st.y - E.y, width: st.w, height: st.h }}
              ref={(el) => { sim.reg.stages[i] = el; }}
            >
              {st.column ? (
                <>
                  <span className="rsig-st-label">{def.l1}<br />{def.l2}</span>
                  {def.id === "window" && <Cells />}
                  <Fit className="rsig-st-detail" text={details[i]} />
                </>
              ) : (
                <>
                  <span className="rsig-st-text">
                    <span className="rsig-st-label">{def.nLabel}</span>
                    <Fit className="rsig-st-detail" text={details[i]} />
                  </span>
                  {def.id === "window" && <Cells />}
                </>
              )}
            </span>
          );
        })}
        <svg className="rsig-bus" width={E.w} height={E.h} viewBox={`0 0 ${E.w} ${E.h}`} aria-hidden="true">
          <path d={"M" + bus.map((p) => `${p.x},${p.y}`).join(" L")} />
          {bus.slice(1, 5).map((p, i) => <circle key={i} cx={p.x} cy={p.y} r={2.4} />)}
        </svg>
        <span
          className={`rsig-status is-${L.status.anchor}${status.tone ? ` is-${status.tone}` : ""}`}
          style={{ left: L.status.anchor === "middle" ? 14 : L.status.x, right: 14, top: L.status.y }}
        >
          {status.text}
        </span>
      </button>
    </>
  );
}

function Wire({ data }: EdgeProps<WireEdge>) {
  if (!data) return null;
  return <path className={`rsig-wire rsig-wire-${data.kind}`} d={data.d} markerEnd="url(#rsig-arrow)" />;
}

export const nodeTypes = { box: Box, engine: Engine };
export const edgeTypes = { wire: Wire };

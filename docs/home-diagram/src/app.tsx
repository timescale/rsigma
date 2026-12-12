// The interactive engine diagram on the docs home page, built on React Flow.
// loader.ts imports this module only on pages with #rsigma-flow and calls
// mount(); the returned function unmounts it when docmd swaps the page out.
import { ReactFlow, ViewportPortal, type Viewport } from "@xyflow/react";
import flowCss from "@xyflow/react/dist/base.css?inline";
import { useEffect, useLayoutEffect, useMemo, useRef, useState, type CSSProperties } from "react";
import { createRoot } from "react-dom/client";
import { IN_IDS, OUT_IDS, SCENARIOS, TOP_IDS, type ScenarioKey } from "./content";
import { FlowContext, useFlow } from "./context";
import { Inspector } from "./inspector";
import { NARROW_MAX, narrowLayout, wideLayout, type Layout } from "./layout";
import { edgeTypes, nodeTypes, type BoxNode, type EngineNode, type WireEdge } from "./nodes";
import { IDLE_DETAILS, Sim } from "./sim";
import { Store, useSlice } from "./store";

const RATES = [0.5, 1, 2];
const noop = () => {};

function pickLayout(width: number): Layout {
  return width && width < NARROW_MAX ? narrowLayout() : wideLayout();
}

function graph(L: Layout) {
  const nodes: (BoxNode | EngineNode)[] = [...IN_IDS, ...TOP_IDS, ...OUT_IDS].map((id) => {
    const r = L.nodes[id];
    return { id, type: "box", position: { x: r.x, y: r.y }, width: r.w, height: r.h, data: {} };
  });
  const E = L.engine;
  nodes.push({ id: "engine", type: "engine", position: { x: E.x, y: E.y }, width: E.w, height: E.h, data: {} });
  const edges: WireEdge[] = [
    ...IN_IDS.map((id): WireEdge => ({ id: `in-${id}`, source: id, target: "engine", type: "wire", data: { d: L.inWire(id), kind: "in" } })),
    ...TOP_IDS.map((id): WireEdge => ({ id: `top-${id}`, source: id, target: "engine", type: "wire", data: { d: L.topWire(id), kind: "top" } })),
    ...OUT_IDS.map((id): WireEdge => ({ id: `out-${id}`, source: "engine", target: id, type: "wire", data: { d: L.outWire(id), kind: "out" } })),
  ];
  return { nodes, edges };
}

function Toolbar() {
  const { sim, store } = useFlow();
  const playing = useSlice(store, (s) => s.playing);
  const rate = useSlice(store, (s) => s.rate);
  const running = useSlice(store, (s) => s.running);
  return (
    <div className="rsig-toolbar">
      <button type="button" className="rsig-btn rsig-play" aria-label={playing ? "Pause the event flow" : "Play the event flow"} onClick={() => sim.togglePlay()}>
        <svg viewBox="0 0 16 16" aria-hidden="true">
          <path d={playing ? "M4 2.5h3v11H4zM9 2.5h3v11H9z" : "M4 2.5v11l9-5.5z"} fill="currentColor" />
        </svg>
        <span>{playing ? "Pause" : "Play"}</span>
      </button>
      <div className="rsig-speed" role="group" aria-label="Playback speed">
        {RATES.map((r) => (
          <button key={r} type="button" className="rsig-speed-btn" aria-label={`${r} times speed`} aria-pressed={r === rate} onClick={() => sim.setRate(r)}>
            {r}×
          </button>
        ))}
      </div>
      <div className="rsig-triggers" role="group" aria-label="Fire an event through the engine">
        <span className="rsig-triggers-label">Fire an event:</span>
        {(Object.keys(SCENARIOS) as ScenarioKey[]).map((key) => {
          const s = SCENARIOS[key];
          return (
            <button
              key={key}
              type="button"
              className={`rsig-btn rsig-trig${running === key ? " is-running" : ""}`}
              data-scene={key}
              aria-label={`${s.button} scenario: ${s.hint}`}
              ref={(el) => {
                if (!el) return;
                sim.reg.triggers.set(key, el);
                return () => { sim.reg.triggers.delete(key); };
              }}
              onClick={() => sim.startScene(key)}
            >
              <span className="rsig-trig-name">{s.button}</span>
              <span className="rsig-trig-hint">{s.hint}</span>
            </button>
          );
        })}
      </div>
    </div>
  );
}

function Diagram() {
  const { sim, store } = useFlow();
  const layout = useSlice(store, (s) => s.layout);
  const playing = useSlice(store, (s) => s.playing);
  const rate = useSlice(store, (s) => s.rate);
  const rootRef = useRef<HTMLDivElement>(null);
  const stageRef = useRef<HTMLDivElement>(null);
  const boxRef = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(0);

  // Size before the first paint, so the page below never jumps.
  useLayoutEffect(() => {
    const box = boxRef.current!, root = rootRef.current!;
    const measure = () => {
      sim.setLayout(pickLayout(root.clientWidth));
      setWidth(box.clientWidth);
    };
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(box);
    return () => ro.disconnect();
  }, [sim]);

  useEffect(() => {
    const stage = stageRef.current!;
    sim.reg.stage = stage;
    const io = new IntersectionObserver((entries) => sim.setInView(entries[entries.length - 1].isIntersecting));
    io.observe(stage);
    document.addEventListener("visibilitychange", sim.onVisibility);
    return () => {
      io.disconnect();
      document.removeEventListener("visibilitychange", sim.onVisibility);
    };
  }, [sim]);

  const { nodes, edges } = useMemo(() => graph(layout), [layout]);
  const zoom = width / layout.w;
  const viewport: Viewport = useMemo(() => ({ x: 0, y: 0, zoom }), [zoom]);
  const topRow = Math.max(...TOP_IDS.map((id) => layout.nodes[id].y + layout.nodes[id].h));

  return (
    <div
      ref={rootRef}
      className={`rsigma-flow${playing ? "" : " is-paused"}`}
      data-layout={layout.name}
      style={{ "--rsig-rate": rate, "--rsig-top-row": `${topRow * zoom}px` } as CSSProperties}
      onKeyDown={(e) => {
        if (e.key === "Escape" && store.state.card) {
          e.preventDefault();
          sim.closeCard(true);
        }
      }}
    >
      <Toolbar />
      <div className="rsig-canvas">
        <div
          ref={stageRef}
          className="rsig-stage"
          tabIndex={0}
          role="group"
          aria-label="RSigma engine flow diagram. Tab to a component and press Enter to inspect it; press Space here to pause or play the flow."
          onKeyDown={(e) => {
            if (e.key === " " && e.target === e.currentTarget) {
              e.preventDefault();
              sim.togglePlay();
            }
          }}
          onClick={(e) => {
            if (!(e.target as Element).closest("button, a")) sim.closeCard(false);
          }}
        >
          <div ref={boxRef} className="rsig-flowbox" style={{ height: layout.h * zoom }}>
            {width > 0 && (
              <ReactFlow
                nodes={nodes}
                edges={edges}
                nodeTypes={nodeTypes}
                edgeTypes={edgeTypes}
                viewport={viewport}
                onViewportChange={noop}
                minZoom={0.05}
                maxZoom={4}
                nodesDraggable={false}
                nodesConnectable={false}
                nodesFocusable={false}
                edgesFocusable={false}
                elementsSelectable={false}
                panOnDrag={false}
                panOnScroll={false}
                zoomOnScroll={false}
                zoomOnPinch={false}
                zoomOnDoubleClick={false}
                preventScrolling={false}
                autoPanOnNodeFocus={false}
                disableKeyboardA11y
                attributionPosition="bottom-center"
              >
                <ViewportPortal>
                  <svg className="rsig-packets" width={layout.w} height={layout.h} aria-hidden="true">
                    <g ref={(el) => { sim.reg.packets = el; }} />
                    <g className="rsig-geo" ref={(el) => { sim.reg.geometry = el; }} />
                  </svg>
                </ViewportPortal>
              </ReactFlow>
            )}
          </div>
        </div>
        <Inspector />
      </div>
      <p className="rsig-caption">Click any box to inspect it. Scenarios run even while the flow is paused.</p>
      <svg className="rsig-defs" width="0" height="0" aria-hidden="true">
        <defs>
          <marker id="rsig-arrow" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto-start-reverse" markerUnits="userSpaceOnUse">
            <path d="M0,0.5 L7.5,4 L0,7.5 Z" className="rsig-arrowhead" />
          </marker>
        </defs>
      </svg>
    </div>
  );
}

function App({ host }: { host: HTMLElement }) {
  const [ctx] = useState(() => {
    const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
    const store = new Store({
      layout: pickLayout(host.clientWidth),
      status: { text: "", tone: null },
      details: IDLE_DETAILS,
      win: { n: 0, fired: false },
      reloads: 0,
      playing: !reducedMotion.matches,
      rate: 1,
      running: null,
      card: null,
      selected: null,
    });
    return { store, sim: new Sim(store, reducedMotion), reducedMotion };
  });

  useEffect(() => {
    const { sim, reducedMotion } = ctx;
    sim.start();
    const onMotion = () => sim.togglePlay(!reducedMotion.matches);
    reducedMotion.addEventListener("change", onMotion);
    return () => {
      reducedMotion.removeEventListener("change", onMotion);
      sim.destroy();
    };
  }, [ctx]);

  return (
    <FlowContext.Provider value={ctx}>
      <Diagram />
    </FlowContext.Provider>
  );
}

export function mount(host: HTMLElement): () => void {
  // React Flow's base styles ride with the app, so other pages never load them.
  if (!document.getElementById("rsig-flow-base")) {
    const style = document.createElement("style");
    style.id = "rsig-flow-base";
    style.textContent = flowCss;
    document.head.prepend(style);
  }
  const root = createRoot(host);
  root.render(<App host={host} />);
  return () => root.unmount();
}

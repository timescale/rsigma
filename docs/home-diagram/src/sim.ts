// The event flow: packets riding the wires, stage flashes, ambient traffic,
// and the four scenarios. Packets are SVG circles in a ViewportPortal layer,
// moved by one requestAnimationFrame loop, so animation never re-renders React.
import { ENGINE, IN_IDS, NODES, OUT_IDS, SCENARIOS, TOP_IDS, type Item, type NodeId, type ScenarioKey } from "./content";
import { busLeg, type Layout } from "./layout";
import type { Side, Store, Tone } from "./store";

const NS = "http://www.w3.org/2000/svg";

type Kind = "event" | "context" | "signal" | "incident";
type Packet = {
  dot: SVGCircleElement;
  legs: Leg[];
  leg: number;
  dist: number;
  kind: Kind;
  manual: boolean;
  scene: number;
  speed: number;
  dead: boolean;
};
/** One path a packet travels; `done` runs on arrival and returns false to stop it there. */
type Leg = { d: string; done?: ((pk: Packet) => boolean) | null };
type Opts = { manual?: boolean; scene?: number; incident?: boolean; speed?: number };
type Job = { due: number; fn: () => void; t: number };

/** DOM the components hand over through ref callbacks. */
export type Registry = {
  stage: HTMLElement | null;
  packets: SVGGElement | null;
  geometry: SVGGElement | null;
  ring: HTMLElement | null;
  ripple: HTMLElement | null;
  stages: (HTMLElement | null)[];
  hits: Map<string, HTMLElement>;
  buttons: Map<string, HTMLElement>;
  triggers: Map<ScenarioKey, HTMLElement>;
};

export const IDLE_DETAILS = ["json · syslog", "ready", "0/3 in 5m", "4 sinks"] as const;

export class Sim {
  readonly reg: Registry = {
    stage: null, packets: null, geometry: null, ring: null, ripple: null,
    stages: [null, null, null, null], hits: new Map(), buttons: new Map(), triggers: new Map(),
  };
  private destroyed = false;
  private inView = true;
  private raf = 0;
  private last = 0;
  private ambientTimer = 0;
  private ambientTicks = 0;
  private geo = new Map<string, { p: SVGPathElement; len: number }>();
  private packets: Packet[] = [];
  private scene: { key: ScenarioKey; id: number } | null = null;
  private sceneSeq = 0;
  private cardSeq = 0;
  private returnFocus: HTMLElement | null = null;
  private clock = { sim: 0, real: performance.now() };
  private simJobs = new Set<Job>();
  private timers = new Set<number>();
  private readonly store: Store;
  private readonly reducedMotion: MediaQueryList;

  constructor(store: Store, reducedMotion: MediaQueryList) {
    this.store = store;
    this.reducedMotion = reducedMotion;
  }

  private get L(): Layout {
    return this.store.state.layout;
  }

  private get rate() {
    return this.store.state.rate;
  }

  private get playing() {
    return this.store.state.playing;
  }

  // ------------------------------------------------------------- lifecycle

  start() {
    this.setStatus(this.idleStatus());
    if (this.playing) this.startAmbient();
  }

  destroy() {
    this.destroyed = true;
    if (this.raf) cancelAnimationFrame(this.raf);
    this.raf = 0;
    this.stopAmbient();
    for (const t of this.timers) clearTimeout(t);
    this.timers.clear();
    this.simJobs.clear();
    this.packets = [];
  }

  setLayout(next: Layout) {
    if (next.name === this.L.name) return;
    this.clearPackets();
    this.cancelScene();
    this.closeCard(false);
    for (const g of this.geo.values()) g.p.remove();
    this.geo.clear();
    this.store.set({ layout: next });
    this.setStatus(this.idleStatus());
  }

  setInView(v: boolean) {
    this.inView = v;
    if (v) this.kick();
  }

  onVisibility = () => {
    if (!document.hidden) this.kick();
  };

  // --------------------------------------------------------------- packets

  private geom(d: string) {
    let g = this.geo.get(d);
    if (!g) {
      const p = document.createElementNS(NS, "path");
      p.setAttribute("d", d);
      this.reg.geometry?.appendChild(p);
      g = { p, len: p.getTotalLength() };
      this.geo.set(d, g);
    }
    return g;
  }

  private launch(legs: Leg[], kind: Kind, opts: Opts = {}) {
    const layer = this.reg.packets;
    if (!layer || this.destroyed) return null;
    const dot = document.createElementNS(NS, "circle");
    dot.setAttribute("r", String(this.L.r));
    layer.appendChild(dot);
    const pk: Packet = {
      dot, legs, leg: 0, dist: 0, kind, manual: !!opts.manual, scene: opts.scene || 0,
      speed: opts.speed || (opts.manual ? 0.2 : 0.15), dead: false,
    };
    this.setKind(pk, kind);
    this.place(pk, this.geom(legs[0].d), 0);
    this.packets.push(pk);
    this.kick();
    return pk;
  }

  private setKind(pk: Packet, kind: Kind) {
    pk.kind = kind;
    pk.dot.setAttribute("class", `rsig-pk rsig-pk-${kind}`);
  }

  private place(pk: Packet, g: { p: SVGPathElement }, dist: number) {
    const pt = g.p.getPointAtLength(dist);
    pk.dot.setAttribute("cx", pt.x.toFixed(1));
    pk.dot.setAttribute("cy", pt.y.toFixed(1));
  }

  private retire(pk: Packet, fade: boolean) {
    pk.dead = true;
    if (fade) {
      pk.dot.classList.add("is-fading");
      this.sim(() => pk.dot.remove(), 420);
    } else {
      pk.dot.remove();
    }
  }

  private step(pk: Packet, dt: number) {
    let g = this.geom(pk.legs[pk.leg].d);
    pk.dist += pk.speed * dt;
    while (pk.dist >= g.len) {
      this.place(pk, g, g.len);
      const leg = pk.legs[pk.leg];
      const keep = leg.done ? leg.done(pk) : true;
      if (pk.dead) return;
      if (keep === false || pk.leg + 1 >= pk.legs.length) {
        this.retire(pk, keep === false);
        return;
      }
      pk.dist -= g.len;
      pk.leg += 1;
      g = this.geom(pk.legs[pk.leg].d);
    }
    this.place(pk, g, pk.dist);
  }

  private frame = (ts: number) => {
    this.raf = 0;
    if (this.destroyed) return;
    const dt = (this.last ? Math.min(50, ts - this.last) : 16) * this.rate;
    this.last = ts;
    let moving = false;
    for (const pk of this.packets) {
      if (pk.dead) continue;
      if (!pk.manual && !this.playing) continue;
      this.step(pk, dt);
      moving = true;
    }
    this.packets = this.packets.filter((pk) => !pk.dead);
    if (moving && this.canRun()) this.raf = requestAnimationFrame(this.frame);
    else this.last = 0;
  };

  // Ambient flow stops off screen; packets the reader launched keep going.
  private canRun() {
    return !document.hidden && (this.inView || this.packets.some((pk) => pk.manual && !pk.dead));
  }

  private kick() {
    if (this.raf || this.destroyed || !this.canRun()) return;
    this.last = 0;
    this.raf = requestAnimationFrame(this.frame);
  }

  private clearPackets(sceneId?: number) {
    for (const pk of this.packets) {
      if (sceneId === undefined || pk.scene === sceneId) {
        pk.dead = true;
        pk.dot.remove();
      }
    }
    this.packets = this.packets.filter((pk) => !pk.dead);
  }

  // An event's trip: collector, then the bus stage by stage. `at[k]` runs
  // when the packet reaches stage k (0-3) and returns false to stop it there;
  // `sinks` fan out from the exit.
  private eventTrip(src: NodeId, kind: Kind, at: Partial<Record<0 | 1 | 2 | 3, (pk: Packet) => boolean>>, sinks: NodeId[] = [], opts: Opts = {}) {
    const L = this.L;
    const legs: Leg[] = [{ d: L.inWire(src) }];
    for (let k = 0 as 0 | 1 | 2 | 3; k < 4; k = (k + 1) as 0 | 1 | 2 | 3) {
      legs.push({ d: busLeg(L, k, k + 1), done: at[k] ?? null });
    }
    legs.push({ d: busLeg(L, 4, 5), done: () => { this.fanOut(sinks, opts); return true; } });
    return this.launch(legs, kind, opts);
  }

  private fanOut(sinks: NodeId[], opts: Opts, kind?: Kind) {
    for (const id of sinks) {
      this.launch([{ d: this.L.outWire(id), done: () => { this.flashNode(id, "signal"); return true; } }], kind || (opts.incident ? "incident" : "signal"), opts);
    }
  }

  // ---------------------------------------------------------------- timing

  private later(fn: () => void, ms: number) {
    const t = window.setTimeout(() => { this.timers.delete(t); if (!this.destroyed) fn(); }, ms);
    this.timers.add(t);
    return t;
  }

  // Diagram time runs at `rate` times wall time. Changing the rate re-arms
  // pending steps so a scenario keeps its pacing mid-run.
  private simNow() {
    return this.clock.sim + (performance.now() - this.clock.real) * this.rate;
  }

  private arm(job: Job) {
    job.t = this.later(() => { this.simJobs.delete(job); job.fn(); }, Math.max(0, (job.due - this.simNow()) / this.rate));
  }

  private sim(fn: () => void, ms: number) {
    const job: Job = { due: this.simNow() + ms, fn, t: 0 };
    this.simJobs.add(job);
    this.arm(job);
  }

  setRate(next: number) {
    this.clock.sim = this.simNow();
    this.clock.real = performance.now();
    this.store.set({ rate: next });
    for (const job of this.simJobs) {
      clearTimeout(job.t);
      this.timers.delete(job.t);
      this.arm(job);
    }
    if (this.ambientTimer) {
      this.stopAmbient();
      this.startAmbient();
    }
  }

  // --------------------------------------------------------------- effects

  private retrigger(node: Element | null | undefined, cls: string, ms: number) {
    if (!node) return;
    node.classList.remove(cls);
    void node.getBoundingClientRect();
    node.classList.add(cls);
    this.sim(() => node.classList.remove(cls), ms);
  }

  private flashStage(i: number, tone: "blue" | "orange" | "slate", detail?: string) {
    const s = this.reg.stages[i];
    if (s) {
      for (const t of ["blue", "orange", "slate"]) s.classList.remove(`is-${t}`);
      this.retrigger(s, `is-${tone}`, 700);
    }
    if (detail != null) this.setDetail(i, detail);
  }

  private flashNode(id: string, tone: "event" | "signal") {
    this.retrigger(this.reg.hits.get(id), tone === "signal" ? "is-hit-signal" : "is-hit", 900);
  }

  private pulseEngine() {
    this.retrigger(this.reg.ring, "is-on", 900);
  }

  private rippleEngine() {
    this.retrigger(this.reg.ripple, "is-on", 1300);
  }

  // ----------------------------------------------------------------- state

  // `short` replaces `text` in the narrow layout, where the line holds about 30 characters.
  private setStatus(text: string, tone: Tone = null, short?: string) {
    this.store.set({ status: { text: this.L.name === "narrow" && short ? short : text, tone } });
  }

  private idleStatus() {
    return this.playing ? "listening on 4 inputs" : "paused · scenarios still run";
  }

  private setDetail(i: number, text: string) {
    const d = [...this.store.state.details] as [string, string, string, string];
    d[i] = text;
    this.store.set({ details: d });
  }

  private setWindow(n: number, fired: boolean) {
    this.store.set({ win: { n, fired } });
    this.setDetail(2, n > 3 ? `${n} ≥ 3 fired` : fired ? "3/3 fired" : `${n}/3 in 5m`);
  }

  private resetStageDetails() {
    this.store.set({ details: IDLE_DETAILS, win: { n: 0, fired: false } });
  }

  togglePlay(force?: boolean) {
    const playing = typeof force === "boolean" ? force : !this.playing;
    this.store.set({ playing });
    if (!this.scene) this.setStatus(this.idleStatus());
    if (playing) {
      this.startAmbient();
      this.kick();
    } else {
      this.stopAmbient();
    }
  }

  // --------------------------------------------------------------- ambient

  private ambientLoop = () => {
    this.ambientTimer = 0;
    if (this.destroyed || !this.playing) return;
    if (this.inView && !document.hidden && this.packets.filter((p) => !p.manual).length < 10) {
      this.ambientTicks += 1;
      if (this.ambientTicks % 11 === 0 && !this.scene) this.ambientUpdate();
      else this.ambientEvent();
    }
    this.ambientTimer = window.setTimeout(this.ambientLoop, (650 + Math.random() * 750) / this.rate);
  };

  private startAmbient() {
    if (!this.ambientTimer && this.playing && !this.destroyed) this.ambientTimer = window.setTimeout(this.ambientLoop, 300 / this.rate);
  }

  private stopAmbient() {
    clearTimeout(this.ambientTimer);
    this.ambientTimer = 0;
  }

  private ambientEvent() {
    const src = IN_IDS[Math.floor(Math.random() * IN_IDS.length)];
    // a running scenario owns the orange signal path
    const matches = !this.scene && Math.random() < 0.16;
    if (!matches) {
      this.eventTrip(src, "event", { 0: () => { this.flashStage(0, "slate"); return false; } });
      return;
    }
    const sink = OUT_IDS[Math.floor(Math.random() * 3)];
    this.eventTrip(src, "event", {
      0: () => { this.flashStage(0, "blue"); return true; },
      1: (pk) => { this.flashStage(1, "orange"); this.setKind(pk, "signal"); this.pulseEngine(); return true; },
      3: () => { this.flashStage(3, "orange"); return true; },
    }, [sink]);
  }

  private ambientUpdate() {
    const src = TOP_IDS[Math.floor(Math.random() * TOP_IDS.length)];
    this.launch([{ d: this.L.topWire(src), done: () => { this.flashStage(1, "blue"); return true; } }], "context");
  }

  // ------------------------------------------------------------- scenarios

  private cancelScene() {
    if (!this.scene) return;
    this.clearPackets(this.scene.id);
    this.scene = null;
    this.store.set({ running: null });
    this.resetStageDetails();
  }

  startScene(key: ScenarioKey) {
    this.cancelScene();
    const id = ++this.sceneSeq;
    this.scene = { key, id };
    this.store.set({ running: key });
    this.closeCard(false);
    const stage = this.reg.stage;
    if (stage) {
      const r = stage.getBoundingClientRect();
      if (r.bottom > window.innerHeight || r.top < 0) {
        stage.scrollIntoView({ block: "nearest", behavior: this.reducedMotion.matches ? "auto" : "smooth" });
      }
    }
    this.runners[key](id);
  }

  private alive(id: number) {
    return !this.destroyed && !!this.scene && this.scene.id === id;
  }

  private at(id: number, ms: number, fn: () => void) {
    this.sim(() => { if (this.alive(id)) fn(); }, ms);
  }

  private endScene(id: number, ms: number) {
    this.at(id, ms, () => {
      const key = this.scene!.key;
      this.scene = null;
      this.store.set({ running: null });
      // the run played uncovered; its details open once it is over
      if (!this.store.state.card) {
        this.returnFocus = this.reg.triggers.get(key) ?? null;
        this.openCard(SCENARIOS[key], this.L.name === "narrow" ? "full" : "left", "orange", false);
      }
      this.sim(() => {
        if (!this.scene) {
          this.resetStageDetails();
          this.setStatus(this.idleStatus());
        }
      }, 2600);
    });
  }

  private runners: Record<ScenarioKey, (id: number) => void> = {
    match: (id) => {
      const o = { manual: true, scene: id };
      this.flashNode("http", "event");
      this.setStatus("in: whoami /all over HTTP");
      this.eventTrip("http", "event", {
        0: () => { this.flashStage(0, "blue", "json"); return true; },
        1: (pk) => {
          this.flashStage(1, "orange", "1 match");
          this.setKind(pk, "signal");
          this.pulseEngine();
          this.setStatus("match: Whoami Execution (medium)", "signal", "match: Whoami Execution");
          return true;
        },
        2: () => { this.flashStage(2, "slate"); return true; },
        3: () => { this.flashStage(3, "orange", "→ webhook"); return true; },
      }, ["webhook"], o);
      this.endScene(id, 4200);
    },

    corr: (id) => {
      const o = { manual: true, scene: id, incident: true };
      this.setWindow(0, false);
      this.setStatus("in: failed logons for bob");
      const seq = [4625, 4625, 4625, 4625, 4624];
      seq.forEach((code, i) => {
        this.at(id, i * 720, () => {
          this.flashNode("http", "event");
          if (code === 4624) {
            this.eventTrip("http", "event", {
              0: () => { this.flashStage(0, "blue", "json"); return true; },
              1: () => { this.flashStage(1, "slate", "no match"); this.setStatus("4624 (success) matches no rule", null, "4624: no rule matches"); return false; },
            }, [], o);
            return;
          }
          this.eventTrip("http", "event", {
            0: () => { this.flashStage(0, "blue", "json"); return true; },
            1: () => { this.flashStage(1, "blue", "failed_logon"); return true; },
            2: () => {
              const n = this.store.state.win.n + 1;
              this.setWindow(n, n >= 3);
              if (n < 3) {
                this.flashStage(2, "blue");
                this.setStatus(`window: ${n} of 3 failed logons for bob in 5m`, null, `window: ${n}/3 in 5m`);
                return false;
              }
              this.flashStage(2, "orange");
              this.pulseEngine();
              if (n === 3) this.setStatus("fired: Brute Force Against One Account (high)", "signal", "fired: Brute Force (high)");
              else this.setStatus(`fired again: Brute Force, count ${n}`, "signal", `fired again: count ${n}`);
              const L = this.L;
              this.launch([
                { d: busLeg(L, 3, 4), done: () => { this.flashStage(3, "orange", "→ OCSF, PD"); return true; } },
                { d: busLeg(L, 4, 5), done: () => { this.fanOut(["ocsf", "webhook"], o, "incident"); return true; } },
              ], "incident", o);
              return false;
            },
          }, [], o);
        });
      });
      this.endScene(id, seq.length * 720 + 3200);
    },

    reload: (id) => {
      const o = { manual: true, scene: id };
      this.setStatus("change: rules/ and watchlist c2_ips", null, "change: rules/ + c2_ips");
      this.flashNode("rules", "event");
      this.flashNode("intel", "event");
      let arrived = 0;
      const land = () => {
        arrived += 1;
        if (arrived < 2) return true;
        this.rippleEngine();
        this.store.set({ reloads: this.store.state.reloads + 1 });
        this.flashStage(0, "blue", "rebuilt");
        this.flashStage(1, "blue", "swapped");
        this.setStatus("new engine swapped in atomically, windows kept", "context", "swapped in atomically");
        return true;
      };
      this.launch([{ d: this.L.topWire("rules"), done: land }], "context", o);
      this.at(id, 160, () => this.launch([{ d: this.L.topWire("intel"), done: land }], "context", o));
      // traffic keeps flowing through the swap
      this.at(id, 200, () => this.eventTrip("nats", "event", { 0: () => { this.flashStage(0, "slate"); return false; } }, [], o));
      this.at(id, 900, () => this.eventTrip("otlp", "event", { 0: () => { this.flashStage(0, "slate"); return false; } }, [], o));
      this.endScene(id, 3600);
    },

    noise: (id) => {
      const o = { manual: true, scene: id };
      this.setStatus("in: notepad.exe, chrome.exe from stdin", null, "in: notepad.exe, chrome.exe");
      [0, 650].forEach((ms, i) => {
        this.at(id, ms, () => {
          this.flashNode("file", "event");
          this.eventTrip("file", "event", {
            0: () => {
              this.flashStage(0, "slate", i ? "2 dropped" : "1 dropped");
              if (i) this.setStatus("2 events, 0 matches, nothing sent", null, "0 matches, nothing sent");
              return false;
            },
          }, [], o);
        });
      });
      this.endScene(id, 3200);
    },
  };

  // ------------------------------------------------------------- inspector

  activate(id: NodeId | "engine", viaKey: boolean) {
    const { selected, card } = this.store.state;
    if (selected === id && card) {
      this.closeCard(viaKey);
      return;
    }
    this.returnFocus = this.reg.buttons.get(id) ?? null;
    if (id === "engine") {
      this.openCard(ENGINE, this.sideFor(id), "orange", viaKey, id);
      this.pulseEngine();
      return;
    }
    const n = NODES[id];
    this.openCard(n, this.sideFor(id), n.col === "out" ? "orange" : "blue", viaKey, id, this.L.name === "wide" && n.col === "top");
    const o = { manual: true };
    if (n.col === "in") {
      this.flashNode(id, "event");
      this.eventTrip(id, "event", { 0: () => { this.flashStage(0, "slate"); return false; } }, [], o);
    } else if (n.col === "top") {
      this.flashNode(id, "event");
      this.launch([{ d: this.L.topWire(id), done: () => { this.flashStage(1, "blue"); return true; } }], "context", o);
    } else {
      this.launch([{ d: this.L.outWire(id), done: () => { this.flashNode(id, "signal"); return true; } }], "signal", o);
    }
  }

  // The card docks on the half of the diagram away from the box it explains;
  // the narrow layout has no room beside anything, so it covers the stage.
  private sideFor(id: NodeId | "engine"): Side {
    const L = this.L;
    if (L.name === "narrow") return "full";
    if (id === "engine") return "right";
    const b = L.nodes[id];
    return b.x + b.w / 2 > L.w / 2 ? "left" : "right";
  }

  private openCard(item: Item, side: Side, tone: "blue" | "orange", focus: boolean, selected: string | null = null, low = false) {
    this.store.set({ card: { item, side, low, tone, focus, seq: ++this.cardSeq }, selected });
  }

  closeCard(restoreFocus: boolean) {
    if (!this.store.state.card) return;
    this.store.set({ card: null, selected: null });
    const back = this.returnFocus && this.returnFocus.isConnected ? this.returnFocus : this.reg.stage;
    this.returnFocus = null;
    if (restoreFocus) back?.focus({ preventScroll: true });
  }
}

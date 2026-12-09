import { aboutHtml } from "./dock/about";
import { Tab } from "./dock/tab";
import { onThemeChange } from "./dock/theme";
import { Machine } from "./machine/client";
import HOSTS from "./machine/hosts?raw";
import machines from "./machine/machines.json";
import { CACHE_NAME, type Manifest } from "./machine/protocol";
import { Switch } from "./net/switch";

const MACHINES: Record<string, { memoryMiB: number; address: string; mac: string; bins: string[] }> = machines;

export interface SandboxApi {
  /** Show the window, or hide it when it is showing. */
  toggle(scenario: string): void;
  /** Type a docs code block into a shell in the page's scenario directory. */
  run(command: string, scenario: string, machine?: string): void;
}

const MiB = (bytes: number) => Math.round(bytes / 1024 / 1024);
const STARTS_DAEMON = /(^|[\s;&|(])rsigma\s+engine\s+daemon\b(?![^\n]*--dry-run)/m;
// Also stops a daemon a scenario's setup started, which no tab holds.
const STOP_DAEMONS =
  "for p in $(pgrep -f '[r]sigma engine daemon'); do kill -INT $p; done; " +
  "for n in $(seq 30); do pgrep -f '[r]sigma engine daemon' > /dev/null || exit 0; sleep 0.1; done; " +
  "pkill -9 -f '[r]sigma engine daemon'; true";

type State = "idle" | "starting" | "running" | "stopping";

let instance: Sandbox | undefined;

export function create(assetsBase: string): SandboxApi {
  return (instance ??= new Sandbox(assetsBase));
}

class Sandbox implements SandboxApi {
  private state: State = "idle";
  private manifest?: Manifest;
  private machines = new Map<string, Machine>();
  private booting = new Map<string, Promise<Machine>>();
  private tabs: Tab[] = [];
  private active?: Tab;
  private pending?: { command: string; scenario: string; machine: string };
  private scenario = "basics";
  private net = new Switch();
  private panel: "terminal" | "about" = "terminal";

  private root = document.createElement("section");
  private el: Record<string, HTMLElement> = {};

  constructor(private assetsBase: string) {
    this.build();
    onThemeChange(() => this.tabs.forEach((t) => t.applyTheme()));
    this.net.onChange = () => this.renderTopology();
    new ResizeObserver(() => this.active?.resize()).observe(this.el.body);
    window.addEventListener("beforeunload", () => this.machines.forEach((m) => void m.stop()));
  }

  toggle(scenario: string): void {
    this.scenario = scenario;
    if (this.root.hidden) this.show();
    else this.root.hidden = true;
  }

  run(command: string, scenario: string, machine = "soc"): void {
    this.show();
    this.pending = { command, scenario, machine };
    if (this.state === "running") void this.flush();
    else this.render();
  }

  private show(): void {
    this.root.hidden = false;
    this.root.classList.remove("rsx-minimized");
    if (this.state === "idle" && !this.manifest) void this.loadManifest();
    this.render();
    this.active?.term.focus();
  }

  // ----- lifecycle -----

  private async loadManifest(): Promise<Manifest | undefined> {
    try {
      const res = await fetch(new URL("manifest.json", this.assetsBase), { cache: "no-cache" });
      this.manifest = res.ok ? ((await res.json()) as Manifest) : undefined;
    } catch {
      this.manifest = undefined;
    }
    this.render();
    return this.manifest;
  }

  private async start(): Promise<void> {
    if (this.state !== "idle") return;
    this.state = "starting";
    this.setStatus("checking this browser");
    this.render();
    try {
      const manifest = this.manifest ?? (await this.loadManifest());
      if (!manifest?.available) throw new Error("The sandbox is not available in this build of the docs.");
      await this.machine("soc");
      this.state = "running";
      this.render();
      const needs = manifest.machines[this.pending?.scenario ?? this.scenario] ?? [];
      await Promise.all(needs.map((name) => this.machine(name)));
      if (this.pending) await this.flush();
      else await this.openTab("soc", this.scenario);
    } catch (err) {
      await this.stopMachines();
      this.state = "idle";
      this.setStatus(err instanceof Error ? err.message : String(err), true);
      this.render();
    }
  }

  private async stop(): Promise<void> {
    if (this.state !== "running") return;
    this.state = "stopping";
    this.setStatus("stopping");
    this.render();
    await this.stopMachines();
    this.state = "idle";
    this.setStatus("Stopped. The machines' memory is released; Start boots fresh ones from the cached downloads.");
    this.render();
  }

  private async reset(): Promise<void> {
    await this.stop();
    await this.start();
  }

  private async stopMachines(): Promise<void> {
    for (const tab of this.tabs) tab.dispose();
    this.tabs = [];
    this.active = undefined;
    const machines = [...this.machines.values()];
    this.machines.clear();
    this.booting.clear();
    for (const m of machines) this.net.detach(m.name);
    await Promise.all(machines.map((m) => m.stop()));
  }

  /** The named machine, booting it on the switch first if it is not running. */
  private machine(name: string): Promise<Machine> {
    const running = this.machines.get(name);
    if (running) return Promise.resolve(running);
    let boot = this.booting.get(name);
    if (!boot) {
      const spec = MACHINES[name];
      const progress: Record<string, string> = {};
      const machine = new Machine({
        name,
        memoryMiB: spec.memoryMiB,
        bins: spec.bins,
        net: { mac: spec.mac, address: spec.address, hosts: HOSTS },
        onProgress: (text) => {
          progress[name] = `${name}: ${text}`;
          this.setStatus(Object.values(progress).join(" · "));
        },
        onExit: (reason) => {
          if (this.machines.get(name) !== machine) return;
          this.setStatus(`${name} stopped (${reason})`, true);
        },
        onFrame: (frame) => this.net.forward(name, frame),
      });
      boot = machine.boot(this.assetsBase, this.manifest!, 80, 24).then((ms) => {
        this.machines.set(name, machine);
        this.booting.delete(name);
        this.net.attach({ name, deliver: (frame) => machine.deliver(frame) });
        this.setStatus(`${name} ready in ${(ms / 1000).toFixed(1)} s`);
        this.render();
        return machine;
      });
      boot.catch(() => this.booting.delete(name));
      this.booting.set(name, boot);
      this.render();
    }
    return boot;
  }

  // ----- tabs and runs -----

  private async openTab(machineName: string, scenario: string): Promise<Tab> {
    const machine = await this.machine(machineName);
    await this.enterScenario(machine, scenario);
    const count = this.tabs.filter((t) => t.machine === machine).length;
    const tab = new Tab(machine, count ? `${machineName} ${count + 1}` : machineName, `/root/${scenario}`);
    tab.scenario = scenario;
    this.tabs.push(tab);
    this.el.terms.appendChild(tab.element);
    this.select(tab);
    tab.open();
    return tab;
  }

  private async enterScenario(machine: Machine, scenario: string): Promise<void> {
    const r = await machine.exec(`scenario ${scenario}`);
    if (r.code !== 0) throw new Error(r.stderr.trim() || `scenario ${scenario} failed`);
  }

  private async flush(): Promise<void> {
    const job = this.pending;
    if (!job) return;
    this.pending = undefined;
    this.render();
    try {
      const needs = this.manifest?.machines[job.scenario] ?? [];
      await Promise.all(needs.map((name) => this.machine(name)));
      const machine = await this.machine(job.machine);
      let tab =
        (this.active?.machine === machine && this.active.idle ? this.active : undefined) ??
        this.tabs.find((t) => t.machine === machine && t.idle);
      // A daemon example replaces the daemon an earlier one left running,
      // which would otherwise hold the port.
      const daemon = STARTS_DAEMON.test(job.command) && this.tabs.find((t) => t.machine === machine && !t.idle && STARTS_DAEMON.test(t.lastRun ?? ""));
      if (daemon) {
        daemon.type("\x03");
        await waitFor(() => daemon.idle, 5000);
        if (daemon.idle) tab = daemon;
      }
      if (!tab) {
        tab = await this.openTab(job.machine, job.scenario);
        await waitFor(() => tab!.idle, 10000);
      }
      this.select(tab);
      if (tab.scenario !== job.scenario) {
        await this.enterScenario(machine, job.scenario);
        tab.type(`cd ~/${job.scenario}\n`);
        tab.scenario = job.scenario;
        tab.cd(`/root/${job.scenario}`);
      }
      if (STARTS_DAEMON.test(job.command)) await machine.exec(STOP_DAEMONS);
      tab.lastRun = job.command;
      tab.type(`${job.command.replace(/\s+$/, "")}\n`);
      tab.term.focus();
    } catch (err) {
      this.setStatus(err instanceof Error ? err.message : String(err), true);
    }
  }

  private select(tab: Tab): void {
    this.active = tab;
    this.panel = "terminal";
    for (const t of this.tabs) t.element.hidden = t !== tab;
    this.render();
    requestAnimationFrame(() => tab.resize());
  }

  private closeTab(tab: Tab): void {
    tab.dispose();
    this.tabs = this.tabs.filter((t) => t !== tab);
    if (this.active === tab) {
      const next = this.tabs.at(-1);
      if (next) this.select(next);
      else this.active = undefined;
    }
    this.render();
  }

  // ----- window -----

  private build(): void {
    const r = this.root;
    r.className = "rsx-window";
    r.hidden = true;
    r.setAttribute("aria-label", "RSigma sandbox");
    r.innerHTML = `
      <header class="rsx-titlebar">
        <span class="rsx-title">RSigma sandbox</span>
        <span class="rsx-status" aria-live="polite"></span>
        <span class="rsx-controls">
          <button type="button" data-act="start" class="rsx-primary">Start</button>
          <button type="button" data-act="stop">Stop</button>
          <button type="button" data-act="reset" title="Stop and boot fresh machines">Reset</button>
          <button type="button" data-act="menu" title="More" aria-haspopup="menu">⋯</button>
          <button type="button" data-act="minimize" title="Minimize" aria-label="Minimize">−</button>
          <button type="button" data-act="close" title="Hide (the machines keep running)" aria-label="Hide">×</button>
        </span>
        <div class="rsx-menu" role="menu" hidden>
          <button type="button" role="menuitem" data-act="about">About and licenses</button>
          <button type="button" role="menuitem" data-act="endpoint"></button>
          <button type="button" role="menuitem" data-act="clear">Clear downloads</button>
        </div>
      </header>
      <nav class="rsx-tabs"></nav>
      <div class="rsx-body">
        <div class="rsx-start"></div>
        <div class="rsx-terms"></div>
        <div class="rsx-about" hidden></div>
      </div>
      <footer class="rsx-footer">
        <span class="rsx-topology"></span>
        <span class="rsx-credit">Runs on <a href="https://github.com/pithings/unkernel" target="_blank" rel="noopener">unkernel</a>, networking inspired by <a href="https://github.com/gregbell/unlab" target="_blank" rel="noopener">unLAB</a></span>
      </footer>`;
    for (const name of ["status", "tabs", "body", "start", "terms", "about", "menu", "topology"]) {
      this.el[name] = r.querySelector(`.rsx-${name}`)!;
    }
    this.el.about.innerHTML = aboutHtml();
    r.addEventListener("click", (e) => this.onClick(e));
    document.addEventListener("click", (e) => {
      if (!(e.target as Element).closest?.(".rsx-menu, [data-act=menu]")) this.el.menu.hidden = true;
    });
    this.makeDraggable(r.querySelector(".rsx-titlebar")!);
    document.body.appendChild(r);
  }

  private onClick(e: Event): void {
    const target = (e.target as Element).closest<HTMLElement>("[data-act]");
    if (!target) return;
    const act = target.dataset.act!;
    if (act !== "menu") this.el.menu.hidden = true;
    switch (act) {
      case "start":
        void this.start();
        break;
      case "stop":
        void this.stop();
        break;
      case "reset":
        void this.reset();
        break;
      case "menu":
        this.el.menu.hidden = !this.el.menu.hidden;
        this.render();
        break;
      case "minimize":
        this.root.classList.toggle("rsx-minimized");
        this.active?.resize();
        break;
      case "close":
        this.root.hidden = true;
        break;
      case "about":
        this.panel = this.panel === "about" ? "terminal" : "about";
        this.render();
        break;
      case "endpoint":
        void this.toggleEndpoint();
        break;
      case "clear":
        if (typeof caches === "undefined") this.setStatus("This page has no download cache (it needs https).");
        else void caches.delete(CACHE_NAME).then(() => this.setStatus("Cleared the cached downloads."));
        break;
      case "tab":
        this.select(this.tabs[Number(target.dataset.index)]);
        break;
      case "close-tab":
        e.stopPropagation();
        this.closeTab(this.tabs[Number(target.dataset.index)]);
        break;
      case "new-tab":
        void this.openTab(target.dataset.machine ?? "soc", this.active?.scenario ?? this.scenario).catch((err) =>
          this.setStatus(String(err), true),
        );
        break;
      case "link":
        this.net.setLink(target.dataset.machine!, !this.net.link(target.dataset.machine!));
        break;
    }
  }

  private async toggleEndpoint(): Promise<void> {
    if (this.state !== "running") return;
    const endpoint = this.machines.get("endpoint");
    if (!endpoint) {
      await this.openTab("endpoint", this.active?.scenario ?? this.scenario).catch((err) => this.setStatus(String(err), true));
      return;
    }
    for (const tab of this.tabs.filter((t) => t.machine === endpoint)) this.closeTab(tab);
    this.machines.delete("endpoint");
    this.net.detach("endpoint");
    await endpoint.stop();
    this.setStatus("endpoint stopped");
    this.render();
  }

  private setStatus(text: string, error = false): void {
    this.el.status.textContent = text;
    this.el.status.classList.toggle("rsx-error", error);
  }

  private render(): void {
    const running = this.state === "running";
    const q = (act: string) => this.root.querySelector<HTMLButtonElement>(`[data-act=${act}]`)!;
    q("start").hidden = running || this.state === "stopping";
    q("start").disabled = this.state !== "idle";
    q("stop").hidden = !running && this.state !== "stopping";
    q("stop").disabled = !running;
    q("reset").disabled = !running;
    q("endpoint").textContent = this.machines.has("endpoint") ? "Stop the endpoint machine" : "Add the endpoint machine";
    q("endpoint").disabled = !running || this.booting.has("endpoint");

    this.el.about.hidden = this.panel !== "about";
    this.el.terms.hidden = this.panel !== "terminal" || !running;
    this.el.start.hidden = this.panel !== "terminal" || running;
    this.el.start.innerHTML = this.startHtml();

    this.el.tabs.hidden = !running;
    this.el.tabs.innerHTML =
      this.tabs
        .map(
          (t, i) =>
            `<button type="button" class="rsx-tab${t === this.active && this.panel === "terminal" ? " rsx-active" : ""}" data-act="tab" data-index="${i}">${t.label}<span data-act="close-tab" data-index="${i}" title="Close tab" aria-label="Close tab">×</span></button>`,
        )
        .join("") +
      [...this.machines.keys()]
        .map((name) => `<button type="button" class="rsx-new" data-act="new-tab" data-machine="${name}" title="New tab on ${name}">+ ${name}</button>`)
        .join("");
    this.renderTopology();
  }

  private renderTopology(): void {
    const names = this.net.names();
    if (names.length < 2) {
      this.el.topology.innerHTML = names.length ? `${names[0]} ${MACHINES[names[0]].address.split("/")[0]}` : "";
      return;
    }
    this.el.topology.innerHTML = names
      .map((name) => {
        const up = this.net.link(name);
        return `<button type="button" class="rsx-link${up ? "" : " rsx-down"}" data-act="link" data-machine="${name}" title="${up ? "Cut" : "Restore"} ${name}'s link to the switch">${name} ${MACHINES[name].address.split("/")[0]}</button>`;
      })
      .join('<span class="rsx-switch" title="Virtual switch">⇄ switch ⇄</span>');
  }

  private startHtml(): string {
    const m = this.manifest;
    const size = m?.available ? MiB(MACHINES.soc.bins.reduce((s, name) => s + (m.bins[name]?.size ?? 0), m.kernel.size)) : 0;
    const queued = this.pending ? `<p class="rsx-queued">Runs <code>${escapeHtml(this.pending.command.trim().split("\n")[0])}</code> once the machine is up.</p>` : "";
    if (m && !m.available) {
      return `<p>The sandbox is not available in this build of the docs.</p>`;
    }
    return `
      <p><strong>Run RSigma in this tab.</strong> Start boots a small Linux machine in your browser with every feature of the <code>rsigma</code> CLI, the files this page uses, <code>jq</code>, and <code>vi</code>.</p>
      ${queued}
      <p class="rsx-muted">${size ? `The first start downloads about ${size} MB, cached for next time. ` : ""}Nothing you type leaves the browser. Stop frees the memory.</p>
      <p><button type="button" data-act="start" class="rsx-primary rsx-big"${this.state !== "idle" ? " disabled" : ""}>${this.state === "starting" ? "Starting…" : "Start"}</button></p>`;
  }

  private makeDraggable(handle: HTMLElement): void {
    handle.addEventListener("pointerdown", (e) => {
      if ((e.target as Element).closest("button, a, .rsx-menu") || e.button !== 0) return;
      const rect = this.root.getBoundingClientRect();
      const dx = e.clientX - rect.left;
      const dy = e.clientY - rect.top;
      handle.setPointerCapture(e.pointerId);
      const move = (ev: PointerEvent) => {
        const x = Math.min(Math.max(0, ev.clientX - dx), window.innerWidth - 120);
        const y = Math.min(Math.max(0, ev.clientY - dy), window.innerHeight - 40);
        Object.assign(this.root.style, { left: `${x}px`, top: `${y}px`, right: "auto", bottom: "auto" });
      };
      const up = () => {
        handle.removeEventListener("pointermove", move);
        handle.removeEventListener("pointerup", up);
      };
      handle.addEventListener("pointermove", move);
      handle.addEventListener("pointerup", up);
    });
  }
}

function escapeHtml(text: string): string {
  return text.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]!);
}

async function waitFor(check: () => boolean, ms: number): Promise<void> {
  const deadline = Date.now() + ms;
  while (!check() && Date.now() < deadline) await new Promise((r) => setTimeout(r, 50));
}

/// <reference lib="webworker" />
// One machine: a kernel on this worker's thread, so Stop can terminate the
// worker and release all of its memory.
import {
  checkSupport,
  createKernel,
  decodeSnapshot,
  encodeSnapshot,
  type FsTree,
  type Kernel,
  type KernelHandle,
  MemoryFs,
  type NetDevice,
  type Pty,
} from "unkernel/web";
import { fetchCached, gunzip, pruneCache } from "./cache";
import guestSetup from "./guest-setup.sh?raw";
import type { BootRequest, FromWorker, NetConfig, ScenarioBundle, ToWorker } from "./protocol";
import { readSnapshot, writeSnapshot } from "./session";

declare const self: DedicatedWorkerGlobalScope;

const post = (msg: FromWorker, transfer: Transferable[] = []) => self.postMessage(msg, transfer);
const MiB = (bytes: number) => (bytes / 1024 / 1024).toFixed(1);

let vm: KernelHandle | undefined;
let machineName = "";
let nic: { kernel?: Kernel } | undefined;
const ptys = new Map<number, Pty>();

self.onmessage = (event: MessageEvent<ToWorker>) => {
  const msg = event.data;
  switch (msg.t) {
    case "boot":
      boot(msg).catch((err) => post({ t: "failed", message: err instanceof Error ? err.message : String(err) }));
      break;
    case "exec":
      exec(msg.id, msg.script, msg.cwd, msg.input);
      break;
    case "spawn":
      spawn(msg.id, msg.cols, msg.rows, msg.cwd);
      break;
    case "write":
      void ptys.get(msg.id)?.write(msg.data);
      break;
    case "resize":
      ptys.get(msg.id)?.resize(msg.cols, msg.rows);
      break;
    case "close":
      void ptys.get(msg.id)?.close();
      break;
    case "frame":
      nic?.kernel?.receiveFrame(new Uint8Array(msg.frame));
      break;
    case "save":
      save(msg.savedAt).then(
        (bytes) => post({ t: "saved", id: msg.id, bytes }),
        (err) => post({ t: "saved", id: msg.id, bytes: 0, error: err instanceof Error ? err.message : String(err) }),
      );
      break;
    case "stop":
      void (vm?.stop({ reason: "stopped" }) ?? Promise.resolve()).finally(() => post({ t: "stopped" }));
      break;
  }
};

function scenarioTree(bundle: ScenarioBundle): FsTree {
  const root: FsTree = {};
  for (const [name, scenario] of Object.entries(bundle)) {
    const files: FsTree = {};
    for (const [path, content] of Object.entries(scenario.files)) {
      const parts = path.split("/");
      let dir = files;
      for (const part of parts.slice(0, -1)) dir = (dir[part] ??= {}) as FsTree;
      dir[parts.at(-1)!] = typeof content === "string" ? content : Uint8Array.from(atob(content.b64), (c) => c.charCodeAt(0));
    }
    const node: FsTree = { files };
    for (const [machine, script] of Object.entries(scenario.setup ?? {})) node[`setup.${machine}.sh`] = script;
    root[name] = node;
  }
  return root;
}

/** The guest's eth0, wired to the page's switch: frames go out and in as messages. */
function switchPort(config: NetConfig): NetDevice & { kernel?: Kernel } {
  const port: NetDevice & { kernel?: Kernel } = {
    mac: Uint8Array.from(config.mac.split(":"), (b) => parseInt(b, 16)),
    attach(kernel) {
      port.kernel = kernel;
    },
    send(frame) {
      const copy = frame.slice();
      post({ t: "frame", frame: copy.buffer }, [copy.buffer]);
    },
  };
  return port;
}

async function boot(req: BootRequest): Promise<void> {
  const started = performance.now();
  machineName = req.name;
  const support = await checkSupport();
  if (!support.ok) throw new Error(`This browser cannot run the sandbox: ${support.problems.join("; ")}`);
  const progress: Record<string, string> = {};
  const report = () => post({ t: "progress", text: Object.values(progress).filter(Boolean).join(" · ") });
  const base = new URL(req.assetsBase);
  const urls = new Set<string>();
  const resolve = (path: string) => {
    const url = new URL(path, base).href;
    urls.add(url);
    return url;
  };

  const bins = Promise.all(
    req.bins.map(async (name) => {
      const bin = req.manifest.bins[name];
      if (!bin) throw new Error(`this build has no ${name}`);
      const gz = await fetchCached(resolve(bin.url), (loaded) => {
        progress[name] = `${name} ${MiB(loaded)}/${MiB(bin.size)} MiB`;
        report();
      });
      return [name, await gunzip(gz)] as const;
    }),
  );
  const scenarios = fetchCached(resolve(req.manifest.scenarios)).then(
    (bytes) => JSON.parse(new TextDecoder().decode(bytes)) as ScenarioBundle,
  );
  const tls = fetchCached(resolve(req.manifest.tls)).then(
    (bytes) => JSON.parse(new TextDecoder().decode(bytes)) as Record<string, string>,
  );
  const kernelBytes = fetchCached(resolve(req.manifest.kernel.url), (loaded) => {
    progress.kernel = `kernel ${MiB(loaded)}/${MiB(req.manifest.kernel.size)} MiB`;
    report();
  });
  const net = req.net ? switchPort(req.net) : undefined;
  nic = net;

  const restore = req.restore === undefined ? undefined : decodeSnapshot(await readSnapshot(req.name, req.restore));
  const kernel = new Response((await kernelBytes) as Uint8Array<ArrayBuffer>, { headers: { "content-type": "application/wasm" } });
  const binFs = new MemoryFs();
  for (const [name, bytes] of await bins) binFs.writeFile(`bin/${name}`, bytes, { mode: 0o755 });
  vm = await createKernel({
    kernel,
    memoryMiB: req.memoryMiB,
    consoleSize: { cols: req.cols, rows: req.rows },
    mounts: {
      "/opt/sandbox": { fs: binFs, readOnly: true },
      "/mnt/scenarios": { fs: scenarioTree(await scenarios), readOnly: true },
      "/mnt/tls": { fs: await tls, readOnly: true },
    },
    net,
    restore,
    onProgress: (p) => {
      if (p.stage === "compile") progress.kernel = "compiling kernel";
      else if (p.stage === "start") progress.kernel = "booting";
      else return;
      report();
    },
    log: (line) => console.debug(`[${req.name}] ${line}`),
  });
  void pruneCache(urls);
  vm.exited.then((exit) => post({ t: "exited", reason: exit.reason ?? String(exit.code) }));

  if (!restore) {
    post({ t: "progress", text: "installing RSigma" });
    await run(`hostname ${req.name}\n${guestSetup}`);
    if (req.net) {
      await run(`ip link set eth0 up && ip addr add ${req.net.address} dev eth0 && cat >> /etc/hosts`, req.net.hosts);
    }
  }
  post({ t: "ready", memoryMiB: vm.memoryMiB, ms: performance.now() - started });
}

/** A copy of the running machine, stored for a later visit; the guest pauses only while its memory is copied. */
async function save(savedAt: number): Promise<number> {
  if (!vm) throw new Error("not running");
  const snapshot = await vm.snapshot({ dropCaches: true });
  return writeSnapshot(machineName, savedAt, encodeSnapshot(snapshot) as Uint8Array<ArrayBuffer>);
}

async function run(script: string, input?: string): Promise<void> {
  const r = await vm!.exec("sh", ["-c", script], { input });
  if (r.exitCode !== 0) throw new Error(`setup failed: ${r.stderr.trim() || `exit ${r.exitCode}`}`);
}

async function exec(id: number, script: string, cwd?: string, input?: string): Promise<void> {
  try {
    const r = await vm!.exec("sh", ["-c", script], { cwd, input });
    post({ t: "exec-done", id, code: r.exitCode ?? -1, stdout: r.stdout, stderr: r.stderr });
  } catch (err) {
    post({ t: "exec-done", id, code: -1, stdout: "", stderr: err instanceof Error ? err.message : String(err) });
  }
}

async function spawn(id: number, cols: number, rows: number, cwd: string): Promise<void> {
  try {
    const pty = await vm!.spawn("bash", [], { cols, rows, cwd, env: { SHELL: "/bin/bash" } });
    ptys.set(id, pty);
    const reader = pty.output.getReader();
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      post({ t: "output", id, data: value }, [value.buffer]);
    }
    const end = await pty.ended.catch(() => undefined);
    post({ t: "ended", id, code: end && "code" in end ? (end.code as number) : null });
  } catch {
    post({ t: "ended", id, code: null });
  } finally {
    ptys.delete(id);
  }
}

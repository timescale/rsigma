// Boots sandbox machines under Node the way the page's workers do: the guest
// programs and scenarios on read-only mounts, guest-setup.sh, then eth0 on
// a shared switch. Used by smoke.mjs and blocks.mjs.
import { readFileSync } from "node:fs";
import { createKernel, MemoryFs } from "unkernel/node";
import { bundleScenarios } from "../scripts/stage.mjs";
import { sandboxTls } from "../scripts/tls.mjs";
import { Switch } from "../src/net/switch.ts";

const source = (path) => readFileSync(new URL(`../src/machine/${path}`, import.meta.url), "utf8");
export const MACHINES = JSON.parse(source("machines.json"));
const HOSTS = source("hosts");
const guestSetup = readFileSync(new URL("../src/machine/guest-setup.sh", import.meta.url), "utf8");
const bins = (names) => {
  const fs = new MemoryFs();
  for (const name of names) fs.writeFile(`bin/${name}`, readFileSync(new URL(`../.bin/${name}`, import.meta.url)), { mode: 0o755 });
  return fs;
};

function scenarioTree(bundle) {
  const root = {};
  for (const [name, scenario] of Object.entries(bundle)) {
    const files = {};
    for (const [path, content] of Object.entries(scenario.files)) {
      const parts = path.split("/");
      let dir = files;
      for (const part of parts.slice(0, -1)) dir = dir[part] ??= {};
      dir[parts.at(-1)] = typeof content === "string" ? content : Buffer.from(content.b64, "base64");
    }
    root[name] = { files, ...Object.fromEntries(Object.entries(scenario.setup ?? {}).map(([m, s]) => [`setup.${m}.sh`, s])) };
  }
  return root;
}

export function lab() {
  const net = new Switch();
  const scenarios = scenarioTree(bundleScenarios());
  const tls = sandboxTls();

  /** Boot a machine, or resume it from `restore` (a KernelSnapshot); throws if its setup fails. */
  async function boot(name, restore) {
    const spec = MACHINES[name];
    const port = {
      mac: Uint8Array.from(spec.mac.split(":"), (b) => parseInt(b, 16)),
      attach(kernel) {
        port.kernel = kernel;
      },
      send(frame) {
        net.forward(name, frame.slice().buffer);
      },
    };
    const vm = await createKernel({
      memoryMiB: spec.memoryMiB,
      mounts: {
        "/opt/sandbox": { fs: bins(spec.bins), readOnly: true },
        "/mnt/scenarios": { fs: scenarios, readOnly: true },
        "/mnt/tls": { fs: tls, readOnly: true },
      },
      net: port,
      log: () => {},
      restore,
    });
    net.detach(name);
    net.attach({ name, deliver: (frame) => port.kernel?.receiveFrame(new Uint8Array(frame)) });
    if (restore) return vm;
    for (const [script, input] of [
      [`hostname ${name}\n${guestSetup}`],
      [`ip link set eth0 up && ip addr add ${spec.address} dev eth0 && cat >> /etc/hosts`, HOSTS],
    ]) {
      const r = await vm.exec("sh", ["-c", script], { input });
      if (r.exitCode !== 0) throw new Error(`${name}: setup failed: ${r.stderr}`);
    }
    return vm;
  }

  return { net, boot };
}

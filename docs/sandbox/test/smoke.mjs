// Boots both sandbox machines under Node and checks what the window relies on:
//   - the base scenario's commands and Tab completion on soc
//   - the two machines on the switch: ping, the daemon's HTTP intake from
//     endpoint, and NATS from endpoint to soc
// Needs .bin/ (build-assets.sh). Run with `npm run smoke`.
import { lab } from "./vm.mjs";

let failed = false;
const check = (ok, what, detail = "") => {
  failed ||= !ok;
  console.log(`${ok ? "ok  " : "FAIL"} ${what}${detail && !ok ? `\n     ${detail.trim().split("\n").join("\n     ")}` : ""}`);
};
async function sh(vm, script, cwd = "/root/basics") {
  const t = performance.now();
  const r = await vm.exec("sh", ["-c", script], { cwd });
  return { ...r, out: r.stdout + r.stderr, s: ((performance.now() - t) / 1000).toFixed(2) };
}

const { boot } = lab();
let t = performance.now();
const soc = await boot("soc");
console.log(`soc booted and set up in ${((performance.now() - t) / 1000).toFixed(1)} s`);
check((await sh(soc, "scenario basics", "/root")).exitCode === 0, "soc: scenario basics");
for (const cmd of [
  "rsigma --version",
  "rsigma rule validate rules/",
  "rsigma rule lint rules/",
  "rsigma engine eval -r rules/ -e @events.ndjson --output-format table",
  "rsigma engine eval -r rules/ -e @events.ndjson | jq -r '[.level, .rule_title] | @tsv'",
  "rsigma backend convert -t postgres rules/process_creation.yml",
]) {
  const r = await sh(soc, cmd);
  check(r.exitCode === 0, `soc: ${cmd} [${r.s} s]`, r.out);
}

// Tab completion in an interactive bash on a pty, as a terminal tab runs it.
const pty = await soc.spawn("bash", [], { cwd: "/root/basics", env: { SHELL: "/bin/bash" }, cols: 120, rows: 30 });
let screen = "";
const decoder = new TextDecoder();
const reader = pty.output.getReader();
const pump = (async () => {
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    screen += decoder.decode(value);
  }
})();
const waitFor = async (re, ms = 10000) => {
  const deadline = Date.now() + ms;
  while (!re.test(screen)) {
    if (Date.now() > deadline) return false;
    await new Promise((r) => setTimeout(r, 50));
  }
  return true;
};
check(await waitFor(/basics # $/), "soc: bash prompt in ~/basics");
for (const [typed, expect] of [
  ["rsigma rule va\t", /rsigma rule validate/],
  ["\x15rsigma engine eval --output-f\t", /--output-format/],
]) {
  screen = "";
  await pty.write(typed);
  check(await waitFor(expect), `soc: Tab completes ${JSON.stringify(typed)}`);
}
await pty.write("\x15exit\n");
await pump;

t = performance.now();
const endpoint = await boot("endpoint");
console.log(`endpoint booted and set up in ${((performance.now() - t) / 1000).toFixed(1)} s`);
check((await sh(endpoint, "scenario basics", "/root")).exitCode === 0, "endpoint: scenario basics");
const ping = await sh(endpoint, "ping -c 2 -W 2 soc");
check(ping.exitCode === 0, `endpoint: ping soc [${ping.s} s]`, ping.out);

const daemon = await sh(
  soc,
  "nohup rsigma engine daemon -r rules/ --input http --api-addr 0.0.0.0:9090 --allow-plaintext --allow-unauthenticated --api-allowed-host soc --api-allowed-host rsigma.internal > detections.ndjson 2> daemon.log < /dev/null & " +
    "for i in $(seq 50); do wget -qO- http://127.0.0.1:9090/readyz >/dev/null 2>&1 && exit 0; sleep 0.2; done; cat daemon.log; exit 1",
);
check(daemon.exitCode === 0, `soc: daemon ready on 0.0.0.0:9090 [${daemon.s} s]`, daemon.out);
const post = await sh(endpoint, "wget -qO- --post-file=events.ndjson --header='Content-Type: application/x-ndjson' http://soc:9090/api/v1/events && rsigma engine status --addr http://soc:9090");
check(post.exitCode === 0, `endpoint: POST events to soc, engine status [${post.s} s]`, post.out);
await new Promise((r) => setTimeout(r, 1500));
const detections = await sh(soc, "wc -l < detections.ndjson");
check(Number(detections.stdout.trim()) > 0, `soc: detections from endpoint's events (${detections.stdout.trim()} lines)`);

const nats = await sh(
  endpoint,
  "nohup nats-server -a 0.0.0.0 -p 4222 > nats.log 2>&1 < /dev/null & for i in $(seq 50); do nc -z 127.0.0.1 4222 && exit 0; sleep 0.2; done; cat nats.log; exit 1",
);
check(nats.exitCode === 0, `endpoint: nats-server listening [${nats.s} s]`, nats.out);
check((await sh(soc, "nc -z endpoint 4222")).exitCode === 0, "soc: reaches endpoint's NATS over the switch");

await soc.stop();
await endpoint.stop();
process.exit(failed ? 1 : 0);

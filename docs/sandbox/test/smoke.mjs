// Boots both sandbox machines under Node and checks what the window relies on:
//   - the base scenario's commands and Tab completion on soc
//   - the two machines on the switch: ping, the daemon's HTTP intake from
//     endpoint, loggen, and NATS from endpoint to soc
//   - the cable-cut check: no events lost while endpoint's link is down
//   - resume: soc saved while running and restored with its state
// Needs .bin/ (build-assets.sh). Run with `npm run smoke`.
import { gunzipSync, gzipSync } from "node:zlib";
import { decodeSnapshot, encodeSnapshot } from "unkernel/node";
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

const { net, boot } = lab();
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
  "rsigma backend convert -t postgres rules/windows/whoami.yml",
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

const nats = await sh(endpoint, "scenario streaming", "/root");
check(nats.exitCode === 0, `endpoint: scenario streaming starts NATS with JetStream [${nats.s} s]`, nats.out);
check((await sh(soc, "scenario streaming", "/root")).exitCode === 0, "soc: scenario streaming");
const http = await sh(endpoint, "loggen -r 20 -n 5 -t http://soc:9090");
check(http.exitCode === 0, `endpoint: loggen over HTTP [${http.s} s]`, http.out);

// The cable-cut check: while endpoint publishes into its JetStream stream,
// its link to the switch goes down and comes back, and the daemon on soc
// must still see every event (at-least-once delivery, nothing lost).
const ss = (vm, script) => sh(vm, script, "/root/streaming");
const expected = Number((await ss(soc, "rsigma engine eval -r rules/ -e @events.ndjson 2>/dev/null | wc -l")).stdout.trim());
const consumer = await ss(
  soc,
  "nohup rsigma engine daemon -r rules/ --input 'nats://nats.internal:4222/events.>' --api-addr 127.0.0.1:9091 > cut.ndjson 2> cut.log < /dev/null & " +
    "for i in $(seq 100); do wget -qO- http://127.0.0.1:9091/readyz >/dev/null 2>&1 && exit 0; sleep 0.2; done; cat cut.log; exit 1",
);
check(consumer.exitCode === 0, `soc: daemon consuming nats://nats.internal:4222/events.> [${consumer.s} s]`, consumer.out);
const count = async () => Number((await ss(soc, "wc -l < cut.ndjson")).stdout.trim());
const sent = Number((await ss(endpoint, "grep -c . events.ndjson")).stdout.trim());
const publishing = ss(endpoint, `loggen -r 4 -t nats://127.0.0.1:4222/events.cut`);
await new Promise((r) => setTimeout(r, Math.min(3000, (sent / 4) * 300)));
net.setLink("endpoint", false);
const atCut = await count();
await new Promise((r) => setTimeout(r, 4000));
const duringCut = await count();
net.setLink("endpoint", true);
const published = await publishing;
check(published.exitCode === 0, `endpoint: loggen published ${sent} events to NATS during the cut`, published.out);
check(duringCut === atCut, `soc: no detections arrive while endpoint's link is down (${atCut} before, ${duringCut} during)`);
let after = 0;
for (const deadline = Date.now() + 60000; Date.now() < deadline; await new Promise((r) => setTimeout(r, 1000))) {
  after = await count();
  if (after >= expected) break;
}
check(after >= expected, `soc: all ${expected} detections arrive after the link comes back (${after})`, (await ss(soc, "tail -5 cut.log")).out);
const metric = async (name) => Number((await ss(soc, `wget -qO- http://127.0.0.1:9091/metrics | sed -n 's/^${name} //p'`)).stdout.trim());
const processed = await metric("rsigma_events_processed_total");
const dlq = await metric("rsigma_dlq_events_total");
check(processed >= sent && dlq === 0, `soc: the daemon processed all ${sent} events (${processed}) with an empty DLQ (${dlq})`);

// Resume across visits: a running copy of soc, with a terminal open, through
// the same encode and gzip the page stores, restored into a new kernel.
await sh(soc, "echo kept > ~/basics/marker.txt");
const open = await soc.spawn("bash", [], { cwd: "/root/basics", env: { SHELL: "/bin/bash" }, cols: 80, rows: 24 });
t = performance.now();
const snapshot = encodeSnapshot(await soc.snapshot({ dropCaches: true }));
const stored = gzipSync(snapshot, { level: 6 });
console.log(`soc saved in ${((performance.now() - t) / 1000).toFixed(1)} s: ${(snapshot.byteLength / 1048576).toFixed(0)} MiB, ${(stored.byteLength / 1048576).toFixed(0)} MiB gzipped`);
await open.close().catch(() => undefined);
await soc.stop();
t = performance.now();
const resumed = await boot("soc", decodeSnapshot(gunzipSync(stored)));
console.log(`soc resumed in ${((performance.now() - t) / 1000).toFixed(2)} s`);
const kept = await sh(resumed, "cat marker.txt && wget -qO- http://127.0.0.1:9090/readyz && ping -c 1 -W 2 endpoint > /dev/null && bash -c 'echo shell'");
check(kept.exitCode === 0 && /kept/.test(kept.stdout) && /shell/.test(kept.stdout), `soc: resumed with its files, its daemon, and the network [${kept.s} s]`, kept.out);

await resumed.stop();
await endpoint.stop();
process.exit(failed ? 1 : 0);

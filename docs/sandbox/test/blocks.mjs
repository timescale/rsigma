// Runs every code block the built docs site marks runnable, in the sandbox
// machines the browser boots, so a Run button never shows a broken command.
//
// Each page starts from a fresh copy of its scenario and runs its blocks in
// order, the way a reader clicks through them: the working directory and
// exported variables carry over from one block to the next. A block passes
// when it exits 0 (or the code its fence declares with `{sandbox-exit=N}`),
// or when it is still running after the timeout, like a daemon or a tail
// that the reader stops with Ctrl-C. A daemon block stops waiting as soon
// as the daemon logs that its event source started, which it does after it
// loads the rules and binds the API, so a later block can reach it. The
// next block then starts fresh, as in the new tab the window opens for it.
//
// Usage: node test/blocks.mjs [--exact] [SITE_DIR] [PAGE_FILTER...]
// A filter matches every page whose path contains it, or with --exact only
// the page whose path it is, such as `/` or `cli/`.
// Needs .bin/ (build-assets.sh) and a built site (npm run docs:build).
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, relative } from "node:path";
import { bundleScenarios } from "../scripts/stage.mjs";
import { lab } from "./vm.mjs";

const args = process.argv.slice(2).filter((a) => a !== "--exact");
const exact = args.length < process.argv.length - 2;
const site = args[0] ?? new URL("../../site", import.meta.url).pathname;
const filters = args.slice(1);
const timeoutS = Number(process.env.SANDBOX_BLOCK_TIMEOUT ?? 10);
// The same test as the window's Run button (src/app.ts).
const STARTS_DAEMON = /(^|[\s;&|(])rsigma\s+engine\s+daemon\b(?![^\n]*--dry-run)/m;
// Logged by every daemon input once it runs (server.rs): "Event source
// started", "NATS source started", "Unix socket source started".
const DAEMON_READY = "source started";
// Only a block whose last command is a foreground daemon reading the held
// input can stop at the ready line. Commands after it, a piped or redirected
// input the daemon reads to the end, or a backgrounded daemon still leave an
// exit code to check.
const endsInDaemon = (script) => {
  const last = script
    .replace(/\\\n/g, " ")
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith("#"))
    .at(-1);
  return !!last && STARTS_DAEMON.test(last) && !/(^|[^<])<(?![<(])/.test(last) && !/\|[^|]*rsigma\s+engine\s+daemon/.test(last) && !/[^&]&\s*$/.test(last);
};

function* htmlFiles(dir) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) yield* htmlFiles(path);
    else if (entry.name.endsWith(".html")) yield path;
  }
}
const unescape = (s) => s.replace(/&quot;/g, '"').replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&#39;/g, "'").replace(/&amp;/g, "&");
const attr = (tag, name) => {
  const m = tag.match(new RegExp(`\\s${name}(?:="([^"]*)")?(?=[\\s>])`));
  return m ? unescape(m[1] ?? "") : undefined;
};

const pages = [];
let skipped = 0;
for (const file of htmlFiles(site)) {
  const page = relative(site, file).replace(/(^|\/)index\.html$/, "$1") || "/";
  if (filters.length && !filters.some((f) => (exact ? page === f : page.includes(f)))) continue;
  const html = readFileSync(file, "utf8");
  const scenario = html.match(/data-sandbox-scenario="([^"]+)"/)?.[1] ?? "basics";
  const blocks = [];
  for (const [tag] of html.matchAll(/<pre\b[^>]*\sdata-sandbox-command="[^"]*"[^>]*>/g)) {
    if (attr(tag, "data-sandbox-skip") !== undefined) {
      skipped += 1;
      continue;
    }
    blocks.push({
      script: attr(tag, "data-sandbox-command"),
      machine: attr(tag, "data-sandbox-machine") ?? "soc",
      expect: Number(attr(tag, "data-sandbox-exit") ?? 0),
    });
  }
  if (blocks.length) pages.push({ page, scenario, blocks });
}
pages.sort((a, b) => a.page.localeCompare(b.page));
const total = pages.reduce((n, p) => n + p.blocks.length, 0);
console.log(`${total} runnable blocks on ${pages.length} pages (${skipped} opted out), ${timeoutS} s per block`);

const scenarios = bundleScenarios();
const { boot } = lab();
const machines = {};
const machine = (name) => (machines[name] ??= boot(name));
const run = async (vm, script, input, cwd = "/root") => {
  const r = await (await vm).exec("sh", ["-c", script], { cwd, input });
  return { code: r.exitCode, out: r.stdout + r.stderr };
};

// Restores the previous block's directory, exports, and background jobs, and
// saves this one's. Each block is its own bash, so `kill %1` resolves job
// numbers against the jobs earlier blocks started, as one terminal would.
// `head` drains a piped input after printing, so under pipefail the writer
// does not fail on the pipe head closed, which a terminal would not show.
const prologue = (state) =>
  `[ -f ${state} ] && . ${state}\n` +
  `kill() { local a=() x; for x in "$@"; do case $x in %[0-9]*) a+=("\${__jobs[\${x#%}-1]}") ;; *) a+=("$x") ;; esac; done; builtin kill "\${a[@]}"; }\n` +
  `head() { local rc=0; command head "$@" || rc=$?; [ -p /dev/stdin ] && cat > /dev/null; return $rc; }\n` +
  `trap 'rc=$?; __jobs+=($(jobs -p)); { export -p; declare -p __jobs; printf "cd %q\\n" "$PWD"; } > ${state}.new && mv ${state}.new ${state}; exit $rc' EXIT\n` +
  "set -e -o pipefail\n";

const stopDaemons =
  "for p in $(pgrep -f '[r]sigma engine daemon'); do kill -INT $p; done; " +
  "for n in $(seq 30); do pgrep -f '[r]sigma engine daemon' > /dev/null || exit 0; sleep 0.1; done; " +
  "pkill -9 -f '[r]sigma engine daemon'; true";

// Every process a block or a setup script left behind. Spared: init, kernel
// threads, unkernel's own helpers ({kwtty}, {kwhotplug}), the console shell,
// and the shell running this.
const reap =
  "for p in $(ps -o pid,args | awk 'NR > 1 && $1 != 1 && $2 !~ /^(\\[|\\{kw|-\\/bin\\/sh)/ { print $1 }'); do [ \"$p\" = $$ ] || kill -9 \"$p\" 2>/dev/null; done; true";

const failures = [];
let passed = 0;
let ready = 0;
let running = 0;
const started = performance.now();
for (const { page, scenario, blocks } of pages) {
  const needed = ["soc", ...Object.keys(scenarios[scenario]?.setup ?? {}), ...blocks.map((b) => b.machine)];
  const names = [...new Set(needed)];
  for (const name of names) {
    const r = await run(machine(name), `${reap}; rm -rf /root/${scenario} /tmp/blocks && mkdir -p /tmp/blocks && scenario ${scenario}`);
    if (r.code !== 0) failures.push({ page, script: `scenario ${scenario} (on ${name})`, code: r.code, out: r.out });
  }
  const daemons = [];
  for (const [i, block] of blocks.entries()) {
    const vm = machine(block.machine);
    const state = "/tmp/blocks/state";
    const base = `/tmp/blocks/${i}`;
    const daemon = STARTS_DAEMON.test(block.script);
    // Like the window's Run button, a daemon example stops the daemon an
    // earlier block or the scenario left running on that machine.
    if (daemon) {
      // The block's shell goes first: a block listing alternative daemon
      // commands would otherwise start the next one when the first exits.
      for (const d of daemons.filter((d) => d.machine === block.machine)) {
        await run(vm, `pkill -9 -f 'bash ${d.base}[.]sh'; g=$(cat ${d.base}.pid); kill -INT -- -$g 2>/dev/null; for n in $(seq 30); do kill -0 -- -$g 2>/dev/null || exit 0; sleep 0.1; done; kill -9 -- -$g 2>/dev/null; true`);
      }
      daemons.length = 0;
      await run(vm, stopDaemons);
    }
    await run(vm, `cat > ${base}.sh`, prologue(state) + block.script + "\n");
    // A daemon reading stdin runs until the input ends, and the window's
    // terminal never ends it, so neither does an input held open here.
    const stdin = daemon ? `${base}.in` : "/dev/null";
    const hold = daemon ? `mkfifo ${stdin}; (sleep 2147483647 > ${stdin} &); ` : "";
    const isReady = daemon && endsInDaemon(block.script) ? `grep -q '${DAEMON_READY}' ${base}.out` : "false";
    const r = await run(
      vm,
      `setsid sh -c '${hold}bash ${base}.sh < ${stdin} > ${base}.out 2>&1; echo $? > ${base}.rc' < /dev/null > /dev/null 2>&1 &\n` +
        `echo $! > ${base}.pid\n` +
        `for n in $(seq ${timeoutS * 10}); do [ -e ${base}.rc ] && break; ${isReady} && break; sleep 0.1; done\n` +
        `if [ -e ${base}.rc ]; then echo "rc=$(cat ${base}.rc)"; elif ${isReady}; then echo ready; rm -f ${state}; else echo running; rm -f ${state}; fi\n` +
        `tail -c 3000 ${base}.out`,
      undefined,
      `/root/${scenario}`,
    );
    const [status, ...rest] = r.out.split("\n");
    const out = rest.join("\n");
    if (status === "ready" || status === "running") {
      if (status === "ready") ready += 1;
      else running += 1;
      if (daemon) daemons.push({ machine: block.machine, base });
    } else if (status === `rc=${block.expect}`) {
      passed += 1;
    } else {
      failures.push({ page, script: block.script, code: status.replace("rc=", ""), out, machine: block.machine });
    }
  }
  for (const name of names) await run(machine(name), reap);
  process.stdout.write(".");
}
console.log(`\n${passed} passed, ${ready} daemons ready, ${running} still running after ${timeoutS} s (both counted as passing), ${failures.length} failed in ${((performance.now() - started) / 1000).toFixed(0)} s`);
for (const f of failures) {
  console.log(`\n--- ${f.page} (exit ${f.code}${f.machine && f.machine !== "soc" ? `, on ${f.machine}` : ""})\n${f.script.trim()}\n${f.out.trim().split("\n").slice(-12).map((l) => `  | ${l}`).join("\n")}`);
}
if (process.env.SANDBOX_BLOCKS_JSON) writeFileSync(process.env.SANDBOX_BLOCKS_JSON, JSON.stringify(failures, null, 2));
for (const vm of Object.values(machines)) await (await vm).stop();
process.exit(failures.length ? 1 : 0);

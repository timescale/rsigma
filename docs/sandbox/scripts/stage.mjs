// Publishes what the sandbox downloads next to the bundle in
// docs/assets/sandbox/: the scenarios as one JSON document, the guest
// programs' erofs image, and manifest.json naming them by content hash, so
// cached copies never go stale.
//
// The image comes from docs/sandbox/.bin/ (build-assets.sh, or the docs
// workflow's musl build). Without it the manifest says the sandbox is not
// available, and the docs still build.
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join, relative } from "node:path";
import { sandboxTls } from "./tls.mjs";

const here = new URL("..", import.meta.url).pathname;
const repoRoot = join(here, "../..");
const out = join(here, "../assets/sandbox");
const image = join(here, ".bin/programs.erofs");
const scenariosDir = join(here, "scenarios");

const hash = (bytes) => createHash("sha256").update(bytes).digest("hex").slice(0, 12);
const utf8 = new TextDecoder("utf-8", { fatal: true });

/** A file as text, or base64 when it is not UTF-8. */
function content(path) {
  const bytes = readFileSync(path);
  try {
    return utf8.decode(bytes);
  } catch {
    return { b64: bytes.toString("base64") };
  }
}

function walk(dir) {
  const files = {};
  if (!existsSync(dir)) return files;
  const visit = (d) => {
    for (const name of readdirSync(d).sort()) {
      const path = join(d, name);
      if (statSync(path).isDirectory()) visit(path);
      else files[relative(dir, path)] = content(path);
    }
  };
  visit(dir);
  return files;
}

/**
 * A scenario directory's files and setup scripts. include.json maps
 * workspace paths to repository paths (a file or a directory), so the
 * sandbox can reuse test fixtures and shipped pipelines without copies.
 */
function scenario(dir) {
  const files = walk(join(dir, "files"));
  const includes = join(dir, "include.json");
  if (existsSync(includes)) {
    for (const [dest, src] of Object.entries(JSON.parse(readFileSync(includes, "utf8")))) {
      const path = join(repoRoot, src);
      if (!existsSync(path)) throw new Error(`stage: ${relative(repoRoot, includes)} names ${src}, which does not exist`);
      if (statSync(path).isDirectory()) {
        for (const [file, content] of Object.entries(walk(path))) files[join(dest, file)] = content;
      } else {
        files[dest] = content(path);
      }
    }
  }
  const setup = {};
  for (const file of readdirSync(dir)) {
    const m = file.match(/^setup\.(\w+)\.sh$/);
    if (m) setup[m[1]] = readFileSync(join(dir, file), "utf8");
  }
  return { files, ...(Object.keys(setup).length ? { setup } : {}) };
}

/**
 * Scenario name to its files and setup scripts. `base` is the workspace
 * every scenario starts from; the guest's `scenario` command copies it and
 * then the named overlay. `basics` is the base alone.
 */
export function bundleScenarios() {
  const bundle = { base: scenario(join(scenariosDir, "base")), basics: { files: {} } };
  for (const name of readdirSync(scenariosDir).sort()) {
    const dir = join(scenariosDir, name);
    if (name !== "base" && statSync(dir).isDirectory()) bundle[name] = scenario(dir);
  }
  return bundle;
}

function main() {
  mkdirSync(join(out, "bin"), { recursive: true });
  const bundle = bundleScenarios();
  const scenariosJson = Buffer.from(JSON.stringify(bundle));
  const scenariosName = `scenarios-${hash(scenariosJson)}.json`;
  for (const old of readdirSync(out).filter((f) => /^scenarios-.*\.json$/.test(f) && f !== scenariosName)) rmSync(join(out, old));
  writeFileSync(join(out, scenariosName), scenariosJson);

  const tlsJson = Buffer.from(JSON.stringify(sandboxTls()));
  const tlsName = `tls-${hash(tlsJson)}.json`;
  for (const old of readdirSync(out).filter((f) => /^tls-.*\.json$/.test(f) && f !== tlsName)) rmSync(join(out, old));
  writeFileSync(join(out, tlsName), tlsJson);

  const kernelFile = readdirSync(join(out, "chunks")).find((f) => /^unkernel-.*\.wasm$/.test(f));
  if (!kernelFile) throw new Error("stage: no unkernel wasm in the app build; run vite build --mode app first");

  const available = existsSync(image);
  const programs = available ? { url: `bin/programs-${hash(readFileSync(image))}.erofs`, size: statSync(image).size } : undefined;
  if (programs && !existsSync(join(out, programs.url))) copyFileSync(image, join(out, programs.url));
  for (const old of readdirSync(join(out, "bin")).filter((f) => `bin/${f}` !== programs?.url)) rmSync(join(out, "bin", old));

  const machines = Object.fromEntries(
    Object.entries(bundle)
      .filter(([name]) => name !== "base")
      .map(([name, s]) => [name, Object.keys(s.setup ?? {}).filter((m) => m !== "soc")]),
  );
  const manifest = {
    available,
    kernel: { url: `chunks/${kernelFile}`, size: statSync(join(out, "chunks", kernelFile)).size },
    ...(programs ? { programs } : {}),
    scenarios: scenariosName,
    tls: tlsName,
    machines,
  };
  writeFileSync(join(out, "manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`);
  const mib = (n) => `${(n / 1048576).toFixed(1)} MiB`;
  console.log(
    `stage: ${Object.keys(bundle).length} scenarios, ${programs ? `a ${mib(manifest.kernel.size)} kernel and a ${mib(programs.size)} program image` : "no guest programs (the sandbox is unavailable in this build)"}`,
  );
}

if (import.meta.url === `file://${process.argv[1]}`) main();

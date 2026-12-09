// The saved session in the origin private file system: one gzipped unkernel
// snapshot per machine, written by the machine's worker, and session.json,
// written last by the page, naming the snapshots and how to lay the window
// out again. Snapshot files carry the save's timestamp, so a save that dies
// halfway never replaces the files session.json names.
import type { Manifest } from "./protocol";

const DIR = "rsigma-sandbox-session";

export interface SavedSession {
  /** The build the snapshots need (sessionKey); a restore into another one would fail. */
  key: string;
  savedAt: number;
  machines: string[];
  tabs: { machine: string; scenario: string }[];
  /** Machines whose link to the switch was cut. */
  down: string[];
}

/** What a snapshot depends on: the kernel, the guest programs, and the mounted files. */
export function sessionKey(manifest: Manifest): string {
  return JSON.stringify([manifest.kernel.url, Object.values(manifest.bins).map((b) => b.url), manifest.scenarios, manifest.tls]);
}

const snapshotFile = (machine: string, savedAt: number) => `${machine}.${savedAt}.snap.gz`;

async function dir(create: boolean): Promise<FileSystemDirectoryHandle | undefined> {
  try {
    return await (await navigator.storage.getDirectory()).getDirectoryHandle(DIR, { create });
  } catch {
    return undefined;
  }
}

async function write(name: string, data: BlobPart): Promise<void> {
  const d = await dir(true);
  if (!d) throw new Error("this browser has no origin private file system");
  const file = await (await d.getFileHandle(name, { create: true })).createWritable();
  await new Blob([data]).stream().pipeTo(file);
}

export async function writeSnapshot(machine: string, savedAt: number, bytes: Uint8Array<ArrayBuffer>): Promise<number> {
  const gz = await new Response(new Blob([bytes]).stream().pipeThrough(new CompressionStream("gzip"))).arrayBuffer();
  await write(snapshotFile(machine, savedAt), gz);
  return gz.byteLength;
}

export async function readSnapshot(machine: string, savedAt: number): Promise<Uint8Array> {
  const d = await dir(false);
  if (!d) throw new Error("no saved session");
  const file = await (await d.getFileHandle(snapshotFile(machine, savedAt))).getFile();
  return new Uint8Array(await new Response(file.stream().pipeThrough(new DecompressionStream("gzip"))).arrayBuffer());
}

export async function readSession(): Promise<SavedSession | undefined> {
  const d = await dir(false);
  try {
    return d ? (JSON.parse(await (await (await d.getFileHandle("session.json")).getFile()).text()) as SavedSession) : undefined;
  } catch {
    return undefined;
  }
}

/** Point session.json at a completed save, then remove the snapshots of earlier ones. */
export async function writeSession(session: SavedSession): Promise<void> {
  await write("session.json", JSON.stringify(session));
  const d = await dir(false);
  if (!d) return;
  const keep = new Set(session.machines.map((m) => snapshotFile(m, session.savedAt)));
  for await (const name of (d as unknown as { keys(): AsyncIterable<string> }).keys()) {
    if (name !== "session.json" && !keep.has(name)) await d.removeEntry(name).catch(() => undefined);
  }
}

export async function clearSession(): Promise<void> {
  try {
    await (await navigator.storage.getDirectory()).removeEntry(DIR, { recursive: true });
  } catch {
    // Nothing saved.
  }
}

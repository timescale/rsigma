/** The files `stage.mjs` publishes next to the bundle, described by manifest.json. */
export interface Manifest {
  /** False in builds without the guest binaries (pull request previews). */
  available: boolean;
  /** The unkernel kernel and base initramfs. */
  kernel: { url: string; size: number };
  /** Guest programs, gzipped, keyed by their name in /usr/bin. */
  bins: Record<string, { url: string; size: number }>;
  /** Every scenario's files in one JSON document (ScenarioBundle). */
  scenarios: string;
  /** The sandbox's CA, server and client certificates (file name to PEM), mounted at /mnt/tls. */
  tls: string;
  /** Scenario names, and the machines each one needs besides soc. */
  machines: Record<string, string[]>;
}

/**
 * Scenario name to its files (text, or base64 for binary files) and a setup
 * script per machine. `base` holds the files and setup every scenario starts
 * from; the others hold only what they add.
 */
export type ScenarioBundle = Record<string, { files: Record<string, string | { b64: string }>; setup?: Record<string, string> }>;

/** A machine's place on the page's switch. */
export interface NetConfig {
  mac: string;
  /** Address with prefix, such as 10.0.0.10/24. */
  address: string;
  /** Lines appended to the guest's /etc/hosts. */
  hosts: string;
}

export interface BootRequest {
  t: "boot";
  name: string;
  /** The URL manifest.json and the files it names are relative to. */
  assetsBase: string;
  manifest: Manifest;
  /** The manifest's guest programs this machine installs. */
  bins: string[];
  memoryMiB: number;
  cols: number;
  rows: number;
  net?: NetConfig;
  /** Resume this machine from the saved session with this timestamp instead of booting it fresh. */
  restore?: number;
}

export type ToWorker =
  | BootRequest
  | { t: "exec"; id: number; script: string; cwd?: string; input?: string }
  | { t: "spawn"; id: number; cols: number; rows: number; cwd: string }
  | { t: "write"; id: number; data: string }
  | { t: "resize"; id: number; cols: number; rows: number }
  | { t: "close"; id: number }
  | { t: "frame"; frame: ArrayBuffer }
  | { t: "save"; id: number; savedAt: number }
  | { t: "stop" };

export type FromWorker =
  | { t: "progress"; text: string }
  | { t: "ready"; memoryMiB: number; ms: number }
  | { t: "saved"; id: number; bytes: number; error?: string }
  | { t: "failed"; message: string }
  | { t: "exec-done"; id: number; code: number; stdout: string; stderr: string }
  | { t: "output"; id: number; data: Uint8Array }
  | { t: "ended"; id: number; code: number | null }
  | { t: "frame"; frame: ArrayBuffer }
  | { t: "exited"; reason: string }
  | { t: "stopped" };

export const CACHE_NAME = "rsigma-sandbox";

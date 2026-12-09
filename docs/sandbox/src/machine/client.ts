import type { FromWorker, Manifest, NetConfig, ToWorker } from "./protocol";

export interface ExecResult {
  code: number;
  stdout: string;
  stderr: string;
}

/** A terminal session in a machine: bash on a pty. */
export interface Session {
  write(data: string): void;
  resize(cols: number, rows: number): void;
  close(): void;
  readonly ended: Promise<number | null>;
}

export interface MachineOptions {
  name: string;
  memoryMiB: number;
  bins: string[];
  net?: NetConfig;
  onProgress(text: string): void;
  onExit(reason: string): void;
  onFrame?(frame: ArrayBuffer): void;
}

/** The page's handle on a machine running in its own worker. */
export class Machine {
  readonly name: string;
  memoryMiB = 0;
  private worker: Worker;
  private nextId = 1;
  private execs = new Map<number, (r: ExecResult) => void>();
  private saves = new Map<number, (r: { bytes: number; error?: string }) => void>();
  private sessions = new Map<number, { onData: (data: Uint8Array) => void; end: (code: number | null) => void }>();
  private stopped?: () => void;

  constructor(private opts: MachineOptions) {
    this.name = opts.name;
    this.worker = new Worker(new URL("./worker.ts", import.meta.url), { type: "module", name: `rsigma-${opts.name}` });
  }

  /**
   * Downloads what is not cached yet and boots, or resumes the saved session
   * with timestamp `restore`; resolves once the shell can start.
   */
  boot(assetsBase: string, manifest: Manifest, cols: number, rows: number, restore?: number): Promise<number> {
    return new Promise((resolve, reject) => {
      this.worker.onerror = (e) => reject(new Error(e.message || "the machine's worker failed to start"));
      this.worker.onmessage = (event: MessageEvent<FromWorker>) => {
        const msg = event.data;
        switch (msg.t) {
          case "progress":
            this.opts.onProgress(msg.text);
            break;
          case "ready":
            this.memoryMiB = msg.memoryMiB;
            resolve(msg.ms);
            break;
          case "failed":
            reject(new Error(msg.message));
            break;
          case "saved":
            this.saves.get(msg.id)?.({ bytes: msg.bytes, error: msg.error });
            this.saves.delete(msg.id);
            break;
          case "exec-done":
            this.execs.get(msg.id)?.({ code: msg.code, stdout: msg.stdout, stderr: msg.stderr });
            this.execs.delete(msg.id);
            break;
          case "output":
            this.sessions.get(msg.id)?.onData(msg.data);
            break;
          case "ended":
            this.sessions.get(msg.id)?.end(msg.code);
            this.sessions.delete(msg.id);
            break;
          case "frame":
            this.opts.onFrame?.(msg.frame);
            break;
          case "exited":
            this.opts.onExit(msg.reason);
            break;
          case "stopped":
            this.stopped?.();
            break;
        }
      };
      this.send({
        t: "boot",
        name: this.name,
        assetsBase,
        manifest,
        bins: this.opts.bins,
        memoryMiB: this.opts.memoryMiB,
        cols,
        rows,
        net: this.opts.net,
        restore,
      });
    });
  }

  exec(script: string, cwd?: string, input?: string): Promise<ExecResult> {
    const id = this.nextId++;
    return new Promise((resolve) => {
      this.execs.set(id, resolve);
      this.send({ t: "exec", id, script, cwd, input });
    });
  }

  openSession(cols: number, rows: number, cwd: string, onData: (data: Uint8Array) => void): Session {
    const id = this.nextId++;
    let end!: (code: number | null) => void;
    const ended = new Promise<number | null>((resolve) => (end = resolve));
    this.sessions.set(id, { onData, end });
    this.send({ t: "spawn", id, cols, rows, cwd });
    return {
      write: (data) => this.send({ t: "write", id, data }),
      resize: (c, r) => this.send({ t: "resize", id, cols: c, rows: r }),
      close: () => this.send({ t: "close", id }),
      ended,
    };
  }

  /** Store a snapshot of the running machine under `savedAt`; resolves with its compressed size. */
  save(savedAt: number): Promise<number> {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.saves.set(id, (r) => (r.error ? reject(new Error(r.error)) : resolve(r.bytes)));
      this.send({ t: "save", id, savedAt });
    });
  }

  /** A frame from the switch for this machine's eth0. */
  deliver(frame: ArrayBuffer): void {
    this.worker.postMessage({ t: "frame", frame } satisfies ToWorker, [frame]);
  }

  /** Stops the kernel and terminates the worker, which releases the machine's memory. */
  async stop(): Promise<void> {
    const done = new Promise<void>((resolve) => (this.stopped = resolve));
    this.send({ t: "stop" });
    await Promise.race([done, new Promise((r) => setTimeout(r, 2000))]);
    this.worker.terminate();
    for (const s of this.sessions.values()) s.end(null);
    this.sessions.clear();
    for (const save of this.saves.values()) save({ bytes: 0, error: "the machine stopped" });
    this.saves.clear();
  }

  private send(msg: ToWorker): void {
    this.worker.postMessage(msg);
  }
}

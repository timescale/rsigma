import { FitAddon } from "@xterm/addon-fit";
import { Terminal } from "@xterm/xterm";
import type { Machine, Session } from "../machine/client";
import { terminalTheme } from "./theme";

const PROMPT = /[$#] $/;

/** One terminal tab: an xterm bound to a bash session in a machine, restarted when the shell exits. */
export class Tab {
  readonly element = document.createElement("div");
  readonly term: Terminal;
  /** The scenario directory the shell was last sent to. */
  scenario?: string;
  /** The last docs block typed into this tab by a Run button. */
  lastRun?: string;
  private fit = new FitAddon();
  private session?: Session;
  private closed = false;
  private tail = "";
  private decoder = new TextDecoder();

  constructor(
    readonly machine: Machine,
    readonly label: string,
    private cwd: string,
  ) {
    this.element.className = "rsx-term";
    // xterm measures glyphs on a canvas, which cannot resolve CSS variables.
    const mono = getComputedStyle(document.documentElement).getPropertyValue("--font-family-mono").trim();
    this.term = new Terminal({
      cursorBlink: true,
      fontFamily: mono || "SFMono-Regular, Menlo, monospace",
      fontSize: 13,
      scrollback: 5000,
      theme: terminalTheme(),
    });
    this.term.loadAddon(this.fit);
    this.term.onData((data) => this.session?.write(data));
    this.term.onResize(({ cols, rows }) => this.session?.resize(cols, rows));
  }

  /** Attach to the page once the element is in the DOM, then start the shell. */
  open(): void {
    this.term.open(this.element);
    this.resize();
    void this.loop();
  }

  private async loop(): Promise<void> {
    while (!this.closed) {
      this.session = this.machine.openSession(this.term.cols, this.term.rows, this.cwd, (data) => {
        const text = this.decoder.decode(data, { stream: true });
        this.tail = (this.tail + text).slice(-200);
        this.term.write(data);
      });
      const code = await this.session.ended;
      if (this.closed || code === null) return;
      this.term.write("\r\n\x1b[2m[shell exited, starting a new one]\x1b[0m\r\n");
    }
  }

  /** True when the shell shows its prompt, so typed input goes to bash rather than a running program. */
  get idle(): boolean {
    return PROMPT.test(this.tail.replace(/\x1b\[[0-9;?]*[A-Za-z]/g, ""));
  }

  /** Type text into the shell as if the reader had. */
  type(text: string): void {
    this.session?.write(text);
  }

  cd(dir: string): void {
    this.cwd = dir;
  }

  resize(): void {
    if (this.element.offsetParent !== null) this.fit.fit();
  }

  applyTheme(): void {
    this.term.options.theme = terminalTheme();
  }

  dispose(): void {
    this.closed = true;
    this.session?.close();
    this.term.dispose();
    this.element.remove();
  }
}

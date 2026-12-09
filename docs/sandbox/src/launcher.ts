// Loaded on every docs page, so it stays small: the header button, the Run
// buttons on code blocks, and a lazy import of the sandbox itself.
import "@xterm/xterm/css/xterm.css";
import "./sandbox.css";

import type { SandboxApi } from "./app";

const script = document.currentScript as HTMLScriptElement | null;
const assetsBase = new URL(".", script?.src ?? location.href).href;
// JSPI: the kernel suspends WebAssembly while it waits for the host.
const supported = typeof (WebAssembly as { Suspending?: unknown }).Suspending === "function";

let app: Promise<SandboxApi> | undefined;
const loadApp = () =>
  (app ??= import(/* @vite-ignore */ new URL("app.js", assetsBase).href).then((m: { create(base: string): SandboxApi }) =>
    m.create(assetsBase),
  ));

const PLAY = '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M4 2.5v11l9-5.5z" fill="currentColor"/></svg>';
const TERMINAL =
  '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M2 3h12v10H2z" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M4.5 6l2 2-2 2M8 10.5h3.5" fill="none" stroke="currentColor" stroke-width="1.4"/></svg>';

function scenario(): string {
  return document.querySelector<HTMLElement>(".main-content")?.dataset.sandboxScenario ?? "basics";
}

function addHeaderButton(): void {
  const host = document.querySelector(".page-header .header-right");
  if (!host || host.querySelector(".rsx-launch")) return;
  const button = document.createElement("button");
  button.type = "button";
  button.className = "rsx-launch";
  button.innerHTML = `${TERMINAL}<span>Try it live</span>`;
  button.title = "Open a terminal with RSigma, running in this browser tab";
  button.addEventListener("click", () => void loadApp().then((sandbox) => sandbox.toggle(scenario())));
  host.prepend(button);
}

function addRunButtons(): void {
  for (const pre of document.querySelectorAll<HTMLPreElement>(".main-content pre[data-sandbox]")) {
    const titled = pre.closest(".docmd-code-block-wrapper")?.querySelector(":scope > .docmd-code-block-header");
    const host = titled ?? pre.closest(".code-wrapper") ?? pre.parentElement;
    if (!host || host.querySelector(":scope > .rsx-run")) continue;
    const skip = pre.dataset.sandboxSkip;
    const button = document.createElement("button");
    button.type = "button";
    button.className = "rsx-run";
    button.innerHTML = `${PLAY}<span>Run</span>`;
    if (skip) {
      button.disabled = true;
      button.title = `Not runnable in the browser sandbox: ${skip}`;
      button.setAttribute("aria-label", button.title);
    } else {
      button.title = "Run in the browser sandbox";
      button.addEventListener("click", () => {
        const command = pre.dataset.sandboxCommand ?? "";
        void loadApp().then((sandbox) => sandbox.run(command, scenario(), pre.dataset.sandboxMachine));
      });
    }
    (host as HTMLElement).classList.add("rsx-runnable");
    host.appendChild(button);
  }
}

function mount(): void {
  if (!supported) return;
  addHeaderButton();
  addRunButtons();
}

// docmd adds copy buttons (and their wrappers) after DOMContentLoaded, and
// again after each client-side navigation, so wait a tick for them.
const mountSoon = () => setTimeout(mount, 0);
if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", mountSoon);
else mountSoon();
document.addEventListener("docmd:page-mounted", mountSoon);

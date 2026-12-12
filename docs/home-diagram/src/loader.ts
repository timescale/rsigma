// Loaded on every docs page, so it stays small: the diagram's styles and a
// lazy import of the React app, made only when the page has #rsigma-flow.
// docmd swaps page content without a reload, so this mounts on load and on
// every docmd:page-mounted, and unmounts when the mount point goes away.
import "./styles.css";

type App = { mount(host: HTMLElement): () => void };

const MOUNT_ID = "rsigma-flow";
const script = document.currentScript as HTMLScriptElement | null;
const base = new URL(".", script?.src ?? location.href).href;

let app: Promise<App> | undefined;
let current: { host: HTMLElement; unmount?: () => void } | null = null;

function sync() {
  const host = document.getElementById(MOUNT_ID);
  if (current && (current.host !== host || !current.host.isConnected)) {
    current.unmount?.();
    current = null;
  }
  if (!host || current) return;
  const entry: { host: HTMLElement; unmount?: () => void } = { host };
  current = entry;
  app ??= import(/* @vite-ignore */ new URL("app.js", base).href) as Promise<App>;
  app.then(
    (m) => {
      if (current === entry && host.isConnected) entry.unmount = m.mount(host);
    },
    (err) => console.error("rsigma: the home diagram failed to load", err),
  );
}

if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", sync, { once: true });
else sync();
document.addEventListener("docmd:page-mounted", sync);

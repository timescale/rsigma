import type { ITheme } from "@xterm/xterm";

// ANSI palettes that stay readable on each docs theme's code background.
const DARK: ITheme = {
  black: "#3f3f46",
  red: "#f87171",
  green: "#4ade80",
  yellow: "#facc15",
  blue: "#60a5fa",
  magenta: "#e879f9",
  cyan: "#22d3ee",
  white: "#e4e4e7",
  brightBlack: "#71717a",
  brightRed: "#fca5a5",
  brightGreen: "#86efac",
  brightYellow: "#fde047",
  brightBlue: "#93c5fd",
  brightMagenta: "#f0abfc",
  brightCyan: "#67e8f9",
  brightWhite: "#fafafa",
};

const LIGHT: ITheme = {
  black: "#27272a",
  red: "#b91c1c",
  green: "#15803d",
  yellow: "#a16207",
  blue: "#1d4ed8",
  magenta: "#a21caf",
  cyan: "#0e7490",
  white: "#71717a",
  brightBlack: "#52525b",
  brightRed: "#dc2626",
  brightGreen: "#16a34a",
  brightYellow: "#ca8a04",
  brightBlue: "#2563eb",
  brightMagenta: "#c026d3",
  brightCyan: "#0891b2",
  brightWhite: "#18181b",
};

export const isDark = () => document.documentElement.dataset.theme !== "light";

/** The terminal theme for the docs' current light or dark mode, from its CSS variables. */
export function terminalTheme(): ITheme {
  const css = getComputedStyle(document.documentElement);
  const v = (name: string, fallback: string) => css.getPropertyValue(name).trim() || fallback;
  const dark = isDark();
  return {
    ...(dark ? DARK : LIGHT),
    background: v("--code-bg", dark ? "#16161a" : "#fafafa"),
    foreground: v("--code-text", dark ? "#e4e4e7" : "#27272a"),
    cursor: v("--link-color", dark ? "#38bdf8" : "#068ad5"),
    selectionBackground: dark ? "#38bdf855" : "#068ad533",
  };
}

/** Calls `apply` whenever the docs switch between light and dark. */
export function onThemeChange(apply: () => void): () => void {
  const observer = new MutationObserver(apply);
  observer.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
  return () => observer.disconnect();
}

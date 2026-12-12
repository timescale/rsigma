// A small external store: the simulation writes low-frequency state (status
// line, stage details, counters, the open card) and components subscribe to
// the slices they render. Packets and flashes never go through React.
import { useSyncExternalStore } from "react";
import type { Item, ScenarioKey } from "./content";
import type { Layout } from "./layout";

export type Tone = "signal" | "context" | null;
export type Side = "left" | "right" | "full";

// low: the card starts below the top row, so a top box stays visible.
export type Card = { item: Item; side: Side; low: boolean; tone: "blue" | "orange"; focus: boolean; seq: number };

export type State = {
  layout: Layout;
  status: { text: string; tone: Tone };
  details: readonly [string, string, string, string];
  win: { n: number; fired: boolean };
  reloads: number;
  playing: boolean;
  rate: number;
  running: ScenarioKey | null;
  card: Card | null;
  /** The node id, or "engine", whose card is open. */
  selected: string | null;
};

export class Store {
  state: State;
  private listeners = new Set<() => void>();

  constructor(state: State) {
    this.state = state;
  }

  set(patch: Partial<State>) {
    this.state = { ...this.state, ...patch };
    for (const fn of this.listeners) fn();
  }

  subscribe = (fn: () => void) => {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  };
}

/** Subscribes to one slice; `pick` must return a primitive or a stored reference. */
export function useSlice<T>(store: Store, pick: (s: State) => T): T {
  return useSyncExternalStore(store.subscribe, () => pick(store.state));
}

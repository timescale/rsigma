import { createContext, useContext } from "react";
import type { Sim } from "./sim";
import type { Store } from "./store";

export const FlowContext = createContext<{ sim: Sim; store: Store } | null>(null);

export function useFlow() {
  const ctx = useContext(FlowContext);
  if (!ctx) throw new Error("home diagram: missing FlowContext");
  return ctx;
}

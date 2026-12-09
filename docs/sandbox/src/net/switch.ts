/** A machine's eth0 as the switch sees it. */
export interface Port {
  readonly name: string;
  deliver(frame: ArrayBuffer): void;
}

interface PortState {
  port: Port;
  up: boolean;
  frames: number;
}

const macAt = (b: Uint8Array, at: number) => Array.from(b.subarray(at, at + 6), (x) => x.toString(16).padStart(2, "0")).join(":");

/**
 * A learning Ethernet switch on the page: it learns which port each source
 * MAC sits behind, forwards unicast frames to that port, and floods
 * broadcast, multicast, and unknown destinations. A port whose link is down
 * neither sends nor receives, like a pulled cable.
 */
export class Switch {
  private ports = new Map<string, PortState>();
  private table = new Map<string, string>();
  onChange?: () => void;

  attach(port: Port): void {
    this.ports.set(port.name, { port, up: true, frames: 0 });
    this.onChange?.();
  }

  detach(name: string): void {
    this.ports.delete(name);
    for (const [mac, owner] of this.table) if (owner === name) this.table.delete(mac);
    this.onChange?.();
  }

  setLink(name: string, up: boolean): void {
    const state = this.ports.get(name);
    if (!state) return;
    state.up = up;
    if (!up) for (const [mac, owner] of this.table) if (owner === name) this.table.delete(mac);
    this.onChange?.();
  }

  link(name: string): boolean {
    return this.ports.get(name)?.up ?? false;
  }

  frames(name: string): number {
    return this.ports.get(name)?.frames ?? 0;
  }

  names(): string[] {
    return [...this.ports.keys()];
  }

  /** A frame that `from`'s guest sent. */
  forward(from: string, frame: ArrayBuffer): void {
    const source = this.ports.get(from);
    if (!source?.up || frame.byteLength < 14) return;
    source.frames++;
    const bytes = new Uint8Array(frame);
    this.table.set(macAt(bytes, 6), from);
    const multicast = (bytes[0] & 1) === 1;
    const known = multicast ? undefined : this.table.get(macAt(bytes, 0));
    const targets = [...this.ports.values()].filter((p) => p.up && p.port.name !== from && (!known || p.port.name === known));
    targets.forEach((target, i) => target.port.deliver(i === targets.length - 1 ? frame : frame.slice(0)));
  }
}

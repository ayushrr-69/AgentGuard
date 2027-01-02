// Only operation categories are stored. A reload cannot recover a response.
export type MutationKind = "publication" | "decision" | "lab";
export type MutationState = "pending" | "uncertain";
type Snapshot = Readonly<Partial<Record<MutationKind, MutationState>>>;
type MarkerStore = Pick<Storage, "getItem" | "setItem" | "removeItem">;
const key = "agentguard-unresolved-mutations-v1";
export class MutationLifecycle {
  private state: Snapshot = {};
  private listeners = new Set<() => void>();
  private tokens = new Map<MutationKind, symbol>();
  private available = true;
  constructor(private storage: MarkerStore) {
    try {
      const raw = storage.getItem(key);
      if (raw !== null) {
        const parsed: unknown = JSON.parse(raw);
        if (!Array.isArray(parsed) || !parsed.every(x => x === "publication" || x === "decision" || x === "lab")) throw Error();
        this.state = Object.fromEntries(parsed.map(x => [x, "uncertain"]));
      }
    } catch { this.available = false; }
  }
  snapshot = (): Snapshot => this.state;
  subscribe = (fn: () => void) => { this.listeners.add(fn); return () => { this.listeners.delete(fn); }; };
  private update(next: Snapshot) {
    try {
      const kinds = Object.keys(next);
      if (kinds.length) this.storage.setItem(key, JSON.stringify(kinds));
      else this.storage.removeItem(key);
    } catch { this.available = false; }
    this.state = next;
    for (const fn of this.listeners) fn();
  }
  begin(kind: MutationKind): symbol {
    if (!this.available || this.state[kind]) throw Error("mutation_blocked");
    const token = Symbol(kind);
    this.tokens.set(kind, token);
    this.update({ ...this.state, [kind]: "pending" });
    if (!this.available) {
      this.tokens.delete(kind);
      this.update({ ...this.state, [kind]: "uncertain" });
      throw Error("mutation_storage_unavailable");
    }
    return token;
  }
  finish(kind: MutationKind, token: symbol, confirmed: boolean) {
    if (this.tokens.get(kind) !== token) return;
    this.tokens.delete(kind);
    if (!confirmed) { this.update({ ...this.state, [kind]: "uncertain" }); return; }
    const next = { ...this.state }; delete next[kind]; this.update(next);
  }
  sessionChanged() {
    const next = { ...this.state };
    for (const kind of ["publication", "decision", "lab"] as const)
      if (next[kind] === "pending") next[kind] = "uncertain";
    this.update(next);
  }
  reconcile(kind: MutationKind) {
    // A live request must finish or time out before manual acknowledgement.
    if (this.tokens.has(kind) || this.state[kind] !== "uncertain") return;
    const next = { ...this.state }; delete next[kind]; this.update(next);
  }
  canReconcile(kind: MutationKind) { return !this.tokens.has(kind) && this.state[kind] === "uncertain"; }
}
const unavailableStore: MarkerStore = {
  getItem() { throw Error(); }, setItem() { throw Error(); }, removeItem() { throw Error(); }
};
export const mutations = new MutationLifecycle(typeof window === "undefined" ? unavailableStore : window.sessionStorage);

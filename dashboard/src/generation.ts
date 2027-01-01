// A generation is invalidated before any authentication transition.
export type Ticket = { signal: AbortSignal; current: () => boolean };
export class Generation {
  private controller = new AbortController();
  capture(): Ticket {
    const signal = this.controller.signal;
    return { signal, current: () => !signal.aborted };
  }
  advance(): Ticket {
    this.controller.abort();
    this.controller = new AbortController();
    return this.capture();
  }
}
export function scopedFetch(ticket: Ticket, fetcher: typeof fetch = fetch): typeof fetch {
  return (input, init) => fetcher(input, { ...init,
    signal: init?.signal ? AbortSignal.any([ticket.signal, init.signal]) : ticket.signal });
}
export function pageHistory<T>(pages: readonly T[], page: T, max = 32): T[] {
  return [...pages, page].slice(-max);
}

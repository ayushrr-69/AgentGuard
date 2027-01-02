export const permissions = ["audit.global.read", "approvals.global.read", "budgets.global.read", "policy.read",
  "policy.publish", "approval.decide", "lab.run", "lab.review"] as const;
export type Permission = typeof permissions[number];
export type Access = Record<Permission, boolean>;
export type Session = { operator: string; permissions: Access };
export type Observation = { availability: string; observed_ms: number };
export type Audit = { sequence: number; correlation: string; kind: string; outcome: string; timestamp_ms: number };
export type AuditPage = Observation & { records: Audit[]; next: string | null };
export type Approval = { issuer: string; subject: string; request_id: string; expires_ms: number; state: string };
export type Approvals = Observation & { items: Approval[]; truncated: boolean };
export type Account = { scope: number; issuer: string; subject: string; document: string; limit: number; spent: number; reserved: number };
export type Budgets = Observation & { accounts: Account[]; truncated: boolean; reservations: Record<"pending" | "succeeded" | "no_effect" | "uncertain", number>; reservation_observed_ms: number };
export type Policy = Observation & { version: string; rules: number; allow: number; deny: number; require_approval: number; activated_ms: number };
export type Overview = { gateway: string; model: string; approvals?: Observation & { count_at_least: number; truncated: boolean }; budgets?: Observation & { pending_reservations: number }; policy?: Observation };
export type View = "overview" | "audit" | "approvals" | "budgets" | "policy";
export type Data = Overview | AuditPage | Approvals | Budgets | Policy;

export class ApiError extends Error {
  status: number;
  code: string;
  observation?: Observation;
  reason?: string;
  constructor(status: number, code: string, observation?: Observation, reason?: string) {
    super(code);
    this.status = status; this.code = code; this.observation = observation; this.reason = reason;
  }
}
const object = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const text = (v: unknown, max = 256): v is string => typeof v === "string" && v.length <= max;
const number = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
const bool = (v: unknown): v is boolean => typeof v === "boolean";
const observation = (v: unknown): v is Observation & Record<string, unknown> =>
  object(v) && typeof v.availability === "string" &&
  ["available", "unavailable", "forbidden", "invalid", "incompatible_schema"].includes(v.availability) &&
  number(v.observed_ms);
const list = (v: unknown, check: (x: Record<string, unknown>) => boolean): boolean =>
  Array.isArray(v) && v.length <= 128 && v.every(x => object(x) && check(x));
const bad = (): never => { throw new ApiError(0, "invalid_response"); };
const auditPairs: Record<string, readonly string[]> = {
  DECISION: ["ALLOWED", "DENIED", "APPROVAL_REQUIRED"], DISPATCH_INTENT: ["PENDING"],
  EXECUTION_RESULT: ["SUCCEEDED", "FAILED_NO_EFFECT", "UNCERTAIN"], APPROVAL_CLAIM: ["CLAIMED"],
  BUDGET_RESERVATION: ["RESERVED"], BUDGET_SETTLEMENT: ["CONFIRMED_SUCCESS", "CONFIRMED_NO_EFFECT", "RETAINED_UNCERTAIN"],
  POLICY_PUBLICATION: ["PUBLISHED"], APPROVAL_DECISION: ["APPROVED", "REJECTED"]
};
const auditPair = (kind: unknown, outcome: unknown): boolean =>
  typeof kind === "string" && Object.hasOwn(auditPairs, kind) &&
  typeof outcome === "string" && auditPairs[kind]?.includes(outcome) === true;

export function decodeSession(v: unknown): Session {
  if (!object(v) || !text(v.operator, 64) || !object(v.permissions)) return bad();
  const p = v.permissions;
  if (!permissions.slice(0, 4).every(k => bool(p[k])) ||
      !permissions.slice(4).every(k => p[k] === undefined || bool(p[k]))) return bad();
  return { operator: v.operator, permissions: Object.fromEntries(permissions.map(k => [k, p[k] ?? false])) as Access };
}
export function decodeCsrf(v: unknown): string {
  if (!object(v) || typeof v.csrf !== "string" || !/^[a-f0-9]{64}$/.test(v.csrf)) return bad();
  return v.csrf;
}
export function decodeData(view: View, v: unknown): Data {
  if (!object(v)) return bad();
  if (view === "overview") {
    if (!text(v.gateway, 40) || !text(v.model, 40)) return bad();
    if (v.approvals !== undefined && (!observation(v.approvals) || !object(v.approvals) ||
      (v.approvals.availability === "available" && (!number(v.approvals.count_at_least) || !bool(v.approvals.truncated))))) return bad();
    if (v.budgets !== undefined && (!observation(v.budgets) || !object(v.budgets) ||
      (v.budgets.availability === "available" && !number(v.budgets.pending_reservations)))) return bad();
    if (v.policy !== undefined && !observation(v.policy)) return bad();
  } else if (!observation(v) || v.availability !== "available") return bad();
  if (view === "audit" && (!list(v.records, x => number(x.sequence) && text(x.correlation, 32) &&
      /^[a-f0-9]{32}$/.test(x.correlation) && auditPair(x.kind, x.outcome) && number(x.timestamp_ms)) ||
      !(v.next === null || (text(v.next, 577) && /^[a-f0-9]+\.[a-f0-9]{64}$/.test(v.next))))) return bad();
  if (view === "approvals" && (!bool(v.truncated) || !list(v.items, x => text(x.issuer, 128) &&
      text(x.subject, 128) && text(x.request_id, 64) && number(x.expires_ms) && x.state === "persisted_pending"))) return bad();
  if (view === "budgets") {
    if (!bool(v.truncated) || !number(v.reservation_observed_ms) || !object(v.reservations) ||
      !["pending", "succeeded", "no_effect", "uncertain"].every(k => number((v.reservations as Record<string, unknown>)[k])) ||
      !list(v.accounts, x => (x.scope === 1 || x.scope === 2) && text(x.issuer, 128) && text(x.subject, 128) &&
        text(x.document, 128) && number(x.limit) && number(x.spent) && number(x.reserved) &&
        (x.spent as number) + (x.reserved as number) <= (x.limit as number))) return bad();
  }
  if (view === "policy" && (!text(v.version, 128) || !number(v.rules) || !number(v.allow) || !number(v.deny) ||
      !number(v.require_approval) || !number(v.activated_ms))) return bad();
  return v as unknown as Data;
}
export function correlationValid(value: string): boolean { return value === "" || /^[a-f0-9]{32}$/.test(value); }
export function auditPath(correlation: string, cursor: string | null): string {
  if (!correlationValid(correlation)) throw new ApiError(400, "invalid_query");
  const query = new URLSearchParams();
  if (correlation) query.set("correlation", correlation);
  if (cursor) query.set("cursor", cursor);
  return "/api/v1/audit" + (query.size ? "?" + query.toString().replace(/%2E/gi, ".") : "");
}
const MAX = 2 * 1024 * 1024;
export async function request(path: string, options: { method?: "GET" | "POST"; csrf?: string; body?: unknown; restore?: boolean; signal?: AbortSignal } = {},
                              fetcher: typeof fetch = fetch): Promise<unknown> {
  if (!path.startsWith("/api/v1/") || path.includes("//") || path.includes("#")) throw new ApiError(0, "invalid_request");
  const headers: Record<string, string> = { Accept: "application/json" };
  if (options.csrf) headers["X-CSRF-Token"] = options.csrf;
  if (options.restore) headers["X-AgentGuard-Request"] = "1";
  if (options.body !== undefined) headers["Content-Type"] = "application/json";
  const timeout = AbortSignal.timeout(15000);
  const signal = options.signal ? AbortSignal.any([options.signal, timeout]) : timeout;
  try {
    const response = await fetcher(path, { method: options.method ?? "GET", headers, credentials: "same-origin",
      cache: "no-store", redirect: "error", signal, body: options.body === undefined ? undefined : JSON.stringify(options.body) });
    if (!response.headers.get("content-type")?.toLowerCase().startsWith("application/json")) return bad();
    const length = response.headers.get("content-length");
    if (length && (!/^\d+$/.test(length) || Number(length) > MAX)) return bad();
    const reader = response.body?.getReader();
    if (!reader) return bad();
    const chunks: Uint8Array[] = [];
    let size = 0;
    for (;;) {
      const part = await reader.read();
      if (part.done) break;
      size += part.value.byteLength;
      if (size > MAX) { await reader.cancel(); return bad(); }
      chunks.push(part.value);
    }
    const bytes = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.length; }
    let data: unknown;
    try { data = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)); } catch { return bad(); }
    if (!response.ok) {
      const code = object(data) && text(data.error, 64) ? data.error : "request_failed";
      const obs = observation(data) ? data : undefined;
      const reason = object(data) && text(data.reason, 64) ? data.reason : undefined;
      throw new ApiError(response.status, code, obs, reason);
    }
    return data;
  } catch (error) {
    if (error instanceof ApiError) throw error;
    throw new ApiError(0, signal.aborted ? "request_cancelled" : "network_error");
  }
}
export function errorLabel(e: unknown): string {
  if (!(e instanceof ApiError)) return "An unexpected error occurred.";
  if (e.status === 429) return "Request limit reached. Wait a moment before trying again.";
  if (e.status === 403) return e.code === "csrf_failed" ? "Security check failed. Restore your session and try again." : "You do not have permission for this view.";
  if (e.status === 401) return e.code === "login_failed" ? "Operator ID or password was not accepted." : "Your session has expired or is no longer valid.";
  if (e.status === 503) return e.observation?.availability === "incompatible_schema" ?
    "This data source has an incompatible schema." : "This data source is unavailable.";
  if (e.status === 400) return "The request was not accepted.";
  if (e.code === "invalid_response") return "The service returned a malformed response.";
  if (e.code === "network_error" || e.code === "request_cancelled") return "The service could not be reached in time.";
  return "The service returned an unexpected response.";
}

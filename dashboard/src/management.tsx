import { useEffect, useRef, useState, useSyncExternalStore } from "react";
import { ApiError, errorLabel, request } from "./api.ts";
import { scopedFetch, type Ticket } from "./generation.ts";
import { Notice, stamp } from "./views.tsx";
import { mutations, type MutationKind } from "./mutation-lifecycle.ts";

type Obj = Record<string, unknown>;
const obj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const str = (v: unknown, n: number): v is string => typeof v === "string" && v.length <= n;
const num = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
const hex = (v: unknown): v is string => typeof v === "string" && /^[a-f0-9]{64}$/.test(v);
const invalid = (): never => { throw new ApiError(0, "invalid_response"); };
export type PolicyStatus = { published: string | null; digest: string | null; text: string | null;
  activation: string; active: string | null };
export function policyStatus(v: unknown): PolicyStatus {
  if (!obj(v) || !(v.published === null || str(v.published, 128)) ||
      !(v.digest === null || hex(v.digest)) || !(v.text === null || str(v.text, 65536)) ||
      typeof v.activation !== "string" || !["acknowledged", "pending", "suspended", "uncertain", "unavailable"].includes(v.activation) ||
      !(v.active === null || str(v.active, 128)) ||
      (v.activation !== "acknowledged" && v.active !== null) ||
      (v.activation === "acknowledged" && (!v.active || v.active !== v.published)) ||
      ((v.published === null) !== (v.digest === null)) || ((v.published === null) !== (v.text === null))) return invalid();
  return v as PolicyStatus;
}
export function validation(v: unknown) {
  if (!obj(v) || !str(v.version,128) || !hex(v.digest) || !num(v.added) || !num(v.removed) ||
      !num(v.changed) || !(v.head === null || str(v.head,128))) return invalid();
  return { version: v.version, digest: v.digest, added: v.added, removed: v.removed, changed: v.changed, head: v.head };
}
type ReviewItem = { reference: string; request_id: string; issuer: string; subject: string; expires_ms: number };
export function reviewList(v: unknown): ReviewItem[] {
  if (!obj(v) || !Array.isArray(v.items) || v.items.length > 128) return invalid();
  return v.items.map((x: unknown) => {
    if (!obj(x) || !str(x.reference,577) || !/^[a-f0-9]+\.[a-f0-9]{64}$/.test(x.reference) ||
      !str(x.request_id,64) || !str(x.issuer,128) || !str(x.subject,128) || !num(x.expires_ms)) return invalid();
    return x as ReviewItem;
  });
}
export type Review = { handle: string; approve: boolean; request_id: string; issuer: string; subject: string;
  tool: string; action: string; resources: {type: string; id: string}[]; arguments: {name: string; value: string}[];
  policy_version: string; policy_digest: string; action_digest: string; expires_ms: number; handle_expires_ms: number };
export function reviewData(v: unknown): Review {
  if (!obj(v) || !hex(v.handle) || typeof v.approve !== "boolean" || !str(v.request_id,64) ||
      !str(v.issuer,128) || !str(v.subject,128) || typeof v.tool !== "string" || !["document.read","document.write"].includes(v.tool) ||
      v.action !== (v.tool === "document.read" ? "read" : "write") || !str(v.policy_version,128) || !hex(v.policy_digest) || !hex(v.action_digest) ||
      !num(v.expires_ms) || !num(v.handle_expires_ms) || v.handle_expires_ms > v.expires_ms ||
      !Array.isArray(v.resources) || v.resources.length > 8 ||
      !v.resources.every((x: unknown) => obj(x) && str(x.type,64) && str(x.id,128)) ||
      !Array.isArray(v.arguments) || v.arguments.length > 2 ||
      !v.arguments.every((x: unknown) => obj(x) && str(x.name,64) && str(x.value,4096))) return invalid();
  return v as Review;
}
export function publicationResult(value: unknown, expected: ReturnType<typeof validation>): PolicyStatus {
  const s = policyStatus(value);
  if (s.published !== expected.version || s.digest !== expected.digest ||
      s.activation !== "suspended" || s.active !== null) return invalid();
  return s;
}
function useMutationState() {
  return useSyncExternalStore(mutations.subscribe, mutations.snapshot);
}
async function mutate<T>(kind: MutationKind, operation: () => Promise<T>): Promise<T> {
  const token = mutations.begin(kind);
  try {
    const result = await operation();
    mutations.finish(kind, token, true);
    return result;
  } catch (e) {
    // Only a parsed, explicit client-error response establishes rejection.
    const rejections: Record<number, readonly string[]> = {
      400: ["invalid_request","invalid_policy"], 401: ["session_expired","unauthenticated"],
      403: ["forbidden","csrf_failed"], 409: ["policy_conflict","approval_expired","approval_conflict","review_unavailable"],
      429: ["operation_busy","rate_limited","capacity"]
    };
    const rejected = e instanceof ApiError && rejections[e.status]?.includes(e.code) === true;
    mutations.finish(kind, token, rejected);
    throw e;
  }
}
export function UnresolvedMutations() {
  const state = useMutationState();
  const [ack, setAck] = useState<MutationKind | null>(null);
  return <>{(["publication","decision","lab"] as const).filter(k => state[k]).map(k =>
    <div className="banner" role="status" key={k}>
      <p>{k === "publication" ? "Publication" : k === "decision" ? "Decision" : "Lab operation"} outcome {state[k] === "pending" ? "pending" : "uncertain"}.
        {" "}Do not resubmit. Inspect the durable audit and reconcile with the trusted host before retrying.</p>
      {mutations.canReconcile(k) && (ack === k ?
        <><p>Confirm only after the trusted host has reconciled the durable outcome.</p>
          <button className="secondary" onClick={() => { mutations.reconcile(k); setAck(null); }}>Acknowledge reconciliation</button>
          <button className="secondary" onClick={() => setAck(null)}>Cancel</button></> :
        <button className="secondary" onClick={() => setAck(k)}>I have reconciled this outcome</button>)}
    </div>)}</>;
}
function Confirm({ title, children, confirm, close }: {
  title: string; children: string; confirm: () => void; close: () => void
}) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => { const d = ref.current; d?.showModal(); return () => { if (d?.open) d.close(); }; }, []);
  return <dialog ref={ref} onCancel={close} aria-labelledby="confirm-title">
    <h2 id="confirm-title">{title}</h2><p>{children}</p>
    <div className="manage-actions"><button className="secondary" autoFocus onClick={close}>Cancel</button>
      <button className="primary" onClick={confirm}>Confirm</button></div>
  </dialog>;
}
const base = "/api/v1/manage/";
function useClient(ticket: Ticket, csrf: string, invalidate: (e: unknown) => void) {
  const controller = useRef(new AbortController());
  const busy = useRef(false);
  const [working, setWorking] = useState(false);
  useEffect(() => {
    const c = new AbortController(); controller.current = c;
    return () => c.abort();
  }, []);
  const run = async (path: string, body?: unknown) => {
    if (busy.current) throw new ApiError(0,"operation_busy");
    busy.current = true; setWorking(true);
    try {
      return await request(base + path, { method: body === undefined ? "GET" : "POST", body,
        csrf: body === undefined ? undefined : csrf, signal: controller.current.signal }, scopedFetch(ticket));
    } catch (e) {
      if (e instanceof ApiError && e.status === 401 && ticket.current()) invalidate(e);
      throw e;
    } finally { busy.current = false; if (ticket.current() && !controller.current.signal.aborted) setWorking(false); }
  };
  return { run, working, alive: () => ticket.current() && !controller.current.signal.aborted };
}
const uncertain = (e: unknown) => !(e instanceof ApiError) || e.status === 0 || e.status >= 500;
function message(e: unknown) {
  if (e instanceof ApiError && e.status === 409) return "Conflict or expired binding. Refresh and inspect again.";
  if (e instanceof ApiError && e.code === "invalid_policy") {
    const reasons = ["too_large","too_deep","string_too_long","invalid_json","duplicate_key","invalid_schema",
      "unsupported_version","invalid_identifier","unknown_tool","invalid_action","invalid_resource",
      "duplicate_rule_id","too_many_rules","array_too_long","too_many_members"];
    return "Policy validation failed" + (e.reason && reasons.includes(e.reason) ? ": " + e.reason.replaceAll("_"," ") : "") + ".";
  }
  return errorLabel(e);
}
type Props = { ticket: Ticket; csrf: string; invalidate: (e: unknown) => void };
export function PolicyManager(props: Props) {
  const { run, working, alive } = useClient(props.ticket, props.csrf, props.invalidate);
  const [status, setStatus] = useState<PolicyStatus | null>(null);
  const [draft, setDraft] = useState("");
  const draftRef = useRef("");
  const [checked, setChecked] = useState<ReturnType<typeof validation> | null>(null);
  const [confirm, setConfirm] = useState(false);
  const [notice, setNotice] = useState("");
  const blocked = !!useMutationState().publication;
  const initialized = useRef(false);
  const refresh = async () => {
    try {
      const s = policyStatus(await run("policy"));
      if (!alive()) return;
      setStatus(s); setChecked(null);
      if (!initialized.current) {
        initialized.current = true;
        if (s.text !== null) { draftRef.current = s.text; setDraft(s.text); }
      }
      setNotice("Status refreshed. Your edits were preserved.");
    } catch (e) { if (alive()) setNotice(message(e)); }
  };
  useEffect(() => { void refresh(); }, []);
  const validate = async () => {
    const text = draftRef.current;
    try {
      const v = validation(await run("policy/validate",{ text }));
      if (alive() && draftRef.current === text) { setChecked(v); setNotice("Validation completed."); }
    } catch (e) { if (alive()) { setChecked(null); setNotice(message(e)); } }
  };
  const publish = async () => {
    setConfirm(false);
    if (!checked || blocked || working) return;
    const v = checked; setChecked(null);
    try {
      const s = await mutate("publication", async () => publicationResult(await request(base + "policy/publish",
        { method: "POST", csrf: props.csrf, body: { text: draftRef.current, digest: v.digest, expected: v.head ?? "", confirm: true } }), v));
      if (alive()) { setStatus(s); setNotice("Publication confirmed. Activation requires a separate trusted acknowledgement."); }
    } catch (e) {
      if (alive()) {
        if (uncertain(e)) { setNotice(mutations.snapshot().publication ? "" : "Publication was not submitted. Browser session storage is required."); }
        else setNotice(message(e));
      }
    }
  };
  return <div className="manage-panel">
    <h2>Policy management</h2>
    {status && <p>Published: {status.published ?? "Unknown"} · Activation: {status.activation} ·
      Acknowledged active: {status.active ?? "Unavailable"}</p>}
    <button className="secondary" disabled={working} onClick={() => void refresh()}>Refresh policy status</button>
    <label htmlFor="policy-editor">Proposed policy JSON</label>
    <textarea id="policy-editor" value={draft} maxLength={65536} disabled={working || confirm} spellCheck={false} onChange={e => {
      draftRef.current = e.target.value; setDraft(e.target.value); setChecked(null);
    }}/>
    <div className="manage-actions"><button className="secondary" disabled={working || !draft} onClick={() => void validate()}>Validate policy</button>
      <button className="primary" disabled={working || blocked || !checked || checked.head === null}
        onClick={() => setConfirm(true)}>Publish policy</button></div>
    {checked && <p className="mono">Digest {checked.digest} · Head {checked.head} · Added {checked.added} · Removed {checked.removed} · Changed {checked.changed}</p>}
    {notice && <Notice title={notice}/>}
    {confirm && <Confirm title="Confirm policy publication" close={() => setConfirm(false)}
      confirm={() => void publish()}>Publish the validated digest against the displayed head? Admission will be suspended.</Confirm>}
  </div>;
}
export function ReviewManager(props: Props) {
  const { run, working, alive } = useClient(props.ticket, props.csrf, props.invalidate);
  const [items, setItems] = useState<ReviewItem[]>([]);
  const [review, setReview] = useState<Review | null>(null);
  const [confirm, setConfirm] = useState(false);
  const [notice, setNotice] = useState("");
  const blocked = !!useMutationState().decision;
  const refresh = async () => {
    setReview(null);
    try { const list = reviewList(await run("reviews")); if (alive()) setItems(list); }
    catch (e) { if (alive()) { setItems([]); setNotice(message(e)); } }
  };
  useEffect(() => { void refresh(); }, []);
  const inspect = async (item: ReviewItem, approve: boolean) => {
    setReview(null);
    try {
      const r = reviewData(await run("reviews/inspect",{ reference: item.reference, approve }));
      if (r.approve !== approve || r.request_id !== item.request_id || r.issuer !== item.issuer || r.subject !== item.subject) return invalid();
      if (alive()) { setReview(r); setNotice(""); }
    } catch (e) { if (alive()) setNotice(message(e)); }
  };
  const decide = async () => {
    setConfirm(false);
    if (!review || blocked || working) return;
    const r = review; setReview(null);
    try {
      await mutate("decision", async () => {
        const result = await request(base + "reviews/decision", { method: "POST", csrf: props.csrf,
          body: { handle: r.handle, approve: r.approve, confirm: true } });
        if (!obj(result) || result.state !== (r.approve ? "approved" : "rejected")) return invalid();
      });
      if (alive()) { setNotice("Decision confirmed. No tool was executed."); setItems(xs => xs.filter(x => x.request_id !== r.request_id)); }
    } catch (e) {
      if (alive()) {
        if (uncertain(e)) { setNotice(mutations.snapshot().decision ? "" : "Decision was not submitted. Browser session storage is required."); }
        else setNotice(message(e));
      }
    }
  };
  return <div className="manage-panel"><h2>Human approval review</h2>
    <p>Approval records a decision only. It never executes a tool.</p>
    <button className="secondary" disabled={working} onClick={() => void refresh()}>Refresh review list</button>
    {!items.length && <Notice title="No eligible synthetic reviews available"/>}
    {items.map(item => <article key={item.request_id} className="review-card">
      <strong>{item.request_id}</strong><p>{item.issuer} / {item.subject} · Expires {stamp(item.expires_ms)}</p>
      <div className="manage-actions">{[true,false].map(a => <button key={String(a)} className="secondary"
        disabled={working || blocked} onClick={() => void inspect(item,a)}>Inspect for {a ? "approval" : "rejection"}</button>)}</div>
    </article>)}
    {review && <article className="review-card"><h3>Verified action</h3>
      <p>{review.issuer} / {review.subject} · Request {review.request_id}</p>
      <p>{review.tool} / {review.action} · Policy {review.policy_version}</p>
      <p className="mono">Policy digest {review.policy_digest}<br/>Action digest {review.action_digest}</p>
      {review.resources.map((r,i) => <p key={i}>Resource {r.type} / {r.id}</p>)}
      {review.arguments.map((a,i) => <p key={i} className="mono">{a.name} = {a.value}</p>)}
      <p>Approval expires {stamp(review.expires_ms)} · Handle expires {stamp(review.handle_expires_ms)}</p>
      <button className="primary" disabled={working || blocked || Date.now() >= review.handle_expires_ms}
        onClick={() => setConfirm(true)}>Confirm {review.approve ? "approval" : "rejection"}</button>
    </article>}
    {notice && <Notice title={notice}/>}
    {confirm && review && <Confirm title={review.approve ? "Confirm approval" : "Confirm rejection"} close={() => setConfirm(false)}
      confirm={() => void decide()}>Record this exact decision? No tool will be executed.</Confirm>}
  </div>;
}

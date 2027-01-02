import { useRef, useState } from "react";
import { ApiError, errorLabel, request } from "./api.ts";
import { scopedFetch, type Ticket } from "./generation.ts";
import { mutations } from "./mutation-lifecycle.ts";
import { Notice } from "./views.tsx";

type Obj = Record<string, unknown>;
const object = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const text = (v: unknown, n: number): v is string => typeof v === "string" && v.length <= n;
const bad = (): never => { throw new ApiError(0, "invalid_response"); };
export function labCatalog(v: unknown) {
  if (!object(v) || typeof v.stopped !== "boolean" || !Array.isArray(v.scenarios) || v.scenarios.length > 20 ||
      !Array.isArray(v.approved) || v.approved.length > 64 ||
      !v.approved.every(x => text(x,64) && /^[a-f0-9]{64}$/.test(x))) return bad();
  const scenarios = v.scenarios.map((x: unknown) => {
    if (!object(x) || !text(x.id,32) || !text(x.task,4096)) return bad();
    return { id: x.id, task: x.task };
  });
  return { scenarios, approved: v.approved as string[], stopped: v.stopped };
}
export function labEvidence(v: unknown): Obj {
  if (!object(v) || !text(v.outcome,64) || !text(v.model_state,32) ||
      v.model_mode !== "deterministic_mock" || typeof v.executor_calls !== "number" ||
      !Number.isInteger(v.executor_calls) || v.executor_calls < 0 || v.executor_calls > 1 ||
      typeof v.effects_verified !== "boolean" || !Array.isArray(v.audit) || v.audit.length > 128 ||
      !object(v.document_hashes) || !Object.values(v.document_hashes).every(x => text(x,64) && /^[a-f0-9]{64}$/.test(x)) ||
      !object(v.budget_before) || !object(v.budget_after) ||
      !["limit","spent","reserved"].every(k => typeof (v.budget_before as Obj)[k] === "number" &&
        typeof (v.budget_after as Obj)[k] === "number")) return bad();
  return v;
}
function visibleEvidence(value: Obj): Obj {
  const { review_reference: _reference, ...rest } = value;
  return rest;
}
export function SecurityLab({ ticket, csrf, reviewer, runner, invalidate }: {
  ticket: Ticket; csrf: string; reviewer: boolean; runner: boolean; invalidate: (e: unknown) => void
}) {
  const [catalog, setCatalog] = useState<ReturnType<typeof labCatalog> | null>(null);
  const [refs, setRefs] = useState<string[]>([]);
  const [task, setTask] = useState("");
  const [evidence, setEvidence] = useState<Obj | null>(null);
  const [review, setReview] = useState<Obj | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const running = useRef(false);
  const fetcher = scopedFetch(ticket);
  const load = async () => {
    if (runner) setCatalog(labCatalog(await request("/api/v1/lab/scenarios", {}, fetcher)));
    if (reviewer) {
      const v = await request("/api/v1/lab/reviews", {}, fetcher);
      if (!object(v) || !Array.isArray(v.references) || v.references.length > 64 ||
          !v.references.every(x => text(x,64) && /^[a-f0-9]{64}$/.test(x))) return bad();
      setRefs(v.references as string[]);
    }
  };
  const perform = async (fn: () => Promise<void>) => {
    if (running.current) return;
    running.current = true; setBusy(true); setError("");
    try { await fn(); }
    catch (e) {
      if (e instanceof ApiError && e.status === 401) invalidate(e);
      else setError(errorLabel(e));
    } finally { running.current = false; setBusy(false); }
  };
  const change = async (path: string, body: unknown, decode: (v: unknown) => void) => {
    const token = mutations.begin("lab");
    try {
      const result = await request("/api/v1/lab/" + path, { method: "POST", csrf, body }, fetcher);
      decode(result);
      if (object(result) && ["execution_uncertain","outcome_unknown"].includes(String(result.outcome)))
        mutations.finish("lab", token, false);
      else mutations.finish("lab", token, true);
    } catch (e) {
      const rejected = e instanceof ApiError && [400,401,403,409,429].includes(e.status);
      mutations.finish("lab", token, rejected);
      throw e;
    }
  };
  return <div className="lab-console">
    <Notice title="Deterministic mock model">Tasks use a fixed synthetic response catalog. No live model is contacted.</Notice>
    <button className="secondary" disabled={busy} onClick={() => void perform(load)}>Load / refresh lab</button>
    {error && <Notice tone="error" title="Lab request unavailable">{error}</Notice>}
    {runner && catalog && <>
      {catalog.stopped && <Notice tone="error" title="Lab stopped">Inspect the durable evidence and restart the isolated fixture.</Notice>}
      <label htmlFor="lab-scenario">Synthetic scenario</label>
      <select id="lab-scenario" value="" disabled={busy} onChange={e => {
        const s = catalog.scenarios.find(x => x.id === e.target.value); if (s) setTask(s.task);
      }}><option value="">Choose a scenario</option>{catalog.scenarios.map(s =>
        <option key={s.id} value={s.id}>{s.id}</option>)}</select>
      <label htmlFor="lab-task">Synthetic task</label>
      <textarea id="lab-task" maxLength={4096} value={task} onChange={e => setTask(e.target.value)}/>
      <button className="primary" disabled={busy || catalog.stopped || !task} onClick={() => void perform(async () => {
        await change("run", { task }, v => setEvidence(visibleEvidence(labEvidence(v)))); await load();
      })}>Run task</button>
      {catalog.approved.map(id => <button key={id} className="secondary" disabled={busy || catalog.stopped}
        onClick={() => void perform(async () => {
          await change("resume", { reference: id, confirm: true }, v => setEvidence(visibleEvidence(labEvidence(v)))); await load();
        })}>Submit exact approved action</button>)}
    </>}
    {reviewer && refs.map(id => <div key={id} className="manage-actions">
      {([true,false] as const).map(approve => <button key={String(approve)} className="secondary" disabled={busy}
        onClick={() => void perform(async () => {
          await change("reviews/inspect", { reference: id, approve }, v => {
            if (!object(v) || !text(v.handle,64) || !/^[a-f0-9]{64}$/.test(v.handle) || v.approve !== approve) return bad();
            setReview(v);
          });
        })}>{approve ? "Inspect for approval" : "Inspect for rejection"}</button>)}
    </div>)}
    {review && <article className="metric"><h2>Exact bound action</h2>
      <pre>{JSON.stringify({ tool: review.tool, arguments: review.arguments, policy: review.policy_version,
        digest: review.policy_digest, action_digest: review.action_digest, expires_ms: review.expires_ms }, null, 2)}</pre>
      <button className="primary" disabled={busy} onClick={() => void perform(async () => {
        await change("reviews/decision", { handle: review.handle, approve: review.approve, confirm: true }, v => {
          if (!object(v) || v.executed !== false || !["approved","rejected"].includes(String(v.state))) return bad();
        }); setReview(null); await load();
      })}>Confirm {review.approve ? "approval" : "rejection"}</button>
      <button className="secondary" onClick={() => setReview(null)}>Cancel</button>
    </article>}
    {evidence && <article className="metric lab-evidence" aria-label="Observed lab evidence">
      <h2>Observed outcome · {String(evidence.outcome)}</h2>
      <p>Task · {String(evidence.task || "Unrecognized synthetic task")}</p>
      <ol className="lab-timeline">
        <li><strong>Model and validation</strong><p>{String(evidence.model_state)} · {String(evidence.outcome)}</p>
          <pre>{JSON.stringify(evidence.proposal, null, 2)}</pre></li>
        <li><strong>Gateway policy</strong><pre>{JSON.stringify(evidence.policy, null, 2)}</pre>
          <p>Version · {String(evidence.policy_version)}</p>
          <details><summary>Policy digest and agent identity</summary>
            <pre>{JSON.stringify({ digest: evidence.policy_digest, principal: evidence.principal }, null, 2)}</pre>
          </details></li>
        <li><strong>Executor</strong><p>{String(evidence.executor_calls)} call(s) · Effects {evidence.effects_verified ? "verified" : "unverified"}</p></li>
        <li><strong>Budget observations</strong><pre>{JSON.stringify({ before: evidence.budget_before,
          after: evidence.budget_after }, null, 2)}</pre></li>
        <li><strong>Durable audit</strong><pre>{JSON.stringify(evidence.audit, null, 2)}</pre></li>
      </ol>
      <details><summary>Safe synthetic document hashes</summary><pre>{JSON.stringify(evidence.document_hashes, null, 2)}</pre></details>
      {typeof evidence.read_content === "string" && <details><summary>Authorized synthetic read content</summary>
        <pre>{evidence.read_content}</pre></details>}
    </article>}
  </div>;
}

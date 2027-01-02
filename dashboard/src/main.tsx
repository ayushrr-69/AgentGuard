import { createRoot } from "react-dom/client";
import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { ApiError, auditPath, correlationValid, decodeData, errorLabel, request,
  type AuditPage, type Data, type Session, type View } from "./api.ts";
import { DataView, Icon, Mark, Notice, Observed, sections, useObservationClock } from "./views.tsx";
import { logoutFailure, restorationFailure } from "./auth-state.ts";
import { loginOperator, logoutOperator, restoreOperator, rotateOperator } from "./auth.ts";
import { AuthNotifications, Generation, scopedFetch, pageHistory, type Ticket } from "./generation.ts";
import { PolicyManager, ReviewManager, UnresolvedMutations } from "./management.tsx";
import { mutations } from "./mutation-lifecycle.ts";
import { SecurityLab } from "./lab.tsx";
import "./style.css";

type Phase = "checking" | "signedout" | "limited" | "error" | "active" | "logout_unconfirmed";
type Load = { kind: "loading" } | { kind: "ready"; data: Data } | { kind: "error"; error: unknown };
const labels: Record<View, string> = {
  overview: "A current view of authorized sources", audit: "Browse the durable audit ledger",
  approvals: "Inspect persisted pending records", budgets: "Inspect recorded accounts and reservations",
  policy: "Inspect the acknowledged runtime snapshot",
};

function Workspace({ session, invalidate, ticket, csrf }: { session: Session; invalidate: (e: unknown) => void; ticket: Ticket; csrf: string }) {
  useObservationClock();
  const [view, setView] = useState<View>("overview");
  const [manage, setManage] = useState<"policy" | "reviews" | "lab" | null>(null);
  const manageLabel = manage === "policy" ? "Manage policy" : manage === "reviews" ? "Review decisions" :
    manage === "lab" ? "Security Lab" : "";
  const [load, setLoad] = useState<Load>({ kind: "loading" });
  const [refresh, setRefresh] = useState(0);
  const [filter, setFilter] = useState("");
  const [draft, setDraft] = useState("");
  const [filterError, setFilterError] = useState("");
  const [cursor, setCursor] = useState<string | null>(null);
  const pages = useRef<AuditPage[]>([]);
  const inFlight = useRef<AbortController | null>(null);
  const cancelView = () => { inFlight.current?.abort(); };
  const [index, setIndex] = useState(0);
  const [offset, setOffset] = useState(0);
  const resetPages = () => { pages.current = []; setIndex(0); setOffset(0); setCursor(null); };
  const path = view === "audit" ? auditPath(filter, cursor) : "/api/v1/" + view;
  useEffect(() => {
    const controller = new AbortController();
    inFlight.current = controller;
    setLoad({ kind: "loading" });
    request(path, { signal: controller.signal }, scopedFetch(ticket)).then(raw => {
      if (controller.signal.aborted || !ticket.current()) return;
      const data = decodeData(view, raw);
      if (view === "audit") {
        if (!cursor) { pages.current = [data as AuditPage]; setIndex(0); setOffset(0); }
        else {
          const oldLength = pages.current.length;
          pages.current = pageHistory(pages.current, data as AuditPage);
          if (oldLength === 32) setOffset(x => x + 1);
          setIndex(pages.current.length - 1);
        }
      }
      setLoad({ kind: "ready", data });
    }).catch(error => {
      if (controller.signal.aborted || !ticket.current()) return;
      if (error instanceof ApiError && error.status === 401) invalidate(error);
      else setLoad({ kind: "error", error });
    });
    return () => controller.abort();
  }, [path, view, refresh, invalidate, ticket, cursor]);
  const navigate = (next: View) => {
    if (next === view && !manage) return;
    setManage(null); setRefresh(x => x + 1);
    cancelView();
    setLoad({ kind: "loading" });
    resetPages(); setFilter(""); setDraft(""); setFilterError(""); setView(next);
  };
  const apply = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!correlationValid(draft)) { setFilterError("Use exactly 32 lowercase hexadecimal characters."); return; }
    cancelView();
    setLoad({ kind: "loading" }); setFilterError(""); resetPages(); setFilter(draft); setRefresh(x => x + 1);
  };
  const visible = sections.filter(s => !s.permission || session.permissions[s.permission]);
  const current = sections.find(s => s.id === view)!;
  const next = load.kind === "ready" && view === "audit" ? (load.data as AuditPage).next : null;
  return <div className="workspace">
    <aside className="sidebar">
      <div className="brand"><Mark/><div><strong>AgentGuard</strong><span>Management console</span></div></div>
      <div className="nav-label">Workspace</div>
      <nav aria-label="Management views">{visible.map(s => <button key={s.id} className={!manage && s.id === view ? "nav-item selected" : "nav-item"}
        aria-current={!manage && s.id === view ? "page" : undefined} onClick={() => navigate(s.id)}><Icon name={s.id}/>{s.label}</button>)}
        {session.permissions["policy.publish"] && <button className={manage === "policy" ? "nav-item selected" : "nav-item"}
          aria-current={manage === "policy" ? "page" : undefined} onClick={() => setManage("policy")}>Manage policy</button>}
        {session.permissions["approval.decide"] && session.permissions["approvals.global.read"] && !session.permissions["lab.review"] &&
          <button className={manage === "reviews" ? "nav-item selected" : "nav-item"}
            aria-current={manage === "reviews" ? "page" : undefined} onClick={() => setManage("reviews")}>Review decisions</button>}
        {(session.permissions["lab.run"] || session.permissions["lab.review"]) &&
          <button className={manage === "lab" ? "nav-item selected" : "nav-item"}
            aria-current={manage === "lab" ? "page" : undefined} onClick={() => { cancelView(); setManage("lab"); }}>Security Lab</button>}
      </nav>
      <div className="sidebar-note"><span className="note-line"/>Synthetic local environment</div>
    </aside>
    <main className="main">
      <header className="page-head"><div><div className="eyebrow">Management / {manageLabel || current.label}</div>
        <h1>{manageLabel || current.label}</h1>
        <p>{manage ? "Synthetic management operations" : labels[view]}</p></div>
        {!manage && <button className="secondary" onClick={() => {
          cancelView();
          setLoad({ kind: "loading" }); if (view === "audit") resetPages(); setRefresh(x => x + 1);
        }} disabled={load.kind === "loading"}>Refresh view</button>}</header>
      {!manage && view === "audit" && <form className="filter-bar" onSubmit={apply}>
        <label htmlFor="correlation">Correlation ID <span className="muted">optional</span></label>
        <div className="filter-row"><input id="correlation" value={draft} onChange={e => setDraft(e.target.value)}
          maxLength={32} placeholder="32 lowercase hex characters" aria-describedby={filterError ? "filter-error" : undefined}/>
          <button className="primary" type="submit">Apply filter</button>
          <button className="secondary" type="button" onClick={() => {
            cancelView();
            setLoad({ kind: "loading" }); setDraft(""); setFilter(""); resetPages(); setFilterError(""); setRefresh(x => x + 1);
          }}>Clear</button></div>
        {filterError && <p id="filter-error" role="alert">{filterError}</p>}
      </form>}
      <section className="content" aria-label={manageLabel || current.label} aria-busy={!manage && load.kind === "loading"}>
        {manage === "policy" && <PolicyManager ticket={ticket} csrf={csrf} invalidate={invalidate}/>}
        {manage === "reviews" && <ReviewManager ticket={ticket} csrf={csrf} invalidate={invalidate}/>}
        {manage === "lab" && <SecurityLab ticket={ticket} csrf={csrf} invalidate={invalidate}
          runner={session.permissions["lab.run"]} reviewer={session.permissions["lab.review"]}/>}
        {!manage && load.kind === "loading" && <Notice title="Loading observation">Contacting the management service.</Notice>}
        {!manage && load.kind === "error" && <Notice tone="error" title={errorLabel(load.error)}>
          Use Refresh view to try again when ready.
          {load.error instanceof ApiError && load.error.observation &&
            <><p>Source state · {load.error.observation.availability}</p><Observed value={load.error.observation}/></>}
        </Notice>}
        {!manage && load.kind === "ready" && <DataView view={view} data={load.data}/>}
      </section>
      {!manage && view === "audit" && <div className="pagination" aria-label="Audit pagination">
        <p className="observed">Pages share one snapshot. Refresh starts a new snapshot. Up to 32 pages are retained.</p>
        <button className="secondary" disabled={index === 0 || load.kind === "loading"} onClick={() => {
          const previous = pages.current[index - 1];
          if (previous) { setIndex(index - 1); setLoad({ kind: "ready", data: previous }); }
        }}>Previous</button>
        <span>Page {offset + index + 1}</span>
        <button className="secondary" disabled={!next || load.kind === "loading"} onClick={() => {
          const cached = pages.current[index + 1];
          if (cached) { setIndex(index + 1); setLoad({ kind: "ready", data: cached }); }
          else if (next) { setLoad({ kind: "loading" }); setCursor(next); }
        }}>Next</button>
      </div>}
    </main>
  </div>;
}

function App() {
  const [phase, setPhase] = useState<Phase>("checking");
  const [session, setSession] = useState<Session | null>(null);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const generation = useRef(new Generation());
  const [ticket, setTicket] = useState(() => generation.current.capture());
  const [epoch, setEpoch] = useState(0);
  const csrf = useRef("");
  const channel = useRef<BroadcastChannel | null>(null);
  const busyRef = useRef(false);
  const needsConfirmation = useRef(false);
  const notifications = useRef(new AuthNotifications());
  const begin = useCallback(() => {
    mutations.sessionChanged();
    const next = generation.current.advance();
    setTicket(next); setSession(null); setEpoch(x => x + 1);
    busyRef.current = true; setBusy(true);
    return next;
  }, []);
  const finish = useCallback((t: Ticket) => {
    if (t.current()) { busyRef.current = false; setBusy(false); }
  }, []);
  const announce = useCallback(() => { channel.current?.postMessage("session-changed"); }, []);
  const invalidate = useCallback((e: unknown) => {
    const t = begin(); csrf.current = ""; setPhase("signedout"); setMessage(errorLabel(e)); finish(t);
  }, [begin, finish]);
  const activate = useCallback((result: { csrf: string; session: Session }) => {
    needsConfirmation.current = false;
    csrf.current = result.csrf; setSession(result.session); setPhase("active"); setMessage("");
  }, []);
  const restore = useCallback(async () => {
    needsConfirmation.current = false;
    const t = begin(); csrf.current = ""; setPhase("checking"); setMessage("");
    try {
      const result = await restoreOperator(scopedFetch(t));
      if (t.current()) activate(result);
    } catch (e) {
      if (!t.current()) return;
      const failure = restorationFailure(e);
      if (failure === "signedout") {
        setPhase("signedout"); setMessage(e instanceof ApiError && e.code === "session_expired" ? errorLabel(e) : "");
      } else {
        setPhase(failure);
        setMessage(errorLabel(e));
      }
    } finally { finish(t); }
  }, [activate, begin, finish]);
  useEffect(() => {
    void restore();
    const bc = typeof BroadcastChannel === "undefined" ? null : new BroadcastChannel("agentguard-session");
    channel.current = bc;
    const notify = () => {
      if (!needsConfirmation.current && notifications.current.notify()) void restore();
    };
    if (bc) bc.onmessage = event => { if (event.data === "session-changed") notify(); };
    const visible = () => {
      if (document.visibilityState === "visible") notify();
    };
    document.addEventListener("visibilitychange", visible);
    return () => {
      bc?.close(); channel.current = null;
      document.removeEventListener("visibilitychange", visible);
      generation.current.advance();
    };
  }, [restore]);
  const login = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (busyRef.current) return;
    const form = event.currentTarget;
    const values = new FormData(form);
    const id = String(values.get("operator") ?? "");
    const password = String(values.get("password") ?? "");
    form.reset(); notifications.current.begin(); const t = begin(); setPhase("checking"); setMessage("");
    try {
      const result = await loginOperator(id, password, scopedFetch(t));
      if (t.current()) activate(result);
    } catch (e) {
      if (!t.current()) return;
      const rejected = e instanceof ApiError && e.status === 401 && e.code === "login_failed";
      if (!rejected) needsConfirmation.current = true;
      setPhase(rejected ? "signedout" :
        e instanceof ApiError && e.status === 429 ? "limited" : "error");
      setMessage((rejected ? "" : "Sign-in was not confirmed. Restore the session to continue. ") + errorLabel(e));
    } finally {
      finish(t); announce();
      if (notifications.current.end(t.current() && !needsConfirmation.current)) void restore();
    }
  };
  const logout = async () => {
    if (busyRef.current) return;
    const token = csrf.current; notifications.current.begin(); const t = begin(); setPhase("checking"); setMessage("");
    try {
      await logoutOperator(token, scopedFetch(t));
      if (!t.current()) return;
      needsConfirmation.current = false; csrf.current = ""; setPhase("signedout"); setMessage("Signed out.");
    } catch (e) {
      if (!t.current()) return;
      if (logoutFailure(e) === "signedout") {
        needsConfirmation.current = false; csrf.current = ""; setPhase("signedout"); setMessage("The session is no longer valid.");
      } else {
        needsConfirmation.current = true;
        setPhase("logout_unconfirmed");
        setMessage("Logout was not confirmed. The server session may still be active. " + errorLabel(e));
      }
    } finally { finish(t); announce(); notifications.current.end(false); }
  };
  const rotate = async () => {
    if (busyRef.current) return;
    const token = csrf.current; notifications.current.begin(); const t = begin(); setPhase("checking"); setMessage("");
    try {
      await rotateOperator(token, scopedFetch(t));
      const result = await restoreOperator(scopedFetch(t));
      if (!t.current()) return;
      activate(result); setMessage("Session rotated.");
    } catch (e) {
      if (!t.current()) return;
      // A lost response may have rotated the cookie. Re-establish state explicitly.
      csrf.current = "";
      needsConfirmation.current = true;
      setPhase(e instanceof ApiError && e.status === 429 ? "limited" : "error");
      setMessage("Rotation was not confirmed. Restore the session to continue. " + errorLabel(e));
    } finally {
      finish(t); announce();
      if (notifications.current.end(t.current() && !needsConfirmation.current)) void restore();
    }
  };
  if (phase !== "active" || !session) return <><UnresolvedMutations/><main className="auth-layout">
    <div className="auth-brand"><Mark/><strong>AgentGuard</strong><span>Management console</span></div>
    <div className="auth-card"><div className="eyebrow">Operator access</div><h1>Security workspace</h1>
      <p>Sign in to inspect authorized, read-only observations.</p>
      {message && <Notice tone="error" title={message}/>}
      {phase === "checking" && <Notice title="Restoring session"/>}
      {["limited", "error"].includes(phase) && <button className="primary" disabled={busy} onClick={() => void restore()}>Retry session restoration</button>}
      {phase === "logout_unconfirmed" && <><button className="primary" disabled={busy} onClick={() => void logout()}>Retry logout</button>
        <button className="secondary" disabled={busy} onClick={() => void restore()}>Restore session</button></>}
      {phase === "signedout" && <form onSubmit={login} className="login-form">
        <label htmlFor="operator">Operator ID</label><input id="operator" name="operator" autoComplete="username" maxLength={64} required/>
        <label htmlFor="password">Password</label><input id="password" name="password" type="password" autoComplete="current-password" maxLength={256} required/>
        <button className="primary" disabled={busy} type="submit">{busy ? "Signing in…" : "Sign in"}</button>
      </form>}
    </div><p className="auth-foot">Controlled synthetic local testing</p>
  </main></>;
  return <><header className="session-bar"><span><span className="session-dot"/>Operator · {session.operator}</span>
    <div><button className="text-button" disabled={busy} onClick={() => void rotate()}>Rotate session</button>
      <button className="text-button" disabled={busy} onClick={() => void logout()}>Sign out</button></div></header>
    {message && <div className="banner" role="status">{message}</div>}
    <UnresolvedMutations/>
    <Workspace key={epoch} session={session} invalidate={invalidate} ticket={ticket} csrf={csrf.current}/></>;
}

createRoot(document.getElementById("root")!).render(<App/>);

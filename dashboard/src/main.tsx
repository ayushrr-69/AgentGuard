import { createRoot } from "react-dom/client";
import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { ApiError, auditPath, correlationValid, decodeData, errorLabel, request,
  type AuditPage, type Data, type Session, type View } from "./api.ts";
import { DataView, Icon, Mark, Notice, sections } from "./views.tsx";
import { logoutFailure, restorationFailure } from "./auth-state.ts";
import { loginOperator, logoutOperator, restoreOperator, rotateOperator } from "./auth.ts";
import "./style.css";

type Phase = "checking" | "signedout" | "limited" | "error" | "active" | "logout_unconfirmed";
type Load = { kind: "loading" } | { kind: "ready"; data: Data } | { kind: "error"; error: unknown };
const labels: Record<View, string> = {
  overview: "A current view of authorized sources", audit: "Browse the durable audit ledger",
  approvals: "Inspect persisted pending records", budgets: "Inspect recorded accounts and reservations",
  policy: "Inspect the acknowledged runtime snapshot",
};

function Workspace({ session, invalidate }: { session: Session; invalidate: (e: unknown) => void }) {
  const [view, setView] = useState<View>("overview");
  const [load, setLoad] = useState<Load>({ kind: "loading" });
  const [refresh, setRefresh] = useState(0);
  const [filter, setFilter] = useState("");
  const [draft, setDraft] = useState("");
  const [filterError, setFilterError] = useState("");
  const [cursor, setCursor] = useState<string | null>(null);
  const [history, setHistory] = useState<(string | null)[]>([]);
  const path = view === "audit" ? auditPath(filter, cursor) : "/api/v1/" + view;
  useEffect(() => {
    const controller = new AbortController();
    setLoad({ kind: "loading" });
    request(path, { signal: controller.signal }).then(raw => {
      if (!controller.signal.aborted) setLoad({ kind: "ready", data: decodeData(view, raw) });
    }).catch(error => {
      if (controller.signal.aborted) return;
      if (error instanceof ApiError && error.status === 401) invalidate(error);
      else setLoad({ kind: "error", error });
    });
    return () => controller.abort();
  }, [path, view, refresh, invalidate]);
  const navigate = (next: View) => {
    if (next === view) return;
    setLoad({ kind: "loading" });
    setCursor(null); setHistory([]); setFilter(""); setDraft(""); setFilterError(""); setView(next);
  };
  const apply = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!correlationValid(draft)) { setFilterError("Use exactly 32 lowercase hexadecimal characters."); return; }
    setLoad({ kind: "loading" }); setFilterError(""); setCursor(null); setHistory([]); setFilter(draft); setRefresh(x => x + 1);
  };
  const visible = sections.filter(s => !s.permission || session.permissions[s.permission]);
  const current = sections.find(s => s.id === view)!;
  const next = load.kind === "ready" && view === "audit" ? (load.data as AuditPage).next : null;
  return <div className="workspace">
    <aside className="sidebar">
      <div className="brand"><Mark/><div><strong>AgentGuard</strong><span>Management console</span></div></div>
      <div className="nav-label">Workspace</div>
      <nav aria-label="Management views">{visible.map(s => <button key={s.id} className={s.id === view ? "nav-item selected" : "nav-item"}
        aria-current={s.id === view ? "page" : undefined} onClick={() => navigate(s.id)}><Icon name={s.id}/>{s.label}</button>)}</nav>
      <div className="sidebar-note"><span className="note-line"/>Synthetic local environment</div>
    </aside>
    <main className="main">
      <header className="page-head"><div><div className="eyebrow">Management / {current.label}</div>
        <h1>{current.label}</h1><p>{labels[view]}</p></div>
        <button className="secondary" onClick={() => setRefresh(x => x + 1)} disabled={load.kind === "loading"}>Refresh view</button></header>
      {view === "audit" && <form className="filter-bar" onSubmit={apply}>
        <label htmlFor="correlation">Correlation ID <span className="muted">optional</span></label>
        <div className="filter-row"><input id="correlation" value={draft} onChange={e => setDraft(e.target.value)}
          maxLength={32} placeholder="32 lowercase hex characters" aria-describedby={filterError ? "filter-error" : undefined}/>
          <button className="primary" type="submit">Apply filter</button>
          <button className="secondary" type="button" onClick={() => {
            setLoad({ kind: "loading" }); setDraft(""); setFilter(""); setCursor(null); setHistory([]); setFilterError(""); setRefresh(x => x + 1);
          }}>Clear</button></div>
        {filterError && <p id="filter-error" role="alert">{filterError}</p>}
      </form>}
      <section className="content" aria-label={current.label} aria-busy={load.kind === "loading"}>
        {load.kind === "loading" && <Notice title="Loading observation">Contacting the management service.</Notice>}
        {load.kind === "error" && <Notice tone="error" title={errorLabel(load.error)}>
          Use Refresh view to try again when ready.
          {load.error instanceof ApiError && load.error.observation &&
            <p>Source state · {load.error.observation.availability}</p>}
        </Notice>}
        {load.kind === "ready" && <DataView view={view} data={load.data}/>}
      </section>
      {view === "audit" && <div className="pagination" aria-label="Audit pagination">
        <button className="secondary" disabled={!history.length || load.kind === "loading"} onClick={() => {
          const previous = history[history.length - 1] ?? null;
          setLoad({ kind: "loading" }); setHistory(h => h.slice(0, -1)); setCursor(previous);
        }}>Previous</button>
        <span>Page {history.length + 1}</span>
        <button className="secondary" disabled={!next || load.kind === "loading"} onClick={() => {
          if (next) { setLoad({ kind: "loading" }); setHistory(h => [...h, cursor]); setCursor(next); }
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
  const [epoch, setEpoch] = useState(0);
  const csrf = useRef("");
  const clear = useCallback(() => { setSession(null); setEpoch(x => x + 1); }, []);
  const invalidate = useCallback((e: unknown) => {
    csrf.current = ""; clear(); setPhase("signedout"); setMessage(errorLabel(e));
  }, [clear]);
  const activate = useCallback((result: { csrf: string; session: Session }) => {
    csrf.current = result.csrf; setSession(result.session); setEpoch(x => x + 1); setPhase("active"); setMessage("");
  }, []);
  const restore = useCallback(async () => {
    clear(); csrf.current = ""; setPhase("checking"); setMessage(""); setBusy(true);
    try {
      activate(await restoreOperator());
    } catch (e) {
      const failure = restorationFailure(e);
      if (failure === "signedout") {
        setPhase("signedout"); setMessage(e instanceof ApiError && e.code === "session_expired" ? errorLabel(e) : "");
      } else {
        setPhase(failure);
        setMessage(errorLabel(e));
      }
    } finally { setBusy(false); }
  }, [activate, clear]);
  useEffect(() => { void restore(); }, [restore]);
  const login = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (busy) return;
    const form = event.currentTarget;
    const values = new FormData(form);
    const id = String(values.get("operator") ?? "");
    const password = String(values.get("password") ?? "");
    form.reset(); setBusy(true); setMessage("");
    try {
      activate(await loginOperator(id, password));
    } catch (e) {
      setPhase(e instanceof ApiError && e.status === 401 && e.code === "login_failed" ? "signedout" :
        e instanceof ApiError && e.status === 429 ? "limited" : "error");
      setMessage(errorLabel(e));
    } finally { setBusy(false); }
  };
  const logout = async () => {
    if (busy) return;
    setBusy(true); clear(); setMessage("");
    try {
      await logoutOperator(csrf.current);
      csrf.current = ""; setPhase("signedout"); setMessage("Signed out.");
    } catch (e) {
      if (logoutFailure(e) === "signedout") {
        csrf.current = ""; setPhase("signedout"); setMessage("The session is no longer valid.");
      } else {
        setPhase("logout_unconfirmed");
        setMessage("Logout was not confirmed. The server session may still be active. " + errorLabel(e));
      }
    } finally { setBusy(false); }
  };
  const rotate = async () => {
    if (busy) return;
    setBusy(true); setMessage("");
    try {
      csrf.current = await rotateOperator(csrf.current);
      setEpoch(x => x + 1); setMessage("Session rotated.");
    } catch (e) {
      // A lost response may have rotated the cookie. Re-establish state explicitly.
      clear(); csrf.current = "";
      setPhase(e instanceof ApiError && e.status === 429 ? "limited" : "error");
      setMessage("Rotation was not confirmed. Restore the session to continue. " + errorLabel(e));
    } finally { setBusy(false); }
  };
  if (phase !== "active" || !session) return <main className="auth-layout">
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
  </main>;
  return <><div className="session-bar"><span><span className="session-dot"/>Operator · {session.operator}</span>
    <div><button className="text-button" disabled={busy} onClick={() => void rotate()}>Rotate session</button>
      <button className="text-button" disabled={busy} onClick={() => void logout()}>Sign out</button></div></div>
    {message && <div className="banner" role="status">{message}</div>}
    <Workspace key={epoch} session={session} invalidate={invalidate}/></>;
}

createRoot(document.getElementById("root")!).render(<App/>);

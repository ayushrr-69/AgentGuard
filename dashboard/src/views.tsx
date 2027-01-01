import { useEffect, useState, type ReactNode } from "react";
import type { Access, Approvals, AuditPage, Budgets, Data, Observation, Overview, Policy, View } from "./api.ts";

export const sections: { id: View; label: string; permission?: keyof Access }[] = [
  { id: "overview", label: "Overview" },
  { id: "audit", label: "Audit explorer", permission: "audit.global.read" },
  { id: "approvals", label: "Approvals", permission: "approvals.global.read" },
  { id: "budgets", label: "Budgets", permission: "budgets.global.read" },
  { id: "policy", label: "Policy status", permission: "policy.read" },
];
const shapes: Record<View, ReactNode> = {
  overview: <><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></>,
  audit: <><path d="M6 3h9l4 4v14H6z"/><path d="M14 3v5h5M9 12h7M9 16h7"/></>,
  approvals: <><path d="M12 3l8 3v6c0 5-4 8-8 10-4-2-8-5-8-10V6z"/><path d="M8 12l3 3 5-6"/></>,
  budgets: <><path d="M4 19V9M10 19V5M16 19v-7M22 19H2"/></>,
  policy: <><path d="M4 5h16v14H4zM8 9h8M8 13h5"/></>,
};
export function Icon({ name }: { name: View }) {
  return <svg className="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">{shapes[name]}</svg>;
}
export function Mark() {
  return <svg className="mark" viewBox="0 0 40 44" fill="none" aria-hidden="true">
    <path d="M20 2L36 8v13c0 10-8 17-16 21C12 38 4 31 4 21V8z" stroke="currentColor" strokeWidth="2.5"/>
    <path d="M9 22h7l3-8 4 14 3-6h6" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round"/>
  </svg>;
}
export function stamp(ms: number): string {
  if (!Number.isSafeInteger(ms) || ms <= 0 || ms > 8640000000000000) return "Unknown time";
  return new Date(ms).toLocaleString();
}
export function freshness(o: Observation, now = Date.now()): string {
  if (o.observed_ms > now + 60000) return "Clock differs";
  return now - o.observed_ms > 300000 ? "Stale observation" : "Observed";
}
// Local clock only. No network request is made as observations age.
export function useObservationClock() {
  const [, tick] = useState(0);
  useEffect(() => {
    const timer = window.setInterval(() => tick(x => x + 1), 30000);
    return () => window.clearInterval(timer);
  }, []);
}
export function Observed({ value }: { value: Observation }) {
  return <p className="observed">{freshness(value)} · {stamp(value.observed_ms)}</p>;
}
export function Notice({ title, children, tone = "neutral" }: { title: string; children?: ReactNode; tone?: "neutral" | "error" }) {
  return <div className={"notice " + tone} role={tone === "error" ? "alert" : "status"}>
    <span className="notice-dot" aria-hidden="true"/><div><strong>{title}</strong>{children && <div className="notice-detail">{children}</div>}</div>
  </div>;
}
function Table({ headings, children, label }: { headings: string[]; children: ReactNode; label: string }) {
  return <div className="table-wrap"><p className="table-hint">Scroll horizontally to view additional columns.</p>
    <div className="table-scroll" tabIndex={0} role="region" aria-label={label}>
    <table><thead><tr>{headings.map(h => <th key={h} scope="col">{h}</th>)}</tr></thead><tbody>{children}</tbody></table>
  </div></div>;
}
function Metric({ label, value, detail, observation }: { label: string; value: ReactNode; detail: string; observation?: Observation }) {
  return <article className="metric"><div className="eyebrow">{label}</div><div className="metric-value">{value}</div>
    <p>{detail}</p>{observation && <Observed value={observation}/>}</article>;
}
const status = (v: string) => v === "available" ? "Available" :
  v === "incompatible_schema" ? "Incompatible schema" : v === "forbidden" ? "Forbidden" : "Unavailable";
export function DataView({ view, data }: { view: View; data: Data }) {
  if (view === "overview") {
    const d = data as Overview;
    return <><div className="hero"><div className="hero-pattern" aria-hidden="true"/>
      <div className="hero-content"><span className="pill">Read-only workspace</span>
      <h2>Security overview</h2><p>Observed ledger information and trusted runtime status for this environment.</p></div></div>
      <div className="metric-grid">
        <Metric label="Gateway" value="Unavailable" detail="No trusted runtime status bridge"/>
        <Metric label="Model" value="Unavailable" detail="No trusted runtime status bridge"/>
        {d.approvals && <Metric label="Persisted pending" value={d.approvals.availability === "available" ?
          (d.approvals.truncated ? "≥ " : "") + d.approvals.count_at_least : status(d.approvals.availability)}
          detail="Stored state does not establish eligibility" observation={d.approvals}/>}
        {d.budgets && <Metric label="Pending reservations" value={d.budgets.availability === "available" ?
          d.budgets.pending_reservations : status(d.budgets.availability)} detail="Observed ledger count" observation={d.budgets}/>}
        {d.policy && <Metric label="Policy" value={status(d.policy.availability)}
          detail="Requires an acknowledged runtime snapshot" observation={d.policy}/>}
      </div></>;
  }
  if (view === "audit") {
    const d = data as AuditPage;
    return <><Observed value={d}/>{d.records.length === 0 ? <Notice title="No audit events">No records match this snapshot.</Notice> :
      <Table label="Audit events" headings={["Sequence", "Correlation", "Event kind", "Outcome", "Timestamp"]}>
        {d.records.map(r => <tr key={r.sequence}><td>{r.sequence}</td><td className="mono">{r.correlation}</td>
          <td>{r.kind}</td><td><span className="tag">{r.outcome}</span></td><td>{stamp(r.timestamp_ms)}</td></tr>)}
      </Table>}</>;
  }
  if (view === "approvals") {
    const d = data as Approvals;
    return <><Observed value={d}/><Notice title="Persisted pending records">These records may have expired. Eligibility is determined by the approval service.</Notice>
      {d.truncated && <Notice title="List truncated">Showing the first 128 records.</Notice>}
      {!d.items.length ? <Notice title="No pending records"/> : <Table label="Pending approvals" headings={["Issuer", "Subject", "Request ID", "Deadline", "State"]}>
        {d.items.map((r, i) => <tr key={i}><td>{r.issuer}</td><td>{r.subject}</td><td className="mono">{r.request_id}</td>
          <td>{stamp(r.expires_ms)}</td><td><span className="tag">Persisted pending</span></td></tr>)}</Table>}</>;
  }
  if (view === "budgets") {
    const d = data as Budgets;
    return <><Observed value={d}/><div className="metric-grid compact">
      {(["pending", "succeeded", "no_effect", "uncertain"] as const).map(k =>
        <Metric key={k} label={k.replace("_", " ")} value={d.reservations[k]} detail="Reservation outcomes"/>)}</div>
      <p className="observed">Reservations observed · {stamp(d.reservation_observed_ms)}</p>
      {d.truncated && <Notice title="List truncated">Showing the first 128 accounts.</Notice>}
      {!d.accounts.length ? <Notice title="No budget accounts"/> :
        <Table label="Budget accounts" headings={["Account", "Limit", "Spent", "Reserved", "Remaining"]}>
          {d.accounts.map((a, i) => <tr key={i}><td>{a.scope === 1 ? a.issuer + " / " + a.subject : a.document}</td>
            <td>{a.limit}</td><td>{a.spent}</td><td>{a.reserved}</td><td>{a.limit - a.spent - a.reserved}</td></tr>)}
        </Table>}</>;
  }
  const d = data as Policy;
  return <><Observed value={d}/><div className="metric-grid">
    <Metric label="Runtime version" value={d.version} detail={"Activated " + stamp(d.activated_ms)}/>
    <Metric label="Rules" value={d.rules} detail={`${d.allow} allow · ${d.deny} deny · ${d.require_approval} require approval`}/>
  </div></>;
}

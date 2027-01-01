import test from "node:test";
import assert from "node:assert/strict";
import { ApiError, auditPath, correlationValid, decodeCsrf, decodeData, decodeSession, request } from "../src/api.ts";
import { logoutFailure, restorationFailure } from "../src/auth-state.ts";

const permissions = { "audit.global.read": true, "approvals.global.read": false,
  "budgets.global.read": true, "policy.read": false };
const obs = { availability: "available", observed_ms: 1234 };
const correlation = "00112233445566778899aabbccddeeff";
test("approval audit pairs decode and mismatched pairs fail closed", () => {
  const record = { sequence: 1, correlation, kind: "APPROVAL_DECISION", outcome: "APPROVED", timestamp_ms: 1234 };
  const page = { ...obs, records: [record, { ...record, sequence: 2, outcome: "REJECTED" }], next: null };
  assert.equal(decodeData("audit", page).records.length, 2);
  assert.throws(() => decodeData("audit", { ...page, records: [{ ...record, outcome: "ALLOWED" }] }), ApiError);
});
test("session and CSRF validation rejects incomplete authority", () => {
  assert.equal(decodeSession({ operator: "op", permissions }).permissions["audit.global.read"], true);
  assert.throws(() => decodeSession({ operator: "op", permissions: {} }), ApiError);
  assert.throws(() => decodeCsrf({ csrf: "bad" }), ApiError);
  assert.equal(decodeCsrf({ csrf: "a".repeat(64) }).length, 64);
});
test("restoration and logout failures never imply authentication or completed logout", () => {
  assert.equal(restorationFailure(new ApiError(401, "session_expired")), "signedout");
  assert.equal(restorationFailure(new ApiError(429, "rate_limited")), "limited");
  assert.equal(restorationFailure(new ApiError(0, "network_error")), "error");
  assert.equal(logoutFailure(new ApiError(0, "network_error")), "logout_unconfirmed");
  assert.equal(logoutFailure(new ApiError(403, "csrf_failed")), "logout_unconfirmed");
  assert.equal(logoutFailure(new ApiError(401, "unauthenticated")), "signedout");
});
test("audit filters reset independently of opaque cursors and reject malformed IDs", () => {
  assert.equal(correlationValid("bad"), false);
  assert.throws(() => auditPath("bad", null), ApiError);
  assert.equal(auditPath(correlation, null), "/api/v1/audit?correlation=" + correlation);
  assert.match(auditPath("", "aa.bb"), /cursor=aa.bb/);
  assert.equal(auditPath("", null), "/api/v1/audit");
});
test("typed data rejects malformed and oversized records and impossible budgets", () => {
  assert.equal(decodeData("audit", { ...obs, records: [], next: null }).records.length, 0);
  assert.throws(() => decodeData("audit", { ...obs, records: [{ sequence: 1 }], next: null }), ApiError);
  assert.throws(() => decodeData("approvals", { ...obs, items: Array(129).fill({}), truncated: true }), ApiError);
  assert.equal(decodeData("approvals", { ...obs, items: [], truncated: true }).truncated, true);
  const budget = { ...obs, accounts: [{ scope: 2, issuer: "", subject: "", document: "doc", limit: 1, spent: 2, reserved: 0 }],
    truncated: false, reservations: { pending: 0, succeeded: 0, no_effect: 0, uncertain: 0 }, reservation_observed_ms: 123 };
  assert.throws(() => decodeData("budgets", budget), ApiError);
  assert.throws(() => decodeData("overview", { gateway: "unavailable" }), ApiError);
});
test("requests stay same-origin, bounded and non-retrying", async () => {
  let calls = 0;
  const fetcher = async (path, options) => {
    calls++;
    assert.equal(path, "/api/v1/auth/restore");
    assert.equal(options.credentials, "same-origin");
    assert.equal(options.redirect, "error");
    assert.equal(options.headers["X-AgentGuard-Request"], "1");
    return Response.json({ error: "rate_limited" }, { status: 429 });
  };
  await assert.rejects(request("/api/v1/auth/restore", { method: "POST", restore: true }, fetcher),
    e => e instanceof ApiError && e.status === 429 && e.code === "rate_limited");
  assert.equal(calls, 1);
  await assert.rejects(request("https://evil.invalid/api/v1/audit", {}, fetcher), ApiError);
  await assert.rejects(request("/api/v1/audit", {}, async () => new Response("<html>", { headers: { "content-type": "text/html" } })), ApiError);
  await assert.rejects(request("/api/v1/audit", {}, async () => new Response("{}", {
    headers: { "content-type": "application/json", "content-length": "9999999" } })), ApiError);
  await assert.rejects(request("/api/v1/audit", {}, async () => { throw new Error("network"); }), ApiError);
});

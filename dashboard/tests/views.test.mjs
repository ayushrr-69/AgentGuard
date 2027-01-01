import test, { after } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer } from "vite";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

const cache = await mkdtemp(join(tmpdir(), "agentguard-vite-test-"));
const server = await createServer({ configFile: false, cacheDir: cache, server: { middlewareMode: true }, appType: "custom" });
after(async () => { await server.close(); await rm(cache, { recursive: true, force: true }); });
const { DataView, Notice, freshness } = await server.ssrLoadModule("/src/views.tsx");
const render = (view, data) => renderToStaticMarkup(createElement(DataView, { view, data }));
const obs = { availability: "available", observed_ms: 1000 };
test("approval decision outcomes are displayed", () => {
  const record = { sequence: 1, correlation: "00112233445566778899aabbccddeeff",
    kind: "APPROVAL_DECISION", outcome: "APPROVED", timestamp_ms: 1234 };
  const html = render("audit", { ...obs, records: [record, { ...record, sequence: 2, outcome: "REJECTED" }], next: null });
  assert.match(html, /APPROVAL_DECISION/);
  assert.match(html, /APPROVED/);
  assert.match(html, /REJECTED/);
});
test("untrusted values are rendered as text", () => {
  const html = render("approvals", { ...obs, truncated: true, items: [{
    issuer: "<script>alert(1)</script>", subject: "<img src=x>", request_id: "r", expires_ms: 1234, state: "persisted_pending"
  }] });
  assert.match(html, /&lt;script&gt;/);
  assert.doesNotMatch(html, /<script>|<img/);
  assert.match(html, /List truncated/);
  assert.match(html, /may have expired/);
});
test("empty, stale, unavailable and error presentations remain distinct", () => {
  assert.match(render("audit", { ...obs, records: [], next: null }), /No audit events/);
  assert.equal(freshness(obs, 400000), "Stale observation");
  assert.match(render("overview", { gateway: "unavailable", model: "unavailable",
    policy: { availability: "unavailable", observed_ms: 1000 } }), /Unavailable/);
  assert.match(renderToStaticMarkup(createElement(Notice, { title: "Failure", tone: "error" })), /role="alert"/);
});
test("budget calculations use observed values and display truncation", () => {
  const html = render("budgets", { ...obs, truncated: true, reservation_observed_ms: 1234,
    reservations: { pending: 1, succeeded: 2, no_effect: 0, uncertain: 1 },
    accounts: [{ scope: 2, document: "doc", issuer: "", subject: "", limit: 10, spent: 3, reserved: 2 }] });
  assert.match(html, /Remaining/);
  assert.match(html, /<td>5<\/td>/);
  assert.match(html, /List truncated/);
});

test("incompatible observations keep their timestamp and age", () => {
  const html = render("overview", { gateway: "unavailable", model: "unavailable",
    policy: { availability: "incompatible_schema", observed_ms: 1000 } });
  assert.match(html, /Incompatible schema/);
  assert.match(html, /Stale observation/);
  assert.equal(freshness({ availability: "unavailable", observed_ms: 1000 }, 301001), "Stale observation");
});

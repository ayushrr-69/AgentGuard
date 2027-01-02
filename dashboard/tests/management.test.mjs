import test, { after } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "vite";
const server = await createServer({ configFile: false, server: { middlewareMode: true }, appType: "custom" });
after(async () => { await server.close(); });
const { policyStatus, validation, reviewList, reviewData } = await server.ssrLoadModule("/src/management.tsx");
const digest = "a".repeat(64);
test("published and acknowledged policy states cannot be confused", () => {
  const state = { published: "v2", digest, text: "synthetic", activation: "suspended", active: null };
  assert.equal(policyStatus(state).active, null);
  assert.throws(() => policyStatus({ ...state, active: "v2" }), /invalid_response/);
  assert.throws(() => policyStatus({ ...state, activation: "acknowledged", active: "v1" }), /invalid_response/);
  assert.equal(policyStatus({ ...state, activation: "acknowledged", active: "v2" }).active, "v2");
  assert.throws(() => validation({ version: "v2", digest: "bad" }), /invalid_response/);
});
test("review data rejects incomplete, oversized and substituted authority material", () => {
  const item = { reference: "aa." + digest, request_id: "req", issuer: "demo", subject: "agent", expires_ms: 2000 };
  assert.equal(reviewList({ items: [item] }).length, 1);
  assert.throws(() => reviewList({ items: Array(129).fill(item) }), /invalid_response/);
  assert.throws(() => reviewList({ items: [{ ...item, reference: "bad" }] }), /invalid_response/);
  const view = { handle: digest, approve: true, request_id: "req", issuer: "demo", subject: "agent",
    tool: "document.write", action: "write", resources: [{ type: "document_id", id: "doc2" }],
    arguments: [{ name: "content", value: "<script>synthetic</script>" }], policy_version: "v1",
    policy_digest: digest, action_digest: digest, expires_ms: 2000, handle_expires_ms: 1000 };
  assert.equal(reviewData(view).arguments[0].value, "<script>synthetic</script>");
  assert.throws(() => reviewData({ ...view, handle_expires_ms: 2001 }), /invalid_response/);
  assert.throws(() => reviewData({ ...view, tool: "email.send" }), /invalid_response/);
});

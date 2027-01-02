import test, { after } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "vite";
const server = await createServer({ configFile: false, server: { middlewareMode: true }, appType: "custom" });
after(async () => { await server.close(); });
const { policyStatus, validation, reviewList, reviewData, publicationResult } = await server.ssrLoadModule("/src/management.tsx");
const { MutationLifecycle } = await server.ssrLoadModule("/src/mutation-lifecycle.ts");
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
  assert.throws(() => reviewData({ ...view, tool: ["document.write"] }), /invalid_response/);
  assert.throws(() => reviewData({ ...view, action: "read" }), /invalid_response/);
});

test("policy responses require typed activation and exact publication binding", () => {
  const s = { published: "v2", digest, text: "synthetic", activation: "suspended", active: null };
  const expected = { version: "v2", digest };
  assert.equal(publicationResult(s, expected).published, "v2");
  for (const value of [["suspended"], {}, null, 1])
    assert.throws(() => policyStatus({ ...s, activation: value }), /invalid_response/);
  for (const changed of [{ published: "v3" }, { digest: "b".repeat(64) },
    { activation: "acknowledged", active: "v2" }, { active: "v2" }])
    assert.throws(() => publicationResult({ ...s, ...changed }, expected), /invalid_response/);
});

test("mutation markers survive reload without storing sensitive material", () => {
  const data = new Map();
  const store = { getItem: k => data.get(k) ?? null, setItem: (k,v) => data.set(k,v), removeItem: k => data.delete(k) };
  const first = new MutationLifecycle(store);
  const token = first.begin("decision");
  first.sessionChanged();
  assert.equal(first.snapshot().decision, "uncertain");
  assert.equal(first.canReconcile("decision"), false);
  assert.throws(() => first.begin("decision"));
  assert.deepEqual([...data.values()], ['["decision"]']);
  const reloaded = new MutationLifecycle(store);
  assert.equal(reloaded.snapshot().decision, "uncertain");
  reloaded.reconcile("decision");
  assert.equal(reloaded.snapshot().decision, undefined);
  first.finish("decision", token, true);
  assert.equal(first.snapshot().decision, undefined);
});

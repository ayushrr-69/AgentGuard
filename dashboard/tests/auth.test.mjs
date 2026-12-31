import test from "node:test";
import assert from "node:assert/strict";
import { ApiError } from "../src/api.ts";
import { loginOperator, logoutOperator, restoreOperator, rotateOperator } from "../src/auth.ts";

const token = "a".repeat(64);
const session = { operator: "demo", permissions: { "audit.global.read": true,
  "approvals.global.read": false, "budgets.global.read": false, "policy.read": true } };

test("login uses prelogin CSRF and verifies the session before activation", async () => {
  const calls = [];
  const fetcher = async (path, options) => {
    calls.push(path);
    if (path.endsWith("/login")) {
      assert.equal(options.headers["X-CSRF-Token"], token);
      assert.deepEqual(JSON.parse(options.body), { id: "demo", password: "synthetic" });
    }
    return Response.json(path.endsWith("/session") ? session : { csrf: token });
  };
  const result = await loginOperator("demo", "synthetic", fetcher);
  assert.equal(result.session.operator, "demo");
  assert.deepEqual(calls, ["/api/v1/auth/init", "/api/v1/auth/login", "/api/v1/auth/session"]);
});

test("failed login and limited restoration do not imply an active session or retry", async () => {
  let calls = 0;
  const fetcher = async path => {
    calls++;
    return path.endsWith("/init") ? Response.json({ csrf: token }) :
      Response.json({ error: "login_failed" }, { status: 401 });
  };
  await assert.rejects(loginOperator("demo", "bad", fetcher), e => e instanceof ApiError && e.status === 401);
  assert.equal(calls, 2);
  await assert.rejects(restoreOperator(async () => Response.json({ error: "rate_limited" }, { status: 429 })),
    e => e instanceof ApiError && e.status === 429);
});

test("restore, rotation and logout use the correct CSRF without implicit retries", async () => {
  const calls = [];
  const fetcher = async (path, options) => {
    calls.push(path);
    if (path.endsWith("/restore")) assert.equal(options.headers["X-AgentGuard-Request"], "1");
    if (path.endsWith("/rotate") || path.endsWith("/logout")) assert.equal(options.headers["X-CSRF-Token"], token);
    return Response.json(path.endsWith("/session") ? session : path.endsWith("/logout") ?
      { logged_out: true } : { csrf: token });
  };
  assert.equal((await restoreOperator(fetcher)).csrf, token);
  assert.equal(await rotateOperator(token, fetcher), token);
  await logoutOperator(token, fetcher);
  assert.deepEqual(calls, ["/api/v1/auth/restore", "/api/v1/auth/session", "/api/v1/auth/rotate", "/api/v1/auth/logout"]);
  await assert.rejects(logoutOperator(token, async () => Response.json({ logged_out: false })));
});

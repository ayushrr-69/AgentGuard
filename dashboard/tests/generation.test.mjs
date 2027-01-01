import test from "node:test";
import assert from "node:assert/strict";
import { AuthNotifications, Generation, scopedFetch, pageHistory } from "../src/generation.ts";

test("late and out-of-order responses cannot update a newer session", async () => {
  const generations = new Generation();
  const first = generations.capture();
  let resolve;
  let signal;
  const delayed = scopedFetch(first, (_path, options) => {
    signal = options.signal;
    return new Promise(r => { resolve = r; });
  });
  let state = "old";
  const pending = delayed("/api/v1/overview").then(() => { if (first.current()) state = "obsolete"; });
  const second = generations.advance();
  state = "new";
  assert.equal(signal.aborted, true);
  assert.equal(first.current(), false);
  assert.equal(second.current(), true);
  resolve({});
  await pending;
  assert.equal(state, "new");
});

test("nested request cancellation and session transitions are independent", () => {
  const generations = new Generation();
  const ticket = generations.capture();
  const view = new AbortController();
  let signal;
  scopedFetch(ticket, (_path, options) => { signal = options.signal; return Promise.resolve({}); })(
    "/api/v1/audit", { signal: view.signal });
  view.abort();
  assert.equal(signal.aborted, true);
  assert.equal(ticket.current(), true);
  generations.advance();
  assert.equal(ticket.current(), false);
});

test("an obsolete unauthorized response cannot invalidate the new operator", async () => {
  const generations = new Generation();
  const old = generations.capture();
  let reject;
  const response = new Promise((_, r) => { reject = r; });
  let operator = "old";
  const handled = response.catch(() => { if (old.current()) operator = ""; });
  const current = generations.advance();
  operator = "new";
  reject(new Error("synthetic unauthorized"));
  await handled;
  assert.equal(operator, "new");
  assert.equal(current.current(), true);
});

test("bounded audit history retains the original snapshot pages until explicit reset", () => {
  let pages = [];
  const snapshot = Object.freeze({ upper: 20, records: [1] });
  pages = pageHistory(pages, snapshot);
  pages = pageHistory(pages, { upper: 20, records: [2] });
  assert.equal(pages[0], snapshot);
  for (let i = 0; i < 40; i++) pages = pageHistory(pages, { upper: 20, records: [i + 3] });
  assert.equal(pages.length, 32);
  assert.equal(pages.every(p => p.upper === 20), true);
  pages = [];
  assert.equal(pageHistory(pages, { upper: 25 })[0].upper, 25);
});

test("visibility and cross-tab notifications cannot interrupt delayed mutations", async () => {
  for (const outcome of ["login", "rotation", "logout", "uncertain"]) {
    const notifications = new AuthNotifications();
    const generations = new Generation();
    notifications.begin();
    const ticket = generations.advance();
    let complete;
    const response = new Promise(resolve => { complete = resolve; });
    const pending = response.then(() => notifications.end(outcome === "login" || outcome === "rotation"));
    assert.equal(notifications.notify(), false); // visibility
    assert.equal(notifications.notify(), false); // another tab
    assert.equal(ticket.current(), true);
    complete();
    assert.equal(await pending, outcome === "login" || outcome === "rotation");
    assert.equal(notifications.end(false), false);
  }
});

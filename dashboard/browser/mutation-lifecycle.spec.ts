import { test, expect, type Page, type Route } from "@playwright/test";

async function setup(page: Page, kind: "publication" | "decision") {
  const digest = "a".repeat(64);
  let sends = 0;
  let signed = false;
  let release!: () => void;
  const barrier = new Promise<void>(resolve => { release = resolve; });
  let response: "lost" | "uncertain" | "success" | "malformed" = "lost";
  const item = { reference: "aa." + digest, request_id: "req", issuer: "demo", subject: "agent", expires_ms: 9999999999999 };
  const view = { ...item, handle: digest, approve: true, tool: "document.read", action: "read",
    resources: [{ type: "document_id", id: "doc" }], arguments: [], policy_version: "v1",
    policy_digest: digest, action_digest: digest, handle_expires_ms: 9999999999999 };
  await page.route("**/api/v1/**", async (route: Route) => {
    const path = new URL(route.request().url()).pathname.replace("/api/v1/", "");
    if (path === "auth/restore" && !signed) return route.fulfill({ status: 401, json: { error: "unauthenticated" } });
    if (path === "auth/login") signed = true;
    if (path === "manage/policy/publish" || path === "manage/reviews/decision") {
      sends++;
      await barrier;
      if (response === "lost") return route.abort("failed");
      if (response === "uncertain") return route.fulfill({ status: 503, json: { error: "commit_uncertain" } });
      if (response === "malformed") return route.fulfill({ json: { published: "wrong", digest,
        text: "draft", activation: "suspended", active: null } });
      return route.fulfill({ json: kind === "publication" ?
        { published: "v2", digest, text: "draft", activation: "suspended", active: null } : { state: "approved" } });
    }
    const bodies: Record<string, unknown> = {
      "auth/init": { csrf: digest }, "auth/login": { csrf: digest }, "auth/restore": { csrf: digest },
      "auth/rotate": { csrf: digest }, "auth/session": { operator: "operator", permissions: {
        "audit.global.read": true, "approvals.global.read": true, "budgets.global.read": true,
        "policy.read": true, "policy.publish": true, "approval.decide": true } },
      "manage/policy": { published: "v1", digest, text: "initial", activation: "acknowledged", active: "v1" },
      "manage/policy/validate": { version: "v2", digest, head: "v1", added: 1, removed: 0, changed: 0 },
      "manage/reviews": { items: [item] }, "manage/reviews/inspect": view,
      overview: { gateway: "unavailable", model: "unavailable" }
    };
    await route.fulfill({ json: bodies[path] ?? {} });
  });
  await page.goto("/");
  await page.getByLabel("Operator ID").fill("operator");
  await page.getByLabel("Password").fill("synthetic");
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByRole("button", { name: kind === "publication" ? "Manage policy" : "Review decisions" }).click();
  if (kind === "publication") {
    await page.getByLabel("Proposed policy JSON").fill("draft");
    await page.getByRole("button", { name: "Validate policy" }).click();
    await page.getByRole("button", { name: "Publish policy" }).click();
  } else {
    await page.getByRole("button", { name: "Inspect for approval" }).click();
    await page.getByRole("button", { name: "Confirm approval" }).click();
  }
  await page.getByRole("dialog").getByRole("button", { name: "Confirm", exact: true }).click();
  await expect.poll(() => sends).toBe(1);
  return { release: (r: typeof response) => { response = r; release(); }, sends: () => sends };
}

for (const kind of ["publication", "decision"] as const) {
  test(`${kind} remains blocked after navigation and lost response`, async ({ page }) => {
    const operation = await setup(page, kind);
    await page.getByRole("button", { name: "Overview" }).click();
    await expect(page.getByText(/outcome pending/)).toBeVisible();
    operation.release("lost");
    await expect(page.getByText(/outcome uncertain/)).toBeVisible();
    await page.getByRole("button", { name: kind === "publication" ? "Manage policy" : "Review decisions" }).click();
    if (kind === "publication") await expect(page.getByRole("button", { name: "Publish policy" })).toBeDisabled();
    else await expect(page.getByRole("button", { name: "Inspect for approval" })).toBeDisabled();
    expect(operation.sends()).toBe(1);
  });
}

test("rotation and reload retain uncertain publication without sensitive storage", async ({ page }) => {
  const operation = await setup(page, "publication");
  await page.getByRole("button", { name: "Rotate session" }).click();
  await expect(page.getByText(/Publication outcome uncertain/)).toBeVisible();
  operation.release("uncertain");
  await page.reload();
  await expect(page.getByText(/Publication outcome uncertain/)).toBeVisible();
  expect(await page.evaluate(() => Object.values(sessionStorage))).toEqual(['["publication"]']);
  expect(operation.sends()).toBe(1);
});

test("confirmed publication clears the pending marker", async ({ page }) => {
  const operation = await setup(page, "publication");
  operation.release("success");
  await expect(page.getByText(/Publication confirmed/)).toBeVisible();
  await expect(page.getByText(/outcome pending|outcome uncertain/)).toHaveCount(0);
  expect(operation.sends()).toBe(1);
});

for (const response of ["uncertain", "malformed"] as const) {
  test(`${response} publication stays blocked after leaving the view`, async ({ page }) => {
    const operation = await setup(page, "publication");
    operation.release(response);
    await expect(page.getByText(/Publication outcome uncertain/)).toBeVisible();
    await page.getByRole("button", { name: "Overview" }).click();
    await page.getByRole("button", { name: "Manage policy" }).click();
    await expect(page.getByRole("button", { name: "Publish policy" })).toBeDisabled();
    expect(operation.sends()).toBe(1);
  });
}

test("refresh preserves an intentionally emptied draft", async ({ page }) => {
  const operation = await setup(page, "publication");
  operation.release("success");
  await expect(page.getByText(/Publication confirmed/)).toBeVisible();
  await page.getByLabel("Proposed policy JSON").fill("");
  await page.getByRole("button", { name: "Refresh policy status" }).click();
  await expect(page.getByText(/Status refreshed/)).toBeVisible();
  await expect(page.getByLabel("Proposed policy JSON")).toHaveValue("");
});

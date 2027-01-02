import { test, expect, type Page } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

const csrf = "a".repeat(64);
const permissions = { "audit.global.read": true, "approvals.global.read": true,
  "budgets.global.read": true, "policy.read": true };
const observed = { availability: "available", observed_ms: Date.now() };
const correlation = "00112233445566778899aabbccddeeff";

async function mockService(page: Page) {
  let active = false;
  await page.route("**/api/v1/**", async route => {
    const url = new URL(route.request().url());
    const path = url.pathname.replace("/api/v1/", "");
    let status = 200;
    let body: unknown;
    if (path === "auth/init") body = { csrf };
    else if (path === "auth/login") { active = true; body = { csrf }; }
    else if (path === "auth/restore") {
      if (active) body = { csrf }; else { status = 401; body = { error: "unauthenticated" }; }
    } else if (!active) { status = 401; body = { error: "unauthenticated" }; }
    else if (path === "auth/session") body = { operator: "synthetic", permissions };
    else if (path === "auth/rotate") body = { csrf };
    else if (path === "auth/logout") { active = false; body = { logged_out: true }; }
    else if (path === "overview") body = { gateway: "unavailable", model: "unavailable",
      approvals: { ...observed, count_at_least: 0, truncated: false },
      budgets: { ...observed, pending_reservations: 0 }, policy: { ...observed, availability: "unavailable" } };
    else if (path === "audit") body = { ...observed,
      records: [{ sequence: url.searchParams.has("cursor") ? 2 : 1, correlation,
        kind: "DECISION", outcome: "ALLOWED", timestamp_ms: 1234 }],
      next: url.searchParams.has("cursor") ? null : "aa." + "b".repeat(64) };
    else if (path === "approvals") body = { ...observed, items: [{ issuer: "demo", subject: "<img src=x>",
      request_id: "synthetic", expires_ms: 1234, state: "persisted_pending" }], truncated: true };
    else if (path === "budgets") body = { ...observed, accounts: [], truncated: false,
      reservations: { pending: 0, succeeded: 0, no_effect: 0, uncertain: 0 }, reservation_observed_ms: Date.now() };
    else { status = 503; body = { error: "source_unavailable", availability: "unavailable", observed_ms: Date.now() }; }
    await route.fulfill({ status, json: body });
  });
}
async function login(page: Page) {
  await page.goto("/");
  await page.getByLabel("Operator ID").fill("synthetic");
  await page.getByLabel("Password").fill("synthetic-only");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Overview", exact: true })).toBeVisible();
}
test("restore, rotate, browse, filter and logout", async ({ page }) => {
  await mockService(page); await login(page);
  await page.reload();
  await expect(page.getByRole("heading", { name: "Overview", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Audit explorer" }).click();
  await page.getByRole("button", { name: "Next" }).click();
  await expect(page.getByText("Page 2")).toBeVisible();
  await page.getByLabel("Correlation ID").fill(correlation);
  await page.getByRole("button", { name: "Apply filter" }).click();
  await expect(page.getByText("Page 1")).toBeVisible();
  await page.getByRole("button", { name: "Approvals" }).click();
  await expect(page.getByText("<img src=x>")).toBeVisible();
  await expect(page.locator("img")).toHaveCount(0);
  await page.getByRole("button", { name: "Rotate session" }).click();
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByLabel("Password")).toBeVisible();
});
test("keyboard, accessibility and small-screen layout", async ({ page }) => {
  await mockService(page); await page.setViewportSize({ width: 390, height: 844 }); await login(page);
  await page.keyboard.press("Tab");
  await expect(page.locator(":focus")).toBeVisible();
  const scan = await new AxeBuilder({ page }).analyze();
  expect(scan.violations).toEqual([]);
  await page.getByRole("button", { name: "Approvals" }).click();
  await expect(page.getByText("List truncated")).toBeVisible();
  await page.getByRole("button", { name: "Policy status" }).click();
  await expect(page.getByRole("alert")).toContainText("unavailable");
});
test("rate-limited restoration does not claim authentication", async ({ page }) => {
  await page.route("**/api/v1/auth/restore", route => route.fulfill({ status: 429, json: { error: "rate_limited" } }));
  await page.goto("/");
  await expect(page.getByRole("alert")).toContainText("Request limit");
  await expect(page.getByRole("button", { name: "Retry session restoration" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Sign out" })).toHaveCount(0);
});

for (const viewport of [{ width: 1440, height: 900 }, { width: 390, height: 844 }]) {
  test(`accessible views at ${viewport.width}px`, async ({ page }) => {
    await page.setViewportSize(viewport);
    await mockService(page);
    await page.goto("/");
    await expect(page.getByLabel("Password")).toBeVisible();
    expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
    await page.getByLabel("Operator ID").fill("synthetic");
    await page.getByLabel("Password").fill("synthetic-only");
    await page.getByRole("button", { name: "Sign in" }).click();
    await expect(page.getByRole("heading", { name: "Overview", exact: true })).toBeVisible();
    for (const name of ["Overview", "Audit explorer", "Approvals", "Budgets", "Policy status"]) {
      await page.getByRole("button", { name, exact: true }).click();
      await expect(page.getByRole("heading", { name, exact: true })).toBeVisible();
      await expect(page.locator("section.content")).toHaveAttribute("aria-busy", "false");
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
      expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
    }
  });
}

test("back and forward retain the original audit snapshot until refresh", async ({ page }) => {
  await mockService(page);
  let calls = 0;
  await page.route("**/api/v1/audit*", async route => {
    const cursor = new URL(route.request().url()).searchParams.get("cursor");
    calls++;
    await route.fulfill({ json: { ...observed, records: [{ sequence: cursor ? 2 : calls === 1 ? 1 : 99,
      correlation, kind: "DECISION", outcome: "ALLOWED", timestamp_ms: 1234 }],
      next: cursor ? null : "aa." + "b".repeat(64) } });
  });
  await login(page);
  await page.getByRole("button", { name: "Audit explorer" }).click();
  await expect(page.getByRole("cell", { name: "1", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Next" }).click();
  await expect(page.getByRole("cell", { name: "2", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Previous" }).click();
  await expect(page.getByRole("cell", { name: "1", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Next" }).click();
  await expect(page.getByRole("cell", { name: "2", exact: true })).toBeVisible();
  expect(calls).toBe(2);
  await page.getByRole("button", { name: "Refresh view" }).click();
  await expect(page.getByRole("cell", { name: "99", exact: true })).toBeVisible();
  expect(calls).toBe(3);
});

test("invalid cursor and malformed response fail visibly", async ({ page }) => {
  await mockService(page);
  await page.route("**/api/v1/audit*", async route => {
    const cursor = new URL(route.request().url()).searchParams.get("cursor");
    if (cursor) await route.fulfill({ status: 400, json: { error: "invalid_cursor" } });
    else await route.fulfill({ json: { ...observed, records: [], next: "aa." + "b".repeat(64) } });
  });
  await login(page);
  await page.getByRole("button", { name: "Audit explorer" }).click();
  await page.getByRole("button", { name: "Next" }).click();
  await expect(page.getByRole("alert")).toContainText("not accepted");
  await page.route("**/api/v1/budgets", route => route.fulfill({ json: { broken: true } }));
  await page.getByRole("button", { name: "Budgets" }).click();
  await expect(page.getByRole("alert")).toContainText("malformed");
});

test("incorrect credentials and expired sessions are explicit", async ({ page }) => {
  await mockService(page);
  await page.route("**/api/v1/auth/login", route => route.fulfill({ status: 401, json: { error: "login_failed" } }));
  await page.goto("/");
  await page.getByLabel("Operator ID").fill("synthetic");
  await page.getByLabel("Password").fill("incorrect-synthetic");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("alert")).toContainText("not accepted");
  await expect(page.getByLabel("Password")).toHaveValue("");
  await page.unroute("**/api/v1/auth/login");
  await page.getByLabel("Operator ID").fill("synthetic");
  await page.getByLabel("Password").fill("synthetic-only");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Overview", exact: true })).toBeVisible();
  await page.route("**/api/v1/approvals", route => route.fulfill({ status: 401, json: { error: "session_expired" } }));
  await page.getByRole("button", { name: "Approvals" }).click();
  await expect(page.getByRole("alert")).toContainText("expired");
  await expect(page.getByLabel("Password")).toBeVisible();
});

test("notifications do not interrupt a delayed login or conceal an uncertain logout", async ({ page }) => {
  await mockService(page);
  let releaseLogin!: () => void;
  const loginGate = new Promise<void>(resolve => { releaseLogin = resolve; });
  await page.route("**/api/v1/auth/login", async route => { await loginGate; await route.fallback(); });
  await page.goto("/");
  await page.getByLabel("Operator ID").fill("synthetic");
  await page.getByLabel("Password").fill("synthetic-only");
  const sent = page.waitForRequest("**/api/v1/auth/login");
  await page.getByRole("button", { name: "Sign in" }).click();
  await sent;
  const notify = () => page.evaluate(async () => {
    document.dispatchEvent(new Event("visibilitychange"));
    await new Promise<void>(resolve => {
      const channel = new BroadcastChannel("agentguard-session");
      channel.onmessage = () => { channel.close(); resolve(); };
      const sender = new BroadcastChannel("agentguard-session");
      sender.postMessage("session-changed"); sender.close();
    });
  });
  await notify();
  releaseLogin();
  await expect(page.getByRole("heading", { name: "Overview", exact: true })).toBeVisible();
  let releaseLogout!: () => void;
  const logoutGate = new Promise<void>(resolve => { releaseLogout = resolve; });
  await page.route("**/api/v1/auth/logout", async route => {
    await logoutGate; await route.fulfill({ status: 503, json: { error: "unavailable" } });
  });
  const logoutSent = page.waitForRequest("**/api/v1/auth/logout");
  await page.getByRole("button", { name: "Sign out" }).click();
  await logoutSent;
  await notify();
  releaseLogout();
  await expect(page.getByRole("alert")).toContainText("Logout was not confirmed");
  await notify();
  await expect(page.getByRole("alert")).toContainText("Logout was not confirmed");
  await expect(page.getByRole("heading", { name: "Overview", exact: true })).toHaveCount(0);
});

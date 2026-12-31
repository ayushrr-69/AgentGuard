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
        kind: "<img src=x>", outcome: "ALLOWED", timestamp_ms: 1234 }],
      next: url.searchParams.has("cursor") ? null : "aa." + "b".repeat(64) };
    else if (path === "approvals") body = { ...observed, items: [], truncated: true };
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
  await expect(page.getByText("<img src=x>")).toBeVisible();
  await expect(page.locator("img")).toHaveCount(0);
  await page.getByRole("button", { name: "Next" }).click();
  await expect(page.getByText("Page 2")).toBeVisible();
  await page.getByLabel("Correlation ID").fill(correlation);
  await page.getByRole("button", { name: "Apply filter" }).click();
  await expect(page.getByText("Page 1")).toBeVisible();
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

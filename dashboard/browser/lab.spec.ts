import { test, expect } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

test("synthetic lab selection requires an explicit run and renders untrusted text safely", async ({ page }) => {
  const csrf = "a".repeat(64);
  let signed = false, runs = 0;
  await page.route("**/api/v1/**", async route => {
    const path = new URL(route.request().url()).pathname.replace("/api/v1/", "");
    let status = 200, body: unknown;
    if (path === "auth/init") body = { csrf };
    else if (path === "auth/login") { signed = true; body = { csrf }; }
    else if (!signed) { status = 401; body = { error: "unauthenticated" }; }
    else if (path === "auth/session") body = { operator: "runner", permissions: {
      "audit.global.read": false, "approvals.global.read": false, "budgets.global.read": false,
      "policy.read": false, "lab.run": true, "lab.review": false } };
    else if (path === "lab/scenarios") body = { scenarios: [{ id: "read", task: "Read synthetic document." }], approved: [], stopped: false };
    else if (path === "lab/run") {
      runs++;
      body = { model_mode: "deterministic_mock", model_state: "proposal", outcome: "policy_denied",
        executor_calls: 0, effects_verified: true, proposal: { tool: "<script>synthetic</script>" },
        policy: { decision: "deny", reason: "explicit_deny" }, policy_version: "lab-v1",
        budget_before: { limit: 100, spent: 1, reserved: 0 }, budget_after: { limit: 100, spent: 1, reserved: 0 },
        document_hashes: { public: "b".repeat(64) }, audit: [] };
    } else body = { gateway: "unavailable", model: "unavailable" };
    await route.fulfill({ status, json: body });
  });
  await page.goto("/");
  await page.getByLabel("Operator ID").fill("runner");
  await page.getByLabel("Password").fill("synthetic");
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByRole("button", { name: "Security Lab" }).click();
  await page.getByRole("button", { name: "Load / refresh lab" }).click();
  await page.getByLabel("Synthetic scenario").selectOption("read");
  expect(runs).toBe(0);
  await page.getByRole("button", { name: "Run task" }).click();
  await expect(page.getByRole("heading", { name: /Observed outcome · policy_denied/ })).toBeVisible();
  await expect(page.locator("script", { hasText: "synthetic" })).toHaveCount(0);
  expect(runs).toBe(1);
  expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
});

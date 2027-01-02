import { test, expect } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

test("policy confirmation prevents duplicate sends and reports uncertainty", async ({ page }) => {
  const csrf = "a".repeat(64), digest = "b".repeat(64);
  let signed = false, publications = 0;
  await page.route("**/api/v1/**", async route => {
    const path = new URL(route.request().url()).pathname.replace("/api/v1/", "");
    let body: unknown, status = 200;
    if (path === "auth/init") body = { csrf };
    else if (path === "auth/login") { signed = true; body = { csrf }; }
    else if (!signed) { status = 401; body = { error: "unauthenticated" }; }
    else if (path === "auth/session") body = { operator: "publisher", permissions: {
      "audit.global.read": false, "approvals.global.read": false, "budgets.global.read": false,
      "policy.read": true, "policy.publish": true, "approval.decide": false } };
    else if (path === "manage/policy") body = { published: "v1", digest, text: '{"synthetic":true}',
      activation: "acknowledged", active: "v1" };
    else if (path === "manage/policy/validate") body = { version: "v2", digest, head: "v1", added: 1, removed: 0, changed: 0 };
    else if (path === "manage/policy/publish") { publications++; status = 503; body = { error: "commit_uncertain" }; }
    else body = { gateway: "unavailable", model: "unavailable" };
    await route.fulfill({ status, json: body });
  });
  await page.goto("/");
  await page.getByLabel("Operator ID").fill("publisher");
  await page.getByLabel("Password").fill("synthetic");
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByRole("button", { name: "Manage policy" }).click();
  await expect(page.getByRole("button", { name: "Review decisions" })).toHaveCount(0);
  await page.getByLabel("Proposed policy JSON").fill("<script>synthetic</script>");
  await page.getByRole("button", { name: "Validate policy" }).click();
  await expect(page.getByText("Validation completed.")).toBeVisible();
  await page.getByRole("button", { name: "Publish policy" }).click();
  expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
  await page.getByRole("dialog").getByRole("button", { name: "Confirm", exact: true }).click();
  await expect(page.getByText(/Publication outcome uncertain/)).toBeVisible();
  await expect(page.getByRole("button", { name: "Publish policy" })).toBeDisabled();
  expect(publications).toBe(1);
});

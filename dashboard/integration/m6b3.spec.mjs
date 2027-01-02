import { test, expect, chromium } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import { spawn } from "node:child_process";
import { readFile, mkdir } from "node:fs/promises";
import { createInterface } from "node:readline";
import { join } from "node:path";

let fixture, browser, login;
const origin = "https://127.0.0.1:18443";
test.beforeAll(async () => {
  fixture = spawn("python3", ["-I", "-S", "-B", join(process.env.AGENTGUARD_REPO, "scripts/m6b3-demo.py"),
    "--build", process.env.AGENTGUARD_DASHBOARD_BUILD, "--browser-fixture"], { stdio: ["pipe", "pipe", "ignore"] });
  const info = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("Fixture startup timed out")), 90000);
    const lines = createInterface({ input: fixture.stdout });
    lines.once("line", line => { clearTimeout(timer); lines.close(); resolve(JSON.parse(line)); });
    fixture.once("exit", () => { clearTimeout(timer); reject(new Error("Fixture failed")); });
  });
  login = JSON.parse(await readFile(join(info.directory, "login.json"), "utf8"));
  browser = await chromium.launch({ args: ["--ignore-certificate-errors-spki-list=" + info.spki] });
});
test.afterAll(async () => {
  await browser?.close();
  if (fixture) {
    const ended = new Promise(resolve => fixture.once("exit", resolve));
    if (fixture.exitCode === null) fixture.stdin.end();
    expect(fixture.exitCode ?? await ended).toBe(0);
  }
});
async function signIn(page, id) {
  await page.goto(origin);
  await page.getByLabel("Operator ID").fill(id);
  await page.getByLabel("Password").fill(login[id]);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Overview", exact: true })).toBeVisible();
}
async function signOut(page) {
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByLabel("Password")).toBeVisible();
}
test("real HTTPS policy and review decisions remain separate from execution", async () => {
  const context = await browser.newContext({ ignoreHTTPSErrors: false });
  const page = await context.newPage();
  const output = process.env.AGENTGUARD_SCREENSHOTS;
  if (output) await mkdir(output, { recursive: true, mode: 0o700 });
  try {
    await signIn(page, "reader");
    await expect(page.getByRole("button", { name: "Manage policy" })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Review decisions" })).toHaveCount(0);
    await signOut(page);
    await signIn(page, "reviewer");
    await page.getByRole("button", { name: "Review decisions" }).click();
    await page.getByRole("button", { name: "Inspect for approval" }).first().click();
    await expect(page.getByRole("heading", { name: "Verified action" })).toBeVisible();
    expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
    if (output) await page.screenshot({ path: join(output, "desktop-review.png"), fullPage: true });
    await page.getByRole("button", { name: "Confirm approval" }).click();
    let committed = 0;
    await page.route("**/api/v1/manage/reviews/decision", async route => {
      const response = await route.fetch({ ignoreHTTPSErrors: true });
      expect(response.status()).toBe(200);
      committed++;
      await route.abort("failed");
    }, { times: 1 });
    await page.getByRole("dialog").getByRole("button", { name: "Confirm", exact: true }).click();
    await expect(page.getByText(/Decision outcome uncertain/)).toBeVisible();
    expect(committed).toBe(1);
    await page.getByRole("button", { name: "Audit explorer" }).click();
    await expect(page.getByText("APPROVED").first()).toBeVisible();
    await page.getByRole("button", { name: "I have reconciled this outcome" }).click();
    await page.getByRole("button", { name: "Acknowledge reconciliation" }).click();
    await page.getByRole("button", { name: "Review decisions" }).click();
    await page.getByRole("button", { name: "Inspect for rejection" }).first().click();
    await page.getByRole("button", { name: "Confirm rejection" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Confirm", exact: true }).click();
    await expect(page.getByText("Decision confirmed. No tool was executed.")).toBeVisible();
    await signOut(page);
    await signIn(page, "publisher");
    await page.getByRole("button", { name: "Manage policy" }).click();
    const editor = page.getByLabel("Proposed policy JSON");
    await expect(editor).not.toHaveValue("");
    const policy = JSON.parse(await editor.inputValue());
    policy.policy_version = "demo-v2";
    await editor.fill(JSON.stringify(policy));
    await page.getByRole("button", { name: "Validate policy" }).click();
    await expect(page.getByText("Validation completed.")).toBeVisible();
    await page.getByRole("button", { name: "Publish policy" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Confirm", exact: true }).click();
    await expect(page.getByText(/Publication confirmed/)).toBeVisible();
    await expect(page.getByText(/Activation: suspended/)).toBeVisible();
    if (output) await page.screenshot({ path: join(output, "desktop-policy.png"), fullPage: true });
    await page.setViewportSize({ width: 390, height: 844 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
    if (output) await page.screenshot({ path: join(output, "mobile-policy.png"), fullPage: true });
    await page.getByRole("button", { name: "Audit explorer" }).click();
    await expect(page.getByText("PUBLISHED").first()).toBeVisible();
    if (output) await page.screenshot({ path: join(output, "mobile-audit.png"), fullPage: true });
  } finally { await context.close(); }
});

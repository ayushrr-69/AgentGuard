import { test, expect, chromium } from "@playwright/test";
import { spawn } from "node:child_process";
import { readFile, mkdir } from "node:fs/promises";
import { createInterface } from "node:readline";
import { join } from "node:path";

let fixture, browser, login, context;
const origin = "https://127.0.0.1:18443";

test.beforeAll(async () => {
  const build = process.env.AGENTGUARD_DASHBOARD_BUILD;
  const repo = process.env.AGENTGUARD_REPO;
  if (!build || !repo) throw new Error("Set AGENTGUARD_DASHBOARD_BUILD and AGENTGUARD_REPO.");
  fixture = spawn("python3", ["-I", "-S", "-B", join(repo, "scripts/m6a-browser-fixture.py"), build],
    { stdio: ["pipe", "pipe", "ignore"], cwd: process.cwd() });
  const line = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("Fixture startup timed out")), 90000);
    const lines = createInterface({ input: fixture.stdout });
    lines.once("line", value => { clearTimeout(timer); lines.close(); resolve(value); });
    fixture.once("exit", () => { clearTimeout(timer); reject(new Error("Fixture exited during startup")); });
  });
  const info = JSON.parse(line);
  login = JSON.parse(await readFile(join(info.directory, "login.json"), "utf8"));
  // Pin only this ephemeral certificate's public key. Normal TLS checks remain enabled.
  browser = await chromium.launch({ args: ["--ignore-certificate-errors-spki-list=" + info.spki] });
});
test.beforeEach(async () => { context = await browser.newContext({ ignoreHTTPSErrors: false }); });
test.afterEach(async () => { await context?.close(); });
test.afterAll(async () => {
  await browser?.close();
  if (fixture) {
    const ended = new Promise(resolve => fixture.once("exit", resolve));
    if (fixture.exitCode === null) fixture.stdin.end();
    const code = fixture.exitCode ?? await ended;
    if (code !== 0) throw new Error("Fixture cleanup or ledger integrity check failed");
  }
});
async function signIn(page, operator) {
  await page.goto(origin);
  await page.getByLabel("Operator ID").fill(operator);
  await page.getByLabel("Password").fill(login[operator]);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Overview", exact: true })).toBeVisible();
}

test("real HTTPS session, CSRF, rotation and audit snapshot", async () => {
  const page = await context.newPage();
  await page.addInitScript(() => {
    window.__cspViolations = [];
    document.addEventListener("securitypolicyviolation", e => window.__cspViolations.push(e.violatedDirective));
  });
  const response = await page.goto(origin);
  expect(response.headers()["content-security-policy"]).toContain("script-src 'self'");
  await signIn(page, "full");
  const cookies = await context.cookies(origin);
  const session = cookies.find(c => c.name === "__Host-agentguard");
  expect(session?.httpOnly).toBe(true);
  expect(session?.secure).toBe(true);
  expect(session?.sameSite).toBe("Strict");
  expect(await page.evaluate(() => document.cookie.includes("__Host-agentguard="))).toBe(false);
  const denied = await page.evaluate(async () => (await fetch("/api/v1/auth/rotate", { method: "POST" })).status);
  expect(denied).toBe(403);
  await page.reload();
  await expect(page.getByRole("heading", { name: "Overview", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Audit explorer" }).click();
  await expect(page.getByRole("button", { name: "Next" })).toBeEnabled();
  const first = await page.locator("tbody tr").first().innerText();
  await page.getByRole("button", { name: "Next" }).click();
  await expect(page.getByText("Page 2")).toBeVisible();
  await page.getByRole("button", { name: "Previous" }).click();
  expect(await page.locator("tbody tr").first().innerText()).toBe(first);
  await page.getByRole("button", { name: "Rotate session" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Session rotated." })).toBeVisible();
  await page.getByRole("button", { name: "Audit explorer" }).click();
  await expect(page.getByText("Page 1")).toBeVisible();
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByLabel("Password")).toBeVisible();
  expect(await page.evaluate(() => window.__cspViolations)).toEqual([]);
});

test("real server denies a limited operator even on direct API access", async () => {
  const page = await context.newPage();
  await signIn(page, "limited");
  await expect(page.getByRole("button", { name: "Audit explorer" })).toHaveCount(0);
  const statuses = await page.evaluate(async () => Promise.all(
    ["audit", "approvals", "budgets", "policy"].map(async path => (await fetch("/api/v1/" + path)).status)));
  expect(statuses).toEqual([403, 403, 403, 403]);
});

test("other tabs discard session data after rotation and logout", async () => {
  const first = await context.newPage();
  await signIn(first, "full");
  const second = await context.newPage();
  await second.goto(origin);
  await expect(second.getByRole("heading", { name: "Overview", exact: true })).toBeVisible();
  await second.getByRole("button", { name: "Audit explorer" }).click();
  await first.getByRole("button", { name: "Rotate session" }).click();
  await expect(second.getByRole("heading", { name: "Overview", exact: true })).toBeVisible();
  await first.getByRole("button", { name: "Sign out" }).click();
  await expect(second.getByLabel("Password")).toBeVisible();
  await expect(second.getByRole("button", { name: "Audit explorer" })).toHaveCount(0);
});

test("capture synthetic dashboard views for visual review", async () => {
  const output = process.env.AGENTGUARD_SCREENSHOTS;
  test.skip(!output, "Screenshot capture requires an explicit private output directory.");
  await mkdir(output, { recursive: true, mode: 0o700 });
  for (const [label, viewport] of [
    ["desktop", { width: 1440, height: 900 }],
    ["mobile", { width: 390, height: 844 }]
  ]) {
    const isolated = await browser.newContext({ viewport, ignoreHTTPSErrors: false });
    try {
      const page = await isolated.newPage();
      await page.goto(origin);
      await expect(page.getByLabel("Password")).toHaveValue("");
      await page.screenshot({ path: join(output, label + "-login.png"), fullPage: true });
      await signIn(page, "full");
      for (const [view, name] of [["overview", "Overview"], ["audit", "Audit explorer"],
        ["approvals", "Approvals"], ["budgets", "Budgets"], ["policy", "Policy status"]]) {
        await page.getByRole("button", { name, exact: true }).click();
        await expect(page.getByRole("heading", { name, exact: true })).toBeVisible();
        await expect(page.locator("section.content")).toHaveAttribute("aria-busy", "false");
        await page.screenshot({ path: join(output, label + "-" + view + ".png"), fullPage: view !== "audit" });
      }
    } finally { await isolated.close(); }
  }
});

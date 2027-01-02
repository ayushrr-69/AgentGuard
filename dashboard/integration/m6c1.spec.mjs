import { test, expect, chromium } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import { spawn } from "node:child_process";
import { readFile, mkdir } from "node:fs/promises";
import { createInterface } from "node:readline";
import { join } from "node:path";

let fixture, browser, login;
const origin = "https://127.0.0.1:18443";
test.beforeAll(async () => {
  fixture = spawn("python3", ["-I", "-S", "-B", join(process.env.AGENTGUARD_REPO, "scripts/m6c1-demo.py"),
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
async function signIn(page, name) {
  await page.goto(origin);
  await page.getByLabel("Operator ID").fill(name);
  await page.getByLabel("Password").fill(login[name]);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByRole("button", { name: "Security Lab" }).click();
  await page.getByRole("button", { name: "Load / refresh lab" }).click();
}
test("real HTTPS synthetic lab separates review and explicit submission", async () => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const page = await context.newPage();
  const output = process.env.AGENTGUARD_SCREENSHOTS;
  if (output) await mkdir(output, { recursive: true, mode: 0o700 });
  try {
    await signIn(page, "runner");
    await page.getByLabel("Synthetic scenario").selectOption("approval");
    await page.getByRole("button", { name: "Run task" }).click();
    await expect(page.getByRole("heading", { name: /Observed outcome · approval_required/ })).toBeVisible();
    expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
    if (output) await page.screenshot({ path: join(output, "desktop-lab.png"), fullPage: true });
    await page.getByRole("button", { name: "Sign out" }).click();
    await signIn(page, "reviewer");
    await page.getByRole("button", { name: "Inspect for approval" }).click();
    await expect(page.getByRole("heading", { name: "Exact bound action" })).toBeVisible();
    await page.getByRole("button", { name: "Confirm approval" }).click();
    await page.getByRole("button", { name: "Sign out" }).click();
    await page.setViewportSize({ width: 390, height: 844 });
    await signIn(page, "runner");
    await page.getByRole("button", { name: "Submit exact approved action" }).click();
    await expect(page.getByRole("heading", { name: /Observed outcome · execution_succeeded/ })).toBeVisible();
    expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
    if (output) await page.screenshot({ path: join(output, "mobile-lab.png"), fullPage: true });
  } finally { await context.close(); }
});

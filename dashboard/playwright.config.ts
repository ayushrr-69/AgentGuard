import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "./browser",
  use: { baseURL: "http://127.0.0.1:4178", browserName: "chromium", headless: true },
  workers: 1,
  retries: 0,
  reporter: "list",
  webServer: {
    command: "node node_modules/vite/bin/vite.js --host 127.0.0.1 --port 4178 --strictPort",
    url: "http://127.0.0.1:4178",
    reuseExistingServer: false,
    timeout: 30000,
  },
});

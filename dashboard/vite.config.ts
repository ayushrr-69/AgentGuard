import { defineConfig } from "vite";

export default defineConfig({
  base: "/",
  server: { host: "127.0.0.1", strictPort: true },
  build: { sourcemap: false, assetsDir: "assets", emptyOutDir: true },
});

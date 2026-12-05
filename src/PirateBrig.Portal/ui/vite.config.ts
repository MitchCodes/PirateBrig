import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";

// The built site is served by the .NET host from ../wwwroot. In development, API calls are proxied to it.
export default defineConfig(({ mode }) => ({
  plugins: [react()],
  build: { outDir: "../wwwroot", emptyOutDir: true },
  // Only while testing, the tests may read the broker's connector sources (every form field must be a setting the broker knows) and the shared path examples in tests/fixtures.
  server: { host: "127.0.0.1", port: 5175, proxy: { "/api": { target: "http://127.0.0.1:5174", changeOrigin: false } }, ...(mode === "test" ? { fs: { allow: ["../../.."] } } : {}) },
  test: { environment: "jsdom", globals: false },
}));

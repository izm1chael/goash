// Playwright config for goash. The webServer block boots `go run ./cmd/goash`
// against a fixed port and waits for /healthz before tests start. Each test
// gets a fresh context, but the server (and therefore the in-memory store) is
// shared — tests must not depend on a clean slate.
import { defineConfig, devices } from "@playwright/test";

const PORT = 8090;

export default defineConfig({
  testDir: ".",
  timeout: 30_000,
  fullyParallel: false, // shared in-memory server
  retries: 0,
  reporter: [["list"]],
  use: {
    baseURL: `http://localhost:${PORT}`,
    trace: "retain-on-failure",
  },
  projects: [
    {
      name: "chromium",
      use: { ...devices["Desktop Chrome"] },
    },
  ],
  webServer: {
    command: `go run ./cmd/goash`,
    cwd: "..",
    url: `http://localhost:${PORT}/healthz`,
    timeout: 60_000,
    reuseExistingServer: false,
    env: {
      GOASH_LISTEN: `127.0.0.1:${PORT}`,
      GOASH_BASE_URL: `http://localhost:${PORT}`,
      GOASH_RATE_LIMIT_PER_MIN: "600",
    },
  },
});

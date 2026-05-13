// Fragment-key mode: no passphrase. Random AES key is generated in the
// browser, embedded in the URL fragment, and never reaches the server.
import { test, expect, chromium } from "@playwright/test";

test("create, share, reveal, second visit is gone", async ({ page, baseURL }) => {
  const plaintext = "sk-test-" + Math.random().toString(36).slice(2);

  // --- sender: create the secret ---------------------------------------------
  await page.goto("/");
  await page.fill("#secret", plaintext);
  await page.click("#submit");

  // Wait for the result panel before reading the URL — inputValue() does not
  // poll, so reading it too early returns an empty string.
  await expect(page.locator("#result")).toBeVisible({ timeout: 10_000 });
  const url = await page.locator("#result-url").inputValue();
  expect(url).toMatch(/^http:\/\/localhost:\d+\/s\/[0-9a-f-]{36}#[A-Za-z0-9_-]+$/);

  // --- recipient: open the URL in a brand-new context (cookies, storage, etc. isolated) ---
  const browser = await chromium.launch();
  const ctx = await browser.newContext();
  const recipient = await ctx.newPage();
  await recipient.goto(url);
  await recipient.click("#reveal");

  // The secret is decrypted and shown.
  await expect(recipient.locator("#secret-out")).toHaveText(plaintext, { timeout: 5_000 });

  // Second visit (a fresh page in the same context) shows "gone".
  const probe = await ctx.newPage();
  await probe.goto(url);
  await probe.click("#reveal");
  await expect(probe.locator("#gone")).toBeVisible({ timeout: 5_000 });

  await browser.close();
});

test("URL without fragment cannot decrypt", async ({ page }) => {
  await page.goto("/");
  await page.fill("#secret", "payload");
  await page.click("#submit");
  await expect(page.locator("#result")).toBeVisible({ timeout: 10_000 });
  const url = await page.locator("#result-url").inputValue();
  // Strip the fragment — simulates someone leaking just the path.
  const stripped = url.split("#")[0];

  const browser = await chromium.launch();
  const ctx = await browser.newContext();
  const p = await ctx.newPage();
  await p.goto(stripped);
  await p.click("#reveal");
  // Error message comes from reveal.js: "URL fragment is missing the decryption key."
  await expect(p.locator("#error")).toContainText(/missing the decryption key/i, { timeout: 5_000 });
  await browser.close();
});

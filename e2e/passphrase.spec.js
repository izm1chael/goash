// Passphrase mode: the encryption key is derived from a passphrase via
// PBKDF2 in the browser; the server only stores ciphertext + an auth hash.
import { test, expect, chromium } from "@playwright/test";
import { attachDiagnostics } from "./diag.js";

const PASSPHRASE = "correct horse battery staple";

async function createWithPassphrase(page, plaintext, passphrase, maxAttempts = 3) {
  attachDiagnostics(page, "sender");
  await page.goto("/");
  await page.fill("#secret", plaintext);
  await page.click("summary"); // open the Advanced disclosure
  await page.fill("#passphrase", passphrase);
  await page.fill("#max-attempts", String(maxAttempts));
  await page.click("#submit");
  // The result panel only appears after PBKDF2 + the POST finish, so waiting
  // for it is a proxy for "the URL is now populated."
  await expect(page.locator("#result")).toBeVisible({ timeout: 20_000 });
  return page.locator("#result-url").inputValue();
}

test("right passphrase reveals the secret", async ({ page }) => {
  const plaintext = "api-key-" + Math.random().toString(36).slice(2);
  const url = await createWithPassphrase(page, plaintext, PASSPHRASE);

  const browser = await chromium.launch();
  const recipient = await (await browser.newContext()).newPage();
  attachDiagnostics(recipient, "recipient");
  await recipient.goto(url);

  // First click triggers the "passphrase required" hint.
  await recipient.click("#reveal");
  await expect(recipient.locator("#passphrase-row")).toBeVisible({ timeout: 5_000 });

  await recipient.fill("#passphrase", PASSPHRASE);
  await recipient.click("#reveal");
  await expect(recipient.locator("#secret-out")).toHaveText(plaintext, { timeout: 10_000 });

  await browser.close();
});

test("wrong passphrase burns after max attempts", async ({ page }) => {
  const plaintext = "burns-fast-" + Math.random().toString(36).slice(2);
  const url = await createWithPassphrase(page, plaintext, PASSPHRASE, 2);

  const browser = await chromium.launch();
  const recipient = await (await browser.newContext()).newPage();
  attachDiagnostics(recipient, "recipient");
  await recipient.goto(url);

  // Reveal the passphrase prompt.
  await recipient.click("#reveal");
  await expect(recipient.locator("#passphrase-row")).toBeVisible({ timeout: 5_000 });

  // First wrong attempt: error shown, prompt still visible.
  await recipient.fill("#passphrase", "wrong-1");
  await recipient.click("#reveal");
  await expect(recipient.locator("#error")).toContainText("Incorrect", { timeout: 5_000 });

  // Second wrong attempt: hits the attempt cap, burns the secret.
  await recipient.fill("#passphrase", "wrong-2");
  await recipient.click("#reveal");
  await expect(recipient.locator("#gone")).toBeVisible({ timeout: 5_000 });

  // The correct passphrase no longer works.
  const fresh = await (await browser.newContext()).newPage();
  await fresh.goto(url);
  await fresh.click("#reveal");
  // Server returns 404 immediately; client never even shows the passphrase row.
  await expect(fresh.locator("#gone")).toBeVisible({ timeout: 5_000 });

  await browser.close();
});

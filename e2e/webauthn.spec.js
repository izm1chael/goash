// Self-share passkey mode. We attach Chromium's virtual WebAuthn
// authenticator via CDP, register a credential on the create page, then
// exfiltrate it and import it into a fresh context to simulate the recipient
// device picking up the same synced passkey.
import { test, expect, chromium } from "@playwright/test";

async function attachAuthenticator(page) {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  return { cdp, authenticatorId };
}

test("self-share passkey: register on A, authenticate on B", async ({ browser }) => {
  const plaintext = "homelab-" + Math.random().toString(36).slice(2);

  // --- device A: sender ------------------------------------------------------
  const ctxA = await browser.newContext();
  const sender = await ctxA.newPage();
  const a = await attachAuthenticator(sender);

  await sender.goto("/");
  await sender.fill("#secret", plaintext);
  await sender.click("summary");
  await sender.check("#use-passkey");
  await sender.click("#submit");

  await expect(sender.locator("#result")).toBeVisible({ timeout: 20_000 });
  const url = await sender.locator("#result-url").inputValue();
  expect(url).toMatch(/\/s\/[0-9a-f-]{36}/);

  // Extract the credential so device B can use the same passkey.
  const { credentials } = await a.cdp.send("WebAuthn.getCredentials", {
    authenticatorId: a.authenticatorId,
  });
  expect(credentials.length).toBe(1);
  const syncedCred = credentials[0];

  // --- device B: recipient ---------------------------------------------------
  const ctxB = await browser.newContext();
  const recipient = await ctxB.newPage();
  const b = await attachAuthenticator(recipient);
  await b.cdp.send("WebAuthn.addCredential", {
    authenticatorId: b.authenticatorId,
    credential: syncedCred,
  });

  await recipient.goto(url);

  // First click: server returns "passkey required" hint; button text changes.
  await recipient.click("#reveal");
  await expect(recipient.locator("#passkey-note")).toBeVisible({ timeout: 5_000 });

  // Second click runs the ceremony and reveals the secret.
  await recipient.click("#reveal");
  await expect(recipient.locator("#secret-out")).toHaveText(plaintext, { timeout: 15_000 });

  // Burned — a fresh recipient with the same passkey now gets 404.
  const ctxC = await browser.newContext();
  const probe = await ctxC.newPage();
  const c = await attachAuthenticator(probe);
  await c.cdp.send("WebAuthn.addCredential", {
    authenticatorId: c.authenticatorId,
    credential: syncedCred,
  });
  await probe.goto(url);
  await probe.click("#reveal");
  await expect(probe.locator("#gone")).toBeVisible({ timeout: 5_000 });
});

test("self-share passkey: device without the synced credential cannot read", async ({ browser }) => {
  const plaintext = "no-sync-" + Math.random().toString(36).slice(2);

  // Sender registers a passkey and creates the secret.
  const sender = await (await browser.newContext()).newPage();
  await attachAuthenticator(sender);
  await sender.goto("/");
  await sender.fill("#secret", plaintext);
  await sender.click("summary");
  await sender.check("#use-passkey");
  await sender.click("#submit");
  await expect(sender.locator("#result")).toBeVisible({ timeout: 20_000 });
  const url = await sender.locator("#result-url").inputValue();

  // Attacker has their own authenticator but no synced credential.
  const attacker = await (await browser.newContext()).newPage();
  await attachAuthenticator(attacker);
  await attacker.goto(url);
  await attacker.click("#reveal");
  await expect(attacker.locator("#passkey-note")).toBeVisible({ timeout: 5_000 });

  // Without the right credential, navigator.credentials.get() returns a
  // credential the server doesn't recognize. Expect an error, not the secret.
  await attacker.click("#reveal");
  // Either an error toast or stays on the prompt — secret must not appear.
  await expect(attacker.locator("#secret-out")).toBeHidden({ timeout: 8_000 });
});

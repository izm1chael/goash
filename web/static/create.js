import {
  bytesToBase64,
  bytesToBase64Url,
  randomBytes,
  generateAesKey,
  deriveAesKey,
  deriveAuthHash,
  encryptString,
} from "/static/crypto.js";
import { registerPasskey } from "/static/passkey.js";

const form = document.getElementById("create-form");
const submitBtn = document.getElementById("submit");
const errorEl = document.getElementById("error");
const resultEl = document.getElementById("result");
const urlInput = document.getElementById("result-url");
const copyBtn = document.getElementById("copy");

function showError(msg) {
  errorEl.textContent = msg;
  errorEl.hidden = false;
}

async function buildPayload(plaintext, passphrase) {
  // Two modes:
  //  - No passphrase: random 32-byte key, embedded in URL fragment.
  //  - Passphrase: derive both an AES-GCM key (encSalt) and an auth hash
  //    (authSalt) from the passphrase. Server never sees the passphrase.
  if (!passphrase) {
    const { key, raw } = await generateAesKey();
    const { ciphertext, iv } = await encryptString(key, plaintext);
    return {
      body: {
        ciphertext: bytesToBase64(ciphertext),
        iv: bytesToBase64(iv),
      },
      fragment: bytesToBase64Url(raw),
    };
  }

  const encSalt = randomBytes(16);
  const authSalt = randomBytes(16);
  const encKey = await deriveAesKey(passphrase, encSalt);
  const authHash = await deriveAuthHash(passphrase, authSalt);
  const { ciphertext, iv } = await encryptString(encKey, plaintext);
  return {
    body: {
      ciphertext: bytesToBase64(ciphertext),
      iv: bytesToBase64(iv),
      encSalt: bytesToBase64(encSalt),
      authSalt: bytesToBase64(authSalt),
      authHash: bytesToBase64(authHash),
    },
    fragment: null,
  };
}

form.addEventListener("submit", async (e) => {
  e.preventDefault();
  errorEl.hidden = true;
  submitBtn.disabled = true;
  submitBtn.textContent = "Encrypting…";

  try {
    const plaintext = document.getElementById("secret").value;
    if (!plaintext) {
      showError("Secret is empty.");
      return;
    }
    const ttlSeconds = parseInt(document.getElementById("ttl").value, 10);
    const passphrase = document.getElementById("passphrase").value;
    const maxViews = parseInt(document.getElementById("max-views").value, 10) || 1;
    const maxAttempts = parseInt(document.getElementById("max-attempts").value, 10) || 3;
    const ipAllow = document.getElementById("ip-allow")?.value?.trim() || "";
    const countryAllow = document.getElementById("country-allow")?.value?.trim() || "";
    const usePasskey = !!document.getElementById("use-passkey")?.checked;

    const { body, fragment } = await buildPayload(plaintext, passphrase);

    const payload = {
      ...body,
      ttlSeconds,
      maxViews,
      maxAttempts,
    };
    if (ipAllow) payload.ipAllowCIDRs = ipAllow;
    if (countryAllow) payload.countryAllow = countryAllow;

    if (usePasskey) {
      submitBtn.textContent = "Registering passkey…";
      payload.webauthnRegistration = await registerPasskey();
    }

    const resp = await fetch("/api/secrets", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (!resp.ok) {
      const errBody = await resp.json().catch(() => ({}));
      showError(errBody.error || `Server returned ${resp.status}.`);
      return;
    }
    const { url } = await resp.json();
    const fullURL = fragment ? `${url}#${fragment}` : url;

    urlInput.value = fullURL;
    form.hidden = true;
    resultEl.hidden = false;
    urlInput.focus();
    urlInput.select();
  } catch (err) {
    showError("Encryption or upload failed: " + (err && err.message ? err.message : err));
  } finally {
    submitBtn.disabled = false;
    submitBtn.textContent = "Create burn link";
  }
});

copyBtn.addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(urlInput.value);
    copyBtn.textContent = "Copied!";
    setTimeout(() => (copyBtn.textContent = "Copy"), 1500);
  } catch {
    urlInput.select();
    document.execCommand && document.execCommand("copy");
  }
});

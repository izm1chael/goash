import {
  bytesToBase64,
  base64ToBytes,
  base64UrlToBytes,
  importAesKey,
  deriveAesKey,
  deriveAuthHash,
  decryptToString,
} from "/static/crypto.js";
import { authenticateWithPasskey } from "/static/passkey.js";

const promptEl = document.getElementById("prompt");
const outputEl = document.getElementById("output");
const goneEl = document.getElementById("gone");
const errorEl = document.getElementById("error");
const revealBtn = document.getElementById("reveal");
const secretOut = document.getElementById("secret-out");
const copyBtn = document.getElementById("copy");
const passphraseRow = document.getElementById("passphrase-row");
const passphraseInput = document.getElementById("passphrase");
const passkeyNote = document.getElementById("passkey-note");
const id = document.querySelector("main").dataset.secretId;

// Set once the server tells us a passphrase is required. Stored so we can
// derive authHash from whatever the user types.
let authSaltBytes = null;
// Set to true the first time the server hints "passkey required". On the
// next click we run the WebAuthn ceremony and retry.
let passkeyRequired = false;

function showError(msg) {
  errorEl.textContent = msg;
  errorEl.hidden = false;
}

function showGone() {
  promptEl.hidden = true;
  goneEl.hidden = false;
}

async function postClaim(authHashBytes, webauthnAssertion) {
  const payload = {};
  if (authHashBytes) payload.authHash = bytesToBase64(authHashBytes);
  if (webauthnAssertion) payload.webauthnAssertion = webauthnAssertion;
  return fetch(`/api/secrets/${encodeURIComponent(id)}/claim`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

async function deriveKeyAndDecrypt(passphrase, encSaltBytes, ciphertextBytes, ivBytes) {
  const key = await deriveAesKey(passphrase, encSaltBytes);
  return decryptToString(key, ciphertextBytes, ivBytes);
}

async function fragmentKeyDecrypt(ciphertextBytes, ivBytes) {
  const fragment = location.hash.slice(1);
  if (!fragment) {
    throw new Error("URL fragment is missing the decryption key.");
  }
  const keyBytes = base64UrlToBytes(fragment);
  const key = await importAesKey(keyBytes);
  return decryptToString(key, ciphertextBytes, ivBytes);
}

revealBtn.addEventListener("click", async () => {
  errorEl.hidden = true;
  revealBtn.disabled = true;
  revealBtn.textContent = "Working…";

  try {
    // Derive authHash if we already know the secret needs a passphrase.
    let authHashBytes = null;
    if (authSaltBytes) {
      const passphrase = passphraseInput.value;
      if (!passphrase) {
        showError("Enter the passphrase to continue.");
        return;
      }
      authHashBytes = await deriveAuthHash(passphrase, authSaltBytes);
    }

    // Run a passkey ceremony if the server has already told us one is needed.
    let assertion = null;
    if (passkeyRequired) {
      revealBtn.textContent = "Touch your passkey…";
      try {
        assertion = await authenticateWithPasskey(id);
      } catch (err) {
        if (err && err.gone) {
          showGone();
          return;
        }
        showError(err && err.message ? err.message : String(err));
        return;
      }
    }

    const resp = await postClaim(authHashBytes, assertion);

    if (resp.status === 404) {
      showGone();
      return;
    }
    if (resp.status === 401) {
      const body = await resp.json().catch(() => ({}));
      if (body.authSalt && !authSaltBytes) {
        // First-time "passphrase required" — show the passphrase field.
        authSaltBytes = base64ToBytes(body.authSalt);
        passphraseRow.hidden = false;
        passphraseInput.focus();
        showError("This secret is protected. Enter the passphrase.");
        return;
      }
      if (body.error === "passkey required" && !passkeyRequired) {
        // First-time "passkey required" — hint the user, then run the
        // ceremony on the next click.
        passkeyRequired = true;
        passkeyNote.hidden = false;
        revealBtn.textContent = "Authenticate with passkey";
        return;
      }
      if (body.error === "passkey authentication failed") {
        showError("Passkey authentication failed. Try again.");
        return;
      }
      // Wrong passphrase. Keep the field visible so the user can retry.
      showError("Incorrect passphrase. Try again.");
      passphraseInput.value = "";
      passphraseInput.focus();
      return;
    }
    if (!resp.ok) {
      const body = await resp.json().catch(() => ({}));
      showError(body.error || `Server returned ${resp.status}.`);
      return;
    }

    const { ciphertext, encSalt, iv } = await resp.json();
    const ciphertextBytes = base64ToBytes(ciphertext);
    const ivBytes = base64ToBytes(iv);

    let plaintext;
    if (authSaltBytes) {
      // Passphrase mode — derive the AES key from passphrase + encSalt.
      const encSaltBytes = base64ToBytes(encSalt);
      plaintext = await deriveKeyAndDecrypt(
        passphraseInput.value,
        encSaltBytes,
        ciphertextBytes,
        ivBytes,
      );
    } else {
      // Fragment-key mode.
      plaintext = await fragmentKeyDecrypt(ciphertextBytes, ivBytes);
    }

    secretOut.textContent = plaintext;
    promptEl.hidden = true;
    outputEl.hidden = false;
  } catch (err) {
    showError("Could not decrypt: " + (err && err.message ? err.message : err));
    console.error(err);
  } finally {
    revealBtn.disabled = false;
    revealBtn.textContent = "Reveal & destroy";
  }
});

copyBtn.addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(secretOut.textContent);
    copyBtn.textContent = "Copied!";
    setTimeout(() => (copyBtn.textContent = "Copy"), 1500);
  } catch {
    /* user can select+copy manually */
  }
});

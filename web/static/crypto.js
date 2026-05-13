// WebCrypto helpers shared by create.js and reveal.js. Everything that touches
// the plaintext lives here so the rest of the page never sees it.

const enc = new TextEncoder();
const dec = new TextDecoder();

function bytesToBase64(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}

function base64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToBase64Url(bytes) {
  return bytesToBase64(bytes)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function base64UrlToBytes(s) {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  return base64ToBytes(s);
}

// PBKDF2 iteration count — matches current OWASP guidance for PBKDF2-SHA256.
const PBKDF2_ITERATIONS = 600000;

function randomBytes(n) {
  return crypto.getRandomValues(new Uint8Array(n));
}

async function importPbkdf2Material(passphrase) {
  return crypto.subtle.importKey(
    "raw",
    enc.encode(passphrase),
    { name: "PBKDF2" },
    false,
    ["deriveKey", "deriveBits"],
  );
}

// deriveAesKey derives an AES-GCM-256 key from passphrase + salt for content
// encryption. Caller controls the salt so the encryption-key and auth-hash
// derivations stay independent.
async function deriveAesKey(passphrase, salt) {
  const material = await importPbkdf2Material(passphrase);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: PBKDF2_ITERATIONS, hash: "SHA-256" },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

// deriveAuthHash derives the 32-byte hash sent to the server for the
// passphrase check. Must use a different salt from deriveAesKey so the
// server-stored value never reveals the encryption key.
async function deriveAuthHash(passphrase, salt) {
  const material = await importPbkdf2Material(passphrase);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations: PBKDF2_ITERATIONS, hash: "SHA-256" },
    material,
    256,
  );
  return new Uint8Array(bits);
}

async function generateAesKey() {
  const raw = crypto.getRandomValues(new Uint8Array(32));
  const key = await crypto.subtle.importKey(
    "raw",
    raw,
    { name: "AES-GCM" },
    false,
    ["encrypt", "decrypt"],
  );
  return { key, raw };
}

async function importAesKey(rawBytes) {
  return crypto.subtle.importKey(
    "raw",
    rawBytes,
    { name: "AES-GCM" },
    false,
    ["decrypt"],
  );
}

async function encryptString(key, plaintext) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, enc.encode(plaintext)),
  );
  return { ciphertext: ct, iv };
}

async function decryptToString(key, ciphertextBytes, ivBytes) {
  const pt = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: ivBytes },
    key,
    ciphertextBytes,
  );
  return dec.decode(pt);
}

export {
  bytesToBase64,
  base64ToBytes,
  bytesToBase64Url,
  base64UrlToBytes,
  randomBytes,
  generateAesKey,
  importAesKey,
  deriveAesKey,
  deriveAuthHash,
  encryptString,
  decryptToString,
};

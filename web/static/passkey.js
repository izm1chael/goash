// Client-side helpers for the self-share passkey flow. Wraps the conversion
// between the JSON shapes the server exchanges and the ArrayBuffer-heavy
// PublicKeyCredential* dictionaries the browser API consumes.

function base64UrlToBytes(s) {
  if (!s) return new Uint8Array();
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToBase64Url(buf) {
  const b = new Uint8Array(buf);
  let s = "";
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// Inflate a server-issued CredentialCreationOptions JSON into the structures
// the WebAuthn API requires (challenge + user.id + excludeCredentials.id as
// ArrayBuffers).
function inflateCreationOptions(opts) {
  const pk = { ...opts.publicKey };
  pk.challenge = base64UrlToBytes(pk.challenge);
  pk.user = { ...pk.user, id: base64UrlToBytes(pk.user.id) };
  if (Array.isArray(pk.excludeCredentials)) {
    pk.excludeCredentials = pk.excludeCredentials.map((c) => ({
      ...c,
      id: base64UrlToBytes(c.id),
    }));
  }
  return pk;
}

function inflateRequestOptions(opts) {
  const pk = { ...opts.publicKey };
  pk.challenge = base64UrlToBytes(pk.challenge);
  if (Array.isArray(pk.allowCredentials)) {
    pk.allowCredentials = pk.allowCredentials.map((c) => ({
      ...c,
      id: base64UrlToBytes(c.id),
    }));
  }
  return pk;
}

// Serialize a navigator.credentials.create() result into the JSON shape the
// go-webauthn library expects on the server.
function serializeAttestation(cred) {
  return {
    id: cred.id,
    rawId: bytesToBase64Url(cred.rawId),
    type: cred.type,
    response: {
      clientDataJSON: bytesToBase64Url(cred.response.clientDataJSON),
      attestationObject: bytesToBase64Url(cred.response.attestationObject),
    },
    clientExtensionResults: cred.getClientExtensionResults
      ? cred.getClientExtensionResults()
      : {},
    authenticatorAttachment: cred.authenticatorAttachment || undefined,
  };
}

function serializeAssertion(cred) {
  return {
    id: cred.id,
    rawId: bytesToBase64Url(cred.rawId),
    type: cred.type,
    response: {
      clientDataJSON: bytesToBase64Url(cred.response.clientDataJSON),
      authenticatorData: bytesToBase64Url(cred.response.authenticatorData),
      signature: bytesToBase64Url(cred.response.signature),
      userHandle: cred.response.userHandle
        ? bytesToBase64Url(cred.response.userHandle)
        : null,
    },
    clientExtensionResults: cred.getClientExtensionResults
      ? cred.getClientExtensionResults()
      : {},
    authenticatorAttachment: cred.authenticatorAttachment || undefined,
  };
}

// Run a full passkey registration ceremony. Returns
// {sessionID, response} ready to embed in the /api/secrets request.
async function registerPasskey() {
  const beginResp = await fetch("/api/passkey/register-begin", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: "{}",
  });
  if (!beginResp.ok) {
    throw new Error("Could not start passkey registration");
  }
  const { sessionID, options } = await beginResp.json();
  const cred = await navigator.credentials.create({
    publicKey: inflateCreationOptions(options),
  });
  if (!cred) throw new Error("Passkey registration cancelled");
  return { sessionID, response: serializeAttestation(cred) };
}

// Run a full passkey authentication ceremony for the given secret ID.
async function authenticateWithPasskey(secretID) {
  const beginResp = await fetch(`/api/secrets/${encodeURIComponent(secretID)}/auth-begin`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: "{}",
  });
  if (beginResp.status === 404) {
    const e = new Error("This secret is no longer available.");
    e.gone = true;
    throw e;
  }
  if (!beginResp.ok) {
    throw new Error("Could not start passkey authentication");
  }
  const { sessionID, options } = await beginResp.json();
  const cred = await navigator.credentials.get({
    publicKey: inflateRequestOptions(options),
  });
  if (!cred) throw new Error("Passkey authentication cancelled");
  return { sessionID, response: serializeAssertion(cred) };
}

export {
  registerPasskey,
  authenticateWithPasskey,
};

import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { webcrypto } from "node:crypto";
import { replayWithVaultAuth } from "../src/replay-bridge.mjs";

const { subtle } = webcrypto;
const TAG = "web-bot-auth";
const WELL_KNOWN = "/.well-known/http-message-signatures-directory";

function b64(bytes) {
  return Buffer.from(bytes).toString("base64");
}

function b64url(bytes) {
  return Buffer.from(bytes).toString("base64url");
}

async function thumbprint(jwk) {
  const canonical = JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x });
  const digest = await subtle.digest("SHA-256", new TextEncoder().encode(canonical));
  return b64url(digest);
}

function buildSignatureBase({ authority, method, path, signatureAgent, params }) {
  return [
    `"@authority": ${authority}`,
    `"@method": ${method.toUpperCase()}`,
    `"@path": ${path || "/"}`,
    `"signature-agent": ${signatureAgent}`,
    `"@signature-params": ${params}`,
  ].join("\n");
}

async function signRequest(keyPair, method, url, signatureAgentUrl) {
  const u = new URL(url);
  const now = Math.floor(Date.now() / 1000);
  const expires = now + 300;
  const pubJwk = await subtle.exportKey("jwk", keyPair.publicKey);
  const kid = await thumbprint(pubJwk);
  const nonce = b64(webcrypto.getRandomValues(new Uint8Array(32)));
  const agentHeader = `"${signatureAgentUrl}"`;
  const params = `("@authority" "@method" "@path" "signature-agent");created=${now};expires=${expires};keyid="${kid}";nonce="${nonce}";tag="${TAG}"`;
  const base = buildSignatureBase({
    authority: u.host,
    method,
    path: u.pathname || "/",
    signatureAgent: agentHeader,
    params,
  });
  const sig = new Uint8Array(
    await subtle.sign({ name: "Ed25519" }, keyPair.privateKey, new TextEncoder().encode(base))
  );
  return {
    "Signature-Agent": agentHeader,
    "Signature-Input": `sig1=${params}`,
    Signature: `sig1=:${b64(sig)}:`,
  };
}

function parseSigInput(header) {
  const match = /^sig1=(\([^)]+\);.*)$/.exec(header || "");
  if (!match) return null;
  const params = match[1];
  const kidMatch = /keyid="([^"]+)"/.exec(params);
  const tagMatch = /tag="([^"]+)"/.exec(params);
  const expMatch = /expires=(\d+)/.exec(params);
  return {
    params,
    keyid: kidMatch?.[1] ?? null,
    tag: tagMatch?.[1] ?? null,
    expires: expMatch ? Number(expMatch[1]) : null,
  };
}

function parseSigBytes(header) {
  const match = /^sig1=:([A-Za-z0-9+/=]+):$/.exec(header || "");
  if (!match) return null;
  return Buffer.from(match[1], "base64");
}

function listen(server) {
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      resolve(`http://127.0.0.1:${port}`);
    });
  });
}

function close(server) {
  return new Promise((resolve) => server.close(resolve));
}

test("vault-signed replay verifies active agent, strips cookies, and fails closed on revoke", async () => {
  const keyPair = await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const pubJwk = await subtle.exportKey("jwk", keyPair.publicKey);
  const kid = await thumbprint(pubJwk);
  let revoked = false;
  const vaultToken = "test-vault-token";

  // 1. Mock key directory (/.well-known/http-message-signatures-directory)
  const directoryServer = http.createServer((req, res) => {
    if (req.url !== WELL_KNOWN) {
      res.writeHead(404).end();
      return;
    }
    const keys = revoked
      ? []
      : [{ kty: pubJwk.kty, crv: pubJwk.crv, x: pubJwk.x, kid, use: "sig" }];
    res.writeHead(200, { "content-type": "application/http-message-signatures-directory+json" });
    res.end(JSON.stringify({ keys }));
  });
  const directoryOrigin = await listen(directoryServer);

  // 2. Mock Auth Your Agent vault (private key stays here; exposes POST /sign)
  const vaultServer = http.createServer(async (req, res) => {
    if (req.method !== "POST" || req.url !== "/sign") {
      res.writeHead(404).end();
      return;
    }
    if (req.headers.authorization !== `Bearer ${vaultToken}`) {
      res.writeHead(401).end("unauthorized");
      return;
    }
    let raw = "";
    for await (const chunk of req) raw += chunk;
    const { method, url } = JSON.parse(raw);
    const headers = await signRequest(keyPair, method, url, directoryOrigin);
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify(headers));
  });
  const vaultUrl = await listen(vaultServer);

  // 3. Mock target site with Web Bot Auth verifier
  const appServer = http.createServer(async (req, res) => {
    const sigAgent = req.headers["signature-agent"];
    const sigInput = req.headers["signature-input"];
    const sig = req.headers["signature"];
    const sawCookie = Boolean(req.headers.cookie);

    if (!sigAgent || !sigInput || !sig) {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ outcome: "unsigned", sawCookie }));
      return;
    }

    const parsed = parseSigInput(sigInput);
    const sigBytes = parseSigBytes(sig);
    const agentOrigin = sigAgent.replace(/^"|"$/g, "");
    if (!parsed || !sigBytes || parsed.tag !== TAG) {
      res.writeHead(401, { "content-type": "application/json" });
      res.end(JSON.stringify({ outcome: "invalid", sawCookie }));
      return;
    }

    const dirRes = await fetch(new URL(WELL_KNOWN, agentOrigin));
    const dirJson = await dirRes.json();
    const matchKey = (dirJson.keys || []).find((k) => k.kid === parsed.keyid);
    if (!matchKey) {
      res.writeHead(403, { "content-type": "application/json" });
      res.end(JSON.stringify({ outcome: "unverified", reason: "key not in directory", sawCookie }));
      return;
    }

    const imported = await subtle.importKey("jwk", matchKey, { name: "Ed25519" }, false, ["verify"]);
    const base = buildSignatureBase({
      authority: req.headers.host,
      method: req.method,
      path: new URL(req.url, `http://${req.headers.host}`).pathname,
      signatureAgent: sigAgent,
      params: parsed.params,
    });

    const ok = await subtle.verify(
      { name: "Ed25519" },
      imported,
      sigBytes,
      new TextEncoder().encode(base)
    );

    res.writeHead(ok ? 200 : 401, { "content-type": "application/json" });
    res.end(JSON.stringify({ outcome: ok ? "verified" : "invalid", agent: agentOrigin, sawCookie }));
  });
  const appUrl = await listen(appServer);

  try {
    // Case 1: Active vault-signed replay -> verified, Cookie header stripped
    const okRes = await replayWithVaultAuth({
      method: "GET",
      url: `${appUrl}/api/orders`,
      headers: { Cookie: "session=should-not-be-forwarded" },
      vaultUrl,
      vaultToken,
    });
    assert.equal(okRes.status, 200);
    assert.deepEqual(JSON.parse(okRes.body), {
      outcome: "verified",
      agent: directoryOrigin,
      sawCookie: false,
    });

    // Case 2: Unsigned request -> unsigned
    const unsignedRes = await fetch(`${appUrl}/api/orders`);
    assert.equal((await unsignedRes.json()).outcome, "unsigned");

    // Case 3: Tampered signature -> invalid
    const tamperedRes = await replayWithVaultAuth({
      method: "GET",
      url: `${appUrl}/api/orders`,
      vaultUrl,
      vaultToken,
      signRequest: async (args) => {
        const real = await signRequest(keyPair, args.method, args.url, directoryOrigin);
        return { ...real, Signature: `sig1=:${b64(new Uint8Array(64))}:` };
      },
    });
    assert.equal(tamperedRes.status, 401);
    assert.equal(JSON.parse(tamperedRes.body).outcome, "invalid");

    // Case 4: Revoked agent (empty key list) -> fails closed (unverified)
    revoked = true;
    const revokedRes = await replayWithVaultAuth({
      method: "GET",
      url: `${appUrl}/api/orders`,
      vaultUrl,
      vaultToken,
    });
    assert.equal(revokedRes.status, 403);
    assert.equal(JSON.parse(revokedRes.body).outcome, "unverified");
  } finally {
    await Promise.all([close(directoryServer), close(vaultServer), close(appServer)]);
  }
});

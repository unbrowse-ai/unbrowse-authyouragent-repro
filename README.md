# unbrowse-authyouragent-repro

Public collaboration repo to bridge **Unbrowse** local HTTP route replay with **Auth Your Agent** per-request Web Bot Auth (RFC 9421) signing.

## Goal

When a site supports Web Bot Auth / Auth Your Agent:

1. Unbrowse learns a route on the target site locally.
2. Instead of sending cookies from the local browser jar, the replay step asks the Auth Your Agent **vault** to sign each outgoing request (or execute the signed fetch) using the vault's Ed25519 key.
3. The private key stays inside the vault. Neither Unbrowse nor agent code ever receives it.
4. The target site verifies `Signature-Agent`, `Signature-Input`, and `Signature` against `/.well-known/http-message-signatures-directory` and classifies the call as `verified`, `invalid`, `unverified`, or `unsigned`.
5. Revoking the agent empties its key directory so replay fails closed immediately.

## Architecture

```text
Unbrowse local replay
   │
   │  1. Request signature for (method, url) — no private key leaves vault
   ▼
Auth Your Agent Vault (holds Ed25519 key + phone approval)
   │  returns: Signature-Agent, Signature-Input, Signature
   ▼
Unbrowse replay bridge (strips local Cookie header, attaches RFC 9421 headers)
   │
   │  2. Replay learned HTTP request
   ▼
Target App (verifies via /.well-known/http-message-signatures-directory)
   └──► verified | invalid | unverified | unsigned
```

## Open contract question (Vault signing interface)

Today, `authyouragent`'s `vault/broker.py` signs outgoing browser requests inside Chromium via CDP (`Fetch.requestPaused` -> `webbotauth.sign_request(...)`), and does not yet expose an HTTP signing or signed-replay endpoint on `ROUTES` (`127.0.0.1:7801`).

Two candidate interfaces for the vault seam:

- **Option A (`POST /sign`)**: Local node sends `{ method, url }` with its vault token; vault checks revocation/approval policy and returns `{ "Signature-Agent", "Signature-Input", "Signature" }`. Unbrowse replays the HTTP request directly with those headers.
- **Option B (`POST /fetch` / signed proxy)**: Local node sends the learned route request `{ method, url, headers, body }` to the vault; vault signs and executes the request so both signing and phone approval stay behind one boundary.

`src/replay-bridge.mjs` currently models Option A (`POST /sign`) so we have a concrete working harness ready to adapt to whichever endpoint shape James prefers.

## Run the local end-to-end smoke test

Requires Node 22+ (tested on Node 24, zero external dependencies):

```bash
npm test
```

The test (`test/repro.test.mjs`) spins up three local servers:

1. A mock `/.well-known/http-message-signatures-directory` key directory (supports revocation -> empty key list).
2. A mock vault (`POST /sign`) holding an Ed25519 keypair and signing `("@authority" "@method" "@path" "signature-agent")` per RFC 9421 / Web Bot Auth.
3. A mock target app verifying signatures against the directory and returning `verified`, `invalid`, `unverified`, or `unsigned`.

It verifies:
- Active vault-signed replay returns `verified` and never forwards `Cookie` headers.
- Unsigned replay returns `unsigned`.
- Tampered signature returns `invalid`.
- Revoked agent (empty key directory) fails closed as `unverified`.

## Live repro checklist

- [ ] Target minimal test app URL (deployed with `webbotauth.Verifier` / `web-bot-auth`)
- [ ] Throwaway account on the test app
- [ ] Dedicated test agent `Signature-Agent` directory URL
- [ ] Vault signing endpoint example (`POST /sign` or `POST /fetch`)
- [ ] Shared repro window for phone approvals
- [ ] End-to-end replay trace through Unbrowse local node

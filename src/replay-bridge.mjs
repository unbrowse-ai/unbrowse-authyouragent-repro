/**
 * Replay bridge prototype: asks an Auth Your Agent vault to sign each outgoing
 * HTTP request (RFC 9421 / Web Bot Auth) and replays the learned route without
 * forwarding borrowed browser cookies.
 */

/**
 * Request per-call Web Bot Auth headers from a vault signing endpoint.
 * Private keys stay inside the vault; only the signature headers come back.
 */
export async function requestVaultSignature({
  vaultUrl,
  vaultToken,
  method,
  url,
  fetchImpl = fetch,
}) {
  const endpoint = new URL("/sign", vaultUrl).toString();
  const headers = { "content-type": "application/json" };
  if (vaultToken) headers.authorization = `Bearer ${vaultToken}`;

  const res = await fetchImpl(endpoint, {
    method: "POST",
    headers,
    body: JSON.stringify({
      method: String(method).toUpperCase(),
      url,
    }),
  });

  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new Error(`Vault signing failed (${res.status}): ${text}`);
  }

  const signed = await res.json();
  for (const required of ["Signature-Agent", "Signature-Input", "Signature"]) {
    if (typeof signed?.[required] !== "string" || !signed[required]) {
      throw new Error(`Vault response missing required header: ${required}`);
    }
  }
  return signed;
}

/**
 * Strip cookie headers and attach per-request RFC 9421 Web Bot Auth headers,
 * then execute the replayed HTTP call.
 */
export async function replayWithVaultAuth({
  method = "GET",
  url,
  headers = {},
  body,
  vaultUrl,
  vaultToken,
  signRequest = requestVaultSignature,
  fetchImpl = fetch,
}) {
  const cleanHeaders = {};
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === "cookie") continue;
    cleanHeaders[k] = v;
  }

  const authHeaders = await signRequest({
    vaultUrl,
    vaultToken,
    method,
    url,
    fetchImpl,
  });

  const mergedHeaders = {
    ...cleanHeaders,
    "Signature-Agent": authHeaders["Signature-Agent"],
    "Signature-Input": authHeaders["Signature-Input"],
    Signature: authHeaders.Signature,
  };

  const res = await fetchImpl(url, {
    method: String(method).toUpperCase(),
    headers: mergedHeaders,
    body,
  });

  return {
    status: res.status,
    headers: Object.fromEntries(res.headers.entries()),
    body: await res.text(),
  };
}

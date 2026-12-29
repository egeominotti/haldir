/**
 * Haldir Deceptive WAF Bridge — Cloudflare Worker (zero external dependencies).
 *
 * Relays authenticated Cloudflare WAF / Firewall alerts, one JSON object for each request, to Haldir's
 * CONTROL-PLANE admin listener (`POST /_haldir/ingest/waf-alert`) signed with
 * `X-Haldir-Signature-256: sha256=<lowercase-hex>` using Web Crypto HMAC-SHA256. The time is signed
 * too (`X-Haldir-Timestamp`), so a recorded request is worth nothing after 5 minutes.
 *
 * Security & Transport Requirements:
 *   - NEVER expose Haldir's control-plane admin listener (127.0.0.1:9090) directly
 *     to the public internet.
 *   - `HALDIR_ADMIN_URL` MUST be HTTPS over a private or authenticated tunnel
 *     (e.g., Cloudflare Tunnel `cloudflared` + Access/mTLS, or Tailscale/WireGuard
 *     HTTPS proxy). Plain `http://` is rejected for non-loopback hosts.
 *   - The tunnel or proxy in front of the admin listener MUST send `Host: 127.0.0.1:9090`.
 *     Haldir answers any other host name with 421 (DNS-rebinding guard), and this Worker then
 *     reports `502` with `"upstream_status": 421`. cloudflared: set
 *     `originRequest: { httpHostHeader: "127.0.0.1:9090" }` on the ingress rule. Caddy: use
 *     `header_up Host {upstream_hostport}`. nginx: `proxy_set_header Host 127.0.0.1:9090;`.
 *     Tailscale: put one of these local proxies between `tailscale serve` and Haldir.
 *   - NEVER commit or hardcode secret literals in `wrangler.toml` or source code.
 *
 * Provision secrets via Wrangler:
 *   wrangler secret put HALDIR_INGEST_SECRET
 *   wrangler secret put CLOUDFLARE_BRIDGE_TOKEN
 *
 * Example `wrangler.toml`:
 *   name = "haldir-cloudflare-waf-bridge"
 *   main = "deploy/proxies/cloudflare-waf-bridge.js"
 *   compatibility_date = "2026-01-01"
 *
 *   [vars]
 *   HALDIR_ADMIN_URL = "https://haldir-admin.internal.example.com"
 *   # Optional: "tarpit" (default) or "drop"
 *   # HALDIR_DEFAULT_ACTION = "tarpit"
 *
 * Inbound authentication (required on every POST to this Worker):
 *   - `cf-webhook-auth: <CLOUDFLARE_BRIDGE_TOKEN>` (Cloudflare Notifications), OR
 *   - `Authorization: Bearer <CLOUDFLARE_BRIDGE_TOKEN>`
 *
 * Outbound JSON schema (strictly matches `crates/haldir-http/src/waf_bridge.rs`
 * with `#[serde(deny_unknown_fields)]`):
 *   { "source": "cloudflare", "rule_id": "...", "category": "...",
 *     "client_ip": "...", "action": "tarpit"|"drop", "uri": "..."|null }
 *
 * An event without a client address (a test message, an aggregate notification) is answered with
 * 202 `{"status":"ignored"}` and never relayed: `cf-connecting-ip` names the webhook's sender, not
 * an attacker.
 */

const WAF_INGEST_PATH = "/_haldir/ingest/waf-alert";
const MAX_BODY_BYTES = 64 * 1024;
const MAX_META_CHARS = 128;
const MAX_URI_CHARS = 512;
const UPSTREAM_TIMEOUT_MS = 5000;
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);
const IPV4_OCTET_RE = /^(?:0|[1-9]\d{0,2})$/;
const IPV6_HEXTET_RE = /^[0-9a-fA-F]{1,4}$/;
const TEXT_ENCODER = new TextEncoder();

export default {
  async fetch(request, env) {
    if (request.method !== "POST") {
      return jsonResponse(405, { error: "method not allowed" }, { Allow: "POST" });
    }

    const ingestSecret = readNonEmptySecret(env, "HALDIR_INGEST_SECRET");
    const bridgeToken = readNonEmptySecret(env, "CLOUDFLARE_BRIDGE_TOKEN");
    const adminBaseUrl = readEnvString(env, "HALDIR_ADMIN_URL");
    if (!ingestSecret || !bridgeToken || !adminBaseUrl) {
      return jsonResponse(500, { error: "bridge secrets or HALDIR_ADMIN_URL not configured" });
    }

    const endpoint = resolveHaldirEndpoint(adminBaseUrl);
    if (!endpoint) {
      return jsonResponse(500, {
        error: "HALDIR_ADMIN_URL must be an https:// URL (or loopback http:// for local dev)",
      });
    }

    const providedToken = extractBridgeToken(request);
    if (!providedToken || !(await timingSafeEqualStrings(providedToken, bridgeToken))) {
      return jsonResponse(
        401,
        { error: "unauthorized" },
        { "WWW-Authenticate": 'Bearer realm="haldir-waf-bridge"' },
      );
    }

    const bodyResult = await readBoundedText(request, MAX_BODY_BYTES);
    if (bodyResult.error) {
      return jsonResponse(bodyResult.status, { error: bodyResult.error });
    }

    let rawEvent;
    try {
      rawEvent = JSON.parse(bodyResult.text);
    } catch {
      return jsonResponse(400, { error: "invalid JSON body" });
    }
    if (!isPlainObject(rawEvent)) {
      return jsonResponse(400, { error: "JSON body must be an object" });
    }

    const src = isPlainObject(rawEvent.data) ? rawEvent.data : rawEvent;
    if (!hasClientIpField(src) && !hasClientIpField(rawEvent)) {
      return jsonResponse(202, { status: "ignored", reason: "no client_ip" });
    }

    if (letThrough(src) || letThrough(rawEvent)) {
      return jsonResponse(202, { status: "ignored", reason: "request was let through" });
    }

    const alertPayload = buildWafAlertPayload(rawEvent, env);
    if (!alertPayload) {
      return jsonResponse(400, { error: "missing or invalid client_ip" });
    }

    const alertBytes = TEXT_ENCODER.encode(JSON.stringify(alertPayload));
    if (alertBytes.byteLength > MAX_BODY_BYTES) {
      return jsonResponse(413, { error: "serialized alert exceeds 64 KiB limit" });
    }

    const timestamp = String(Math.floor(Date.now() / 1000));
    const signature = await signRequest(ingestSecret, timestamp, alertBytes);

    let upstream;
    try {
      upstream = await fetch(endpoint, {
        method: "POST",
        redirect: "manual",
        headers: {
          "Content-Type": "application/json",
          "X-Haldir-Timestamp": timestamp,
          "X-Haldir-Signature-256": signature,
        },
        body: alertBytes,
        signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
      });
    } catch {
      return jsonResponse(502, { error: "haldir admin ingest unreachable" });
    }

    if (!upstream.ok) {
      try {
        await upstream.body?.cancel();
      } catch {
        // Ignore stream cancellation errors.
      }
      return jsonResponse(502, {
        error: "haldir admin ingest rejected alert",
        upstream_status: upstream.status,
      });
    }

    const ack = await readHaldirAck(upstream, alertPayload);
    return jsonResponse(202, ack);
  },
};

function readNonEmptySecret(env, key) {
  if (!env || typeof env[key] !== "string" || env[key].trim().length === 0) {
    return "";
  }
  return env[key];
}

function readEnvString(env, key) {
  if (!env || typeof env[key] !== "string") {
    return "";
  }
  return env[key].trim();
}

function resolveHaldirEndpoint(rawBaseUrl) {
  let url;
  try {
    url = new URL(rawBaseUrl);
  } catch {
    return null;
  }
  if (url.username || url.password) {
    return null;
  }
  const isHttps = url.protocol === "https:";
  const isLoopbackHttp =
    url.protocol === "http:" && LOOPBACK_HOSTS.has(url.hostname.toLowerCase());
  if (!isHttps && !isLoopbackHttp) {
    return null;
  }
  url.search = "";
  url.hash = "";
  const cleanPath = url.pathname.replace(/\/+$/, "");
  url.pathname = cleanPath.endsWith(WAF_INGEST_PATH)
    ? cleanPath
    : `${cleanPath}${WAF_INGEST_PATH}`;
  return url.toString();
}

function extractBridgeToken(request) {
  const auth = request.headers.get("authorization");
  if (auth) {
    const match = /^Bearer\s+(.+)$/i.exec(auth.trim());
    if (match) {
      const token = match[1].trim();
      if (token.length > 0) {
        return token;
      }
    }
  }
  const cfToken = request.headers.get("cf-webhook-auth");
  if (cfToken && cfToken.trim().length > 0) {
    return cfToken.trim();
  }
  return "";
}

async function timingSafeEqualStrings(a, b) {
  const ephemeralKey = crypto.getRandomValues(new Uint8Array(32));
  const key = await crypto.subtle.importKey(
    "raw",
    ephemeralKey,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const [macA, macB] = await Promise.all([
    crypto.subtle.sign("HMAC", key, TEXT_ENCODER.encode(a)),
    crypto.subtle.sign("HMAC", key, TEXT_ENCODER.encode(b)),
  ]);
  const viewA = new Uint8Array(macA);
  const viewB = new Uint8Array(macB);
  let diff = viewA.length ^ viewB.length;
  for (let i = 0; i < viewA.length; i += 1) {
    diff |= viewA[i] ^ viewB[i];
  }
  return diff === 0;
}

async function signRequest(secret, timestamp, bodyBytes) {
  const head = TEXT_ENCODER.encode(`v2\n${timestamp}\nPOST\n${WAF_INGEST_PATH}\n`);
  const signed = new Uint8Array(head.byteLength + bodyBytes.byteLength);
  signed.set(head);
  signed.set(bodyBytes, head.byteLength);
  const key = await crypto.subtle.importKey(
    "raw",
    TEXT_ENCODER.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const digest = await crypto.subtle.sign("HMAC", key, signed);
  const hex = Array.from(new Uint8Array(digest), (byte) =>
    byte.toString(16).padStart(2, "0"),
  ).join("");
  return `sha256=${hex}`;
}

async function readBoundedText(request, maxBytes) {
  const contentLength = request.headers.get("content-length");
  if (contentLength !== null) {
    const declared = Number(contentLength);
    if (Number.isFinite(declared) && declared > maxBytes) {
      return { status: 413, error: "payload too large" };
    }
  }

  if (!request.body) {
    return { status: 400, error: "empty request body" };
  }

  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        return { status: 413, error: "payload too large" };
      }
      chunks.push(value);
    }
  } catch {
    return { status: 400, error: "failed to read request body" };
  }

  if (total === 0) {
    return { status: 400, error: "empty request body" };
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }

  try {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(merged);
    return { text };
  } catch {
    return { status: 400, error: "request body must be valid UTF-8" };
  }
}

function hasClientIpField(event) {
  return [event.client_ip, event.ip, event.ClientIP, event.clientIP].some(
    (value) => value !== undefined && value !== null && value !== "",
  );
}

function buildWafAlertPayload(rawEvent, env) {
  const src = isPlainObject(rawEvent.data) ? rawEvent.data : rawEvent;

  const clientIp = normalizeClientIp(
    firstNonEmptyString(
      src.client_ip,
      src.ip,
      src.ClientIP,
      src.clientIP,
      rawEvent.client_ip,
      rawEvent.ip,
      rawEvent.ClientIP,
      rawEvent.clientIP,
    ),
  );
  if (!clientIp) {
    return null;
  }

  const ruleId = clampString(
    firstNonEmptyId(
      src.rule_id,
      src.RuleID,
      src.ruleId,
      src.policy_id,
      src.alert_type,
      rawEvent.rule_id,
      rawEvent.RuleID,
      rawEvent.ruleId,
      rawEvent.alert_type,
      "cf-waf",
    ),
    MAX_META_CHARS,
  );

  const category = clampString(
    firstNonEmptyString(
      src.category,
      src.Category,
      src.source_service,
      src.WAFMessage,
      src.kind,
      rawEvent.category,
      rawEvent.Category,
      rawEvent.source_service,
      "waf",
    ),
    MAX_META_CHARS,
  );

  // Cloudflare firewall actions ("block", "managed_challenge", "log") map to Haldir's
  // silent "tarpit" unless "drop" is explicitly requested via event or HALDIR_DEFAULT_ACTION.
  const action = resolveHaldirAction(
    firstNonEmptyString(src.haldir_action, rawEvent.haldir_action),
    firstNonEmptyString(src.action, src.Action, rawEvent.action, rawEvent.Action),
    readEnvString(env, "HALDIR_DEFAULT_ACTION"),
  );

  const rawUri = firstNonEmptyString(
    src.uri,
    src.ClientRequestURI,
    src.ClientRequestPath,
    src.path,
    rawEvent.uri,
    rawEvent.ClientRequestURI,
    rawEvent.ClientRequestPath,
    rawEvent.path,
  );
  const uri = rawUri ? clampString(rawUri, MAX_URI_CHARS) : null;

  // Strictly match `WafAlertRequest` (`#[serde(deny_unknown_fields)]`).
  return {
    source: "cloudflare",
    rule_id: ruleId,
    category,
    client_ip: clientIp,
    action,
    uri,
  };
}

/** Cloudflare also reports requests that a rule let pass, and visitors who solved a challenge. */
function letThrough(event) {
  const action = firstNonEmptyString(event.action, event.Action).toLowerCase();
  return ["allow", "skip", "bypass"].includes(action) || /(_solved|_bypassed)$/.test(action);
}

function resolveHaldirAction(explicitHaldirAction, eventAction, defaultAction) {
  const normalizedExplicit = explicitHaldirAction.toLowerCase();
  if (normalizedExplicit === "drop" || normalizedExplicit === "tarpit") {
    return normalizedExplicit;
  }
  const normalizedEvent = eventAction.toLowerCase();
  if (normalizedEvent === "drop" || normalizedEvent === "tarpit") {
    return normalizedEvent;
  }
  return defaultAction.toLowerCase() === "drop" ? "drop" : "tarpit";
}

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function firstNonEmptyString(...values) {
  for (const val of values) {
    if (typeof val === "string") {
      const trimmed = val.trim();
      if (trimmed.length > 0) {
        return trimmed;
      }
    }
  }
  return "";
}

function firstNonEmptyId(...values) {
  for (const val of values) {
    if (typeof val === "string") {
      const trimmed = val.trim();
      if (trimmed.length > 0) {
        return trimmed;
      }
    } else if (typeof val === "number" && Number.isInteger(val)) {
      return String(val);
    }
  }
  return "";
}

function clampString(value, maxChars) {
  return value.length <= maxChars ? value : value.slice(0, maxChars);
}

function isValidIpv4(ip) {
  const parts = ip.split(".");
  if (parts.length !== 4) {
    return false;
  }
  return parts.every((part) => IPV4_OCTET_RE.test(part) && Number(part) <= 255);
}

function isValidIpv6(ip) {
  if (!ip || ip.includes("%") || ip.includes(":::")) {
    return false;
  }
  const halves = ip.split("::");
  if (halves.length > 2) {
    return false;
  }

  const countGroups = (segment, allowTrailingIpv4) => {
    if (segment === "") {
      return 0;
    }
    const parts = segment.split(":");
    let count = 0;
    for (let i = 0; i < parts.length; i += 1) {
      const part = parts[i];
      if (allowTrailingIpv4 && i === parts.length - 1 && part.includes(".")) {
        if (!isValidIpv4(part)) {
          return -1;
        }
        count += 2;
      } else if (IPV6_HEXTET_RE.test(part)) {
        count += 1;
      } else {
        return -1;
      }
    }
    return count;
  };

  if (halves.length === 1) {
    return countGroups(halves[0], true) === 8;
  }
  const left = countGroups(halves[0], false);
  const right = countGroups(halves[1], true);
  if (left < 0 || right < 0) {
    return false;
  }
  return left + right < 8;
}

function normalizeClientIp(raw) {
  if (typeof raw !== "string") {
    return null;
  }
  const candidate = raw.trim();
  if (candidate.startsWith("[") && candidate.endsWith("]")) {
    const inner = candidate.slice(1, -1);
    return isValidIpv6(inner) ? inner : null;
  }
  if (isValidIpv4(candidate) || isValidIpv6(candidate)) {
    return candidate;
  }
  return null;
}

async function readHaldirAck(upstream, alertPayload) {
  try {
    const body = await upstream.json();
    if (isPlainObject(body) && typeof body.status === "string" && typeof body.action === "string") {
      return {
        status: body.status,
        action: body.action,
        client_ip: typeof body.client_ip === "string" ? body.client_ip : alertPayload.client_ip,
      };
    }
  } catch {
    // Ignore non-JSON 2xx bodies and return a minimal acknowledgement.
  }
  return {
    status: "accepted",
    action: alertPayload.action,
    client_ip: alertPayload.client_ip,
  };
}

function jsonResponse(status, body, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...extraHeaders,
    },
  });
}

// Alien Agent ID — OAuth2 refresh-token exchange.
//
// The vault can hold an `oauth2` credential: a long-lived refresh token plus the
// client credentials and token endpoint needed to mint short-lived access
// tokens. The proxy calls `refreshAccessToken` at injection time, caches the
// result in memory, and materializes it as `Authorization: Bearer <access>`.
//
// The agent never sees the refresh token, the client secret, or the access
// token — only the credential name in its request URL. This module does the one
// network call (RFC 6749 §6) and parses the response; the proxy owns caching,
// expiry, and persistence of a rotated refresh token.

import fs from "node:fs/promises";
import http from "node:http";
import https from "node:https";

const TOKEN_TIMEOUT_MS = 30 * 1000;

export class OAuthError extends Error {
  constructor(message, { oauthError = null, status = null, refusals = null, publicCode = null } = {}) {
    super(message);
    this.name = "OAuthError";
    this.oauthError = oauthError; // RFC 6749 §5.2 error code, e.g. "invalid_grant"
    this.status = status; // HTTP status from the token endpoint, if any
    // The endpoint's refusal fields, each bounded and redacted; read by
    // isDeadRefreshToken only.
    this.refusals = refusals;
    // `oauthError` when it is safe to show: redacted and shaped like a code.
    this.publicCode = publicCode;
  }
}

// POST an application/x-www-form-urlencoded body and read the whole response.
// Follows no redirects; the token endpoint is a fixed URL. http is only reached
// for loopback endpoints (local dev / tests) — see store.mjs validation.
function postForm(urlString, formBody, timeoutMs) {
  return new Promise((resolve, reject) => {
    let url;
    try {
      url = new URL(urlString);
    } catch (err) {
      reject(new OAuthError(`Bad token endpoint URL: ${err.message}`));
      return;
    }
    const client = url.protocol === "https:" ? https : http;
    const payload = Buffer.from(formBody, "utf8");
    const req = client.request(
      {
        protocol: url.protocol,
        hostname: url.hostname,
        port: url.port || (url.protocol === "https:" ? 443 : 80),
        method: "POST",
        path: `${url.pathname}${url.search}`,
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Accept: "application/json",
          "Content-Length": payload.length,
        },
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          clearTimeout(timer);
          resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString("utf8") });
        });
        res.on("error", fail);
      },
    );
    const timer = setTimeout(() => {
      fail(new Error(`no answer within ${timeoutMs} ms`));
      req.destroy();
    }, timeoutMs);
    function fail(err) {
      clearTimeout(timer);
      reject(new OAuthError(`Token endpoint unreachable: ${err.message}`));
    }
    req.on("error", fail);
    req.end(payload);
  });
}

// Standard codes for a fault of the client or the request, never of the token.
const NOT_A_DEAD_TOKEN = new Set([
  "invalid_client",
  "invalid_request",
  "invalid_scope",
  "unauthorized_client",
  "unsupported_grant_type",
]);

// Some token endpoints refuse a dead refresh token with their own code or text
// instead of `invalid_grant`. `_`, `-` and spaces all separate words, so a code
// (`invalid_refresh_token`) and prose ("Refresh token not found") read alike.
// A match followed by "request" or "for this client" is a request or client
// fault, not a dead token.
const NOT_THE_TOKEN = String.raw`(?![a-z])(?![\s_-]+(?:requests?|for[\s_-]+(?:this|the|that)[\s_-]+client)(?![a-z]))`;
const DEAD_REFRESH_TOKEN = [
  new RegExp(
    String.raw`(?<![a-z])(invalid|expired|revoked|unknown|bad|incorrect)[\s_-]+refresh[\s_-]?tokens?` + NOT_THE_TOKEN,
    "i",
  ),
  new RegExp(
    String.raw`(?<![a-z])refresh[\s_-]?tokens?[\s_-]+(?:passed[\s_-]+)?(?:(?:is|was|has|have|are)[\s_-]+(?:been[\s_-]+)?)?(?:invalid|expired|revoked|incorrect|not[\s_-]+valid|not[\s_-]+found|no[\s_-]+longer[\s_-]+valid|already[\s_-]+been[\s_-]+used|does[\s_-]+not[\s_-]+exist)` +
      NOT_THE_TOKEN,
    "i",
  ),
];

const REFUSAL_MAX = 500;
const DETAIL_MAX = 200;
const CODE_SHAPE = /^[A-Za-z0-9_.-]{1,64}$/;

/**
 * Whether a refresh failure means the refresh token itself is dead, so only
 * a re-mint helps: `invalid_grant`, or a 400/401/403 whose code or one refusal
 * field on its own names the refresh token dead. A 2xx whose body carries an
 * `error` counts as a 400: some token endpoints refuse that way.
 */
export function isDeadRefreshToken(err) {
  if (!(err instanceof OAuthError)) return false;
  if (err.oauthError === "invalid_grant") return true;
  if (NOT_A_DEAD_TOKEN.has(err.oauthError)) return false;
  const refused =
    err.status === 400 || err.status === 401 || err.status === 403 || (err.status >= 200 && err.status < 300);
  if (!refused) return false;
  const fields = [err.oauthError, ...(err.refusals ?? [err.message])];
  return fields.some((field) => field && DEAD_REFRESH_TOKEN.some((re) => re.test(field)));
}

/**
 * Exchange a refresh token for a fresh access token (RFC 6749 §6).
 *
 * Returns { accessToken, expiresInSec, refreshToken|null }. `refreshToken` is
 * only set when the server rotated it (the caller should then persist it).
 * Throws OAuthError on transport failure, a non-2xx response, or a body that
 * carries an `error` field — with `.oauthError` set so the caller can single
 * out `invalid_grant` (refresh token revoked/expired → re-mint needed).
 */
export async function refreshAccessToken({
  tokenEndpoint,
  clientId,
  clientSecret = null,
  refreshToken,
  scope = null,
  timeoutMs = TOKEN_TIMEOUT_MS,
}) {
  const form = new URLSearchParams();
  form.set("grant_type", "refresh_token");
  form.set("refresh_token", refreshToken);
  form.set("client_id", clientId);
  if (clientSecret) form.set("client_secret", clientSecret);
  if (scope) form.set("scope", scope);

  const { status, body } = await postForm(tokenEndpoint, form.toString(), timeoutMs);

  let parsed = null;
  if (body) {
    try {
      parsed = JSON.parse(body);
    } catch {
      // Non-JSON body — fall through to the status-based error below.
    }
  }

  if (status < 200 || status >= 300 || (parsed && parsed.error)) {
    // A refusal can echo what was sent, raw or form-encoded; nothing of it
    // leaves unredacted.
    const secrets = [
      ...new Set(
        [refreshToken, clientSecret]
          .filter(Boolean)
          .flatMap((v) => [v, encodeURIComponent(v), new URLSearchParams({ v }).toString().slice(2)]),
      ),
    ].sort((a, b) => b.length - a.length);
    const redact = (v) => secrets.reduce((out, secret) => out.split(secret).join("[redacted]"), v);
    const text = (v) => (typeof v === "string" && v ? v : null);
    const nested = parsed?.error && typeof parsed.error === "object" ? parsed.error : null;
    const oauthError = text(parsed?.error) || text(nested?.code);
    const fields =
      parsed && typeof parsed === "object"
        ? [
            oauthError,
            text(parsed.error_description),
            text(parsed.message),
            text(nested?.message),
            text(nested?.error_description),
          ]
        : [text(body)];
    const refusals = fields.filter(Boolean).map((v) => redact(v).slice(0, REFUSAL_MAX));
    const code = oauthError && redact(oauthError);
    const publicCode = code && CODE_SHAPE.test(code) ? code : null;
    const detail = redact(
      text(parsed?.error_description) || text(nested?.message) || oauthError || `HTTP ${status}`,
    ).slice(
      0,
      DETAIL_MAX,
    );
    throw new OAuthError(`Token refresh failed: ${detail}`, {
      oauthError: code,
      status,
      refusals,
      publicCode,
    });
  }

  if (!parsed || typeof parsed.access_token !== "string") {
    throw new OAuthError("Token refresh response missing access_token", { status });
  }

  // `expires_in` is seconds (RFC 6749 §5.1). Absent → assume a conservative
  // short life so the proxy re-refreshes soon rather than injecting a stale one.
  const expiresInSec = Number.isFinite(parsed.expires_in) ? Number(parsed.expires_in) : 300;

  return {
    accessToken: parsed.access_token,
    expiresInSec,
    refreshToken: typeof parsed.refresh_token === "string" ? parsed.refresh_token : null,
  };
}

/**
 * Load the per-connector client-secret config a host passes at daemon spawn:
 * a JSON object mapping clientId → clientSecret.
 *
 * These are PLATFORM secrets (the OAuth app's client_secret), which
 * deliberately never enter the vault: a vault credential for a
 * platform-managed connector carries only the user's refresh token, so N
 * tenant vaults never hold N copies of a company secret and rotation means
 * rewriting one file and respawning — not rewriting every vault.
 *
 * The file must be private (mode 0600 — no group/other bits); it is named by
 * path (flag or env), so the secret itself never appears on argv.
 */
export async function loadOauthSecretsFile(filePath) {
  const stat = await fs.stat(filePath);
  if (process.platform !== "win32" && (stat.mode & 0o077) !== 0) {
    throw new Error(
      `oauth secrets file ${filePath} must not be group/world accessible (chmod 600 it)`,
    );
  }
  let parsed;
  try {
    parsed = JSON.parse(await fs.readFile(filePath, "utf8"));
  } catch (err) {
    throw new Error(`oauth secrets file ${filePath} is not valid JSON: ${err.message}`);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(
      `oauth secrets file ${filePath} must be a JSON object mapping clientId to clientSecret`,
    );
  }
  for (const [clientId, secret] of Object.entries(parsed)) {
    if (typeof secret !== "string" || !secret) {
      throw new Error(
        `oauth secrets file ${filePath}: entry '${clientId}' must be a non-empty string`,
      );
    }
  }
  // Null prototype so a clientId like "__proto__" can never resolve to
  // something inherited instead of a configured secret.
  return Object.assign(Object.create(null), parsed);
}

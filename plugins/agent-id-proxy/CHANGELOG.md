# @alien-id/agent-id-proxy

This package is `private` and listed in `.changeset/ignore`, so changesets never versions or
publishes it and cannot generate this file. Notable changes are recorded here by hand.

## 7.2.0

### Minor Changes

- `reload` waits for the OAuth refreshes in flight (up to 25 s), writes every rotated
  refresh token, also one an earlier write failed on, and reports what is left in
  `unpersisted` and `inFlight`. A second `reload` started during the first answers for
  itself. Its default `--timeout` is now 40000 ms.

  A rotated refresh token goes to the record that held the token it replaced, so a
  credential renamed during its refresh keeps it, and one re-authorized meanwhile is not
  overwritten. A request looked up before its credential was removed or renamed starts no
  refresh any more: it is answered `credential_not_found`.

  The proxy writes `vault.enc` under the vault lock. A token request takes at most 30 s.
  `close()`, and with it SIGTERM, finishes the refreshes in flight and writes their tokens
  before the vault is wiped; `stop` now waits up to 50000 ms by default.

- Opt-in data-plane authentication: `--auth-token-file <path>` makes the proxy
  require `X-Agent-Id-Proxy-Token` (constant-time compared) on every data-plane
  request and CONNECT, refused with 401 before any vault access. The token file
  must be 0600 and hold printable ASCII, both checked before the vault is opened.
  The header is stripped before forwarding upstream in both data-plane modes.
  Repeated refusals are coalesced in the access log — one line per minute with a
  suppressed count — so an unauthenticated caller cannot grow the log at will;
  the count a window ends on is written out by the next log entry, or by
  `close()`, as `auth_failed_suppressed`, so a flood that simply stops still
  leaves a record.
  A CORS preflight is never relayed upstream: auth runs first, so an
  unauthenticated preflight is refused with 401 like any other request, and an
  authenticated one (or any preflight when auth is off) is answered locally with
  403 `cross_origin_refused` and no `Access-Control-Allow-*`.
  
  The CONNECT tunnel now also runs the SSRF guard the forwarded path has always
  run — link-local (incl. cloud metadata), unspecified and multicast targets are
  refused with 403 `upstream_blocked`, as are loopback/RFC1918/ULA targets under
  `--block-private-hosts`, for literal addresses and for hostnames that resolve
  into a blocked range. Its target must be authority-form (`host:port`, numeric
  port in range): a malformed one is refused with 400 `bad_request` instead of
  throwing out of the handler. On an idle-locked vault the tunnel self-reopens
  only where a request would — the auto-unlock path with the control plane off;
  with the control plane on the unlock stays the owner's decision and the tunnel
  is refused with 401 `vault_locked`.

- Self-reopen for unattended deployments: when the vault was unlocked via the
  agent-key slot, the proxy can reopen it without a restart — a credential
  written after spawn is picked up on next use (one reopen + retry on a miss),
  and an idle lock without the control plane recovers on the next request.
  Consent/control-plane behavior is unchanged. Every write to `vault.enc` — a
  rotated OAuth refresh token, and phone pairing — now goes through a handle
  re-read from disk, and is refused when the vault cannot be re-read, so a write
  can no longer erase credentials another process added since the proxy started
  (a refused rotation stays in the in-memory cache and is logged; a refused
  pairing answers `409 vault_reread_unavailable`). The replaced handle is locked
  (no second decrypted copy in the heap) and its cached OAuth refresh tokens are
  dropped so a re-authorized credential's new refresh token wins, while still-valid
  access tokens are kept — a reopen costs no extra token-endpoint round trips.

### Patch Changes

- An oauth2 refresh refused because the refresh token is dead now surfaces as
  401 `oauth_refresh_token_invalid` even when the token endpoint uses its own
  error code instead of `invalid_grant`: a 400, 401 or 403 whose code, or one
  refusal field on its own (`error`, `error_description`, `message` or a
  plain-text body), names the refresh token invalid, expired, revoked,
  incorrect, not valid, not found, no longer valid, already used or nonexistent
  counts too (`invalid_refresh_token`, GitHub's `bad_refresh_token`, "Refresh
  token not found"), unless the text goes on to name a request or the client
  ("Invalid refresh token request", "… invalid for this client"); a nested `error`
  object's `code` and `message` are read as well. `invalid_client`, `invalid_request`, `invalid_scope`,
  `unauthorized_client`, `unsupported_grant_type` and 5xx answers stay 502
  `oauth_refresh_failed`. A 2xx whose body carries an `error`
  (`{"ok":false,"error":"invalid_refresh_token"}`) is read like a 400.
- A refresh failure never echoes the refresh token or client secret back:
  both, raw and form-encoded, are redacted from the provider's refusal before any of it reaches the
  answer, the detail is capped at 200 characters, and the provider's code is
  named in the 401 message only when it is shaped like a code. A non-string
  `error` is no longer printed as `[object Object]`.
- A client that hangs up no longer leaves its upstream call running. When the
  client closes its connection before the answer is fully written — before the
  upstream's head arrives, while the body (an event stream included) is
  streaming, or while its own request body is uploading — the proxy aborts the
  upstream request and frees its socket at once, instead of holding it until
  the upstream answers. A request whose client left while it waited (an unlock,
  consent, an oauth2 refresh, a buffered body) is never sent upstream, and a
  CONNECT whose client left while the vault reopened or the target was being
  dialed never opens or keeps the upstream connection, and a CONNECT client
  that resets its connection during that wait no longer crashes the proxy with
  an unhandled `ECONNRESET`. The access log records
  such a request once, with `error: "client_left"` and the upstream's status,
  or 499 when no answer had begun. A client that stays sees no change.

# Credential Vault + Proxy

How Alien Agent ID lets an AI agent authenticate to external services **without ever seeing the credential value**.

- The **vault** (`plugins/agent-id-vault/`) holds typed, domain-scoped credential records in a single encrypted file with a LUKS-style slot construction.
- The **proxy** (`plugins/agent-id-proxy/`) holds the unlocked vault in memory, accepts HTTP requests on localhost, and injects credentials into outbound requests by type. The agent calls a local URL that names the credential and the upstream host; the proxy forwards over real HTTPS.

Companion docs:
- [vault-proxy-mvp-proposal.md](../documentation/agent-id/vault-proxy-mvp-proposal.md) — design proposal (locked decisions + deferred items)
- [Vault skill](../plugins/agent-id-vault/skills/agent-id-vault/SKILL.md) — operator-facing CLI reference
- [Proxy skill](../plugins/agent-id-proxy/skills/agent-id-proxy/SKILL.md) — operator-facing CLI reference
- [Clean-room demo](../examples/clean-room-demo/) — consumer-facing skill: how an agent *uses* vaulted credentials (starts the proxy, calls the service, phone-approved unlock) without ever seeing a secret

---

## Why

An AI agent's transcript, prompt cache, tool-call envelopes, and stdout are all potentially logged or replayable. Anywhere a credential value enters that path, it's compromised. The agent must be able to **identify** the credential it wants to use without ever **reading** its value.

The trust boundary:

```
+---------+    cred name    +---------+   real auth   +-----------+
|  Agent  | --------------> |  Proxy  | ------------> | Upstream  |
| (Claude |    (in URL or   |  (sep.  |  (HTTPS, full |  service  |
|  Code,  |    AgentVault   |  proc)  |   credential) |           |
|  MCP,   |    stub)        |         |               |           |
|  curl)  | <-------------- +---------+ <------------ +-----------+
              response                    response
```

- Agent sees: credential **names**, request URLs, response bodies.
- Proxy sees: vault ciphertext on disk, decryption keys in process memory only, real credentials at injection time.
- Vault on disk: opaque ciphertext, copyable between machines.

---

## For AI Agents: The Proxy Interface

AI agents should not handle credentials, API keys, or OAuth2 tokens. Instead, they interact with the proxy using a **credential-naming contract**.

### The URL Contract

To make an authenticated request, the agent replaces the upstream HTTPS URL with a local proxy URL:

```
http://localhost:48771/<credential-name>/<upstream-host>/<path>
```

- **credential-name**: the vault name of the credential to use (e.g. `github-pat`, `openai-key`).
- **upstream-host**: the real host (and optional port) of the target service (e.g. `api.github.com`, `api.openai.com`).
- **path**: the rest of the URL, including query parameters.

**Example: GitHub API**

| | URL |
|---|---|
| Upstream | `https://api.github.com/user` |
| Proxy call | `http://localhost:48771/github-pat/api.github.com/user` |

**Example: OpenAI**

| | URL |
|---|---|
| Upstream | `https://api.openai.com/v1/chat/completions` |
| Proxy call | `http://localhost:48771/openai-key/api.openai.com/v1/chat/completions` |

### Mental Model Shift

- **Old way**: *"I need my GitHub PAT to call this API. I will add `Authorization: Bearer ghp_xxx` to my request."*
- **New way**: *"I want to use the `github-pat` credential to talk to `api.github.com`. I will send the request to the proxy."*

The agent never sees the token value, never manages refresh cycles, never handles `401` responses due to expired tokens. The proxy handles the auth mechanism (Bearer, Basic, OAuth2 refresh) transparently.

### Rules for Agents

1. **No secrets in prompts.** Never ask the user for a key. Never print a key to stdout or a transcript.
2. **Use named credentials.** Only reference names present in the vault (e.g. `openai-key`, `github-pat`). If you need a new credential, ask the user to add it via `agent-id-vault add`.
3. **Trust the proxy.** If the proxy returns `403 host_not_allowed`, the credential is not scoped for that domain — don't try to work around it. If you get `401 vault_locked`, the proxy needs to be restarted or unlocked.

### When the proxy can't help: env-var injection

The proxy only covers tools that make HTTP requests you can redirect. For CLIs
and SDKs that authenticate from **environment variables** (e.g. the `modal`
client via `MODAL_TOKEN_ID`/`MODAL_TOKEN_SECRET`, or `AWS_*`), use
**`agent-id-vault exec`** instead — it materializes named credential fields into
a child process's environment and runs it, with inherited stdio:

```bash
agent-id-vault exec \
  --env MODAL_TOKEN_ID=modal-token.username \
  --env MODAL_TOKEN_SECRET=modal-token.password \
  -- modal run job.py
```

Same naming contract as the proxy — the agent references credentials by name —
but a **weaker boundary**: `exec` does not itself write the value to disk, argv,
or its own stdout, yet the child runs with inherited stdio, so a command that
prints its environment hands the secret back to the transcript. Use `exec` only
for a *trusted* env-var-auth tool, never one that echoes its env. The proxy
(which never gives the agent the value) is the stronger path whenever the tool
speaks HTTP.

---

## Vault: portable format

One file at `~/.agent-id/vault.enc`. LUKS-style: a random master key encrypts the credential payload (AES-256-GCM). The master key is wrapped into one or more **slots**, each holding a different way to derive a key-encryption key (KEK).

```
+---------------------------------------------------+
| header: magic, version, cipher                    |
+---------------------------------------------------+
| slot 0  type=passphrase                           |
|   KEK = scrypt(passphrase, salt, N=32768, r=8)    |
|   wrapped_mk = AES-256-GCM(KEK, master_key)       |
+---------------------------------------------------+
| slot 1  type=agent-key  (optional, fast unlock)   |
|   KEK = HKDF-SHA256(agent_ed25519_sk, salt)       |
|   wrapped_mk = AES-256-GCM(KEK, master_key)       |
+---------------------------------------------------+
| slot 2  type=mobile     (phone-approved unlock)   |
|   KEK = HKDF(ECDH(ephemeral, device_enclave_pk))  |
|   wrapped_mk = AES-256-GCM(KEK, master_key)       |
+---------------------------------------------------+
| slot 3  type=owner-approval (SSO-escrowed unlock) |
|   KEK = random 32 bytes, escrowed with the SSO    |
|   (slot stores only an opaque keyRef, never KEK)  |
|   wrapped_mk = AES-256-GCM(KEK, master_key)       |
+---------------------------------------------------+
| payload: AES-256-GCM(master_key, credentials.json)|
+---------------------------------------------------+
```

Slots 0–1 are **startup** unlock (below); slots 2–3 are **re-unlock-while-running** approvals driven over the control plane ([Re-unlock without restart](#re-unlock-without-restart-the-control-plane)).

### Two unlock paths

1. **Agent-key slot (fast, unattended).** The proxy on the agent's own machine loads the main key from `~/.agent-id/keys/main.json`, HKDF-derives the KEK, and unwraps the master key in microseconds. No human in the loop. This is the default startup path on the machine that owns the agent identity.

2. **Passphrase slot (portable, attended).** scrypt-derive the KEK from the passphrase + slot salt; ~300 ms. Used the first time on a new machine, on shared agents, or as the recovery path if the agent key is rotated. The passphrase is entered via the **trusted-input channel** (`/dev/tty` on POSIX) so it never enters the agent's stdin pipe or transcript.

### Portability

The file is already AEAD-encrypted at rest — copy it to a second machine and `agent-id-vault import` accepts it. Type the passphrase once. Optionally `rekey add-agent-key` to bind the new machine's agent key in for unattended unlock from then on. Cloud backup is safe to the strength of the passphrase (scrypt N=32768 ≈ 30 ms/guess on commodity hardware).

### Migration from v4

v4.0.0 vaults used a single HKDF-derived key from the agent's main key — non-portable, no passphrase, no slots. `agent-id-vault migrate` reads the old per-credential files, generates a new master key, builds the slot construction, and writes `vault.enc`. The legacy directory is renamed to `vault.bak/`. Migrated records get the placeholder allowlist `["UNCONFIGURED.invalid"]` — the proxy refuses to inject them until real domains are attached via `agent-id-vault add`.

---

## Credential records

Each record carries:

```json
{
  "name": "github-pat",
  "type": "bearer",
  "domains": ["*.github.com", "api.github.com"],
  "upstreamScheme": "https",
  "description": "GitHub PAT for repo operations",
  "createdAt": 1779723989946,
  "updatedAt": 1779723989946,
  "lastUsedAt": null,
  "value": "ghp_xxx..."
}
```

- `name`: stub identifier (`[a-zA-Z0-9._-]{1,64}`). What the agent puts in URLs / stubs.
- `type`: how to materialize the credential into a request (see table below).
- `domains`: required, non-empty. Default-deny — the proxy refuses to inject anywhere not on this list. Supports literal hostnames and `*.<suffix>` wildcards.
- `upstreamScheme`: `"https"` (default) or `"http"` for legacy/internal services reachable over plain HTTP.
- Type-specific fields: `value` (bearer/header/query/cookie), `username`+`password` (basic), `headerName` (header), `paramName` (query), `cookieName` (cookie), `secret`+`period`+`digits`+`algorithm` (totp), `cookies` (cookie-jar), `otpHeader` (totp), `tokenEndpoint`+`clientId`+`refreshToken`+`clientSecret?`+`scope?` (oauth2).

### Materialization table

| Type | Where the credential ends up |
|---|---|
| `bearer` | `Authorization: Bearer <value>` |
| `basic` | `Authorization: Basic <b64(user:pass)>` |
| `header` | `<headerName>: <value>` |
| `query` | URL query param `<paramName>=<value>` |
| `cookie` | `Cookie: <cookieName>=<value>` (appended to existing Cookie) |
| `cookie-jar` | `Cookie: k1=v1; k2=v2; …` (appended) |
| `totp` | `<otpHeader \|\| X-OTP-Code>: <6-digit RFC 6238 code>` |
| `oauth2` | `Authorization: Bearer <access token>` — refreshed on demand from the stored refresh token |
| `solana-keypair` | ed25519 signature filled into the `sendTransaction` JSON-RPC body |
| `evm-keypair` | `eth_sendTransaction` → signed EIP-1559 `eth_sendRawTransaction`; `eth_signTypedData_v4` → an EIP-712 signature, answered locally |

#### oauth2: refresh-on-demand

An `oauth2` credential stores a long-lived refresh token plus the client
credentials and token endpoint needed to mint short-lived access tokens. On each
request the proxy serves a cached access token, or — when it is missing or within
60 s of expiry — POSTs `grant_type=refresh_token` to `tokenEndpoint` (RFC 6749
§6), caches the result, and injects it as a bearer. Concurrent requests for the
same credential share one in-flight refresh, and one token request takes at most
30 s. A rotated refresh token is written back to the record that held the token it
replaced, whatever that record is called by then, and never over a newer grant.
A dead refresh token surfaces as
`401 oauth_refresh_token_invalid` — re-mint the token. Dead means `invalid_grant`,
or a 400, 401 or 403 (or a 2xx whose body carries an `error`) whose code or one
refusal field names the refresh token invalid, expired, revoked, incorrect, not
found or already used (`invalid_refresh_token`, `bad_refresh_token`, "Refresh
token not found"). The client and request codes (`invalid_client`,
`invalid_request`, `invalid_scope`, `unauthorized_client`,
`unsupported_grant_type`) and text that goes on to name a request or the client
("… refresh token request", "… for this client") never count. Any other
token-endpoint failure is `502 oauth_refresh_failed`. The agent sees none of this — only the
credential name in its URL. `tokenEndpoint` must be `https` (loopback allowed for
local dev). URL-rewrite mode only; the legacy stub path cannot do the async
refresh. Cached access tokens are zeroed on idle-lock.

### Wallet credentials: keys that are BORN in the vault

`solana-keypair` and `evm-keypair` records are not imported — they are
**generated inside the vault process** by `agent-id-vault generate` and sealed
(`exportable: false`):

- `generate` prints only the public address (`publicKey` base58 for Solana,
  EIP-55 `address` for EVM). `list` carries it too.
- `show` redacts the private key; `add` refuses the type outright. There is no
  code path that emits the key material.
- The only way to *use* the key is transaction signing inside the proxy, gated
  by the record's RPC-host allowlist.

```bash
agent-id-vault generate --name sol-hot --type solana-keypair \
  --domains api.mainnet-beta.solana.com
# → Address: A2Rc…Tpzk   (the seed never leaves the vault)

agent-id-vault generate --name polygon-hot --type evm-keypair \
  --domains polygon-bor-rpc.publicnode.com
# → Address: 0x1135…485f
```

At request time the credential materializes **inside the JSON-RPC body**, not
in a header:

- **Solana** — the agent submits a normal `sendTransaction` carrying an
  *unsigned* transaction (base58/base64 per the request's own `encoding`); the
  proxy fills every signature slot whose account key matches the vaulted key
  and forwards. Legacy and v0 messages are supported; existing co-signatures
  (e.g. an x402 facilitator fee-payer) are preserved — partial signing works.
  All other methods (`getBalance`, `getLatestBlockhash`, …) pass through.
- **EVM** — the agent submits `eth_sendTransaction` with an explicit tx object
  (`chainId`, `nonce`, `gas`, `maxFeePerGas`, `maxPriorityFeePerGas`,
  `to`/`value`/`data`); the proxy signs an EIP-1559 transaction (RFC 6979
  deterministic ECDSA, low-s) and forwards it as `eth_sendRawTransaction`. A
  `from` field, if present, must equal the credential address.

- **EVM typed data** — `eth_signTypedData_v4` is answered by the proxy itself:
  it signs the EIP-712 payload and returns the signature, and nothing reaches
  the upstream. This is **default-deny**. A record signs typed data only for
  the rules in its `typedDataAllowlist`, each naming a primary type and the
  whole domain (`name`, `version`, `chainId`, `verifyingContract`, `salt` —
  every field the payload's domain carries, and no other). A transaction is
  bounded by its chain, its gas and the RPC allowlist; a typed-data signature
  is bounded only by the contract that reads it, and a token permit hands a
  balance to whoever holds the signature, so a key signs none it was not
  told to. `eth_accounts` answers the credential's address. `personal_sign`,
  `eth_sign`, `eth_signTransaction` and typed data v1/v3 are refused rather
  than forwarded. Rules are set at `generate` (`--typed-data-allowlist`) or
  with `agent-id-vault set-typed-data`, where adding a rule needs the owner's
  confirmation on the secure prompt and removing one does not.

The agent-visible artifacts — request URLs, unsigned transactions, signatures,
tx hashes — are all public-by-design data (they land on chain anyway). The
access log records `solana_signed` / `evm_signed` events with signatures / tx
hashes and `evm_typed_data_signed` with the digest, never key material.

A process that holds the vault itself and broadcasts on its own — a supervisor
carrying out an action its owner just approved — asks for one signature at a
time instead: `agent-id-vault wallet-sign --name N --transaction | --typed-data`
reads the payload as JSON on stdin and answers `{raw, hash, from}` or
`{signature, digest, address}`. It applies the same record rules as the proxy,
signs nothing for a read-only (`access: ro`) wallet, and never prints the key.

An EVM wallet record also carries three settings that only its owner writes:
`withdrawalAllowlist`, the accounts its funds may leave to (`[{address, label}]`),
`dailySpendLimitUsd`, the most it may trade in 24 hours, and `refundAddresses`,
where funds sent in from another chain go back to when the swap that carries
them fails (`[{chain, address}]`, one per chain). Each is typed by the owner on
the secure prompt (`agent-id-vault set-withdrawal --name N`,
`agent-id-vault set-daily-limit --name N`,
`agent-id-vault set-refund --name N --chain CODE`); no flag carries an address
or a figure in, so an agent can raise the card and can remove an entry
(`--remove`, `--clear`) and cannot add one. These are not signing constraints:
the vault signs a transaction without knowing where the money inside a contract
call ends up or what a trade is worth, so it keeps the settings, lists them, and
leaves holding to them to the process that carries out the trades.

See `examples/solana-transfer-via-proxy.mjs` for the full agent-side flow
(blockhash → build unsigned → submit via proxy → confirm), verified end-to-end
on Solana and Polygon mainnet.

---

## Proxy: two request shapes

The proxy listens on `127.0.0.1:48771` by default. It supports two request shapes; **URL-rewrite is the recommended path for new code**.

### Mode 1 — URL-rewrite (recommended, universal)

The agent calls a local URL that names the credential and the upstream:

```
http://<proxy>/<credname>/<upstream-host>/<path...>
```

The proxy:

1. Parses `<credname>`, validates it.
2. Looks up the credential in the vault. Missing → `400 credential_not_found`.
3. Parses `<upstream-host>` (may include `:port`).
4. Validates the host against `cred.domains`. Mismatch → `403 host_not_allowed`.
5. Builds `https://<upstream-host>/<path>` (or `http://` if `cred.upstreamScheme == "http"`).
6. Materializes the credential into the request based on its type.
7. Rewrites `Host`; strips `Origin` and `Referer` (which leak the proxy's localhost URL).
8. Forwards over real HTTPS using `https.request`. The system CA bundle verifies the upstream cert — **no TLS interception on our side, no local CA, no trust-store install.**

The proxy is the HTTPS client. The agent stops doing TLS to upstream entirely.

```bash
# GitHub
curl http://localhost:48771/github-pat/api.github.com/user

# OpenAI
curl -X POST http://localhost:48771/openai-key/api.openai.com/v1/chat/completions \
  -H 'Content-Type: application/json' -d '{...}'

# Internal service over plain HTTP (set upstreamScheme=http on the credential)
curl http://localhost:48771/intra-tok/intranet.corp.example/api/v2/things
```

### Mode 2 — HTTP_PROXY stub injection (legacy, HTTP only)

For agents that want the transparent `HTTP_PROXY` env path. The agent writes `AgentVault <name>` markers in headers or query parameters; the proxy substitutes them. Only works for plain HTTP upstream — HTTPS would require TLS MITM, which is out of scope.

```bash
export HTTP_PROXY=http://127.0.0.1:48771
curl -H 'Authorization: AgentVault github-pat' http://api.example.com/foo
```

New code should prefer Mode 1. Mode 2 stays for backward compatibility.

### CONNECT handling

`CONNECT <host>:<port>` tunnels are forwarded transparently — no MITM, no injection. Stubs left inside an HTTPS CONNECT tunnel will be sent to upstream untouched. The tunnel is not a way around the perimeter, though: it enforces the same gates the request path does.

- **Authority-form target only.** The target must be `host:port` with a numeric port in range (RFC 9110 §9.3.6). Anything else — no port, a non-numeric port, an empty host — is refused with `400`, `X-AgentVault-Proxy-Error: bad_request`, before anything else happens.
- **Token.** With `--auth-token-file` the tunnel needs the same token every request needs (`401`, `unauthorized`).
- **SSRF guard.** It runs on the CONNECT target too, by literal address and by resolved name (`403`, `upstream_blocked`).
- **Locked vault.** The tunnel gets the same treatment a request gets, under the same gate: with the control plane **off** and the agent-key unlock path wired, the proxy re-opens its own vault and the tunnel proceeds; with the control plane **on**, re-unlocking is the owner's decision, and since a tunnel has no parked-request path to wait in, it is refused with `401`, `vault_locked`. Self-reopen never stands in for an approval.

Every refusal carries the machine-readable code in `X-AgentVault-Proxy-Error` and a zero-length body, so a tunnel client can tell them apart without parsing prose.

---

## Data-plane authentication (`--auth-token-file`)

By default the data plane trusts anything that can reach its port. Loopback is a weak boundary wherever the network namespace is shared — a container, or a machine that also runs a browser rendering untrusted pages. `--auth-token-file` closes that:

```bash
# a random token, readable only by the account running the proxy
head -c 32 /dev/urandom | base64 | tr -d '=+/' > ~/.agent-id-proxy-token
chmod 600 ~/.agent-id-proxy-token
agent-id-proxy start --auth-token-file ~/.agent-id-proxy-token
```

Every data-plane request **and every CONNECT** must then present the token in the `X-Agent-Id-Proxy-Token` header; without it the answer is `401 {error: "unauthorized"}` (`401 Unauthorized` / `unauthorized` on a tunnel):

```bash
curl -H "X-Agent-Id-Proxy-Token: $(cat ~/.agent-id-proxy-token)" \
  http://localhost:48771/github-pat/api.github.com/user
```

Notes:

- **A file, not a flag value** — argv is world-readable on a shared box. The file must not be group/world accessible (the proxy refuses to start otherwise), must be non-empty, and must hold printable ASCII (an HTTP header value cannot carry anything else; a multi-byte character would 401 every request with no diagnostic, so it is refused at startup instead).
- **Checked before everything** — before the lock check and its self-reopen, before routing, the vault, the approval flow, or any upstream socket. An unauthenticated caller can only be refused, never observe or drive proxy state.
- **Never forwarded.** The header is stripped from every upstream request, in both modes, whether or not authentication is enabled.
- **Bounded logging.** Refusals are coalesced: the first of a window is logged verbatim, the rest are counted, and the count is written out with the next log entry (or when the proxy closes) as `auth_failed_suppressed` — so an unauthenticated flood cannot grow the log one line per request, and no refusal goes unrecorded either.
- The control plane is unaffected: it has always had its own bearer token.

---

## Idle auto-lock

After `--idle-timeout` (default **12 h**, 1Password parity) of no traffic, the proxy zeroes the master key **and the whole decrypted credential payload** (every bearer/cookie/password and wallet private key) from process memory. A subsequent request to a locked vault doesn't hard-fail: if the vault carries a re-unlock slot (mobile or owner-approval) and the control plane is on, the request **parks** and an approval re-unlocks it without restarting (see the next section). With the control plane off (`--no-control`) and the vault unlocked at start through the **agent key**, the proxy **re-opens the vault itself** and the request proceeds — the agent-key slot is the one unlock method that needs no human, so repeating it later needs none either (see "Self-reopen" below). Otherwise it returns `401 {error: "vault_locked"}` and the proxy must be restarted:

```bash
agent-id-proxy stop && agent-id-proxy start --passphrase-file ~/.agent-id-pass
```

Override:

```bash
agent-id-proxy start --idle-timeout 30m       # tighter
agent-id-proxy start --idle-timeout never     # disable, for unattended agents
```

`agent-id-proxy status` reports the configured `idleTimeout`.

---

## Self-reopen (agent-key unlock only)

An unattended proxy — a supervisor spawning one daemon per principal, vault auto-unlocked through the agent-key slot — can re-open its own vault, because that slot needs no human. Wired **only** when the startup unlock actually used the agent key (never after `--unlock-form`, `--no-agent-key`, a passphrase or a passkey), it covers two cases:

- **A credential written after start.** A `credential_not_found` triggers one vault re-read and one retry of the same lookup, so a credential another process added to `vault.enc` (e.g. `agent-id-vault add` after an out-of-band OAuth flow) is picked up on next use. Concurrent misses share a single re-read.
- **Its own idle lock, with `--no-control`.** The next request — or CONNECT tunnel — re-opens instead of answering `401 vault_locked`. With the control plane on, a request parks for an owner approval exactly as before and a tunnel (which has nowhere to park) is refused: self-reopen never replaces a consent/approval flow, on either entrance. Note the corollary: with the control plane on and **no** approver slot in the vault (nothing paired, no owner-approval slot), a locked proxy answers `401 no_unlock_method` and stays locked — self-reopen is not consulted there. Pair a device, or run that proxy with `--no-control`.

**Every write to `vault.enc` holds the vault lock and goes through a handle re-read under it.** `save()` re-encrypts the whole in-memory payload, so a write from a handle that is behind would erase everything another process added since — including a vault-generated wallet key that exists nowhere else. The lock is `vault.enc.lock`, taken by the CLI and the proxy alike around read, change and save. It names its holder by pid and start time, so one left by a killed process is taken over; a writer waits up to 10 s for a live holder and then fails with `VAULT_BUSY`. All writers must see each other's pids, so they belong in one pid namespace. A proxy that cannot re-read the vault **refuses to write once another process has written it**:

- a **rotated OAuth refresh token** is applied to the freshly read handle; when it cannot be written it is kept in memory — the request still succeeds — and the skip is recorded in the access log (`oauth_rotate_persist_skipped`, or `oauth_rotate_persist_failed` when the save itself failed). The next rotation, a `reload` and `stop` each try again. Losing a rotated token is recoverable; destroying another writer's credential is not.
- **pairing** (`POST /register`) adds the mobile slot to the freshly read handle, and answers `409 {error: "vault_reread_unavailable"}` when it cannot re-read. Pair again after restarting the proxy with the agent-key unlock.

The replaced handle is locked — its master key and decrypted records are zeroed — so a reopen never leaves a second decrypted copy of the vault in the heap. A credential the owner re-authorized out of band wins with its new token; still-valid **access** tokens are kept (they were minted by the authorization server, not read from the vault), so a reopen costs no extra token-endpoint round trips.

---

## Re-unlock without restart: the control plane

When the vault is locked — after idle-lock, or when started locked with `--await-mobile` — a request doesn't fail. The proxy **parks** it and asks for an approval over a second listener, the **control plane** (default `127.0.0.1:48772`). Two slot types can satisfy the approval: a **mobile** slot (a phone's Secure-Enclave key) or an **owner-approval** slot (a KEK escrowed with the Alien SSO). In both cases the approver POSTs the recovered master key to `/approve` and the parked request completes.

### Control-plane security

- **Loopback by default.** The control plane binds to `--control-host` (default `127.0.0.1`), independent of the data-plane `--host` — so `--host 0.0.0.0` does **not** expose it.
- **Token-gated.** `/pending`, `/approve`, `/deny`, `/register` require a bearer token (auto-generated at start, written to the `0600` proxy state file). `/status` stays open for liveness. A co-resident process or LAN host cannot drive an approval or pair a device without the token.
- **The master key is never sent in cleartext.** `/approve` accepts *only* a master key **sealed** (ECDH-P256 + HKDF + AES-256-GCM) to the proxy's per-run control-plane public key — there is no plaintext path. The approver pins that public key out-of-band (it's in the pairing QR), so an on-path attacker can't substitute their own and capture the key.
- **Network exposure runs over TLS.** When the control plane is bound beyond loopback it serves **HTTPS** with a per-run self-signed cert (loopback stays plain HTTP — there's no network to sniff). There's no CA and no trust-store install: the approver/phone **pins the cert's SHA-256 fingerprint**, which it gets from the pairing QR. So the bearer token (and everything else) is encrypted on the wire and the connection is authenticated to the right proxy by the pinned fingerprint. `--control-tls` forces TLS on loopback too; `--no-control-tls` opts out (only sane on loopback).

### Owner-approval slot — recommended for a separate approver

The master key is wrapped by a random 32-byte KEK that is **escrowed with the Alien SSO**; the vault file stores only an opaque `keyRef`, never the KEK. A stolen `vault.enc` is therefore inert — the only thing that can unwrap the slot lives behind an owner approval at the SSO. The KEK is released **once per approval**, bound to the owner and the enrolling agent key.

**Enroll once** (needs an owner session from `agent-id-core auth`):

```bash
agent-id-vault rekey add-owner-approval
# mint KEK → POST /vault/enroll (DPoP + owner-token bound) → SSO returns keyRef
# → wrap the master key with the KEK, store the slot → zero the KEK locally
```

**Unlock at runtime** — the proxy drives it itself; no phone app runs on the proxy host:

```
agent     → locked proxy             request parks
proxy     → control /pending         surfaces the owner-approval keyRef (no secret)
approver  → SSO /vault/unlock/start  (DPoP + access-token bound)
              SSO checks jkt+sub match the enrolled keyRef, PUSHES a prompt to the
              owner's Alien app, returns { polling_code, deep_link }
owner taps Approve in the Alien app
approver  → SSO /vault/unlock/poll   → status "authorized" → one-time KEK  (over TLS)
approver  unwraps the slot locally → master key → POST 127.0.0.1/approve
agent     ← 200                       parked request completes
```

Why this is the sound separate-device path:

- **No phone↔proxy link.** The phone talks to the SSO; the proxy talks to the SSO. They need not share a network — the phone can be on cellular.
- **No master key on the network.** The SSO releases a *KEK* over **TLS** (`assertTransportSafe` enforces https; loopback exempt for dev). The proxy unwraps the slot itself, so the master key crosses only **loopback inside the proxy process**.
- **Bound + replay-resistant.** Every SSO call carries a single-use DPoP proof (`jti` cache) plus the owner access token; the SSO binds the `keyRef` to the enrolling agent key — a foreign key gets `403`, an unknown `keyRef` `404`. The approver pins the SSO URL to the locally-trusted owner session, never the slot's cleartext field, so a tampered vault can't redirect the owner's access token.

**Status / caveat.** The escrow contract (`/vault/enroll`, `/vault/unlock/{start,poll}`) and the human push are implemented in this repo **only by `examples/dev-sso.mjs`, which auto-approves** (no human, no real app) for the tests. The client half — slot crypto, the DPoP-bound SSO client, and the proxy wiring — is real and tested; real-world use depends on the production Alien SSO shipping these endpoints plus the app-side approval.

### Mobile slot — phone Secure Enclave, over TLS

A `mobile` slot seals the master key to a phone's P-256 Secure-Enclave key (ephemeral ECDH + HKDF). To unlock, the phone recomputes the shared secret, unseals the master key, **re-seals it to the proxy's control-plane key** (from the pairing QR), and POSTs that sealed box to `/approve` over the **TLS** control plane. So both the master key (sealed) and the channel (TLS, cert pinned via the QR) are protected end-to-end — nothing sensitive crosses the LAN in cleartext.

`agent-id-proxy pair` shows a QR / `alien-vault://pair` deep-link carrying the control URL, token, the proxy's seal public key, **and the TLS cert fingerprint to pin**. It refuses to print a loopback URL (a separate device can't reach `127.0.0.1`). To use it:

```bash
agent-id-proxy start --control-host 0.0.0.0   # non-loopback → control plane on HTTPS
agent-id-proxy pair                            # QR: https URL + token + pk + cert fingerprint
```

Two practical notes:

- **The cert is per-run** (regenerated each restart), as are the token and seal key, so a paired phone re-pairs after a proxy restart.
- **Owner-approval is still the lighter-weight separate-device path** — it needs no phone↔proxy network link at all (the phone and proxy each talk to the SSO). Reach for mobile when you specifically want the phone's Secure Enclave to hold the unlock key.

---

## Threat model

| Adversary capability | Outcome |
|---|---|
| Has vault file only | Must scrypt-brute-force the passphrase. Memory-hard, ~30 ms/guess at default params. |
| Has vault file + agent private key | Unlocks instantly via slot 1. Same threat model as the v4 vault. |
| Has running proxy process memory | Extracts master key + decrypted records. Mitigation: idle auto-lock — but it only bounds the *idle* window, and only where re-unlock needs a human: with agent-key self-reopen the next request re-opens the vault (as does the agent private key on disk, row 2), so on that setup the lock is a memory-hygiene measure, not a barrier. |
| Has agent's transcript | Sees credential names, request URLs, response bodies. **No credential values.** |
| Has the upstream URL the agent typed | Sees the upstream hostname (also visible in DNS / TLS SNI / access logs anyway). |
| On-path network attacker between proxy and upstream | Bounded by upstream's TLS — the proxy verifies the upstream cert against the system CA bundle. |
| On-path attacker between agent and proxy | Plain HTTP on `127.0.0.1` loopback. Same-host non-root user processes are the realistic concern; mitigation is OS file/socket perms, plus `--auth-token-file` — with it, requests and CONNECT tunnels need a shared secret only the agent's account can read, so reaching the port is no longer enough. |
| Reach the control plane (local process or LAN host) | Loopback-bound by default; mutating routes require the bearer token. The master key on `/approve` is always sealed to the proxy's pinned key. A network-exposed plane runs over TLS (self-signed, fingerprint pinned via the QR), so the token isn't sniffable either. Residual: the pin trusts the QR's out-of-band channel, and a stolen token is replayable until the proxy restarts (new token). |
| Drive the agent to hit an internal/metadata host | SSRF guard refuses link-local (incl. `169.254.169.254`), unspecified, and multicast upstreams; `--block-private-hosts` adds loopback/RFC1918. Applies to forwarded requests and CONNECT tunnels alike. Independent of the per-credential allowlist. |
| Get the wallet key to sign an arbitrary tx | Bounded by the credential's RPC-host allowlist, plus optional `chainIdAllowlist` / `toAllowlist` (EVM) and `programAllowlist` (Solana) enforced before signing. |
| Get the wallet key to sign a token permit or another off-chain authorization | Refused: typed data is default-deny, signed only for the primary types and exact domains in the record's `typedDataAllowlist`; `personal_sign` / `eth_sign` are never served. Adding a rule needs the owner's confirmation. |
| Steal proxy CA private key | Not applicable. **There is no CA**, because we use URL-rewrite instead of TLS interception. |

---

## Operational scope and explicit non-goals (v1)

- **Inbound TLS interception is out of scope.** The proposal sketched a local-CA + system-trust-store install for full HTTPS_PROXY transparency. Shipping URL-rewrite mode eliminates the need: HTTPS upstream coverage without the CA-management blast radius. If/when transparent HTTPS_PROXY semantics become a hard customer ask, the spike is documented in the proposal.
- **Self-signed control-plane TLS, pinned out-of-band.** A network-exposed control plane uses a per-run self-signed cert; there's no CA, so the approver/phone pins the SHA-256 fingerprint from the pairing QR. This is a deliberate pin-not-PKI model: it authenticates the exact proxy without a trust-store install, but it means a paired phone re-pairs after a restart (new cert), and the pin's integrity rests on the QR being shown/scanned over a trusted out-of-band channel.
- **Owner-approval depends on the SSO.** Only `examples/dev-sso.mjs` (auto-approving) implements the escrow + human-push contract today; production use waits on the Alien SSO.
- **No browser proxying / form login / cookie auto-refresh.** Cookie-jar credentials can be imported and used, but expired-session re-login is the user's job. (Wallet recipient/program allowlists and per-credential consent are now available; see the records and control-plane sections.)
- **POSIX trusted-input only.** Windows `CONIN$` direct open is not implemented in v1.

---

## File layout

```text
~/.agent-id/
├── keys/main.json           # Ed25519 agent keypair (mode 0600)
├── vault.enc                # Portable encrypted vault (mode 0600)
├── vault.bak/               # Legacy v4 vault dir, if migrated (mode 0700)
├── proxy.json               # Running-proxy state (pid, ports, idleTimeoutMs, control token) — 0600
├── proxy.log                # Append-only JSONL access log (no values, no bodies)
├── owner-session.json       # SSO tokens
└── …
```

---

## Quick reference

```bash
# Initialize
agent-id-vault init --passphrase-file ~/.agent-id-pass

# Add credentials
agent-id-vault add --name github-pat --type bearer \
  --domains '*.github.com,api.github.com' --value-file /tmp/tok
agent-id-vault add --name openai --type header --header-name X-Api-Key \
  --domains api.openai.com --value-env OPENAI_KEY

# Start the proxy
agent-id-proxy start --passphrase-file ~/.agent-id-pass

# …or with the data plane authenticated (0600 file, printable ASCII)
agent-id-proxy start --passphrase-file ~/.agent-id-pass \
  --auth-token-file ~/.agent-id-proxy-token

# Use a credential
curl http://localhost:48771/github-pat/api.github.com/user

# …with the data plane authenticated
curl -H "X-Agent-Id-Proxy-Token: $(cat ~/.agent-id-proxy-token)" \
  http://localhost:48771/github-pat/api.github.com/user

# Portability
agent-id-vault export --out vault.enc           # copy to another machine
agent-id-vault import --in vault.enc            # install
agent-id-vault rekey add-agent-key              # bind local agent for fast unlock

# Manual export (use sparingly; prefer the proxy at runtime)
agent-id-vault show --name github-pat

# Migration from v4
agent-id-vault migrate --passphrase-file ~/.agent-id-pass
```

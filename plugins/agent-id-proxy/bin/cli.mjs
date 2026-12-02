#!/usr/bin/env node

// Alien Agent ID — Proxy plugin CLI.
//
// Subcommands:
//   start  — open the vault, listen on localhost, inject stubs into HTTP requests
//   status — read pidfile, report listening port + uptime
//   stop   — SIGTERM the running proxy and wait for it to exit (SIGKILL on timeout)
//   reload — SIGHUP the running proxy so it re-reads the vault and the oauth
//            secrets file in place, keeping its pid and port
//
// Unlock inputs follow the vault CLI: --passphrase-file / --passphrase-env /
// auto via agent key / /dev/tty prompt.
//
// v1 scope: plain HTTP injection. HTTPS is CONNECT-tunneled without
// interception — see vault-proxy-mvp-proposal.md "next steps" for the
// local-CA spike.

import fs from "node:fs/promises";
import http from "node:http";
import https from "node:https";
import path from "node:path";

import {
  outputError,
  outputJson,
  resolveStateDir,
  runCli,
  stderr,
} from "@alien-id/agent-id-core/lib/cli-runtime.mjs";
import {
  ensureDir,
  statePaths,
} from "@alien-id/agent-id-core/lib/state.mjs";
import {
  loadAgentPrivateKey,
  openVault,
  readMobileSlotChallenges,
  readOwnerApprovalChallenge,
  readPasskeyChallenges,
  recoverMasterKeyViaOwnerApproval,
  vaultFileExists,
} from "@alien-id/agent-id-vault/lib/vault.mjs";
import { authenticatePasskey } from "@alien-id/agent-id-vault/lib/passkey.mjs";
import { requestUnlockSecret } from "@alien-id/agent-id-vault/lib/owner-approval.mjs";
import { sealToPublicKey } from "@alien-id/agent-id-vault/lib/format.mjs";
import { SignatureEngine } from "@alien-id/agent-id-core/lib/signature-engine.mjs";
import {
  hasTty,
  promptSecret,
} from "@alien-id/agent-id-vault/lib/trusted-input.mjs";
import { collectViaForm } from "@alien-id/agent-id-core/lib/secure-form.mjs";
// Static, not createRequire: the compiled binary has no node_modules to resolve against.
import qrcode from "@alien-id/agent-id-core/bin/qrcode.cjs";

import { createProxy, DEFAULT_IDLE_TIMEOUT_MS } from "../lib/proxy.mjs";
import { loadOauthSecretsFile } from "../lib/oauth.mjs";
import { buildPairingPayload, pickReachableHost } from "../lib/pairing.mjs";
import { normalizeFingerprint } from "../lib/control-tls.mjs";
import { isZombie, proxyPidLooksAlive } from "../lib/pid.mjs";

const SHUTDOWN_DEADLINE_MS = 45_000;
const STOP_TIMEOUT_MS = 50_000;
const RELOAD_TIMEOUT_MS = 40_000;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Parse a duration string. Accepts "12h", "30m", "90s", "never" / "0", or a
// raw millisecond integer. Returns ms (Infinity for "never").
function parseDuration(raw) {
  if (raw == null) return null;
  const s = String(raw).trim().toLowerCase();
  if (s === "never" || s === "off" || s === "0") return Infinity;
  const m = /^(\d+)\s*(ms|s|m|h|d)?$/.exec(s);
  if (!m) throw new Error(`Bad duration: ${raw}`);
  const n = Number(m[1]);
  const unit = m[2] || "ms";
  const mult = { ms: 1, s: 1000, m: 60_000, h: 3_600_000, d: 86_400_000 }[unit];
  return n * mult;
}

function formatDuration(ms) {
  if (!Number.isFinite(ms)) return "never";
  if (ms >= 3_600_000) return `${(ms / 3_600_000).toFixed(2).replace(/\.?0+$/, "")}h`;
  if (ms >= 60_000) return `${Math.round(ms / 60_000)}m`;
  return `${Math.round(ms / 1000)}s`;
}

async function resolvePassphrase(flags) {
  if (flags["passphrase-file"]) {
    const raw = await fs.readFile(flags["passphrase-file"], "utf8");
    return raw.replace(/\n$/, "");
  }
  if (flags["passphrase-env"]) {
    const val = process.env[flags["passphrase-env"]];
    if (!val) throw new Error(`Env var ${flags["passphrase-env"]} is not set`);
    return val;
  }
  // --unlock-form: the human types the passphrase into a one-shot localhost form
  // (the 1Password-style once-per-session unlock). It never crosses the agent's
  // stdin/transcript; the proxy holds the unwrapped master key for the session.
  if (flags["unlock-form"]) {
    const out = await collectViaForm({
      title: "Unlock the credential vault",
      description: "Unlocks for this session; re-locks when idle.",
      fields: [{ name: "passphrase", label: "Vault passphrase" }],
      label: "unlock the credential vault",
      submitLabel: "Unlock vault",
      security:
        "Run through <code>scrypt</code> to unwrap the <code>AES-256-GCM</code> vault key. Never stored or shown to the agent.",
    });
    return out.values.passphrase;
  }
  if (hasTty()) return promptSecret("Vault passphrase: ");
  return null;
}

// Returns { vault, viaAgentKey }. `viaAgentKey` is true only when the vault
// was unlocked through the agent-key slot — the one unlock method that needs
// no human, so it's also the only one a self-reopen (see `reopenVault` in
// cmdStart) can safely repeat later without prompting anyone.
async function loadVaultForProxy(stateDir, flags) {
  if (!(await vaultFileExists(stateDir))) {
    throw new Error(
      `No vault at ${statePaths(stateDir).vaultFile}. Run agent-id-vault init first.`,
    );
  }

  // --unlock-form deliberately does NOT auto-unlock with the agent key — the whole
  // point is that the agent can't self-unlock; a human must verify. Prefer a passkey
  // (Touch ID) slot if the vault has one, else collect a passphrase via the form.
  if (flags["unlock-form"]) {
    const passkeys = await readPasskeyChallenges(stateDir);
    if (passkeys.length) {
      const prfSecret = await authenticatePasskey(passkeys[0]);
      return { vault: await openVault({ stateDir, passkeyPrfSecret: prfSecret }), viaAgentKey: false };
    }
    const passphrase = await resolvePassphrase(flags);
    if (!passphrase) throw new Error("Unlock form was cancelled or returned no passphrase");
    // no privateKeyPem → passphrase slot only
    return { vault: await openVault({ stateDir, passphrase }), viaAgentKey: false };
  }

  const useAgentKey = flags["agent-key"] !== false;
  const privateKeyPem = useAgentKey ? await loadAgentPrivateKey(stateDir) : null;

  if (privateKeyPem) {
    try {
      return { vault: await openVault({ stateDir, privateKeyPem }), viaAgentKey: true, privateKeyPem };
    } catch (err) {
      if (err.code !== "VAULT_UNLOCK_FAILED") throw err;
      // fall through
    }
  }

  const passphrase = await resolvePassphrase(flags);
  if (!passphrase) throw new Error("No passphrase available to unlock vault");
  return { vault: await openVault({ stateDir, privateKeyPem, passphrase }), viaAgentKey: false };
}

// Written temp-then-rename: `reload` polls this file for the daemon's answer,
// so a reader must never be able to observe a half-written one.
async function writeProxyState(paths, info) {
  await ensureDir(path.dirname(paths.proxyState));
  const tmp = `${paths.proxyState}.tmp-${process.pid}`;
  await fs.writeFile(tmp, JSON.stringify(info, null, 2) + "\n", {
    encoding: "utf8",
    mode: 0o600,
  });
  await fs.rename(tmp, paths.proxyState);
}

async function readProxyState(paths) {
  try {
    const raw = await fs.readFile(paths.proxyState, "utf8");
    return JSON.parse(raw);
  } catch (err) {
    if (err?.code === "ENOENT") return null;
    throw err;
  }
}

async function clearProxyState(paths) {
  try {
    await fs.unlink(paths.proxyState);
  } catch {
    // best effort
  }
}

// ─── Owner-approval approver ──────────────────────────────────────────────────
//
// For a vault whose unlock method is an owner-approval slot, the proxy itself
// plays the approver role the phone plays for a mobile slot: when a request
// parks on a locked vault, the control plane lists an `unlock` request carrying
// the owner-approval `keyRef`. We drive the SSO release (which prompts the owner
// on their Alien app), recover the master key from the released KEK, and POST it
// to our own control plane's /approve.

// Pinning needs a full handshake every time (a resumed TLS session doesn't
// re-send the cert), so the https path disables session caching.
const pinAgent = new https.Agent({ maxCachedSessions: 0 });

// Speaks to the control plane. `tls` (when the plane is HTTPS) is { fingerprint }:
// the connection trusts no CA and instead pins that SHA-256 cert fingerprint.
function controlJson(host, port, method, p, body, token = null, tls = null) {
  return new Promise((resolve, reject) => {
    const payload = body ? JSON.stringify(body) : null;
    const headers = {};
    if (payload) {
      headers["Content-Type"] = "application/json";
      headers["Content-Length"] = Buffer.byteLength(payload);
    }
    if (token) headers["Authorization"] = `Bearer ${token}`;
    const opts = { host, port, path: p, method, headers };
    if (tls) {
      opts.rejectUnauthorized = false;
      opts.agent = pinAgent;
    }
    const client = tls ? https : http;
    const req = client.request(opts, (res) => {
      if (tls) {
        const peer = normalizeFingerprint(res.socket.getPeerCertificate().fingerprint256);
        if (peer !== normalizeFingerprint(tls.fingerprint)) {
          res.destroy();
          return reject(new Error("control-plane TLS fingerprint pin mismatch"));
        }
      }
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        try {
          resolve(JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}"));
        } catch (err) {
          reject(err);
        }
      });
    });
    req.on("error", reject);
    req.end(payload);
  });
}

// Returns a { stop() } handle, or null when there's nothing to drive (no
// owner-approval slot, or no agent key on disk).
async function startOwnerApprovalApprover({
  stateDir,
  controlHost,
  controlPort,
  controlToken = null,
  controlPublicKey,
  controlTls = null,
}) {
  const challenge = await readOwnerApprovalChallenge(stateDir);
  if (!challenge) return null;

  const engine = new SignatureEngine({ baseDir: stateDir });
  const main = await engine.ensureMainKey().catch(() => null);
  if (!main?.privateKeyPem) return null;

  const host = controlHost || "127.0.0.1";
  const tls = controlTls; // { fingerprint } when the control plane is HTTPS
  const state = { stop: false, seen: new Set() };

  (async function loop() {
    while (!state.stop) {
      try {
        const { pending } = await controlJson(host, controlPort, "GET", "/pending", null, controlToken, tls);
        for (const entry of pending || []) {
          if (state.seen.has(entry.id)) continue;
          if (entry.action !== "unlock" || !entry.ownerApproval) continue;
          state.seen.add(entry.id);

          const session = await engine.ensureValidSession();
          if (!session?.accessToken) {
            stderr(
              "Owner-approval unlock needed, but no valid owner session. " +
                "Run `agent-id-core auth` to (re)bind the owner.",
            );
            try {
              await controlJson(host, controlPort, "POST", "/deny", {
                id: entry.id,
                reason: "no_owner_session",
              }, controlToken, tls);
            } catch {
              /* best effort */
            }
            continue;
          }

          // SECURITY: pin the SSO to the locally-trusted owner session, never
          // the vault slot's ssoBaseUrl. Slot fields are cleartext in the vault
          // file (outside the AEAD wrap), so trusting slot.ssoBaseUrl would let a
          // tampered vault redirect the owner's access token + a valid DPoP proof
          // to an attacker-controlled host (token exfiltration). The slot value
          // is informational only.
          const ssoBaseUrl = session.ssoBaseUrl || session.issuer;
          if (!ssoBaseUrl) {
            stderr("Owner session has no SSO URL — cannot drive owner-approval unlock.");
            try {
              await controlJson(host, controlPort, "POST", "/deny", {
                id: entry.id,
                reason: "no_sso_url",
              }, controlToken, tls);
            } catch {
              /* best effort */
            }
            continue;
          }
          if (
            entry.ownerApproval.ssoBaseUrl &&
            entry.ownerApproval.ssoBaseUrl !== ssoBaseUrl
          ) {
            stderr(
              `Note: vault slot names SSO ${entry.ownerApproval.ssoBaseUrl}, but using ` +
                `the owner session's ${ssoBaseUrl}.`,
            );
          }
          let secret;
          let mk;
          try {
            ({ secret } = await requestUnlockSecret({
              ssoBaseUrl,
              accessToken: session.accessToken,
              agentPrivateKeyPem: main.privateKeyPem,
              keyRef: entry.ownerApproval.keyRef,
              onPrompt: ({ deepLink }) => {
                stderr(
                  deepLink
                    ? `Approve the vault unlock in your Alien app: ${deepLink}`
                    : "Approve the vault unlock in your Alien app.",
                );
              },
            }));
            mk = await recoverMasterKeyViaOwnerApproval(stateDir, secret);
            // Seal the master key to the proxy's control key — never send it in
            // cleartext, even over loopback.
            await controlJson(host, controlPort, "POST", "/approve", {
              id: entry.id,
              sealedMasterKey: sealToPublicKey(mk, controlPublicKey),
            }, controlToken, tls);
          } catch (err) {
            stderr(`Owner-approval unlock failed: ${err.message}`);
            try {
              await controlJson(host, controlPort, "POST", "/deny", {
                id: entry.id,
                reason: "owner_approval_failed",
              }, controlToken, tls);
            } catch {
              /* best effort */
            }
          } finally {
            if (secret) secret.fill(0);
            if (mk) mk.fill(0);
          }
        }
      } catch {
        // control plane momentarily unavailable, or a stale id — retry
      }
      await sleep(250);
    }
  })();

  return { stop: () => { state.stop = true; } };
}

// ─── Commands ───────────────────────────────────────────────────────────────────

// What can re-unlock a locked proxy is decided by the configuration, NOT by
// whatever unlocked it at start:
//   • control plane ON  — a locked request parks until an approver releases the
//     master key (a paired device, or the owner-approval slot). With neither
//     slot present every request is answered `no_unlock_method`, agent key or
//     not: the self-reopen path is reached only with the control plane off.
//   • control plane OFF — the proxy re-opens the vault itself iff it unlocked
//     via the agent key; otherwise only a restart brings it back.
async function lockNotice({ reason, stateDir, controlEnabled, canSelfReopen }) {
  const head = `Vault locked (${reason}).`;
  if (controlEnabled) {
    const [mobile, ownerApproval] = await Promise.all([
      readMobileSlotChallenges(stateDir).catch(() => []),
      readOwnerApprovalChallenge(stateDir).catch(() => null),
    ]);
    if (mobile.length && ownerApproval) {
      return `${head} Next request will ask a paired device or the owner for an unlock approval.`;
    }
    if (mobile.length) return `${head} Next request will ask a paired device for an unlock approval.`;
    if (ownerApproval) return `${head} Next request will ask the owner for an unlock approval.`;
    return (
      `${head} No paired device and no owner-approval slot — every request now fails with ` +
      "no_unlock_method" +
      (canSelfReopen ? " (self-reopen via the agent key needs --no-control)" : "") +
      ". Pair a device (`agent-id-proxy pair`) before the next lock, or restart the proxy."
    );
  }
  if (canSelfReopen) return `${head} Next request re-opens it via the agent key.`;
  return `${head} Restart the proxy to re-unlock.`;
}

async function cmdStart(flags) {
  const stateDir = resolveStateDir(flags);
  const paths = statePaths(stateDir);
  const port = Number(flags.port || process.env.AGENT_ID_PROXY_PORT || 48771);
  const host = String(flags.host || "127.0.0.1");

  const existing = await readProxyState(paths);
  if (existing && existing.pid) {
    if (await proxyPidLooksAlive(existing.pid)) {
      outputError(
        `Proxy already running (pid ${existing.pid}, port ${existing.port}). ` +
          "Run `stop` first or pick a different state-dir.",
      );
      return;
    }
    // stale pidfile: gone, a zombie, or a foreign pid that reused the number
    await clearProxyState(paths);
  }

  // Control plane: phone-approved unlock + per-credential consent. On by
  // default; --no-control disables it. --await-mobile starts the proxy locked
  // (no eager vault open) so the first request triggers a phone unlock.
  const controlEnabled = flags.control !== false;
  const awaitMobile = !!flags["await-mobile"];
  const requireConsent = !!flags["require-consent"];

  if (awaitMobile && !controlEnabled) {
    outputError("--await-mobile requires the control plane (drop --no-control).");
    return;
  }

  // Data-plane shared secret (issue #104), read from a file because argv is
  // world-readable. Read before the vault is opened so a bad flag fails the
  // startup without ever unsealing anything.
  const authTokenFile = flags["auth-token-file"];
  if (authTokenFile === true) {
    outputError("--auth-token-file needs a path");
    return;
  }
  let authToken = null;
  if (authTokenFile) {
    const tokenPath = String(authTokenFile);
    try {
      // Same bar as the oauth secrets file: a shared secret readable by every
      // account on the box is not a boundary at all.
      const stat = await fs.stat(tokenPath);
      if (process.platform !== "win32" && (stat.mode & 0o077) !== 0) {
        outputError(
          `--auth-token-file ${tokenPath} must not be group/world accessible (chmod 600 it)`,
        );
        return;
      }
      authToken = (await fs.readFile(tokenPath, "utf8")).trim();
    } catch (err) {
      outputError(`Cannot read --auth-token-file ${tokenPath}: ${err.message}`);
      return;
    }
    if (!authToken) {
      outputError(`--auth-token-file ${tokenPath} is empty — refusing to start unauthenticated.`);
      return;
    }
    // The file is read as utf8 but the token travels as an HTTP header value,
    // which is latin1 on the wire — a multi-byte character would arrive as
    // different bytes and 401 every request with no diagnostic. Refuse loudly
    // at startup instead.
    if (!/^[\x21-\x7e]+$/.test(authToken)) {
      outputError(
        `--auth-token-file ${tokenPath} must contain printable ASCII only ` +
          "(no spaces, no non-ASCII characters) — an HTTP header cannot carry it otherwise.",
      );
      return;
    }
  }

  const loaded = awaitMobile ? null : await loadVaultForProxy(stateDir, flags);
  const vault = loaded ? loaded.vault : null;
  // Self-reopen is wired only for the agent-key path — the one unlock method
  // that needs no human, so repeating it later (on a credential miss or after
  // the idle lock) still needs nobody. Every other path (passphrase, passkey,
  // --unlock-form) leaves this undefined and the proxy behaves exactly as
  // before: a miss stays a miss, an idle lock stays a restart-to-recover.
  const reopenVault =
    loaded && loaded.viaAgentKey
      ? async () => openVault({ stateDir, privateKeyPem: loaded.privateKeyPem })
      : undefined;
  await ensureDir(path.dirname(paths.proxyLog));

  const idleTimeoutMs =
    flags["idle-timeout"] != null
      ? parseDuration(flags["idle-timeout"])
      : DEFAULT_IDLE_TIMEOUT_MS;

  // The control plane binds to its OWN host, defaulting to loopback — it is NOT
  // tied to the data plane's --host. Exposing it to the LAN (so a phone can
  // reach it) is an explicit --control-host choice, and the bearer token still
  // gates every credential-bearing route.
  const controlHost = String(
    flags["control-host"] || process.env.AGENT_ID_CONTROL_HOST || "127.0.0.1",
  );
  const controlIsLoopback =
    controlHost === "127.0.0.1" || controlHost === "::1" || controlHost === "localhost";
  const control = controlEnabled
    ? {
        listen: {
          port: Number(flags["control-port"] || process.env.AGENT_ID_CONTROL_PORT || 48772),
          host: controlHost,
        },
        approvalTimeoutMs:
          flags["approval-timeout"] != null
            ? parseDuration(flags["approval-timeout"])
            : 2 * 60_000,
        // Default: TLS iff non-loopback. --control-tls forces it on loopback too;
        // --no-control-tls opts out (only sane on loopback).
        ...(flags["control-tls"] ? { tls: true } : {}),
        ...(flags["control-tls"] === false ? { tls: false } : {}),
      }
    : null;

  const grantTtlMs =
    flags["grant-ttl"] != null ? parseDuration(flags["grant-ttl"]) : 60 * 60_000;

  // Per-connector OAuth client secrets (platform secrets — issue #72): a 0600
  // JSON file mapping clientId → clientSecret, named by path so the secret
  // itself never rides argv. Read once at spawn; the host respawns the proxy
  // to pick up a rotation.
  const oauthSecretsFile =
    flags["oauth-secrets-file"] || process.env.AGENT_ID_OAUTH_SECRETS_FILE || null;
  if (oauthSecretsFile === true) {
    outputError("--oauth-secrets-file needs a path");
    return;
  }
  const oauthClientSecrets = oauthSecretsFile
    ? await loadOauthSecretsFile(String(oauthSecretsFile))
    : null;

  const proxy = createProxy({
    vault,
    stateDir,
    logPath: paths.proxyLog,
    listen: { port, host },
    idleTimeoutMs,
    reopenVault,
    control,
    requireConsent,
    grantTtlMs,
    oauthClientSecrets,
    reloadOauthSecrets: oauthSecretsFile
      ? async () => loadOauthSecretsFile(String(oauthSecretsFile))
      : null,
    authToken,
    blockPrivateHosts: !!flags["block-private-hosts"],
    onLock: (reason) => {
      lockNotice({
        reason,
        stateDir,
        controlEnabled,
        canSelfReopen: !!reopenVault,
      })
        .then(stderr)
        .catch(() => {});
    },
    onUnlock: () => stderr("Vault unlocked via owner approval."),
  });
  const addr = await proxy.listen();
  const controlAddr = proxy.controlAddress;
  // The control token is written to the 0600 proxy state file so same-user
  // tooling (and external approvers) can present it; it never goes to stdout.
  // The fields a reload never changes, kept in memory so the SIGHUP rewrite
  // re-states them instead of re-reading a file it is about to replace.
  const proxyStateBase = {
    pid: process.pid,
    host: addr.host,
    port: addr.port,
    controlHost: controlAddr ? controlAddr.host : null,
    controlPort: controlAddr ? controlAddr.port : null,
    controlToken: proxy.controlToken || null,
    controlPublicKey: proxy.controlPublicKey || null,
    controlScheme: proxy.controlScheme || "http",
    controlCertFingerprint: proxy.controlCertFingerprint || null,
    startedAt: Date.now(),
    idleTimeoutMs: Number.isFinite(idleTimeoutMs) ? idleTimeoutMs : null,
    requireConsent,
    awaitMobile,
    stateDir,
    reloadable: !!reopenVault,
  };
  let reloadSeq = 0;
  let reloadedAt = null;
  let lastReload = null;
  await writeProxyState(paths, {
    ...proxyStateBase,
    reloadSeq,
    reloadedAt,
    lastReload: null,
  });

  // For an owner-approval vault, the proxy drives its own unlocks against the
  // SSO (the phone plays this role for mobile slots). No-op without the slot.
  let approver = null;
  if (controlAddr) {
    // The in-process approver is same-machine: connect over loopback when the
    // control plane is on a wildcard bind, else the specific bound host.
    const approverHost =
      controlAddr.host === "0.0.0.0" || controlAddr.host === "::"
        ? "127.0.0.1"
        : controlAddr.host;
    approver = await startOwnerApprovalApprover({
      stateDir,
      controlHost: approverHost,
      controlPort: controlAddr.port,
      controlToken: proxy.controlToken,
      controlPublicKey: proxy.controlPublicKey,
      controlTls:
        proxy.controlScheme === "https" ? { fingerprint: proxy.controlCertFingerprint } : null,
    });
  }

  stderr(`agent-id-proxy listening on http://${addr.host}:${addr.port}`);
  stderr(`  HTTP_PROXY=http://${addr.host}:${addr.port}`);
  if (controlAddr) {
    const how = approver ? "phone or owner approvals" : "phone approvals";
    const cScheme = proxy.controlScheme === "https" ? "https" : "http";
    stderr(`Control plane: ${cScheme}://${controlAddr.host}:${controlAddr.port} (${how})`);
    if (proxy.controlScheme === "https") {
      stderr(`  TLS on (self-signed, cert pinned via \`pair\`): ${proxy.controlCertFingerprint}`);
    } else if (!controlIsLoopback) {
      // Non-loopback without TLS only happens if explicitly disabled.
      stderr(
        `  ⚠ control plane on non-loopback ${controlHost} WITHOUT TLS (--no-control-tls): the ` +
          "bearer token rides plain HTTP and could be sniffed/replayed. Drop --no-control-tls.",
      );
    }
  }
  stderr(`Vault: ${paths.vaultFile}${awaitMobile ? " (locked — awaiting phone unlock)" : ""}`);
  stderr(`Log:   ${paths.proxyLog}`);
  stderr(`Idle lock: ${formatDuration(idleTimeoutMs)}`);
  if (requireConsent) stderr(`Consent: per-credential, grant TTL ${formatDuration(grantTtlMs)}`);
  stderr("Press Ctrl-C to stop.");

  if (flags["print-config"]) {
    outputJson({
      ok: true,
      host: addr.host,
      port: addr.port,
      controlHost: controlAddr ? controlAddr.host : null,
      controlPort: controlAddr ? controlAddr.port : null,
      pid: process.pid,
      vault: paths.vaultFile,
      log: paths.proxyLog,
    });
  }

  if (flags.detach) {
    // Caller wants the proxy to keep running after we return. The Node
    // process holds the listening socket; we just stop emitting to stderr.
    stderr("(detach: relinquishing tty)");
    if (process.stdin && process.stdin.unref) process.stdin.unref();
  }

  let stateWrites = Promise.resolve();
  let shuttingDown = false;
  const shutdown = async (signal) => {
    if (shuttingDown) return;
    shuttingDown = true;
    const deadline = setTimeout(() => {
      stderr("shutdown deadline hit; exiting");
      process.exit(0);
    }, SHUTDOWN_DEADLINE_MS);
    deadline.unref?.();
    stderr(`Received ${signal}, shutting down…`);
    approver?.stop();
    await proxy.close();
    vault?.lock();
    await clearProxyState(paths);
    clearTimeout(deadline);
    process.exit(0);
  };
  process.on("SIGINT", () => shutdown("SIGINT"));
  process.on("SIGTERM", () => shutdown("SIGTERM"));

  // Reload in place: re-read the vault and the secrets file, keep the socket.
  // The bumped `reloadSeq` in proxy.json is what `reload` waits for, so it is
  // written for a failed reload too — the caller must learn the outcome, not
  // time out.
  process.on("SIGHUP", () => {
    if (shuttingDown) return;
    stderr("Received SIGHUP, reloading…");
    (async () => {
      const result = await proxy.reload({ reason: "sighup" });
      if (lastReload && result.startedAt < lastReload.startedAt) return;
      reloadSeq += 1;
      if (result.ok) reloadedAt = result.reloadedAt;
      lastReload = {
        ok: !!result.ok,
        error: result.error ?? null,
        purged: result.purged ?? null,
        unpersisted: result.unpersisted ?? [],
        inFlight: result.inFlight ?? [],
        startedAt: result.startedAt,
        at: Date.now(),
      };
      const written = { ...proxyStateBase, reloadSeq, reloadedAt, lastReload };
      stateWrites = stateWrites.catch(() => {}).then(() => writeProxyState(paths, written));
      await stateWrites;
      stderr(
        result.ok
          ? `Reload ok: ${result.credentials} credentials, purged ${result.purged.tokens} ` +
              `cached token(s) and ${result.purged.grants} grant(s).`
          : `Reload failed: ${result.error}`,
      );
    })().catch((err) => {
      stderr(`Reload failed: ${(err && (err.code || err.name)) || "unknown"}`);
    });
  });
}

async function cmdStatus(flags) {
  const stateDir = resolveStateDir(flags);
  const paths = statePaths(stateDir);
  const state = await readProxyState(paths);
  if (!state) {
    outputJson({ ok: true, running: false });
    return;
  }
  const alive = await proxyPidLooksAlive(state.pid);
  outputJson({
    ok: true,
    running: alive,
    ...state,
    idleTimeout: state.idleTimeoutMs
      ? formatDuration(state.idleTimeoutMs)
      : "never",
    uptimeMs: alive ? Date.now() - state.startedAt : null,
    reloadable: state.reloadable === true,
    reloadSeq: state.reloadSeq ?? 0,
    reloadedAt: state.reloadedAt ?? null,
  });
}

// `reload` — make the running daemon re-read the vault and the oauth secrets
// file without restarting it. A restart would move the port; everything already
// pointed at the old one would have to be told about the new one.
async function cmdReload(flags) {
  const stateDir = resolveStateDir(flags);
  const paths = statePaths(stateDir);
  const state = await readProxyState(paths);
  if (!state) {
    outputJson({ ok: false, error: "no_proxy" });
    process.exitCode = 1;
    return;
  }
  const { pid, port } = state;
  // A daemon whose vault needs a human to unseal cannot re-read it, so there is
  // nothing a signal could achieve — and a SIGHUP it does not handle would kill
  // it. Answer without signalling.
  if (state.reloadable !== true) {
    outputJson({ ok: false, error: "not_reloadable", pid, port });
    process.exitCode = 1;
    return;
  }
  if (!(await proxyPidLooksAlive(pid))) {
    await clearProxyState(paths);
    outputJson({ ok: false, error: "no_proxy" });
    process.exitCode = 1;
    return;
  }

  const seqBefore = state.reloadSeq ?? 0;
  const timeoutMs = flags.timeout != null ? Number(flags.timeout) : RELOAD_TIMEOUT_MS;
  const signalledAt = Date.now();
  try {
    process.kill(pid, "SIGHUP");
  } catch (err) {
    if (err.code === "ESRCH") {
      await clearProxyState(paths);
      outputJson({ ok: false, error: "no_proxy" });
      process.exitCode = 1;
      return;
    }
    throw err;
  }

  const deadline = Date.now() + timeoutMs;
  for (;;) {
    let current = null;
    try {
      current = await readProxyState(paths);
    } catch {
      // The daemon replaces this file by rename, so a read can only fail while
      // the old one is being unlinked — poll again rather than give up.
      current = null;
    }
    const lastReload = current?.lastReload || {};
    if (current && (current.reloadSeq ?? 0) > seqBefore && !(lastReload.startedAt < signalledAt)) {
      const ok = !!lastReload.ok;
      outputJson({
        ok,
        reloaded: ok,
        pid,
        port,
        reloadedAt: current.reloadedAt ?? null,
        purged: lastReload.purged ?? null,
        unpersisted: lastReload.unpersisted ?? [],
        inFlight: lastReload.inFlight ?? [],
        error: lastReload.error ?? undefined,
      });
      if (!ok) process.exitCode = 1;
      return;
    }
    if (Date.now() >= deadline) break;
    await sleep(50);
  }
  outputJson({ ok: false, error: "timeout", pid, port });
  process.exitCode = 1;
}

// Still there, by the same two liveness checks the daemon it just signaled
// can actually observe: signal-reachable (not exited) and not a zombie (Linux;
// exited-but-unreaped also counts as gone). No pid.mjs cmdline check here —
// unlike `start`'s stale-pidfile heuristic, this pid was just signaled by us,
// so the question is only "has it exited yet", not "is it still our proxy".
async function stopTargetStillAlive(pid) {
  try {
    process.kill(pid, 0);
  } catch {
    return false;
  }
  return !(await isZombie(pid));
}

async function pollUntilGone(pid, deadlineAt) {
  while (Date.now() < deadlineAt) {
    if (!(await stopTargetStillAlive(pid))) return true;
    await sleep(50);
  }
  return !(await stopTargetStillAlive(pid));
}

async function cmdStop(flags) {
  const stateDir = resolveStateDir(flags);
  const paths = statePaths(stateDir);
  const state = await readProxyState(paths);
  if (!state) {
    outputError("No proxy running (no state file)");
    return;
  }
  const { pid } = state;
  const timeoutMs = flags.timeout != null ? Number(flags.timeout) : STOP_TIMEOUT_MS;

  try {
    process.kill(pid, "SIGTERM");
  } catch (err) {
    if (err.code === "ESRCH") {
      await clearProxyState(paths);
      outputError(`Process ${pid} not found; cleared stale state.`);
      return;
    }
    throw err;
  }
  stderr(`Sent SIGTERM to pid ${pid}.`);

  const waitStart = Date.now();
  let exited = await pollUntilGone(pid, waitStart + timeoutMs);
  let forced = false;
  if (!exited) {
    forced = true;
    try {
      process.kill(pid, "SIGKILL");
    } catch (err) {
      if (err.code !== "ESRCH") throw err;
    }
    exited = await pollUntilGone(pid, Date.now() + 1000);
  }
  const waitedMs = Date.now() - waitStart;

  const current = await readProxyState(paths);
  if (current && current.pid === pid) {
    await clearProxyState(paths);
  }

  if (!exited) {
    outputJson({ ok: false, pid, exited: false, forced, waitedMs });
    process.exitCode = 1;
    return;
  }
  outputJson({ ok: true, pid, exited: true, forced, waitedMs });
}

// `pair` — show a QR/deep-link a phone scans to learn the control URL + token,
// so the mobile-slot unlock flow can reach the (token-gated) control plane.
async function cmdPair(flags) {
  const stateDir = resolveStateDir(flags);
  const paths = statePaths(stateDir);
  const state = await readProxyState(paths);
  if (!state) {
    return outputError("No proxy running (no state file). Start it first, then pair.");
  }
  try {
    process.kill(state.pid, 0);
  } catch {
    await clearProxyState(paths);
    return outputError("Proxy not running (cleared stale state). Start it, then pair.");
  }
  if (!state.controlPort || !state.controlToken || !state.controlPublicKey) {
    return outputError(
      "This proxy has no control plane (started with --no-control). Pairing needs it.",
    );
  }

  // The reachable host: an explicit override, else derive from the bound host.
  const reachableHost =
    flags["control-host"] || pickReachableHost(state.controlHost);
  if (!reachableHost) {
    return outputError(
      `Control plane is bound to ${state.controlHost} (loopback) — a phone on another ` +
        "device can't reach it. Restart the proxy with --control-host <lan-ip> (or " +
        "0.0.0.0), then re-run `pair`. Pass --control-host here to override the printed host.",
    );
  }

  const scheme = state.controlScheme === "https" ? "https" : "http";
  const controlUrl = `${scheme}://${reachableHost}:${state.controlPort}`;
  const payload = buildPairingPayload({
    controlUrl,
    token: state.controlToken,
    publicKey: state.controlPublicKey,
    fingerprint: scheme === "https" ? state.controlCertFingerprint : null,
  });

  stderr("Scan with the Alien app to pair this phone for vault unlock:\n");
  await new Promise((resolve) => {
    qrcode.generate(payload, { small: true }, (code) => {
      process.stderr.write(code + "\n");
      resolve();
    });
  });
  stderr(`Control URL : ${controlUrl}`);
  stderr(`Pair token  : ${state.controlToken}`);
  if (scheme === "https") {
    stderr(`Cert SHA-256: ${state.controlCertFingerprint}  (the phone pins this)`);
    stderr(
      "Master key is sealed to this proxy's key and the channel is TLS (cert pinned via this QR)",
    );
    stderr("  — the token is not exposed. Keep the token private regardless.");
  } else {
    stderr("This token authorizes /register, /pending, and /approve — keep it private.");
    stderr(
      "Note: control plane is plain HTTP (loopback). For a networked phone, restart with",
    );
    stderr("  --control-host <lan-ip> so the plane runs over TLS with the cert pinned here.");
  }
  outputJson({ ok: true, control: controlUrl, payload });
}

function printHelp() {
  stderr(
    [
      "agent-id-proxy — local stub-translating HTTP proxy",
      "",
      "Subcommands:",
      "  start [--port N] [--host H] [--passphrase-file F | --passphrase-env V]",
      "        [--unlock-form]   unlock once per session via an out-of-band localhost",
      "                          browser form (no agent-key auto-unlock; needs a passphrase slot)",
      "        [--no-agent-key] [--idle-timeout 12h|30m|never]",
      "        [--no-control] [--control-port N] [--control-host H] [--control-tls|--no-control-tls]",
      "        [--await-mobile]",
      "        [--require-consent] [--approval-timeout 2m] [--grant-ttl 1h]",
      "        [--block-private-hosts]",
      "        [--auth-token-file F]   opt-in shared secret for the data plane: the proxy",
      "                          then requires `X-Agent-Id-Proxy-Token: <file contents>` on",
      "                          every request and CONNECT. The file must be 0600 and hold",
      "                          printable ASCII (an HTTP header carries nothing else); the",
      "                          token never rides argv. Omitted, the data plane stays open",
      "                          to anything that can reach the port.",
      "        [--oauth-secrets-file F]   0600 JSON {clientId: clientSecret} consulted for",
      "                          oauth2 creds that carry no clientSecret of their own",
      "                          (platform-managed connectors; env: AGENT_ID_OAUTH_SECRETS_FILE)",
      "  pair [--control-host H]   show a QR for a phone to scan (control URL + token)",
      "  status",
      "  stop [--timeout N]   SIGTERM, wait up to N ms (default 50000) for it to exit,",
      "        then SIGKILL and wait up to 1000ms more. The proxy finishes the oauth2",
      "        refreshes in flight first; a SIGKILL during one loses a rotated token.",
      "  reload [--timeout N]   SIGHUP the running proxy and wait (default 40000 ms) for",
      "        it to re-read the vault and secrets file (same pid, same port; needs a",
      "        vault the proxy can unseal on its own — see `reloadable` in `status`),",
      "        finish the oauth2 refreshes in flight (up to 25 s) and write every",
      "        rotated refresh token. `unpersisted` names the credentials whose newest",
      "        token is not on disk, `inFlight` the ones still being refreshed.",
      "  autounlock [--off] [--idle-timeout T]   opt in/out of the SessionStart hook",
      "        that pops the unlock form once per session (needs a passphrase/dev vault)",
      "",
      "Use with HTTP_PROXY=http://<host>:<port> set in the agent's environment.",
      "Stubs: `AgentVault <credential-name>` in headers or query parameter values.",
      "Idle lock: master key zeroed after `--idle-timeout` (default 12h). With the",
      "  control plane on (default), the next request re-unlocks via a phone approval;",
      "  otherwise restart the proxy. Use --idle-timeout never to disable.",
      "Self-reopen: when unlocked via the agent key (default; not --unlock-form or",
      "  --no-agent-key), the proxy can re-open its own vault without a human — a",
      "  credential added after start is picked up on next use, and (without the",
      "  control plane) an idle lock recovers on the next request instead of needing",
      "  a restart.",
      "Control plane (default 127.0.0.1:48772, loopback only — NOT the data-plane",
      "  --host): the phone polls /pending and POSTs /approve | /deny. Those routes",
      "  (and /register) require a bearer token (auto-generated, written to the 0600",
      "  proxy state file); /status is open for liveness. The master key on /approve",
      "  is always sealed to the proxy's control key. Use --control-host to expose it",
      "  to a LAN phone — then it runs over TLS (self-signed, the phone pins the cert",
      "  fingerprint from `pair`); loopback stays plain HTTP. --await-mobile starts",
      "  locked so the first request prompts for an unlock. --require-consent prompts",
      "  per (cred,host).",
      "  Unlock methods: pair a device with",
      "    `agent-id-vault rekey add-mobile --device-pubkey HEX`, or add an SSO",
      "    owner-approval slot with `agent-id-vault rekey add-owner-approval`",
      "    (the proxy then drives owner approvals itself — no phone app needed).",
      "CORS: a browser preflight (OPTIONS + Access-Control-Request-Method) is never",
      "  relayed upstream — it is answered locally with 403 cross_origin_refused (or,",
      "  with --auth-token-file on and no token presented, 401 like any other request).",
      "SSRF guard: link-local (incl. 169.254.169.254 cloud metadata), unspecified,",
      "  and multicast upstreams are always refused (403 upstream_blocked).",
      "  --block-private-hosts also refuses loopback/RFC1918/ULA targets.",
      "  Applies to CONNECT tunnels too, by literal address and by resolved name.",
      "v1: HTTP only. HTTPS is CONNECT-tunneled without injection — TLS MITM is the next spike.",
    ].join("\n"),
  );
}

// `autounlock` — opt into (or out of) the SessionStart auto-unlock hook by
// writing/removing the marker file the hook checks. When enabled, the unlock form
// opens once at the start of each session (needs a passphrase/dev-mode vault).
async function cmdAutounlock(flags) {
  const stateDir = resolveStateDir(flags);
  await ensureDir(stateDir);
  const marker = path.join(stateDir, "autounlock");
  if (flags.off) {
    await fs.unlink(marker).catch(() => {});
    stderr("Session-start auto-unlock disabled.");
    return outputJson({ ok: true, autounlock: false });
  }
  // Optional extra `start` args (e.g. --idle-timeout) persisted into the marker.
  const extra = flags["idle-timeout"] ? `--idle-timeout ${flags["idle-timeout"]}` : "";
  await fs.writeFile(marker, extra ? `${extra}\n` : "", { mode: 0o600 });
  stderr(
    "Session-start auto-unlock enabled — the unlock form will open at the start of " +
      "each session. Needs a vault with a passphrase slot (dev mode).",
  );
  return outputJson({ ok: true, autounlock: true, marker, startArgs: extra || null });
}

const commands = {
  start: cmdStart,
  pair: cmdPair,
  status: cmdStatus,
  stop: cmdStop,
  reload: cmdReload,
  autounlock: cmdAutounlock,
};

runCli({ commands, printHelp });

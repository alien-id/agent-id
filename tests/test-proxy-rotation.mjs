#!/usr/bin/env node

import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import fs from "node:fs/promises";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";

import { fingerprintPublicKeyPem } from "../plugins/agent-id-core/lib/crypto.mjs";
import { statePaths, writeJsonFile } from "../plugins/agent-id-core/lib/state.mjs";
import { initVault, openVault } from "../plugins/agent-id-vault/lib/vault.mjs";
import { OAuthError, refreshAccessToken } from "../plugins/agent-id-proxy/lib/oauth.mjs";
import { createProxy } from "../plugins/agent-id-proxy/lib/proxy.mjs";

const VAULT_CLI = new URL("../plugins/agent-id-vault/bin/cli.mjs", import.meta.url).pathname;
const PROXY_CLI = new URL("../plugins/agent-id-proxy/bin/cli.mjs", import.meta.url).pathname;

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function until(what, check, ms = 5000) {
  const deadline = Date.now() + ms;
  for (;;) {
    const got = await check();
    if (got) return got;
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
    await sleep(10);
  }
}

function listen(server) {
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve(server.address().port));
  });
}

async function startUpstream() {
  const requests = [];
  const server = http.createServer((req, res) => {
    req.resume();
    requests.push({ url: req.url, authorization: req.headers.authorization || null });
    res.end("{}");
  });
  return { server, requests, port: await listen(server) };
}

async function startTokenEndpoint() {
  const presented = [];
  const cfg = { hold: null, expiresIn: 3600 };
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", async () => {
      presented.push(new URLSearchParams(Buffer.concat(chunks).toString("utf8")).get("refresh_token"));
      const n = presented.length;
      if (cfg.hold) await cfg.hold.released;
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          access_token: `at-${n}`,
          expires_in: cfg.expiresIn,
          refresh_token: `rot-${n}`,
        }),
      );
    });
  });
  const port = await listen(server);
  function hold() {
    let release;
    const released = new Promise((resolve) => {
      release = resolve;
    });
    cfg.hold = { released };
    return () => {
      cfg.hold = null;
      release();
    };
  }
  return { server, presented, cfg, hold, url: `http://127.0.0.1:${port}/token` };
}

function request(port, reqPath, { method = "GET", body = null } = {}) {
  const req = http.request({
    host: "127.0.0.1",
    port,
    method,
    path: reqPath,
    headers: body ? { "Content-Type": "application/json" } : {},
  });
  const answered = new Promise((resolve, reject) => {
    req.on("response", (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () =>
        resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString("utf8") }),
      );
    });
    req.on("error", reject);
  });
  if (!body) req.end();
  return { req, answered };
}

const get = (port, reqPath) => request(port, reqPath).answered;

function runCli(cli, args, env = {}) {
  const child = spawn("node", [cli, ...args], {
    env: { ...process.env, AGENT_ID_NO_BROWSER: "1", ...env },
    stdio: ["ignore", "pipe", "pipe"],
  });
  const out = { stdout: "", stderr: "" };
  child.stdout.on("data", (d) => (out.stdout += d));
  child.stderr.on("data", (d) => (out.stderr += d));
  const done = new Promise((resolve) => child.on("close", (code) => resolve({ code, ...out })));
  return { child, out, done };
}

async function makeAgentKeyVault(stateDir) {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const publicKeyPem = publicKey.export({ format: "pem", type: "spki" }).toString();
  const privateKeyPem = privateKey.export({ format: "pem", type: "pkcs8" }).toString();
  await writeJsonFile(statePaths(stateDir).mainKey, {
    version: 1,
    agentId: "main",
    keyNonce: 0,
    createdAt: 1,
    publicKeyPem,
    privateKeyPem,
    fingerprint: fingerprintPublicKeyPem(publicKeyPem),
  });
  await initVault({ stateDir, privateKeyPem, agentId: "main" });
  return privateKeyPem;
}

describe("rotated refresh tokens reach the disk", () => {
  let stateDir;
  let logPath;
  let privateKeyPem;
  let upstream;
  let token;
  let proxy;
  let port;
  let clock;
  let saveFails;

  const at = (name, rest) => `/${name}/127.0.0.1:${upstream.port}/${rest}`;

  async function edit(change) {
    const vault = await openVault({ stateDir, privateKeyPem });
    await vault.beginWrite();
    change(vault);
    await vault.save();
    vault.lock();
  }

  async function tokenOnDisk(name) {
    const vault = await openVault({ stateDir, privateKeyPem });
    const refreshToken = vault.get(name)?.refreshToken ?? null;
    vault.lock();
    return refreshToken;
  }

  async function reopenVault() {
    const vault = await openVault({ stateDir, privateKeyPem });
    return {
      ...vault,
      save: async () => {
        if (saveFails) {
          const err = new Error("read-only");
          err.code = "EROFS";
          throw err;
        }
        return vault.save();
      },
    };
  }

  async function startProxy(opts = {}) {
    proxy = createProxy({
      vault: await openVault({ stateDir, privateKeyPem }),
      stateDir,
      logPath,
      reopenVault,
      now: () => clock,
      closeGraceMs: 100,
      ...opts,
    });
    port = (await proxy.listen()).port;
  }

  const onTheWire = (n = 1) => until("a token exchange", () => token.presented.length >= n);

  beforeEach(async () => {
    stateDir = await fs.mkdtemp(path.join(os.tmpdir(), "proxy-rotation-"));
    logPath = path.join(stateDir, "proxy.log");
    privateKeyPem = await makeAgentKeyVault(stateDir);
    upstream = await startUpstream();
    token = await startTokenEndpoint();
    clock = 1_700_000_000_000;
    saveFails = false;
    await edit((vault) =>
      vault.add({
        name: "api",
        type: "oauth2",
        domains: ["127.0.0.1"],
        upstreamScheme: "http",
        tokenEndpoint: token.url,
        clientId: "cid",
        refreshToken: "rt-1",
      }),
    );
  });

  afterEach(async () => {
    token.cfg.hold = null;
    await proxy?.close();
    proxy = null;
    upstream.server.close();
    token.server.close();
    await fs.rm(stateDir, { recursive: true, force: true });
  });

  it("under the new name when the credential is renamed during its refresh", async () => {
    await startProxy();
    const release = token.hold();
    const answered = get(port, at("api", "a"));
    await onTheWire();

    const renamed = await runCli(VAULT_CLI, [
      "rename", "--name", "api", "--to", "moving.api", "--state-dir", stateDir,
    ]).done;
    assert.equal(renamed.code, 0, renamed.stdout + renamed.stderr);

    release();
    assert.equal((await answered).status, 200);
    assert.equal(await tokenOnDisk("moving.api"), "rot-1");
    assert.equal(await tokenOnDisk("api"), null);
  });

  it("before a reload answers, and nothing refreshes the renamed credential after it", async () => {
    await startProxy();
    const release = token.hold();
    const answered = get(port, at("api", "a"));
    await onTheWire();
    await edit((vault) => vault.rename("api", "moving.api"));

    let reloaded = null;
    const reloading = proxy.reload({ reason: "test" }).then((r) => {
      reloaded = r;
    });
    await sleep(200);
    assert.equal(reloaded, null, "the reload must wait for the refresh in flight");
    const during = await get(port, at("api", "during"));
    assert.equal(during.status, 400);

    release();
    await reloading;
    assert.equal(reloaded.ok, true);
    assert.deepEqual(reloaded.unpersisted, []);
    assert.deepEqual(reloaded.inFlight, []);
    assert.equal(await tokenOnDisk("moving.api"), "rot-1");
    assert.equal((await answered).status, 200);

    const gone = await get(port, at("api", "after"));
    assert.equal(gone.status, 400);
    assert.equal(JSON.parse(gone.body).error, "credential_not_found");
    assert.equal(token.presented.length, 1);
  });

  it("after a reload that could not wait any longer, which names the refresh", async () => {
    await startProxy({ reloadDrainMs: 100 });
    const release = token.hold();
    const answered = get(port, at("api", "a"));
    await onTheWire();
    await edit((vault) => vault.rename("api", "moving.api"));

    const first = await proxy.reload({ reason: "test" });
    assert.equal(first.ok, true);
    assert.deepEqual(first.inFlight, ["api"]);
    assert.deepEqual(first.unpersisted, []);

    release();
    await answered;
    const second = await proxy.reload({ reason: "test" });
    assert.deepEqual(second.inFlight, []);
    assert.deepEqual(second.unpersisted, []);
    assert.equal(await tokenOnDisk("moving.api"), "rot-1");
  });

  it("on a reload after the write failed, also under a new name", async () => {
    await startProxy();
    saveFails = true;
    assert.equal((await get(port, at("api", "a"))).status, 200);
    clock += 2 * 3600 * 1000;
    assert.equal((await get(port, at("api", "b"))).status, 200);
    assert.deepEqual(token.presented, ["rt-1", "rot-1"]);
    assert.equal(await tokenOnDisk("api"), "rt-1");

    const failing = await proxy.reload({ reason: "test" });
    assert.equal(failing.ok, true);
    assert.deepEqual(failing.unpersisted, ["api"]);

    saveFails = false;
    await edit((vault) => vault.rename("api", "moving.api"));
    const landed = await proxy.reload({ reason: "test" });
    assert.deepEqual(landed.unpersisted, []);
    assert.equal(await tokenOnDisk("moving.api"), "rot-2");
  });

  it("when the write before it failed and the next refresh is in flight during the reload", async () => {
    await startProxy();
    saveFails = true;
    await get(port, at("api", "a"));
    saveFails = false;
    clock += 2 * 3600 * 1000;

    const release = token.hold();
    const answered = get(port, at("api", "b"));
    await onTheWire(2);
    const reloading = proxy.reload({ reason: "test" });
    await sleep(100);
    release();
    assert.deepEqual((await reloading).unpersisted, []);
    assert.equal((await answered).status, 200);
    assert.deepEqual(token.presented, ["rt-1", "rot-1"]);
    assert.equal(await tokenOnDisk("api"), "rot-2");
  });

  it("but never over a token the owner authorized meanwhile", async () => {
    await startProxy();
    const release = token.hold();
    const answered = get(port, at("api", "a"));
    await onTheWire();
    await edit((vault) => {
      const rec = { ...vault.get("api"), refreshToken: "rt-owner" };
      vault.remove("api");
      vault.add(rec);
    });
    release();
    await answered;
    assert.equal(await tokenOnDisk("api"), "rt-owner");
  });

  it("starts no refresh for a request whose credential was renamed after it was looked up", async () => {
    await edit((vault) => vault.add({ ...vault.get("api"), access: "ro" }));
    await startProxy();
    const body = Buffer.from('{"query":"query { me { id } }"}');
    const parked = request(port, at("api", "graphql"), { method: "POST", body });
    parked.req.write(body.subarray(0, 10));
    await sleep(150);

    await edit((vault) => vault.rename("api", "moving.api"));
    assert.equal((await proxy.reload({ reason: "test" })).ok, true);

    parked.req.end(body.subarray(10));
    const answer = await parked.answered;
    assert.equal(answer.status, 400);
    assert.equal(JSON.parse(answer.body).error, "credential_not_found");
    assert.deepEqual(token.presented, []);
  });

  it("and the next refresh uses it, also for a request that was looked up before it", async () => {
    await edit((vault) => vault.add({ ...vault.get("api"), access: "ro" }));
    token.cfg.expiresIn = 0;
    await startProxy();
    const body = Buffer.from('{"query":"query { me { id } }"}');
    const parked = request(port, at("api", "graphql"), { method: "POST", body });
    parked.req.write(body.subarray(0, 10));
    await sleep(150);
    assert.equal((await get(port, at("api", "a"))).status, 200);
    parked.req.end(body.subarray(10));
    assert.equal((await parked.answered).status, 200);
    assert.deepEqual(token.presented, ["rt-1", "rot-1"]);
    assert.equal(await tokenOnDisk("api"), "rot-2");
  });

  it("before close() wipes the vault, and the cut request is not sent upstream", async () => {
    await startProxy();
    const release = token.hold();
    const cut = get(port, at("api", "a")).then(
      () => "answered",
      () => "cut",
    );
    await onTheWire();

    let closed = false;
    const closing = proxy.close().then(() => {
      closed = true;
    });
    await sleep(400);
    assert.equal(closed, false, "close must wait for the refresh in flight");
    assert.equal(await cut, "cut");
    release();
    await closing;
    proxy = null;
    assert.equal(await tokenOnDisk("api"), "rot-1");
    assert.deepEqual(upstream.requests, []);
  });

  it("on close() after the write failed", async () => {
    await startProxy();
    saveFails = true;
    await get(port, at("api", "a"));
    assert.equal(await tokenOnDisk("api"), "rt-1");
    saveFails = false;
    await proxy.close();
    proxy = null;
    assert.equal(await tokenOnDisk("api"), "rot-1");
  });

  it("while other processes write the same vault, and theirs reach it too", async () => {
    token.cfg.expiresIn = 0;
    await startProxy();
    const names = Array.from({ length: 6 }, (_, i) => `other-${i}`);
    const writers = names.map((name) =>
      runCli(
        VAULT_CLI,
        ["add", "--name", name, "--type", "bearer", "--domains", "a.test", "--value-env", "V", "--state-dir", stateDir],
        { V: "v" },
      ),
    );
    let writing = true;
    const written = Promise.all(writers.map((w) => w.done)).then((results) => {
      writing = false;
      return results;
    });
    while (writing) assert.equal((await get(port, at("api", "a"))).status, 200);
    for (const r of await written) assert.equal(r.code, 0, r.stdout + r.stderr);

    const vault = await openVault({ stateDir, privateKeyPem });
    assert.deepEqual(vault.list().map((m) => m.name).sort(), ["api", ...names]);
    assert.equal(vault.get("api").refreshToken, `rot-${token.presented.length}`);
    vault.lock();
    assert.equal(new Set(token.presented).size, token.presented.length);
  });

  it("never in the access log or a reload answer", async () => {
    await startProxy();
    saveFails = true;
    await get(port, at("api", "a"));
    const answer = await proxy.reload({ reason: "test" });
    await proxy.close();
    proxy = null;
    const log = await fs.readFile(logPath, "utf8");
    for (const secret of ["rt-1", "rot-1", "at-1"]) {
      assert.equal(log.includes(secret), false);
      assert.equal(JSON.stringify(answer).includes(secret), false);
    }
  });
});

describe("the daemon finishes refreshes before it answers", () => {
  let stateDir;
  let privateKeyPem;
  let upstream;
  let token;
  let daemon;
  let port;

  const at = (name, rest) => `/${name}/127.0.0.1:${upstream.port}/${rest}`;
  const cli = (...args) => runCli(PROXY_CLI, [...args, "--state-dir", stateDir]);

  async function tokenOnDisk(name) {
    const vault = await openVault({ stateDir, privateKeyPem });
    const refreshToken = vault.get(name)?.refreshToken ?? null;
    vault.lock();
    return refreshToken;
  }

  const rename = (name, to) =>
    runCli(VAULT_CLI, ["rename", "--name", name, "--to", to, "--state-dir", stateDir]).done;

  beforeEach(async () => {
    stateDir = await fs.mkdtemp(path.join(os.tmpdir(), "proxy-rotation-cli-"));
    privateKeyPem = await makeAgentKeyVault(stateDir);
    upstream = await startUpstream();
    token = await startTokenEndpoint();
    const seed = await openVault({ stateDir, privateKeyPem });
    for (const name of ["api", "second"]) {
      seed.add({
        name,
        type: "oauth2",
        domains: ["127.0.0.1"],
        upstreamScheme: "http",
        tokenEndpoint: token.url,
        clientId: "cid",
        refreshToken: `rt-${name}`,
      });
    }
    await seed.save();
    seed.lock();
    const probe = net.createServer();
    port = await listen(probe);
    await new Promise((resolve) => probe.close(resolve));
    daemon = cli("start", "--no-control", "--port", String(port));
    await until("the daemon", () => /listening on/.test(daemon.out.stderr), 15000);
  });

  afterEach(async () => {
    token.cfg.hold = null;
    if (daemon.child.exitCode === null) daemon.child.kill("SIGKILL");
    await daemon.done;
    upstream.server.close();
    token.server.close();
    await fs.rm(stateDir, { recursive: true, force: true });
  });

  it("reload waits, and reports that nothing is left", async () => {
    const release = token.hold();
    const answered = get(port, at("api", "a"));
    await until("a token exchange", () => token.presented.length === 1);
    assert.equal((await rename("api", "moving.api")).code, 0);

    const reloading = cli("reload");
    await sleep(600);
    assert.equal(reloading.child.exitCode, null, "the reload must wait for the refresh in flight");
    release();
    const r = await reloading.done;
    assert.equal(r.code, 0, r.stdout + r.stderr);
    const answer = JSON.parse(r.stdout);
    assert.equal(answer.ok, true);
    assert.equal(answer.reloaded, true);
    assert.deepEqual(answer.unpersisted, []);
    assert.deepEqual(answer.inFlight, []);
    assert.equal(await tokenOnDisk("moving.api"), "rot-1");
    assert.equal((await answered).status, 200);
  });

  it("a second reload does not answer with the first one's result", async () => {
    const release = token.hold();
    const answered = get(port, at("api", "a"));
    await until("a token exchange", () => token.presented.length === 1);

    const reloadsReceived = (n) =>
      until(`reload ${n}`, () => daemon.out.stderr.split("Received SIGHUP").length > n, 15000);
    const first = cli("reload");
    await reloadsReceived(1);
    assert.equal((await rename("second", "moving.second")).code, 0);
    const secondSentAt = Date.now();
    const second = cli("reload");
    await reloadsReceived(2);
    await sleep(300);
    const gone = await get(port, at("second", "a"));
    assert.equal(gone.status, 400);
    release();
    for (const r of await Promise.all([first.done, second.done])) {
      assert.equal(r.code, 0, r.stdout + r.stderr);
      assert.deepEqual(JSON.parse(r.stdout).inFlight, []);
    }
    const state = JSON.parse(await fs.readFile(statePaths(stateDir).proxyState, "utf8"));
    assert.ok(state.lastReload.startedAt >= secondSentAt);
    await answered;
  });

  it("stop waits for the refresh and its write", async () => {
    const release = token.hold();
    const cut = get(port, at("api", "a")).then(
      () => "answered",
      () => "cut",
    );
    await until("a token exchange", () => token.presented.length === 1);
    const stopping = cli("stop");
    await sleep(2000);
    assert.equal(stopping.child.exitCode, null, "stop must not kill a daemon that is finishing");
    release();
    const r = await stopping.done;
    assert.equal(r.code, 0, r.stdout + r.stderr);
    assert.equal(JSON.parse(r.stdout).forced, false);
    assert.equal(await tokenOnDisk("api"), "rot-1");
    assert.equal(await cut, "cut");
  });
});

describe("a token request is bounded", () => {
  async function refreshAgainst(handler, opts = {}) {
    const server = http.createServer(handler);
    const serverPort = await listen(server);
    try {
      return await refreshAccessToken({
        tokenEndpoint: `http://127.0.0.1:${serverPort}/token`,
        clientId: "cid",
        refreshToken: "rt-secret",
        ...opts,
      });
    } finally {
      server.closeAllConnections();
      server.close();
    }
  }

  const bounded = (err) => {
    assert.ok(err instanceof OAuthError);
    assert.equal(err.oauthError, null);
    assert.equal(err.message.includes("rt-secret"), false);
    return true;
  };

  it("when the endpoint never answers", async () => {
    const started = Date.now();
    await assert.rejects(refreshAgainst(() => {}, { timeoutMs: 150 }), bounded);
    assert.ok(Date.now() - started < 3000);
  });

  it("when the answer never ends", async () => {
    await assert.rejects(
      refreshAgainst(
        (req, res) => {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.write('{"access_token":');
        },
        { timeoutMs: 150 },
      ),
      bounded,
    );
  });

  it("when the connection drops in the middle of the answer", async () => {
    await assert.rejects(
      refreshAgainst((req, res) => {
        res.writeHead(200, { "Content-Type": "application/json", "Content-Length": 100 });
        res.write('{"access_token":');
        setTimeout(() => res.destroy(), 50);
      }),
      bounded,
    );
  });
});

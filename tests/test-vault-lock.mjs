#!/usr/bin/env node

import { describe, it, before, beforeEach, after, afterEach } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";

import { fingerprintPublicKeyPem } from "../plugins/agent-id-core/lib/crypto.mjs";
import { statePaths, writeJsonFile } from "../plugins/agent-id-core/lib/state.mjs";
import { acquireVaultLock } from "../plugins/agent-id-vault/lib/lock.mjs";
import { importVault, initVault, openVault } from "../plugins/agent-id-vault/lib/vault.mjs";

const CLI = new URL("../plugins/agent-id-vault/bin/cli.mjs", import.meta.url).pathname;
const LOCK_MODULE = new URL("../plugins/agent-id-vault/lib/lock.mjs", import.meta.url).href;

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function makeVault(stateDir) {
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

function spawnCli(args, env = {}) {
  const child = spawn("node", [CLI, ...args], { env: { ...process.env, ...env } });
  const out = { stdout: "", stderr: "" };
  child.stdout.on("data", (d) => (out.stdout += d));
  child.stderr.on("data", (d) => (out.stderr += d));
  const done = new Promise((resolve) => child.on("close", (code) => resolve({ code, ...out })));
  return { child, out, done };
}

function addBearer(stateDir, name) {
  return spawnCli(
    ["add", "--name", name, "--type", "bearer", "--domains", "a.test", "--value-env", "V", "--state-dir", stateDir],
    { V: `value-${name}` },
  ).done;
}

async function holdLock(stateDir) {
  const child = spawn(
    "node",
    [
      "--input-type=module",
      "-e",
      `import { acquireVaultLock } from ${JSON.stringify(LOCK_MODULE)};
       await acquireVaultLock(${JSON.stringify(stateDir)});
       process.stdout.write("held");
       setInterval(() => {}, 1000);`,
    ],
    { stdio: ["ignore", "pipe", "inherit"] },
  );
  await new Promise((resolve, reject) => {
    child.stdout.once("data", resolve);
    child.once("exit", () => reject(new Error("the holder exited before taking the lock")));
  });
  return child;
}

async function killHolder(child) {
  const gone = new Promise((resolve) => child.once("exit", resolve));
  child.kill("SIGKILL");
  await gone;
}

describe("vault lock", () => {
  let stateDir;
  let privateKeyPem;

  const lockPath = () => `${statePaths(stateDir).vaultFile}.lock`;

  async function names() {
    const vault = await openVault({ stateDir, privateKeyPem });
    const listed = vault.list().map((m) => m.name).sort();
    vault.lock();
    return listed;
  }

  async function assertNothingLeft() {
    const left = (await fs.readdir(stateDir)).filter((f) => f.startsWith("vault.enc."));
    assert.deepEqual(left, [], "the lock and its claims must not outlive the write");
  }

  beforeEach(async () => {
    stateDir = await fs.mkdtemp(path.join(os.tmpdir(), "vault-lock-"));
    privateKeyPem = await makeVault(stateDir);
  });

  afterEach(async () => {
    if (stateDir) await fs.rm(stateDir, { recursive: true, force: true });
  });

  it("keeps every record when many processes write at once", async () => {
    const wanted = Array.from({ length: 10 }, (_, i) => `cred-${i}`);
    const results = await Promise.all(wanted.map((name) => addBearer(stateDir, name)));
    for (const r of results) assert.equal(r.code, 0, r.stdout + r.stderr);
    assert.deepEqual(await names(), wanted);
    await assertNothingLeft();
  });

  it("takes the lock over from a killed holder", async () => {
    const holder = await holdLock(stateDir);
    await killHolder(holder);
    await fs.access(lockPath());

    const started = Date.now();
    const r = await addBearer(stateDir, "after-kill");
    assert.equal(r.code, 0, r.stdout + r.stderr);
    assert.ok(Date.now() - started < 5000, "a dead holder must not be waited out");
    assert.deepEqual(await names(), ["after-kill"]);
    await assertNothingLeft();
  });

  it("lets only one of many waiters in at a time after the holder is killed", async () => {
    const holder = await holdLock(stateDir);
    const wanted = Array.from({ length: 8 }, (_, i) => `waiter-${i}`);
    const waiting = wanted.map((name) => addBearer(stateDir, name));
    await sleep(500);
    await killHolder(holder);

    for (const r of await Promise.all(waiting)) assert.equal(r.code, 0, r.stdout + r.stderr);
    assert.deepEqual(await names(), wanted);
    await assertNothingLeft();
  });

  it("recovers when the process clearing a dead holder was killed too", async () => {
    const holder = await holdLock(stateDir);
    await killHolder(holder);
    await fs.copyFile(lockPath(), `${lockPath()}.reap`);

    const r = await addBearer(stateDir, "after-both");
    assert.equal(r.code, 0, r.stdout + r.stderr);
    await assertNothingLeft();
  });

  it("does not take a reused pid for the holder", async () => {
    await fs.writeFile(
      lockPath(),
      JSON.stringify({ pid: process.pid, start: { boot: "", ticks: 1 } }),
    );
    const r = await addBearer(stateDir, "reused");
    assert.equal(r.code, 0, r.stdout + r.stderr);
    await assertNothingLeft();
  });

  it("takes over a lock file whose bytes were lost", async () => {
    await fs.writeFile(lockPath(), "\0\0\0\0");
    const r = await addBearer(stateDir, "lost-bytes");
    assert.equal(r.code, 0, r.stdout + r.stderr);
    await assertNothingLeft();
  });

  it("gives up after a bounded wait while the holder lives", async () => {
    const holder = await holdLock(stateDir);
    try {
      const started = Date.now();
      await assert.rejects(acquireVaultLock(stateDir, { timeoutMs: 300 }), { code: "VAULT_BUSY" });
      const waited = Date.now() - started;
      assert.ok(waited >= 300 && waited < 3000, `waited ${waited} ms`);
      await fs.access(lockPath());
    } finally {
      await killHolder(holder);
    }
  });

  it("answers VAULT_BUSY from the CLI and changes nothing", async () => {
    const holder = await holdLock(stateDir);
    try {
      const r = await addBearer(stateDir, "never");
      assert.equal(r.code, 1);
      const answer = JSON.parse(r.stdout);
      assert.equal(answer.ok, false);
      assert.equal(answer.error, "VAULT_BUSY");
      assert.deepEqual(await names(), []);
    } finally {
      await killHolder(holder);
    }
  });

  it("reads while another process holds the lock", async () => {
    const holder = await holdLock(stateDir);
    try {
      const r = await spawnCli(["list", "--state-dir", stateDir]).done;
      assert.equal(r.code, 0, r.stdout + r.stderr);
    } finally {
      await killHolder(holder);
    }
  });

  it("is not held while `add` waits for its value", async () => {
    const slow = spawnCli([
      "add", "--name", "typed", "--type", "bearer", "--domains", "a.test", "--state-dir", stateDir,
    ]);
    await sleep(700);
    const quick = await addBearer(stateDir, "quick");
    assert.equal(quick.code, 0, quick.stdout + quick.stderr);
    slow.child.stdin.end("typed-value");
    const r = await slow.done;
    assert.equal(r.code, 0, r.stdout + r.stderr);
    assert.deepEqual(await names(), ["quick", "typed"]);
  });

  it("is not held while the owner is asked, and the answer lands on the record as it is then", async () => {
    const seed = await openVault({ stateDir, privateKeyPem });
    seed.add({
      name: "api",
      type: "oauth2",
      domains: ["a.test"],
      access: "ro",
      tokenEndpoint: "https://a.test/token",
      clientId: "cid",
      refreshToken: "rt-1",
    });
    await seed.save();
    seed.lock();

    const asking = spawnCli(["set-access", "--name", "api", "--access", "rw", "--state-dir", stateDir], {
      AGENT_ID_NO_BROWSER: "1",
      AGENT_ID_SECURE_PROMPT: "browser",
    });
    let url = null;
    for (let i = 0; i < 100 && !url; i += 1) {
      await sleep(50);
      url = asking.out.stderr.match(/http:\/\/127\.0\.0\.1:\d+\/\?t=[a-f0-9]+/)?.[0] ?? null;
    }
    assert.ok(url, `no form was raised: ${asking.out.stderr}`);

    const rotating = await openVault({ stateDir, privateKeyPem });
    await rotating.beginWrite();
    rotating.get("api").refreshToken = "rt-2";
    await rotating.save();
    rotating.lock();

    const u = new URL(url);
    await fetch(`http://127.0.0.1:${u.port}/submit`, {
      method: "POST",
      body: new URLSearchParams({ _token: u.searchParams.get("t"), confirm: "api" }),
    });
    const r = await asking.done;
    assert.equal(r.code, 0, r.stdout + r.stderr);

    const disk = await openVault({ stateDir, privateKeyPem });
    assert.equal(disk.get("api").access, "rw");
    assert.equal(disk.get("api").refreshToken, "rt-2");
    disk.lock();
  });

  it("re-reads the file under the lock, and refuses a save from a handle that is behind", async () => {
    const behind = await openVault({ stateDir, privateKeyPem });
    const ahead = await openVault({ stateDir, privateKeyPem });
    ahead.add({ name: "first", type: "bearer", domains: ["a.test"], value: "V1" });
    await ahead.save();
    ahead.lock();

    behind.add({ name: "second", type: "bearer", domains: ["a.test"], value: "V2" });
    await assert.rejects(behind.save(), { code: "VAULT_CHANGED" });
    assert.deepEqual(await names(), ["first"]);

    await behind.beginWrite();
    assert.equal(behind.get("first").value, "V1");
    behind.add({ name: "second", type: "bearer", domains: ["a.test"], value: "V2" });
    await behind.save();
    behind.lock();
    assert.deepEqual(await names(), ["first", "second"]);
    await assertNothingLeft();
  });

  it("makes an import wait for the writer", async () => {
    const copy = path.join(stateDir, "copy.bin");
    await fs.copyFile(statePaths(stateDir).vaultFile, copy);
    const writer = await openVault({ stateDir, privateKeyPem });
    await writer.beginWrite();
    let imported = false;
    const importing = importVault({ stateDir, inPath: copy, overwrite: true }).then(() => {
      imported = true;
    });
    await sleep(200);
    assert.equal(imported, false);
    writer.lock();
    await importing;
    assert.equal(imported, true);
  });

  it("refuses to write with a key the file is no longer sealed to", async () => {
    const other = await fs.mkdtemp(path.join(os.tmpdir(), "vault-lock-other-"));
    try {
      await initVault({ stateDir: other, passphrase: "p" });
      const mine = await openVault({ stateDir, privateKeyPem });
      await importVault({ stateDir, inPath: statePaths(other).vaultFile, overwrite: true });
      await assert.rejects(mine.beginWrite(), { code: "VAULT_UNLOCK_FAILED" });
      mine.lock();
      await assertNothingLeft();
    } finally {
      await fs.rm(other, { recursive: true, force: true });
    }
  });
});

describe("vault rename", () => {
  let stateDir;
  let privateKeyPem;

  const rename = (...args) => spawnCli(["rename", ...args, "--state-dir", stateDir]).done;

  async function record(name) {
    const vault = await openVault({ stateDir, privateKeyPem });
    const rec = vault.get(name);
    const copy = rec ? { ...rec } : null;
    vault.lock();
    return copy;
  }

  before(async () => {
    stateDir = await fs.mkdtemp(path.join(os.tmpdir(), "vault-rename-"));
    privateKeyPem = await makeVault(stateDir);
    const seed = await openVault({ stateDir, privateKeyPem });
    seed.add({
      name: "notion",
      type: "oauth2",
      domains: ["mcp.test", "mcp.test:8080"],
      upstreamScheme: "http",
      description: "Work",
      tokenEndpoint: "https://auth.test/token",
      clientId: "cid",
      scope: "read write",
      refreshToken: "rt-1",
    });
    seed.add({ name: "github", type: "bearer", domains: ["api.test"], value: "V" });
    await seed.save();
    seed.lock();
  });

  after(async () => {
    if (stateDir) await fs.rm(stateDir, { recursive: true, force: true });
  });

  it("keeps everything but the name and the update stamp", async () => {
    const before = await record("notion");
    await sleep(5);
    const r = await rename("--name", "notion", "--to", "moving.notion");
    assert.equal(r.code, 0, r.stdout + r.stderr);
    const after = await record("moving.notion");
    assert.deepEqual(JSON.parse(r.stdout), {
      ok: true,
      name: "moving.notion",
      previousName: "notion",
      type: "oauth2",
      updatedAt: after.updatedAt,
    });
    assert.ok(after.updatedAt > before.updatedAt);
    assert.deepEqual(after, { ...before, name: "moving.notion", updatedAt: after.updatedAt });
    assert.equal(await record("notion"), null);
  });

  it("refuses a name that is taken", async () => {
    const r = await rename("--name", "moving.notion", "--to", "github");
    assert.equal(r.code, 1);
    assert.deepEqual(JSON.parse(r.stdout), {
      ok: false,
      error: "A credential named 'github' already exists; nothing was renamed.",
    });
    assert.equal((await record("github")).value, "V");
    assert.ok(await record("moving.notion"));
  });

  it("refuses a credential that is not there", async () => {
    const r = await rename("--name", "notion", "--to", "elsewhere");
    assert.equal(r.code, 1);
    assert.deepEqual(JSON.parse(r.stdout), { ok: false, error: "No credential named 'notion'" });
    assert.equal(await record("elsewhere"), null);
  });

  it("refuses a name the vault does not take, and a missing flag", async () => {
    const bad = await rename("--name", "github", "--to", "has space");
    assert.equal(bad.code, 1);
    assert.match(JSON.parse(bad.stdout).error, /Invalid credential name/);
    const noTo = await rename("--name", "github");
    assert.equal(noTo.code, 1);
    assert.match(JSON.parse(noTo.stdout).error, /--to/);
    const noName = await rename("--to", "x");
    assert.equal(noName.code, 1);
    assert.match(JSON.parse(noName.stdout).error, /--name/);
    assert.ok(await record("github"));
  });

  it("keeps a card linked to the address it is billed to", async () => {
    const vault = await openVault({ stateDir, privateKeyPem });
    vault.add({
      name: "billing-1",
      type: "address",
      domains: [],
      access: "ro",
      billingFirstName: "A",
      billingLastName: "B",
      billingAddressLine1: "1 Main St",
      billingCity: "Town",
      billingPostalCode: "12345",
      billingCountry: "US",
    });
    vault.add({
      name: "visa",
      type: "card",
      domains: [],
      access: "ro",
      cardNumber: "4242424242424242",
      cardExpiry: `12${String(new Date().getFullYear() + 2).slice(2)}`,
      cardSecurityCode: "123",
      cardholderName: "A B",
      billingAddress: "billing-1",
    });
    vault.rename("billing-1", "home");
    assert.equal(vault.get("visa").billingAddress, "home");
    vault.lock();
  });

  it("shows every field an oauth2 and a bearer record holds, under the new name", async () => {
    const oauth = JSON.parse(
      (await spawnCli(["show", "--name", "moving.notion", "--state-dir", stateDir]).done).stdout,
    );
    assert.equal(oauth.ok, true);
    assert.equal(oauth.sealed, undefined);
    const { createdAt, updatedAt, lastUsedAt, ...fields } = oauth.credential;
    assert.equal(typeof createdAt, "number");
    assert.equal(typeof updatedAt, "number");
    assert.equal(lastUsedAt, null);
    assert.deepEqual(fields, {
      name: "moving.notion",
      type: "oauth2",
      domains: ["mcp.test", "mcp.test:8080"],
      upstreamScheme: "http",
      description: "Work",
      tokenEndpoint: "https://auth.test/token",
      clientId: "cid",
      scope: "read write",
      refreshToken: "rt-1",
    });
    const bearer = JSON.parse(
      (await spawnCli(["show", "--name", "github", "--state-dir", stateDir]).done).stdout,
    );
    assert.equal(bearer.credential.value, "V");
  });
});

#!/usr/bin/env node

// Tests for the `login` credential type and the `set-totp` command:
//   - validateRecord happy/sad paths for `login`
//   - `add --type login --form` stores username/password/totpSecret without the
//     secrets ever appearing on the CLI's stdout/stderr
//   - `set-totp` attaches a 2FA seed (an otpauth:// URI) to an existing login
//
// Run: node --test tests/test-vault-login.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import os from "node:os";
import path from "node:path";
import { mkdtemp, rm, readFile } from "node:fs/promises";
import { spawn } from "node:child_process";
import http from "node:http";
import { generateKeyPairSync } from "node:crypto";

import {
  listMetadata,
  loginOtpMode,
  LOGIN_OTP_MODES,
  validateRecord,
} from "../plugins/agent-id-vault/lib/store.mjs";
import { initVault, openVault } from "../plugins/agent-id-vault/lib/vault.mjs";
import {
  writeJsonFile,
  statePaths,
} from "../plugins/agent-id-core/lib/state.mjs";
import { fingerprintPublicKeyPem } from "../plugins/agent-id-core/lib/crypto.mjs";

const CLI = new URL("../plugins/agent-id-vault/bin/cli.mjs", import.meta.url).pathname;

function loginRec(over = {}) {
  return {
    name: "demo",
    type: "login",
    domains: ["example.com"],
    username: "u",
    password: "p",
    ...over,
  };
}

async function makeVault(dir) {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const publicKeyPem = publicKey.export({ format: "pem", type: "spki" }).toString();
  const privateKeyPem = privateKey.export({ format: "pem", type: "pkcs8" }).toString();
  await writeJsonFile(statePaths(dir).mainKey, {
    version: 1,
    agentId: "main",
    keyNonce: 0,
    createdAt: 1,
    publicKeyPem,
    privateKeyPem,
    fingerprint: fingerprintPublicKeyPem(publicKeyPem),
  });
  await initVault({ stateDir: dir, privateKeyPem, agentId: "main" });
  return privateKeyPem;
}

function waitForUrl(child) {
  return new Promise((resolve, reject) => {
    let buf = "";
    const onData = (d) => {
      buf += d.toString();
      const m = buf.match(/http:\/\/127\.0\.0\.1:\d+\/\?t=[a-f0-9]+/);
      if (m) {
        child.stderr.off("data", onData);
        resolve(m[0]);
      }
    };
    child.stderr.on("data", onData);
    child.on("exit", () => reject(new Error(`CLI exited before printing a URL:\n${buf}`)));
  });
}

// ─── schema ───────────────────────────────────────────────────────────────────────

test("validateRecord: a valid login passes (otp defaults to interactive)", () => {
  assert.doesNotThrow(() => validateRecord(loginRec()));
  assert.doesNotThrow(() => validateRecord(loginRec({ otp: "none" })));
  assert.doesNotThrow(() => validateRecord(loginRec({ otp: "interactive" })));
  assert.doesNotThrow(() => validateRecord(loginRec({ loginUrl: "https://example.com/login" })));
});

test("loginOtpMode: one answer for a silent field, wherever it is read", () => {
  // The defect this closes: `add` wrote `interactive` for a silent flag while
  // validateRecord and listMetadata each read a silent field as `none`, so one
  // field meant three things and `vault list` told the agent a credential had no
  // codes for a sign-in that would raise a card.
  assert.equal(loginOtpMode({}), "interactive");
  assert.equal(loginOtpMode({ otp: null }), "interactive");
  assert.equal(loginOtpMode({ otp: "" }), "interactive");
  assert.equal(loginOtpMode(undefined), "interactive");
  // A stated mode is never reinterpreted — including the one the default is not.
  assert.equal(loginOtpMode({ otp: "none" }), "none");
  assert.equal(loginOtpMode({ otp: "totp" }), "totp");
  assert.equal(loginOtpMode({ otp: "interactive" }), "interactive");
  // Whatever it resolves to is a mode the vault accepts, so a silent record can
  // never validate into a value the enum does not hold.
  assert.ok(LOGIN_OTP_MODES.includes(loginOtpMode({})));
});

test("listMetadata reports the same mode validateRecord enforced", () => {
  // These two disagreeing is what let a card-raising credential be reported as
  // having no codes, so they are pinned together rather than one at a time.
  const silent = loginRec();
  delete silent.otp;
  assert.doesNotThrow(() => validateRecord(silent));
  const [meta] = listMetadata({ credentials: [silent] });
  assert.equal(meta.otp, loginOtpMode(silent));
  assert.equal(meta.otp, "interactive");
});

test("validateRecord: login requires username and password", () => {
  assert.throws(
    () => validateRecord(loginRec({ password: "" })),
    /password.*required/i
  );
  assert.throws(
    () =>
      validateRecord({
        name: "demo",
        type: "login",
        domains: ["x"],
        password: "p",
      }),
    /username.*required/i
  );
});

// ─── passwordless ─────────────────────────────────────────────────────────────────

test("validateRecord: a passwordless login needs no password, but still needs a code step", () => {
  const pwless = {
    name: "demo",
    type: "login",
    domains: ["x"],
    username: "u",
    passwordless: true,
  };
  assert.doesNotThrow(() => validateRecord({ ...pwless, otp: "interactive" }));
  assert.doesNotThrow(() =>
    validateRecord({ ...pwless, otp: "totp", totpSecret: "GEZDGNBVGY3TQOJQ" })
  );
  // Nothing to sign in with: no password and, said outright, no code either.
  assert.throws(
    () => validateRecord({ ...pwless, otp: "none" }),
    /needs otp=interactive or totp/i
  );
  // Silence is not that claim. A missing `otp` resolves to `interactive` —
  // identifier plus a mailed code, the commonest passwordless shape — so the
  // record stands. Only an explicit `none` contradicts `passwordless`.
  assert.doesNotThrow(() => validateRecord(pwless));
  // The username is still mandatory — it is what gets submitted.
  assert.throws(
    () =>
      validateRecord({
        name: "demo",
        type: "login",
        domains: ["x"],
        passwordless: true,
        otp: "interactive",
      }),
    /username.*required/i
  );
});

test("validateRecord: password + an e-mailed code stays expressible (the axes are separate)", () => {
  assert.doesNotThrow(() => validateRecord(loginRec({ otp: "interactive" })));
});

test("validateRecord: a stored login predating `passwordless` is still valid", () => {
  const legacy = {
    name: "demo",
    type: "login",
    domains: ["x"],
    username: "u",
    password: "p",
  };
  assert.doesNotThrow(() => validateRecord(legacy));
});

// ─── recipe ───────────────────────────────────────────────────────────────────────

test("validateRecord: a recipe is checked against the action vocabulary on the way in", () => {
  const withRecipe = (recipe) => loginRec({ recipe });
  assert.doesNotThrow(() =>
    validateRecord(
      withRecipe([
        { action: "fill", selector: "#u", value: "{username}" },
        { action: "click", selector: "#go" },
        { action: "wait", ms: 500 },
      ])
    )
  );
  assert.throws(() => validateRecord(withRecipe([{ action: "frobnicate" }])), /must be one of/i);
  assert.throws(() => validateRecord(withRecipe(["fill #u"])), /step 0 must be an object/i);
  assert.throws(() => validateRecord(withRecipe({ action: "fill" })), /must be an array of steps/i);
});

test("validateRecord: rejects a bad otp mode", () => {
  assert.throws(() => validateRecord(loginRec({ otp: "sms" })), /otp must be one of/i);
});

test("validateRecord: otp=totp requires a totpSecret", () => {
  assert.throws(() => validateRecord(loginRec({ otp: "totp" })), /totpSecret.*required/i);
  assert.doesNotThrow(() =>
    validateRecord(loginRec({ otp: "totp", totpSecret: "GEZDGNBVGY3TQOJQ" }))
  );
});

test("validateRecord: rejects an invalid loginUrl", () => {
  assert.throws(() => validateRecord(loginRec({ loginUrl: "not a url" })), /loginUrl/i);
});

// ─── add --type login --form (secret never leaks) ──────────────────────────────────

test("add --type login --form stores username/password/totpSecret; nothing leaks to the agent", async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), "vault-login-"));
  try {
    const privateKeyPem = await makeVault(dir);
    const USER = "alice@example.com";
    const PW = "p@ss-only-the-form-sees";
    const SEED = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    const child = spawn(
      "node",
      [
        CLI, "add", "--name", "demo", "--type", "login",
        "--otp", "totp", "--login-url", "https://example.com/login",
        "--form", "--state-dir", dir,
      ],
      {
        env: {
          ...process.env,
          AGENT_ID_NO_BROWSER: "1",
          AGENT_ID_SECURE_PROMPT: "browser",
        },
      }
    );
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => (stdout += d));
    child.stderr.on("data", (d) => (stderr += d));

    const u = new URL(await waitForUrl(child));
    const token = u.searchParams.get("t");
    const res = await fetch(`http://127.0.0.1:${u.port}/submit`, {
      method: "POST",
      body: new URLSearchParams({
        _token: token,
        username: USER,
        password: PW,
        totpSecret: SEED,
      }),
    });
    assert.equal(res.status, 200);

    const code = await new Promise((r) => child.on("exit", r));
    assert.equal(code, 0, `CLI failed: ${stderr}`);

    // The username is non-secret context, but the password and seed must not leak.
    assert.ok(!stdout.includes(PW) && !stderr.includes(PW), "password leaked");
    assert.ok(!stdout.includes(SEED) && !stderr.includes(SEED), "TOTP seed leaked");
    assert.equal(JSON.parse(stdout).type, "login");

    const vault = await openVault({ stateDir: dir, privateKeyPem });
    const rec = vault.get("demo");
    assert.equal(rec.username, USER);
    assert.equal(rec.password, PW);
    assert.equal(rec.otp, "totp");
    assert.equal(rec.totpSecret, SEED);
    assert.deepEqual(rec.domains, ["example.com"]); // derived from loginUrl host
    vault.lock();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// ─── the passwordless card: ONE field ──────────────────────────────────────────────

test("add --type login --passwordless --form shows a single identifier field, and stores no password", async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), "vault-pwless-"));
  try {
    const privateKeyPem = await makeVault(dir);
    const USER = "alice@example.com";

    const child = spawn(
      "node",
      [
        CLI, "add", "--name", "booking", "--type", "login",
        "--passwordless", "--otp", "interactive",
        "--login-url", "https://account.example.com/sign-in",
        "--form", "--state-dir", dir,
      ],
      {
        env: {
          ...process.env,
          AGENT_ID_NO_BROWSER: "1",
          AGENT_ID_SECURE_PROMPT: "browser",
          AGENT_ID_SAVE_TO_VAULT_BOX: "1",
        },
      }
    );
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => (stdout += d));
    child.stderr.on("data", (d) => (stderr += d));

    const u = new URL(await waitForUrl(child));
    const token = u.searchParams.get("t");

    // The card itself is the contract: one field to type, the identifier — and
    // the owner's say over keeping it, which is a box, not a field.
    const html = await (await fetch(u)).text();
    const names = [...html.matchAll(/<input[^>]*\bname="([^"]+)"/g)]
      .map((m) => m[1])
      .filter((n) => n !== "_token");
    assert.deepEqual(
      names,
      ["username", "saveToVault"],
      `expected the identifier and the Save to vault box, got ${names.join(", ")}`,
    );
    assert.ok(!/type="password"/.test(html), "a passwordless card must render no password input");
    assert.match(html, /name="saveToVault" type="checkbox" value="true" checked/, "the box starts ticked");

    const res = await fetch(`http://127.0.0.1:${u.port}/submit`, {
      method: "POST",
      body: new URLSearchParams({ _token: token, username: USER }),
    });
    assert.equal(res.status, 200);

    const code = await new Promise((r) => child.on("exit", r));
    assert.equal(code, 0, `CLI failed: ${stderr}`);

    const vault = await openVault({ stateDir: dir, privateKeyPem });
    const rec = vault.get("booking");
    assert.equal(rec.username, USER);
    assert.equal(rec.passwordless, true);
    assert.equal(rec.password, undefined, "nothing may be stored as a password");
    assert.equal(rec.otp, "interactive");
    assert.deepEqual(rec.domains, ["account.example.com"]);
    vault.lock();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("add --type login without --domains or --login-url is refused instead of minting an unusable cred", async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), "vault-nodomains-"));
  try {
    await makeVault(dir);
    const child = spawn(
      "node",
      [
        CLI,
        "add",
        "--name",
        "x",
        "--type",
        "login",
        "--username",
        "u",
        "--password",
        "p",
        "--state-dir",
        dir,
      ],
      { env: { ...process.env } }
    );
    let stdout = "";
    child.stdout.on("data", (d) => (stdout += d));
    const code = await new Promise((r) => child.on("exit", r));
    assert.notEqual(code, 0, "must not succeed");
    assert.match(stdout, /--domains .* or a --login-url/i);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// ─── set-totp (attach a seed later, accepting an otpauth:// URI) ────────────────────

test("set-totp attaches a TOTP seed (otpauth URI) to an existing interactive login", async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), "vault-settotp-"));
  try {
    const privateKeyPem = await makeVault(dir);
    // Seed the vault with a login that has no 2FA seed yet.
    let vault = await openVault({ stateDir: dir, privateKeyPem });
    vault.add(loginRec({ otp: "interactive" }));
    await vault.save();
    vault.lock();

    const SEED_URI =
      "otpauth://totp/Demo:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&period=30&digits=6";
    const child = spawn(
      "node",
      [
        CLI,
        "set-totp",
        "--name",
        "demo",
        "--seed-env",
        "SEED_URI",
        "--state-dir",
        dir,
      ],
      { env: { ...process.env, SEED_URI } }
    );
    let stderr = "";
    child.stderr.on("data", (d) => (stderr += d));
    const code = await new Promise((r) => child.on("exit", r));
    assert.equal(code, 0, `set-totp failed: ${stderr}`);

    vault = await openVault({ stateDir: dir, privateKeyPem });
    const rec = vault.get("demo");
    assert.equal(rec.otp, "totp");
    assert.equal(rec.totpSecret, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    assert.equal(rec.period, 30);
    assert.equal(rec.digits, 6);
    vault.lock();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// ─── set-answer (a reply to the website's secret question) ─────────────────────────

function runVaultCli(dir, args, env = {}) {
  return new Promise((resolve) => {
    const child = spawn("node", [CLI, ...args, "--state-dir", dir], {
      env: { ...process.env, ...env },
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => (stdout += d));
    child.stderr.on("data", (d) => (stderr += d));
    child.on("exit", (code) => resolve({ code, stdout, stderr }));
  });
}

function runVaultCliWithStdin(dir, args, stdin, env = {}) {
  return new Promise((resolve) => {
    const child = spawn("node", [CLI, ...args, "--state-dir", dir], {
      env: { ...process.env, ...env },
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => (stdout += d));
    child.stderr.on("data", (d) => (stderr += d));
    child.on("exit", (code) => resolve({ code, stdout, stderr }));
    child.stdin.end(stdin);
  });
}

test("form-spec prints the card add --form would raise, and touches no vault", async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), "vault-formspec-"));
  try {
    const { code, stdout, stderr } = await runVaultCli(
      dir,
      ["form-spec", "--name", "booking", "--type", "login", "--login-url", "https://account.booking.com/sign-in"],
      { AGENT_ID_SAVE_TO_VAULT_BOX: "1" },
    );
    assert.equal(code, 0, stderr);
    const { ok, spec } = JSON.parse(stdout);
    assert.equal(ok, true);
    assert.equal(spec.title, "Enter it securely");
    assert.match(spec.description, /sign-in/);
    assert.deepEqual(spec.fields.map((f) => f.name), ["username", "password", "saveToVault"]);
    assert.equal(spec.label, 'enter the "booking" secret');
    assert.ok(spec.security.length > 0);

    const passwordless = JSON.parse(
      (
        await runVaultCli(dir, [
          "form-spec", "--name", "airbnb", "--type", "login", "--login-url", "https://www.airbnb.com/login",
          "--passwordless", "--otp", "interactive",
        ])
      ).stdout,
    );
    assert.deepEqual(passwordless.spec.fields.map((f) => f.name), ["username"]);

    const refused = await runVaultCli(dir, ["form-spec", "--name", "x", "--type", "login"]);
    assert.notEqual(refused.code, 0, "the same shape errors as add");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("add --form --values-stdin stores the values the runtime collected; none of them in argv", async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), "vault-valuesstdin-"));
  try {
    const privateKeyPem = await makeVault(dir);
    const { code, stdout, stderr } = await runVaultCliWithStdin(
      dir,
      ["add", "--name", "booking", "--type", "login", "--login-url", "https://account.booking.com/sign-in", "--form", "--values-stdin"],
      JSON.stringify({ username: "owner@acme.test", password: "hunter2", saveToVault: "true" }),
      { AGENT_ID_SAVE_TO_VAULT_BOX: "1" },
    );
    assert.equal(code, 0, stderr);
    assert.equal(JSON.parse(stdout).ok, true, stdout);
    assert.ok(!stdout.includes("hunter2"), "the password never comes back out");

    const vault = await openVault({ stateDir: dir, privateKeyPem });
    const rec = vault.get("booking");
    assert.equal(rec.username, "owner@acme.test");
    assert.equal(rec.password, "hunter2");
    vault.lock();

    const garbled = await runVaultCliWithStdin(
      dir,
      ["add", "--name", "other", "--type", "login", "--login-url", "https://example.com/", "--form", "--values-stdin"],
      "not json",
    );
    assert.notEqual(garbled.code, 0);
    assert.match(garbled.stdout, /--values-stdin is not valid JSON/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("set-answer stores a reply under its key; list shows the key and never the reply", async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), "vault-setanswer-"));
  try {
    const privateKeyPem = await makeVault(dir);
    let vault = await openVault({ stateDir: dir, privateKeyPem });
    vault.add(loginRec({ otp: "interactive" }));
    await vault.save();
    vault.lock();

    const ANSWER = "Biscuit the second";
    const stored = await runVaultCli(
      dir,
      ["set-answer", "--name", "demo", "--key", "first_pet", "--answer-env", "ANSWER"],
      { ANSWER },
    );
    assert.equal(stored.code, 0, stored.stderr);
    assert.deepEqual(JSON.parse(stored.stdout).answerKeys, ["first_pet"]);
    assert.ok(!stored.stdout.includes(ANSWER), "the reply never reaches stdout");

    vault = await openVault({ stateDir: dir, privateKeyPem });
    assert.deepEqual(vault.get("demo").answers, { first_pet: ANSWER });
    vault.lock();

    const listed = await runVaultCli(dir, ["list"]);
    assert.equal(listed.code, 0, listed.stderr);
    assert.ok(listed.stdout.includes("first_pet"), listed.stdout);
    assert.ok(!listed.stdout.includes(ANSWER), "list carries the key, not the reply");

    const replaced = await runVaultCli(
      dir,
      ["set-answer", "--name", "demo", "--key", "first_pet", "--answer-env", "ANSWER"],
      { ANSWER: "Rex" },
    );
    assert.equal(replaced.code, 0, replaced.stderr);
    vault = await openVault({ stateDir: dir, privateKeyPem });
    assert.deepEqual(vault.get("demo").answers, { first_pet: "Rex" });
    vault.lock();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("set-answer refuses a malformed key and a credential that is not a login", async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), "vault-setanswer-bad-"));
  try {
    const privateKeyPem = await makeVault(dir);
    const vault = await openVault({ stateDir: dir, privateKeyPem });
    vault.add(loginRec({ otp: "interactive" }));
    vault.add({ name: "token", type: "bearer", domains: ["api.example.com"], value: "t" });
    await vault.save();
    vault.lock();

    for (const key of ["First Pet", "pet.name", "", "x".repeat(41)]) {
      const refused = await runVaultCli(
        dir,
        ["set-answer", "--name", "demo", "--key", key, "--answer-env", "ANSWER"],
        { ANSWER: "Rex" },
      );
      assert.notEqual(refused.code, 0, `key ${JSON.stringify(key)} was accepted`);
    }
    const notLogin = await runVaultCli(
      dir,
      ["set-answer", "--name", "token", "--key", "first_pet", "--answer-env", "ANSWER"],
      { ANSWER: "Rex" },
    );
    assert.notEqual(notLogin.code, 0);
    assert.ok(`${notLogin.stdout}${notLogin.stderr}`.includes("login"), notLogin.stdout);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("a login's answers must be key → non-empty string", () => {
  assert.throws(() => validateRecord(loginRec({ answers: ["Rex"] })), /answers must be an object/);
  assert.throws(() => validateRecord(loginRec({ answers: { "Bad Key": "Rex" } })), /answer key/);
  assert.throws(() => validateRecord(loginRec({ answers: { first_pet: "" } })), /non-empty string/);
  assert.doesNotThrow(() => validateRecord(loginRec({ answers: { first_pet: "Rex" } })));
});

// ─── set-recipe ───────────────────────────────────────────────────────────────────

test("set-recipe attaches a recipe to an existing login and re-validates its steps", async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), "vault-setrecipe-"));
  try {
    const privateKeyPem = await makeVault(dir);
    let vault = await openVault({ stateDir: dir, privateKeyPem });
    vault.add(loginRec({ otp: "interactive" }));
    await vault.save();
    vault.lock();

    const RECIPE = JSON.stringify([
      { action: "fill", selector: "input[type=email]", value: "{username}" },
      { action: "press", selector: "input[type=email]", key: "Enter" },
      {
        action: "fill",
        selector: "input[autocomplete=one-time-code]",
        value: "{otp}",
      },
    ]);
    const run = (args) =>
      new Promise((resolve) => {
        const child = spawn("node", [
          CLI,
          "set-recipe",
          "--name",
          "demo",
          ...args,
          "--state-dir",
          dir,
        ]);
        let stdout = "";
        child.stdout.on("data", (d) => (stdout += d));
        child.on("exit", (code) => resolve({ code, stdout }));
      });

    const ok = await run(["--recipe", RECIPE]);
    assert.equal(ok.code, 0, ok.stdout);
    assert.equal(JSON.parse(ok.stdout).steps, 3);

    vault = await openVault({ stateDir: dir, privateKeyPem });
    assert.equal(vault.get("demo").recipe.length, 3);
    vault.lock();

    // An unknown action is refused here, not mid-login with a browser open.
    const bad = await run([
      "--recipe",
      JSON.stringify([{ action: "frobnicate" }]),
    ]);
    assert.notEqual(bad.code, 0);
    assert.match(bad.stdout, /must be one of/i);

    const garbage = await run(["--recipe", "{not json"]);
    assert.notEqual(garbage.code, 0);
    assert.match(garbage.stdout, /not valid JSON/i);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// ─── list metadata ────────────────────────────────────────────────────────────────

test("listMetadata surfaces a login's shape without surfacing its secrets", () => {
  const [meta] = listMetadata({
    credentials: [
      loginRec({
        otp: "interactive",
        passwordless: true,
        password: undefined,
        loginUrl: "https://example.com/login",
        recipe: [{ action: "click", selector: "#go" }],
        createdAt: 1,
        updatedAt: 2,
      }),
    ],
  });
  assert.equal(meta.otp, "interactive");
  assert.equal(meta.passwordless, true);
  assert.equal(meta.loginUrl, "https://example.com/login");
  assert.equal(meta.hasRecipe, true);
  assert.equal(meta.username, undefined, "the identifier is a secret field");
  assert.equal(meta.password, undefined);
  assert.equal(meta.recipe, undefined, "the steps themselves stay in the record");
});

test("the card names the site, not the credential the agent invented", async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), "vault-cardtitle-"));
  try {
    await makeVault(dir);

    const child = spawn(
      "node",
      [
        CLI, "add", "--name", "airbnb-passwordless-again", "--type", "login",
        "--passwordless", "--otp", "interactive",
        "--login-url", "https://www.airbnb.com/login",
        "--form", "--state-dir", dir,
      ],
      {
        env: {
          ...process.env,
          AGENT_ID_NO_BROWSER: "1",
          AGENT_ID_SECURE_PROMPT: "browser",
        },
      }
    );
    child.stdout.on("data", () => {});
    child.stderr.on("data", () => {});

    const u = new URL(await waitForUrl(child));
    const html = await (await fetch(u)).text();

    // The name is the vault's key and the agent's to choose; it named its own
    // second attempt, and the owner was asked to "Add credential:
    // airbnb-passwordless-again" while looking at Airbnb's sign-in page.
    assert.ok(!html.includes("airbnb-passwordless-again"), "the credential's name must not reach the card");
    // The title says what is being asked, the line below says what it is for.
    assert.match(html, /Enter it securely/);
    assert.match(html, /Airbnb\.com sign-in/, "the site, as the owner calls it");
    assert.ok(!html.includes("www.Airbnb"), "a sign-in subdomain is noise");
    // Metadata for addressing a credential, not for a person: `*.airbnb.com` reads
    // as a typo, and the type is the agent's vocabulary.
    assert.ok(!html.includes("login ·"), "the type does not belong on the card");
    assert.ok(!/\*\.airbnb\.com/.test(html), "the allowlist does not belong on the card");
    // The primitive told the owner nothing they could act on, and read as a warning
    // label on a screen meant to reassure.
    assert.ok(!/AES-256-GCM|HKDF/.test(html), "no cipher names on a card");
    // "isn't saved anywhere" was false on the one card whose whole purpose is to
    // save it. What is true is where it goes, and that is the reassuring part.
    assert.match(html, /I never see it\. It goes straight into your encrypted vault\./);
    assert.ok(!/isn't saved anywhere/.test(html), "the card must not deny what it is doing");
    // Airbnb's own first screen says "Phone number or email"; the old label
    // promised a mailbox and the code arrived as an SMS.
    assert.match(html, /Email or phone number/, "a passwordless identifier is not email-only");
    // Step one of two: submitting it looks like nothing happened unless it says so.
    assert.match(html, /The code comes at sign-in/);

    child.kill();
    await new Promise((r) => child.on("exit", r));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// ─── a card the OWNER ended, told apart from a card that broke ────────────────────

// Live incident: the owner pressed the card's "sign in from the browser" link on
// a `vault_add` form. Every way of ending that card collapsed into one opaque
// `secure form: …` string, which reads to a model like a transient fault — so it
// called `vault_add` again and the owner got the same form a second time.
function hostedSocket(reason) {
  const sock = path.join(os.tmpdir(), `vault-card-${process.pid}-${Date.now()}.sock`);
  const server = http.createServer((req, res) => {
    req.on("data", () => {});
    req.on("end", () => {
      const body = JSON.stringify(reason ? { error: "cancelled", reason } : { error: "cancelled" });
      res.writeHead(409, { "content-type": "application/json" });
      res.end(body);
    });
  });

  return new Promise((resolve) => server.listen(sock, () => resolve({ sock, server })));
}

async function addAgainstCard({ dir, reason }) {
  const { sock, server } = await hostedSocket(reason);
  try {
    const child = spawn(
      "node",
      [
        CLI, "add", "--name", "booking", "--type", "login",
        "--passwordless", "--otp", "interactive",
        "--login-url", "https://account.example.com/sign-in",
        "--form", "--state-dir", dir,
      ],
      {
        env: {
          ...process.env,
          AGENT_ID_SECURE_PROMPT: "hosted",
          AGENT_ID_SECURE_PROMPT_SOCK: sock,
        },
      }
    );
    let stdout = "";
    child.stdout.on("data", (d) => (stdout += d));
    const code = await new Promise((r) => child.on("exit", r));

    return { code, out: JSON.parse(stdout) };
  } finally {
    server.close();
  }
}

// Same stubbed card host, driving `set-totp --form` instead. The credential has
// to exist first, which `add` without `--form` does without raising anything.
async function setTotpAgainstCard({ dir, reason }) {
  const { sock, server } = await hostedSocket(reason);
  try {
    const child = spawn(
      "node",
      [CLI, "set-totp", "--name", "booking", "--form", "--state-dir", dir],
      {
        env: {
          ...process.env,
          AGENT_ID_SECURE_PROMPT: "hosted",
          AGENT_ID_SECURE_PROMPT_SOCK: sock,
        },
      }
    );
    let stdout = "";
    child.stdout.on("data", (d) => (stdout += d));
    const code = await new Promise((r) => child.on("exit", r));

    return { code, out: JSON.parse(stdout) };
  } finally {
    server.close();
  }
}

// Stripping the `action` stops the CALLER handing a browser over. It does not
// stop the model opening one itself — that tool is model-callable, and it is the
// whole premise of the pair. So the decline has to say why, or it is the same
// loop one step longer.
test("a seed card closed for the browser declines, and says a browser cannot finish it", async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), "vault-card-"));
  try {
    await makeVault(dir);
    // The credential has to exist before a seed can be set on it; plain `add`
    // raises no card.
    await new Promise((resolve) => {
      const child = spawn("node", [
        CLI, "add", "--name", "booking", "--type", "login",
        "--domains", "account.example.com", "--state-dir", dir,
      ]);
      child.on("exit", resolve);
    });
    const { code, out } = await setTotpAgainstCard({ dir, reason: "use_browser" });

    assert.equal(code, 1);
    assert.equal(out.error, "FORM_USE_BROWSER");
    assert.equal(out.stored, false);
    assert.equal(out.action, undefined, "a browser cannot put a seed in the vault");
    assert.match(out.message, /browser cannot finish this one/);
    assert.match(out.message, /do not open a browser for it/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("a card closed for the browser says so, and stores nothing", async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), "vault-card-"));
  try {
    const privateKeyPem = await makeVault(dir);
    const { code, out } = await addAgainstCard({ dir, reason: "use_browser" });

    assert.equal(code, 1);
    assert.equal(out.error, "FORM_USE_BROWSER");
    // The pair the caller matches on. There is no compiler across that boundary —
    // this assertion is the contract.
    assert.equal(out.action, "owner_must_drive");
    assert.equal(out.reason, "owner_chose_the_browser");
    assert.equal(out.retryable, false);
    assert.equal(out.url, "https://account.example.com/sign-in");
    assert.equal(out.stored, false);

    const vault = await openVault({ stateDir: dir, privateKeyPem });
    assert.ok(!vault.get("booking"), "nothing was written");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("a card simply dismissed is not the browser, and is not retryable either", async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), "vault-card-"));
  try {
    await makeVault(dir);
    const { code, out } = await addAgainstCard({ dir, reason: null });

    assert.equal(code, 1);
    assert.equal(out.error, "FORM_CANCELLED");
    assert.equal(out.reason, "owner_dismissed_the_card");
    assert.equal(out.retryable, false);
    assert.equal(out.action, undefined, "a dismissal asks for nothing to happen instead");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// ─── the "Save to vault" box ─────────────────────────────────────────────────────

async function addLoginThroughTheForm(dir, submitFields, { box = "1" } = {}) {
  const child = spawn(
    "node",
    [
      CLI, "add", "--name", "booking", "--type", "login",
      "--passwordless", "--otp", "interactive",
      "--login-url", "https://account.example.com/sign-in",
      "--form", "--state-dir", dir,
    ],
    {
      env: {
        ...process.env,
        AGENT_ID_NO_BROWSER: "1",
        AGENT_ID_SECURE_PROMPT: "browser",
        AGENT_ID_SAVE_TO_VAULT_BOX: box,
      },
    },
  );
  let stdout = "";
  let stderr = "";
  child.stdout.on("data", (d) => (stdout += d));
  child.stderr.on("data", (d) => (stderr += d));
  const u = new URL(await waitForUrl(child));
  const html = await (await fetch(u)).text();
  const res = await fetch(`http://127.0.0.1:${u.port}/submit`, {
    method: "POST",
    body: new URLSearchParams({ _token: u.searchParams.get("t"), ...submitFields }),
  });
  assert.equal(res.status, 200);
  const code = await new Promise((r) => child.on("exit", r));
  assert.equal(code, 0, `CLI failed: ${stderr}`);
  return { ...JSON.parse(stdout), html };
}

test("with the box off (the default), the card has no Save to vault row and the credential is kept", async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), "vault-login-"));
  try {
    const privateKeyPem = await makeVault(dir);
    const out = await addLoginThroughTheForm(dir, { username: "d@example.com" }, { box: "" });
    assert.equal(out.ok, true);
    assert.equal("transient" in out, false);
    assert.doesNotMatch(out.html, /name="saveToVault"/, "no box until the phone can draw one");
    assert.doesNotMatch(out.html, /Save to vault to use it once/, "and no line telling the owner to turn it off");

    const vault = await openVault({ stateDir: dir, privateKeyPem });
    assert.equal("transient" in vault.get("booking"), false);
    vault.lock();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("an unticked Save to vault box stores the credential for this sign-in only", async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), "vault-login-"));
  try {
    const privateKeyPem = await makeVault(dir);
    const before = Date.now();
    const out = await addLoginThroughTheForm(dir, { username: "d@example.com" });
    // An unchecked HTML checkbox posts nothing, and that is the "no" the card means.
    assert.equal(out.ok, true);
    assert.equal(out.transient, true);
    assert.match(out.note, /this sign-in only/);
    assert.match(out.html, /Turn off Save to vault to use it once/);

    const vault = await openVault({ stateDir: dir, privateKeyPem });
    const rec = vault.get("booking");
    assert.equal(rec.username, "d@example.com");
    assert.ok(!("saveToVault" in rec), "the box is the owner's answer, never a field of the record");
    assert.ok(rec.transient.until > before + 25 * 60 * 1000, "kept long enough for one sign-in");
    assert.equal(vault.list().find((c) => c.name === "booking").transient, true);
    vault.lock();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("a ticked Save to vault box — or a card without one — keeps the credential", async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), "vault-login-"));
  try {
    const privateKeyPem = await makeVault(dir);
    const out = await addLoginThroughTheForm(dir, { username: "d@example.com", saveToVault: "true" });
    assert.equal(out.ok, true);
    assert.equal("transient" in out, false);

    const vault = await openVault({ stateDir: dir, privateKeyPem });
    const rec = vault.get("booking");
    assert.equal("transient" in rec, false);
    assert.ok(!("saveToVault" in rec));
    assert.equal("transient" in vault.list().find((c) => c.name === "booking"), false);
    vault.lock();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("turning the box off on a re-add keeps a credential the owner already saved", async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), "vault-login-"));
  try {
    const privateKeyPem = await makeVault(dir);
    const first = await addLoginThroughTheForm(dir, { username: "old@example.com", saveToVault: "true" });
    assert.equal("transient" in first, false);

    const again = await addLoginThroughTheForm(dir, { username: "new@example.com" });
    assert.equal(again.ok, true);
    assert.equal("transient" in again, false);
    assert.match(again.note, /already saved/);

    const vault = await openVault({ stateDir: dir, privateKeyPem });
    const rec = vault.get("booking");
    assert.equal(rec.username, "new@example.com", "the re-add still updates the record");
    assert.equal("transient" in rec, false, "and leaves it a kept one");
    vault.lock();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("a transient credential past its window is gone on the next open, without that open writing the vault", async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), "vault-login-"));
  try {
    const privateKeyPem = await makeVault(dir);
    const vault = await openVault({ stateDir: dir, privateKeyPem });
    vault.add(loginRec({ name: "expired", transient: { until: Date.now() - 1 } }));
    vault.add(loginRec({ name: "live", transient: { until: Date.now() + 60_000 } }));
    vault.add(loginRec({ name: "kept" }));
    await vault.save();
    vault.lock();
    const vaultFile = statePaths(dir).vaultFile;
    const onDiskBefore = await readFile(vaultFile, "utf8");

    // Every reader sees it gone, and a read-only open is still read-only: `list`
    // racing an `add` must never write a payload of its own over the new record.
    const reopened = await openVault({ stateDir: dir, privateKeyPem });
    assert.deepEqual(reopened.list().map((c) => c.name).sort(), ["kept", "live"]);
    assert.equal(reopened.get("expired"), null);
    assert.equal(await readFile(vaultFile, "utf8"), onDiskBefore, "an open alone does not write");

    // The next real save carries the swept payload, so the disk catches up then.
    await reopened.save();
    reopened.lock();
    const again = await openVault({ stateDir: dir, privateKeyPem });
    assert.equal(again.get("expired"), null);
    assert.notEqual(await readFile(vaultFile, "utf8"), onDiskBefore);
    again.lock();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("consumeTransient removes a transient credential once, and never a kept one", async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), "vault-login-"));
  try {
    const privateKeyPem = await makeVault(dir);
    const vault = await openVault({ stateDir: dir, privateKeyPem });
    vault.add(loginRec({ name: "once", transient: { until: Date.now() + 60_000 } }));
    vault.add(loginRec({ name: "kept" }));

    assert.equal(vault.consumeTransient("once"), true);
    assert.equal(vault.get("once"), null);
    assert.equal(vault.consumeTransient("once"), false, "already gone");
    assert.equal(vault.consumeTransient("kept"), false);
    assert.ok(vault.get("kept"), "a kept credential is not the sign-in's to remove");
    assert.equal(vault.consumeTransient("nobody"), false);
    await vault.save();
    vault.lock();

    const reopened = await openVault({ stateDir: dir, privateKeyPem });
    assert.deepEqual(reopened.list().map((c) => c.name), ["kept"]);
    reopened.lock();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// ─── set-login-url (move a sign-in address without re-asking for the secret) ────

// Seed a login straight through the library: the point of these tests is the
// corrector, and going through `add` would raise a card to type a secret that is
// not what is being corrected.
async function seedLogin(dir, privateKeyPem, over = {}) {
  const vault = await openVault({ stateDir: dir, privateKeyPem });
  vault.add(
    loginRec({
      name: "booking",
      domains: ["*.booking.test"],
      loginUrl: "https://www.booking.test/sign-in.html",
      ...over,
    }),
  );
  await vault.save();
  vault.lock();
}

function runCli(args) {
  const child = spawn("node", [CLI, ...args], { env: { ...process.env } });
  let stdout = "";
  let stderr = "";
  child.stdout.on("data", (d) => (stdout += d));
  child.stderr.on("data", (d) => (stderr += d));

  return new Promise((resolve) =>
    child.on("exit", (code) => resolve({ code, stdout, stderr })),
  );
}

// The address a login starts from is only proved wrong by driving it, and a
// wrong one used to cost the owner a card: re-adding the credential is the only
// way to change it, and that asks for the secret they never got wrong.
test("set-login-url moves the address and leaves the secret alone", async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), "vault-setloginurl-"));
  try {
    const privateKeyPem = await makeVault(dir);
    await seedLogin(dir, privateKeyPem);

    const { code, stdout, stderr } = await runCli([
      "set-login-url",
      "--name",
      "booking",
      "--login-url",
      "https://account.booking.test/sign-in",
      "--state-dir",
      dir,
    ]);

    assert.equal(code, 0, `CLI failed: ${stderr}`);
    assert.match(stdout, /"ok": true/);
    assert.match(stderr, /sign-in\.html -> https:\/\/account\.booking\.test\/sign-in/);

    const vault = await openVault({ stateDir: dir, privateKeyPem });
    const rec = vault.get("booking");
    assert.equal(rec.loginUrl, "https://account.booking.test/sign-in");
    assert.equal(rec.password, "p", "the secret is untouched");
    assert.deepEqual(rec.domains, ["*.booking.test"], "and so is everything else");
    vault.lock();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("set-login-url refuses a credential type that has no sign-in address", async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), "vault-setloginurl-type-"));
  try {
    const privateKeyPem = await makeVault(dir);
    const vault = await openVault({ stateDir: dir, privateKeyPem });
    vault.add({ name: "token", type: "bearer", domains: ["api.booking.test"], value: "t" });
    await vault.save();
    vault.lock();

    const { code, stdout } = await runCli([
      "set-login-url",
      "--name",
      "token",
      "--login-url",
      "https://account.booking.test/sign-in",
      "--state-dir",
      dir,
    ]);

    assert.notEqual(code, 0, "must not succeed");
    assert.match(stdout, /not 'bearer'/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("set-login-url refuses a URL the parser rejects, rather than storing it", async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), "vault-setloginurl-bad-"));
  try {
    const privateKeyPem = await makeVault(dir);
    await seedLogin(dir, privateKeyPem);

    const { code, stdout } = await runCli([
      "set-login-url",
      "--name",
      "booking",
      "--login-url",
      "not a url",
      "--state-dir",
      dir,
    ]);

    assert.notEqual(code, 0, "must not succeed");
    // Refused by the record's own validation, reached through `vault.add` —
    // the corrector does not get its own weaker idea of a valid address.
    assert.match(stdout, /loginUrl is not a valid URL/);

    const vault = await openVault({ stateDir: dir, privateKeyPem });
    assert.equal(
      vault.get("booking").loginUrl,
      "https://www.booking.test/sign-in.html",
      "a refused write must leave the stored address as it was",
    );
    vault.lock();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// ─── the identifier the agent already knows starts the card ──────────────────────

// The agent had the owner's email and the card still asked for it from scratch:
// `--username` beside `--form` was read only when there was no form at all.
test("add --type login --form --username starts the card's username box with it", async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), "vault-username-default-"));
  let spec = null;
  const sock = path.join(os.tmpdir(), `vault-username-${process.pid}-${Date.now()}.sock`);
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (d) => (body += d));
    req.on("end", () => {
      spec = JSON.parse(body);
      const username = spec.fields.find((f) => f.name === "username");
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ values: { username: username.default, password: "pw-typed-by-owner" } }));
    });
  });
  await new Promise((resolve) => server.listen(sock, resolve));
  try {
    const privateKeyPem = await makeVault(dir);
    const child = spawn(
      "node",
      [
        CLI, "add", "--name", "evisa", "--type", "login",
        "--login-url", "https://www.evisa.example.com/sign-in",
        "--username", " owner@example.com ",
        "--form", "--state-dir", dir,
      ],
      { env: { ...process.env, AGENT_ID_SECURE_PROMPT: "hosted", AGENT_ID_SECURE_PROMPT_SOCK: sock } },
    );
    let stderr = "";
    child.stderr.on("data", (d) => (stderr += d));
    const code = await new Promise((r) => child.on("exit", r));
    assert.equal(code, 0, `CLI failed: ${stderr}`);

    const username = spec.fields.find((f) => f.name === "username");
    assert.equal(username.default, "owner@example.com");
    assert.equal(username.secret, false);
    assert.equal(spec.fields.find((f) => f.name === "password").default, undefined);

    const vault = await openVault({ stateDir: dir, privateKeyPem });
    assert.equal(vault.get("evisa").username, "owner@example.com");
    vault.lock();
  } finally {
    server.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("form-spec carries --username as the username's default, and nothing for a bare flag", async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), "vault-formspec-username-"));
  try {
    const base = ["form-spec", "--name", "evisa", "--type", "login", "--login-url", "https://www.evisa.example.com/sign-in"];
    const usernameOf = async (args) =>
      JSON.parse((await runVaultCli(dir, [...base, ...args])).stdout).spec.fields.find((f) => f.name === "username");

    assert.equal((await usernameOf(["--username", "owner@example.com"])).default, "owner@example.com");
    assert.ok(!("default" in (await usernameOf([]))), "no identifier, no default");
    assert.ok(!("default" in (await usernameOf(["--username", "--passwordless"]))), "a bare flag is no identifier");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

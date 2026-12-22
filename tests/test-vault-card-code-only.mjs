#!/usr/bin/env node

// A card stored for its security code alone, and its completion into a whole card,
// through the REAL CLI: `form-spec` for the form, `add --form --values-stdin` for
// the answer.
//
// Run: node --test tests/test-vault-card-code-only.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import os from "node:os";
import path from "node:path";
import { mkdtemp, rm, readFile } from "node:fs/promises";
import { spawn } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";

import { initVault, openVault } from "../plugins/agent-id-vault/lib/vault.mjs";
import { writeJsonFile, statePaths } from "../plugins/agent-id-core/lib/state.mjs";
import { fingerprintPublicKeyPem } from "../plugins/agent-id-core/lib/crypto.mjs";

const CLI = new URL("../plugins/agent-id-vault/bin/cli.mjs", import.meta.url).pathname;

// The Visa and Mastercard test PANs every processor publishes.
const PAN = "4242424242424242";
const OTHER_PAN = "5555555555554444";
const EXPIRY = "1234";
const CVC = "737";
const HOLDER = "Alien Owner";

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
}

function runCli(args, dir, stdin = null) {
  return new Promise((resolve) => {
    const child = spawn("node", [CLI, ...args, "--state-dir", dir]);
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => (stdout += d));
    child.stderr.on("data", (d) => (stderr += d));
    child.on("exit", (code) => resolve({ code, stdout, stderr, json: parsed(stdout) }));
    child.stdin.end(stdin == null ? "" : JSON.stringify(stdin));
  });
}

function parsed(stdout) {
  try {
    return JSON.parse(stdout);
  } catch {
    return null;
  }
}

const addCard = (dir, extra, values) =>
  runCli(["add", "--name", "card-1", "--type", "card", "--form", "--values-stdin", ...extra], dir, values);

async function stored(dir, name = "card-1") {
  const { privateKeyPem } = JSON.parse(await readFile(statePaths(dir).mainKey, "utf8"));
  const vault = await openVault({ stateDir: dir, privateKeyPem });
  try {
    return structuredClone(vault.get(name));
  } finally {
    vault.lock();
  }
}

async function withVault(run) {
  const dir = await mkdtemp(path.join(os.tmpdir(), "cardcode-"));
  try {
    await makeVault(dir);
    await run(dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

test("the code-only form asks for the security code and nothing else of the card", async () => {
  await withVault(async (dir) => {
    const { json } = await runCli(
      ["form-spec", "--name", "card-1", "--type", "card", "--code-only", "4242"],
      dir,
    );
    assert.deepEqual(json.spec.fields.map((field) => field.name), ["cardSecurityCode"]);
    assert.match(json.spec.description, /security code of your card ending 4242/);
  });
});

test("a code-only card holds the last four and the code, and fills only a code box", async () => {
  await withVault(async (dir) => {
    const added = await addCard(dir, ["--code-only", "4242"], { cardSecurityCode: CVC });
    assert.equal(added.code, 0, added.stdout);
    assert.equal(added.json.cardLast4, "4242");
    assert.equal(added.json.codeOnly, true);

    const rec = await stored(dir);
    assert.equal(rec.cardLast4, "4242");
    assert.equal(rec.cardSecurityCode, CVC);
    assert.equal(rec.cardNumber, undefined);
    assert.equal(rec.access, "ro");

    const entry = (await runCli(["list"], dir)).json.credentials.find((c) => c.name === "card-1");
    assert.equal(entry.cardLast4, "4242");
    assert.equal(entry.codeOnly, true);
    assert.ok(!("cardSecurityCode" in entry), "list exposed the security code");

    const fields = (await runCli(["card-fields", "--name", "card-1"], dir)).json.fields;
    assert.deepEqual(fields, ["cardSecurityCode"]);

    const read = (await runCli(["read-card", "--name", "card-1"], dir)).json.card;
    assert.equal(read.cardNumber, "");
    assert.equal(read.cardExpiry, "");
    assert.equal(read.cardSecurityCode, CVC);
    assert.equal(read.cardLast4, "4242");

    const shown = (await runCli(["show", "--name", "card-1"], dir)).stdout;
    assert.ok(!shown.includes(`"${CVC}"`), "show returned the security code");
  });
});

test("the completion form shows the code as saved, and the whole card keeps it", async () => {
  await withVault(async (dir) => {
    await addCard(dir, ["--code-only", "4242"], { cardSecurityCode: CVC });

    const { json } = await runCli(
      ["form-spec", "--name", "card-1", "--type", "card", "--complete", "4242"],
      dir,
    );
    const code = json.spec.fields.find((field) => field.name === "cardSecurityCode");
    assert.equal(code.required, false);
    assert.equal(code.placeholder, "Saved");
    assert.ok(!JSON.stringify(json).includes(CVC), "the form carried the saved code");

    const completed = await addCard(dir, ["--complete", "4242"], {
      cardNumber: PAN,
      cardExpiry: EXPIRY,
      cardSecurityCode: "",
      cardholderName: HOLDER,
    });
    assert.equal(completed.code, 0, completed.stdout);
    assert.equal(completed.json.codeOnly, undefined);

    const rec = await stored(dir);
    assert.equal(rec.cardNumber, PAN);
    assert.equal(rec.cardSecurityCode, CVC);
    assert.equal(rec.cardLast4, undefined);

    const entry = (await runCli(["list"], dir)).json.credentials.find((c) => c.name === "card-1");
    assert.equal(entry.cardLast4, "4242");
    assert.equal(entry.codeOnly, undefined);
  });
});

test("a code typed on the completion form replaces the saved one", async () => {
  await withVault(async (dir) => {
    await addCard(dir, ["--code-only", "4242"], { cardSecurityCode: CVC });
    const completed = await addCard(dir, ["--complete", "4242"], {
      cardNumber: PAN,
      cardExpiry: EXPIRY,
      cardSecurityCode: "911",
      cardholderName: HOLDER,
    });
    assert.equal(completed.code, 0, completed.stdout);
    assert.equal((await stored(dir)).cardSecurityCode, "911");
  });
});

test("the saved code is never given to another card's number", async () => {
  await withVault(async (dir) => {
    await addCard(dir, ["--code-only", "4242"], { cardSecurityCode: CVC });
    const refused = await addCard(dir, ["--complete", "4242"], {
      cardNumber: OTHER_PAN,
      cardExpiry: EXPIRY,
      cardholderName: HOLDER,
    });
    assert.notEqual(refused.code, 0);
    assert.match(refused.json.error, /another card's/);

    const rec = await stored(dir);
    assert.equal(rec.cardLast4, "4242");
    assert.equal(rec.cardNumber, undefined);
  });
});

test("the code alone is not stored over a whole card", async () => {
  await withVault(async (dir) => {
    const whole = { cardNumber: PAN, cardExpiry: EXPIRY, cardSecurityCode: CVC, cardholderName: HOLDER };
    assert.equal((await addCard(dir, [], whole)).code, 0);

    const refused = await addCard(dir, ["--code-only", "4242"], { cardSecurityCode: "911" });
    assert.notEqual(refused.code, 0);
    assert.match(refused.json.error, /already holds a whole card/);
    assert.equal((await stored(dir)).cardSecurityCode, CVC);
  });
});

test("only a code-only card of those last four is completed", async () => {
  await withVault(async (dir) => {
    const whole = { cardNumber: PAN, cardExpiry: EXPIRY, cardSecurityCode: CVC, cardholderName: HOLDER };
    const nothing = await addCard(dir, ["--complete", "4242"], whole);
    assert.notEqual(nothing.code, 0);
    assert.match(nothing.json.error, /is not that card/);

    await addCard(dir, ["--code-only", "4444"], { cardSecurityCode: CVC });
    const other = await addCard(dir, ["--complete", "4242"], whole);
    assert.notEqual(other.code, 0);
    assert.match(other.json.error, /is not that card/);
  });
});

test("the two card forms take four digits and a card", async () => {
  await withVault(async (dir) => {
    const short = await addCard(dir, ["--code-only", "42"], { cardSecurityCode: CVC });
    assert.match(short.json.error, /last four digits/);

    const both = await addCard(dir, ["--code-only", "4242", "--complete", "4242"], {});
    assert.match(both.json.error, /pass one/);

    const login = await runCli(
      ["add", "--name", "x", "--type", "bearer", "--domains", "a.example.com", "--code-only", "4242"],
      dir,
    );
    assert.match(login.json.error, /with --type card/);
  });
});

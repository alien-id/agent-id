// Alien Agent ID — Vault facade.
//
// Single import surface for callers (CLI, proxy). Backs onto lib/format.mjs
// for crypto + file layout and lib/store.mjs for record schema.
//
// Typical flow:
//
//   const vault = await openVault({ stateDir, passphrase });
//   const cred = vault.get("github-pat");
//   vault.add({ name: "x", type: "bearer", value: "...", domains: ["api.x.com"] });
//   await vault.save();
//
// Unlock attempts agent-key slot first (fast, unattended) then falls back
// to passphrase if provided. Throws if neither works.

import fs from "node:fs/promises";
import { randomBytes } from "node:crypto";

import {
  buildAgentKeySlot,
  buildMobileSlot,
  buildOwnerApprovalSlot,
  buildPassphraseSlot,
  buildPasskeySlot,
  decryptPayload,
  encryptPayload,
  findAgentKeySlot,
  findMobileSlots,
  findOwnerApprovalSlot,
  findPasskeySlots,
  generateMasterKey,
  mobileSlotChallenge,
  newVaultFile,
  nextSlotId,
  passkeySlotChallenge,
  unwrapSlotWithAgentKey,
  unwrapSlotWithOwnerApproval,
  unwrapSlotWithPassphrase,
  unwrapSlotWithPasskey,
  validateVaultHeader,
  vaultMode,
  verifyModeTag,
  VAULT_VERSION,
} from "./format.mjs";

import {
  addCredential,
  emptyPayload,
  getCredential,
  consumeTransient,
  listMetadata,
  sweepTransient,
  parsePayload,
  removeCredential,
  renameCredential,
  serializePayload,
  touchLastUsed,
  wipePayload,
} from "./store.mjs";

import {
  ensureDir,
  readJsonFile,
  setPrivateFilePermissions,
  statePaths,
} from "@alien-id/agent-id-core/lib/state.mjs";
import path from "node:path";

import { acquireVaultLock } from "./lock.mjs";

const VAULT_LOCKED = Symbol("vault-locked");

async function readVaultFile(filePath) {
  try {
    const raw = await fs.readFile(filePath, "utf8");
    return JSON.parse(raw);
  } catch (err) {
    if (err?.code === "ENOENT") return null;
    throw err;
  }
}

// Written temp-then-rename, in the same directory so the rename is a same-
// filesystem (atomic) one: `vault.enc` is the only copy of every credential in
// it, and a write interrupted in place would leave a truncated file that no
// unlock method can open. A reader therefore sees either the whole previous
// vault or the whole new one, never a partial write.
//
// The rename orders the two versions against a reader; it does not put either of
// them on the disk. With delayed allocation the file can be renamed into place
// with its length and none of its bytes, and a machine that loses power there
// comes back to a vault of that many NUL bytes — found on a guest whose VM was
// killed minutes after the vault was created, where every later unlock failed
// with a parse error on byte zero. So the bytes are flushed before the rename,
// and the rename itself after it; the directory flush is best effort, because a
// filesystem that will not open a directory for reading still has the file.
async function writeVaultFile(filePath, vaultFile) {
  await ensureDir(path.dirname(filePath));
  const tmpPath = `${filePath}.tmp-${process.pid}-${randomBytes(6).toString("hex")}`;
  try {
    const handle = await fs.open(tmpPath, "w", 0o600);
    try {
      await handle.writeFile(JSON.stringify(vaultFile, null, 2) + "\n", { encoding: "utf8" });
      await handle.sync();
    } finally {
      await handle.close();
    }
    await setPrivateFilePermissions(tmpPath);
    await fs.rename(tmpPath, filePath);
    await syncDirectory(path.dirname(filePath));
  } catch (err) {
    await fs.rm(tmpPath, { force: true }).catch(() => {});
    throw err;
  }
  await setPrivateFilePermissions(filePath);
}

async function syncDirectory(dirPath) {
  let handle;
  try {
    handle = await fs.open(dirPath, "r");
    await handle.sync();
  } catch {
    // The file is already on the disk; only the rename is at risk here.
  } finally {
    await handle?.close().catch(() => {});
  }
}

async function readExistingVault(stateDir) {
  const { vaultFile } = statePaths(stateDir);
  const file = await readVaultFile(vaultFile);
  if (!file) {
    const err = new Error(
      `Vault not found at ${vaultFile}. Run \`agent-id-vault init\` first.`,
    );
    err.code = "VAULT_NOT_FOUND";
    throw err;
  }
  validateVaultHeader(file);
  return file;
}

export async function vaultFileExists(stateDir) {
  const paths = statePaths(stateDir);
  try {
    await fs.access(paths.vaultFile);
    return true;
  } catch {
    return false;
  }
}

export async function loadAgentPrivateKey(stateDir) {
  const paths = statePaths(stateDir);
  const key = await readJsonFile(paths.mainKey, null);
  return key?.privateKeyPem || null;
}

// ─── Open / unlock ──────────────────────────────────────────────────────────────

export async function openVault({
  stateDir,
  passphrase = null,
  privateKeyPem = null,
  ownerApprovalKek = null,
  passkeyPrfSecret = null,
}) {
  const file = await readExistingVault(stateDir);

  let masterKey = null;
  const errors = [];

  if (privateKeyPem) {
    const slot = findAgentKeySlot(file.slots);
    if (slot) {
      try {
        masterKey = unwrapSlotWithAgentKey(slot, privateKeyPem);
      } catch (err) {
        errors.push(`agent-key slot ${slot.id}: ${err.message}`);
      }
    }
  }

  if (!masterKey && passphrase != null) {
    for (const slot of file.slots) {
      if (slot.type !== "passphrase") continue;
      try {
        masterKey = unwrapSlotWithPassphrase(slot, passphrase);
        break;
      } catch (err) {
        errors.push(`passphrase slot ${slot.id}: ${err.message}`);
      }
    }
  }

  if (!masterKey && ownerApprovalKek) {
    const slot = findOwnerApprovalSlot(file.slots);
    if (slot) {
      try {
        masterKey = unwrapSlotWithOwnerApproval(slot, ownerApprovalKek);
      } catch (err) {
        errors.push(`owner-approval slot ${slot.id}: ${err.message}`);
      }
    }
  }

  if (!masterKey && passkeyPrfSecret) {
    for (const slot of findPasskeySlots(file.slots)) {
      try {
        masterKey = unwrapSlotWithPasskey(slot, passkeyPrfSecret);
        break;
      } catch (err) {
        errors.push(`passkey slot ${slot.id}: ${err.message}`);
      }
    }
  }

  if (!masterKey) {
    const err = new Error(
      "Could not unlock vault — passphrase wrong or no usable slot. " +
        (errors.length ? `(${errors.join("; ")})` : ""),
    );
    err.code = "VAULT_UNLOCK_FAILED";
    throw err;
  }

  // The mode is bound to the master key; reject a vault whose mode was tampered.
  verifyModeTag(file, masterKey);

  const payloadJson = decryptPayload(masterKey, file.payload);
  const payload = parsePayload(payloadJson);

  return openedHandle({ stateDir, file, masterKey, payload });
}

// Open the vault when the master key was recovered out-of-band — e.g. the
// phone unsealed a mobile slot and handed the master key back to the proxy
// over the control plane. The bytes were already produced from a vault slot,
// so a wrong key fails the payload AEAD tag with VAULT_UNLOCK_FAILED.
export async function openVaultWithMasterKey({ stateDir, masterKey }) {
  const file = await readExistingVault(stateDir);
  const payload = payloadUnderKey(file, masterKey);
  return openedHandle({ stateDir, file, masterKey, payload });
}

function payloadUnderKey(file, masterKey) {
  // Decrypt the payload FIRST: its AES-GCM tag is what authenticates the key.
  // A wrong out-of-band master key fails here and is a plain unlock failure —
  // not "tampering". Only once the key is proven correct do we check the mode
  // tag, where a mismatch genuinely means the cleartext mode was edited.
  let payload;
  try {
    payload = parsePayload(decryptPayload(masterKey, file.payload));
  } catch (err) {
    const e = new Error(`Master key did not open the vault payload: ${err.message}`);
    e.code = "VAULT_UNLOCK_FAILED";
    throw e;
  }
  verifyModeTag(file, masterKey);
  return payload;
}

// Every open drops the transient records whose window has closed, so no reader
// sees one past its time. The sweep is in memory only: an open that also wrote
// would turn `list` and `show` into writers racing whoever is mid-`add`. The
// disk catches up with the next real save, which carries the swept payload.
function openedHandle({ stateDir, file, masterKey, payload }) {
  sweepTransient(payload);
  return buildVaultHandle({ stateDir, file, masterKey, payload });
}

// Read the mobile-slot challenges without unlocking. The proxy hands these to
// the phone while the vault is locked; they contain only the sealed box, never
// the master key.
export async function readMobileSlotChallenges(stateDir) {
  const paths = statePaths(stateDir);
  const file = await readVaultFile(paths.vaultFile);
  if (!file) return [];
  return findMobileSlots(file.slots || []).map(mobileSlotChallenge);
}

// Read the passkey-slot descriptors (credentialId, rpId, prfSalt) without
// unlocking — the secure form needs them to run a WebAuthn authenticate ceremony.
// Never exposes the wrapped key or any secret.
export async function readPasskeyChallenges(stateDir) {
  const paths = statePaths(stateDir);
  const file = await readVaultFile(paths.vaultFile);
  if (!file) return [];
  return findPasskeySlots(file.slots || []).map(passkeySlotChallenge);
}

// Read the owner-approval unlock descriptor without unlocking — only the public
// `keyRef` + SSO coordinates the approver needs to drive the unlock. The wrapped
// master key and KEK are never exposed. Returns null if no owner-approval slot.
export async function readOwnerApprovalChallenge(stateDir) {
  const paths = statePaths(stateDir);
  const file = await readVaultFile(paths.vaultFile);
  if (!file) return null;
  const slot = findOwnerApprovalSlot(file.slots || []);
  if (!slot) return null;
  return {
    slotId: slot.id,
    keyRef: slot.keyRef,
    ssoBaseUrl: slot.ssoBaseUrl || null,
    providerAddress: slot.providerAddress || null,
  };
}

// Recover the master key from an owner-approval slot given the SSO-released KEK,
// without building a vault handle. The approver (proxy CLI, or the test) POSTs
// the result to the control plane's /approve, exactly as the phone does after
// unsealing a mobile slot. The KEK is the caller's to zero afterwards.
export async function recoverMasterKeyViaOwnerApproval(stateDir, kek) {
  const paths = statePaths(stateDir);
  const file = await readVaultFile(paths.vaultFile);
  if (!file) {
    const err = new Error(`Vault not found at ${paths.vaultFile}.`);
    err.code = "VAULT_NOT_FOUND";
    throw err;
  }
  const slot = findOwnerApprovalSlot(file.slots || []);
  if (!slot) {
    const err = new Error("Vault has no owner-approval slot");
    err.code = "NO_OWNER_APPROVAL_SLOT";
    throw err;
  }
  return unwrapSlotWithOwnerApproval(slot, kek);
}

function buildVaultHandle({ stateDir, file, masterKey, payload }) {
  let state = { file, masterKey, payload };
  let releaseWrite = null;

  function assertOpen() {
    if (state === VAULT_LOCKED) throw new Error("Vault is locked");
  }

  async function beginWrite({ reread = true } = {}) {
    assertOpen();
    const release = await acquireVaultLock(stateDir);
    try {
      const onDisk = await readExistingVault(stateDir);
      assertOpen();
      if (reread) {
        const fresh = payloadUnderKey(onDisk, state.masterKey);
        sweepTransient(fresh);
        wipePayload(state.payload);
        state.file = onDisk;
        state.payload = fresh;
      } else if (JSON.stringify(onDisk.payload) !== JSON.stringify(state.file.payload)) {
        const err = new Error("The vault was changed by another process — nothing was written.");
        err.code = "VAULT_CHANGED";
        throw err;
      }
    } catch (err) {
      release();
      throw err;
    }
    releaseWrite = release;
  }

  function endWrite() {
    releaseWrite?.();
    releaseWrite = null;
  }

  async function write() {
    assertOpen();
    const { vaultFile } = statePaths(stateDir);
    const sealed = encryptPayload(state.masterKey, serializePayload(state.payload));
    const next = { ...state.file, payload: sealed };
    await writeVaultFile(vaultFile, next);
    if (state !== VAULT_LOCKED) state.file = next;
  }

  return {
    get stateDir() {
      return stateDir;
    },
    get mode() {
      return vaultMode(state.file);
    },
    get slots() {
      assertOpen();
      return state.file.slots.map((s) => ({
        id: s.id,
        type: s.type,
        agentId: s.agentId || null,
        deviceId: s.deviceId || null,
        keyRef: s.keyRef || null,
        credentialId: s.credentialId || null,
        deviceLabel: s.deviceLabel || null,
      }));
    },
    list() {
      assertOpen();
      return listMetadata(state.payload);
    },
    get(name) {
      assertOpen();
      return getCredential(state.payload, name);
    },
    has(name) {
      assertOpen();
      return getCredential(state.payload, name) !== null;
    },
    add(record) {
      assertOpen();
      return addCredential(state.payload, record);
    },
    remove(name) {
      assertOpen();
      return removeCredential(state.payload, name);
    },
    consumeTransient(name) {
      assertOpen();
      return consumeTransient(state.payload, name);
    },
    touchLastUsed(name) {
      assertOpen();
      touchLastUsed(state.payload, name);
    },
    addPassphraseSlot(passphrase) {
      assertOpen();
      // User-mode vaults can NEVER gain a passphrase (the agent can't enable one,
      // and there is no user→dev conversion). Only dev-mode vaults allow it.
      if (vaultMode(state.file) !== "dev") {
        const err = new Error(
          "passphrase slots are only allowed in dev-mode vaults — a user-mode vault " +
            "cannot enable a passphrase and cannot be converted to dev mode",
        );
        err.code = "PASSPHRASE_NOT_ALLOWED";
        throw err;
      }
      const id = nextSlotId(state.file.slots);
      const slot = buildPassphraseSlot(id, state.masterKey, passphrase);
      state.file.slots.push(slot);
      return slot;
    },
    addAgentKeySlot(privateKeyPem, agentId = null) {
      assertOpen();
      const id = nextSlotId(state.file.slots);
      const slot = buildAgentKeySlot(id, state.masterKey, privateKeyPem, agentId);
      state.file.slots.push(slot);
      return slot;
    },
    addMobileSlot(devicePubKeyHex, deviceId = null) {
      assertOpen();
      const id = nextSlotId(state.file.slots);
      const slot = buildMobileSlot(id, state.masterKey, devicePubKeyHex, deviceId);
      state.file.slots.push(slot);
      return slot;
    },
    addPasskeySlot(prfSecret, { credentialId, rpId, prfSalt, deviceLabel = null } = {}) {
      assertOpen();
      const id = nextSlotId(state.file.slots);
      const slot = buildPasskeySlot(id, state.masterKey, prfSecret, { credentialId, rpId, prfSalt, deviceLabel });
      state.file.slots.push(slot);
      return slot;
    },
    addOwnerApprovalSlot(kek, { keyRef, ssoBaseUrl = null, providerAddress = null } = {}) {
      assertOpen();
      const id = nextSlotId(state.file.slots);
      const slot = buildOwnerApprovalSlot(id, state.masterKey, kek, {
        keyRef,
        ssoBaseUrl,
        providerAddress,
      });
      state.file.slots.push(slot);
      return slot;
    },
    removeSlot(id) {
      assertOpen();
      if (state.file.slots.length <= 1) {
        throw new Error("Refusing to remove last slot — vault would be unrecoverable");
      }
      const before = state.file.slots.length;
      state.file.slots = state.file.slots.filter((s) => s.id !== id);
      return before !== state.file.slots.length;
    },
    rename(name, to) {
      assertOpen();
      return renameCredential(state.payload, name, to);
    },
    beginWrite,
    endWrite,
    async save() {
      if (releaseWrite) return write();
      await beginWrite({ reread: false });
      try {
        await write();
      } finally {
        endWrite();
      }
    },
    lock() {
      endWrite();
      if (state !== VAULT_LOCKED) {
        state.masterKey.fill(0);
        // Drop the decrypted credential secrets too, not just the master key —
        // otherwise every bearer/cookie/password and wallet private key lingers
        // in the heap past idle-lock.
        wipePayload(state.payload);
        state = VAULT_LOCKED;
      }
    },
    raw() {
      assertOpen();
      return state.file;
    },
  };
}

// ─── Init ───────────────────────────────────────────────────────────────────────

async function refuseExistingVault(vaultFile) {
  if (!(await readVaultFile(vaultFile))) return;
  const err = new Error(`Vault already exists at ${vaultFile}`);
  err.code = "VAULT_EXISTS";
  throw err;
}

export async function initVault({
  stateDir,
  passphrase = null,
  privateKeyPem = null,
  agentId = null,
  passkey = null, // { prfSecret: Buffer, credentialId, rpId, prfSalt, deviceLabel? }
  dev = false,
}) {
  const paths = statePaths(stateDir);
  await refuseExistingVault(paths.vaultFile);

  // `mode` governs whether a PASSPHRASE is allowed: providing a passphrase (or
  // --dev) selects dev mode, otherwise user mode. Passkey + agent-key slots are
  // allowed in either. Build a slot per provided unlock method, in order.
  const mode = dev || passphrase ? "dev" : "user";
  const masterKey = generateMasterKey();
  const slots = [];

  if (passphrase) slots.push(buildPassphraseSlot(slots.length, masterKey, passphrase));
  if (passkey) {
    slots.push(
      buildPasskeySlot(slots.length, masterKey, passkey.prfSecret, {
        credentialId: passkey.credentialId,
        rpId: passkey.rpId,
        prfSalt: passkey.prfSalt,
        deviceLabel: passkey.deviceLabel || null,
      }),
    );
  }
  if (privateKeyPem) slots.push(buildAgentKeySlot(slots.length, masterKey, privateKeyPem, agentId));

  if (slots.length === 0) {
    const err = new Error(
      "a vault needs at least one unlock method — a passkey (Touch ID), a passphrase (dev mode), " +
        "or an agent key (run `agent-id-core bootstrap` first)",
    );
    err.code = "INIT_NEEDS_UNLOCK_METHOD";
    throw err;
  }

  const file = newVaultFile({
    masterKey,
    slots,
    payloadPlaintext: serializePayload(emptyPayload()),
    mode,
  });
  const release = await acquireVaultLock(stateDir);
  try {
    await refuseExistingVault(paths.vaultFile);
    await writeVaultFile(paths.vaultFile, file);
  } finally {
    release();
  }
  return { path: paths.vaultFile, slots: file.slots.length, version: VAULT_VERSION, mode };
}

// ─── Export / import (the file is already encrypted, so copy bytes) ─────────────

export async function exportVault({ stateDir, outPath }) {
  const paths = statePaths(stateDir);
  const data = await fs.readFile(paths.vaultFile);
  await fs.writeFile(outPath, data, { mode: 0o600 });
  return outPath;
}

export async function importVault({ stateDir, inPath, overwrite = false }) {
  const paths = statePaths(stateDir);
  const data = await fs.readFile(inPath, "utf8");
  // Parse to validate it's a real vault file before clobbering anything.
  const parsed = JSON.parse(data);
  validateVaultHeader(parsed);
  const release = await acquireVaultLock(stateDir);
  try {
    if (!overwrite && (await readVaultFile(paths.vaultFile))) {
      const err = new Error(
        `Vault already exists at ${paths.vaultFile}. Use --overwrite to replace.`,
      );
      err.code = "VAULT_EXISTS";
      throw err;
    }
    await writeVaultFile(paths.vaultFile, parsed);
  } finally {
    release();
  }
  return paths.vaultFile;
}

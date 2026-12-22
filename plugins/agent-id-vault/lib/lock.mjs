import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { readFileSync, unlinkSync } from "node:fs";
import fs from "node:fs/promises";

import { ensureDir, statePaths } from "@alien-id/agent-id-core/lib/state.mjs";

const VAULT_LOCK_TIMEOUT_MS = 10_000;
const POLL_MS = 25;
const SAME_START_TICKS = 100;

const GONE = Symbol("gone");
const UNKNOWN = null;

function linuxProcessStart(pid) {
  const stat = readFileSync(`/proc/${pid}/stat`, "utf8");
  const fields = stat.slice(stat.lastIndexOf(")") + 2).split(" ");
  if (fields[0] === "Z" || fields[0] === "X") return GONE;
  const boot = readFileSync("/proc/sys/kernel/random/boot_id", "utf8").trim();
  return { boot, ticks: Number(fields[19]) };
}

function darwinProcessStart(pid) {
  const line = execFileSync("ps", ["-o", "stat=", "-o", "lstart=", "-p", String(pid)], {
    encoding: "utf8",
    env: { ...process.env, LC_ALL: "C", TZ: "UTC" },
    stdio: ["ignore", "pipe", "ignore"],
  }).trim();
  if (line.startsWith("Z")) return GONE;
  return { boot: "", ticks: Date.parse(`${line.replace(/^\S+\s+/, "")} UTC`) / 10 };
}

function processStart(pid) {
  try {
    process.kill(pid, 0);
  } catch (err) {
    if (err.code !== "EPERM") return GONE;
  }
  try {
    if (process.platform === "linux") return linuxProcessStart(pid);
    if (process.platform === "darwin") return darwinProcessStart(pid);
  } catch {
    return UNKNOWN;
  }
  return UNKNOWN;
}

function ownerIsAlive(owner) {
  if (!Number.isInteger(owner?.pid) || owner.pid <= 0) return false;
  const start = processStart(owner.pid);
  if (start === GONE) return false;
  if (start === UNKNOWN || !Number.isFinite(start.ticks)) return true;
  if (!Number.isFinite(owner.start?.ticks)) return true;
  return (
    start.boot === owner.start.boot && Math.abs(start.ticks - owner.start.ticks) <= SAME_START_TICKS
  );
}

async function readOwner(lockPath) {
  let raw;
  try {
    raw = await fs.readFile(lockPath, "utf8");
  } catch (err) {
    if (err.code === "ENOENT") return { absent: true };
    throw err;
  }
  try {
    return { owner: JSON.parse(raw) };
  } catch {
    return { owner: null };
  }
}

async function removeIfOwnerDied(lockPath, deadline) {
  const seen = await readOwner(lockPath);
  if (seen.absent) return true;
  if (ownerIsAlive(seen.owner)) return false;
  const release = await takeLock(`${lockPath}.reap`, deadline);
  try {
    const current = await readOwner(lockPath);
    if (!current.absent && !ownerIsAlive(current.owner)) {
      await fs.rm(lockPath, { force: true });
    }
  } finally {
    release();
  }
  return true;
}

async function claimLock(lockPath, owner) {
  const claim = `${lockPath}.${process.pid}-${randomBytes(6).toString("hex")}`;
  try {
    await fs.writeFile(claim, owner, { encoding: "utf8", mode: 0o600, flag: "wx" });
    await fs.link(claim, lockPath);
    return true;
  } catch (err) {
    if (err.code === "EEXIST") return false;
    throw err;
  } finally {
    await fs.rm(claim, { force: true });
  }
}

async function takeLock(lockPath, deadline) {
  const start = processStart(process.pid);
  const owner = JSON.stringify({ pid: process.pid, start: start === GONE ? UNKNOWN : start });
  while (!(await claimLock(lockPath, owner))) {
    const freed = await removeIfOwnerDied(lockPath, deadline);
    if (Date.now() >= deadline) {
      const err = new Error(
        "The vault is being written by another process and did not become free in time — nothing was changed.",
      );
      err.code = "VAULT_BUSY";
      throw err;
    }
    if (!freed) await new Promise((resolve) => setTimeout(resolve, POLL_MS));
  }
  let held = true;
  return () => {
    if (!held) return;
    held = false;
    try {
      unlinkSync(lockPath);
    } catch (err) {
      if (err.code !== "ENOENT") throw err;
    }
  };
}

export async function acquireVaultLock(stateDir, { timeoutMs = VAULT_LOCK_TIMEOUT_MS } = {}) {
  const { baseDir, vaultFile } = statePaths(stateDir);
  await ensureDir(baseDir);
  return takeLock(`${vaultFile}.lock`, Date.now() + timeoutMs);
}

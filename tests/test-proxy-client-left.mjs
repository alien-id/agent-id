#!/usr/bin/env node

// A client that hangs up must not leave its upstream call running. Whether it
// leaves before the upstream's answer begins, while an answer streams, while
// its own body is still uploading, or while the proxy is still preparing the
// call (a token refresh, a vault reopen before a tunnel), the upstream sees the
// leave at once — and a client that stays sees no difference.
//
// Run: node --test tests/test-proxy-client-left.mjs

import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";

import { initVault, openVault } from "../plugins/agent-id-vault/lib/vault.mjs";
import { createProxy } from "../plugins/agent-id-proxy/lib/proxy.mjs";

// How long the slow upstream takes to answer on its own, and how soon after a
// client leaves the upstream must see its request aborted. The gap is what
// tells "aborted by the proxy" from "finished by itself".
const UPSTREAM_DELAY_MS = 5000;
const ABORT_BOUND_MS = 1000;

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function waitFor(check, ms) {
  const deadline = Date.now() + ms;
  while (Date.now() < deadline) {
    const value = await check();
    if (value) return value;
    await sleep(10);
  }
  return null;
}

// A slow upstream. Every connection it accepts is counted, and every request
// it receives is recorded with whether, and when, it was aborted — its
// response closed before it was finished. A held
// call answers only after UPSTREAM_DELAY_MS; /sse sends one event and keeps
// the stream open for as long.
function startSlowUpstream() {
  const calls = [];
  const tcp = { connections: 0 };
  const server = http.createServer((req, res) => {
    const call = { path: req.url, method: req.method, aborted: false, abortedAt: null, answered: false, body: "" };
    calls.push(call);
    res.on("finish", () => {
      call.answered = true;
    });
    res.on("close", () => {
      if (res.writableFinished) return;
      call.aborted = true;
      call.abortedAt = Date.now();
    });
    req.on("data", (chunk) => {
      call.body += chunk.toString("utf8");
    });
    const later = (fn) => {
      const timer = setTimeout(fn, UPSTREAM_DELAY_MS);
      res.on("close", () => clearTimeout(timer));
    };
    if (req.url.startsWith("/sse")) {
      res.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-cache" });
      res.write("data: one\n\n");
      later(() => res.end("data: two\n\n"));
      return;
    }
    if (req.url.startsWith("/quick")) {
      req.on("end", () => {
        setTimeout(() => {
          res.writeHead(200, { "Content-Type": "text/plain" });
          res.end(`done:${call.body}`);
        }, 100);
      });
      return;
    }
    later(() => {
      res.writeHead(200, { "Content-Type": "text/plain" });
      res.end("late");
    });
  });
  server.on("connection", () => {
    tcp.connections += 1;
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const a = server.address();
      resolve({ server, calls, tcp, host: `${a.address}:${a.port}` });
    });
  });
}

function stopServer(server) {
  server.closeAllConnections?.();
  return new Promise((resolve) => server.close(() => resolve()));
}

async function readLog(logPath) {
  try {
    const text = await fs.readFile(logPath, "utf8");
    return text
      .split("\n")
      .filter(Boolean)
      .map((line) => JSON.parse(line));
  } catch {
    return [];
  }
}

function forwardLine(lines, upstreamPath) {
  return lines.find((l) => l.method && l.path === upstreamPath && "durationMs" in l);
}

// Starts a request through the proxy and hands back the request object, so a
// test can hang up whenever it chooses.
function startRequest({ port, method = "GET", path: p, headers = {} }) {
  const req = http.request({ host: "127.0.0.1", port, method, path: p, headers, agent: false });
  const answer = new Promise((resolve) => {
    req.on("response", (res) => resolve({ res }));
    req.on("error", (error) => resolve({ error }));
  });
  return { req, answer };
}

async function makeVault(stateDir, records) {
  await initVault({ stateDir, passphrase: "test-pass-1234" });
  const vault = await openVault({ stateDir, passphrase: "test-pass-1234" });
  for (const record of records) vault.add(record);
  await vault.save();
  return vault;
}

describe("a client that leaves a forwarded request", () => {
  let stateDir, upstream, vault, proxy, port, logPath;

  before(async () => {
    stateDir = await fs.mkdtemp(path.join(os.tmpdir(), "proxy-client-left-"));
    upstream = await startSlowUpstream();
    vault = await makeVault(stateDir, [
      {
        name: "slow",
        type: "bearer",
        domains: ["127.0.0.1"],
        value: "secret-value",
        upstreamScheme: "http",
      },
    ]);
    logPath = path.join(stateDir, "proxy.log");
    proxy = createProxy({ vault, logPath, closeGraceMs: 200 });
    ({ port } = await proxy.listen());
  });

  after(async () => {
    await proxy?.close();
    vault?.lock();
    if (upstream) await stopServer(upstream.server);
    if (stateDir) await fs.rm(stateDir, { recursive: true, force: true });
  });

  it("aborts the upstream request when the client leaves before the answer begins", async () => {
    const { req } = startRequest({ port, path: `/slow/${upstream.host}/held` });
    req.on("error", () => {});
    req.end();
    const call = await waitFor(() => upstream.calls.find((c) => c.path === "/held"), 2000);
    assert.ok(call, "the upstream received the request");

    const leftAt = Date.now();
    req.destroy();

    const aborted = await waitFor(() => call.aborted, ABORT_BOUND_MS);
    assert.ok(aborted, `the upstream request was not aborted within ${ABORT_BOUND_MS} ms`);
    assert.ok(call.abortedAt - leftAt < ABORT_BOUND_MS);

    const line = await waitFor(async () => forwardLine(await readLog(logPath), "/held"), 1000);
    assert.equal(line.status, 499);
    assert.equal(line.error, "client_left");
    assert.deepEqual(line.credentials, ["slow"]);
  });

  it("aborts the upstream request when the client leaves while an event stream is open", async () => {
    const { req, answer } = startRequest({ port, path: `/slow/${upstream.host}/sse` });
    req.on("error", () => {});
    req.end();
    const { res } = await answer;
    assert.equal(res.statusCode, 200);
    const first = await new Promise((resolve) => res.once("data", (d) => resolve(d.toString("utf8"))));
    assert.equal(first, "data: one\n\n");
    const call = upstream.calls.find((c) => c.path === "/sse");

    req.destroy();

    const aborted = await waitFor(() => call.aborted, ABORT_BOUND_MS);
    assert.ok(aborted, `the upstream stream was not aborted within ${ABORT_BOUND_MS} ms`);

    const line = await waitFor(async () => forwardLine(await readLog(logPath), "/sse"), 1000);
    assert.equal(line.status, 200, "the upstream's status is known by then");
    assert.equal(line.error, "client_left");
  });

  it("aborts the upstream request when the client leaves while its body is uploading", async () => {
    const { req } = startRequest({
      port,
      method: "POST",
      path: `/slow/${upstream.host}/upload`,
      headers: { "Content-Type": "application/octet-stream", "Transfer-Encoding": "chunked" },
    });
    req.on("error", () => {});
    req.write("first-part");
    const call = await waitFor(
      () => upstream.calls.find((c) => c.path === "/upload" && c.body === "first-part"),
      2000,
    );
    assert.ok(call, "the upstream received the first part of the body");

    req.destroy();

    const aborted = await waitFor(() => call.aborted, ABORT_BOUND_MS);
    assert.ok(aborted, `the upstream upload was not aborted within ${ABORT_BOUND_MS} ms`);
  });

  it("logs a leave when the upstream answered in full but the client left before getting it", async () => {
    // A socket whose writes never complete holds every byte the proxy sends, as
    // one to a client that stopped reading does once the kernel's buffers fill.
    proxy.server.once("connection", (socket) => {
      socket._write = socket._writev = () => {};
    });
    const { req } = startRequest({ port, path: `/slow/${upstream.host}/quick/unsent` });
    req.on("error", () => {});
    req.end();
    const call = await waitFor(() => upstream.calls.find((c) => c.path === "/quick/unsent"), 2000);
    assert.ok(call, "the upstream received the request");
    assert.ok(await waitFor(() => call.answered, 2000), "the upstream answered in full");
    await sleep(100);

    // Closing with bytes unread resets the connection.
    req.socket.resetAndDestroy();

    const line = await waitFor(async () => forwardLine(await readLog(logPath), "/quick/unsent"), 1000);
    assert.ok(line, "the request was logged");
    assert.equal(line.status, 200);
    assert.equal(line.error, "client_left");
  });

  it("a client that stays gets the whole answer, on a connection it keeps reusing", async () => {
    const agent = new http.Agent({ keepAlive: true, maxSockets: 1 });
    try {
      for (const body of ["one", "two"]) {
        const reply = await new Promise((resolve, reject) => {
          const req = http.request(
            {
              host: "127.0.0.1",
              port,
              method: "POST",
              path: `/slow/${upstream.host}/quick-${body}`,
              headers: { "Content-Type": "text/plain" },
              agent,
            },
            (res) => {
              const chunks = [];
              res.on("data", (c) => chunks.push(c));
              res.on("end", () =>
                resolve({ status: res.statusCode, text: Buffer.concat(chunks).toString("utf8") }),
              );
            },
          );
          req.on("error", reject);
          req.end(body);
        });
        assert.equal(reply.status, 200);
        assert.equal(reply.text, `done:${body}`);
      }
    } finally {
      agent.destroy();
    }

    const calls = upstream.calls.filter((c) => c.path.startsWith("/quick-"));
    assert.equal(calls.length, 2);
    assert.ok(calls.every((c) => !c.aborted), "no upstream request of a client that stayed was aborted");

    const lines = await waitFor(async () => {
      const all = await readLog(logPath);
      const found = ["/quick-one", "/quick-two"].map((p) => forwardLine(all, p));
      return found.every(Boolean) ? found : null;
    }, 1000);
    for (const line of lines) {
      assert.equal(line.status, 200);
      assert.equal(line.error, undefined);
      assert.equal(line.bytesIn, 3);
    }
  });
});

describe("a client that leaves while an oauth2 token is being refreshed", () => {
  let stateDir, upstream, vault, proxy, port, logPath, tokenServer;
  const token = { requests: 0, release: null };

  before(async () => {
    stateDir = await fs.mkdtemp(path.join(os.tmpdir(), "proxy-client-left-oauth-"));
    upstream = await startSlowUpstream();
    // A token endpoint that holds each refresh until the test releases it.
    tokenServer = http.createServer((req, res) => {
      req.resume();
      req.on("end", () => {
        token.requests += 1;
        token.release = () => {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ access_token: "at-1", expires_in: 3600, token_type: "Bearer" }));
        };
      });
    });
    await new Promise((resolve) => tokenServer.listen(0, "127.0.0.1", resolve));
    const t = tokenServer.address();
    vault = await makeVault(stateDir, [
      {
        name: "mail",
        type: "oauth2",
        domains: ["127.0.0.1"],
        upstreamScheme: "http",
        tokenEndpoint: `http://${t.address}:${t.port}/token`,
        clientId: "cid",
        clientSecret: "csecret",
        refreshToken: "rt-1",
      },
    ]);
    logPath = path.join(stateDir, "proxy.log");
    proxy = createProxy({ vault, logPath, closeGraceMs: 200 });
    ({ port } = await proxy.listen());
  });

  after(async () => {
    await proxy?.close();
    vault?.lock();
    if (upstream) await stopServer(upstream.server);
    if (tokenServer) await stopServer(tokenServer);
    if (stateDir) await fs.rm(stateDir, { recursive: true, force: true });
  });

  it("never opens the upstream call once the refresh finishes, and keeps the token", async () => {
    const { req } = startRequest({ port, path: `/mail/${upstream.host}/after-refresh` });
    req.on("error", () => {});
    req.end();
    assert.ok(await waitFor(() => token.release, 2000), "the refresh reached the token endpoint");

    req.destroy();
    await sleep(200);
    token.release();

    const line = await waitFor(
      async () => forwardLine(await readLog(logPath), "/after-refresh"),
      1000,
    );
    assert.equal(upstream.tcp.connections, 0, "the proxy never connected to the upstream");
    assert.equal(upstream.calls.length, 0, "the upstream never received a request");
    assert.ok(line, "the request was logged");
    assert.equal(line.status, 499);
    assert.equal(line.error, "client_left");

    // The refresh is shared and may rotate the refresh token, so it runs to the
    // end: the next request uses what it minted.
    const next = startRequest({ port, path: `/mail/${upstream.host}/quick-next` });
    next.req.end();
    const { res, error } = await next.answer;
    assert.equal(error, undefined);
    res.resume();
    assert.equal(res.statusCode, 200);
    assert.equal(token.requests, 1, "no second refresh");
  });
});

describe("a client that leaves a CONNECT before its tunnel is up", () => {
  let stateDir, vault, proxy, port, logPath, target;
  const reopen = { release: null };
  const tcp = { connections: 0 };

  before(async () => {
    stateDir = await fs.mkdtemp(path.join(os.tmpdir(), "proxy-client-left-connect-"));
    target = net.createServer((sock) => {
      tcp.connections += 1;
      sock.on("error", () => {});
    });
    await new Promise((resolve) => target.listen(0, "127.0.0.1", resolve));
    vault = await makeVault(stateDir, []);
    logPath = path.join(stateDir, "proxy.log");
    proxy = createProxy({
      vault,
      stateDir,
      logPath,
      closeGraceMs: 200,
      // A reopen the test holds open, so the client can leave during it.
      reopenVault: () =>
        new Promise((resolve) => {
          reopen.release = () => resolve(openVault({ stateDir, passphrase: "test-pass-1234" }));
        }),
    });
    ({ port } = await proxy.listen());
  });

  after(async () => {
    await proxy?.close();
    vault?.lock();
    if (target) {
      await new Promise((resolve) => target.close(() => resolve()));
    }
    if (stateDir) await fs.rm(stateDir, { recursive: true, force: true });
  });

  // Locks the proxy, opens a CONNECT that waits on the held reopen, leaves the
  // way `leave` says, releases the reopen, and returns the CONNECT's log line
  // and how many connections the target accepted meanwhile.
  async function leaveDuringReopen(leave) {
    proxy.forceLock("test");
    reopen.release = null;
    const before = (await readLog(logPath)).filter((l) => l.method === "CONNECT").length;
    const connectionsBefore = tcp.connections;
    const hostPort = `127.0.0.1:${target.address().port}`;
    const socket = net.connect(port, "127.0.0.1", () => {
      socket.write(`CONNECT ${hostPort} HTTP/1.1\r\nHost: ${hostPort}\r\n\r\n`);
    });
    socket.on("error", () => {});
    assert.ok(await waitFor(() => reopen.release, 2000), "the CONNECT is waiting on the reopen");

    leave(socket);
    await sleep(200);
    reopen.release();

    const line = await waitFor(async () => {
      const lines = (await readLog(logPath)).filter((l) => l.method === "CONNECT");
      return lines[before];
    }, 1000);
    await sleep(100);
    return { line, dialed: tcp.connections - connectionsBefore };
  }

  it("never dials the target for a client that hung up", async () => {
    const { line, dialed } = await leaveDuringReopen((socket) => socket.destroy());
    assert.equal(dialed, 0, "the proxy never opened a connection to the target");
    assert.ok(line, "the CONNECT was logged");
    assert.equal(line.status, 499);
    assert.equal(line.error, "client_left");
  });

  it("survives a client that resets the connection, and never dials", async () => {
    const { line, dialed } = await leaveDuringReopen((socket) => socket.resetAndDestroy());
    assert.equal(dialed, 0, "the proxy never opened a connection to the target");
    assert.ok(line, "the CONNECT was logged");
    assert.equal(line.error, "client_left");
    assert.ok(proxy.server.listening, "the proxy is still serving");
  });
});

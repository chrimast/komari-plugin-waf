"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const crypto = require("node:crypto");
const https = require("node:https");
const net = require("node:net");
const { execFileSync } = require("node:child_process");
const { pinnedRequest, normalizeFingerprint, validFingerprint, displayFingerprint, parseHttpResponse } = require("../waf/agent-client");

function makeCert(dir, name) {
  const key = path.join(dir, name + ".key");
  const crt = path.join(dir, name + ".crt");
  execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2", "-keyout", key, "-out", crt, "-subj", "/CN=" + name], { stdio: "ignore" });
  const cert = fs.readFileSync(crt);
  return { key: fs.readFileSync(key), cert, fingerprint: new crypto.X509Certificate(cert).fingerprint256 };
}

async function withTlsServer(handler, fn, options) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "waf-tls-"));
  const material = (options && options.material) || makeCert(dir, "agent");
  const seen = { requests: 0 };
  const server = https.createServer({ key: material.key, cert: material.cert }, (req, res) => { seen.requests += 1; handler(req, res, seen); });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  try { await fn({ port, material, seen, dir }); }
  finally { await new Promise((resolve) => { server.close(resolve); server.closeAllConnections && server.closeAllConnections(); }); fs.rmSync(dir, { recursive: true, force: true }); }
}

const base = (port, material, extra) => ({ host: "127.0.0.1", port, method: "GET", path: "/agent/health", headers: { authorization: "Bearer tok" }, fingerprint: material.fingerprint, timeoutMs: 4000, ...extra });

test("fingerprint helpers accept the usual spellings and reject junk", () => {
  const hex = "ab".repeat(32);
  assert.equal(validFingerprint(hex), true);
  assert.equal(validFingerprint(hex.match(/../g).join(":").toUpperCase()), true);
  for (const bad of ["", "ab", "zz".repeat(32), hex + "00", null, undefined, "ab:".repeat(31) + "a"]) assert.equal(validFingerprint(bad), false, String(bad));
  assert.equal(normalizeFingerprint("ab:CD"), "ABCD");
  assert.equal(displayFingerprint(hex), hex.match(/../g).join(":").toUpperCase());
  assert.equal(displayFingerprint("nope"), "");
});

test("pinned TLS: the right certificate is accepted and the request arrives intact", async () => {
  await withTlsServer((req, res) => {
    let body = "";
    req.on("data", (c) => { body += c; });
    req.on("end", () => { res.setHeader("Content-Type", "application/json"); res.end(JSON.stringify({ ok: true, auth: req.headers.authorization, method: req.method, url: req.url, body, host: req.headers.host, length: req.headers["content-length"] || "" })); });
  }, async ({ port, material }) => {
    const get = await pinnedRequest(base(port, material));
    assert.equal(get.status, 200);
    const echoed = JSON.parse(get.body);
    assert.equal(echoed.auth, "Bearer tok");
    assert.equal(echoed.method, "GET");
    assert.equal(echoed.url, "/agent/health");
    assert.equal(echoed.host, "127.0.0.1:" + port);
    const payload = JSON.stringify({ ip: "1.2.3.4", note: "中文 ✓" });
    const post = await pinnedRequest(base(port, material, { method: "POST", path: "/agent/api/blacklist_add?x=1&y=a%20b", headers: { authorization: "Bearer tok", "content-type": "application/json" }, body: payload }));
    const sent = JSON.parse(post.body);
    assert.equal(sent.method, "POST");
    assert.equal(sent.url, "/agent/api/blacklist_add?x=1&y=a%20b");
    assert.equal(sent.body, payload);
    assert.equal(sent.length, String(Buffer.byteLength(payload)));
    // lower case, no colons
    const loose = await pinnedRequest(base(port, material, { fingerprint: normalizeFingerprint(material.fingerprint).toLowerCase() }));
    assert.equal(loose.status, 200);
  });
});

test("pinned TLS: a different certificate is refused before any request is sent", async () => {
  await withTlsServer((req, res) => res.end("{}"), async ({ port, material, seen }) => {
    const wrong = "00:" + material.fingerprint.slice(3);
    await assert.rejects(pinnedRequest(base(port, material, { fingerprint: wrong })), (error) => { assert.equal(error.code, "fingerprint_mismatch"); assert.match(error.message, /指纹/); return true; });
    assert.equal(seen.requests, 0, "the server never saw the request (and so never saw the token)");
  });
});

test("pinned TLS: a man in the middle with its own certificate is refused", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "waf-mitm-"));
  try {
    const real = makeCert(dir, "real");
    const attacker = makeCert(dir, "attacker");
    assert.notEqual(real.fingerprint, attacker.fingerprint);
    await withTlsServer((req, res) => res.end("{}"), async ({ port, seen }) => {
      await assert.rejects(pinnedRequest({ host: "127.0.0.1", port, method: "GET", path: "/agent/health", headers: { authorization: "Bearer tok" }, fingerprint: real.fingerprint, timeoutMs: 4000 }), { code: "fingerprint_mismatch" });
      assert.equal(seen.requests, 0);
    }, { material: attacker });
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("pinned TLS: a missing or malformed fingerprint never connects", async () => {
  await withTlsServer((req, res) => res.end("{}"), async ({ port, material, seen }) => {
    for (const fingerprint of ["", "xx", undefined, null]) await assert.rejects(pinnedRequest(base(port, material, { fingerprint })), { code: "fingerprint_missing" });
    assert.equal(seen.requests, 0);
  });
});

test("pinned TLS: redirects are returned as they are and never followed", async () => {
  await withTlsServer((req, res, seen) => { if (req.url === "/elsewhere") { seen.followed = true; return res.end("{}"); } res.writeHead(302, { Location: "/elsewhere" }); res.end(); }, async ({ port, material, seen }) => {
    const answer = await pinnedRequest(base(port, material));
    assert.equal(answer.status, 302);
    assert.equal(answer.headers.location, "/elsewhere");
    assert.equal(seen.followed, undefined);
  });
});

test("pinned TLS: chunked responses are decoded", async () => {
  await withTlsServer((req, res) => { res.setHeader("Content-Type", "application/json"); res.write('{"a":'); res.write('"一二三",'); res.write('"b":[1,2,3]}'); res.end(); }, async ({ port, material }) => {
    const answer = await pinnedRequest(base(port, material));
    assert.equal(answer.status, 200);
    assert.deepEqual(JSON.parse(answer.body), { a: "一二三", b: [1, 2, 3] });
  });
});

test("pinned TLS: an oversized response is cut off", async () => {
  await withTlsServer((req, res) => { res.setHeader("Content-Type", "text/plain"); res.end("x".repeat(5 * 1024 * 1024)); }, async ({ port, material }) => {
    await assert.rejects(pinnedRequest(base(port, material)), { code: "agent_too_large" });
  });
});

test("pinned TLS: a silent server times out", async () => {
  await withTlsServer(() => {}, async ({ port, material }) => {
    const started = Date.now();
    await assert.rejects(pinnedRequest(base(port, material, { timeoutMs: 300 })), { name: "AbortError" });
    assert.ok(Date.now() - started < 3000);
  });
});

test("pinned TLS: a closed port, a plain-HTTP port and a bad header all fail cleanly", async () => {
  const probe = net.createServer();
  await new Promise((resolve) => probe.listen(0, "127.0.0.1", resolve));
  const closedPort = probe.address().port;
  await new Promise((resolve) => probe.close(resolve));
  await assert.rejects(pinnedRequest({ host: "127.0.0.1", port: closedPort, method: "GET", path: "/", headers: {}, fingerprint: "ab".repeat(32), timeoutMs: 2000 }), /ECONNREFUSED/);
  const sockets = new Set();
  const plain = net.createServer((socket) => { sockets.add(socket); socket.on("error", () => {}); socket.end("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"); });
  await new Promise((resolve) => plain.listen(0, "127.0.0.1", resolve));
  try { await assert.rejects(pinnedRequest({ host: "127.0.0.1", port: plain.address().port, method: "GET", path: "/", headers: {}, fingerprint: "ab".repeat(32), timeoutMs: 2000 })); }
  finally { for (const socket of sockets) socket.destroy(); await new Promise((resolve) => plain.close(resolve)); }
  await withTlsServer((req, res) => res.end("{}"), async ({ port, material, seen }) => {
    await assert.rejects(pinnedRequest(base(port, material, { headers: { authorization: "Bearer a\r\nX-Evil: 1" } })), /请求头无效/);
    assert.equal(seen.requests, 0);
  });
});

test("HTTP response parser handles content-length, chunked bodies and junk", () => {
  const ok = parseHttpResponse(Buffer.from("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 7\r\n\r\n{\"a\":1}EXTRA"));
  assert.equal(ok.status, 200); assert.equal(ok.body, '{"a":1}');
  const chunked = parseHttpResponse(Buffer.from("HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nabcd\r\n3\r\nefg\r\n0\r\n\r\n"));
  assert.equal(chunked.status, 201); assert.equal(chunked.body, "abcdefg");
  assert.throws(() => parseHttpResponse(Buffer.from("garbage")), /响应格式无效/);
  assert.throws(() => parseHttpResponse(Buffer.from("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n")), /chunked/);
});

test("pinned TLS: the agent certificate is handed to the TLS runtime as the trust root", async () => {
  let seen = null;
  const { EventEmitter } = require("node:events");
  const connect = (options) => { seen = options; const socket = new EventEmitter(); socket.destroy = () => {}; socket.write = () => {}; setImmediate(() => socket.emit("error", new Error("stop"))); return socket; };
  await assert.rejects(pinnedRequest({ host: "203.0.113.20", port: 10087, method: "GET", path: "/", headers: {}, fingerprint: "ab".repeat(32), ca: "PEM-TEXT", connect, timeoutMs: 1000 }), /stop/);
  assert.equal(seen.ca, "PEM-TEXT");
  assert.equal(seen.servername, undefined, "no SNI for an IP address");
  await assert.rejects(pinnedRequest({ host: "node.example.com", port: 10087, method: "GET", path: "/", headers: {}, fingerprint: "ab".repeat(32), connect, timeoutMs: 1000 }), /stop/);
  assert.equal(seen.servername, "node.example.com");
  assert.equal("ca" in seen, false);
});

// Komari's TLS socket has no getPeerCertificate; it verifies the chain itself against `ca` and sets `authorized`.
function komariConnect({ authorized }) {
  const { EventEmitter } = require("node:events");
  return (options, onConnect) => {
    const socket = new EventEmitter();
    socket.authorized = authorized;
    socket.destroy = () => {};
    socket.write = (chunk) => {
      if (String(chunk).startsWith("GET ")) setImmediate(() => { socket.emit("data", Buffer.from('HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{"ok":true}\n')); socket.emit("close"); });
    };
    setImmediate(onConnect);
    return socket;
  };
}

test("Komari runtime (no getPeerCertificate): the connection is accepted when Komari verified it against the stored certificate", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "waf-k-"));
  try {
    const material = makeCert(dir, "agent");
    const base2 = { host: "127.0.0.1", port: 10087, method: "GET", path: "/agent/health", headers: {}, fingerprint: material.fingerprint, timeoutMs: 2000 };
    const ok = await pinnedRequest({ ...base2, ca: material.cert.toString(), connect: komariConnect({ authorized: true }) });
    assert.equal(ok.status, 200);
    await assert.rejects(pinnedRequest({ ...base2, ca: material.cert.toString(), connect: komariConnect({ authorized: false }) }), { code: "fingerprint_mismatch" });
    await assert.rejects(pinnedRequest({ ...base2, connect: komariConnect({ authorized: true }) }), { code: "fingerprint_mismatch" }, "no stored certificate, nothing to trust");
    const other = makeCert(dir, "other");
    await assert.rejects(pinnedRequest({ ...base2, ca: other.cert.toString(), connect: komariConnect({ authorized: true }) }), { code: "fingerprint_mismatch" }, "stored certificate does not match the recorded fingerprint");
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

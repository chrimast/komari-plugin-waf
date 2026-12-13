"use strict";

// HTTPS client for waf-panel agents that use a self-signed certificate.
// The certificate is not validated against a CA. Instead its SHA-256 fingerprint must equal the one the
// installer reported through Komari's own channel, so a man in the middle cannot present another certificate.

const net = require("net");
const tls = require("tls");
const crypto = require("crypto");

const MAX_RESPONSE_BYTES = 4 * 1024 * 1024;

function normalizeFingerprint(value) {
  return String(value == null ? "" : value).replace(/[^0-9a-f]/gi, "").toUpperCase();
}

function validFingerprint(value) {
  const text = String(value == null ? "" : value).trim();
  return /^[0-9a-f]{2}(?::?[0-9a-f]{2}){31}$/i.test(text);
}

function displayFingerprint(value) {
  const hex = normalizeFingerprint(value);
  return hex.length === 64 ? hex.match(/../g).join(":") : "";
}

function decodeChunked(buffer) {
  const parts = [];
  let offset = 0;
  while (offset < buffer.length) {
    const lineEnd = buffer.indexOf("\r\n", offset, "latin1");
    if (lineEnd < 0) throw new Error("chunked 响应格式无效");
    const size = parseInt(buffer.toString("latin1", offset, lineEnd).split(";")[0].trim(), 16);
    if (!Number.isFinite(size) || size < 0) throw new Error("chunked 响应格式无效");
    offset = lineEnd + 2;
    if (size === 0) break;
    if (offset + size > buffer.length) throw new Error("chunked 响应不完整");
    parts.push(buffer.subarray(offset, offset + size));
    offset += size + 2;
  }
  return Buffer.concat(parts);
}

function parseHttpResponse(buffer) {
  const split = buffer.indexOf("\r\n\r\n", 0, "latin1");
  if (split < 0) throw new Error("Agent 响应格式无效");
  const head = buffer.toString("latin1", 0, split).split("\r\n");
  const status = /^HTTP\/1\.[01] (\d{3})/.exec(head[0] || "");
  if (!status) throw new Error("Agent 响应格式无效");
  const headers = {};
  for (const line of head.slice(1)) {
    const colon = line.indexOf(":");
    if (colon > 0) headers[line.slice(0, colon).trim().toLowerCase()] = line.slice(colon + 1).trim();
  }
  let body = buffer.subarray(split + 4);
  if (/chunked/i.test(headers["transfer-encoding"] || "")) body = decodeChunked(body);
  else if (headers["content-length"] != null && /^\d+$/.test(headers["content-length"])) body = body.subarray(0, Number(headers["content-length"]));
  return { status: Number(status[1]), headers, body: body.toString("utf8") };
}

function pemFingerprint(pem) {
  const match = /-----BEGIN CERTIFICATE-----([A-Za-z0-9+\/=\s]+)-----END CERTIFICATE-----/.exec(String(pem || ""));
  if (!match) return "";
  return normalizeFingerprint(crypto.createHash("sha256").update(Buffer.from(match[1].replace(/\s+/g, ""), "base64")).digest("hex"));
}

function pinnedRequest(options) {
  const { host, port, fingerprint, method, path: requestPath, headers, body, timeoutMs, ca } = options;
  const connect = options.connect || tls.connect;
  return new Promise((resolve, reject) => {
    const expected = normalizeFingerprint(fingerprint);
    let settled = false;
    let socket = null;
    let timer = null;
    const finish = (error, value) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      try { if (socket) socket.destroy(); } catch (_) {}
      if (error) reject(error); else resolve(value);
    };
    if (expected.length !== 64) { finish(Object.assign(new Error("节点没有有效的证书指纹"), { code: "fingerprint_missing" })); return; }
    timer = setTimeout(() => finish(Object.assign(new Error("连接超时"), { name: "AbortError" })), timeoutMs || 15000);
    const tlsOptions = { host, port, rejectUnauthorized: false, minVersion: "TLSv1.2", ALPNProtocols: ["http/1.1"] };
    if (!net.isIP(host)) tlsOptions.servername = host;
    // Komari's TLS runtime always verifies the chain and ignores rejectUnauthorized, so the agent's own certificate is the trust root.
    if (ca) tlsOptions.ca = ca;
    const chunks = [];
    let total = 0;
    // Node exposes the peer certificate, so its fingerprint is compared directly. Komari's TLS runtime does not
    // (no getPeerCertificate); there the handshake is verified against the stored agent certificate as the only
    // trust root, so only that certificate can complete it. We additionally require that the stored certificate
    // really has the recorded fingerprint, and that the runtime reports the connection as authorized.
    const trusted = () => {
      if (typeof socket.getPeerCertificate === "function") {
        let certificate = null;
        try { certificate = socket.getPeerCertificate(false); } catch (_) {}
        const actual = normalizeFingerprint(certificate && certificate.fingerprint256);
        if (actual.length === 64) return crypto.timingSafeEqual(Buffer.from(actual), Buffer.from(expected));
      }
      return !!ca && socket.authorized === true && pemFingerprint(ca) === expected;
    };
    try {
      socket = connect(tlsOptions, () => {
        if (!trusted()) {
          finish(Object.assign(new Error("证书指纹与安装时记录的不一致，已拒绝连接（可能被中间人替换，或 Agent 证书已更换）"), { code: "fingerprint_mismatch" }));
          return;
        }
        const payload = body == null ? null : Buffer.from(String(body), "utf8");
        const lines = [method + " " + requestPath + " HTTP/1.1", "Host: " + (net.isIPv6(host) ? "[" + host + "]" : host) + ":" + port, "Connection: close", "Accept: application/json", "User-Agent: komari-plugin-waf"];
        for (const [name, value] of Object.entries(headers || {})) {
          if (/[\r\n]/.test(name + value)) { finish(new Error("请求头无效")); return; }
          lines.push(name + ": " + value);
        }
        if (payload) lines.push("Content-Length: " + payload.length);
        socket.write(lines.join("\r\n") + "\r\n\r\n");
        if (payload) socket.write(payload);
      });
    } catch (error) { finish(error); return; }
    socket.on("data", (data) => {
      total += data.length;
      if (total > MAX_RESPONSE_BYTES) { finish(Object.assign(new Error("Agent 响应过大"), { code: "agent_too_large" })); return; }
      chunks.push(data);
    });
    socket.on("error", (error) => finish(error));
    socket.on("close", () => {
      if (settled) return;
      try { finish(null, parseHttpResponse(Buffer.concat(chunks))); }
      catch (error) { finish(error); }
    });
  });
}

module.exports = { pinnedRequest, normalizeFingerprint, validFingerprint, displayFingerprint, parseHttpResponse };

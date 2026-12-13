"use strict";

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const net = require("net");
const server = require("server");
const { URL: URLConstructor } = require("./url");
const { GET_ACTIONS, POST_ACTIONS, JAIL_STATUS } = require("./actions");
const { pinnedRequest, validFingerprint, displayFingerprint, normalizeFingerprint } = require("./agent-client");
const { buildRemoteCommand } = require("./remote");

const PLUGIN_VERSION = require("../komari-plugin.json").version;
const REPO = "chrimast/komari-plugin-waf";
const ASSET = "waf-panel.zip";
const AGENT_REPO = "chrimast/waf-panel";
const MAX_PACKAGE_BYTES = 8 * 1024 * 1024;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const ACTIVE_JOB = ["authorized", "dispatched", "running"];
const JOB_TIMEOUT_MS = 30 * 60 * 1000;
const MAX_JOBS = 50;
const MAX_NODES = 50;
const PROBE_TIMEOUT_MS = 4000;
const FORWARD_TIMEOUT_MS = 15000;
const MAX_BODY_BYTES = 1024 * 1024;
const MAX_RESPONSE_CHARS = 4 * 1024 * 1024;
const API = "/api/waf";

let pollBusy = false;
let storageError = "";
let latestAgent = { at: 0, version: "" };
const probeCache = new Map();

function fail(code, message, status) {
  const error = new Error(message);
  error.code = code;
  error.status = status || 400;
  throw error;
}

function safeText(value, max) { return String(value == null ? "" : value).replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, max || 160); }
function nowIso() { return new Date().toISOString(); }

function json(res, status, value) {
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.end(JSON.stringify(value));
}

function readBody(req) {
  const type = String((req.headers || {})["content-type"] || "").toLowerCase();
  const body = String(req.body || "");
  if (Buffer.byteLength(body, "utf8") > MAX_BODY_BYTES) fail("body_too_large", "请求正文超过允许大小。", 413);
  if (!type.includes("application/json")) fail("unsupported_media_type", "请求必须使用 application/json。", 415);
  let value;
  try { value = JSON.parse(body); } catch (_) { fail("invalid_json", "JSON 格式无效。", 400); }
  if (!value || typeof value !== "object" || Array.isArray(value)) fail("invalid_json", "请求正文必须是 JSON 对象。", 400);
  return value;
}

function isAdmin(req) {
  const principal = (req.context || {}).principal || {};
  const roles = Array.isArray(principal.roles) ? principal.roles : [];
  return roles.includes("admin") || principal.role === "admin";
}

function requireAdmin(req, res) {
  if (isAdmin(req)) return true;
  json(res, req.context && req.context.principal ? 403 : 401, { error: true, code: "admin_required", message: "需要 Komari 管理员权限。" });
  return false;
}

// Write requests need a same-origin browser request or a bearer token (never a bare cross-site form post).
function checkOrigin(req) {
  const headers = req.headers || {};
  const origin = String(headers.origin || "");
  if (!origin) {
    if (String(headers.authorization || "").startsWith("Bearer ")) return;
    fail("csrf_origin", "管理写入请求必须带同源 Origin 或 Bearer 身份。", 403);
  }
  let parsed;
  try { parsed = new URLConstructor(origin); } catch (_) { fail("csrf_origin", "请求来源无效。", 403); }
  if (!["https:", "http:"].includes(parsed.protocol) || parsed.username || parsed.password || parsed.origin === "null") fail("csrf_origin", "请求来源无效。", 403);
  const originHost = String(parsed.host || "").toLowerCase();
  const requestHost = String(headers.host || "").toLowerCase();
  if (parsed.protocol === "https:" && requestHost && originHost === requestHost) return;
  if (parsed.protocol === "https:" && String(headers["sec-fetch-site"] || "").toLowerCase() === "same-origin") return;
  fail("csrf_origin", "跨站管理请求已拒绝。", 403);
}

// ---- storage ------------------------------------------------------------

function stateFile() { return path.join(__storageDir__, "waf", "nodes.json"); }

function readState() {
  const file = stateFile();
  if (!fs.existsSync(file)) return { version: 1, nodes: [], jobs: [] };
  let value;
  try { value = JSON.parse(fs.readFileSync(file, "utf8")); }
  catch (_) { fail("state_unreadable", "节点数据文件损坏，已拒绝覆盖。请检查 " + file, 500); }
  if (!value || !Array.isArray(value.nodes)) fail("state_unreadable", "节点数据文件格式无效，已拒绝覆盖。", 500);
  if (!Array.isArray(value.jobs)) value.jobs = [];
  return value;
}

function writeState(state) {
  const file = stateFile();
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const temporary = file + "." + crypto.randomBytes(6).toString("hex") + ".tmp";
  fs.writeFileSync(temporary, JSON.stringify(state), { mode: 0o600, flag: "wx" });
  fs.renameSync(temporary, file);
}

// Tokens are kept as plain strings in the 0600 state file (same model as KNS). The earlier AES key file
// could not be read back reliably inside Komari's plugin runtime, which made every saved token unreadable.
function storageSelfTest() {
  const file = path.join(__storageDir__, "waf", ".selftest-" + crypto.randomBytes(4).toString("hex"));
  try {
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    fs.writeFileSync(file, "ok", { mode: 0o600 });
    const same = fs.readFileSync(file, "utf8") === "ok";
    return same ? "" : "写入后读回的内容不一致";
  } catch (error) { return safeText(error && error.message || error, 160) || "存储目录不可写"; }
  finally { try { fs.unlinkSync(file); } catch (_) {} }
}

function tokenOf(node) {
  if (typeof node.token === "string" && node.token) return node.token;
  const hint = node.machineUuid ? "请在节点表点“升级”重新取回令牌。" : "请移除记录后从 Komari 机器重新安装。";
  throw Object.assign(new Error("旧版加密保存的 Agent Token 无法读取。" + hint), { code: "token_decrypt_failed" });
}

// ---- nodes ----------------------------------------------------------------

function urlHost(host) { return host.includes(":") ? "[" + host + "]" : host; }

function validHost(value) {
  if (net.isIP(value)) return true;
  return value.length <= 253 && /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(value);
}

function publicNode(node, probe) {
  const result = probe || { online: false, status: "unknown", message: "尚未检测" };
  return {
    id: node.id, name: node.name, kind: "remote", url: node.url, port: node.port || 0, machineUuid: node.machineUuid || "",
    online: !!result.online, status: result.status || (result.online ? "online" : "offline"), message: result.message || "",
    secure: String(node.url).startsWith("https://") && !!node.fingerprint, fingerprint: displayFingerprint(node.fingerprint), version: node.version || "",
  };
}

function cachedProbe(node) {
  const entry = probeCache.get(node.id);
  return entry ? entry.result : null;
}

function setProbe(node, result) { probeCache.set(node.id, { at: Date.now(), result }); return result; }

async function legacyTransport(node, method, requestPath, body, timeoutMs) {
  const controller = typeof AbortController === "function" ? new AbortController() : null;
  const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
  try {
    const headers = { authorization: "Bearer " + tokenOf(node), accept: "application/json" };
    const init = { method, headers, redirect: "manual", signal: controller && controller.signal };
    if (body !== undefined) { headers["content-type"] = "application/json"; init.body = body; }
    const response = await fetch(node.url + requestPath, init);
    return { status: response.status, text: await response.text() };
  } finally { if (timer) clearTimeout(timer); }
}

// Nodes installed by this plugin are HTTPS with a pinned certificate. Older plain-HTTP records still work.
async function defaultTransport(node, method, requestPath, body, timeoutMs) {
  let parsed;
  try { parsed = new URLConstructor(node.url); } catch (_) { throw new Error("节点地址无效"); }
  if (parsed.protocol !== "https:") return legacyTransport(node, method, requestPath, body, timeoutMs);
  if (!node.cert) throw Object.assign(new Error("这个节点没有保存证书，Komari 无法校验。请点“升级”重新生成证书。"), { code: "cert_missing" });
  const headers = { authorization: "Bearer " + tokenOf(node) };
  if (body !== undefined) headers["content-type"] = "application/json";
  const response = await pinnedRequest({
    host: String(parsed.hostname || "").replace(/^\[|\]$/g, ""), port: Number(parsed.port || 443), fingerprint: node.fingerprint,
    method, path: requestPath, headers, body, timeoutMs, ca: node.cert,
  });
  return { status: response.status, text: response.body };
}

let transport = defaultTransport;

async function callAgent(node, method, requestPath, body, timeoutMs) {
  const answer = await transport(node, method, requestPath, body === undefined ? undefined : JSON.stringify(body), timeoutMs);
  if (answer.status === 0 || (answer.status >= 300 && answer.status < 400)) return { status: 502, body: { error: true, code: "agent_redirect", message: "Agent 返回了重定向，已拒绝跟随。" } };
  const text = String(answer.text == null ? "" : answer.text);
  if (text.length > MAX_RESPONSE_CHARS) return { status: 502, body: { error: true, code: "agent_too_large", message: "Agent 响应过大。" } };
  let parsed;
  try { parsed = text ? JSON.parse(text) : {}; } catch (_) { parsed = { error: true, message: safeText(text, 200) || "HTTP " + answer.status }; }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) parsed = { error: true, message: "Agent 响应格式无效。" };
  return { status: answer.status, body: parsed };
}

function failureStatus(error) {
  if (error && error.name === "AbortError") return { online: false, status: "offline", message: "连接超时" };
  if (error && (error.code === "fingerprint_mismatch" || error.code === "cert_missing")) return { online: false, status: "cert", message: safeText(error.message, 160) };
  if (error && /x509|certificate|TLS handshake/i.test(String(error.message || ""))) return { online: false, status: "cert", message: "Komari 无法校验 Agent 证书（" + safeText(String(error.message).replace(/^.*?x509:\s*/i, ""), 90) + "）。请点“升级”重新生成证书。" };
  if (error && error.code === "token_decrypt_failed") return { online: false, status: "auth", message: safeText(error.message, 160) };
  return { online: false, status: "offline", message: safeText(error && error.message || "无法连接", 120) || "无法连接" };
}

async function probeNode(node) {
  let result;
  try {
    const answer = await callAgent(node, "GET", "/agent/health", undefined, PROBE_TIMEOUT_MS);
    if (answer.status === 200 && answer.body.ok) result = { online: true, status: "online", message: "连接正常" };
    else if (answer.status === 401 || answer.status === 403) result = { online: false, status: "auth", message: "Token 无效" };
    else result = { online: false, status: "offline", message: safeText(answer.body.message || answer.body.detail || "HTTP " + answer.status, 120) };
  } catch (error) { result = failureStatus(error); }
  return setProbe(node, result);
}

function findNode(id) {
  const node = readState().nodes.find((item) => item.id === String(id || ""));
  if (!node) fail("node_not_found", "节点不存在。", 404);
  return node;
}

function upsertNode(state, fields) {
  let node = state.nodes.find((item) => fields.machineUuid && item.machineUuid === fields.machineUuid) || state.nodes.find((item) => item.url === fields.url);
  if (node) {
    node.name = fields.name || node.name; node.url = fields.url; node.token = fields.token; node.fingerprint = fields.fingerprint; node.cert = fields.cert || node.cert || "";
    node.machineUuid = fields.machineUuid || node.machineUuid; node.port = fields.port; node.version = fields.version || node.version || "";
    probeCache.delete(node.id);
    return node;
  }
  if (state.nodes.length >= MAX_NODES) fail("too_many_nodes", "节点数量已达上限。", 409);
  node = { id: "n_" + crypto.randomBytes(4).toString("hex"), name: fields.name, url: fields.url, token: fields.token, fingerprint: fields.fingerprint, cert: fields.cert || "", machineUuid: fields.machineUuid || "", port: fields.port, version: fields.version || "", createdAt: nowIso() };
  state.nodes.push(node);
  return node;
}

async function listNodes(req, res) {
  const nodes = readState().nodes;
  const force = String((req.query || {}).probe || "") === "1";
  const items = await Promise.all(nodes.map(async (node) => publicNode(node, force ? await probeNode(node) : cachedProbe(node))));
  json(res, 200, { ok: true, nodes: items, storageError, pluginVersion: PLUGIN_VERSION });
}

function forgetNode(req, res) {
  const id = String(readBody(req).id || "");
  const state = readState();
  if (!state.nodes.some((item) => item.id === id)) fail("node_not_found", "节点不存在。", 404);
  state.nodes = state.nodes.filter((item) => item.id !== id);
  writeState(state);
  probeCache.delete(id);
  json(res, 200, { ok: true });
}

// ---- forwarding -----------------------------------------------------------

function allowed(method, action) {
  return typeof action === "string" && (JAIL_STATUS.test(action) ? method === "GET" : (method === "GET" ? GET_ACTIONS : POST_ACTIONS).has(action));
}

function agentPath(action) {
  const jail = JAIL_STATUS.exec(action);
  return "/agent/api/" + (jail ? "autoban_jails/" + encodeURIComponent(jail[1]) + "/status" : action);
}

async function forward(res, node, method, action, query, body) {
  if (!allowed(method, action)) fail("unsupported_action", "不支持的 Agent 操作。", 400);
  let requestPath = agentPath(action);
  if (query) {
    const params = [];
    for (const [name, raw] of Object.entries(query)) {
      if (name === "node" || name === "action") continue;
      if (!/^[A-Za-z0-9_]{1,32}$/.test(name)) fail("invalid_query", "查询参数名无效。", 400);
      const value = Array.isArray(raw) ? raw[0] : raw;
      if (value == null) continue;
      if (String(value).length > 4096) fail("invalid_query", "查询参数过长。", 400);
      params.push(encodeURIComponent(name) + "=" + encodeURIComponent(String(value)));
    }
    if (params.length) requestPath += "?" + params.join("&");
  }
  let answer;
  try { answer = await callAgent(node, method, requestPath, body, FORWARD_TIMEOUT_MS); }
  catch (error) {
    const status = failureStatus(error);
    setProbe(node, status);
    json(res, 502, { error: true, code: error && (error.code === "fingerprint_mismatch" || error.code === "cert_missing" || /x509|TLS handshake/i.test(String(error.message || ""))) ? "agent_certificate" : error && error.code === "token_decrypt_failed" ? "agent_auth" : "agent_unreachable", message: status.message });
    return;
  }
  if (answer.status === 401 || answer.status === 403) {
    setProbe(node, { online: false, status: "auth", message: "Token 无效" });
    json(res, 502, { error: true, code: "agent_auth", message: "Agent Token 无效" });
    return;
  }
  if ([502, 503, 504].includes(answer.status)) setProbe(node, { online: false, status: "offline", message: safeText(answer.body.message || "无法连接", 120) });
  json(res, answer.status, answer.body);
}

function forwardGet(req, res) {
  const query = req.query || {};
  return forward(res, findNode(query.node), "GET", String(query.action || ""), query, undefined);
}

function forwardPost(req, res) {
  const body = readBody(req);
  const node = findNode(body.node);
  if (body.body != null && (typeof body.body !== "object" || Array.isArray(body.body))) fail("invalid_json", "body 必须是 JSON 对象。", 400);
  return forward(res, node, "POST", String(body.action || ""), null, body.body || {});
}

// ---- online update of this plugin (same flow as KNS) ----------------------

function parseSemver(value) {
  const match = /^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/.exec(String(value || "").trim());
  if (!match) throw new Error("invalid_semver");
  return [Number(match[1]), Number(match[2]), Number(match[3])];
}

function compareSemver(left, right) {
  const a = parseSemver(left);
  const b = parseSemver(right);
  for (let index = 0; index < 3; index += 1) {
    if (a[index] > b[index]) return 1;
    if (a[index] < b[index]) return -1;
  }
  return 0;
}

function githubOptions(controller) {
  return { headers: { accept: "application/vnd.github+json", "user-agent": "komari-plugin-waf/" + PLUGIN_VERSION }, signal: controller && controller.signal };
}

async function checkUpdate(_req, res) {
  const controller = typeof AbortController === "function" ? new AbortController() : null;
  const timer = controller ? setTimeout(() => controller.abort(), 8000) : null;
  let release;
  try {
    const response = await fetch("https://api.github.com/repos/" + REPO + "/releases/latest", githubOptions(controller));
    if (response && response.status === 404) {
      return json(res, 200, { ok: true, currentVersion: PLUGIN_VERSION, latestVersion: "", updateAvailable: false, noRelease: true, sourceUrl: "https://github.com/" + REPO, checkedAt: nowIso() });
    }
    if (!response || !response.ok) fail("update_check_failed", "无法检查更新：GitHub 返回 HTTP " + (response && response.status || "未知") + "。", 502);
    release = await response.json();
  } catch (error) {
    if (error && error.status) throw error;
    fail("update_check_failed", "无法检查更新：" + safeText(error && error.message || error, 160), 502);
  } finally { if (timer) clearTimeout(timer); }
  const latest = String(release && (release.tag_name || release.name) || "").replace(/^v/i, "");
  let updateAvailable;
  try { updateAvailable = compareSemver(latest, PLUGIN_VERSION) > 0; }
  catch (_) { fail("update_check_failed", "无法检查更新：GitHub 返回的版本号无法按 SemVer 比较。", 502); }
  json(res, 200, {
    ok: true, currentVersion: PLUGIN_VERSION, latestVersion: latest, updateAvailable,
    sourceUrl: "https://github.com/" + REPO, latestUrl: safeText(release.html_url || "https://github.com/" + REPO + "/releases", 300),
    publishedAt: safeText(release.published_at || "", 40), checkedAt: nowIso(),
  });
}

async function downloadUpdate(req, res) {
  const version = String((req.query || {}).version || "");
  try {
    if (!/^\d+\.\d+\.\d+$/.test(version) || compareSemver(version, PLUGIN_VERSION) <= 0) throw new Error("invalid_version");
  } catch (_) { fail("invalid_update_version", "只能安装比当前版本新的正式版本。", 400); }
  const controller = typeof AbortController === "function" ? new AbortController() : null;
  const timer = controller ? setTimeout(() => controller.abort(), 30000) : null;
  const options = githubOptions(controller);
  try {
    const latest = await fetch("https://api.github.com/repos/" + REPO + "/releases/latest", options);
    if (!latest || !latest.ok) fail("update_download_failed", "无法获取 GitHub 最新发布信息。", 502);
    const release = await latest.json();
    if (String(release.tag_name || "") !== "v" + version || release.draft || release.prerelease) fail("update_version_changed", "最新发布版本已变化，请重新检查更新。", 409);
    const assets = Array.isArray(release.assets) ? release.assets : [];
    const archive = assets.find((item) => item && item.name === ASSET && item.state === "uploaded");
    const checksumAsset = assets.find((item) => item && item.name === ASSET + ".sha256" && item.state === "uploaded");
    if (!archive || !Number.isSafeInteger(archive.size) || archive.size < 4 || archive.size > MAX_PACKAGE_BYTES || !checksumAsset || !Number.isSafeInteger(checksumAsset.size) || checksumAsset.size < 1 || checksumAsset.size > 512) fail("update_package_invalid", "发布页的更新包或校验文件缺失，或大小无效。", 502);
    const base = "https://github.com/" + REPO + "/releases/download/v" + version + "/";
    const checksumResponse = await fetch(base + ASSET + ".sha256", options);
    if (!checksumResponse || !checksumResponse.ok) fail("update_download_failed", "无法下载更新校验文件。", 502);
    const checksumText = await checksumResponse.text();
    const checksum = checksumText.length <= 512 && /^([a-f0-9]{64})\s+\*?waf-panel\.zip\s*$/i.exec(checksumText);
    if (!checksum) fail("update_checksum_invalid", "更新校验文件格式无效。", 502);
    const packageResponse = await fetch(base + ASSET, options);
    if (!packageResponse || !packageResponse.ok) fail("update_download_failed", "无法下载插件更新包。", 502);
    const declaredSize = Number(packageResponse.headers && packageResponse.headers.get && packageResponse.headers.get("content-length") || 0);
    if (declaredSize > MAX_PACKAGE_BYTES) fail("update_package_too_large", "插件更新包超过允许大小。", 502);
    const data = Buffer.from(await packageResponse.arrayBuffer());
    if (data.length !== archive.size || data[0] !== 0x50 || data[1] !== 0x4b) fail("update_package_invalid", "插件更新包格式或大小无效。", 502);
    const digest = crypto.createHash("sha256").update(data).digest("hex");
    if (digest !== checksum[1].toLowerCase()) fail("update_checksum_mismatch", "插件更新包校验失败，已停止安装。", 502);
    res.statusCode = 200;
    res.setHeader("Content-Type", "application/zip");
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.write(data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength));
    res.end();
  } catch (error) {
    if (error && error.status) throw error;
    fail("update_download_failed", "下载插件更新失败，请检查 GitHub 网络连接后重试。", 502);
  } finally { if (timer) clearTimeout(timer); }
}

// ---- latest waf-panel agent version ----------------------------------------

async function latestAgentVersion(force) {
  if (!force && latestAgent.version && Date.now() - latestAgent.at < 10 * 60 * 1000) return latestAgent.version;
  const controller = typeof AbortController === "function" ? new AbortController() : null;
  const timer = controller ? setTimeout(() => controller.abort(), 8000) : null;
  try {
    const response = await fetch("https://raw.githubusercontent.com/" + AGENT_REPO + "/main/VERSION", githubOptions(controller));
    if (response && response.ok) {
      const text = String(await response.text()).trim();
      if (/^\d+\.\d+\.\d+$/.test(text)) latestAgent = { at: Date.now(), version: text };
    }
  } catch (_) {} finally { if (timer) clearTimeout(timer); }
  return latestAgent.version;
}

async function agentLatestRoute(req, res) {
  const version = await latestAgentVersion(String((req.query || {}).force || "") === "1");
  json(res, 200, { ok: true, latest: version, checkedAt: latestAgent.at ? new Date(latestAgent.at).toISOString() : "" });
}

// ---- remote install / upgrade / uninstall through Komari -------------------

function exitCode(value) {
  if (!value || typeof value !== "object") return undefined;
  if (Array.isArray(value)) {
    for (const item of value) { const code = exitCode(item); if (code !== undefined) return code; }
    return undefined;
  }
  for (const name of ["exit_code", "exitCode", "code"]) if (Number.isInteger(value[name])) return value[name];
  for (const name of Object.keys(value)) { const code = exitCode(value[name]); if (code !== undefined) return code; }
  return undefined;
}

function collectStrings(value, out, seen) {
  if (typeof value === "string") { out.push(value); return; }
  if (!value || typeof value !== "object" || seen.has(value)) return;
  seen.add(value);
  if (Array.isArray(value)) value.forEach((item) => collectStrings(item, out, seen));
  else Object.keys(value).forEach((name) => collectStrings(value[name], out, seen));
}

function taskText(value) { const out = []; collectStrings(value, out, new Set()); return out.join("\n"); }

function tailOf(value) {
  const lines = taskText(value).replace(/\u001b\[[0-9;]*m/g, "").split(/\r?\n/)
    .filter((line) => !line.includes("WAFPLUGIN_INFO="))
    .map((line) => line.replace(/("token"\s*:\s*")[^"]+/g, "$1***").replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, " ").trim()).filter(Boolean);
  return lines.slice(-6).join(" | ").slice(0, 480);
}

function extractInfo(result) {
  const match = taskText(result).match(/WAFPLUGIN_INFO=(\{[^\r\n]*\})/);
  if (!match) return null;
  let info;
  try { info = JSON.parse(match[1]); } catch (_) { return null; }
  if (!info || typeof info !== "object") return null;
  const token = String(info.token || "");
  const port = Number(info.port);
  if (!/^[A-Za-z0-9_-]{16,200}$/.test(token) || !Number.isInteger(port) || port < 1024 || port > 65535 || !validFingerprint(info.fingerprint)) return null;
  const version = /^(\d+\.\d+\.\d+)?$/.test(String(info.version || "")) ? String(info.version || "") : "";
  let cert = "";
  try {
    cert = Buffer.from(String(info.cert || ""), "base64").toString("utf8");
    const pem = /-----BEGIN CERTIFICATE-----([A-Za-z0-9+\/=\s]+)-----END CERTIFICATE-----/.exec(cert);
    if (!pem || cert.length > 4000) return null;
    const der = Buffer.from(pem[1].replace(/\s+/g, ""), "base64");
    if (normalizeFingerprint(crypto.createHash("sha256").update(der).digest("hex")) !== normalizeFingerprint(info.fingerprint)) return null;
    cert = "-----BEGIN CERTIFICATE-----\n" + pem[1].replace(/\s+/g, "").match(/.{1,64}/g).join("\n") + "\n-----END CERTIFICATE-----\n";
  } catch (_) { return null; }
  return { token, port, fingerprint: displayFingerprint(info.fingerprint), version, cert };
}

function checkTwoFactor(value) {
  const code = String(value || "").trim();
  if (code && !/^\d{6,8}$/.test(code)) fail("invalid_2fa", "2FA 验证码必须是 6 或 8 位数字。", 400);
  return code;
}

function firstString(object, names) {
  for (const name of names) if (object && typeof object[name] === "string" && object[name]) return object[name];
  return "";
}

function normalizeMachine(raw) {
  if (!raw || typeof raw !== "object") return null;
  const uuid = String(raw.uuid || raw.client_uuid || raw.clientUuid || "").toLowerCase();
  if (!UUID_RE.test(uuid)) return null;
  return {
    uuid, name: safeText(raw.name || raw.hostname || uuid, 100),
    ipv4: firstString(raw, ["ipv4", "ip4", "ipv4_address"]), ipv6: firstString(raw, ["ipv6", "ip6", "ipv6_address"]),
    os: safeText(raw.os || raw.platform || "", 80),
  };
}

async function komariMachines() {
  let raw;
  try { raw = await server.call("admin:listClients"); }
  catch (error) { fail("machines_unavailable", "无法读取 Komari 机器列表（" + safeText(error && error.code != null ? error.code : error && error.message, 60) + "）。", 502); }
  const list = Array.isArray(raw) ? raw : raw && Array.isArray(raw.data) ? raw.data : raw && Array.isArray(raw.clients) ? raw.clients : null;
  if (!list) fail("machines_unavailable", "Komari 机器清单格式无效。", 502);
  const machines = list.map(normalizeMachine).filter(Boolean);
  let online = {};
  try {
    const status = await server.call("common:getNodesLatestStatus", { uuids: machines.map((item) => item.uuid) });
    if (status && typeof status === "object" && !Array.isArray(status)) online = status;
  } catch (_) {}
  return machines.map((item) => {
    const entry = online[item.uuid] || online[item.uuid.toUpperCase()];
    return { ...item, online: !!(entry && entry.online === true) };
  });
}

const KIND_TEXT = { install: "安装", upgrade: "升级", uninstall: "卸载" };

function safeJob(job) {
  return { id: job.id, kind: job.kind || "install", machineUuid: job.machineUuid, machineName: job.machineName, url: job.url || "", port: job.port, state: job.state, message: job.message || "", nodeId: job.nodeId || "", createdAt: job.createdAt, updatedAt: job.updatedAt };
}

async function listMachinesRoute(_req, res) {
  const machines = await komariMachines();
  const nodes = readState().nodes;
  json(res, 200, { ok: true, machines: machines.map((item) => ({ ...item, nodeId: (nodes.find((node) => node.machineUuid === item.uuid) || {}).id || "" })) });
}

function listJobsRoute(_req, res) {
  json(res, 200, { ok: true, jobs: readState().jobs.slice().reverse().slice(0, 20).map(safeJob) });
}

function hostOfUrl(url) { const match = /^https?:\/\/\[?([^\]\/]+?)\]?:\d+$/.exec(String(url || "")); return match ? match[1] : ""; }

// Sends the remote command and records what Komari answered. Installs are idempotent, so an unclear outcome can simply be retried.
async function startRemoteJob(kind, machine, spec) {
  const state = readState();
  if (state.jobs.some((item) => item.machineUuid === machine.uuid && ACTIVE_JOB.includes(item.state))) fail("job_active", "这台机器已有未完成的任务。", 409);
  const stamp = nowIso();
  const job = { id: "j_" + crypto.randomBytes(5).toString("hex"), kind, machineUuid: machine.uuid, machineName: machine.name, url: spec.url || "", port: spec.port, nodeId: spec.nodeId || "", state: "authorized", message: "任务已授权，正在发送到机器。", taskId: "", createdAt: stamp, updatedAt: stamp };
  state.jobs.push(job);
  while (state.jobs.length > MAX_JOBS) state.jobs.shift();
  writeState(state);
  const params = { command: buildRemoteCommand(kind, { port: spec.port, removeAutoban: spec.removeAutoban, host: hostOfUrl(spec.url) }), clients: [machine.uuid] };
  if (spec.twoFactor) params["2fa_code"] = spec.twoFactor;
  let result = null, code = "";
  try { result = await server.call("admin:exec", params); }
  catch (error) { code = String(error && error.code != null ? error.code : "rpc_error").slice(0, 32); }
  const fresh = readState();
  const saved = fresh.jobs.find((item) => item.id === job.id);
  if (saved) {
    const taskId = String(result && (result.task_id || result.taskId) || "");
    if (code) {
      const rejected = ["-32040", "-32041"].includes(code);
      saved.state = rejected ? "failed" : "needs_reconcile";
      saved.message = code === "-32040" ? "Komari 拒绝远程命令：需要管理员重新认证（可填 2FA 验证码）。" : code === "-32041" ? "Komari 拒绝远程命令：权限不足或远程控制未启用。" : "Komari 未确认命令是否送达（" + code + "），请先核查机器状态；" + KIND_TEXT[kind] + "可以安全重试。";
    } else if (!taskId) {
      saved.state = "needs_reconcile"; saved.message = "Komari 未返回任务编号，无法确认命令是否送达，请先核查机器状态；" + KIND_TEXT[kind] + "可以安全重试。";
    } else { saved.taskId = taskId; saved.state = "dispatched"; saved.message = "已发送，等待" + KIND_TEXT[kind] + "完成。"; }
    saved.updatedAt = nowIso();
    writeState(fresh);
  }
  return saved || job;
}

async function machineFor(uuid) {
  if (!UUID_RE.test(uuid)) fail("invalid_machine", "机器标识无效。", 400);
  const machine = (await komariMachines()).find((item) => item.uuid === uuid);
  if (!machine) fail("machine_not_found", "Komari 里没有这台机器。", 404);
  if (!machine.online) fail("machine_offline", "这台机器当前离线，无法操作。", 409);
  return machine;
}

async function installRoute(req, res) {
  const body = readBody(req);
  const uuid = String(body.machineUuid || "").toLowerCase();
  const port = body.port == null || body.port === "" ? 10087 : Number(body.port);
  if (!Number.isInteger(port) || port < 1024 || port > 65535) fail("invalid_port", "端口必须是 1024–65535 的整数。", 400);
  const override = String(body.host == null ? "" : body.host).trim().replace(/^\[|\]$/g, "");
  if (override && !validHost(override)) fail("invalid_host", "地址必须是域名或 IP。", 400);
  const twoFactor = checkTwoFactor(body.twoFactorCode);
  const machine = await machineFor(uuid);
  // Private / internal addresses are allowed on purpose: the console may reach the agent over a LAN or VPN.
  const host = override || machine.ipv4 || machine.ipv6;
  if (!host) fail("no_address", "这台机器没有可用地址，请在「Agent 地址」里手动填写。", 422);
  const job = await startRemoteJob("install", machine, { port, twoFactor, url: "https://" + urlHost(host) + ":" + port });
  json(res, 202, { ok: true, job: safeJob(job) });
}

async function nodeAction(kind, req, res) {
  const body = readBody(req);
  const node = findNode(body.nodeId);
  if (!node.machineUuid) fail("no_machine", "这个节点不是通过 Komari 机器安装的，无法远程" + KIND_TEXT[kind] + "。", 409);
  const twoFactor = checkTwoFactor(body.twoFactorCode);
  const machine = await machineFor(node.machineUuid);
  const job = await startRemoteJob(kind, machine, { port: node.port || 10087, twoFactor, url: node.url, nodeId: node.id, removeAutoban: kind === "uninstall" && body.removeAutoban === true });
  json(res, 202, { ok: true, job: safeJob(job) });
}

async function pollJobs() {
  if (pollBusy) return;
  pollBusy = true;
  try {
    const before = readState();
    const results = [];
    for (const job of before.jobs.filter((item) => item.taskId && ACTIVE_JOB.includes(item.state)).slice(0, 10)) {
      if (Date.now() - Date.parse(job.createdAt) > JOB_TIMEOUT_MS) { results.push({ id: job.id, timeout: true }); continue; }
      try { results.push({ id: job.id, result: await server.call("admin:getSpecificTaskResult", { task_id: job.taskId, uuid: job.machineUuid }) }); }
      catch (error) { results.push({ id: job.id, errorCode: String(error && error.code != null ? error.code : "rpc_error").slice(0, 32) }); }
    }
    const state = readState();
    let changed = false;
    const touched = [];
    const finish = (job, jobState, message) => { job.state = jobState; job.message = message; job.updatedAt = nowIso(); changed = true; };
    for (const item of results) {
      const job = state.jobs.find((entry) => entry.id === item.id);
      if (!job || !ACTIVE_JOB.includes(job.state)) continue;
      const kind = job.kind || "install";
      if (item.timeout) { finish(job, "timed_out", "任务超过 30 分钟仍未完成。"); continue; }
      if (item.errorCode) {
        if (["-32040", "-32041"].includes(item.errorCode)) finish(job, "needs_reconcile", "Komari 拒绝读取任务结果，请检查管理员认证和远程控制权限。");
        continue;
      }
      const code = exitCode(item.result);
      if (code === undefined) { if (job.state === "dispatched") finish(job, "running", "正在" + KIND_TEXT[kind] + "…"); continue; }
      if (code !== 0) { finish(job, "failed", KIND_TEXT[kind] + "失败（退出码 " + code + "）：" + (tailOf(item.result) || "没有输出")); continue; }
      if (kind === "uninstall") {
        if (!/WAFPLUGIN_UNINSTALLED=1/.test(taskText(item.result))) { finish(job, "needs_reconcile", "命令已执行完毕，但没有读到卸载确认，请核查机器后重试。"); continue; }
        state.nodes = state.nodes.filter((node) => node.id !== job.nodeId);
        probeCache.delete(job.nodeId);
        finish(job, "succeeded", "已卸载，节点记录已移除。");
        continue;
      }
      const info = extractInfo(item.result);
      if (!info) { finish(job, "needs_reconcile", KIND_TEXT[kind] + "命令已执行完毕，但没有读到 Agent 信息，可能输出被截断：" + (tailOf(item.result) || "没有输出") + "。重试" + KIND_TEXT[kind] + "是安全的。"); continue; }
      try {
        const existing = kind === "upgrade" ? state.nodes.find((node) => node.id === job.nodeId) : null;
        const hostPart = /^https:\/\/(.+):\d+$/.exec(job.url || "");
        if (!hostPart) { finish(job, "needs_reconcile", "任务里缺少 Agent 地址，请重试。"); continue; }
        const changedCert = !!existing && !!existing.fingerprint && normalizeFingerprint(existing.fingerprint) !== normalizeFingerprint(info.fingerprint);
        const node = upsertNode(state, { name: existing ? existing.name : job.machineName, url: "https://" + hostPart[1] + ":" + info.port, token: info.token, fingerprint: info.fingerprint, cert: info.cert, machineUuid: job.machineUuid, port: info.port, version: info.version });
        job.nodeId = node.id;
        touched.push(node);
        finish(job, "succeeded", kind === "upgrade" ? "已升级" + (info.version ? "到 " + info.version : "") + (changedCert ? "（证书已更换，指纹已更新）" : "") + "。" : "已安装，节点已加入列表。");
      } catch (error) { finish(job, "needs_reconcile", "已" + KIND_TEXT[kind] + "，但保存节点失败：" + safeText(error.message, 120)); }
    }
    if (changed) writeState(state);
    for (const node of touched) await probeNode(node);
  } finally { pollBusy = false; }
}

// ---- wiring ---------------------------------------------------------------

function registerAdmin(method, suffix, handler, write) {
  server.route(method, API + suffix, async (req, res) => {
    if (!requireAdmin(req, res)) return;
    try {
      if (write) checkOrigin(req);
      await handler(req, res);
    } catch (error) {
      json(res, error.status || 400, { error: true, code: error.code || "request_failed", message: safeText(error.message || error, 300) });
    }
  });
}

function load() {
  fs.mkdirSync(path.join(__storageDir__, "waf"), { recursive: true, mode: 0o700 });
  storageError = storageSelfTest();
  if (storageError) console.error("[WAF] storage self-test failed:", storageError);
  registerAdmin("GET", "/admin/nodes", listNodes, false);
  registerAdmin("POST", "/admin/nodes/forget", forgetNode, true);
  registerAdmin("GET", "/admin/agent", forwardGet, false);
  registerAdmin("POST", "/admin/agent", forwardPost, true);
  registerAdmin("GET", "/admin/machines", listMachinesRoute, false);
  registerAdmin("GET", "/admin/jobs", listJobsRoute, false);
  registerAdmin("POST", "/admin/install", installRoute, true);
  registerAdmin("POST", "/admin/upgrade", (req, res) => nodeAction("upgrade", req, res), true);
  registerAdmin("POST", "/admin/uninstall", (req, res) => nodeAction("uninstall", req, res), true);
  registerAdmin("GET", "/admin/agent-latest", agentLatestRoute, false);
  registerAdmin("GET", "/admin/update/check", checkUpdate, false);
  registerAdmin("GET", "/admin/update-package", downloadUpdate, false);
  server.cron("@every 15s", () => { pollJobs().catch((error) => console.error("[WAF] job poll failed:", safeText(error && error.message || error, 160))); });
}

function unload() { probeCache.clear(); pollBusy = false; transport = defaultTransport; latestAgent = { at: 0, version: "" }; }

module.exports = { load, unload, _test: { setTransport(fn) { transport = fn || defaultTransport; }, tokenOf } };

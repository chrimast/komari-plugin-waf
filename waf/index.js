"use strict";

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const server = require("server");
const secrets = require("./crypto");
const { URL: URLConstructor } = require("./url");

const PLUGIN_VERSION = require("../komari-plugin.json").version;
const REPO = "chrimast/komari-plugin-waf";
const ASSET = "waf-panel.zip";
const MAX_PACKAGE_BYTES = 8 * 1024 * 1024;
const INSTALL_SCRIPT_URL = "https://raw.githubusercontent.com/chrimast/waf-panel/main/install.sh";
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const ACTIVE_JOB = ["authorized", "dispatched", "running"];
const JOB_TIMEOUT_MS = 30 * 60 * 1000;
const MAX_JOBS = 50;
const API = "/api/waf";
const MAX_NODES = 50;
const PROBE_TIMEOUT_MS = 3000;
const FORWARD_TIMEOUT_MS = 15000;
const MAX_BODY_BYTES = 1024 * 1024;
const MAX_RESPONSE_CHARS = 4 * 1024 * 1024;

const { GET_ACTIONS, POST_ACTIONS, JAIL_STATUS } = require("./actions");

let masterKey = null;
let pollBusy = false;
const probeCache = new Map();

function fail(code, message, status) {
  const error = new Error(message);
  error.code = code;
  error.status = status || 400;
  throw error;
}

function safeText(value, max) { return String(value == null ? "" : value).replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, max || 160); }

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

function key() {
  if (!masterKey) masterKey = secrets.getMasterKey(__storageDir__);
  return masterKey;
}

function tokenOf(node) { return secrets.decryptSecret(node.token, key()); }

// ---- nodes ----------------------------------------------------------------

function normalizeUrl(value) {
  const text = String(value == null ? "" : value).trim();
  if (!text || text.length > 512 || /[\u0000-\u001f\u007f\s]/.test(text)) return "";
  let parsed;
  try { parsed = new URLConstructor(text); } catch (_) { return ""; }
  if (!["http:", "https:"].includes(parsed.protocol) || !parsed.hostname || parsed.username || parsed.password) return "";
  return parsed.origin + String(parsed.pathname || "").replace(/\/+$/, "");
}

function publicNode(node, probe) {
  const result = probe || { online: false, status: "unknown", message: "尚未检测" };
  return { id: node.id, name: node.name, kind: "remote", url: node.url, online: !!result.online, status: result.status || (result.online ? "online" : "offline"), message: result.message || "" };
}

function cachedProbe(node) {
  const entry = probeCache.get(node.id);
  return entry ? entry.result : null;
}

async function callAgent(node, method, url, body, timeoutMs) {
  const controller = typeof AbortController === "function" ? new AbortController() : null;
  const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
  try {
    const headers = { authorization: "Bearer " + tokenOf(node), accept: "application/json" };
    const init = { method, headers, redirect: "manual", signal: controller && controller.signal };
    if (body !== undefined) { headers["content-type"] = "application/json"; init.body = JSON.stringify(body); }
    const response = await fetch(url, init);
    if (response.status === 0 || (response.status >= 300 && response.status < 400)) return { status: 502, body: { error: true, code: "agent_redirect", message: "Agent 返回了重定向，已拒绝跟随。" } };
    const text = await response.text();
    if (text.length > MAX_RESPONSE_CHARS) return { status: 502, body: { error: true, code: "agent_too_large", message: "Agent 响应过大。" } };
    let parsed;
    try { parsed = text ? JSON.parse(text) : {}; } catch (_) { parsed = { error: true, message: safeText(text, 200) || "HTTP " + response.status }; }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) parsed = { error: true, message: "Agent 响应格式无效。" };
    return { status: response.status, body: parsed };
  } finally { if (timer) clearTimeout(timer); }
}

function failureText(error) {
  if (error && error.name === "AbortError") return "连接超时";
  return safeText(error && error.message || "无法连接", 120) || "无法连接";
}

async function probeNode(node) {
  let result;
  try {
    const answer = await callAgent(node, "GET", node.url + "/agent/health", undefined, PROBE_TIMEOUT_MS);
    if (answer.status === 200 && answer.body.ok) result = { online: true, status: "online", message: "连接正常" };
    else if (answer.status === 401 || answer.status === 403) result = { online: false, status: "auth", message: "Token 无效" };
    else result = { online: false, status: "offline", message: safeText(answer.body.message || answer.body.detail || "HTTP " + answer.status, 120) };
  } catch (error) { result = { online: false, status: "offline", message: failureText(error) }; }
  probeCache.set(node.id, { at: Date.now(), result });
  return result;
}

function findNode(id) {
  const node = readState().nodes.find((item) => item.id === String(id || ""));
  if (!node) fail("node_not_found", "节点不存在。", 404);
  return node;
}

async function listNodes(req, res) {
  const nodes = readState().nodes;
  const force = String((req.query || {}).probe || "") === "1";
  const items = await Promise.all(nodes.map(async (node) => {
    if (force) return publicNode(node, await probeNode(node));
    return publicNode(node, cachedProbe(node));
  }));
  json(res, 200, { ok: true, nodes: items });
}

function addNodeRecord(state, name, url, token) {
  const existing = state.nodes.find((item) => item.url === url);
  if (existing) { existing.name = name || existing.name; existing.token = secrets.encryptSecret(token, key()); probeCache.delete(existing.id); return existing; }
  if (state.nodes.length >= MAX_NODES) fail("too_many_nodes", "节点数量已达上限。", 409);
  const node = { id: "n_" + crypto.randomBytes(4).toString("hex"), name, url, token: secrets.encryptSecret(token, key()), createdAt: new Date().toISOString() };
  state.nodes.push(node);
  return node;
}

async function addNode(req, res) {
  const body = readBody(req);
  const name = safeText(body.name, 64) || "远程节点";
  const url = normalizeUrl(body.url);
  const token = String(body.token == null ? "" : body.token).trim().replace(/^['"]+|['"]+$/g, "").trim();
  if (!url) fail("invalid_url", "Agent 地址无效，请填写 http(s)://IP或域名:端口。", 422);
  if (!token || token.length > 512 || /[\u0000-\u001f\u007f\s]/.test(token)) fail("invalid_token", "Agent Token 无效。", 422);
  const state = readState();
  const node = addNodeRecord(state, name, url, token);
  writeState(state);
  json(res, 201, { ok: true, node: publicNode(node, await probeNode(node)) });
}

function deleteNode(req, res) {
  const id = String(readBody(req).id || "");
  const state = readState();
  if (!state.nodes.some((item) => item.id === id)) fail("node_not_found", "节点不存在。", 404);
  state.nodes = state.nodes.filter((item) => item.id !== id);
  writeState(state);
  probeCache.delete(id);
  json(res, 200, { ok: true });
}

// ---- forwarding -----------------------------------------------------------

function agentUrl(node, action) {
  const jail = JAIL_STATUS.exec(action);
  return node.url + "/agent/api/" + (jail ? "autoban_jails/" + encodeURIComponent(jail[1]) + "/status" : action);
}

function allowed(method, action) {
  return typeof action === "string" && (JAIL_STATUS.test(action) ? method === "GET" : (method === "GET" ? GET_ACTIONS : POST_ACTIONS).has(action));
}

async function forward(res, node, method, action, query, body) {
  if (!allowed(method, action)) fail("unsupported_action", "不支持的 Agent 操作。", 400);
  let url = agentUrl(node, action);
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
    if (params.length) url += "?" + params.join("&");
  }
  let answer;
  try { answer = await callAgent(node, method, url, body, FORWARD_TIMEOUT_MS); }
  catch (error) {
    const message = failureText(error);
    probeCache.set(node.id, { at: Date.now(), result: { online: false, status: "offline", message } });
    json(res, 502, { error: true, code: "agent_unreachable", message });
    return;
  }
  if (answer.status === 401 || answer.status === 403) {
    probeCache.set(node.id, { at: Date.now(), result: { online: false, status: "auth", message: "Token 无效" } });
    json(res, 502, { error: true, code: "agent_auth", message: "Agent Token 无效" });
    return;
  }
  if ([502, 503, 504].includes(answer.status)) probeCache.set(node.id, { at: Date.now(), result: { online: false, status: "offline", message: safeText(answer.body.message || "无法连接", 120) } });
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

// ---- online update (same flow as KNS: check GitHub, download + verify, the page uploads it to Komari) ----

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
      return json(res, 200, { ok: true, currentVersion: PLUGIN_VERSION, latestVersion: "", updateAvailable: false, noRelease: true, sourceUrl: "https://github.com/" + REPO, checkedAt: new Date().toISOString() });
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
    publishedAt: safeText(release.published_at || "", 40), checkedAt: new Date().toISOString(),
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

// ---- install the waf-panel agent on a Komari machine ---------------------------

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

function tailOf(value, secret) {
  let text = taskText(value);
  if (secret) text = text.split(secret).join("***");
  const lines = text.replace(/\u001b\[[0-9;]*m/g, "").split(/\r?\n/).map((line) => line.replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, " ").trim()).filter(Boolean);
  return lines.slice(-6).join(" | ").slice(0, 480);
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

function safeJob(job) {
  return { id: job.id, machineUuid: job.machineUuid, machineName: job.machineName, url: job.url, port: job.port, state: job.state, message: job.message || "", createdAt: job.createdAt, updatedAt: job.updatedAt };
}

function urlHost(host) { return host.includes(":") ? "[" + host + "]" : host; }

function validHost(value) {
  const net = require("net");
  if (net.isIP(value)) return true;
  return value.length <= 253 && /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(value);
}

function closeJob(job) { delete job.tokenBox; job.updatedAt = new Date().toISOString(); }

async function listMachinesRoute(_req, res) { json(res, 200, { ok: true, machines: await komariMachines() }); }

function listJobsRoute(_req, res) {
  const jobs = readState().jobs.slice().reverse().slice(0, 20).map(safeJob);
  json(res, 200, { ok: true, jobs });
}

async function startInstall(req, res) {
  const body = readBody(req);
  const uuid = String(body.machineUuid || "").toLowerCase();
  if (!UUID_RE.test(uuid)) fail("invalid_machine", "机器标识无效。", 400);
  const port = body.port == null || body.port === "" ? 10087 : Number(body.port);
  if (!Number.isInteger(port) || port < 1024 || port > 65535) fail("invalid_port", "端口必须是 1024–65535 的整数。", 400);
  const override = String(body.host == null ? "" : body.host).trim().replace(/^\[|\]$/g, "");
  if (override && !validHost(override)) fail("invalid_host", "地址必须是域名或 IP。", 400);
  const twoFactor = checkTwoFactor(body.twoFactorCode);
  const machine = (await komariMachines()).find((item) => item.uuid === uuid);
  if (!machine) fail("machine_not_found", "Komari 里没有这台机器。", 404);
  if (!machine.online) fail("machine_offline", "这台机器当前离线，无法安装。", 409);
  const host = override || machine.ipv4 || machine.ipv6;
  if (!host) fail("no_address", "这台机器没有可用地址，请在「Agent 地址」里手动填写。", 422);
  const state = readState();
  if (state.jobs.some((item) => item.machineUuid === uuid && ACTIVE_JOB.includes(item.state))) fail("job_active", "这台机器已有未完成的安装任务。", 409);
  const url = "http://" + urlHost(host) + ":" + port;
  const token = crypto.randomBytes(32).toString("hex");
  const now = new Date().toISOString();
  const job = { id: "j_" + crypto.randomBytes(5).toString("hex"), machineUuid: uuid, machineName: machine.name, url, port, state: "authorized", message: "任务已授权，正在发送到机器。", tokenBox: secrets.encryptSecret(token, key()), taskId: "", createdAt: now, updatedAt: now };
  state.jobs.push(job);
  while (state.jobs.length > MAX_JOBS) state.jobs.shift();
  writeState(state);
  // The token is hex, so it needs no shell quoting. pipefail makes a failed download fail the job.
  const command = 'bash -o pipefail -c "curl -fsSL ' + INSTALL_SCRIPT_URL + ' | bash -s -- --role agent --port ' + port + ' --agent-token ' + token + ' -y"';
  const params = { command, clients: [uuid] };
  if (twoFactor) params["2fa_code"] = twoFactor;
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
      saved.message = code === "-32040" ? "Komari 拒绝远程命令：需要管理员重新认证（可填 2FA 验证码）。" : code === "-32041" ? "Komari 拒绝远程命令：权限不足或远程控制未启用。" : "Komari 未确认命令是否送达（" + code + "），请先核查机器状态。";
      closeJob(saved);
    } else if (!taskId) {
      saved.state = "needs_reconcile"; saved.message = "Komari 未返回任务编号，无法确认命令是否送达，请先核查机器状态。"; closeJob(saved);
    } else { saved.taskId = taskId; saved.state = "dispatched"; saved.message = "已发送，等待安装完成。"; saved.updatedAt = new Date().toISOString(); }
    writeState(fresh);
  }
  json(res, 202, { ok: true, job: safeJob(saved || job) });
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
    const created = [];
    for (const item of results) {
      const job = state.jobs.find((entry) => entry.id === item.id);
      if (!job || !ACTIVE_JOB.includes(job.state)) continue;
      if (item.timeout) { job.state = "timed_out"; job.message = "任务超过 30 分钟仍未完成。"; closeJob(job); changed = true; continue; }
      if (item.errorCode) {
        if (["-32040", "-32041"].includes(item.errorCode)) { job.state = "needs_reconcile"; job.message = "Komari 拒绝读取任务结果，请检查管理员认证和远程控制权限。"; closeJob(job); changed = true; }
        continue;
      }
      const code = exitCode(item.result);
      if (code === undefined) { if (job.state === "dispatched") { job.state = "running"; job.message = "正在安装…"; job.updatedAt = new Date().toISOString(); changed = true; } continue; }
      let token = "";
      try { token = secrets.decryptSecret(job.tokenBox, key()); } catch (_) {}
      if (code !== 0) { job.state = "failed"; job.message = "安装失败（退出码 " + code + "）：" + (tailOf(item.result, token) || "没有输出"); closeJob(job); changed = true; continue; }
      if (!token) { job.state = "needs_reconcile"; job.message = "安装已执行，但令牌无法还原，请手动添加节点。"; closeJob(job); changed = true; continue; }
      try {
        const node = addNodeRecord(state, job.machineName, job.url, token);
        job.nodeId = node.id; job.state = "succeeded"; job.message = "已安装，节点已加入列表。";
        created.push(node);
      } catch (error) { job.state = "needs_reconcile"; job.message = "已安装，但加入节点失败：" + safeText(error.message, 120); }
      closeJob(job); changed = true;
    }
    if (changed) writeState(state);
    for (const node of created) await probeNode(node);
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
  key();
  registerAdmin("GET", "/admin/nodes", listNodes, false);
  registerAdmin("POST", "/admin/nodes", addNode, true);
  registerAdmin("POST", "/admin/nodes/delete", deleteNode, true);
  registerAdmin("GET", "/admin/agent", forwardGet, false);
  registerAdmin("POST", "/admin/agent", forwardPost, true);
  registerAdmin("GET", "/admin/machines", listMachinesRoute, false);
  registerAdmin("GET", "/admin/jobs", listJobsRoute, false);
  registerAdmin("POST", "/admin/install", startInstall, true);
  server.cron("@every 15s", () => { pollJobs().catch((error) => console.error("[WAF] install poll failed:", safeText(error && error.message || error, 160))); });
  registerAdmin("GET", "/admin/update/check", checkUpdate, false);
  registerAdmin("GET", "/admin/update-package", downloadUpdate, false);
}

function unload() { probeCache.clear(); masterKey = null; pollBusy = false; }

module.exports = { load, unload };

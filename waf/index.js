"use strict";

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const server = require("server");
const secrets = require("./crypto");
const { URL: URLConstructor } = require("./url");

const API = "/api/waf";
const MAX_NODES = 50;
const PROBE_TIMEOUT_MS = 3000;
const FORWARD_TIMEOUT_MS = 15000;
const MAX_BODY_BYTES = 1024 * 1024;
const MAX_RESPONSE_CHARS = 4 * 1024 * 1024;

const { GET_ACTIONS, POST_ACTIONS, JAIL_STATUS } = require("./actions");

let masterKey = null;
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
  if (!fs.existsSync(file)) return { version: 1, nodes: [] };
  let value;
  try { value = JSON.parse(fs.readFileSync(file, "utf8")); }
  catch (_) { fail("state_unreadable", "节点数据文件损坏，已拒绝覆盖。请检查 " + file, 500); }
  if (!value || !Array.isArray(value.nodes)) fail("state_unreadable", "节点数据文件格式无效，已拒绝覆盖。", 500);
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

async function addNode(req, res) {
  const body = readBody(req);
  const name = safeText(body.name, 64) || "远程节点";
  const url = normalizeUrl(body.url);
  const token = String(body.token == null ? "" : body.token).trim().replace(/^['"]+|['"]+$/g, "").trim();
  if (!url) fail("invalid_url", "Agent 地址无效，请填写 http(s)://IP或域名:端口。", 422);
  if (!token || token.length > 512 || /[\u0000-\u001f\u007f\s]/.test(token)) fail("invalid_token", "Agent Token 无效。", 422);
  const state = readState();
  if (state.nodes.length >= MAX_NODES) fail("too_many_nodes", "节点数量已达上限。", 409);
  const node = { id: "n_" + crypto.randomBytes(4).toString("hex"), name, url, token: secrets.encryptSecret(token, key()), createdAt: new Date().toISOString() };
  state.nodes.push(node);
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
}

function unload() { probeCache.clear(); masterKey = null; }

module.exports = { load, unload };

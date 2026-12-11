"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const Module = require("node:module");

function response() {
  return { headers: {}, statusCode: 200, body: "", setHeader(name, value) { this.headers[name.toLowerCase()] = value; }, end(value) { this.body = value == null ? "" : String(value); } };
}

async function withPlugin(fn) {
  const storage = fs.mkdtempSync(path.join(os.tmpdir(), "waf-plugin-"));
  const originalLoad = Module._load;
  const routes = new Map();
  const mockServer = { route(method, url, handler) { routes.set(method + " " + url, handler); } };
  Module._load = function (request, parent, isMain) { return request === "server" ? mockServer : originalLoad.call(this, request, parent, isMain); };
  global.__storageDir__ = storage;
  const originalFetch = global.fetch;
  const agent = { calls: [], reply: () => ({ status: 200, body: { ok: true } }) };
  global.fetch = async (url, init) => {
    const call = { url: String(url), method: init.method, headers: init.headers, body: init.body ? JSON.parse(init.body) : undefined, redirect: init.redirect };
    agent.calls.push(call);
    const answer = agent.reply(call);
    if (answer.throw) throw answer.throw;
    return { status: answer.status, async text() { return typeof answer.body === "string" ? answer.body : JSON.stringify(answer.body); } };
  };
  const target = require.resolve("../waf/index");
  delete require.cache[target];
  let plugin;
  try {
    plugin = require(target);
    plugin.load();
    const admin = { context: { principal: { roles: ["admin"], username: "tester" } }, headers: { host: "monitor.example" } };
    const headers = { host: "monitor.example", origin: "https://monitor.example", "content-type": "application/json" };
    const call = async (method, suffix, { query, body, as = admin, hdrs = headers } = {}) => {
      const res = response();
      await routes.get(method + " /api/waf" + suffix)({ ...as, headers: as.headers && as === admin ? hdrs : (as.headers || hdrs), query: query || {}, body: body === undefined ? undefined : JSON.stringify(body) }, res);
      return { status: res.statusCode, json: res.body ? JSON.parse(res.body) : null, raw: res.body, headers: res.headers };
    };
    const addNode = async (extra) => (await call("POST", "/admin/nodes", { body: { name: "hk", url: "http://203.0.113.10:10087", token: "secret-token-1", ...extra } }));
    await fn({ call, addNode, agent, storage, routes, admin, headers });
  } finally {
    if (plugin) plugin.unload();
    Module._load = originalLoad;
    global.fetch = originalFetch;
    delete global.__storageDir__;
    fs.rmSync(storage, { recursive: true, force: true });
    delete require.cache[target];
  }
}

test("only Komari administrators reach any route, and writes need a same-origin request", async () => {
  await withPlugin(async ({ call, routes }) => {
    for (const [method, suffix] of [["GET", "/admin/nodes"], ["POST", "/admin/nodes"], ["POST", "/admin/nodes/delete"], ["GET", "/admin/agent"], ["POST", "/admin/agent"]]) {
      assert.ok(routes.has(method + " /api/waf" + suffix), method + suffix);
      const anon = await call(method, suffix, { as: { context: {} }, body: method === "POST" ? {} : undefined });
      assert.equal(anon.status, 401, "anonymous " + method + suffix);
      const user = await call(method, suffix, { as: { context: { principal: { roles: ["user"] } }, headers: {} }, body: method === "POST" ? {} : undefined });
      assert.equal(user.status, 403, "non-admin " + method + suffix);
    }
    const crossSite = await call("POST", "/admin/nodes", { body: { name: "x", url: "http://203.0.113.10:10087", token: "t" }, hdrs: { host: "monitor.example", origin: "https://evil.example", "content-type": "application/json" } });
    assert.equal(crossSite.status, 403);
    assert.equal(crossSite.json.code, "csrf_origin");
    const noOrigin = await call("POST", "/admin/nodes", { body: { name: "x", url: "http://203.0.113.10:10087", token: "t" }, hdrs: { host: "monitor.example", "content-type": "application/json" } });
    assert.equal(noOrigin.status, 403);
  });
});

test("agent tokens are stored encrypted and never returned", async () => {
  await withPlugin(async ({ call, addNode, storage }) => {
    const added = await addNode();
    assert.equal(added.status, 201, added.raw);
    assert.equal(added.raw.includes("secret-token-1"), false);
    assert.equal(added.json.node.status, "online");
    const listed = await call("GET", "/admin/nodes");
    assert.equal(listed.raw.includes("secret-token-1"), false);
    assert.equal(listed.json.nodes.length, 1);
    const file = fs.readFileSync(path.join(storage, "waf", "nodes.json"), "utf8");
    assert.equal(file.includes("secret-token-1"), false, "token must not be on disk in clear text");
    assert.match(file, /A256GCM/);
    assert.equal(fs.statSync(path.join(storage, "waf", "nodes.json")).mode & 0o077, 0, "state file is private");
    assert.equal(fs.statSync(path.join(storage, "waf", "master.key")).mode & 0o077, 0, "master key is private");
  });
});

test("node input is validated", async () => {
  await withPlugin(async ({ addNode }) => {
    for (const url of ["", "ftp://203.0.113.10", "http://user:pw@203.0.113.10", "203.0.113.10:10087", "http://a b", "javascript:alert(1)"]) {
      const res = await addNode({ url });
      assert.equal(res.status, 422, JSON.stringify(url) + res.raw);
      assert.equal(res.json.code, "invalid_url");
    }
    assert.equal((await addNode({ token: "" })).json.code, "invalid_token");
    assert.equal((await addNode({ token: "has space" })).json.code, "invalid_token");
    const quoted = await addNode({ token: '"quoted-token"' });
    assert.equal(quoted.status, 201, "surrounding quotes are stripped like cf-monitor does");
  });
});

test("probe reports online, bad token, and offline, and sends the bearer token", async () => {
  await withPlugin(async ({ call, addNode, agent }) => {
    await addNode();
    assert.equal(agent.calls[0].url, "http://203.0.113.10:10087/agent/health");
    assert.equal(agent.calls[0].headers.authorization, "Bearer secret-token-1");
    assert.equal(agent.calls[0].redirect, "manual");
    agent.reply = () => ({ status: 401, body: { error: true, message: "Agent Token 无效" } });
    assert.equal((await call("GET", "/admin/nodes", { query: { probe: "1" } })).json.nodes[0].status, "auth");
    agent.reply = () => ({ throw: new Error("connect ECONNREFUSED") });
    const offline = (await call("GET", "/admin/nodes", { query: { probe: "1" } })).json.nodes[0];
    assert.equal(offline.status, "offline");
    assert.match(offline.message, /ECONNREFUSED/);
    const abort = new Error("aborted"); abort.name = "AbortError";
    agent.reply = () => ({ throw: abort });
    assert.equal((await call("GET", "/admin/nodes", { query: { probe: "1" } })).json.nodes[0].message, "连接超时");
    const cached = (await call("GET", "/admin/nodes")).json.nodes[0];
    assert.equal(cached.status, "offline", "a plain list does not re-probe");
  });
});

test("forwarding maps to the same /agent/api paths cf-monitor uses and keeps the query", async () => {
  await withPlugin(async ({ call, addNode, agent }) => {
    const id = (await addNode()).json.node.id;
    agent.calls.length = 0;
    agent.reply = () => ({ status: 200, body: { total: 3, data: [] } });
    const logs = await call("GET", "/admin/agent", { query: { node: id, action: "logs", page: "2", limit: "20", search: "1.2.3.4 a&b" } });
    assert.equal(logs.status, 200);
    assert.deepEqual(logs.json, { total: 3, data: [] });
    assert.equal(agent.calls[0].url, "http://203.0.113.10:10087/agent/api/logs?page=2&limit=20&search=1.2.3.4%20a%26b");
    assert.equal(agent.calls[0].headers.authorization, "Bearer secret-token-1");
    const ban = await call("POST", "/admin/agent", { body: { node: id, action: "blacklist_add", body: { ip: "9.9.9.9", type: "black" } } });
    assert.equal(ban.status, 200);
    assert.equal(agent.calls[1].method, "POST");
    assert.equal(agent.calls[1].url, "http://203.0.113.10:10087/agent/api/blacklist_add");
    assert.deepEqual(agent.calls[1].body, { ip: "9.9.9.9", type: "black" });
    const jail = await call("GET", "/admin/agent", { query: { node: id, action: "autoban_jails/waf-panel-autoban/status" } });
    assert.equal(jail.status, 200);
    assert.equal(agent.calls[2].url, "http://203.0.113.10:10087/agent/api/autoban_jails/waf-panel-autoban/status");
  });
});

test("every action the original console page used is allowed, and nothing else is", async () => {
  const { GET_ACTIONS, POST_ACTIONS } = require("../waf/actions");
  const page = fs.readFileSync(path.join(__dirname, "../pages/admin.html"), "utf8");
  const used = new Set([...page.matchAll(/api\(\s*['"`]([a-z_0-9]+)['"`]\s*(,\s*\{([^}]*)\})?/g)].map((m) => [m[1], /method:'POST'/.test(m[3] || "")]).map(([n, post]) => n + ":" + (post ? "POST" : "GET")));
  for (const entry of used) {
    const [name, method] = entry.split(":");
    if (name === "nodes") continue;
    assert.ok((method === "POST" ? POST_ACTIONS : GET_ACTIONS).has(name), "page calls " + entry + " but the plugin does not allow it");
  }
  for (const blocked of ["password", "nodes", "nodes/select", "nodes/delete", "agent_health", "../etc/passwd", "login", ""]) {
    assert.equal(GET_ACTIONS.has(blocked) || POST_ACTIONS.has(blocked), false, blocked);
  }
});

test("unsupported or hostile requests are rejected before any network call", async () => {
  await withPlugin(async ({ call, addNode, agent }) => {
    const id = (await addNode()).json.node.id;
    agent.calls.length = 0;
    const cases = [
      ["GET", { node: id, action: "../../etc/passwd" }],
      ["GET", { node: id, action: "password" }],
      ["GET", { node: id, action: "autoban_jails/../x/status" }],
      ["GET", { node: id, action: "autoban_jails/a b/status" }],
      ["GET", { node: id, action: "unblock" }],
      ["GET", { node: id, action: "logs", "bad name": "1" }],
      ["GET", { node: id, action: "logs", search: "x".repeat(5000) }],
      ["GET", { node: "missing", action: "logs" }],
    ];
    for (const [method, query] of cases) {
      const res = await call(method, "/admin/agent", { query });
      assert.ok(res.status === 400 || res.status === 404, JSON.stringify(query) + " -> " + res.status);
    }
    const post = await call("POST", "/admin/agent", { body: { node: id, action: "logs", body: {} } });
    assert.equal(post.status, 400, "GET-only action cannot be POSTed");
    const badBody = await call("POST", "/admin/agent", { body: { node: id, action: "unblock", body: [1] } });
    assert.equal(badBody.status, 400);
    assert.equal(agent.calls.length, 0, "nothing reached the agent");
  });
});

test("agent auth failures, redirects and outages map to clear errors and update the node status", async () => {
  await withPlugin(async ({ call, addNode, agent }) => {
    const id = (await addNode()).json.node.id;
    agent.reply = () => ({ status: 401, body: { error: true, message: "Agent Token 无效" } });
    const auth = await call("GET", "/admin/agent", { query: { node: id, action: "dashboard" } });
    assert.equal(auth.status, 502);
    assert.equal(auth.json.code, "agent_auth");
    assert.equal((await call("GET", "/admin/nodes")).json.nodes[0].status, "auth");
    agent.reply = () => ({ status: 302, body: "" });
    const redirect = await call("GET", "/admin/agent", { query: { node: id, action: "dashboard" } });
    assert.equal(redirect.json.code, "agent_redirect");
    agent.reply = () => ({ throw: new Error("socket hang up") });
    const down = await call("GET", "/admin/agent", { query: { node: id, action: "dashboard" } });
    assert.equal(down.status, 502);
    assert.equal(down.json.code, "agent_unreachable");
    assert.equal((await call("GET", "/admin/nodes")).json.nodes[0].status, "offline");
    agent.reply = () => ({ status: 200, body: "<html>not json</html>" });
    const html = await call("GET", "/admin/agent", { query: { node: id, action: "dashboard" } });
    assert.equal(html.json.error, true);
    agent.reply = () => ({ status: 500, body: { error: true, message: "boom" } });
    const err = await call("POST", "/admin/agent", { body: { node: id, action: "reload", body: {} } });
    assert.equal(err.status, 500);
    assert.equal(err.json.message, "boom", "agent errors pass through unchanged");
  });
});

test("deleting a node forgets it, and a damaged state file is never overwritten", async () => {
  await withPlugin(async ({ call, addNode, storage }) => {
    const id = (await addNode()).json.node.id;
    assert.equal((await call("POST", "/admin/nodes/delete", { body: { id: "nope" } })).status, 404);
    assert.equal((await call("POST", "/admin/nodes/delete", { body: { id } })).status, 200);
    assert.equal((await call("GET", "/admin/nodes")).json.nodes.length, 0);
    await addNode();
    const file = path.join(storage, "waf", "nodes.json");
    fs.writeFileSync(file, "{not json");
    const broken = await call("GET", "/admin/nodes");
    assert.equal(broken.status, 500);
    assert.equal(broken.json.code, "state_unreadable");
    const add = await addNode();
    assert.equal(add.status, 500);
    assert.equal(fs.readFileSync(file, "utf8"), "{not json", "the damaged file is left for the operator");
  });
});

test("the page talks only to the plugin API and has no leftover console-only pieces", () => {
  const page = fs.readFileSync(path.join(__dirname, "../pages/admin.html"), "utf8");
  for (const gone of ["/login", "need_login", "submitPassword", "/static/", "'local'", "api/password"]) assert.equal(page.includes(gone), false, gone);
  assert.match(page, /\/api\/waf\/admin/);
  assert.match(page, /\.\/leaflet\.js/);
  assert.equal(/localhost|127\.0\.0\.1/.test(page), false);
  const manifest = JSON.parse(fs.readFileSync(path.join(__dirname, "../komari-plugin.json"), "utf8"));
  assert.equal(manifest.permissions.allowSystemRPC, false, "this plugin never needs Komari system RPC");
  assert.equal(manifest.pages[0].visibility, "admin");
});

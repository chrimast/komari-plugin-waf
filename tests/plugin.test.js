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
  const komari = { clients: [], execParams: null, execError: null, execReply: { task_id: "task-1" }, taskResult: null, taskError: null, crons: [] };
  const mockServer = {
    route(method, url, handler) { routes.set(method + " " + url, handler); },
    cron(expression, handler) { komari.crons.push({ expression, handler }); },
    async call(method, params) {
      if (method === "admin:listClients") return komari.clients;
      if (method === "common:getNodesLatestStatus") return Object.fromEntries(komari.clients.map((c) => [c.uuid, { online: c.online !== false }]));
      if (method === "admin:exec") { komari.execParams = params; if (komari.execError) throw komari.execError; return komari.execReply; }
      if (method === "admin:getSpecificTaskResult") { if (komari.taskError) throw komari.taskError; return komari.taskResult; }
      throw new Error("unexpected RPC " + method);
    },
  };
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
    await fn({ call, addNode, agent, storage, routes, admin, headers, komari, poll: async () => { for (const c of komari.crons) await c.handler(); await new Promise((r) => setTimeout(r, 30)); } });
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
  assert.equal(manifest.permissions.allowSystemRPC, true, "installing agents needs Komari machine list and remote exec");
  assert.equal(manifest.pages[0].visibility, "admin");
});

test("online update: check, download and verify, and every refusal path", async () => {
  const crypto = require("node:crypto");
  const current = require("../komari-plugin.json").version;
  const next = current.replace(/\d+$/, (n) => String(Number(n) + 1));
  const zip = Buffer.concat([Buffer.from([0x50, 0x4b, 0x03, 0x04]), Buffer.from("plugin-bytes")]);
  const sha = crypto.createHash("sha256").update(zip).digest("hex");
  const base = "https://github.com/chrimast/komari-plugin-waf/releases/download/v" + next + "/";
  const release = (over) => ({ tag_name: "v" + next, draft: false, prerelease: false, html_url: "https://github.com/chrimast/komari-plugin-waf/releases/tag/v" + next, published_at: "2026-12-12T00:00:00Z",
    assets: [{ name: "waf-panel.zip", state: "uploaded", size: zip.length }, { name: "waf-panel.zip.sha256", state: "uploaded", size: 80 }], ...over });
  await withPlugin(async ({ call, routes, admin, headers }) => {
    const answer = (status, body) => ({ status, ok: status >= 200 && status < 300, async json() { return body; }, async text() { return typeof body === "string" ? body : JSON.stringify(body); },
      async arrayBuffer() { return body.buffer.slice(body.byteOffset, body.byteOffset + body.byteLength); }, headers: { get: () => null } });
    const serve = (map) => { global.fetch = async (url) => { const hit = map[String(url)]; if (!hit) throw new Error("unexpected " + url); return hit(); }; };
    const API = "https://api.github.com/repos/chrimast/komari-plugin-waf/releases/latest";
    const get = async (suffix, query) => {
      const r = await call("GET", suffix, { query });
      return r;
    };
    serve({ [API]: () => answer(200, release()) });
    let r = await get("/admin/update/check");
    assert.equal(r.status, 200); assert.equal(r.json.updateAvailable, true); assert.equal(r.json.latestVersion, next); assert.equal(r.json.currentVersion, current);
    serve({ [API]: () => answer(200, release({ tag_name: "v" + current })) });
    assert.equal((await get("/admin/update/check")).json.updateAvailable, false);
    serve({ [API]: () => answer(404, {}) });
    r = await get("/admin/update/check");
    assert.equal(r.status, 200); assert.equal(r.json.noRelease, true);
    serve({ [API]: () => answer(500, {}) });
    assert.equal((await get("/admin/update/check")).json.code, "update_check_failed");
    serve({ [API]: () => answer(200, release({ tag_name: "latest" })) });
    assert.equal((await get("/admin/update/check")).json.code, "update_check_failed");
    // download path
    const files = { [API]: () => answer(200, release()), [base + "waf-panel.zip.sha256"]: () => answer(200, sha + "  waf-panel.zip\n"), [base + "waf-panel.zip"]: () => answer(200, zip) };
    for (const [version, code] of [["", "invalid_update_version"], ["1.0", "invalid_update_version"], [current, "invalid_update_version"], ["0.0.1", "invalid_update_version"], ["../x", "invalid_update_version"]]) {
      serve(files);
      assert.equal((await get("/admin/update-package", { version })).json.code, code, version);
    }
    serve({ ...files, [API]: () => answer(200, release({ tag_name: "v99.0.0" })) });
    assert.equal((await get("/admin/update-package", { version: next })).json.code, "update_version_changed");
    serve({ ...files, [API]: () => answer(200, release({ prerelease: true })) });
    assert.equal((await get("/admin/update-package", { version: next })).json.code, "update_version_changed");
    serve({ ...files, [API]: () => answer(200, release({ assets: [] })) });
    assert.equal((await get("/admin/update-package", { version: next })).json.code, "update_package_invalid");
    serve({ ...files, [API]: () => answer(200, release({ assets: [{ name: "waf-panel.zip", state: "uploaded", size: 99 * 1024 * 1024 }, { name: "waf-panel.zip.sha256", state: "uploaded", size: 80 }] })) });
    assert.equal((await get("/admin/update-package", { version: next })).json.code, "update_package_invalid");
    serve({ ...files, [base + "waf-panel.zip.sha256"]: () => answer(200, "not a checksum") });
    assert.equal((await get("/admin/update-package", { version: next })).json.code, "update_checksum_invalid");
    serve({ ...files, [base + "waf-panel.zip.sha256"]: () => answer(200, "0".repeat(64) + "  waf-panel.zip\n") });
    assert.equal((await get("/admin/update-package", { version: next })).json.code, "update_checksum_mismatch");
    serve({ ...files, [base + "waf-panel.zip"]: () => answer(200, Buffer.from("not a zip at all!")) });
    assert.equal((await get("/admin/update-package", { version: next })).json.code, "update_package_invalid");
    serve({ ...files, [base + "waf-panel.zip"]: () => { throw new Error("network down"); } });
    assert.equal((await get("/admin/update-package", { version: next })).json.code, "update_download_failed");
    // happy path streams exactly the verified bytes
    serve(files);
    const sent = { statusCode: 0, chunks: [], headers: {}, ended: false, setHeader(k, v) { this.headers[k.toLowerCase()] = v; }, write(c) { this.chunks.push(Buffer.from(c)); }, end() { this.ended = true; } };
    await routes.get("GET /api/waf/admin/update-package")({ ...admin, headers, query: { version: next } }, sent);
    assert.equal(sent.statusCode, 200);
    assert.equal(sent.headers["content-type"], "application/zip");
    assert.ok(sent.ended);
    assert.deepEqual(Buffer.concat(sent.chunks), zip);
  });
});

test("update routes are admin-only", async () => {
  await withPlugin(async ({ call, routes }) => {
    for (const suffix of ["/admin/update/check", "/admin/update-package"]) {
      assert.ok(routes.has("GET /api/waf" + suffix));
      assert.equal((await call("GET", suffix, { as: { context: {} } })).status, 401);
      assert.equal((await call("GET", suffix, { as: { context: { principal: { roles: ["user"] } }, headers: {} } })).status, 403);
    }
  });
});

const MACHINE = "123e4567-e89b-42d3-a456-426614174000";
const withMachine = (fn) => withPlugin(async (ctx) => {
  ctx.komari.clients = [{ uuid: MACHINE, name: "hk-1", ipv4: "203.0.113.20", ipv6: "", os: "linux" }, { uuid: "223e4567-e89b-42d3-a456-426614174000", name: "off", ipv4: "203.0.113.21", online: false }];
  await fn(ctx);
});

test("install: lists Komari machines with their online state", async () => {
  await withMachine(async ({ call }) => {
    const r = await call("GET", "/admin/machines");
    assert.equal(r.status, 200);
    assert.deepEqual(r.json.machines.map((m) => [m.name, m.online, m.ipv4]), [["hk-1", true, "203.0.113.20"], ["off", false, "203.0.113.21"]]);
    assert.equal((await call("GET", "/admin/machines", { as: { context: {} } })).status, 401);
  });
});

test("install: dispatches the official agent installer with a fresh token and keeps the token out of every API reply", async () => {
  await withMachine(async ({ call, komari, storage }) => {
    const r = await call("POST", "/admin/install", { body: { machineUuid: MACHINE, port: 10090 } });
    assert.equal(r.status, 202, r.raw);
    assert.equal(r.json.job.state, "dispatched");
    assert.equal(r.json.job.url, "http://203.0.113.20:10090");
    const command = komari.execParams.command;
    assert.deepEqual(komari.execParams.clients, [MACHINE]);
    const token = /--agent-token ([0-9a-f]{64}) /.exec(command);
    assert.ok(token, command);
    assert.match(command, /curl -fsSL https:\/\/raw\.githubusercontent\.com\/chrimast\/waf-panel\/main\/install\.sh \| bash -s -- --role agent --port 10090 --agent-token [0-9a-f]{64} -y/);
    assert.match(command, /^bash -o pipefail -c "/);
    for (const reply of [r.raw, (await call("GET", "/admin/jobs")).raw, (await call("GET", "/admin/nodes")).raw]) assert.equal(reply.includes(token[1]), false, "token must not be returned");
    assert.equal(fs.readFileSync(path.join(storage, "waf", "nodes.json"), "utf8").includes(token[1]), false, "token must not be on disk in clear text");
  });
});

test("install: refuses bad input before any remote command", async () => {
  await withMachine(async ({ call, komari }) => {
    const cases = [
      [{ machineUuid: "nope" }, 400, "invalid_machine"],
      [{ machineUuid: MACHINE, port: 80 }, 400, "invalid_port"],
      [{ machineUuid: MACHINE, port: 70000 }, 400, "invalid_port"],
      [{ machineUuid: MACHINE, port: "abc" }, 400, "invalid_port"],
      [{ machineUuid: MACHINE, host: "bad host!" }, 400, "invalid_host"],
      [{ machineUuid: MACHINE, host: "a;rm -rf /" }, 400, "invalid_host"],
      [{ machineUuid: MACHINE, twoFactorCode: "12ab" }, 400, "invalid_2fa"],
      [{ machineUuid: "323e4567-e89b-42d3-a456-426614174000" }, 404, "machine_not_found"],
      [{ machineUuid: "223e4567-e89b-42d3-a456-426614174000" }, 409, "machine_offline"],
    ];
    for (const [body, status, code] of cases) {
      const r = await call("POST", "/admin/install", { body });
      assert.equal(r.status, status, JSON.stringify(body) + r.raw);
      assert.equal(r.json.code, code, JSON.stringify(body));
    }
    assert.equal(komari.execParams, null, "nothing was sent to a machine");
    const cross = await call("POST", "/admin/install", { body: { machineUuid: MACHINE }, hdrs: { host: "monitor.example", origin: "https://evil.example", "content-type": "application/json" } });
    assert.equal(cross.status, 403);
    assert.equal((await call("POST", "/admin/install", { body: { machineUuid: MACHINE }, as: { context: {} } })).status, 401);
  });
});

test("install: uses the address override, IPv6 brackets, 2FA code, and blocks a second job on the same machine", async () => {
  await withMachine(async ({ call, komari }) => {
    let r = await call("POST", "/admin/install", { body: { machineUuid: MACHINE, host: "waf.example.com", twoFactorCode: "123456" } });
    assert.equal(r.status, 202);
    assert.equal(r.json.job.url, "http://waf.example.com:10087");
    assert.equal(komari.execParams["2fa_code"], "123456");
    const again = await call("POST", "/admin/install", { body: { machineUuid: MACHINE } });
    assert.equal(again.status, 409);
    assert.equal(again.json.code, "job_active");
  });
  await withMachine(async ({ call, komari }) => {
    komari.clients[0] = { uuid: MACHINE, name: "v6", ipv4: "", ipv6: "2001:db8::5" };
    const r = await call("POST", "/admin/install", { body: { machineUuid: MACHINE } });
    assert.equal(r.json.job.url, "http://[2001:db8::5]:10087");
  });
  await withMachine(async ({ call, komari }) => {
    komari.clients[0] = { uuid: MACHINE, name: "none", ipv4: "", ipv6: "" };
    const r = await call("POST", "/admin/install", { body: { machineUuid: MACHINE } });
    assert.equal(r.json.code, "no_address");
  });
});

test("install: Komari refusals and missing task ids become clear job states", async () => {
  for (const [code, expected, text] of [["-32040", "failed", /重新认证/], ["-32041", "failed", /权限不足/], ["-32000", "needs_reconcile", /未确认/]]) {
    await withMachine(async ({ call, komari }) => {
      komari.execError = Object.assign(new Error("x"), { code });
      const r = await call("POST", "/admin/install", { body: { machineUuid: MACHINE } });
      assert.equal(r.json.job.state, expected, code);
      assert.match(r.json.job.message, text);
      komari.execError = null;
      if (expected === "failed") assert.equal((await call("POST", "/admin/install", { body: { machineUuid: MACHINE } })).status, 202, "a failed job does not block a retry");
    });
  }
  await withMachine(async ({ call, komari }) => {
    komari.execReply = {};
    const r = await call("POST", "/admin/install", { body: { machineUuid: MACHINE } });
    assert.equal(r.json.job.state, "needs_reconcile");
    assert.match(r.json.job.message, /任务编号/);
  });
});

test("install: a successful task adds the node with the generated token and probes it", async () => {
  await withMachine(async ({ call, komari, agent, poll }) => {
    const sent = await call("POST", "/admin/install", { body: { machineUuid: MACHINE, port: 10091 } });
    const token = /--agent-token ([0-9a-f]{64}) /.exec(komari.execParams.command)[1];
    komari.taskResult = null;
    await poll();
    assert.equal((await call("GET", "/admin/jobs")).json.jobs[0].state, "running", "no exit code yet: still waiting, now marked running");
    komari.taskResult = { output: "installing...", exit_code: undefined };
    await poll();
    assert.equal((await call("GET", "/admin/jobs")).json.jobs[0].state, "running");
    komari.taskResult = [{ stdout: "[waf-panel] 安装完成", exit_code: 0 }];
    agent.calls.length = 0;
    await poll();
    const job = (await call("GET", "/admin/jobs")).json.jobs[0];
    assert.equal(job.state, "succeeded", job.message);
    const nodes = (await call("GET", "/admin/nodes")).json.nodes;
    assert.equal(nodes.length, 1);
    assert.equal(nodes[0].url, "http://203.0.113.20:10091");
    assert.equal(nodes[0].name, "hk-1");
    const probe = agent.calls.find((c) => c.url === "http://203.0.113.20:10091/agent/health");
    assert.ok(probe, "the new node is probed");
    assert.equal(probe.headers.authorization, "Bearer " + token, "the stored token is the one that was sent to the machine");
    await poll();
    assert.equal((await call("GET", "/admin/nodes")).json.nodes.length, 1, "polling again does not add it twice");
    assert.equal(sent.status, 202);
  });
});

test("install: reinstalling the same address updates the node instead of duplicating it", async () => {
  await withMachine(async ({ call, komari, agent, poll }) => {
    await call("POST", "/admin/nodes", { body: { name: "old", url: "http://203.0.113.20:10087", token: "old-token" } });
    await call("POST", "/admin/install", { body: { machineUuid: MACHINE } });
    const token = /--agent-token ([0-9a-f]{64}) /.exec(komari.execParams.command)[1];
    komari.taskResult = { exit_code: 0 };
    agent.calls.length = 0;
    await poll();
    const nodes = (await call("GET", "/admin/nodes")).json.nodes;
    assert.equal(nodes.length, 1);
    assert.equal(nodes[0].name, "hk-1");
    assert.equal(agent.calls.find((c) => c.url.endsWith("/agent/health")).headers.authorization, "Bearer " + token);
  });
});

test("install: a failed task reports the tail of the output without leaking the token", async () => {
  await withMachine(async ({ call, komari, poll }) => {
    await call("POST", "/admin/install", { body: { machineUuid: MACHINE } });
    const token = /--agent-token ([0-9a-f]{64}) /.exec(komari.execParams.command)[1];
    komari.taskResult = { output: "line1\n[waf-panel] 错误: 未检测到 1Panel，请先安装官方 1Panel\nran with --agent-token " + token + "\n", exit_code: 1 };
    await poll();
    const job = (await call("GET", "/admin/jobs")).json.jobs[0];
    assert.equal(job.state, "failed");
    assert.match(job.message, /退出码 1/);
    assert.match(job.message, /未检测到 1Panel/);
    assert.equal(job.message.includes(token), false);
    assert.equal((await call("GET", "/admin/nodes")).json.nodes.length, 0, "a failed install adds no node");
    assert.equal((await call("POST", "/admin/install", { body: { machineUuid: MACHINE } })).status, 202, "retry is allowed");
  });
});

test("install: polling errors, permission refusals and the 30 minute timeout are handled", async () => {
  await withMachine(async ({ call, komari, poll, storage }) => {
    await call("POST", "/admin/install", { body: { machineUuid: MACHINE } });
    komari.taskError = Object.assign(new Error("x"), { code: "-32000" });
    await poll();
    assert.equal((await call("GET", "/admin/jobs")).json.jobs[0].state, "dispatched", "a transient poll error keeps waiting");
    komari.taskError = Object.assign(new Error("x"), { code: "-32041" });
    await poll();
    assert.equal((await call("GET", "/admin/jobs")).json.jobs[0].state, "needs_reconcile");
  });
  await withMachine(async ({ call, komari, poll, storage }) => {
    await call("POST", "/admin/install", { body: { machineUuid: MACHINE } });
    const file = path.join(storage, "waf", "nodes.json");
    const state = JSON.parse(fs.readFileSync(file, "utf8"));
    state.jobs[0].createdAt = new Date(Date.now() - 31 * 60 * 1000).toISOString();
    fs.writeFileSync(file, JSON.stringify(state));
    await poll();
    assert.equal((await call("GET", "/admin/jobs")).json.jobs[0].state, "timed_out");
  });
});

test("install: the stored job keeps the token encrypted and drops it once the job ends", async () => {
  await withMachine(async ({ call, komari, poll, storage }) => {
    await call("POST", "/admin/install", { body: { machineUuid: MACHINE } });
    const token = /--agent-token ([0-9a-f]{64}) /.exec(komari.execParams.command)[1];
    const file = path.join(storage, "waf", "nodes.json");
    let raw = fs.readFileSync(file, "utf8");
    assert.equal(raw.includes(token), false);
    assert.match(raw, /tokenBox/);
    komari.taskResult = { exit_code: 0 };
    await poll();
    raw = fs.readFileSync(file, "utf8");
    assert.equal(raw.includes("tokenBox") && /"jobs":\[\{[^}]*tokenBox/.test(raw), false, "no job keeps a token box after it ends");
  });
});

test("install: the manifest asks for Komari RPC and the page offers the install form", () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(__dirname, "../komari-plugin.json"), "utf8"));
  assert.equal(manifest.permissions.allowSystemRPC, true);
  const page = fs.readFileSync(path.join(__dirname, "../pages/admin.html"), "utf8");
  assert.match(page, /id="installMachine"/);
  assert.match(page, /\/install'/);
});

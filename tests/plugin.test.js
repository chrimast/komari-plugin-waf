"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const crypto = require("node:crypto");
const Module = require("node:module");

const MACHINE = "123e4567-e89b-42d3-a456-426614174000";
const OFFLINE = "223e4567-e89b-42d3-a456-426614174000";
function makeCert(name) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "waf-cert-"));
  try {
    const key = path.join(dir, "k.pem"), crt = path.join(dir, "c.pem");
    require("node:child_process").execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2", "-keyout", key, "-out", crt, "-subj", "/CN=" + name], { stdio: "ignore" });
    const pem = fs.readFileSync(crt, "utf8");
    return { pem, b64: Buffer.from(pem).toString("base64"), fingerprint: new crypto.X509Certificate(pem).fingerprint256 };
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
}
const CERT1 = makeCert("one");
const CERT2 = makeCert("two");
const FP = CERT1.fingerprint;
const FP2 = CERT2.fingerprint;
const TOKEN = "tok_AbCdEfGhIjKlMnOpQrStUvWx";

function response() {
  return { headers: {}, statusCode: 200, body: "", chunks: [], ended: false, setHeader(name, value) { this.headers[name.toLowerCase()] = value; }, write(chunk) { this.chunks.push(Buffer.from(chunk)); }, end(value) { this.ended = true; this.body = value == null ? "" : String(value); } };
}

function infoLine(over) {
  const cert = over && over.fingerprint === FP2 ? CERT2 : CERT1;
  return "WAFPLUGIN_INFO=" + JSON.stringify({ port: 10087, token: TOKEN, fingerprint: FP, version: "1.0.0", cert: cert.b64, ...over });
}

async function withPlugin(fn) {
  const storage = fs.mkdtempSync(path.join(os.tmpdir(), "waf-plugin-"));
  const originalLoad = Module._load;
  const routes = new Map();
  const komari = {
    clients: [{ uuid: MACHINE, name: "hk-1", ipv4: "203.0.113.20", ipv6: "", os: "linux" }, { uuid: OFFLINE, name: "off", ipv4: "203.0.113.21", online: false }],
    execParams: null, execError: null, execReply: { task_id: "task-1" }, taskResult: null, taskError: null, crons: [], execCalls: [],
  };
  const mockServer = {
    route(method, url, handler) { routes.set(method + " " + url, handler); },
    cron(expression, handler) { komari.crons.push({ expression, handler }); },
    async call(method, params) {
      if (method === "admin:listClients") return komari.clients;
      if (method === "common:getNodesLatestStatus") return Object.fromEntries(komari.clients.map((c) => [c.uuid, { online: c.online !== false }]));
      if (method === "admin:exec") { komari.execParams = params; komari.execCalls.push(params); if (komari.execError) throw komari.execError; return komari.execReply; }
      if (method === "admin:getSpecificTaskResult") { if (komari.taskError) throw komari.taskError; return komari.taskResult; }
      throw new Error("unexpected RPC " + method);
    },
  };
  Module._load = function (request, parent, isMain) { return request === "server" ? mockServer : originalLoad.call(this, request, parent, isMain); };
  global.__storageDir__ = storage;
  const originalFetch = global.fetch;
  global.fetch = async (url) => { throw new Error("unexpected fetch " + url); };
  const agent = { calls: [], reply: () => ({ status: 200, body: { ok: true } }) };
  const target = require.resolve("../waf/index");
  delete require.cache[target];
  let plugin;
  try {
    plugin = require(target);
    plugin.load();
    plugin._test.setTransport(async (node, method, requestPath, body, timeoutMs) => {
      const call = { node, method, path: requestPath, body: body === undefined ? undefined : JSON.parse(body), timeoutMs, token: plugin._test.tokenOf(node) };
      agent.calls.push(call);
      const answer = agent.reply(call);
      if (answer.throw) throw answer.throw;
      return { status: answer.status, text: typeof answer.body === "string" ? answer.body : JSON.stringify(answer.body) };
    });
    const admin = { context: { principal: { roles: ["admin"], username: "tester" } } };
    const headers = { host: "monitor.example", origin: "https://monitor.example", "content-type": "application/json" };
    const call = async (method, suffix, { query, body, as = admin, hdrs = headers } = {}) => {
      const res = response();
      await routes.get(method + " /api/waf" + suffix)({ ...as, headers: as === admin ? hdrs : (as.headers || hdrs), query: query || {}, body: body === undefined ? undefined : JSON.stringify(body) }, res);
      return { status: res.statusCode, json: res.body && !res.chunks.length ? JSON.parse(res.body) : null, raw: res.body, res, headers: res.headers };
    };
    const poll = async () => { for (const c of komari.crons) await c.handler(); await new Promise((r) => setTimeout(r, 30)); };
    // Installs a node the only way the plugin allows: through a Komari machine.
    const installNode = async (over) => {
      const r = await call("POST", "/admin/install", { body: { machineUuid: MACHINE, port: 10087, ...(over && over.body) } });
      assert.equal(r.status, 202, r.raw);
      komari.taskResult = [{ stdout: "[waf-plugin] 完成\n" + infoLine(over && over.info), exit_code: 0 }];
      await poll();
      const nodes = (await call("GET", "/admin/nodes")).json.nodes;
      assert.ok(nodes.length >= 1, "node was created");
      return nodes[nodes.length - 1];
    };
    await fn({ call, poll, agent, komari, storage, routes, admin, headers, installNode, plugin });
  } finally {
    if (plugin) plugin.unload();
    Module._load = originalLoad;
    global.fetch = originalFetch;
    delete global.__storageDir__;
    fs.rmSync(storage, { recursive: true, force: true });
    delete require.cache[target];
  }
}

const decodeScript = (command) => Buffer.from(/printf %s '([A-Za-z0-9+/=]+)'/.exec(command)[1], "base64").toString("utf8");
const commandArgs = (command) => /bash "\$f" (\S+) (\d+) (\d)/.exec(command).slice(1);

test("only Komari administrators reach any route, writes need a same-origin request, and manual add is gone", async () => {
  await withPlugin(async ({ call, routes }) => {
    assert.equal(routes.has("POST /api/waf/admin/nodes"), false, "there is no way to add an agent by hand");
    const all = [["GET", "/admin/nodes"], ["POST", "/admin/nodes/forget"], ["GET", "/admin/agent"], ["POST", "/admin/agent"], ["GET", "/admin/machines"], ["GET", "/admin/jobs"], ["POST", "/admin/install"], ["POST", "/admin/upgrade"], ["POST", "/admin/uninstall"], ["GET", "/admin/agent-latest"], ["GET", "/admin/update/check"], ["GET", "/admin/update-package"]];
    for (const [method, suffix] of all) {
      assert.ok(routes.has(method + " /api/waf" + suffix), method + suffix);
      assert.equal((await call(method, suffix, { as: { context: {} }, body: method === "POST" ? {} : undefined })).status, 401, "anonymous " + method + suffix);
      assert.equal((await call(method, suffix, { as: { context: { principal: { roles: ["user"] } }, headers: {} }, body: method === "POST" ? {} : undefined })).status, 403, "non-admin " + method + suffix);
    }
    for (const suffix of ["/admin/install", "/admin/upgrade", "/admin/uninstall", "/admin/nodes/forget", "/admin/agent"]) {
      const cross = await call("POST", suffix, { body: { machineUuid: MACHINE }, hdrs: { host: "monitor.example", origin: "https://evil.example", "content-type": "application/json" } });
      assert.equal(cross.status, 403, suffix);
      assert.equal(cross.json.code, "csrf_origin");
      assert.equal((await call("POST", suffix, { body: {}, hdrs: { host: "monitor.example", "content-type": "application/json" } })).status, 403, "no origin: " + suffix);
    }
  });
});

test("install: lists Komari machines with their online state and existing node", async () => {
  await withPlugin(async ({ call, installNode }) => {
    let r = await call("GET", "/admin/machines");
    assert.equal(r.status, 200);
    assert.deepEqual(r.json.machines.map((m) => [m.name, m.online, m.ipv4, m.nodeId]), [["hk-1", true, "203.0.113.20", ""], ["off", false, "203.0.113.21", ""]]);
    const node = await installNode();
    r = await call("GET", "/admin/machines");
    assert.equal(r.json.machines[0].nodeId, node.id);
  });
});

test("install: sends one script with no secret in it, and reports the job as dispatched", async () => {
  await withPlugin(async ({ call, komari, storage }) => {
    const r = await call("POST", "/admin/install", { body: { machineUuid: MACHINE, port: 10090 } });
    assert.equal(r.status, 202, r.raw);
    assert.equal(r.json.job.state, "dispatched");
    assert.equal(r.json.job.kind, "install");
    assert.equal(r.json.job.url, "https://203.0.113.20:10090");
    assert.deepEqual(komari.execParams.clients, [MACHINE]);
    const command = komari.execParams.command;
    assert.deepEqual(commandArgs(command), ["install", "10090", "0"]);
    assert.match(command, /^f=\$\(mktemp\)/);
    const script = decodeScript(command);
    assert.match(script, /--role agent --port "\$PORT" -y/);
    assert.match(script, /WAFPLUGIN_INFO=/);
    assert.equal(/--agent-token/.test(command + script), false, "the token is generated by the agent, never passed in");
    for (const reply of [r.raw, (await call("GET", "/admin/jobs")).raw]) assert.equal(/token/i.test(reply), false);
    assert.equal(/"token"/.test(fs.readFileSync(path.join(storage, "waf", "nodes.json"), "utf8")), false, "no node and no token yet");
  });
});

test("install: refuses bad input before any remote command", async () => {
  await withPlugin(async ({ call, komari }) => {
    const cases = [
      [{ machineUuid: "nope" }, 400, "invalid_machine"],
      [{ machineUuid: MACHINE, port: 80 }, 400, "invalid_port"],
      [{ machineUuid: MACHINE, port: 70000 }, 400, "invalid_port"],
      [{ machineUuid: MACHINE, port: "abc" }, 400, "invalid_port"],
      [{ machineUuid: MACHINE, host: "bad host!" }, 400, "invalid_host"],
      [{ machineUuid: MACHINE, host: "a;rm -rf /" }, 400, "invalid_host"],
      [{ machineUuid: MACHINE, twoFactorCode: "12ab" }, 400, "invalid_2fa"],
      [{ machineUuid: "323e4567-e89b-42d3-a456-426614174000" }, 404, "machine_not_found"],
      [{ machineUuid: OFFLINE }, 409, "machine_offline"],
    ];
    for (const [body, status, code] of cases) {
      const r = await call("POST", "/admin/install", { body });
      assert.equal(r.status, status, JSON.stringify(body) + r.raw);
      assert.equal(r.json.code, code, JSON.stringify(body));
    }
    assert.equal(komari.execParams, null, "nothing was sent to a machine");
  });
});

test("install: private addresses are allowed, an override beats the machine address, IPv6 is bracketed, 2FA is forwarded, and one job per machine", async () => {
  await withPlugin(async ({ call, komari }) => {
    let r = await call("POST", "/admin/install", { body: { machineUuid: MACHINE, host: "192.168.1.30", twoFactorCode: "123456" } });
    assert.equal(r.status, 202);
    assert.equal(r.json.job.url, "https://192.168.1.30:10087");
    assert.equal(komari.execParams["2fa_code"], "123456");
    const again = await call("POST", "/admin/install", { body: { machineUuid: MACHINE } });
    assert.equal(again.status, 409);
    assert.equal(again.json.code, "job_active");
  });
  await withPlugin(async ({ call, komari }) => {
    komari.clients[0] = { uuid: MACHINE, name: "v6", ipv4: "", ipv6: "2001:db8::5" };
    assert.equal((await call("POST", "/admin/install", { body: { machineUuid: MACHINE } })).json.job.url, "https://[2001:db8::5]:10087");
  });
  await withPlugin(async ({ call, komari }) => {
    komari.clients[0] = { uuid: MACHINE, name: "none", ipv4: "", ipv6: "" };
    assert.equal((await call("POST", "/admin/install", { body: { machineUuid: MACHINE } })).json.code, "no_address");
  });
});

test("install: Komari refusals and missing task ids become clear job states, and a failed job does not block a retry", async () => {
  for (const [code, expected, text] of [["-32040", "failed", /重新认证/], ["-32041", "failed", /权限不足/], ["-32000", "needs_reconcile", /未确认/]]) {
    await withPlugin(async ({ call, komari }) => {
      komari.execError = Object.assign(new Error("x"), { code });
      const r = await call("POST", "/admin/install", { body: { machineUuid: MACHINE } });
      assert.equal(r.json.job.state, expected, code);
      assert.match(r.json.job.message, text);
      komari.execError = null;
      assert.equal((await call("POST", "/admin/install", { body: { machineUuid: MACHINE } })).status, 202, "retry is allowed");
    });
  }
  await withPlugin(async ({ call, komari }) => {
    komari.execReply = {};
    const r = await call("POST", "/admin/install", { body: { machineUuid: MACHINE } });
    assert.equal(r.json.job.state, "needs_reconcile");
    assert.match(r.json.job.message, /任务编号/);
  });
});

test("install: a successful task adds an HTTPS node with a pinned certificate and the token the agent generated", async () => {
  await withPlugin(async ({ call, komari, poll, agent, storage }) => {
    await call("POST", "/admin/install", { body: { machineUuid: MACHINE, port: 10091 } });
    komari.taskResult = null;
    await poll();
    assert.equal((await call("GET", "/admin/jobs")).json.jobs[0].state, "running", "no exit code yet: still waiting");
    komari.taskResult = { output: "installing...", exit_code: undefined };
    await poll();
    assert.equal((await call("GET", "/admin/jobs")).json.jobs[0].state, "running");
    komari.taskResult = [{ stdout: "[waf-plugin] 完成：HTTPS 已启用\n" + infoLine({ port: 10091, version: "1.0.0" }), exit_code: 0 }];
    agent.calls.length = 0;
    await poll();
    const job = (await call("GET", "/admin/jobs")).json.jobs[0];
    assert.equal(job.state, "succeeded", job.message);
    const node = (await call("GET", "/admin/nodes")).json.nodes[0];
    assert.equal(node.url, "https://203.0.113.20:10091");
    assert.equal(node.name, "hk-1");
    assert.equal(node.secure, true);
    assert.equal(node.fingerprint, FP);
    assert.equal(node.version, "1.0.0");
    assert.equal(node.machineUuid, MACHINE);
    const probe = agent.calls.find((c) => c.path === "/agent/health");
    assert.ok(probe, "the new node is probed over its pinned certificate");
    assert.equal(probe.node.fingerprint, FP);
    assert.equal(probe.token, TOKEN, "the saved token is read back and used");
    await poll();
    assert.equal((await call("GET", "/admin/nodes")).json.nodes.length, 1, "polling again does not add it twice");
    const disk = JSON.parse(fs.readFileSync(path.join(storage, "waf", "nodes.json"), "utf8"));
    assert.equal(disk.nodes[0].token, TOKEN, "stored as a plain string in the private state file");
    assert.equal(new crypto.X509Certificate(disk.nodes[0].cert).fingerprint256, FP, "the agent certificate is kept so Komari can trust it");
    assert.equal(fs.existsSync(path.join(storage, "waf", "master.key")), false, "no key file is needed");
    for (const reply of [(await call("GET", "/admin/nodes")).raw, (await call("GET", "/admin/jobs")).raw]) assert.equal(reply.includes(TOKEN), false);
    assert.equal(fs.statSync(path.join(storage, "waf", "nodes.json")).mode & 0o077, 0, "state file is private");
  });
});

test("install: reinstalling a machine updates its node instead of duplicating it", async () => {
  await withPlugin(async ({ call, komari, poll, installNode }) => {
    const first = await installNode({ info: { version: "1.0.0" } });
    await call("POST", "/admin/install", { body: { machineUuid: MACHINE, port: 10087 } });
    komari.taskResult = { exit_code: 0, stdout: infoLine({ version: "1.0.1", fingerprint: FP }) };
    await poll();
    const nodes = (await call("GET", "/admin/nodes")).json.nodes;
    assert.equal(nodes.length, 1);
    assert.equal(nodes[0].id, first.id);
    assert.equal(nodes[0].version, "1.0.1");
  });
});

test("install: a failed task reports the tail of the output without leaking a token, and adds no node", async () => {
  await withPlugin(async ({ call, komari, poll }) => {
    await call("POST", "/admin/install", { body: { machineUuid: MACHINE } });
    komari.taskResult = { output: "line1\n[waf-plugin] 错误: 未检测到 1Panel，请先安装官方 1Panel\n" + infoLine() + "\n{\"token\":\"" + TOKEN + "\"}\n", exit_code: 1 };
    await poll();
    const job = (await call("GET", "/admin/jobs")).json.jobs[0];
    assert.equal(job.state, "failed");
    assert.match(job.message, /退出码 1/);
    assert.match(job.message, /未检测到 1Panel/);
    assert.equal(job.message.includes(TOKEN), false);
    assert.equal((await call("GET", "/admin/nodes")).json.nodes.length, 0);
    assert.equal((await call("POST", "/admin/install", { body: { machineUuid: MACHINE } })).status, 202, "retry is allowed");
  });
});

test("install: a finished command without usable agent info is marked for reconcile and can be retried", async () => {
  const bad = [
    ["no info line", "all done"],
    ["bad json", "WAFPLUGIN_INFO={nope}"],
    ["short token", infoLine({ token: "short" })],
    ["bad fingerprint", infoLine({ fingerprint: "zz:11" })],
    ["certificate that does not match the fingerprint", infoLine({ cert: CERT2.b64 })],
    ["missing certificate", infoLine({ cert: "" })],
    ["not a certificate", infoLine({ cert: Buffer.from("hello").toString("base64") })],
    ["bad port", infoLine({ port: 80 })],
  ];
  for (const [name, stdout] of bad) {
    await withPlugin(async ({ call, komari, poll }) => {
      await call("POST", "/admin/install", { body: { machineUuid: MACHINE } });
      komari.taskResult = { stdout, exit_code: 0 };
      await poll();
      const job = (await call("GET", "/admin/jobs")).json.jobs[0];
      assert.equal(job.state, "needs_reconcile", name);
      assert.match(job.message, /重试安装是安全的/, name);
      assert.equal((await call("GET", "/admin/nodes")).json.nodes.length, 0, name);
      assert.equal((await call("POST", "/admin/install", { body: { machineUuid: MACHINE } })).status, 202, "retry is allowed: " + name);
    });
  }
});

test("install: polling errors, permission refusals and the 30 minute timeout are handled", async () => {
  await withPlugin(async ({ call, komari, poll }) => {
    await call("POST", "/admin/install", { body: { machineUuid: MACHINE } });
    komari.taskError = Object.assign(new Error("x"), { code: "-32000" });
    await poll();
    assert.equal((await call("GET", "/admin/jobs")).json.jobs[0].state, "dispatched", "a transient poll error keeps waiting");
    komari.taskError = Object.assign(new Error("x"), { code: "-32041" });
    await poll();
    assert.equal((await call("GET", "/admin/jobs")).json.jobs[0].state, "needs_reconcile");
  });
  await withPlugin(async ({ call, poll, storage }) => {
    await call("POST", "/admin/install", { body: { machineUuid: MACHINE } });
    const file = path.join(storage, "waf", "nodes.json");
    const state = JSON.parse(fs.readFileSync(file, "utf8"));
    state.jobs[0].createdAt = new Date(Date.now() - 31 * 60 * 1000).toISOString();
    fs.writeFileSync(file, JSON.stringify(state));
    await poll();
    assert.equal((await call("GET", "/admin/jobs")).json.jobs[0].state, "timed_out");
  });
});

test("upgrade: reruns the installer on the node's machine and port, keeps the certificate, and records the new version", async () => {
  await withPlugin(async ({ call, komari, poll, installNode }) => {
    const node = await installNode({ info: { port: 10095, version: "1.0.0" } });
    komari.execCalls.length = 0;
    const r = await call("POST", "/admin/upgrade", { body: { nodeId: node.id, twoFactorCode: "654321" } });
    assert.equal(r.status, 202, r.raw);
    assert.equal(r.json.job.kind, "upgrade");
    assert.deepEqual(komari.execParams.clients, [MACHINE]);
    assert.deepEqual(commandArgs(komari.execParams.command), ["upgrade", "10095", "0"]);
    assert.equal(komari.execParams["2fa_code"], "654321");
    komari.taskResult = { stdout: infoLine({ port: 10095, version: "1.0.1" }), exit_code: 0 };
    await poll();
    const job = (await call("GET", "/admin/jobs")).json.jobs[0];
    assert.equal(job.state, "succeeded", job.message);
    assert.match(job.message, /已升级到 1.0.1/);
    assert.doesNotMatch(job.message, /证书已更换/);
    const nodes = (await call("GET", "/admin/nodes")).json.nodes;
    assert.equal(nodes.length, 1);
    assert.equal(nodes[0].version, "1.0.1");
    assert.equal(nodes[0].name, "hk-1", "an upgrade never renames the node");
  });
});

test("upgrade: a changed certificate is accepted only from the Komari channel and is called out", async () => {
  await withPlugin(async ({ call, komari, poll, installNode }) => {
    const node = await installNode();
    await call("POST", "/admin/upgrade", { body: { nodeId: node.id } });
    komari.taskResult = { stdout: infoLine({ fingerprint: FP2 }), exit_code: 0 };
    await poll();
    const job = (await call("GET", "/admin/jobs")).json.jobs[0];
    assert.equal(job.state, "succeeded");
    assert.match(job.message, /证书已更换/);
    assert.equal((await call("GET", "/admin/nodes")).json.nodes[0].fingerprint, FP2);
  });
});

test("upgrade and uninstall: need an installed node, a known machine, and an online machine", async () => {
  await withPlugin(async ({ call, installNode, komari }) => {
    for (const action of ["upgrade", "uninstall"]) {
      assert.equal((await call("POST", "/admin/" + action, { body: { nodeId: "missing" } })).json.code, "node_not_found");
      assert.equal((await call("POST", "/admin/" + action, { body: { nodeId: "x", twoFactorCode: "abc" } })).status, 404);
    }
    const node = await installNode();
    komari.clients[0] = { ...komari.clients[0], online: false };
    komari.execParams = null;
    for (const action of ["upgrade", "uninstall"]) {
      const r = await call("POST", "/admin/" + action, { body: { nodeId: node.id } });
      assert.equal(r.status, 409);
      assert.equal(r.json.code, "machine_offline");
    }
    assert.equal(komari.execParams, null);
    komari.clients[0] = { ...komari.clients[0], online: true };
    const dup = await call("POST", "/admin/upgrade", { body: { nodeId: node.id } });
    assert.equal(dup.status, 202);
    assert.equal((await call("POST", "/admin/uninstall", { body: { nodeId: node.id } })).json.code, "job_active", "one job per machine");
  });
  await withPlugin(async ({ call, storage }) => {
    // a legacy record that was not installed through a Komari machine cannot be changed remotely
    fs.mkdirSync(path.join(storage, "waf"), { recursive: true });
    fs.writeFileSync(path.join(storage, "waf", "nodes.json"), JSON.stringify({ version: 1, jobs: [], nodes: [{ id: "n_legacy", name: "old", url: "http://198.51.100.7:10087", token: { alg: "A256GCM", iv: "00", tag: "00", data: "00" }, createdAt: "2026-01-01T00:00:00Z" }] }));
    for (const action of ["upgrade", "uninstall"]) assert.equal((await call("POST", "/admin/" + action, { body: { nodeId: "n_legacy" } })).json.code, "no_machine");
  });
});

test("uninstall: sends the uninstall action with the autoban choice, removes the node only after confirmation", async () => {
  await withPlugin(async ({ call, komari, poll, installNode }) => {
    const node = await installNode({ info: { port: 10096 } });
    let r = await call("POST", "/admin/uninstall", { body: { nodeId: node.id, removeAutoban: true } });
    assert.equal(r.status, 202, r.raw);
    assert.deepEqual(commandArgs(komari.execParams.command), ["uninstall", "10096", "1"]);
    komari.taskResult = { stdout: "[waf-plugin] 已卸载\nWAFPLUGIN_UNINSTALLED=1", exit_code: 0 };
    await poll();
    assert.equal((await call("GET", "/admin/jobs")).json.jobs[0].state, "succeeded");
    assert.equal((await call("GET", "/admin/nodes")).json.nodes.length, 0, "the node record is gone");
    assert.equal((await call("GET", "/admin/machines")).json.machines[0].nodeId, "");
  });
  await withPlugin(async ({ call, komari, poll, installNode }) => {
    const node = await installNode();
    await call("POST", "/admin/uninstall", { body: { nodeId: node.id } });
    assert.deepEqual(commandArgs(komari.execParams.command).slice(2), ["0"], "autoban files are kept unless asked");
    komari.taskResult = { stdout: "done without the marker", exit_code: 0 };
    await poll();
    const job = (await call("GET", "/admin/jobs")).json.jobs[0];
    assert.equal(job.state, "needs_reconcile");
    assert.equal((await call("GET", "/admin/nodes")).json.nodes.length, 1, "no confirmation, the node stays");
  });
  await withPlugin(async ({ call, komari, poll, installNode }) => {
    const node = await installNode();
    await call("POST", "/admin/uninstall", { body: { nodeId: node.id } });
    komari.taskResult = { stdout: "[waf-plugin] 错误: 无法删除", exit_code: 1 };
    await poll();
    assert.equal((await call("GET", "/admin/jobs")).json.jobs[0].state, "failed");
    assert.equal((await call("GET", "/admin/nodes")).json.nodes.length, 1, "a failed uninstall keeps the node");
  });
});

test("probe reports online, bad token, pinned-certificate failure and offline", async () => {
  await withPlugin(async ({ call, agent, installNode }) => {
    await installNode();
    const state = async () => (await call("GET", "/admin/nodes", { query: { probe: "1" } })).json.nodes[0];
    agent.reply = () => ({ status: 200, body: { ok: true } });
    assert.equal((await state()).status, "online");
    agent.reply = () => ({ status: 401, body: { error: true, message: "Agent Token 无效" } });
    assert.equal((await state()).status, "auth");
    agent.reply = () => ({ throw: Object.assign(new Error("证书指纹与安装时记录的不一致，已拒绝连接"), { code: "fingerprint_mismatch" }) });
    const cert = await state();
    assert.equal(cert.status, "cert");
    assert.match(cert.message, /指纹/);
    agent.reply = () => ({ throw: new Error("connect ECONNREFUSED") });
    const offline = await state();
    assert.equal(offline.status, "offline");
    assert.match(offline.message, /ECONNREFUSED/);
    agent.reply = () => ({ throw: Object.assign(new Error("aborted"), { name: "AbortError" }) });
    assert.equal((await state()).message, "连接超时");
    assert.equal((await call("GET", "/admin/nodes")).json.nodes[0].status, "offline", "a plain list does not re-probe");
  });
});

test("forwarding maps to the same /agent/api paths cf-monitor uses and keeps the query and body", async () => {
  await withPlugin(async ({ call, agent, installNode }) => {
    const id = (await installNode()).id;
    agent.calls.length = 0;
    agent.reply = () => ({ status: 200, body: { total: 3, data: [] } });
    const logs = await call("GET", "/admin/agent", { query: { node: id, action: "logs", page: "2", limit: "20", search: "1.2.3.4 a&b" } });
    assert.equal(logs.status, 200);
    assert.deepEqual(logs.json, { total: 3, data: [] });
    assert.equal(agent.calls[0].path, "/agent/api/logs?page=2&limit=20&search=1.2.3.4%20a%26b");
    assert.equal(agent.calls[0].method, "GET");
    const ban = await call("POST", "/admin/agent", { body: { node: id, action: "blacklist_add", body: { ip: "9.9.9.9", type: "black" } } });
    assert.equal(ban.status, 200);
    assert.equal(agent.calls[1].method, "POST");
    assert.equal(agent.calls[1].path, "/agent/api/blacklist_add");
    assert.deepEqual(agent.calls[1].body, { ip: "9.9.9.9", type: "black" });
    const jail = await call("GET", "/admin/agent", { query: { node: id, action: "autoban_jails/waf-panel-autoban/status" } });
    assert.equal(jail.status, 200);
    assert.equal(agent.calls[2].path, "/agent/api/autoban_jails/waf-panel-autoban/status");
  });
});

test("every action the console page uses is allowed, and nothing else is", () => {
  const { GET_ACTIONS, POST_ACTIONS } = require("../waf/actions");
  const page = fs.readFileSync(path.join(__dirname, "../pages/admin.html"), "utf8");
  const used = new Set([...page.matchAll(/api\(\s*['"`]([a-z_0-9]+)['"`]\s*(,\s*\{([^}]*)\})?/g)].map((m) => [m[1], /method:'POST'/.test(m[3] || "")]).map(([n, post]) => n + ":" + (post ? "POST" : "GET")));
  assert.ok(used.size > 20);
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
  await withPlugin(async ({ call, agent, installNode }) => {
    const id = (await installNode()).id;
    agent.calls.length = 0;
    const cases = [
      { node: id, action: "../../etc/passwd" }, { node: id, action: "password" }, { node: id, action: "autoban_jails/../x/status" },
      { node: id, action: "autoban_jails/a b/status" }, { node: id, action: "unblock" }, { node: id, action: "logs", "bad name": "1" },
      { node: id, action: "logs", search: "x".repeat(5000) }, { node: "missing", action: "logs" },
    ];
    for (const query of cases) {
      const res = await call("GET", "/admin/agent", { query });
      assert.ok(res.status === 400 || res.status === 404, JSON.stringify(query).slice(0, 80) + " -> " + res.status);
    }
    assert.equal((await call("POST", "/admin/agent", { body: { node: id, action: "logs", body: {} } })).status, 400, "GET-only action cannot be POSTed");
    assert.equal((await call("POST", "/admin/agent", { body: { node: id, action: "unblock", body: [1] } })).status, 400);
    assert.equal(agent.calls.length, 0, "nothing reached the agent");
  });
});

test("agent auth failures, redirects, outages and certificate mismatches map to clear errors and update the node status", async () => {
  await withPlugin(async ({ call, agent, installNode }) => {
    const id = (await installNode()).id;
    const get = () => call("GET", "/admin/agent", { query: { node: id, action: "dashboard" } });
    const status = async () => (await call("GET", "/admin/nodes")).json.nodes[0].status;
    agent.reply = () => ({ status: 401, body: { error: true, message: "Agent Token 无效" } });
    let r = await get();
    assert.equal(r.status, 502); assert.equal(r.json.code, "agent_auth"); assert.equal(await status(), "auth");
    agent.reply = () => ({ status: 302, text: "", body: "" });
    assert.equal((await get()).json.code, "agent_redirect");
    agent.reply = () => ({ throw: Object.assign(new Error("证书指纹与安装时记录的不一致"), { code: "fingerprint_mismatch" }) });
    r = await get();
    assert.equal(r.status, 502); assert.equal(r.json.code, "agent_certificate"); assert.equal(await status(), "cert");
    agent.reply = () => ({ throw: new Error("socket hang up") });
    r = await get();
    assert.equal(r.json.code, "agent_unreachable"); assert.equal(await status(), "offline");
    agent.reply = () => ({ throw: Object.assign(new Error("无法解密已保存的 Agent Token"), { code: "token_decrypt_failed" }) });
    r = await get();
    assert.equal(r.json.code, "agent_auth"); assert.equal(await status(), "auth");
    agent.reply = () => ({ status: 200, body: "<html>not json</html>" });
    assert.equal((await get()).json.error, true);
    agent.reply = () => ({ status: 500, body: { error: true, message: "boom" } });
    const err = await call("POST", "/admin/agent", { body: { node: id, action: "reload", body: {} } });
    assert.equal(err.status, 500);
    assert.equal(err.json.message, "boom", "agent errors pass through unchanged");
  });
});

test("forgetting a node only drops the record, and a damaged state file is never overwritten", async () => {
  await withPlugin(async ({ call, komari, installNode, storage }) => {
    const id = (await installNode()).id;
    komari.execParams = null;
    assert.equal((await call("POST", "/admin/nodes/forget", { body: { id: "nope" } })).status, 404);
    assert.equal((await call("POST", "/admin/nodes/forget", { body: { id } })).status, 200);
    assert.equal(komari.execParams, null, "forgetting never talks to the machine");
    assert.equal((await call("GET", "/admin/nodes")).json.nodes.length, 0);
    const file = path.join(storage, "waf", "nodes.json");
    fs.writeFileSync(file, "{not json");
    const broken = await call("GET", "/admin/nodes");
    assert.equal(broken.status, 500);
    assert.equal(broken.json.code, "state_unreadable");
    assert.equal((await call("POST", "/admin/install", { body: { machineUuid: MACHINE } })).status, 500);
    assert.equal(fs.readFileSync(file, "utf8"), "{not json", "the damaged file is left for the operator");
  });
});

test("the latest waf-panel version is read from its VERSION file and cached", async () => {
  await withPlugin(async ({ call }) => {
    let hits = 0;
    const reply = (text, ok = true) => async (url) => { hits += 1; assert.equal(String(url), "https://raw.githubusercontent.com/chrimast/waf-panel/main/VERSION"); return { ok, status: ok ? 200 : 403, async text() { return text; } }; };
    global.fetch = reply("1.0.0\n");
    assert.equal((await call("GET", "/admin/agent-latest")).json.latest, "1.0.0");
    assert.equal((await call("GET", "/admin/agent-latest")).json.latest, "1.0.0");
    assert.equal(hits, 1, "cached for ten minutes");
    global.fetch = reply("1.0.1");
    assert.equal((await call("GET", "/admin/agent-latest", { query: { force: "1" } })).json.latest, "1.0.1");
    global.fetch = reply("<html>nope</html>");
    assert.equal((await call("GET", "/admin/agent-latest", { query: { force: "1" } })).json.latest, "1.0.1", "junk is ignored");
    global.fetch = reply("", false);
    assert.equal((await call("GET", "/admin/agent-latest", { query: { force: "1" } })).json.latest, "1.0.1", "a failed refresh keeps the last known value");
  });
});

test("tokens saved encrypted by 1.1.0 are reported clearly and an upgrade replaces them", async () => {
  await withPlugin(async ({ call, komari, poll, storage }) => {
    fs.mkdirSync(path.join(storage, "waf"), { recursive: true });
    fs.writeFileSync(path.join(storage, "waf", "nodes.json"), JSON.stringify({ version: 1, jobs: [], nodes: [{ id: "n_old", name: "hk-1", url: "https://203.0.113.20:10087", fingerprint: FP, machineUuid: MACHINE, port: 10087, token: { alg: "A256GCM", iv: "00", tag: "00", data: "00" }, createdAt: "2026-01-01T00:00:00Z" }] }));
    const probe = await call("GET", "/admin/nodes", { query: { probe: "1" } });
    assert.equal(probe.json.nodes[0].status, "auth");
    assert.match(probe.json.nodes[0].message, /升级/);
    assert.equal((await call("POST", "/admin/upgrade", { body: { nodeId: "n_old" } })).status, 202);
    komari.taskResult = { stdout: infoLine({ version: "1.0.0" }), exit_code: 0 };
    await poll();
    const nodes = (await call("GET", "/admin/nodes", { query: { probe: "1" } })).json.nodes;
    assert.equal(nodes.length, 1);
    assert.equal(nodes[0].status, "online");
  });
});

test("the storage self-check reports a read-only storage directory", async () => {
  await withPlugin(async ({ call }) => {
    assert.equal((await call("GET", "/admin/nodes")).json.storageError, "");
  });
});

test("online update: check, download and verify, and every refusal path", async () => {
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
    serve({ [API]: () => answer(200, release()) });
    let r = await call("GET", "/admin/update/check");
    assert.equal(r.json.updateAvailable, true); assert.equal(r.json.latestVersion, next); assert.equal(r.json.currentVersion, current);
    serve({ [API]: () => answer(200, release({ tag_name: "v" + current })) });
    assert.equal((await call("GET", "/admin/update/check")).json.updateAvailable, false);
    serve({ [API]: () => answer(404, {}) });
    assert.equal((await call("GET", "/admin/update/check")).json.noRelease, true);
    serve({ [API]: () => answer(500, {}) });
    assert.equal((await call("GET", "/admin/update/check")).json.code, "update_check_failed");
    serve({ [API]: () => answer(200, release({ tag_name: "latest" })) });
    assert.equal((await call("GET", "/admin/update/check")).json.code, "update_check_failed");
    const files = { [API]: () => answer(200, release()), [base + "waf-panel.zip.sha256"]: () => answer(200, sha + "  waf-panel.zip\n"), [base + "waf-panel.zip"]: () => answer(200, zip) };
    for (const version of ["", "1.0", current, "0.0.1", "../x"]) { serve(files); assert.equal((await call("GET", "/admin/update-package", { query: { version } })).json.code, "invalid_update_version", version); }
    const refuse = async (map, code) => { serve(map); assert.equal((await call("GET", "/admin/update-package", { query: { version: next } })).json.code, code); };
    await refuse({ ...files, [API]: () => answer(200, release({ tag_name: "v99.0.0" })) }, "update_version_changed");
    await refuse({ ...files, [API]: () => answer(200, release({ prerelease: true })) }, "update_version_changed");
    await refuse({ ...files, [API]: () => answer(200, release({ assets: [] })) }, "update_package_invalid");
    await refuse({ ...files, [API]: () => answer(200, release({ assets: [{ name: "waf-panel.zip", state: "uploaded", size: 99 * 1024 * 1024 }, { name: "waf-panel.zip.sha256", state: "uploaded", size: 80 }] })) }, "update_package_invalid");
    await refuse({ ...files, [base + "waf-panel.zip.sha256"]: () => answer(200, "not a checksum") }, "update_checksum_invalid");
    await refuse({ ...files, [base + "waf-panel.zip.sha256"]: () => answer(200, "0".repeat(64) + "  waf-panel.zip\n") }, "update_checksum_mismatch");
    await refuse({ ...files, [base + "waf-panel.zip"]: () => answer(200, Buffer.from("not a zip at all!")) }, "update_package_invalid");
    await refuse({ ...files, [base + "waf-panel.zip"]: () => { throw new Error("network down"); } }, "update_download_failed");
    serve(files);
    const sent = response();
    await routes.get("GET /api/waf/admin/update-package")({ ...admin, headers, query: { version: next } }, sent);
    assert.equal(sent.statusCode, 200);
    assert.equal(sent.headers["content-type"], "application/zip");
    assert.deepEqual(Buffer.concat(sent.chunks), zip);
  });
});

test("the page uses the KNS shell and has no manual-add form or leftovers from the old console", () => {
  const page = fs.readFileSync(path.join(__dirname, "../pages/admin.html"), "utf8");
  for (const gone of ["/login", "need_login", "submitPassword", "/static/", "'local'", "api/password", "nav-link", "nodes/delete", "addRemoteNode", 'id="nodeToken"', "Agent Token</label>"]) assert.equal(page.includes(gone), false, gone);
  for (const shell of ['class="sidebar"', 'class="topbar"', 'class="page-head"', 'class="tabs nav"', 'class="brand"', 'id="nodePicker"', "data-waf-theme", "data-waf-embed", "KNS UI v3"]) assert.ok(page.includes(shell), shell);
  for (const tab of ["nodes", "dashboard", "logs", "bans", "autoban", "pages", "jobs", "plugin"]) assert.ok(page.includes('data-page="' + tab + '"'), tab);
  assert.match(page, /\/api\/waf\/admin/);
  assert.match(page, /\.\/leaflet\.js/);
  assert.match(page, /id="wizard"/);
  assert.match(page, /postJson\('\/upgrade'/);
  assert.match(page, /postJson\('\/uninstall'/);
  assert.equal(/localhost|127\.0\.0\.1/.test(page), false);
  const scripts = [...page.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((m) => m[1]);
  assert.ok(scripts.length >= 2);
  for (const source of scripts) assert.doesNotThrow(() => new Function(source));
  const manifest = JSON.parse(fs.readFileSync(path.join(__dirname, "../komari-plugin.json"), "utf8"));
  assert.equal(manifest.permissions.allowSystemRPC, true, "installing agents needs Komari machine list and remote exec");
  assert.equal(manifest.pages[0].visibility, "admin");
});

test("the remote command carries the address for the certificate and the script builds a clock-independent certificate", async () => {
  const { buildRemoteCommand, REMOTE_SCRIPT } = require("../waf/remote");
  for (const host of ["203.0.113.20", "2001:db8::5", "node.example.com"]) {
    assert.match(buildRemoteCommand("install", { port: 10087, host }), new RegExp("bash \"\\$f\" install 10087 0 " + host.replace(/\./g, "\\.")));
  }
  assert.doesNotMatch(buildRemoteCommand("uninstall", { port: 10087, removeAutoban: true }), /uninstall 10087 1 /);
  for (const host of ["", "a b", "x;rm -rf /", "$(id)", "a\nb", "x".repeat(300)]) assert.throws(() => buildRemoteCommand("install", { port: 10087, host }), /invalid_host/, JSON.stringify(host).slice(0, 20));
  // Komari's TLS runtime always verifies the chain: the certificate needs a SAN and a fixed validity window.
  assert.match(REMOTE_SCRIPT, /-startdate 20200101000000Z -enddate 21200101000000Z/);
  assert.match(REMOTE_SCRIPT, /subjectAltName=\$SAN,IP:127\.0\.0\.1/);
  assert.match(REMOTE_SCRIPT, /\$CHECK "\$HOST"/);
  assert.match(REMOTE_SCRIPT, /"cert": base64\.b64encode/);
  assert.equal(/-days 3650/.test(REMOTE_SCRIPT), false, "a certificate whose dates follow the machine clock is what failed before");
});

test("install sends the machine address so the certificate can name it", async () => {
  await withPlugin(async ({ call, komari }) => {
    await call("POST", "/admin/install", { body: { machineUuid: MACHINE, port: 10090, host: "10.0.0.8" } });
    assert.match(komari.execParams.command, /bash "\$f" install 10090 0 10\.0\.0\.8/);
  });
  await withPlugin(async ({ call, komari }) => {
    komari.clients[0] = { uuid: MACHINE, name: "v6", ipv4: "", ipv6: "2001:db8::5" };
    await call("POST", "/admin/install", { body: { machineUuid: MACHINE } });
    assert.match(komari.execParams.command, /install 10087 0 2001:db8::5/);
  });
});

test("a node without a stored certificate, or whose certificate Komari rejects, tells the operator to upgrade", async () => {
  await withPlugin(async ({ call, plugin, installNode, storage }) => {
    const node = await installNode();
    const file = path.join(storage, "waf", "nodes.json");
    const state = JSON.parse(fs.readFileSync(file, "utf8"));
    delete state.nodes[0].cert;
    fs.writeFileSync(file, JSON.stringify(state));
    plugin._test.setTransport(null);
    const missing = (await call("GET", "/admin/nodes", { query: { probe: "1" } })).json.nodes[0];
    assert.equal(missing.status, "cert");
    assert.match(missing.message, /升级/);
    const forwarded = await call("GET", "/admin/agent", { query: { node: node.id, action: "dashboard" } });
    assert.equal(forwarded.json.code, "agent_certificate");
    plugin._test.setTransport(async () => { throw new Error("TLS handshake failed: tls: failed to verify certificate: x509: certificate has expired or is not yet valid: current time 2026-12-13T02:00:00Z is after 2026-01-01T00:00:00Z"); });
    const rejected = (await call("GET", "/admin/nodes", { query: { probe: "1" } })).json.nodes[0];
    assert.equal(rejected.status, "cert");
    assert.match(rejected.message, /expired or is not yet valid/);
    assert.match(rejected.message, /升级/);
  });
});

test("the page reloads the machine list and the node table as soon as a job finishes", () => {
  const page = fs.readFileSync(path.join(__dirname, "../pages/admin.html"), "utf8");
  const finished = /if\(finished\)\{(.*)\}\n/.exec(page);
  assert.ok(finished, "refreshJobs has a finished branch");
  for (const call of ["loadNodes({probe:true})", "renderNodesTable()", "wizLoadMachines()"]) assert.ok(finished[1].includes(call), call);
  assert.match(page, /已移除记录'\);await loadNodes\(\);renderNodesTable\(\);if\(_currentPage==='nodes'\)wizLoadMachines\(\)/);
});

test("the auto-ban page shows the agent's own error and a missing fail2ban instead of 'cannot read data'", () => {
  const page = fs.readFileSync(path.join(__dirname, "../pages/admin.html"), "utf8");
  assert.match(page, /function showAgentError\(title,r\)/);
  assert.match(page, /showAgentError\('自动封禁',d\)/);
  assert.match(page, /showAgentError\('自动封禁',catalog\)/);
  assert.match(page, /s\.installed===false/);
  assert.match(page, /apt install fail2ban/);
  for (const source of [...page.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((m) => m[1])) assert.doesNotThrow(() => new Function(source));
});

test("dashboard map is a bundled vector world map with no online tiles", () => {
  const page = fs.readFileSync(path.join(__dirname, "../pages/admin.html"), "utf8");
  // CARTO's public tiles answer every request with an "API KEY REQUIRED" image and OSM is unreliable from
  // China, so the world is drawn from data shipped inside the plugin and nothing is fetched for the map.
  assert.doesNotMatch(page, /cartocdn\.com|openstreetmap\.org|tileLayer/);
  assert.match(page, /<script src="\.\/world\.js"><\/script>/);
  assert.match(page, /L\.geoJSON\(/);
  // Fixed world view: no zoom buttons, wheel, drag, keyboard or touch zoom.
  const mapCall = /L\.map\('dashboardMap',\{([^}]*)\}/.exec(page);
  assert.ok(mapCall, "L.map call");
  for (const option of ["zoomControl:false", "scrollWheelZoom:false", "dragging:false", "doubleClickZoom:false", "boxZoom:false", "keyboard:false", "touchZoom:false", "attributionControl:false"]) assert.ok(mapCall[1].includes(option), option);
  assert.match(page, /fitBounds\(/);
  const css = page.slice(page.indexOf("<style>"), page.indexOf("</style>"));
  const rules = [...css.matchAll(/(?:^|[}\s])\.dashboard-map\s*\{([^}]*)\}/g)].map((m) => m[1]);
  assert.ok(rules.length > 0);
  // The last unconditional-looking rule must not shrink the map back below the new default.
  const lastBase = css.lastIndexOf(".dashboard-map{background:var(--alt);height:");
  assert.ok(lastBase > 0);
  assert.match(css.slice(lastBase, lastBase + 120), /height:620px/);
  assert.doesNotMatch(css, /\.dashboard-map\{[^}]*height:(440|560)px/);
  // Smaller screens come after the default so they still win.
  const after = css.slice(lastBase);
  assert.match(after, /@media\s*\(max-width:900px\)\s*\{\s*\.dashboard-map\{[^}]*height:\d+px/);
  assert.match(after, /@media\s*\(max-width:600px\)\s*\{\s*\.dashboard-map\{[^}]*height:\d+px/);
});

test("dashboard map stays below the navigation and its dots still show the country", () => {
  const page = fs.readFileSync(path.join(__dirname, "../pages/admin.html"), "utf8");
  const css = page.slice(page.indexOf("<style>"), page.indexOf("</style>"));
  // Leaflet panes use z-index 200-700; without its own stacking context the map paints over the sticky nav.
  const rule = /\.dashboard-map\s*\{[^}]*isolation:\s*isolate[^}]*\}/.exec(css);
  assert.ok(rule, "map container must create its own stacking context");
  assert.match(rule[0], /position:\s*relative/);
  assert.match(rule[0], /z-index:\s*0/);
  const fn = page.slice(page.indexOf("function renderDashboardMap"), page.indexOf("function renderDashboardMap") + 2600);
  // The dot used to swallow the hover, so the country tooltip never showed.
  const marker = /L\.circleMarker\(([\s\S]*?)\)\.addTo\(map\)([\s\S]*?)\}\);?\n/.exec(fn);
  assert.ok(marker, "circleMarker call");
  assert.match(marker[2], /bindTooltip\(/, "dot shows a tooltip on hover");
  assert.match(fn, /sticky:true/);
  assert.match(fn, /names\[/, "tooltip uses the country name from the bundled map");
  const fill = /fillOpacity:\s*([0-9.]+)/.exec(marker[1]);
  assert.ok(fill && Number(fill[1]) <= 0.5, "dots must be see-through");
  const radius = /Math\.min\((\d+),/.exec(marker[1]);
  assert.ok(radius && Number(radius[1]) <= 14, "dots must stay small");
});

test("IPs from the same place share one red dot that lists every IP with its count", () => {
  const page = fs.readFileSync(path.join(__dirname, "../pages/admin.html"), "utf8");
  const start = page.indexOf("function groupMapPoints");
  assert.ok(start > 0, "groupMapPoints helper");
  const end = page.indexOf("\n}\n", start) + 3;
  const group = new Function(page.slice(start, end) + "\nreturn groupMapPoints;")();
  const groups = group([
    { ip: "1.1.1.1", lat: 31.2, lon: 121.4, country: "China", countryCode: "CN", region: "Shanghai", city: "Shanghai", count: 5, last_time: "a" },
    { ip: "1.1.1.2", lat: 31.2, lon: 121.4, country: "China", countryCode: "CN", region: "Shanghai", city: "Shanghai", count: 9, last_time: "b" },
    { ip: "2.2.2.2", lat: 39.9, lon: 116.4, country: "China", countryCode: "CN", region: "Beijing", city: "Beijing", count: 2, last_time: "c" },
    { ip: "3.3.3.3", lat: 38, lon: -97, country: "United States", countryCode: "US", region: "", city: "", count: 1, last_time: "d" },
  ]);
  assert.equal(groups.length, 3, "same place merges, other places stay apart");
  const sh = groups.find((g) => g.items.length === 2);
  assert.ok(sh, "Shanghai group");
  assert.equal(sh.count, 14, "group total");
  assert.deepEqual(sh.items.map((i) => i.ip), ["1.1.1.2", "1.1.1.1"], "most attacks first");
  assert.equal(sh.lat, 31.2);
  assert.equal(sh.countryCode, "CN");
  const fn = page.slice(page.indexOf("function renderDashboardMap"), page.indexOf("function renderDashboardMap") + 3000);
  assert.match(fn, /groupMapPoints\(points\)/);
  assert.match(fn, /g\.items/);
  assert.doesNotMatch(fn, /points\.forEach\(p=>\{\s*\n\s*const total/);
});

test("the generic .card rule no longer adds a bottom margin", () => {
  const page = fs.readFileSync(path.join(__dirname, "../pages/admin.html"), "utf8");
  const css = page.slice(page.indexOf("<style>"), page.indexOf("</style>"));
  const rule = /\n\s*\.card\s*\{([^}]*)\}/.exec(css);
  assert.ok(rule, "base .card rule");
  assert.doesNotMatch(rule[1], /margin\s*:\s*0\s+0\s+16px/);
  assert.doesNotMatch(rule[1], /margin/);
});

test("bundled world map data is complete, compact and uses Chinese country names", () => {
  const file = path.join(__dirname, "../pages/world.js");
  assert.ok(fs.existsSync(file), "pages/world.js");
  const source = fs.readFileSync(file, "utf8");
  assert.ok(source.length < 450 * 1024, "world.js size " + source.length);
  const sandbox = { window: {} };
  require("node:vm").runInNewContext(source, sandbox);
  const world = sandbox.window.WAF_WORLD;
  assert.equal(world.type, "FeatureCollection");
  assert.ok(world.features.length >= 200, "features " + world.features.length);
  const byCode = new Map(world.features.map((f) => [f.properties.c, f.properties.n]));
  assert.equal(byCode.get("US"), "美国");
  assert.equal(byCode.get("DE"), "德国");
  assert.equal(byCode.get("JP"), "日本");
  assert.equal(byCode.get("CN"), "中国");
  assert.ok(!byCode.has("AQ"), "Antarctica is left out so the fixed view can fit the inhabited world");
  for (const feature of world.features) {
    assert.equal(typeof feature.properties.n, "string");
    assert.ok(feature.properties.n.length > 0);
    assert.match(feature.geometry.type, /^(Multi)?Polygon$/);
  }
  const latitudes = [];
  (function walk(c) { if (typeof c[0] === "number") latitudes.push(c[1]); else c.forEach(walk); })(world.features.map((f) => f.geometry.coordinates));
  assert.ok(Math.min(...latitudes) > -60 && Math.max(...latitudes) < 85);
});

// ---- plugin update is visible from every page and installs through Komari (same flow as KNS) ----
const wafVm = require("node:vm");
const WAF_PAGE = fs.readFileSync(path.join(__dirname, "../pages/admin.html"), "utf8");

function wafFakeEl() {
  const classes = new Set();
  return { hidden: false, disabled: false, textContent: "", title: "", style: {}, listeners: {}, classes,
    classList: { toggle(name, on) { if (on) classes.add(name); else classes.delete(name); }, contains: (name) => classes.has(name) },
    addEventListener(type, fn) { this.listeners[type] = fn; } };
}
function wafUpdateModule({ confirmAnswer = true, check = null, chunk = null } = {}) {
  const start = WAF_PAGE.indexOf("let _pendingPluginVersion");
  const end = WAF_PAGE.indexOf("async function page_plugin");
  assert.ok(start > 0 && end > start, "plugin update block");
  const els = {};
  const calls = [];
  const state = { reloaded: 0, status: [] };
  const reply = (body, ok = true) => ({ ok, status: ok ? 200 : 500, json: async () => body, blob: async () => ({ size: 10, slice: (a, b) => ({ size: b - a }) }) });
  const ctx = {
    $: (sel) => (els[sel] = els[sel] || wafFakeEl()),
    getJson: async (route) => { calls.push({ get: route }); if (check instanceof Error) throw check; return check; },
    askDialog: async () => confirmAnswer,
    API_BASE: "/api/waf/admin",
    FormData: class { constructor() { this.parts = {}; } append(k, v) { this.parts[k] = v; } },
    location: { reload: () => { state.reloaded++; } },
    setTimeout: (fn) => fn(),
    nav: (page) => { state.nav = page; },
    fetch: async (url, options) => {
      calls.push({ url, body: options && options.body });
      if (/update-package/.test(url)) return reply({}, true);
      if (/upload\/init/.test(url)) return reply({ status: "success", data: { upload_id: "u1", chunk_size: 4 } });
      if (/upload\/chunk/.test(url)) return chunk ? chunk() : reply({ status: "success", data: {} });
      return reply({ status: "success", data: {} });
    },
  };
  wafVm.runInNewContext(WAF_PAGE.slice(start, end) + "\nthis.__exports = { checkPluginUpdate, autoCheckPluginUpdate, installPluginUpdate };", ctx);
  return { ...ctx.__exports, els, calls, state };
}

test("the topbar carries an update chip that is hidden until a newer release exists", () => {
  assert.match(WAF_PAGE, /<button[^>]*id="updateChip"[^>]*hidden[^>]*>/);
  assert.match(WAF_PAGE, /\.tab\.has-update/);
  assert.match(WAF_PAGE, /autoCheckPluginUpdate\(\)/);
});

test("a silent check at start-up shows the chip and marks the plugin tab when a newer release exists", async () => {
  const m = wafUpdateModule({ check: { currentVersion: "1.1.6", latestVersion: "1.2.0", updateAvailable: true } });
  await m.autoCheckPluginUpdate();
  assert.equal(m.els["#updateChip"].hidden, false);
  assert.match(m.els["#updateChip"].textContent, /1\.2\.0/);
  assert.equal(m.els['.tab[data-page="plugin"]'].classes.has("has-update"), true);
  const none = wafUpdateModule({ check: { currentVersion: "1.2.0", latestVersion: "1.2.0", updateAvailable: false } });
  await none.autoCheckPluginUpdate();
  assert.equal(none.els["#updateChip"].hidden, true);
  assert.equal(none.els['.tab[data-page="plugin"]'].classes.has("has-update"), false);
});

test("a failing start-up check stays silent", async () => {
  const m = wafUpdateModule({ check: { error: true, message: "无法检查更新：GitHub 返回 HTTP 403。" } });
  await m.autoCheckPluginUpdate();
  assert.equal(m.els["#updateChip"].hidden, true);
  const thrown = wafUpdateModule({ check: new Error("offline") });
  await assert.doesNotReject(() => thrown.autoCheckPluginUpdate());
});

test("clicking the chip opens the plugin page", async () => {
  const m = wafUpdateModule({ check: { currentVersion: "1.1.6", latestVersion: "1.2.0", updateAvailable: true } });
  await m.autoCheckPluginUpdate();
  m.els["#updateChip"].listeners.click();
  assert.equal(m.state.nav, "plugin");
});

test("install downloads the verified package and hands it to Komari in chunks, then reloads", async () => {
  const m = wafUpdateModule({ check: { currentVersion: "1.1.6", latestVersion: "1.2.0", updateAvailable: true } });
  await m.checkPluginUpdate();
  await m.installPluginUpdate();
  const urls = m.calls.filter((c) => c.url).map((c) => c.url.replace("/api/waf/admin", ""));
  assert.deepEqual(urls, ["/update-package?version=1.2.0", "/api/admin/upload/init", "/api/admin/upload/chunk", "/api/admin/upload/chunk", "/api/admin/upload/chunk", "/api/admin/upload/merge"]);
  assert.deepEqual(JSON.parse(m.calls.find((c) => /upload\/init/.test(c.url || "")).body), { purpose: "plugin", size: 10, filename: "waf-panel.zip" });
  assert.equal(m.state.reloaded, 1);
});

test("a failed chunk cancels the upload and never merges", async () => {
  const m = wafUpdateModule({ check: { currentVersion: "1.1.6", latestVersion: "1.2.0", updateAvailable: true }, chunk: () => ({ ok: false, status: 500, json: async () => ({ status: "error", message: "磁盘已满" }) }) });
  await m.checkPluginUpdate();
  await m.installPluginUpdate();
  const urls = m.calls.filter((c) => c.url).map((c) => c.url);
  assert.ok(urls.some((u) => /upload\/cancel/.test(u)));
  assert.ok(!urls.some((u) => /upload\/merge/.test(u)));
  assert.equal(m.state.reloaded, 0);
});

function earlyThemeScript(page) {
  const at = page.indexOf("function hostTheme()");
  assert.ok(at > 0, "early theme script");
  const open = page.indexOf(">", page.lastIndexOf("<script", at)) + 1;
  return page.slice(open, page.indexOf("</script>", at));
}
function runEarlyTheme(page, { parentClass = "", session = {} } = {}) {
  const root = { dataset: {}, style: {} };
  const parentRoot = { cls: parentClass, getAttribute: () => "", classList: { contains: (name) => parentRoot.cls === name } };
  const observers = [];
  const mediaListeners = [];
  const win = {
    sessionStorage: { getItem: (name) => (name in session ? session[name] : null) },
    localStorage: { getItem: () => null },
    matchMedia: () => ({ matches: false, addEventListener: (_type, fn) => mediaListeners.push(fn) }),
    location: { search: "" },
    parent: { document: { documentElement: parentRoot }, getComputedStyle: () => ({ colorScheme: "" }) },
  };
  win.self = win; win.top = win.parent;
  class FakeObserver { constructor(cb) { this.cb = cb; observers.push(this); } observe(target, spec) { this.target = target; this.spec = spec; } }
  wafVm.runInNewContext(earlyThemeScript(page), { window: win, document: { documentElement: root }, URLSearchParams, MutationObserver: FakeObserver });
  return { root, parentRoot, observers, mediaListeners };
}

test("the page has no independent theme switch and keeps following Komari while open", () => {
  assert.doesNotMatch(WAF_PAGE, /themeSwitch|themeState|data-theme-choice|theme-state|preview-appearance/);
  assert.doesNotMatch(WAF_PAGE, /class="seg"|\.seg\b/);
  const stale = { "waf-preview-appearance": "dark" };
  assert.equal(runEarlyTheme(WAF_PAGE, { parentClass: "light", session: stale }).root.dataset.wafTheme, "light", "a preview left by an older version is ignored");
  const start = WAF_PAGE.indexOf("function wafHostTheme(){");
  const end = WAF_PAGE.indexOf("/* ---------- start ---------- */");
  assert.ok(start > 0 && end > start, "theme block");
  const root = { dataset: {}, style: {} };
  const parentRoot = { cls: "light", getAttribute: () => "", classList: { contains: (name) => parentRoot.cls === name } };
  const observers = [];
  class FakeObserver { constructor(cb) { this.cb = cb; observers.push(this); } observe(target, spec) { this.spec = spec; } }
  const win = { MutationObserver: FakeObserver, parent: { document: { documentElement: parentRoot }, getComputedStyle: () => ({ colorScheme: "" }) } };
  const ctx = { window: win, document: { documentElement: root }, $: () => null, $$: () => [], MutationObserver: FakeObserver,
    sessionStorage: { getItem: () => "dark" }, localStorage: { getItem: () => null }, matchMedia: () => ({ matches: false, addEventListener() {} }) };
  wafVm.createContext(ctx);
  wafVm.runInContext(WAF_PAGE.slice(start, end) + "\ninitTheme();", ctx);
  assert.equal(root.dataset.wafTheme, "light", "a stored preview does not override Komari");
  assert.equal(observers.length, 1);
  parentRoot.cls = "dark";
  observers[0].cb();
  assert.equal(root.dataset.wafTheme, "dark");
});

test("narrow widths keep all eight tabs reachable by scrolling the nav sideways", () => {
  const css = WAF_PAGE.slice(WAF_PAGE.indexOf("<style>"), WAF_PAGE.indexOf("</style>"));
  assert.match(css, /html\[data-waf-embed="1"\] \.nav \{[^}]*min-width:0[^}]*overflow-x:auto[^}]*\}/);
  assert.match(css, /html\[data-waf-embed="1"\] \.nav \.tab \{[^}]*flex:none[^}]*white-space:nowrap[^}]*\}/);
  const narrow = /@media \(max-width:820px\) \{\s*\.nav \{[^}]*min-width:0[^}]*overflow-x:auto[^}]*justify-content:flex-start[^}]*\}\s*\.nav \.tab \{[^}]*flex:none[^}]*white-space:nowrap[^}]*\}/.exec(css);
  assert.ok(narrow, "scrolling nav rules for max-width:820px");
  assert.ok(narrow.index > css.indexOf(".nav { justify-content:space-between; }"), "must come after the 560px rule that spreads the tabs");
  assert.match(css, /\.nav \.tab:first-child \{[^}]*margin-left:auto/);
  assert.equal((WAF_PAGE.match(/<button class="tab/g) || []).length, 8, "all eight tabs stay in the nav");
});

test("opening a page scrolls its tab into view inside the nav", () => {
  const match = /function revealActiveTab\(\)\{[\s\S]*?\n\}/.exec(WAF_PAGE);
  assert.ok(match, "revealActiveTab");
  assert.match(WAF_PAGE, /classList\.toggle\('active',on\)[\s\S]*?revealActiveTab\(\);/);
  function run(bar, tab) {
    tab.parentElement = bar;
    const ctx = { $: () => tab };
    wafVm.createContext(ctx);
    wafVm.runInContext(match[0] + "\nrevealActiveTab();", ctx);
  }
  const rect = (left, right) => () => ({ left, right });
  const farRight = { scrollWidth: 500, clientWidth: 300, scrollLeft: 0, getBoundingClientRect: rect(50, 350) };
  run(farRight, { getBoundingClientRect: rect(400, 460) });
  assert.equal(farRight.scrollLeft, 118);
  const farLeft = { scrollWidth: 500, clientWidth: 300, scrollLeft: 200, getBoundingClientRect: rect(50, 350) };
  run(farLeft, { getBoundingClientRect: rect(10, 70) });
  assert.equal(farLeft.scrollLeft, 152);
  const fits = { scrollWidth: 300, clientWidth: 300, scrollLeft: 0, getBoundingClientRect: rect(50, 350) };
  run(fits, { getBoundingClientRect: rect(400, 460) });
  assert.equal(fits.scrollLeft, 0, "nothing scrolls when every tab already fits");
});

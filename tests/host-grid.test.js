"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const page = fs.readFileSync(path.join(__dirname, "../pages/admin.html"), "utf8");
const block = /<script id="host-grid-fix">([\s\S]*?)<\/script>/.exec(page);

function fakeHost({ standalone = false, blocked = false } = {}) {
  const appended = [];
  const doc = {
    head: { appendChild(element) { appended.push(element); } },
    getElementById(id) { return appended.find((element) => element.id === id) || null; },
    createElement(tagName) {
      return { tagName, id: "", textContent: "", remove() { const index = appended.indexOf(this); if (index >= 0) appended.splice(index, 1); } };
    },
  };
  const listeners = {};
  const win = { addEventListener(type, listener) { listeners[type] = listener; } };
  win.parent = standalone ? win : blocked ? { get document() { throw new Error("blocked a frame with another origin"); } } : { document: doc };
  return { win, appended, listeners };
}

function run(host) {
  vm.runInNewContext(block[1], { window: host.win });
  return host;
}

// Komari 1.6.2 turns its sidebar into the desktop style from 768px, but its Radix grid only gets two columns from
// 1024px. In between, the content column is sized by the iframe's 300px intrinsic width, so the plugin page is
// squeezed to 300px and pushed to the right edge (desktop mode on a phone is 980px wide).
test("the page ships a host grid fix that is valid script", () => {
  assert.ok(block, "script#host-grid-fix");
  assert.doesNotThrow(() => new Function(block[1]));
});

test("keeps Komari's two column admin layout between 768px and 1023px while the page is open", () => {
  const { appended } = run(fakeHost());
  assert.equal(appended.length, 1);
  assert.equal(appended[0].id, "plugin-host-grid-fix");
  assert.match(appended[0].textContent, /@media\s*\(min-width:\s*768px\)\s*and\s*\(max-width:\s*1023\.98px\)/);
  assert.match(appended[0].textContent, /\.km-admin-layout\s*\{[^}]*grid-template-columns:\s*auto\s+1fr\s*!important/);
});

test("adds the rule once and removes it when the page unloads", () => {
  const host = fakeHost();
  run(host);
  run(host);
  assert.equal(host.appended.length, 1);
  assert.equal(typeof host.listeners.pagehide, "function");
  host.listeners.pagehide();
  assert.equal(host.appended.length, 0);
});

test("does nothing outside Komari's iframe and never throws when the host cannot be reached", () => {
  const alone = run(fakeHost({ standalone: true }));
  assert.equal(alone.appended.length, 0);
  assert.equal(Object.keys(alone.listeners).length, 0);
  assert.doesNotThrow(() => run(fakeHost({ blocked: true })));
});

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');

test('plugin update links to this repository', () => {
  const html = fs.readFileSync(`${__dirname}/../pages/admin.html`, 'utf8');
  const card = html.slice(html.indexOf('插件更新</h'), html.indexOf('插件更新</h') + 500);
  assert.ok(card.includes('href="https://github.com/chrimast/komari-plugin-waf"'));
});

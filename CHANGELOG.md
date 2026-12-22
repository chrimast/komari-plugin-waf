# Changelog

## [1.1.12] - 2026-12-22

- 节点与安装、插件与安全页面补齐卡片间距，收紧自动封禁页面网格间距。

## [1.1.11] - 2026-12-22

- 在插件更新栏添加 WAF 的 GitHub 仓库链接。

## [1.1.10] - 2026-12-16

- Change: IPs from the same place (country, region and city) now share one red dot on the dashboard map. Hovering shows every IP with its count, most attacks first; clicking opens a scrollable list with the last attack time of each IP. The dot size follows the group total.

## [1.1.9] - 2026-12-16

- Fix: scrolling the dashboard no longer lets the map slide over the navigation bar; the map now has its own stacking context.
- Fix: hovering a red dot on the dashboard map now shows the country name, block count and IP. The dots are smaller and more transparent so the country underneath stays visible.

## [1.1.8] - 2026-12-15

- Fix: on narrow screens the eight navigation tabs no longer get cut off; the tab row scrolls sideways so "插件与安全" and the other last tabs can be reached by swiping. The tab you open is scrolled into view.
- Removed the page-only theme switch (跟随 / 亮色 / 暗色) from the top bar. The page always follows the Komari theme, reacts when Komari switches, and ignores any preview saved by an older version.

## [1.1.7] - 2026-12-15

- New: the plugin update is now visible from every page. A silent check at load shows a "有新版本 vX" chip in the top bar (click to open the update page) and a red dot on the "插件与安全" tab; the update page shows the install button straight away.
- Fix: a failed start-up check stays silent instead of showing an error.

## [1.1.6] - 2026-12-15

- Fix: the plugin page was squeezed to a 300px column and pushed to the right edge, with a large blank area beside Komari's sidebar, when the browser window was 768px to 1023px wide (a phone in desktop-site mode is about 980px). Komari 1.6.2 switches its sidebar to the desktop style from 768px but only gets its two-column admin layout from 1024px, so the iframe's 300px intrinsic width sized the content column. While the page is open it now keeps Komari's two-column layout in that range, and removes the rule when the page unloads.

## [1.1.5] - 2026-12-14

- Fix: the dashboard map showed only red dots on a grey background with an "API KEY REQUIRED" watermark. CARTO's public tiles now return that placeholder for every request.
- The map is now a bundled vector world map (`pages/world.js`, country outlines from cf-monitor's `world.zh.json`, Antarctica removed). No online tiles, no key, no external network needed. It is a fixed view of the whole world (no zoom buttons, wheel, drag or touch zoom) that refits when the window is resized. Hovering a country shows its Chinese name and block count; countries with blocks are tinted. Light and dark themes are both styled.
- The map is 620px high by default (460px under 900px wide, 360px under 600px). The old unconditional 440px rule that overrode the responsive heights is gone.
- `.card` no longer adds a bottom margin.

## [1.1.4] - 2026-12-13

- Fix: the auto-ban page showed "读不到数据" on a connected agent. The agent crashed with HTTP 500 when `fail2ban-client` was not installed (fixed in waf-panel 1.0.1, which now reports "未安装 fail2ban" instead). The page now shows the agent's own error message, and a clear banner when fail2ban is missing.
- Upgrade the node (「升级」) to get agent 1.0.1.

## [1.1.3] - 2026-12-13

- Fix: every agent showed "证书不符" even right after a fresh install. Komari's TLS runtime has no `getPeerCertificate`, so the plugin could never read the peer certificate and always reported a fingerprint mismatch. Under Komari the connection is now accepted when Komari itself verified the handshake against the agent certificate stored by the plugin (the only trust root), the stored certificate matches the recorded SHA-256 fingerprint, and the runtime reports the connection as authorized. Outside Komari the peer fingerprint is still compared directly.
- Fix: after an uninstall (or any finished job) the "已装 Agent" badges in the install wizard stayed until the page was refreshed. The machine list and node table now reload when a job finishes or a record is removed.

## [1.1.2] - 2026-12-13

- Fix: agents showed "TLS handshake failed ... x509: certificate has expired or is not yet valid". Komari's TLS runtime ignores `rejectUnauthorized` and always verifies the certificate chain, so the earlier self-signed certificate (no SAN, validity taken from the target machine's clock) could never pass.
- The agent certificate now names the address Komari connects to (SAN), has a fixed validity window (2020-01-01 to 2120-01-01, independent of the machine clock), and is stored in the plugin and used as the trust root. The SHA-256 pin is still checked.
- Click "升级" on every node installed by 1.1.0 or 1.1.1: it regenerates the certificate and stores it. Nodes without a stored certificate show a clear message instead of a handshake error.

## [1.1.1] - 2026-12-12

- Fix: saved agent tokens could not be read back ("无法解密已保存的 Agent Token") and the crypto self-check failed. Tokens are now stored as plain strings in the 0600 plugin storage file, like KNS, and the key file is gone. The self-check now tests that the storage directory is writable.
- Nodes added by 1.1.0 keep an unreadable encrypted token; click "升级" on the node to fetch a fresh token.
- Agent versions are now semantic versions read from waf-panel's `VERSION` file (current: 1.0.0) instead of commit hashes.

## [1.1.0] - 2026-12-12

- Install from a Komari machine is now the only way to add an agent; manual add is removed.
- Remote agent upgrade and uninstall through Komari remote execution. Uninstall removes the node only after the machine confirms it.
- The agent generates its own token and a certificate; the plugin talks to it over HTTPS and pins the certificate fingerprint, so the agent port does not need a source-IP allowlist. Internal-network agents are allowed.
- Fixes "installed but the token could not be restored": the token is read back from the install task result, and unclear results are marked for retry.
- The console now uses the KNS layout (sidebar, top bar, light/dark/embedded).

## [1.0.0] - 2026-12-12

- First release: waf-panel console as a Komari plugin. Manage waf-panel agents on many machines: dashboard, attack logs, bans, IP lists, ASN bans, geo rules, auto-ban (fail2ban) and block pages.
- Agent tokens are encrypted at rest and never returned; only a fixed list of agent actions can be forwarded; Komari administrators only.
- Install the agent from a Komari machine through Komari remote execution; the node is added automatically when the task succeeds.
- Online update from GitHub Releases with SHA-256 verification.

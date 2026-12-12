# Changelog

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

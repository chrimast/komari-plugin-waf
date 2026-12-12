# Changelog

## [1.0.0] - 2026-12-12

- First release: waf-panel console as a Komari plugin. Manage waf-panel agents on many machines: dashboard, attack logs, bans, IP lists, ASN bans, geo rules, auto-ban (fail2ban) and block pages.
- Agent tokens are encrypted at rest and never returned; only a fixed list of agent actions can be forwarded; Komari administrators only.
- Install the agent from a Komari machine through Komari remote execution; the node is added automatically when the task succeeds.
- Online update from GitHub Releases with SHA-256 verification.

"use strict";

// Only these Agent endpoints can be reached through the plugin; they are the ones waf-panel's own console uses.
const GET_ACTIONS = new Set(["asn_lookup", "autoban_catalog", "autoban_config", "autoban_status", "blacklist", "blocks", "dashboard", "geo_config", "log_detail", "logs", "map", "page_get", "pages", "rules"]);
const POST_ACTIONS = new Set(["asn_block", "autoban_ban", "autoban_config", "autoban_filter_test", "autoban_preview", "autoban_restart", "autoban_unban", "autoban_validate", "blacklist_add", "blacklist_remove", "blacklist_state", "cc_config", "geo_config", "log_ban", "page_save", "reload", "rule_toggle", "unblock"]);
const JAIL_STATUS = /^autoban_jails\/([A-Za-z0-9_.@-]{1,64})\/status$/;

module.exports = { GET_ACTIONS, POST_ACTIONS, JAIL_STATUS };

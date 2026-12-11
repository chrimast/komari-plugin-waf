"use strict";

const wafPlugin = require("./waf/index");

function load() { return wafPlugin.load(); }
function unload() { return wafPlugin.unload(); }

"use strict";

// The script Komari runs as root on the target machine. It wraps waf-panel's own install.sh (agent mode),
// switches the agent to HTTPS with a self-signed certificate, and reports what the plugin needs
// (token, certificate fingerprint, version) on one WAFPLUGIN_INFO line. Nothing secret travels in the command.
// Written without shell parameter braces so it can live inside a template literal.

const REMOTE_SCRIPT = String.raw`#!/bin/bash
ACTION="$1"; PORT="$2"; REMOVE_AUTOBAN="$3"; HOST="$4"
PREFIX=/opt/waf-panel
[ -n "$WAF_PLUGIN_PREFIX" ] && PREFIX="$WAF_PLUGIN_PREFIX"
UNIT=/etc/systemd/system/waf-panel.service
[ -n "$WAF_PLUGIN_UNIT" ] && UNIT="$WAF_PLUGIN_UNIT"
INSTALLER_URL=https://raw.githubusercontent.com/chrimast/waf-panel/main/install.sh
[ -n "$WAF_PLUGIN_INSTALLER_URL" ] && INSTALLER_URL="$WAF_PLUGIN_INSTALLER_URL"
SERVICE=waf-panel
TLS_DIR="$PREFIX/tls"
export DEBIAN_FRONTEND=noninteractive
say() { printf '[waf-plugin] %s\n' "$*"; }
die() { printf '[waf-plugin] 错误: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "需要 root 权限"
case "$ACTION" in install|upgrade|uninstall) ;; *) die "未知操作" ;; esac
case "$PORT" in ''|*[!0-9]*) die "端口无效" ;; esac
if [ "$ACTION" != uninstall ]; then case "$HOST" in ''|*[!0-9A-Za-z.:-]*) die "Agent 地址无效" ;; esac; fi
[ "$PORT" -ge 1024 ] && [ "$PORT" -le 65535 ] || die "端口无效"
case "$PREFIX" in */waf-panel) ;; *) die "安装目录无效" ;; esac

if [ "$ACTION" = uninstall ]; then
  say "停止并移除 waf-panel 服务"
  systemctl disable --now waf-panel >/dev/null 2>&1 </dev/null || true
  rm -f "$UNIT"
  systemctl daemon-reload >/dev/null 2>&1 </dev/null || true
  if [ "$REMOVE_AUTOBAN" = 1 ]; then
    say "移除自动封禁的 fail2ban 配置"
    rm -f /etc/fail2ban/jail.d/waf-panel-* /etc/fail2ban/filter.d/waf-panel-* /etc/fail2ban/action.d/waf-panel-*
    if command -v fail2ban-client >/dev/null 2>&1; then fail2ban-client reload >/dev/null 2>&1 </dev/null || true; fi
  fi
  rm -rf "$PREFIX"
  [ ! -e "$PREFIX" ] || die "无法删除 $PREFIX"
  say "已卸载。1Panel 的 WAF 规则、黑白名单和拦截页没有改动。"
  echo "WAFPLUGIN_UNINSTALLED=1"
  exit 0
fi

command -v curl >/dev/null 2>&1 || die "缺少 curl，请先安装"
command -v systemctl >/dev/null 2>&1 || die "当前系统不支持 systemd"
if [ "$ACTION" = upgrade ] && [ ! -f "$PREFIX/.env" ]; then die "这台机器上没有已安装的 waf-panel agent"; fi
TMP=$(mktemp -d) || die "无法创建临时目录"
trap 'rm -rf "$TMP"' EXIT

say "下载官方安装脚本"
curl -fsSL --max-time 60 "$INSTALLER_URL" -o "$TMP/install.sh" || die "无法下载官方安装脚本"
say "运行官方安装脚本（agent 模式，端口 $PORT）"
if ! bash "$TMP/install.sh" --role agent --port "$PORT" -y >"$TMP/install.log" 2>&1 </dev/null; then
  tail -n 25 "$TMP/install.log" >&2
  die "官方安装脚本失败（常见原因：未装 1Panel / OpenResty / Docker）"
fi

say "启用 HTTPS（自签证书）"
if ! command -v openssl >/dev/null 2>&1; then apt-get install -y openssl >/dev/null 2>&1 </dev/null || true; fi
command -v openssl >/dev/null 2>&1 || die "缺少 openssl，无法启用 HTTPS"
mkdir -p "$TLS_DIR" && chmod 700 "$TLS_DIR" || die "无法创建证书目录"
# Komari verifies the certificate itself (it ignores rejectUnauthorized), so the certificate must have a
# SAN for the address Komari connects to and a validity window that does not depend on this machine's clock.
case "$HOST" in *[!0-9.]*) case "$HOST" in *:*) SAN="IP:$HOST"; CHECK=-checkip ;; *) SAN="DNS:$HOST"; CHECK=-checkhost ;; esac ;; *) SAN="IP:$HOST"; CHECK=-checkip ;; esac
NEED_CERT=1
if [ -s "$TLS_DIR/agent.crt" ] && [ -s "$TLS_DIR/agent.key" ] && [ -f "$TLS_DIR/.cert-v2" ]; then
  if openssl x509 -in "$TLS_DIR/agent.crt" -noout $CHECK "$HOST" 2>/dev/null </dev/null | grep -q 'does match'; then NEED_CERT=0; fi
fi
if [ "$NEED_CERT" = 1 ]; then
  say "生成证书（地址 $HOST）"
  printf '%s\n' '[ca]' 'default_ca=CA' '[CA]' "database=$TMP/index.txt" "new_certs_dir=$TMP" "serial=$TMP/serial" 'default_md=sha256' 'policy=pol' 'unique_subject=no' 'x509_extensions=ext' '[pol]' 'commonName=supplied' '[ext]' 'basicConstraints=critical,CA:TRUE' 'keyUsage=digitalSignature,keyCertSign' 'extendedKeyUsage=serverAuth' "subjectAltName=$SAN,IP:127.0.0.1" > "$TMP/ca.cnf"
  : > "$TMP/index.txt"; echo 01 > "$TMP/serial"
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$TLS_DIR/agent.key" >/dev/null 2>&1 </dev/null || die "生成证书私钥失败"
  openssl req -new -key "$TLS_DIR/agent.key" -subj "/CN=waf-panel-agent" -out "$TMP/agent.csr" >/dev/null 2>&1 </dev/null || die "生成证书请求失败"
  openssl ca -batch -selfsign -notext -config "$TMP/ca.cnf" -in "$TMP/agent.csr" -keyfile "$TLS_DIR/agent.key" -startdate 20200101000000Z -enddate 21200101000000Z -out "$TLS_DIR/agent.crt" >"$TMP/ca.log" 2>&1 </dev/null || { tail -n 5 "$TMP/ca.log" >&2; die "签发证书失败"; }
  : > "$TLS_DIR/.cert-v2"
fi
chmod 600 "$TLS_DIR/agent.key"; chmod 644 "$TLS_DIR/agent.crt"
sed -i -E 's# --ssl-(keyfile|certfile) [^ ]+##g' "$UNIT"
sed -i -E "s#^(ExecStart=.*uvicorn main:app.*)\$#\\1 --ssl-keyfile $TLS_DIR/agent.key --ssl-certfile $TLS_DIR/agent.crt#" "$UNIT"
grep -q -- '--ssl-keyfile' "$UNIT" || die "无法把 HTTPS 参数写入服务配置"
systemctl daemon-reload </dev/null || die "systemctl daemon-reload 失败"
systemctl restart "$SERVICE" </dev/null || die "服务重启失败"

TOKEN=$(python3 - "$PREFIX/.env" <<'PY'
import pathlib, shlex, sys
for line in pathlib.Path(sys.argv[1]).read_text().splitlines():
    if line.startswith("WAF_AGENT_TOKEN="):
        try:
            print(shlex.split(line, posix=True)[0].split("=", 1)[1])
        except (IndexError, ValueError):
            pass
        break
PY
)
[ -n "$TOKEN" ] || die "无法读取 Agent Token"
OK=0
for _ in $(seq 1 25); do
  if curl -ksf --max-time 3 -H "Authorization: Bearer $TOKEN" "https://127.0.0.1:$PORT/agent/health" >/dev/null 2>&1 </dev/null; then OK=1; break; fi
  sleep 1
done
if [ "$OK" != 1 ]; then journalctl -u "$SERVICE" -n 20 --no-pager >&2 2>/dev/null </dev/null || true; die "HTTPS 健康检查失败"; fi
FILE_FP=$(openssl x509 -in "$TLS_DIR/agent.crt" -noout -fingerprint -sha256 | cut -d= -f2)
LIVE_FP=$(echo | openssl s_client -connect "127.0.0.1:$PORT" 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2)
[ -n "$FILE_FP" ] && [ "$FILE_FP" = "$LIVE_FP" ] || die "服务出示的证书与证书文件不一致"
VERSION_URL=$(printf %s "$INSTALLER_URL" | sed 's#install\.sh$#VERSION#')
VERSION=$(curl -fsSL --max-time 10 "$VERSION_URL" 2>/dev/null </dev/null | tr -d ' \r\n' | head -c 20)
case "$VERSION" in [0-9]*.[0-9]*.[0-9]*) ;; *) VERSION= ;; esac
INFO=$(WAF_PORT="$PORT" WAF_FP="$FILE_FP" WAF_TOKEN="$TOKEN" WAF_VERSION="$VERSION" WAF_CRT="$TLS_DIR/agent.crt" python3 - <<'PY'
import base64, json, os
print(json.dumps({"port": int(os.environ["WAF_PORT"]), "token": os.environ["WAF_TOKEN"], "fingerprint": os.environ["WAF_FP"], "version": os.environ["WAF_VERSION"], "cert": base64.b64encode(open(os.environ["WAF_CRT"], "rb").read()).decode()}, separators=(",", ":")))
PY
)
say "完成：HTTPS 已启用"
echo "WAFPLUGIN_INFO=$INFO"
`;

function buildRemoteCommand(action, options) {
  const settings = options || {};
  if (!["install", "upgrade", "uninstall"].includes(action)) throw new Error("invalid_action");
  const port = Number(settings.port);
  if (!Number.isInteger(port) || port < 1024 || port > 65535) throw new Error("invalid_port");
  const remove = settings.removeAutoban === true ? "1" : "0";
  const host = String(settings.host == null ? "" : settings.host);
  if (action !== "uninstall" && !/^[0-9A-Za-z.:-]{1,253}$/.test(host)) throw new Error("invalid_host");
  const encoded = Buffer.from(REMOTE_SCRIPT, "utf8").toString("base64");
  // The script goes to a temp file so the installer cannot swallow it from stdin.
  return "f=$(mktemp) && printf %s '" + encoded + "' | base64 -d > \"$f\" && bash \"$f\" " + action + " " + port + " " + remove + (host ? " " + host : "") + "; rc=$?; rm -f \"$f\"; exit $rc";
}

module.exports = { REMOTE_SCRIPT, buildRemoteCommand };

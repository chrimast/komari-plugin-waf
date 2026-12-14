# Komari WAF 总控

把 [waf-panel](https://github.com/chrimast/waf-panel) 的总控界面做成 Komari 插件。本插件只做管理台，不含任何防火墙逻辑；目标机器上仍运行 waf-panel 的 **agent** 角色。

## 做了什么
- 节点：只能从 Komari 机器安装，不再手动添加。支持远程安装、升级、卸载，以及连接检测和移除记录。
- 安全：插件到 Agent 走 HTTPS。Agent 的自签证书写明连接地址（SAN）、有效期固定为 2020–2120（不受机器时钟影响），安装时经 Komari 通道取回并保存为信任根，并核对证书指纹：Komari 的 TLS 运行时只信任这张证书，指纹不符或握手未通过就拒绝、不发送令牌。因此不必限制 Agent 端口的来源 IP。Agent 令牌由 Agent 在机器上生成，经 Komari 任务结果取回，保存在权限 0600 的插件存储里（与 KNS 相同），页面不回显。
- 内网 Agent：安装时可填内网地址，由 Komari 所在机器直连。
- 转发：仪表盘、攻击日志、封禁、IP 黑白名单、ASN 封禁、自动封禁（fail2ban）、拦截页面，原样转发到 Agent 的 `/agent/api/*`。
- 只允许一份固定的操作清单（见 `waf/actions.js`），其余路径一律拒绝。
- 仅 Komari 管理员可用；写请求要求同源 Origin，Agent 的重定向不跟随。
- 页面布局与 KNS 插件一致，支持浅色、深色和嵌入 Komari。
- 插件需要 Komari 的机器列表和远程执行权限（`allowSystemRPC`）。

## 与 cf-monitor 的关系
两者各自独立，都只依赖 Agent 的 `/agent/health` 与 `/agent/api/*`。本插件不修改 waf-panel 和 cf-monitor，Agent 协议保持不变。

## 安装插件
1. 从 [Releases](https://github.com/chrimast/komari-plugin-waf/releases) 下载 `waf-panel.zip`（可用同名 `.sha256` 校验），在 Komari 的插件管理里上传。
2. 打开插件页面「WAF 总控」→「节点」。

## 安装、升级、卸载 Agent
在「节点与安装」里：
1. **安装**：选在线的 Komari 机器，确认端口（默认 10087，内网机器可改地址），点安装。插件通过 Komari 远程执行 waf-panel 官方 `install.sh --role agent`，成功后自动加入节点并检测。机器需 root，且已装 1Panel、OpenResty、Docker，使用 systemd。Komari 要求二次验证时填 2FA 验证码。
2. **升级**：节点表里点「升级」，在原机器和端口上重跑安装并更新版本。证书若变化会在任务说明里提示。
3. **卸载**：点「卸载」，机器确认已卸载后才删除节点记录，可选同时清理自动封禁文件。
4. **移除记录**：只删插件里的记录，不动机器。

## 在线更新
「节点」页的「插件更新」会检查 GitHub 最新发布，下载并校验 SHA-256 后由 Komari 替换并重启插件。

## 测试
`node --test tests/*.test.js`

## 已知限制
- 不再有「本机」节点：本机也要装一个 agent。
- 仪表盘地图是内置的矢量世界地图（`pages/world.js`，约 190 KB），不加载任何在线瓦片，无需外网、无需 key。固定显示整个世界，没有缩放按钮，也不响应滚轮、拖动和触摸缩放；窗口变化时自动适配。鼠标移到国家上会显示中文名和拦截次数，有拦截记录的国家会着色。国家轮廓数据取自 cf-monitor 的 `world.zh.json`（MIT），已去掉南极洲。原来的 CARTO 瓦片对所有请求只返回 “API KEY REQUIRED” 占位图，OpenStreetMap 在国内又不稳定，所以改成了本地矢量。
- 总控登录密码由 Komari 管理员登录取代，页面里不再有密码修改。
- 安装脚本取自 waf-panel 的 `main` 分支，各机器装到的版本随其变化。
- 1.1.0 / 1.1.1 装的节点证书无法通过 Komari 校验（TLS handshake failed … x509）：点节点的「升级」重新生成证书并取回令牌；1.0.0 版本添加的旧节点（HTTP + 令牌）仍可管理，但没有证书固定，也不能远程升级或卸载；请重新用「从 Komari 机器安装」装一次。
- 本版本在测试中用模拟的 Komari 与 Agent 验证，尚未在真实 Komari 和真实机器上完整跑过。

# Komari WAF 总控

把 [waf-panel](https://github.com/chrimast/waf-panel) 的总控界面做成 Komari 插件。本插件只做管理台，不含任何防火墙逻辑；目标机器上仍运行 waf-panel 的 **agent** 角色。

## 做了什么
- 节点：添加、检测、删除 Agent（地址 + Token）。Token 用 AES-256-GCM 加密保存，页面不再回显。
- 转发：仪表盘、攻击日志、封禁、IP 黑白名单、ASN 封禁、自动封禁（fail2ban）、拦截页面，原样转发到 Agent 的 `/agent/api/*`。
- 只允许一份固定的操作清单（见 `waf/actions.js`），其余路径一律拒绝；不会转发 `password`、`nodes` 等总控自己的接口。
- 仅 Komari 管理员可用；写请求要求同源 Origin，Agent 的重定向不跟随。
- 插件需要 Komari 的机器列表和远程执行权限（`allowSystemRPC`）。

## 与 cf-monitor 的关系
两者各自独立，都只依赖 Agent 的 `/agent/health` 与 `/agent/api/*`。本插件不修改 waf-panel 和 cf-monitor，Agent 协议保持不变。

## 安装插件
1. 从 [Releases](https://github.com/chrimast/komari-plugin-waf/releases) 下载 `waf-panel.zip`（可用同名 `.sha256` 校验），在 Komari 的插件管理里上传。
2. 打开插件页面「WAF 总控」→「节点」。

## 添加 Agent
- **从 Komari 机器安装**：在「从 Komari 机器安装」里选机器和端口（默认 10087），插件通过 Komari 远程执行 waf-panel 官方 `install.sh --role agent`，成功后自动加入节点。机器需 root，且已装 1Panel、OpenResty、Docker，使用 systemd。Komari 要求二次验证时填 2FA 验证码。
- **手动添加**：已有的 Agent 直接填地址和 Token。

## 在线更新
「节点」页的「插件更新」会检查 GitHub 最新发布，下载并校验 SHA-256 后由 Komari 替换并重启插件。

## 测试
`node --test tests/*.test.js`

## 已知限制
- 不再有「本机」节点：本机也要装一个 agent 再添加。
- 地图底图仍从 cartocdn 加载，浏览器需能访问外网。
- 总控登录密码改由 Komari 管理员登录取代，页面里不再有密码修改。
- 安装时 Agent Token 会作为命令行参数出现在远程命令里（Komari 任务记录与进程列表可见）。安装后请用防火墙限制 Agent 端口的来源 IP；Agent 为明文 HTTP，仅靠 Token 认证。
- 没有远程卸载，卸载请在目标机器上手动处理。
- 安装脚本取自 waf-panel 的 `main` 分支，各机器装到的版本随其变化。

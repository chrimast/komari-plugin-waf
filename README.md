# Komari WAF 总控

把 [waf-panel](https://github.com/chrimast/waf-panel) 的总控界面做成 Komari 插件。本插件只做管理台，不含任何防火墙逻辑；目标机器上仍运行 waf-panel 的 **agent** 角色。

## 做了什么
- 节点：添加、检测、删除 Agent（地址 + Token）。Token 用 AES-256-GCM 加密保存，页面不再回显。
- 转发：仪表盘、攻击日志、封禁、IP 黑白名单、ASN 封禁、自动封禁（fail2ban）、拦截页面，原样转发到 Agent 的 `/agent/api/*`。
- 只允许一份固定的操作清单（见 `waf/actions.js`），其余路径一律拒绝；不会转发 `password`、`nodes` 等总控自己的接口。
- 仅 Komari 管理员可用；写请求要求同源 Origin，Agent 的重定向不跟随。

## 与 cf-monitor 的关系
两者各自独立，都只依赖 Agent 的 `/agent/health` 与 `/agent/api/*`。本插件不修改 waf-panel 和 cf-monitor，Agent 协议保持不变。

## 安装
1. `python3 scripts/package.py` 生成 `dist/waf-panel.zip`，在 Komari 里上传插件。
2. 每台目标机器按 waf-panel 的 agent 方式安装，记下地址和 Token。
3. 打开插件页面，在「节点」里添加。

## 测试
`node --test tests/*.test.js`

## 已知限制
- 不再有「本机」节点：本机也要装一个 agent 再添加。
- 地图底图仍从 cartocdn 加载，浏览器需能访问外网。
- 总控登录密码改由 Komari 管理员登录取代，页面里不再有密码修改。

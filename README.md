# AI Team Monitor

本地运行的 AI 团队监控平台：监控多个智能体的工作状态、任务执行、事件流和异常告警。

## 功能

- 多智能体独立身份认证（JWT + HMAC-SHA256 签名事件接收）
- 事件去重、断线补传（批量 replay）
- WebSocket 实时推送
- 任务中心、智能体面板、事件时间线、告警、审计、统计、备份恢复

## 技术栈

- 后端：Node.js 24 + TypeScript + Fastify 5，SQLite（`node:sqlite` 内置）
- 前端：React 18 + Vite 6 + React Router 6

## 快速开始

```bash
npm install
npm run dev        # 后端 3210 + 前端 5173（开发模式）
```

生产构建：

```bash
npm run build:server
npm run build:web
npm start
```

## 配置

| 环境变量 | 说明 |
|---|---|
| `ATM_ADMIN_TOKEN_SECRET` | 管理员 JWT 签名密钥，至少 32 字符；生产环境必填，否则拒绝启动 |
| `ATM_HOST` | 监听地址，默认 `127.0.0.1`；禁止 `0.0.0.0`，Tailscale 部署填精确接口地址 |
| `ATM_CORS_ORIGINS` | 跨源白名单，逗号分隔；默认不开放 CORS |

测试：`npm test`（另有 `test:security`、`test:sixth`、`test:eighth`）。

## 安全说明

- 默认只监听 `127.0.0.1`，不改防火墙、不建公网入口。
- 密钥走环境变量或 Windows DPAPI 加密的 keystore，SQLite 只存指纹、不存明文密钥。
- `data/`（数据库、密钥库、备份、日志）不进仓库，见 `.gitignore`。

## 文档

- 部署：`docs/DEPLOYMENT.md`
- 实施状态：`docs/IMPLEMENTATION_STATUS.md`

## License

MIT

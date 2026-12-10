# AI Team Monitor — 本地部署文档

## 一、项目概述

AI Team Monitor 是一个本地运行的 AI 团队监控平台，用于监控 Muse A / Muse B 两个独立智能体的工作状态、任务执行、事件流和异常告警。

**当前状态**：本地完整系统已部署运行，Muse A/B 均为**未接入**状态，所有模拟数据均标记为 **DEMO_DATA**。

## 二、技术栈与版本

| 组件 | 技术 | 版本 |
|------|------|------|
| 后端 | Node.js + TypeScript + Fastify | Node v24.11.0, Fastify 5.x |
| 前端 | React 18 + Vite 6 + React Router 6 | React 18.3.1 |
| 数据库 | SQLite（Node.js 内置 node:sqlite） | Node 24 内置 |
| WebSocket | @fastify/websocket | 11.x |
| 认证 | JWT (jsonwebtoken) + HMAC-SHA256 | 9.x |
| 构建 | tsx (开发) + vite (前端构建) | — |

**说明**：使用 Node.js 24 内置的 `node:sqlite` 模块，无需编译原生扩展，避免 Windows 上 better-sqlite3 的编译问题。

## 三、目录结构

```
D:\AI-Team-Monitor\
├── package.json              # 项目配置
├── tsconfig.json             # TypeScript 配置
├── tsconfig.server.json      # 后端 TS 配置
├── server/                   # 后端代码
│   └── src/
│       ├── index.ts          # 主入口
│       ├── config.ts         # 配置
│       ├── db/
│       │   ├── database.ts   # SQLite 连接
│       │   └── migrations.ts # 数据库迁移
│       ├── services/         # 业务服务
│       │   ├── auth.ts       # 身份认证
│       │   ├── hmac.ts       # HMAC 签名验证
│       │   ├── dedup.ts      # 事件去重
│       │   ├── eventService.ts # 事件服务
│       │   ├── taskService.ts  # 任务/智能体服务
│       │   ├── alertService.ts # 告警服务
│       │   ├── statsService.ts # 统计服务
│       │   ├── wsManager.ts  # WebSocket 管理
│       │   └── backup.ts     # 备份服务
│       └── routes/           # API 路由
│           ├── auth.ts       # 认证路由
│           ├── events.ts     # 事件路由
│           ├── tasks.ts      # 任务路由
│           ├── agents.ts     # 智能体路由
│           ├── alerts.ts     # 告警路由
│           ├── audit.ts      # 审计路由
│           ├── stats.ts      # 统计路由
│           └── backup.ts     # 备份路由
├── web/                      # 前端代码
│   ├── index.html
│   ├── vite.config.ts
│   └── src/
│       ├── main.tsx
│       ├── App.tsx
│       ├── api/client.ts     # API 客户端
│       ├── hooks/useWebSocket.ts # WebSocket Hook
│       ├── styles/global.css
│       └── pages/            # 页面组件
│           ├── Login.tsx
│           ├── Dashboard.tsx
│           ├── TaskCenter.tsx
│           ├── AgentPanel.tsx
│           ├── EventTimeline.tsx
│           ├── Alerts.tsx
│           ├── AuditCenter.tsx
│           ├── Stats.tsx
│           └── Backup.tsx
├── scripts/                  # 脚本
│   ├── start.ps1            # Windows 启动脚本
│   ├── stop.ps1             # Windows 停止脚本
│   └── mock-muse.ts         # 模拟 Muse A/B 测试程序
├── tests/                    # 测试
│   └── integration.test.ts   # 集成测试
├── docs/                     # 文档
│   ├── IMPLEMENTATION_STATUS.md
│   └── DEPLOYMENT.md         # 本文档
└── data/                     # 数据目录
    ├── monitor.db            # SQLite 数据库
    ├── backups/              # 备份文件
    └── logs/                 # 运行日志
```

## 四、环境要求

- **操作系统**：Windows 10 Home 64 位（已验证）
- **Node.js**：v24.11.0 或更高（需支持 `node:sqlite`，Node 22+）
- **npm**：11.6.1 或更高
- **内存**：至少 4GB（建议 8GB+）
- **磁盘空间**：至少 1GB

**不需要**：Docker、数据库软件（SQLite 内置）、额外运行时。

## 五、安装与启动

### 5.1 首次安装

```powershell
# 进入项目目录
cd D:\AI-Team-Monitor

# 安装依赖
npm install
```

### 5.2 启动服务

**方法一：使用启动脚本（推荐）**

```powershell
cd D:\AI-Team-Monitor
powershell -ExecutionPolicy Bypass -File scripts\start.ps1
```

**方法二：手动启动**

```powershell
# 终端 1：启动后端
cd D:\AI-Team-Monitor
npm run dev:server

# 终端 2：启动前端
cd D:\AI-Team-Monitor
npm run dev:web
```

**方法三：同时启动（开发模式）**

```powershell
cd D:\AI-Team-Monitor
npm run dev
```

### 5.3 停止服务

```powershell
cd D:\AI-Team-Monitor
powershell -ExecutionPolicy Bypass -File scripts\stop.ps1
```

或手动在终端中按 `Ctrl+C`。

## 六、访问地址

| 服务 | 地址 |
|------|------|
| 监控面板（浏览器） | http://127.0.0.1:5173 |
| 后端 API | http://127.0.0.1:3210/api |
| WebSocket | ws://127.0.0.1:3210/ws |
| 健康检查 | http://127.0.0.1:3210/api/health |

**安全边界**：仅监听 `127.0.0.1`，不修改防火墙，不创建公网入口，不配置 Tailscale 转发。

## 七、使用说明

### 7.1 登录

1. 浏览器打开 http://127.0.0.1:5173
2. 选择 **Muse A** 或 **Muse B** 身份登录
3. 两个身份独立，使用各自的 HMAC 密钥和 JWT 令牌，不可互相冒充

### 7.2 监控面板功能

| 页面 | 功能 |
|------|------|
| 监控总览 | Muse 身份状态、统计概览、最近事件 |
| 任务中心 | 任务列表、状态、进度、优先级 |
| 智能体面板 | 智能体状态、心跳、当前任务 |
| 事件时间线 | 实时事件流、按身份筛选、WebSocket 推送 |
| 异常告警 | 告警列表、确认/解决操作 |
| 审计中心 | A/B 协作审计日志 |
| 历史统计 | 按日统计快照、完成率、失败率 |
| 备份恢复 | 手动备份、备份列表、恢复操作 |

### 7.3 模拟测试

运行模拟 Muse A/B 测试程序，发送带 HMAC 签名的事件：

```powershell
cd D:\AI-Team-Monitor

# 完整测试序列（心跳 + 任务 + 去重 + 补传 + HMAC 失败）
npx tsx scripts/mock-muse.ts

# 仅持续发送心跳
npx tsx scripts/mock-muse.ts --heartbeat

# 仅发送任务事件
npx tsx scripts/mock-muse.ts --task

# 仅测试去重
npx tsx scripts/mock-muse.ts --dedup

# 仅测试断线补传
npx tsx scripts/mock-muse.ts --replay
```

### 7.4 运行集成测试

```powershell
cd D:\AI-Team-Monitor
npx tsx tests/integration.test.ts
```

## 八、数据库

- **路径**：`D:\AI-Team-Monitor\data\monitor.db`
- **引擎**：SQLite（Node.js 内置 node:sqlite）
- **WAL 模式**：已启用（`PRAGMA journal_mode = WAL`）
- **外键约束**：已启用

### 数据表

| 表名 | 说明 |
|------|------|
| muse_identities | Muse A/B 身份、HMAC 密钥、JWT 密钥 |
| events | 事件记录（含 event_id 去重） |
| tasks | 任务记录 |
| task_steps | 任务步骤 |
| agents | 智能体状态 |
| alerts | 告警记录 |
| audit_logs | 审计日志 |
| auth_tokens | 已签发的 JWT 令牌哈希 |
| backup_records | 备份记录 |
| dedup_cache | 去重缓存 |
| stats_snapshots | 统计快照 |

## 九、备份与恢复

### 9.1 自动备份

- **频率**：每 6 小时自动备份一次
- **保留**：14 天
- **路径**：`D:\AI-Team-Monitor\data\backups\`
- **文件格式**：`monitor-YYYY-MM-DDTHH-MM-SS-msZ.db`

### 9.2 手动备份

- **界面操作**：进入"备份恢复"页面，点击"立即备份"
- **API 调用**：`POST http://127.0.0.1:3210/api/backup/create`

### 9.3 恢复

- **界面操作**：在"备份恢复"页面，选择备份文件，点击"恢复"
- **API 调用**：`POST http://127.0.0.1:3210/api/backup/restore`，body: `{"backupFile": "路径"}`

**注意**：恢复操作会关闭当前数据库连接，复制备份文件到数据库路径，然后重新打开。恢复后新产生的数据会丢失（被备份数据覆盖）。

## 十、安全机制

### 10.1 HMAC 签名

Muse A/B 发送事件时，必须携带以下请求头：

| 请求头 | 说明 |
|--------|------|
| `X-Muse-Identity` | 身份标识（muse_a / muse_b） |
| `X-Muse-Timestamp` | 时间戳（秒），允许 ±5 分钟偏差 |
| `X-Muse-Signature` | HMAC-SHA256 签名 |

**签名算法**：`HMAC-SHA256(secret, "{identityKey}.{timestamp}.{rawBody}")`

### 10.2 事件去重

- 客户端生成唯一 `eventId`
- 服务端通过 `dedup_cache` 表 + `events.event_id` UNIQUE 约束双重去重
- 重复事件返回 `{ success: false, reason: "重复事件" }`

### 10.3 断线补传

- `POST /api/events/replay` 批量接收事件
- 同样需要 HMAC 签名验证
- 自动对每条事件进行去重

### 10.4 身份隔离

- Muse A 和 Muse B 使用不同的 HMAC 密钥和 JWT 密钥
- Muse A 的令牌无法通过 Muse B 的验证
- 两个身份的密钥在数据库中独立存储

## 十一、Muse A/B 后续接入方案

### 11.1 当前状态

- Muse A：**未接入**
- Muse B：**未接入**
- 所有测试数据均为 **DEMO_DATA**，不计入真实统计

### 11.2 接入步骤

1. **获取密钥**：从数据库 `muse_identities` 表获取各身份的 `hmac_secret`
2. **修改状态**：将身份 `status` 字段从 `not_connected` 改为 `connected`
3. **Muse 端配置**：在 Muse A/B 客户端配置 HMAC 密钥和 API 地址
4. **发送事件**：Muse 端按照签名算法发送心跳、任务、错误等事件
5. **验证**：在监控面板查看事件、任务、告警是否正常

### 11.3 接入注意事项

- 接入前需确认 Tailscale 网络可达性（填入各自的 Tailscale IP）
- 接入后需修改安全边界（如需要远程访问）
- 真实数据接入后，DEMO_DATA 标记会消失
- 建议先在测试环境验证签名机制，再切换真实数据

## 十二、常见问题

### Q: 后端启动失败，端口被占用？
A: 运行 `scripts\stop.ps1` 停止服务，等待 2 秒后重新启动。

### Q: 前端无法连接后端？
A: 确认后端已在 3210 端口启动，访问 http://127.0.0.1:3210/api/health 应返回 `{"success":true,...}`。

### Q: WebSocket 断开后不重连？
A: 前端已实现自动重连（指数退避，最大 10 秒）。如持续断开，检查后端服务是否运行。

### Q: 数据库数据丢失？
A: 从 `data\backups\` 目录恢复最近的备份，在"备份恢复"页面操作。

### Q: 如何重置所有数据？
A: 停止服务后，删除 `data\monitor.db` 文件，重新启动即可（身份会重新初始化，密钥会重新生成）。

## 十三、网络边界声明

本阶段部署严格遵守以下边界：

- ✅ 仅监听 127.0.0.1
- ✅ 不修改 Windows 防火墙
- ✅ 不创建公网入口
- ✅ 不修改 Tailscale 配置
- ✅ 不配置 Cloudflare Tunnel
- ✅ 不修改 DNS
- ✅ 不登录第三方账号
- ✅ 不访问 Muse A/B 内部文件
- ✅ 不修改 Notion
- ✅ 不连接云服务器
- ✅ 不创建 Windows 系统服务

后续远程访问和 Muse 数据接入需另行授权。

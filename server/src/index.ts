/**
 * AI Team Monitor — 后端主入口
 * Fastify + TypeScript，仅监听 127.0.0.1
 * 第三轮：管理员/Muse 身份分离、WebSocket 仅管理员、nonce 自动清理、生产静态文件服务
 */
import Fastify from 'fastify';
import cors from '@fastify/cors';
import websocket from '@fastify/websocket';
import fastifyStatic from '@fastify/static';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { existsSync } from 'node:fs';
import { config } from './config.js';
import { getDb, closeDb } from './db/database.js';
import { runMigrations } from './db/migrations.js';
import { initMuseIdentity, initAdmin, verifyAdminToken, verifyToken, migrateKeys } from './services/auth.js';
import { wsManager } from './services/wsManager.js';
import { startAutoBackup, createBackup } from './services/backup.js';
import { createDailySnapshot } from './services/statsService.js';
import { checkHeartbeatTimeouts } from './services/alertService.js';
import { listAgents } from './services/taskService.js';
import { cleanupExpiredNonces } from './services/hmac.js';
import { initKeyStore, verifyKeystoreDecryptable } from './services/keyStore.js';
import { cleanupExpiredRateLimitEntries } from './services/rateLimit.js';

import { authRoutes } from './routes/auth.js';
import { eventRoutes } from './routes/events.js';
import { taskRoutes } from './routes/tasks.js';
import { agentRoutes } from './routes/agents.js';
import { alertRoutes } from './routes/alerts.js';
import { auditRoutes } from './routes/audit.js';
import { statsRoutes } from './routes/stats.js';
import { backupRoutes } from './routes/backup.js';
import { adminRoutes } from './routes/admin.js';

const __dirname = dirname(fileURLToPath(import.meta.url));

async function main(): Promise<void> {
  console.log('========================================');
  console.log('  AI Team Monitor — 后端启动中（第三轮）');
  console.log('========================================');

  // 1. 初始化数据库
  console.log('[Server] 初始化数据库...');
  getDb();
  runMigrations();

  // 1b. 初始化密钥库（DPAPI 加密）并迁移 SQLite 明文密钥
  console.log('[Server] 初始化密钥库（DPAPI）...');
  initKeyStore();

  // 1c. 启动时 DPAPI 解密预检（第八轮新增）
  // 在监听网络端口之前验证现有密钥库是否可以解密
  // 任意关键身份无法解密时，明确报错并停止启动，禁止静默生成新密钥
  console.log('[Server] 启动 DPAPI 解密预检...');
  try {
    const precheckResult = verifyKeystoreDecryptable();
    if (!precheckResult.ok) {
      console.error(
        `[Server] DPAPI 解密预检失败：${precheckResult.error}\n` +
        `[Server] 恢复指引：如为异机恢复，需受控重新生成密钥、轮换密钥并通知 Muse 端更新。` +
        `系统不会自动重新生成密钥。`,
      );
      process.exit(1);
    }
    console.log(`[Server] DPAPI 解密预检通过（${precheckResult.decryptableCount} 个身份可解密）`);
  } catch (err) {
    console.error(
      `[Server] DPAPI 解密预检异常：${err instanceof Error ? err.message : String(err)}\n` +
      `[Server] 恢复指引：如为异机恢复，需受控重新生成密钥、轮换密钥并通知 Muse 端更新。`,
    );
    process.exit(1);
  }

  migrateKeys();

  // 2. 初始化 Muse A / Muse B 身份
  console.log('[Server] 初始化 Muse A / Muse B 身份...');
  initMuseIdentity('muse_a', 'Muse A');
  initMuseIdentity('muse_b', 'Muse B');

  // 2b. 初始化管理员用户
  console.log('[Server] 初始化管理员用户...');
  initAdmin();

  // 3. 创建 Fastify 应用
  const app = Fastify({
    logger: {
      level: config.dev ? 'info' : 'warn',
    },
  });

  // 4. CORS
  // 开发模式：仅允许 Vite 开发服务器来源
  // 生产模式：同源部署默认不开放 CORS；如需跨源，通过 ATM_CORS_ORIGINS 显式配置。
  // 拒绝任意来源和 null origin。
  if (config.dev) {
    await app.register(cors, {
      origin: ['http://127.0.0.1:5173', 'http://localhost:5173'],
      credentials: true,
    });
  } else if (config.corsOrigins.length > 0) {
    // 生产模式且显式配置了允许来源：仅允许白名单来源
    await app.register(cors, {
      origin: config.corsOrigins,
      credentials: true,
    });
  }
  // 生产同源：不注册 CORS（浏览器同源请求无需 CORS 头，不反射任意来源）

  // 4b. 生产安全响应头（CSP 等）
  app.addHook('onSend', async (request, reply) => {
    if (!config.dev) {
      reply.header('Content-Security-Policy', config.cspPolicy);
      reply.header('X-Content-Type-Options', 'nosniff');
      reply.header('X-Frame-Options', 'DENY');
      reply.header('Referrer-Policy', 'no-referrer');
    }
  });

  // 5. WebSocket
  await app.register(websocket, {
    options: {
      maxPayload: 1024 * 1024,
    },
  });

  // 6. WebSocket 路由（仅管理员可订阅全局事件）
  // 第六轮：首帧鉴权 —— 连接建立后客户端立即发送 {type:'auth', token} 消息，
  // 服务端验证 Admin JWT 后才允许订阅管理事件。
  // 查询参数中不再接受 JWT，避免 Token 进入访问日志。
  // 未认证连接在 wsAuthTimeoutMs 内未收到有效认证消息将被关闭。
  app.get('/ws', { websocket: true }, (conn, req) => {
    let authenticated = false;
    let adminIdentity: string | null = null;
    let authTimer: NodeJS.Timeout | null = null;

    // 设置首帧认证超时
    authTimer = setTimeout(() => {
      if (!authenticated) {
        // 超时未认证，关闭连接（日志不包含任何 Token）
        console.log('[WS] 未认证连接超时，已关闭');
        conn.close(4002, '未认证：首帧认证超时');
        return;
      }
    }, config.wsAuthTimeoutMs);

    conn.on('message', (data: Buffer) => {
      // 已认证的连接：忽略后续消息（预留扩展点）
      if (authenticated) return;

      // 首帧鉴权：解析客户端发送的认证消息
      let msg: { type?: string; token?: string };
      try {
        msg = JSON.parse(data.toString());
      } catch {
        console.log('[WS] 首帧消息解析失败，关闭连接');
        conn.close(4004, '首帧消息格式无效');
        return;
      }

      if (msg.type !== 'auth' || !msg.token) {
        console.log('[WS] 首帧非认证消息，关闭连接');
        conn.close(4005, '首帧必须为认证消息');
        return;
      }

      // 清除认证超时定时器
      if (authTimer) {
        clearTimeout(authTimer);
        authTimer = null;
      }

      // 必须验证为管理员
      const admin = verifyAdminToken(msg.token);
      if (!admin) {
        // 令牌无效、过期或不是管理员，拒绝连接
        // 日志不包含 Token 内容
        const identity = verifyToken(msg.token);
        const role = identity?.role ?? 'invalid';
        console.log(`[WS] 拒绝认证失败（role=${role}）`);
        conn.close(4003, '未授权：认证失败，仅管理员可订阅全局事件');
        return;
      }

      // 认证成功
      authenticated = true;
      adminIdentity = admin.identityKey;

      wsManager.addClient(conn, admin.identityKey);

      // 发送连接确认（不包含 Token）
      wsManager.sendTo(conn, 'connected', {
        message: 'WebSocket 已连接（管理员）',
        identity: admin.identityKey,
        role: 'admin',
        timestamp: new Date().toISOString(),
      });
    });

    conn.on('close', () => {
      if (authTimer) {
        clearTimeout(authTimer);
        authTimer = null;
      }
      if (!authenticated) {
        console.log('[WS] 未认证连接已关闭');
      } else {
        console.log(`[WS] 管理员 ${adminIdentity} 断开连接，当前连接数: ${wsManager.clientCount}`);
      }
    });

    conn.on('error', () => {
      if (authTimer) {
        clearTimeout(authTimer);
        authTimer = null;
      }
    });
  });

  // 7. 注册 API 路由
  await app.register(authRoutes);
  await app.register(adminRoutes);
  await app.register(eventRoutes);
  await app.register(taskRoutes);
  await app.register(agentRoutes);
  await app.register(alertRoutes);
  await app.register(auditRoutes);
  await app.register(statsRoutes);
  await app.register(backupRoutes);

  // 8. 生产模式：提供前端静态文件
  const webDistDir = join(__dirname, '..', '..', 'web', 'dist');
  if (!config.dev && existsSync(webDistDir)) {
    await app.register(fastifyStatic, {
      root: webDistDir,
      prefix: '/',
      wildcard: false,
    });
    console.log(`[Server] 前端静态文件目录: ${webDistDir}`);
  }

  // 健康检查（公开，不需要认证）
  app.get('/api/health', async () => {
    return {
      success: true,
      data: {
        status: 'ok',
        version: '1.0.0',
        timestamp: new Date().toISOString(),
        wsConnections: wsManager.clientCount,
      },
    };
  });

  // 9. 启动定时任务
  // 自动备份
  startAutoBackup();

  // 立即执行一次备份（启动时）
  createBackup();

  // 每日统计快照
  setInterval(() => {
    createDailySnapshot();
  }, 24 * 60 * 60 * 1000);

  // 心跳超时检查（每 60 秒）
  setInterval(() => {
    const agents = listAgents();
    checkHeartbeatTimeouts(agents as any, config.heartbeatTimeoutSeconds);
  }, 60 * 1000);

  // Nonce 过期清理（每 60 秒）
  setInterval(() => {
    cleanupExpiredNonces();
  }, config.nonceCleanupIntervalMs);

  // 限速 Map 过期清理（第八轮新增，每 60 秒）
  setInterval(() => {
    cleanupExpiredRateLimitEntries();
  }, config.rateLimitCleanupIntervalMs);

  // 10. 启动服务器
  try {
    await app.listen({
      host: config.host,
      port: config.port,
    });

    console.log('========================================');
    console.log(`  AI Team Monitor 后端已启动（第三轮）`);
    console.log(`  监听地址: http://${config.host}:${config.port}`);
    console.log(`  WebSocket: ws://${config.host}:${config.port}/ws（仅管理员）`);
    console.log(`  数据库: ${config.dataDir}/${config.dbFile}`);
    console.log(`  备份目录: ${config.backupDir}`);
    console.log('========================================');
  } catch (err) {
    console.error('[Server] 启动失败:', err);
    throw err;
  }

  // 11. 优雅关闭
  const shutdown = async (signal: string) => {
    console.log(`\n[Server] 收到 ${signal}，正在关闭...`);
    await app.close();
    closeDb();
    console.log('[Server] 已关闭');
    process.exit(0);
  };

  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
}

main().catch((err) => {
  console.error('[Server] 致命错误:', err);
  process.exit(1);
});

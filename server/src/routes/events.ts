/**
 * 事件接收路由（HMAC 签名 + 原子 nonce 防重放）
 * POST /api/events/receive — 接收事件（HMAC 认证，Muse A/B 专用）
 * POST /api/events/replay — 断线补传（HMAC 认证，Muse A/B 专用）
 * GET  /api/events — 获取最近事件（管理员认证）
 * GET  /api/events/:eventId — 获取单个事件（管理员认证）
 */
import type { FastifyInstance } from 'fastify';
import { verifyHmac } from '../services/hmac.js';
import { receiveEvent, getRecentEvents, getEventById } from '../services/eventService.js';
import { wsManager } from '../services/wsManager.js';
import { insertAudit, requireAdmin } from '../services/auth.js';
import { checkMuseEventRate } from '../services/rateLimit.js';
import { config } from '../config.js';

/** 从请求头提取 HMAC 签名信息 */
function extractHmacHeaders(headers: Record<string, unknown>): {
  identityKey: string;
  timestamp: string;
  nonce: string;
  signature: string;
} | null {
  const identityKey = headers['x-muse-identity'] as string | undefined;
  const timestamp = headers['x-muse-timestamp'] as string | undefined;
  const nonce = headers['x-muse-nonce'] as string | undefined;
  const signature = headers['x-muse-signature'] as string | undefined;

  if (!identityKey || !timestamp || !nonce || !signature) {
    return null;
  }
  return { identityKey, timestamp, nonce, signature };
}

export async function eventRoutes(app: FastifyInstance): Promise<void> {
  // 接收单个事件（HMAC 认证，Muse A/B 专用）
  app.post('/api/events/receive', async (request, reply) => {
    const rawBody = JSON.stringify(request.body);
    const hmac = extractHmacHeaders(request.headers as unknown as Record<string, unknown>);

    if (!hmac) {
      return reply.code(401).send({ success: false, error: '缺少 HMAC 签名头（X-Muse-Identity, X-Muse-Timestamp, X-Muse-Nonce, X-Muse-Signature）' });
    }

    // Muse 数据入口限速（每身份每分钟请求数）
    if (!checkMuseEventRate(hmac.identityKey)) {
      insertAudit('muse_rate_limited', hmac.identityKey, null, '数据入口请求超限', request.ip);
      return reply.code(429).send({ success: false, error: '请求过于频繁，请稍后再试' });
    }

    // 验证 HMAC + 原子占用 nonce（verifyHmac 内部完成 nonce 占用）
    // 传入 request.ip 用于第六轮 IP+身份+全局限速（Tailscale 私网下来自 TCP 对端）
    const hmacResult = verifyHmac(hmac.identityKey, hmac.timestamp, hmac.nonce, hmac.signature, rawBody, request.ip);
    if (!hmacResult.valid) {
      insertAudit('hmac_failed', hmac.identityKey, null, `HMAC验证失败: ${hmacResult.reason}`, request.ip);
      return reply.code(403).send({ success: false, error: hmacResult.reason });
    }

    const body = request.body as {
      eventId: string;
      eventType: string;
      payload?: Record<string, unknown>;
      isDemo?: boolean;
    };

    if (!body.eventId || !body.eventType) {
      return reply.code(400).send({ success: false, error: '缺少 eventId 或 eventType' });
    }

    const result = receiveEvent({
      eventId: body.eventId,
      identityKey: hmac.identityKey,
      eventType: body.eventType,
      payload: body.payload ?? {},
      isDemo: body.isDemo ?? true,
    });

    if (!result.accepted) {
      return reply.code(200).send({ success: false, reason: result.reason });
    }

    // 通过 WebSocket 推送事件（仅管理员已连接的客户端会收到）
    wsManager.broadcast('event', result.event);

    // 如果是任务相关事件，同步推送任务更新
    if (body.eventType === 'task_start' || body.eventType === 'task_complete' || body.eventType === 'task_step') {
      wsManager.broadcast('task_update', { eventId: body.eventId, eventType: body.eventType, payload: body.payload });
    }

    // 如果是错误事件，生成告警
    if (body.eventType === 'error') {
      wsManager.broadcast('alert', {
        alertId: `error_${body.eventId}`,
        severity: 'warning',
        message: `收到错误事件: ${JSON.stringify(body.payload)}`,
      });
    }

    return reply.send({ success: true, data: result });
  });

  // 断线补传（HMAC 认证，Muse A/B 专用）
  app.post('/api/events/replay', async (request, reply) => {
    const rawBody = JSON.stringify(request.body);
    const hmac = extractHmacHeaders(request.headers as unknown as Record<string, unknown>);

    if (!hmac) {
      return reply.code(401).send({ success: false, error: '缺少 HMAC 签名头' });
    }

    // Muse 数据入口限速（每身份每分钟请求数）
    if (!checkMuseEventRate(hmac.identityKey)) {
      insertAudit('muse_rate_limited', hmac.identityKey, null, '补传请求超限', request.ip);
      return reply.code(429).send({ success: false, error: '请求过于频繁，请稍后再试' });
    }

    // 传入 request.ip 用于第六轮 IP+身份+全局限速
    const hmacResult = verifyHmac(hmac.identityKey, hmac.timestamp, hmac.nonce, hmac.signature, rawBody, request.ip);
    if (!hmacResult.valid) {
      insertAudit('hmac_failed', hmac.identityKey, null, `断线补传 HMAC验证失败: ${hmacResult.reason}`, request.ip);
      return reply.code(403).send({ success: false, error: hmacResult.reason });
    }

    const body = request.body as {
      events: Array<{
        eventId: string;
        eventType: string;
        payload?: Record<string, unknown>;
        isDemo?: boolean;
      }>;
    };

    if (!body.events || !Array.isArray(body.events)) {
      return reply.code(400).send({ success: false, error: '缺少 events 数组' });
    }

    // 批量大小限制
    if (body.events.length > config.museEventMaxBatch) {
      return reply.code(400).send({ success: false, error: `单次补传最多 ${config.museEventMaxBatch} 个事件` });
    }

    const results: Array<{ eventId: string; accepted: boolean; reason?: string }> = [];
    let acceptedCount = 0;
    let dedupCount = 0;

    for (const evt of body.events) {
      const result = receiveEvent({
        eventId: evt.eventId,
        identityKey: hmac.identityKey,
        eventType: evt.eventType,
        payload: evt.payload ?? {},
        isDemo: evt.isDemo ?? true,
      });

      results.push({ eventId: evt.eventId, accepted: result.accepted, reason: result.reason });
      if (result.accepted) {
        acceptedCount++;
        wsManager.broadcast('event', result.event);
      } else {
        dedupCount++;
      }
    }

    return reply.send({
      success: true,
      data: {
        total: body.events.length,
        accepted: acceptedCount,
        deduped: dedupCount,
        results,
      },
    });
  });

  // 获取最近事件（管理员认证）
  app.get('/api/events', async (request, reply) => {
    const admin = requireAdmin(request as any);
    if (!admin) {
      return reply.code(403).send({ success: false, error: '需要管理员权限' });
    }

    const query = request.query as { limit?: string; identity?: string };
    const limit = Math.min(parseInt(query.limit ?? '100', 10) || 100, 500);
    const identity = query.identity as string | undefined;

    return { success: true, data: getRecentEvents(limit, identity) };
  });

  // 获取单个事件详情（管理员认证）
  app.get('/api/events/:eventId', async (request, reply) => {
    const admin = requireAdmin(request as any);
    if (!admin) {
      return reply.code(403).send({ success: false, error: '需要管理员权限' });
    }

    const { eventId } = request.params as { eventId: string };
    const event = getEventById(eventId);
    if (!event) {
      return { success: false, error: '事件不存在' };
    }
    return { success: true, data: event };
  });
}

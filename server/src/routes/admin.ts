/**
 * 管理路由（全部需要管理员认证）
 * POST /api/admin/muse/:identityKey/rotate-hmac — 轮换 Muse HMAC 密钥
 * POST /api/admin/muse/:identityKey/rotate-token — 轮换 Muse JWT 令牌密钥
 * POST /api/admin/muse/:identityKey/revoke-hmac — 吊销 Muse HMAC 密钥
 * POST /api/admin/muse/:identityKey/revoke-token — 吊销 Muse JWT 令牌密钥
 * GET  /api/admin/muse/:identityKey/keys — 查看 Muse 密钥信息（仅指纹，不返回完整密钥）
 * GET  /api/admin/muse — 列出所有 Muse 身份及密钥状态
 */
import type { FastifyInstance } from 'fastify';
import {
  requireAdmin,
  rotateHmacSecret,
  rotateTokenSecret,
  revokeHmacSecret,
  revokeTokenSecret,
  getKeyInfo,
  listIdentities,
} from '../services/auth.js';

export async function adminRoutes(app: FastifyInstance): Promise<void> {
  // 列出所有 Muse 身份及密钥状态
  app.get('/api/admin/muse', async (request, reply) => {
    const admin = requireAdmin(request as any);
    if (!admin) {
      return reply.code(403).send({ success: false, error: '需要管理员权限' });
    }

    const identities = listIdentities();
    const withKeyInfo = identities.map((id) => {
      const info = getKeyInfo(id.identityKey);
      return {
        ...id,
        keyInfo: info,
      };
    });

    return { success: true, data: withKeyInfo };
  });

  // 查看 Muse 密钥信息（仅指纹，不返回完整密钥）
  app.get('/api/admin/muse/:identityKey/keys', async (request, reply) => {
    const admin = requireAdmin(request as any);
    if (!admin) {
      return reply.code(403).send({ success: false, error: '需要管理员权限' });
    }

    const { identityKey } = request.params as { identityKey: string };
    const info = getKeyInfo(identityKey);
    if (!info) {
      return { success: false, error: '身份不存在' };
    }

    return { success: true, data: info };
  });

  // 轮换 Muse HMAC 密钥
  app.post('/api/admin/muse/:identityKey/rotate-hmac', async (request, reply) => {
    const admin = requireAdmin(request as any);
    if (!admin) {
      return reply.code(403).send({ success: false, error: '需要管理员权限' });
    }

    const { identityKey } = request.params as { identityKey: string };
    const result = rotateHmacSecret(identityKey);
    if (!result.success) {
      return { success: false, error: result.error };
    }

    return { success: true, data: result };
  });

  // 轮换 Muse JWT 令牌密钥
  app.post('/api/admin/muse/:identityKey/rotate-token', async (request, reply) => {
    const admin = requireAdmin(request as any);
    if (!admin) {
      return reply.code(403).send({ success: false, error: '需要管理员权限' });
    }

    const { identityKey } = request.params as { identityKey: string };
    const result = rotateTokenSecret(identityKey);
    if (!result.success) {
      return { success: false, error: result.error };
    }

    return { success: true, data: result };
  });

  // 吊销 Muse HMAC 密钥
  app.post('/api/admin/muse/:identityKey/revoke-hmac', async (request, reply) => {
    const admin = requireAdmin(request as any);
    if (!admin) {
      return reply.code(403).send({ success: false, error: '需要管理员权限' });
    }

    const { identityKey } = request.params as { identityKey: string };
    const result = revokeHmacSecret(identityKey);
    if (!result.success) {
      return { success: false, error: result.error };
    }

    return { success: true, data: result };
  });

  // 吊销 Muse JWT 令牌密钥
  app.post('/api/admin/muse/:identityKey/revoke-token', async (request, reply) => {
    const admin = requireAdmin(request as any);
    if (!admin) {
      return reply.code(403).send({ success: false, error: '需要管理员权限' });
    }

    const { identityKey } = request.params as { identityKey: string };
    const result = revokeTokenSecret(identityKey);
    if (!result.success) {
      return { success: false, error: result.error };
    }

    return { success: true, data: result };
  });
}

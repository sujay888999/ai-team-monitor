/**
 * 认证路由
 * POST /api/admin/login — 管理员登录（用户名+密码）
 * POST /api/auth/login — Muse 登录（identityKey，仅用于前端身份识别）
 * GET  /api/auth/identities — 获取可用 Muse 身份列表（公开，用于登录页面）
 * GET  /api/auth/me — 获取当前登录身份信息
 */
import type { FastifyInstance } from 'fastify';
import { adminLogin, login, listIdentities, verifyToken, requireAdmin } from '../services/auth.js';

export async function authRoutes(app: FastifyInstance): Promise<void> {
  // 管理员登录（用户名+密码，带速率限制）
  app.post('/api/admin/login', async (request, reply) => {
    const { username, password } = request.body as { username: string; password: string };

    if (!username || !password) {
      return { success: false, error: '缺少用户名或密码' };
    }

    const result = adminLogin(username, password, request.ip);
    if ('error' in result) {
      return reply.code(401).send({ success: false, error: result.error });
    }

    return { success: true, data: result };
  });

  // Muse 登录（identityKey，仅用于前端身份识别，不可访问管理 API）
  app.post('/api/auth/login', async (request, reply) => {
    const { identityKey } = request.body as { identityKey: string };

    if (!identityKey) {
      return { success: false, error: '缺少 identityKey' };
    }

    const result = login(identityKey);
    if ('error' in result) {
      return reply.code(401).send({ success: false, error: result.error });
    }

    return { success: true, data: result };
  });

  // 获取可用 Muse 身份列表（公开，用于登录页面选择身份）
  app.get('/api/auth/identities', async () => {
    return { success: true, data: listIdentities() };
  });

  // 获取当前登录身份信息
  app.get('/api/auth/me', async (request, reply) => {
    const admin = requireAdmin(request as any);
    if (admin) {
      return { success: true, data: { identityKey: admin.identityKey, role: 'admin', displayName: admin.displayName } };
    }

    // 尝试 Muse 身份
    const { verifyToken } = await import('../services/auth.js');
    const token = (request.headers['authorization'] as string | undefined)?.replace(/^Bearer\s+/i, '');
    if (token) {
      const identity = verifyToken(token);
      if (identity && identity.role === 'muse') {
        return { success: true, data: { identityKey: identity.identityKey, role: 'muse', displayName: identity.displayName } };
      }
    }

    return reply.code(401).send({ success: false, error: '未登录' });
  });
}

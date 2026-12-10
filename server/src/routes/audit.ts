/**
 * 审计路由（管理员认证）
 * GET /api/audit — 审计日志列表
 */
import type { FastifyInstance } from 'fastify';
import { queryAll } from '../db/database.js';
import { requireAdmin } from '../services/auth.js';

export async function auditRoutes(app: FastifyInstance): Promise<void> {
  app.get('/api/audit', async (request, reply) => {
    const admin = requireAdmin(request as any);
    if (!admin) {
      return reply.code(403).send({ success: false, error: '需要管理员权限' });
    }

    const query = request.query as { limit?: string; action?: string };
    const limit = Math.min(parseInt(query.limit ?? '200', 10) || 200, 1000);

    let sql = `SELECT id, action, actor, target, detail, ip, created_at as createdAt FROM audit_logs`;
    const params: (string | number)[] = [];

    if (query.action) {
      sql += ' WHERE action = ?';
      params.push(query.action);
    }
    sql += ' ORDER BY created_at DESC LIMIT ?';
    params.push(limit);

    return { success: true, data: queryAll(sql, params) };
  });
}

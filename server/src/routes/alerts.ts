/**
 * 告警路由（管理员认证）
 * GET  /api/alerts — 告警列表
 * PATCH /api/alerts/:alertId — 处理告警
 */
import type { FastifyInstance } from 'fastify';
import { listAlerts, resolveAlert } from '../services/alertService.js';
import { requireAdmin, insertAudit } from '../services/auth.js';

export async function alertRoutes(app: FastifyInstance): Promise<void> {
  app.get('/api/alerts', async (request, reply) => {
    const admin = requireAdmin(request as any);
    if (!admin) {
      return reply.code(403).send({ success: false, error: '需要管理员权限' });
    }

    const query = request.query as { status?: string; severity?: string; limit?: string };
    const limit = Math.min(parseInt(query.limit ?? '100', 10) || 100, 500);
    return { success: true, data: listAlerts(query.status, query.severity, limit) };
  });

  app.patch('/api/alerts/:alertId', async (request, reply) => {
    const admin = requireAdmin(request as any);
    if (!admin) {
      return reply.code(403).send({ success: false, error: '需要管理员权限' });
    }

    const { alertId } = request.params as { alertId: string };
    const { status } = request.body as { status: string };

    if (!status || !['acknowledged', 'resolved'].includes(status)) {
      return { success: false, error: 'status 必须是 acknowledged 或 resolved' };
    }

    resolveAlert(alertId, status);
    insertAudit('alert_resolved', admin.identityKey, alertId, `status=${status}`, request.ip);
    return { success: true };
  });
}

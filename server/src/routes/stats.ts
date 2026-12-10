/**
 * 统计路由（管理员认证）
 * GET /api/stats/overview — 概览统计
 * GET /api/stats/snapshots — 历史快照
 */
import type { FastifyInstance } from 'fastify';
import { getOverviewStats, getStatsSnapshots } from '../services/statsService.js';
import { requireAdmin } from '../services/auth.js';

export async function statsRoutes(app: FastifyInstance): Promise<void> {
  app.get('/api/stats/overview', async (request, reply) => {
    const admin = requireAdmin(request as any);
    if (!admin) {
      return reply.code(403).send({ success: false, error: '需要管理员权限' });
    }

    return { success: true, data: getOverviewStats() };
  });

  app.get('/api/stats/snapshots', async (request, reply) => {
    const admin = requireAdmin(request as any);
    if (!admin) {
      return reply.code(403).send({ success: false, error: '需要管理员权限' });
    }

    const query = request.query as { days?: string };
    const days = Math.min(parseInt(query.days ?? '7', 10) || 7, 90);
    return { success: true, data: getStatsSnapshots(days) };
  });
}

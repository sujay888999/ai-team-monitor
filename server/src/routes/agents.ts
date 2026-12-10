/**
 * 智能体路由（管理员认证）
 * GET  /api/agents — 智能体列表
 */
import type { FastifyInstance } from 'fastify';
import { listAgents } from '../services/taskService.js';
import { requireAdmin } from '../services/auth.js';

export async function agentRoutes(app: FastifyInstance): Promise<void> {
  app.get('/api/agents', async (request, reply) => {
    const admin = requireAdmin(request as any);
    if (!admin) {
      return reply.code(403).send({ success: false, error: '需要管理员权限' });
    }

    const query = request.query as { identity?: string };
    return { success: true, data: listAgents(query.identity) };
  });
}

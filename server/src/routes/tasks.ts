/**
 * 任务路由（管理员认证）
 * GET  /api/tasks — 任务列表
 * GET  /api/tasks/:taskId — 任务详情（含步骤）
 */
import type { FastifyInstance } from 'fastify';
import { listTasks, getTaskDetail } from '../services/taskService.js';
import { requireAdmin } from '../services/auth.js';

export async function taskRoutes(app: FastifyInstance): Promise<void> {
  app.get('/api/tasks', async (request, reply) => {
    const admin = requireAdmin(request as any);
    if (!admin) {
      return reply.code(403).send({ success: false, error: '需要管理员权限' });
    }

    const query = request.query as { identity?: string; status?: string };
    return { success: true, data: listTasks(query.identity, query.status) };
  });

  app.get('/api/tasks/:taskId', async (request, reply) => {
    const admin = requireAdmin(request as any);
    if (!admin) {
      return reply.code(403).send({ success: false, error: '需要管理员权限' });
    }

    const { taskId } = request.params as { taskId: string };
    const detail = getTaskDetail(taskId);
    if (!detail.task) {
      return { success: false, error: '任务不存在' };
    }
    return { success: true, data: detail };
  });
}

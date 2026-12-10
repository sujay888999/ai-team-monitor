/**
 * 备份路由（全部需要管理员认证）
 * POST /api/backup/create — 立即备份
 * GET  /api/backup/list — 备份列表
 * POST /api/backup/restore — 从备份恢复
 */
import type { FastifyInstance } from 'fastify';
import { createBackup, listBackups, restoreBackup } from '../services/backup.js';
import { insertAudit, requireAdmin } from '../services/auth.js';

export async function backupRoutes(app: FastifyInstance): Promise<void> {
  app.post('/api/backup/create', async (request, reply) => {
    const admin = requireAdmin(request as any);
    if (!admin) {
      return reply.code(403).send({ success: false, error: '需要管理员权限' });
    }

    const result = createBackup();
    if (result.success) {
      insertAudit('backup_created', admin.identityKey, `file=${result.file}`, null, request.ip);
    }
    return { success: result.success, data: result, error: result.error };
  });

  app.get('/api/backup/list', async (request, reply) => {
    const admin = requireAdmin(request as any);
    if (!admin) {
      return reply.code(403).send({ success: false, error: '需要管理员权限' });
    }

    return { success: true, data: listBackups() };
  });

  app.post('/api/backup/restore', async (request, reply) => {
    const admin = requireAdmin(request as any);
    if (!admin) {
      return reply.code(403).send({ success: false, error: '需要管理员权限' });
    }

    const { backupFile } = request.body as { backupFile: string };
    if (!backupFile) {
      return { success: false, error: '缺少 backupFile' };
    }
    const result = restoreBackup(backupFile);
    if (result.success) {
      insertAudit('backup_restored', admin.identityKey, `file=${backupFile}`, null, request.ip);
    }
    return { success: result.success, data: result, error: result.error };
  });
}

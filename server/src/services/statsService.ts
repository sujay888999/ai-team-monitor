/**
 * 统计服务
 * 历史统计快照
 */
import { insert, queryAll, queryOne } from '../db/database.js';

/** 生成当日统计快照 */
export function createDailySnapshot(): void {
  const today = new Date().toISOString().slice(0, 10);

  const eventCount = queryOne<{ count: number }>(
    'SELECT COUNT(*) as count FROM events',
  );
  const taskCount = queryOne<{ count: number }>(
    'SELECT COUNT(*) as count FROM tasks',
  );
  const completedTasks = queryOne<{ count: number }>(
    "SELECT COUNT(*) as count FROM tasks WHERE status = 'completed'",
  );
  const failedTasks = queryOne<{ count: number }>(
    "SELECT COUNT(*) as count FROM tasks WHERE status = 'failed'",
  );
  const alertCount = queryOne<{ count: number }>(
    'SELECT COUNT(*) as count FROM alerts',
  );

  // 按身份统计
  const identities = ['muse_a', 'muse_b'];
  for (const idk of identities) {
    const idEventCount = queryOne<{ count: number }>(
      'SELECT COUNT(*) as count FROM events WHERE identity_key = ?',
      [idk],
    );
    const idTaskCount = queryOne<{ count: number }>(
      'SELECT COUNT(*) as count FROM tasks WHERE identity_key = ?',
      [idk],
    );
    const idCompleted = queryOne<{ count: number }>(
      "SELECT COUNT(*) as count FROM tasks WHERE identity_key = ? AND status = 'completed'",
      [idk],
    );
    const idFailed = queryOne<{ count: number }>(
      "SELECT COUNT(*) as count FROM tasks WHERE identity_key = ? AND status = 'failed'",
      [idk],
    );
    const idAlerts = queryOne<{ count: number }>(
      'SELECT COUNT(*) as count FROM alerts WHERE identity_key = ?',
      [idk],
    );

    insert(
      `INSERT OR REPLACE INTO stats_snapshots (identity_key, event_count, task_count, completed_task_count, failed_task_count, alert_count, snapshot_date)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [
        idk,
        idEventCount?.count ?? 0,
        idTaskCount?.count ?? 0,
        idCompleted?.count ?? 0,
        idFailed?.count ?? 0,
        idAlerts?.count ?? 0,
        today,
      ],
    );
  }

  // 总体快照
  insert(
    `INSERT OR REPLACE INTO stats_snapshots (identity_key, event_count, task_count, completed_task_count, failed_task_count, alert_count, snapshot_date)
     VALUES (?, ?, ?, ?, ?, ?, ?)`,
    ['all', eventCount?.count ?? 0, taskCount?.count ?? 0, completedTasks?.count ?? 0, failedTasks?.count ?? 0, alertCount?.count ?? 0, today],
  );

  console.log(`[Stats] 已生成 ${today} 统计快照`);
}

/** 获取统计快照 */
export function getStatsSnapshots(days = 7): Array<{
  id: number;
  identityKey: string;
  eventCount: number;
  taskCount: number;
  completedTaskCount: number;
  failedTaskCount: number;
  alertCount: number;
  snapshotDate: string;
}> {
  const since = new Date();
  since.setDate(since.getDate() - days);
  const sinceStr = since.toISOString().slice(0, 10);

  return queryAll(
    `SELECT id, identity_key as identityKey, event_count as eventCount, task_count as taskCount,
     completed_task_count as completedTaskCount, failed_task_count as failedTaskCount,
     alert_count as alertCount, snapshot_date as snapshotDate
     FROM stats_snapshots WHERE snapshot_date >= ? ORDER BY snapshot_date DESC, identity_key`,
    [sinceStr],
  );
}

/** 获取当前概览统计 */
export function getOverviewStats(): {
  totalEvents: number;
  totalTasks: number;
  runningTasks: number;
  completedTasks: number;
  failedTasks: number;
  activeAlerts: number;
  totalAgents: number;
  connectedAgents: number;
} {
  const totalEvents = queryOne<{ count: number }>('SELECT COUNT(*) as count FROM events')?.count ?? 0;
  const totalTasks = queryOne<{ count: number }>('SELECT COUNT(*) as count FROM tasks')?.count ?? 0;
  const runningTasks = queryOne<{ count: number }>("SELECT COUNT(*) as count FROM tasks WHERE status = 'running'")?.count ?? 0;
  const completedTasks = queryOne<{ count: number }>("SELECT COUNT(*) as count FROM tasks WHERE status = 'completed'")?.count ?? 0;
  const failedTasks = queryOne<{ count: number }>("SELECT COUNT(*) as count FROM tasks WHERE status = 'failed'")?.count ?? 0;
  const activeAlerts = queryOne<{ count: number }>("SELECT COUNT(*) as count FROM alerts WHERE status = 'active'")?.count ?? 0;
  const totalAgents = queryOne<{ count: number }>('SELECT COUNT(*) as count FROM agents')?.count ?? 0;
  const connectedAgents = queryOne<{ count: number }>("SELECT COUNT(*) as count FROM agents WHERE status IN ('busy', 'idle')")?.count ?? 0;

  return { totalEvents, totalTasks, runningTasks, completedTasks, failedTasks, activeAlerts, totalAgents, connectedAgents };
}

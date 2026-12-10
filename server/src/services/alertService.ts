/**
 * 告警服务
 * 生成和处理异常告警
 */
import { insert, queryAll, queryOne, execute } from '../db/database.js';
import { insertAudit } from './auth.js';

export interface AlertInput {
  alertId: string;
  identityKey: string | null;
  alertType: string;
  severity: string;
  message: string;
  payload?: Record<string, unknown>;
  isDemo: boolean;
}

/** 创建告警 */
export function createAlert(alert: AlertInput): number {
  const alertId = insert(
    `INSERT INTO alerts (alert_id, identity_key, alert_type, severity, message, payload, is_demo) VALUES (?, ?, ?, ?, ?, ?, ?)`,
    [
      alert.alertId,
      alert.identityKey,
      alert.alertType,
      alert.severity,
      alert.message,
      alert.payload ? JSON.stringify(alert.payload) : null,
      alert.isDemo ? 1 : 0,
    ],
  );

  insertAudit('alert_created', alert.identityKey ?? 'system', `alert_id=${alert.alertId}`, alert.message, '127.0.0.1');
  return alertId;
}

/** 获取告警列表 */
export function listAlerts(status?: string, severity?: string, limit = 100): Array<{
  id: number;
  alertId: string;
  identityKey: string;
  alertType: string;
  severity: string;
  message: string;
  payload: string;
  status: string;
  triggeredAt: string;
  resolvedAt: string;
  isDemo: boolean;
}> {
  let sql = `SELECT id, alert_id as alertId, identity_key as identityKey, alert_type as alertType, severity,
    message, payload, status, triggered_at as triggeredAt, resolved_at as resolvedAt, is_demo as isDemo FROM alerts`;
  const params: (string | number)[] = [];
  const conditions: string[] = [];

  if (status) {
    conditions.push('status = ?');
    params.push(status);
  }
  if (severity) {
    conditions.push('severity = ?');
    params.push(severity);
  }

  if (conditions.length > 0) {
    sql += ' WHERE ' + conditions.join(' AND ');
  }
  sql += ' ORDER BY triggered_at DESC LIMIT ?';
  params.push(limit);

  return queryAll(sql, params);
}

/** 处理告警（确认或解决） */
export function resolveAlert(alertId: string, status: string): void {
  execute(
    `UPDATE alerts SET status = ?, resolved_at = datetime('now') WHERE alert_id = ?`,
    [status, alertId],
  );
}

/** 检查智能体心跳超时，生成告警 */
export function checkHeartbeatTimeouts(agents: Array<{ agent_id: string; identity_key: string; status: string; last_heartbeat_at: string; is_demo: number }>, timeoutSeconds: number): void {
  const now = Date.now();
  for (const agent of agents) {
    if (agent.status === 'offline' || agent.status === 'idle') continue;

    const heartbeatTime = new Date(agent.last_heartbeat_at + 'Z').getTime();
    if (isNaN(heartbeatTime)) continue;

    if (now - heartbeatTime > timeoutSeconds * 1000) {
      // 检查是否已有未解决的同类告警
      const existing = queryOne<{ count: number }>(
        `SELECT COUNT(*) as count FROM alerts WHERE alert_id = ? AND status = 'active'`,
        [`heartbeat_timeout_${agent.agent_id}`],
      );

      if ((existing?.count ?? 0) === 0) {
        createAlert({
          alertId: `heartbeat_timeout_${agent.agent_id}`,
          identityKey: agent.identity_key,
          alertType: 'heartbeat_timeout',
          severity: 'warning',
          message: `智能体 ${agent.agent_id} 心跳超时，最后心跳时间: ${agent.last_heartbeat_at}`,
          isDemo: agent.is_demo === 1,
        });
      }
    }
  }
}

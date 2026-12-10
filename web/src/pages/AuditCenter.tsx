import { useState, useEffect } from 'react';
import { api } from '../api/client.js';

interface AuditLog {
  id: number;
  action: string;
  actor: string;
  target: string;
  detail: string;
  ip: string;
  createdAt: string;
}

const actionLabels: Record<string, string> = {
  login: '登录',
  event_received: '事件接收',
  task_created: '任务创建',
  backup_created: '备份创建',
  backup_restored: '备份恢复',
  hmac_failed: 'HMAC 失败',
  alert_created: '告警创建',
};

export default function AuditCenter() {
  const [logs, setLogs] = useState<AuditLog[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api.get<AuditLog[]>('/api/audit?limit=500').then((res) => {
      if (res.success && res.data) setLogs(res.data);
      setLoading(false);
    });
  }, []);

  return (
    <div className="card">
      <div className="card-title">
        <span>A/B 协作审计中心</span>
        <span className="text-dim text-sm">所有操作可追溯</span>
      </div>

      {loading ? (
        <div className="empty-state">加载中...</div>
      ) : logs.length === 0 ? (
        <div className="empty-state">暂无审计记录</div>
      ) : (
        <div style={{ overflowX: 'auto' }}>
          <table className="table">
            <thead>
              <tr>
                <th>时间</th>
                <th>操作</th>
                <th>执行者</th>
                <th>目标</th>
                <th>详情</th>
                <th>来源 IP</th>
              </tr>
            </thead>
            <tbody>
              {logs.map((log) => (
                <tr key={log.id}>
                  <td className="text-sm text-dim">{log.createdAt}</td>
                  <td>
                    <span className="badge badge-blue">
                      {actionLabels[log.action] ?? log.action}
                    </span>
                  </td>
                  <td className="text-mono">{log.actor}</td>
                  <td className="text-sm text-mono">{log.target || '—'}</td>
                  <td className="text-sm">{log.detail || '—'}</td>
                  <td className="text-sm text-dim">{log.ip}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

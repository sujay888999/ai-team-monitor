import { useState, useEffect } from 'react';
import { api } from '../api/client.js';

interface Alert {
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
  isDemo: number;
}

const severityBadge = (severity: string) => {
  switch (severity) {
    case 'critical': return 'badge-red';
    case 'warning': return 'badge-orange';
    case 'info': return 'badge-blue';
    default: return 'badge-gray';
  }
};

const statusBadge = (status: string) => {
  switch (status) {
    case 'active': return 'badge-red';
    case 'acknowledged': return 'badge-orange';
    case 'resolved': return 'badge-green';
    default: return 'badge-gray';
  }
};

const alertTypeLabel: Record<string, string> = {
  task_failed: '任务失败',
  agent_offline: '智能体离线',
  heartbeat_timeout: '心跳超时',
  hmac_failed: 'HMAC 验证失败',
  error_spiked: '错误激增',
};

export default function Alerts() {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [loading, setLoading] = useState(true);

  const loadAlerts = async () => {
    const res = await api.get<Alert[]>('/api/alerts?limit=200');
    if (res.success && res.data) setAlerts(res.data);
    setLoading(false);
  };

  useEffect(() => {
    loadAlerts();
    const interval = setInterval(loadAlerts, 10000);
    return () => clearInterval(interval);
  }, []);

  const handleResolve = async (alertId: string) => {
    await api.patch(`/api/alerts/${alertId}`, { status: 'resolved' });
    loadAlerts();
  };

  const handleAck = async (alertId: string) => {
    await api.patch(`/api/alerts/${alertId}`, { status: 'acknowledged' });
    loadAlerts();
  };

  return (
    <div className="card">
      <div className="card-title">
        <span>异常告警</span>
        <span className="text-dim text-sm">自动刷新</span>
      </div>

      {loading ? (
        <div className="empty-state">加载中...</div>
      ) : alerts.length === 0 ? (
        <div className="empty-state">暂无告警</div>
      ) : (
        <div style={{ overflowX: 'auto' }}>
          <table className="table">
            <thead>
              <tr>
                <th>告警类型</th>
                <th>严重程度</th>
                <th>消息</th>
                <th>身份</th>
                <th>状态</th>
                <th>触发时间</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              {alerts.map((alert) => (
                <tr key={alert.id}>
                  <td>
                    {alertTypeLabel[alert.alertType] ?? alert.alertType}
                    {alert.isDemo === 1 && <span className="demo-tag">DEMO_DATA</span>}
                  </td>
                  <td>
                    <span className={`badge ${severityBadge(alert.severity)}`}>
                      {alert.severity}
                    </span>
                  </td>
                  <td style={{ maxWidth: '300px' }}>{alert.message}</td>
                  <td className="text-mono text-sm">{alert.identityKey || '—'}</td>
                  <td>
                    <span className={`badge ${statusBadge(alert.status)}`}>
                      {alert.status}
                    </span>
                  </td>
                  <td className="text-sm text-dim">{alert.triggeredAt}</td>
                  <td>
                    {alert.status === 'active' && (
                      <div className="flex gap-8">
                        <button className="btn btn-sm" onClick={() => handleAck(alert.alertId)}>
                          确认
                        </button>
                        <button className="btn btn-sm btn-primary" onClick={() => handleResolve(alert.alertId)}>
                          解决
                        </button>
                      </div>
                    )}
                    {alert.status === 'acknowledged' && (
                      <button className="btn btn-sm btn-primary" onClick={() => handleResolve(alert.alertId)}>
                        解决
                      </button>
                    )}
                    {alert.status === 'resolved' && (
                      <span className="text-dim text-sm">已处理</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

import { useState, useEffect, useCallback } from 'react';
import { api, getIdentity } from '../api/client.js';
import { useWebSocket, type WsMessage } from '../hooks/useWebSocket.js';

interface OverviewStats {
  totalEvents: number;
  totalTasks: number;
  runningTasks: number;
  completedTasks: number;
  failedTasks: number;
  activeAlerts: number;
  totalAgents: number;
  connectedAgents: number;
}

interface IdentityInfo {
  identityKey: string;
  displayName: string;
  status: string;
}

interface RecentEvent {
  id: number;
  eventId: string;
  identityKey: string;
  eventType: string;
  payload: string;
  receivedAt: string;
  isDemo: number;
}

export default function Dashboard() {
  const identity = getIdentity() ?? '';
  const [stats, setStats] = useState<OverviewStats | null>(null);
  const [identities, setIdentities] = useState<IdentityInfo[]>([]);
  const [recentEvents, setRecentEvents] = useState<RecentEvent[]>([]);
  const [loading, setLoading] = useState(true);

  const ws = useWebSocket(useCallback((msg: WsMessage) => {
    if (msg.type === 'event') {
      // 收到新事件，刷新事件列表
      api.get<RecentEvent[]>('/api/events?limit=10').then((res) => {
        if (res.success && res.data) setRecentEvents(res.data);
      });
      // 刷新统计
      api.get<OverviewStats>('/api/stats/overview').then((res) => {
        if (res.success && res.data) setStats(res.data);
      });
    }
  }, []));

  const loadData = useCallback(async () => {
    const [statsRes, identRes, eventsRes] = await Promise.all([
      api.get<OverviewStats>('/api/stats/overview'),
      api.get<IdentityInfo[]>('/api/auth/identities'),
      api.get<RecentEvent[]>('/api/events?limit=10'),
    ]);

    if (statsRes.success && statsRes.data) setStats(statsRes.data);
    if (identRes.success && identRes.data) setIdentities(identRes.data);
    if (eventsRes.success && eventsRes.data) setRecentEvents(eventsRes.data);
    setLoading(false);
  }, []);

  useEffect(() => {
    loadData();
    const interval = setInterval(loadData, 10000);
    return () => clearInterval(interval);
  }, [loadData]);

  if (loading) {
    return <div className="empty-state">加载中...</div>;
  }

  return (
    <div>
      <div className="card mb-24">
        <div className="card-title">
          <span>Muse 身份状态</span>
          <span className="ws-indicator">
            <span className={`ws-dot ${ws.connected ? 'connected' : 'disconnected'}`} />
            {ws.connected ? '实时推送已连接' : '重连中...'}
          </span>
        </div>
        <div className="flex gap-16" style={{ flexWrap: 'wrap' }}>
          {identities.map((id) => (
            <div key={id.identityKey} className="flex items-center gap-8">
              <span
                className="identity-dot"
                style={{ background: id.identityKey === 'muse_a' ? 'var(--muse-a)' : 'var(--muse-b)' }}
              />
              <span style={{ fontWeight: 600 }}>{id.displayName}</span>
              {id.status === 'connected' ? (
                <span className="badge badge-green">已接入</span>
              ) : (
                <span className="not-connected-tag">未接入</span>
              )}
              {id.identityKey === identity && <span className="badge badge-blue">当前身份</span>}
            </div>
          ))}
        </div>
      </div>

      <div className="stats-grid">
        <div className="stat-card">
          <div className="stat-label">事件总数</div>
          <div className="stat-value blue">{stats?.totalEvents ?? 0}</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">任务总数</div>
          <div className="stat-value">{stats?.totalTasks ?? 0}</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">运行中任务</div>
          <div className="stat-value orange">{stats?.runningTasks ?? 0}</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">已完成任务</div>
          <div className="stat-value green">{stats?.completedTasks ?? 0}</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">失败任务</div>
          <div className="stat-value red">{stats?.failedTasks ?? 0}</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">活跃告警</div>
          <div className="stat-value red">{stats?.activeAlerts ?? 0}</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">智能体总数</div>
          <div className="stat-value">{stats?.totalAgents ?? 0}</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">在线智能体</div>
          <div className="stat-value green">{stats?.connectedAgents ?? 0}</div>
        </div>
      </div>

      <div className="card">
        <div className="card-title">最近事件</div>
        {recentEvents.length === 0 ? (
          <div className="empty-state">暂无事件，等待 Muse 接入或发送测试事件</div>
        ) : (
          <div className="timeline">
            {recentEvents.map((evt) => (
              <div key={evt.id} className="timeline-item">
                <span
                  className="timeline-dot"
                  style={{
                    background: evt.identityKey === 'muse_a' ? 'var(--muse-a)' : 'var(--muse-b)',
                  }}
                />
                <div className="timeline-content">
                  <div className="timeline-header">
                    <span className="badge badge-gray">{evt.eventType}</span>
                    <span className="text-dim text-sm">{evt.identityKey}</span>
                    {evt.isDemo === 1 && <span className="demo-tag">DEMO_DATA</span>}
                    <span className="timeline-time">{evt.receivedAt}</span>
                  </div>
                  <div className="timeline-body text-mono text-sm">
                    {evt.payload.substring(0, 200)}
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

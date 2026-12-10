import { useState, useEffect, useCallback } from 'react';
import { api } from '../api/client.js';
import { useWebSocket, type WsMessage } from '../hooks/useWebSocket.js';

interface EventItem {
  id: number;
  eventId: string;
  identityKey: string;
  eventType: string;
  payload: string;
  receivedAt: string;
  isDemo: number;
}

export default function EventTimeline() {
  const [events, setEvents] = useState<EventItem[]>([]);
  const [filter, setFilter] = useState('');
  const [loading, setLoading] = useState(true);

  const loadEvents = useCallback(async () => {
    const url = filter ? `/api/events?limit=200&identity=${filter}` : '/api/events?limit=200';
    const res = await api.get<EventItem[]>(url);
    if (res.success && res.data) setEvents(res.data);
    setLoading(false);
  }, [filter]);

  const ws = useWebSocket(useCallback((msg: WsMessage) => {
    if (msg.type === 'event') {
      // 收到新事件，刷新列表
      loadEvents();
    }
  }, [loadEvents]));

  useEffect(() => {
    loadEvents();
  }, [loadEvents]);

  const eventTypeLabel: Record<string, string> = {
    heartbeat: '心跳',
    task_start: '任务开始',
    task_step: '任务步骤',
    task_complete: '任务完成',
    error: '错误',
    log: '日志',
  };

  return (
    <div className="card">
      <div className="card-title">
        <span>实时事件时间线</span>
        <div className="flex gap-8">
          <button
            className={`btn btn-sm ${filter === '' ? 'btn-primary' : ''}`}
            onClick={() => setFilter('')}
          >
            全部
          </button>
          <button
            className={`btn btn-sm ${filter === 'muse_a' ? 'btn-primary' : ''}`}
            onClick={() => setFilter('muse_a')}
          >
            Muse A
          </button>
          <button
            className={`btn btn-sm ${filter === 'muse_b' ? 'btn-primary' : ''}`}
            onClick={() => setFilter('muse_b')}
          >
            Muse B
          </button>
          <span className="ws-indicator">
            <span className={`ws-dot ${ws.connected ? 'connected' : 'disconnected'}`} />
            {ws.connected ? '实时' : '断开'}
          </span>
        </div>
      </div>

      {loading ? (
        <div className="empty-state">加载中...</div>
      ) : events.length === 0 ? (
        <div className="empty-state">暂无事件。等待 Muse A/B 发送事件。</div>
      ) : (
        <div className="timeline">
          {events.map((evt) => (
            <div key={evt.id} className="timeline-item">
              <span
                className="timeline-dot"
                style={{
                  background: evt.identityKey === 'muse_a' ? 'var(--muse-a)' : 'var(--muse-b)',
                }}
              />
              <div className="timeline-content">
                <div className="timeline-header">
                  <span className="badge badge-gray">
                    {eventTypeLabel[evt.eventType] ?? evt.eventType}
                  </span>
                  <span className="text-dim text-sm">{evt.identityKey}</span>
                  {evt.isDemo === 1 && <span className="demo-tag">DEMO_DATA</span>}
                  <span className="timeline-time">{evt.receivedAt}</span>
                </div>
                <div className="timeline-body text-mono text-sm">
                  <pre>{evt.payload}</pre>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

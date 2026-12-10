import { useState, useEffect } from 'react';
import { api } from '../api/client.js';

interface Snapshot {
  id: number;
  identityKey: string;
  eventCount: number;
  taskCount: number;
  completedTaskCount: number;
  failedTaskCount: number;
  alertCount: number;
  snapshotDate: string;
}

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

export default function Stats() {
  const [snapshots, setSnapshots] = useState<Snapshot[]>([]);
  const [overview, setOverview] = useState<OverviewStats | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    Promise.all([
      api.get<Snapshot[]>('/api/stats/snapshots?days=14'),
      api.get<OverviewStats>('/api/stats/overview'),
    ]).then(([snapRes, ovRes]) => {
      if (snapRes.success && snapRes.data) setSnapshots(snapRes.data);
      if (ovRes.success && ovRes.data) setOverview(ovRes.data);
      setLoading(false);
    });
  }, []);

  if (loading) {
    return <div className="empty-state">加载中...</div>;
  }

  // 按身份分组
  const museASnapshots = snapshots.filter((s) => s.identityKey === 'muse_a');
  const museBSnapshots = snapshots.filter((s) => s.identityKey === 'muse_b');
  const allSnapshots = snapshots.filter((s) => s.identityKey === 'all');

  return (
    <div>
      <div className="stats-grid mb-24">
        <div className="stat-card">
          <div className="stat-label">总事件</div>
          <div className="stat-value blue">{overview?.totalEvents ?? 0}</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">总任务</div>
          <div className="stat-value">{overview?.totalTasks ?? 0}</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">完成率</div>
          <div className="stat-value green">
            {overview && overview.totalTasks > 0
              ? Math.round((overview.completedTasks / overview.totalTasks) * 100)
              : 0
            }%
          </div>
        </div>
        <div className="stat-card">
          <div className="stat-label">失败率</div>
          <div className="stat-value red">
            {overview && overview.totalTasks > 0
              ? Math.round((overview.failedTasks / overview.totalTasks) * 100)
              : 0
            }%
          </div>
        </div>
      </div>

      <div className="card mb-24">
        <div className="card-title">Muse A 历史统计</div>
        {museASnapshots.length === 0 ? (
          <div className="empty-state">Muse A 未接入，暂无统计数据</div>
        ) : (
          <div style={{ overflowX: 'auto' }}>
            <table className="table">
              <thead>
                <tr>
                  <th>日期</th>
                  <th>事件数</th>
                  <th>任务数</th>
                  <th>完成</th>
                  <th>失败</th>
                  <th>告警</th>
                </tr>
              </thead>
              <tbody>
                {museASnapshots.map((s) => (
                  <tr key={s.id}>
                    <td>{s.snapshotDate}</td>
                    <td>{s.eventCount}</td>
                    <td>{s.taskCount}</td>
                    <td className="text-sm" style={{ color: 'var(--green)' }}>{s.completedTaskCount}</td>
                    <td className="text-sm" style={{ color: 'var(--red)' }}>{s.failedTaskCount}</td>
                    <td>{s.alertCount}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="card mb-24">
        <div className="card-title">Muse B 历史统计</div>
        {museBSnapshots.length === 0 ? (
          <div className="empty-state">Muse B 未接入，暂无统计数据</div>
        ) : (
          <div style={{ overflowX: 'auto' }}>
            <table className="table">
              <thead>
                <tr>
                  <th>日期</th>
                  <th>事件数</th>
                  <th>任务数</th>
                  <th>完成</th>
                  <th>失败</th>
                  <th>告警</th>
                </tr>
              </thead>
              <tbody>
                {museBSnapshots.map((s) => (
                  <tr key={s.id}>
                    <td>{s.snapshotDate}</td>
                    <td>{s.eventCount}</td>
                    <td>{s.taskCount}</td>
                    <td className="text-sm" style={{ color: 'var(--green)' }}>{s.completedTaskCount}</td>
                    <td className="text-sm" style={{ color: 'var(--red)' }}>{s.failedTaskCount}</td>
                    <td>{s.alertCount}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {allSnapshots.length > 0 && (
        <div className="card">
          <div className="card-title">总体统计快照</div>
          <div style={{ overflowX: 'auto' }}>
            <table className="table">
              <thead>
                <tr>
                  <th>日期</th>
                  <th>事件数</th>
                  <th>任务数</th>
                  <th>完成</th>
                  <th>失败</th>
                  <th>告警</th>
                </tr>
              </thead>
              <tbody>
                {allSnapshots.map((s) => (
                  <tr key={s.id}>
                    <td>{s.snapshotDate}</td>
                    <td>{s.eventCount}</td>
                    <td>{s.taskCount}</td>
                    <td className="text-sm" style={{ color: 'var(--green)' }}>{s.completedTaskCount}</td>
                    <td className="text-sm" style={{ color: 'var(--red)' }}>{s.failedTaskCount}</td>
                    <td>{s.alertCount}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}

import { useState, useEffect } from 'react';
import { api } from '../api/client.js';

interface Task {
  id: number;
  taskId: string;
  identityKey: string;
  taskName: string;
  status: string;
  priority: string;
  progress: number;
  startedAt: string;
  completedAt: string;
  isDemo: number;
  createdAt: string;
}

const statusBadge = (status: string) => {
  switch (status) {
    case 'completed': return 'badge-green';
    case 'running': return 'badge-blue';
    case 'failed': return 'badge-red';
    case 'cancelled': return 'badge-gray';
    default: return 'badge-gray';
  }
};

const priorityBadge = (priority: string) => {
  switch (priority) {
    case 'urgent': return 'badge-red';
    case 'high': return 'badge-orange';
    case 'low': return 'badge-gray';
    default: return 'badge-blue';
  }
};

export default function TaskCenter() {
  const [tasks, setTasks] = useState<Task[]>([]);
  const [filter, setFilter] = useState('');
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api.get<Task[]>('/api/tasks').then((res) => {
      if (res.success && res.data) setTasks(res.data);
      setLoading(false);
    });
  }, []);

  const filtered = filter ? tasks.filter((t) => t.status === filter) : tasks;

  return (
    <div className="card">
      <div className="card-title">
        <span>任务中心</span>
        <div className="flex gap-8">
          <button
            className={`btn btn-sm ${filter === '' ? 'btn-primary' : ''}`}
            onClick={() => setFilter('')}
          >
            全部
          </button>
          <button
            className={`btn btn-sm ${filter === 'running' ? 'btn-primary' : ''}`}
            onClick={() => setFilter('running')}
          >
            运行中
          </button>
          <button
            className={`btn btn-sm ${filter === 'completed' ? 'btn-primary' : ''}`}
            onClick={() => setFilter('completed')}
          >
            已完成
          </button>
          <button
            className={`btn btn-sm ${filter === 'failed' ? 'btn-primary' : ''}`}
            onClick={() => setFilter('failed')}
          >
            失败
          </button>
        </div>
      </div>

      {loading ? (
        <div className="empty-state">加载中...</div>
      ) : filtered.length === 0 ? (
        <div className="empty-state">暂无任务</div>
      ) : (
        <div style={{ overflowX: 'auto' }}>
          <table className="table">
            <thead>
              <tr>
                <th>任务名称</th>
                <th>身份</th>
                <th>状态</th>
                <th>优先级</th>
                <th style={{ width: '120px' }}>进度</th>
                <th>创建时间</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((task) => (
                <tr key={task.id}>
                  <td>
                    <span style={{ fontWeight: 500 }}>{task.taskName}</span>
                    <div className="text-dim text-sm text-mono">{task.taskId}</div>
                    {task.isDemo === 1 && <span className="demo-tag">DEMO_DATA</span>}
                  </td>
                  <td>
                    <span className="text-mono">{task.identityKey}</span>
                  </td>
                  <td>
                    <span className={`badge ${statusBadge(task.status)}`}>
                      {task.status}
                    </span>
                  </td>
                  <td>
                    <span className={`badge ${priorityBadge(task.priority)}`}>
                      {task.priority}
                    </span>
                  </td>
                  <td>
                    <div className="progress-bar">
                      <div
                        className={`progress-fill ${task.status === 'failed' ? 'red' : task.status === 'completed' ? 'green' : ''}`}
                        style={{ width: `${task.progress}%` }}
                      />
                    </div>
                    <div className="text-dim text-sm mt-8">{task.progress}%</div>
                  </td>
                  <td className="text-sm text-dim">{task.createdAt}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

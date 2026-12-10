import { useState, useEffect } from 'react';
import { api } from '../api/client.js';

interface Agent {
  id: number;
  agentId: string;
  identityKey: string;
  agentName: string;
  agentType: string;
  status: string;
  lastHeartbeatAt: string;
  currentTaskId: string;
  isDemo: number;
}

const statusBadge = (status: string) => {
  switch (status) {
    case 'idle': return 'badge-gray';
    case 'busy': return 'badge-blue';
    case 'error': return 'badge-red';
    case 'offline': return 'badge-gray';
    default: return 'badge-gray';
  }
};

const agentTypeLabel: Record<string, string> = {
  planner: '规划者',
  executor: '执行者',
  reviewer: '审查者',
  tester: '测试者',
};

export default function AgentPanel() {
  const [agents, setAgents] = useState<Agent[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api.get<Agent[]>('/api/agents').then((res) => {
      if (res.success && res.data) setAgents(res.data);
      setLoading(false);
    });
    const interval = setInterval(() => {
      api.get<Agent[]>('/api/agents').then((res) => {
        if (res.success && res.data) setAgents(res.data);
      });
    }, 10000);
    return () => clearInterval(interval);
  }, []);

  return (
    <div className="card">
      <div className="card-title">
        <span>智能体状态面板</span>
        <span className="text-dim text-sm">实时刷新</span>
      </div>

      {loading ? (
        <div className="empty-state">加载中...</div>
      ) : agents.length === 0 ? (
        <div className="empty-state">
          暂无智能体。Muse A / Muse B 尚未接入，系统等待真实或模拟数据。
        </div>
      ) : (
        <div style={{ overflowX: 'auto' }}>
          <table className="table">
            <thead>
              <tr>
                <th>智能体名称</th>
                <th>类型</th>
                <th>归属身份</th>
                <th>状态</th>
                <th>当前任务</th>
                <th>最后心跳</th>
              </tr>
            </thead>
            <tbody>
              {agents.map((agent) => (
                <tr key={agent.id}>
                  <td>
                    <span style={{ fontWeight: 500 }}>{agent.agentName}</span>
                    <div className="text-dim text-sm text-mono">{agent.agentId}</div>
                    {agent.isDemo === 1 && <span className="demo-tag">DEMO_DATA</span>}
                  </td>
                  <td>
                    <span className="badge badge-purple">
                      {agentTypeLabel[agent.agentType] ?? agent.agentType}
                    </span>
                  </td>
                  <td>
                    <span className="text-mono">{agent.identityKey}</span>
                  </td>
                  <td>
                    <span className={`badge ${statusBadge(agent.status)}`}>
                      {agent.status}
                    </span>
                  </td>
                  <td className="text-sm text-mono">
                    {agent.currentTaskId || '—'}
                  </td>
                  <td className="text-sm text-dim">
                    {agent.lastHeartbeatAt || '—'}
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

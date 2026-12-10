import { useState, useEffect } from 'react';
import { Outlet, NavLink, useLocation, useNavigate } from 'react-router-dom';
import { useWebSocket } from './hooks/useWebSocket.js';
import { getIdentity, clearAuth } from './api/client.js';

const navItems = [
  { path: '/', label: '监控总览', icon: '📊', end: true },
  { path: '/tasks', label: '任务中心', icon: '📋' },
  { path: '/agents', label: '智能体面板', icon: '🤖' },
  { path: '/events', label: '事件时间线', icon: '⚡' },
  { path: '/alerts', label: '异常告警', icon: '🔔' },
  { path: '/audit', label: '审计中心', icon: '🔍' },
  { path: '/stats', label: '历史统计', icon: '📈' },
  { path: '/backup', label: '备份恢复', icon: '💾' },
];

export default function App() {
  const location = useLocation();
  const navigate = useNavigate();
  const [identity] = useState(() => getIdentity() ?? '');
  const ws = useWebSocket();

  // 未登录跳转到登录页
  useEffect(() => {
    const token = localStorage.getItem('atm_token');
    if (!token && location.pathname !== '/login') {
      navigate('/login');
    }
  }, [location.pathname, navigate]);

  if (location.pathname === '/login') {
    return <Outlet />;
  }

  const identityName = identity === 'muse_a' ? 'Muse A' : identity === 'muse_b' ? 'Muse B' : '';
  const identityColor = identity === 'muse_a' ? 'var(--muse-a)' : 'var(--muse-b)';

  const handleLogout = () => {
    clearAuth();
    navigate('/login');
  };

  return (
    <div className="app-layout">
      <aside className="sidebar">
        <div className="sidebar-logo">AI Team Monitor</div>
        <nav className="sidebar-nav">
          {navItems.map((item) => (
            <NavLink
              key={item.path}
              to={item.path}
              end={item.end}
              className={({ isActive }) => `nav-item ${isActive ? 'active' : ''}`}
            >
              <span className="nav-icon">{item.icon}</span>
              <span>{item.label}</span>
            </NavLink>
          ))}
        </nav>
        <div className="sidebar-footer">
          <div className="flex items-center gap-8 mb-8">
            <span
              className="identity-dot"
              style={{ background: identityColor }}
            />
            <span>{identityName || '未登录'}</span>
          </div>
          <div className="ws-indicator mb-8">
            <span className={`ws-dot ${ws.connected ? 'connected' : 'disconnected'}`} />
            <span>{ws.connected ? '实时连接' : '重连中...'}</span>
          </div>
          <button className="btn btn-sm w-full" onClick={handleLogout}>
            退出登录
          </button>
        </div>
      </aside>
      <main className="main-content">
        <Outlet />
      </main>
    </div>
  );
}

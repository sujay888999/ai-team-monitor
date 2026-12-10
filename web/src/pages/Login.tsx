import { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { api, setToken, setIdentity, getToken } from '../api/client.js';

interface IdentityInfo {
  identityKey: string;
  displayName: string;
  status: string;
}

export default function Login() {
  const navigate = useNavigate();
  const [identities, setIdentities] = useState<IdentityInfo[]>([]);
  const [selected, setSelected] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    // 如果已登录，直接跳转
    if (getToken()) {
      navigate('/');
      return;
    }
    api.get<IdentityInfo[]>('/api/auth/identities').then((res) => {
      if (res.success && res.data) {
        setIdentities(res.data);
      }
    });
  }, [navigate]);

  const handleLogin = async () => {
    if (!selected) {
      setError('请选择登录身份');
      return;
    }
    setLoading(true);
    setError('');

    const res = await api.post<{ token: string; expiresAt: string }>('/api/auth/login', {
      identityKey: selected,
    });

    if (res.success && res.data) {
      setToken(res.data.token);
      setIdentity(selected);
      navigate('/');
    } else {
      setError(res.error || '登录失败');
    }
    setLoading(false);
  };

  return (
    <div className="login-container">
      <div className="login-card">
        <div className="login-title">AI Team Monitor</div>
        <div className="login-subtitle">选择身份登录监控系统</div>

        {identities.map((id) => (
          <div
            key={id.identityKey}
            className={`identity-option ${selected === id.identityKey ? 'selected' : ''}`}
            onClick={() => setSelected(id.identityKey)}
          >
            <span className={`identity-dot ${id.identityKey === 'muse_a' ? 'muse-a' : 'muse-b'}`} />
            <div className="flex-col">
              <span style={{ fontWeight: 600 }}>{id.displayName}</span>
              <span className="text-dim text-sm">
                {id.status === 'connected' ? '已接入' : '未接入'}
              </span>
            </div>
          </div>
        ))}

        {error && <div className="error-text">{error}</div>}

        <button
          className="btn btn-primary w-full mt-16"
          onClick={handleLogin}
          disabled={loading}
        >
          {loading ? '登录中...' : '登录'}
        </button>

        <div className="text-dim text-sm mt-16" style={{ textAlign: 'center' }}>
          仅监听 127.0.0.1，本地访问
        </div>
      </div>
    </div>
  );
}

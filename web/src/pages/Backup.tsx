import { useState, useEffect } from 'react';
import { api } from '../api/client.js';

interface BackupRecord {
  id: number;
  backupFile: string;
  fileSize: number;
  status: string;
  createdAt: string;
}

export default function Backup() {
  const [backups, setBackups] = useState<BackupRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [creating, setCreating] = useState(false);
  const [restoring, setRestoring] = useState<string | null>(null);
  const [message, setMessage] = useState('');

  const loadBackups = async () => {
    const res = await api.get<BackupRecord[]>('/api/backup/list');
    if (res.success && res.data) setBackups(res.data);
    setLoading(false);
  };

  useEffect(() => {
    loadBackups();
  }, []);

  const handleCreate = async () => {
    setCreating(true);
    setMessage('');
    const res = await api.post('/api/backup/create');
    if (res.success) {
      setMessage('备份成功！');
      loadBackups();
    } else {
      setMessage(`备份失败: ${res.error}`);
    }
    setCreating(false);
  };

  const handleRestore = async (backupFile: string) => {
    setRestoring(backupFile);
    setMessage('恢复中，请稍候...');
    const res = await api.post('/api/backup/restore', { backupFile });
    if (res.success) {
      setMessage('恢复成功！数据库已从备份还原。');
    } else {
      setMessage(`恢复失败: ${res.error}`);
    }
    setRestoring(null);
  };

  const formatSize = (bytes: number): string => {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / 1024 / 1024).toFixed(2)} MB`;
  };

  return (
    <div className="card">
      <div className="card-title">
        <span>数据库备份与恢复</span>
        <button className="btn btn-primary btn-sm" onClick={handleCreate} disabled={creating}>
          {creating ? '备份中...' : '立即备份'}
        </button>
      </div>

      {message && (
        <div className="card mb-16" style={{ padding: '12px', background: 'var(--bg-hover)' }}>
          {message}
        </div>
      )}

      <div className="card mb-16" style={{ background: 'var(--bg-hover)', padding: '12px' }}>
        <div className="text-sm text-dim">
          备份策略：每 6 小时自动备份，保留 14 天。备份文件存储在 data/backups/ 目录。
          <br />
          数据库路径：D:\AI-Team-Monitor\data\monitor.db
        </div>
      </div>

      {loading ? (
        <div className="empty-state">加载中...</div>
      ) : backups.length === 0 ? (
        <div className="empty-state">暂无备份记录</div>
      ) : (
        <div style={{ overflowX: 'auto' }}>
          <table className="table">
            <thead>
              <tr>
                <th>备份文件</th>
                <th>大小</th>
                <th>状态</th>
                <th>创建时间</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              {backups.map((b) => (
                <tr key={b.id}>
                  <td className="text-mono text-sm">{b.backupFile}</td>
                  <td>{formatSize(b.fileSize)}</td>
                  <td>
                    <span className={`badge ${b.status === 'completed' ? 'badge-green' : 'badge-red'}`}>
                      {b.status}
                    </span>
                  </td>
                  <td className="text-sm text-dim">{b.createdAt}</td>
                  <td>
                    <button
                      className="btn btn-sm"
                      onClick={() => handleRestore(b.backupFile)}
                      disabled={restoring === b.backupFile}
                    >
                      {restoring === b.backupFile ? '恢复中...' : '恢复'}
                    </button>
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

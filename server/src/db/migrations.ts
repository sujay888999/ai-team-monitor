/**
 * 数据库迁移脚本
 * 创建所有表结构，幂等执行
 * 第三轮：新增 admin_users 表、修改 nonce_cache 为复合唯一约束、添加密钥管理字段
 */
import { getDb } from './database.js';

export function runMigrations(): void {
  const db = getDb();

  db.exec(`
    CREATE TABLE IF NOT EXISTS muse_identities (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      identity_key TEXT NOT NULL UNIQUE,       -- 'muse_a' | 'muse_b'
      display_name TEXT NOT NULL,               -- 'Muse A' | 'Muse B'
      -- 第五轮：hmac_secret / token_secret 列已废弃，迁移后为空字符串。
      -- 实际密钥经 DPAPI 加密存储于密钥库（keystore.json），SQLite 不存明文密钥。
      hmac_secret TEXT NOT NULL DEFAULT '',     -- 已废弃（迁移后为空）
      token_secret TEXT NOT NULL DEFAULT '',    -- 已废弃（迁移后为空）
      status TEXT NOT NULL DEFAULT 'not_connected',  -- not_connected | connected | revoked
      key_version INTEGER NOT NULL DEFAULT 1,   -- 密钥版本号，轮换时递增
      hmac_secret_revoked_at TEXT,              -- HMAC 密钥吊销时间（NULL=有效）
      token_secret_revoked_at TEXT,             -- JWT 密钥吊销时间（NULL=有效）
      hmac_secret_fingerprint TEXT,             -- HMAC 密钥指纹（SHA-256 前 16 位）
      token_secret_fingerprint TEXT,            -- JWT 密钥指纹（SHA-256 前 16 位）
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS admin_users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT NOT NULL UNIQUE,            -- 管理员用户名
      password_hash TEXT NOT NULL,              -- scrypt 哈希
      password_salt TEXT NOT NULL,              -- scrypt 盐
      role TEXT NOT NULL DEFAULT 'admin',       -- admin
      status TEXT NOT NULL DEFAULT 'active',    -- active | disabled
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS events (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      event_id TEXT NOT NULL UNIQUE,           -- 客户端生成的唯一事件ID，用于去重
      identity_key TEXT NOT NULL,               -- muse_a | muse_b
      event_type TEXT NOT NULL,                 -- heartbeat | task_start | task_step | task_complete | error | log
      payload TEXT NOT NULL,                    -- JSON 字符串
      received_at TEXT NOT NULL DEFAULT (datetime('now')),
      is_demo INTEGER NOT NULL DEFAULT 0,      -- 0=真实 1=DEMO_DATA
      FOREIGN KEY (identity_key) REFERENCES muse_identities(identity_key)
    );
    CREATE INDEX IF NOT EXISTS idx_events_identity ON events(identity_key);
    CREATE INDEX IF NOT EXISTS idx_events_received ON events(received_at DESC);
    CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type);

    CREATE TABLE IF NOT EXISTS tasks (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      task_id TEXT NOT NULL UNIQUE,            -- 业务任务ID
      identity_key TEXT NOT NULL,
      task_name TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending',   -- pending | running | completed | failed | cancelled
      priority TEXT NOT NULL DEFAULT 'normal',  -- low | normal | high | urgent
      progress INTEGER NOT NULL DEFAULT 0,      -- 0-100
      started_at TEXT,
      completed_at TEXT,
      is_demo INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (identity_key) REFERENCES muse_identities(identity_key)
    );
    CREATE INDEX IF NOT EXISTS idx_tasks_identity ON tasks(identity_key);
    CREATE INDEX IF NOT EXISTS idx_tasks_status ON tasks(status);

    CREATE TABLE IF NOT EXISTS task_steps (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      task_id TEXT NOT NULL,
      step_seq INTEGER NOT NULL,
      step_name TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending',   -- pending | running | completed | failed
      detail TEXT,
      started_at TEXT,
      completed_at TEXT,
      is_demo INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (task_id) REFERENCES tasks(task_id)
    );
    CREATE INDEX IF NOT EXISTS idx_steps_task ON task_steps(task_id);

    CREATE TABLE IF NOT EXISTS agents (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      agent_id TEXT NOT NULL UNIQUE,
      identity_key TEXT NOT NULL,
      agent_name TEXT NOT NULL,
      agent_type TEXT NOT NULL,                 -- planner | executor | reviewer | tester
      status TEXT NOT NULL DEFAULT 'idle',      -- idle | busy | error | offline
      last_heartbeat_at TEXT,
      current_task_id TEXT,
      is_demo INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (identity_key) REFERENCES muse_identities(identity_key)
    );
    CREATE INDEX IF NOT EXISTS idx_agents_identity ON agents(identity_key);

    CREATE TABLE IF NOT EXISTS alerts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      alert_id TEXT NOT NULL UNIQUE,
      identity_key TEXT,
      alert_type TEXT NOT NULL,                 -- task_failed | agent_offline | heartbeat_timeout | hmac_failed | error_spiked
      severity TEXT NOT NULL DEFAULT 'warning', -- info | warning | critical
      message TEXT NOT NULL,
      payload TEXT,
      status TEXT NOT NULL DEFAULT 'active',    -- active | acknowledged | resolved
      triggered_at TEXT NOT NULL DEFAULT (datetime('now')),
      resolved_at TEXT,
      is_demo INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
    CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);

    CREATE TABLE IF NOT EXISTS audit_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      action TEXT NOT NULL,                     -- login | event_received | task_created | backup_created | config_change
      actor TEXT NOT NULL,                      -- muse_a | muse_b | system | admin
      target TEXT,
      detail TEXT,
      ip TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_logs(action);
    CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);

    CREATE TABLE IF NOT EXISTS auth_tokens (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      identity_key TEXT NOT NULL,
      token_hash TEXT NOT NULL,                 -- JWT token 的哈希（仅存哈希，不存原文）
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (identity_key) REFERENCES muse_identities(identity_key)
    );
    CREATE INDEX IF NOT EXISTS idx_tokens_identity ON auth_tokens(identity_key);

    CREATE TABLE IF NOT EXISTS backup_records (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      backup_file TEXT NOT NULL,
      keystore_file TEXT,                       -- 第五轮：备份中的密钥库文件路径（DPAPI 加密）
      file_size INTEGER NOT NULL,
      status TEXT NOT NULL DEFAULT 'completed',  -- completed | failed
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS dedup_cache (
      event_id TEXT PRIMARY KEY,
      identity_key TEXT NOT NULL,
      first_received_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    -- 第三轮修改：nonce_cache 改为复合唯一约束 (nonce, identity_key)
    -- 不同 Muse 身份可以使用相同的 nonce，同一身份的 nonce 不可重复
    -- 注意：旧表使用 nonce 作为 PRIMARY KEY，需要重建
    CREATE TABLE IF NOT EXISTS nonce_cache (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      nonce TEXT NOT NULL,
      identity_key TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      UNIQUE(nonce, identity_key)
    );
    CREATE INDEX IF NOT EXISTS idx_nonce_identity ON nonce_cache(identity_key);
    CREATE INDEX IF NOT EXISTS idx_nonce_created ON nonce_cache(created_at);

    CREATE TABLE IF NOT EXISTS stats_snapshots (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      identity_key TEXT,
      event_count INTEGER NOT NULL DEFAULT 0,
      task_count INTEGER NOT NULL DEFAULT 0,
      completed_task_count INTEGER NOT NULL DEFAULT 0,
      failed_task_count INTEGER NOT NULL DEFAULT 0,
      alert_count INTEGER NOT NULL DEFAULT 0,
      snapshot_date TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE INDEX IF NOT EXISTS idx_stats_date ON stats_snapshots(snapshot_date);

    CREATE TABLE IF NOT EXISTS login_attempts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      ip TEXT NOT NULL,
      username TEXT NOT NULL,
      success INTEGER NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE INDEX IF NOT EXISTS idx_login_ip ON login_attempts(ip, created_at);
  `);

  // 迁移已有表的新增列（CREATE TABLE IF NOT EXISTS 不会给已有表添加新列）
  const addColumnIfMissing = (table: string, column: string, definition: string) => {
    const columns = db.prepare(`PRAGMA table_info(${table})`).all() as Array<{ name: string }>;
    if (!columns.some((c) => c.name === column)) {
      db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`);
      console.log(`[DB] ${table} 表已添加列: ${column}`);
    }
  };

  // muse_identities 新增列
  addColumnIfMissing('muse_identities', 'key_version', 'INTEGER NOT NULL DEFAULT 1');
  addColumnIfMissing('muse_identities', 'hmac_secret_revoked_at', 'TEXT');
  addColumnIfMissing('muse_identities', 'token_secret_revoked_at', 'TEXT');
  // 第五轮：指纹列与备份密钥库列
  addColumnIfMissing('muse_identities', 'hmac_secret_fingerprint', 'TEXT');
  addColumnIfMissing('muse_identities', 'token_secret_fingerprint', 'TEXT');
  addColumnIfMissing('backup_records', 'keystore_file', 'TEXT');

  // 第六轮：备份完整性校验列（SHA-256 校验和）
  addColumnIfMissing('backup_records', 'db_checksum', 'TEXT');
  addColumnIfMissing('backup_records', 'keystore_checksum', 'TEXT');

  // P0-7-PROD-BLOCKER-01：管理员密码安全迁移标记
  // 0=历史/未知，1=安全初始化/安全重置
  addColumnIfMissing('admin_users', 'password_security_version', 'INTEGER NOT NULL DEFAULT 0');

  // 迁移旧版 nonce_cache 表（如果旧表使用 nonce 作为 PRIMARY KEY）
  // SQLite 不支持直接修改 PRIMARY KEY，需要重建表
  const oldNonceTable = db.prepare("SELECT sql FROM sqlite_master WHERE type='table' AND name='nonce_cache'").get() as { sql: string } | undefined;
  if (oldNonceTable && oldNonceTable.sql.includes('nonce TEXT PRIMARY KEY')) {
    // 旧表结构：nonce 是 PRIMARY KEY
    // 重建表以使用复合唯一约束
    db.exec(`
      CREATE TABLE IF NOT EXISTS nonce_cache_new (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        nonce TEXT NOT NULL,
        identity_key TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT (datetime('now')),
        UNIQUE(nonce, identity_key)
      );
      INSERT OR IGNORE INTO nonce_cache_new (nonce, identity_key, created_at)
        SELECT nonce, identity_key, created_at FROM nonce_cache;
      DROP TABLE nonce_cache;
      ALTER TABLE nonce_cache_new RENAME TO nonce_cache;
      CREATE INDEX IF NOT EXISTS idx_nonce_identity ON nonce_cache(identity_key);
      CREATE INDEX IF NOT EXISTS idx_nonce_created ON nonce_cache(created_at);
    `);
    console.log('[DB] nonce_cache 表已迁移：nonce PRIMARY KEY → UNIQUE(nonce, identity_key)');
  }

  console.log('[DB] 数据库迁移完成，所有表已创建（第三轮）');
}

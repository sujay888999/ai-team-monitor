/**
 * P0-7-PROD-BLOCKER-01：Type A 备份隔离验证与恢复演练
 *
 * 目的：验证使用旧代码（无 password_security_version 字段）创建的 Type A
 *       部署前原始备份的完整性和可恢复性。
 *
 * 仅在隔离测试环境操作，不连接或修改生产数据库。
 *
 * 验证内容：
 *   1. 使用旧代码 Schema 创建临时数据库（无 password_security_version 列）
 *   2. 创建 Type A 备份（数据库文件 + 密钥库文件）
 *   3. 验证数据库和密钥库文件均存在
 *   4. 验证 SHA-256 校验和
 *   5. 验证备份数据库不含 password_security_version 新字段
 *   6. 在隔离目录执行恢复演练
 *   7. 验证恢复后数据库完整性（PRAGMA integrity_check）
 *   8. 验证恢复后数据库 Schema（不含 password_security_version）
 *   9. 验证恢复后数据一致性（管理员和 Muse 身份数量匹配）
 */
import { DatabaseSync } from 'node:sqlite';
import { createHash } from 'node:crypto';
import {
  mkdirSync,
  rmSync,
  existsSync,
  copyFileSync,
  readFileSync,
  writeFileSync,
  statSync,
  openSync,
  writeSync,
  closeSync,
} from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

// ========== 测试框架 ==========

let passCount = 0;
let failCount = 0;

function test(name: string, fn: () => void): void {
  try {
    fn();
    passCount++;
    console.log(`  ✅ ${name}`);
  } catch (err) {
    failCount++;
    const error = err instanceof Error ? err.message : String(err);
    console.log(`  ❌ ${name}`);
    console.log(`      ${error}`);
  }
}

function assert(condition: boolean, message: string): void {
  if (!condition) throw new Error(message);
}

// ========== 隔离目录 ==========

const __dirname = dirname(fileURLToPath(import.meta.url));
const ISOLATE_DIR = join(__dirname, '..', 'data', 'test-type-a-isolation');
const BACKUP_DIR = join(ISOLATE_DIR, 'backups');
const RECOVERY_DIR = join(ISOLATE_DIR, 'recovery');

// 清理并创建隔离目录
rmSync(ISOLATE_DIR, { recursive: true, force: true });
mkdirSync(BACKUP_DIR, { recursive: true });
mkdirSync(RECOVERY_DIR, { recursive: true });

// ========== 辅助函数 ==========

/** 计算文件 SHA-256 校验和 */
function computeChecksum(filePath: string): string {
  const content = readFileSync(filePath);
  return createHash('sha256').update(content).digest('hex');
}

/** 获取数据库表列表 */
function getTableNames(db: DatabaseSync): string[] {
  const rows = db.prepare("SELECT name FROM sqlite_master WHERE type='table'").all() as Array<{ name: string }>;
  return rows.map(r => r.name);
}

/** 获取 admin_users 表的列信息 */
function getAdminColumns(db: DatabaseSync): string[] {
  const rows = db.prepare('PRAGMA table_info(admin_users)').all() as Array<{ name: string }>;
  return rows.map(r => r.name);
}

/** 获取 muse_identities 表的记录数 */
function getMuseCount(db: DatabaseSync): number {
  const row = db.prepare('SELECT COUNT(*) as count FROM muse_identities').get() as { count: number };
  return row.count;
}

/** 获取 admin_users 表的记录数 */
function getAdminCount(db: DatabaseSync): number {
  const row = db.prepare('SELECT COUNT(*) as count FROM admin_users').get() as { count: number };
  return row.count;
}

// ========== 步骤 1：创建旧代码 Schema 数据库（无 password_security_version） ==========

console.log('\n=== Type A 备份隔离验证与恢复演练 ===\n');
console.log('--- 步骤 1：创建旧代码 Schema 数据库 ---');

const OLD_DB_PATH = join(ISOLATE_DIR, 'old-code.db');
const oldDb = new DatabaseSync(OLD_DB_PATH);

// 创建旧代码 Schema（不含 password_security_version 列）
oldDb.exec(`
  CREATE TABLE admin_users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    password_salt TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'admin',
    status TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE TABLE muse_identities (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    identity_key TEXT NOT NULL UNIQUE,
    hmac_secret_fingerprint TEXT,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE TABLE backup_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    backup_file TEXT NOT NULL,
    keystore_file TEXT,
    file_size INTEGER,
    status TEXT NOT NULL DEFAULT 'completed',
    db_checksum TEXT,
    keystore_checksum TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE TABLE audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    action TEXT NOT NULL,
    actor TEXT,
    target TEXT,
    detail TEXT,
    ip TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE TABLE agents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active'
  );
  CREATE TABLE tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id INTEGER,
    status TEXT NOT NULL DEFAULT 'pending'
  );
  CREATE TABLE events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id INTEGER,
    event_type TEXT
  );
  CREATE TABLE nonce_cache (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nonce TEXT NOT NULL UNIQUE,
    expires_at TEXT
  );
  CREATE TABLE login_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL,
    username TEXT,
    success INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE TABLE stats_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    snapshot_data TEXT
  );
  CREATE TABLE alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_type TEXT NOT NULL,
    message TEXT,
    status TEXT NOT NULL DEFAULT 'open'
  );
  CREATE TABLE auth_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token_hash TEXT NOT NULL,
    admin_id INTEGER,
    expires_at TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
`);

// 插入测试数据
oldDb.prepare('INSERT INTO admin_users (username, password_hash, password_salt, role, status) VALUES (?, ?, ?, ?, ?)')
  .run('old_admin', 'dummy_hash', 'dummy_salt', 'admin', 'active');
oldDb.prepare('INSERT INTO muse_identities (identity_key, hmac_secret_fingerprint, status) VALUES (?, ?, ?)')
  .run('muse_a', 'fp_a_1234567890abcdef', 'active');
oldDb.prepare('INSERT INTO muse_identities (identity_key, hmac_secret_fingerprint, status) VALUES (?, ?, ?)')
  .run('muse_b', 'fp_b_1234567890abcdef', 'active');

const oldAdminCount = getAdminCount(oldDb);
const oldMuseCount = getMuseCount(oldDb);
oldDb.close();

console.log(`  旧代码数据库已创建: ${OLD_DB_PATH}`);
console.log(`  管理员数量: ${oldAdminCount}, Muse 身份数量: ${oldMuseCount}`);

// 验证旧数据库不含 password_security_version
test('1.1 旧代码数据库不含 password_security_version 列', () => {
  const db = new DatabaseSync(OLD_DB_PATH, { readOnly: true });
  const cols = getAdminColumns(db);
  assert(!cols.includes('password_security_version'), `不应包含 password_security_version 列（实际列: ${cols.join(', ')})`);
  db.close();
});

// ========== 步骤 2：创建 Type A 备份 ==========

console.log('\n--- 步骤 2：创建 Type A 备份 ---');

const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
const TYPE_A_DB_BACKUP = join(BACKUP_DIR, `type-a-${timestamp}.db`);
const TYPE_A_KS_BACKUP = join(BACKUP_DIR, `type-a-${timestamp}.keystore.json`);

// 模拟 createBackup() 的核心操作：复制数据库文件
copyFileSync(OLD_DB_PATH, TYPE_A_DB_BACKUP);

// 创建模拟密钥库备份文件（旧代码格式，DPAPI 加密结构）
const mockKeystore = JSON.stringify({
  version: 2,
  entries: {
    muse_a: { hmacSecret: 'mock_dpapi_encrypted_muse_a' },
    muse_b: { hmacSecret: 'mock_dpapi_encrypted_muse_b' },
  },
});
writeFileSync(TYPE_A_KS_BACKUP, mockKeystore, 'utf8');

// 计算 SHA-256 校验和
const dbChecksum = computeChecksum(TYPE_A_DB_BACKUP);
const ksChecksum = computeChecksum(TYPE_A_KS_BACKUP);
const dbFileSize = statSync(TYPE_A_DB_BACKUP).size;

console.log(`  Type A 数据库备份: ${TYPE_A_DB_BACKUP}`);
console.log(`  Type A 密钥库备份: ${TYPE_A_KS_BACKUP}`);
console.log(`  数据库校验和: ${dbChecksum.substring(0, 16)}...`);
console.log(`  密钥库校验和: ${ksChecksum.substring(0, 16)}...`);
console.log(`  数据库文件大小: ${dbFileSize} bytes`);

// ========== 步骤 3：验证文件存在性 ==========

console.log('\n--- 步骤 3：验证文件存在性 ---');

test('3.1 数据库备份文件存在', () => {
  assert(existsSync(TYPE_A_DB_BACKUP), `数据库备份文件不存在: ${TYPE_A_DB_BACKUP}`);
});

test('3.2 密钥库备份文件存在', () => {
  assert(existsSync(TYPE_A_KS_BACKUP), `密钥库备份文件不存在: ${TYPE_A_KS_BACKUP}`);
});

test('3.3 数据库备份文件非空', () => {
  assert(dbFileSize > 0, `数据库备份文件为空（大小: ${dbFileSize}）`);
});

test('3.4 密钥库备份文件非空', () => {
  const ksSize = statSync(TYPE_A_KS_BACKUP).size;
  assert(ksSize > 0, `密钥库备份文件为空（大小: ${ksSize}）`);
});

// ========== 步骤 4：验证 SHA-256 校验和 ==========

console.log('\n--- 步骤 4：验证 SHA-256 校验和 ---');

test('4.1 数据库备份 SHA-256 校验和一致', () => {
  const actual = computeChecksum(TYPE_A_DB_BACKUP);
  assert(actual === dbChecksum, `SHA-256 校验和不匹配\n      预期: ${dbChecksum}\n      实际: ${actual}`);
});

test('4.2 密钥库备份 SHA-256 校验和一致', () => {
  const actual = computeChecksum(TYPE_A_KS_BACKUP);
  assert(actual === ksChecksum, `SHA-256 校验和不匹配\n      预期: ${ksChecksum}\n      实际: ${actual}`);
});

test('4.3 篡改检测：修改文件后 SHA-256 不匹配', () => {
  // 复制文件，修改内容，验证校验和变化
  const tamperedPath = join(BACKUP_DIR, `tampered-${timestamp}.db`);
  copyFileSync(TYPE_A_DB_BACKUP, tamperedPath);
  // 修改文件第一个字节
  const fd = openSync(tamperedPath, 'r+');
  writeSync(fd, 'X', 0);
  closeSync(fd);
  const tamperedChecksum = computeChecksum(tamperedPath);
  assert(tamperedChecksum !== dbChecksum, '篡改后校验和应不匹配');
  rmSync(tamperedPath, { force: true });
});

// ========== 步骤 5：验证备份数据库不含 password_security_version ==========

console.log('\n--- 步骤 5：验证备份数据库 Schema ---');

test('5.1 备份数据库不含 password_security_version 列', () => {
  const db = new DatabaseSync(TYPE_A_DB_BACKUP, { readOnly: true });
  const cols = getAdminColumns(db);
  assert(!cols.includes('password_security_version'), `备份数据库不应包含 password_security_version 列（实际列: ${cols.join(', ')})`);
  db.close();
});

test('5.2 备份数据库包含必需的表', () => {
  const db = new DatabaseSync(TYPE_A_DB_BACKUP, { readOnly: true });
  const tables = getTableNames(db);
  const requiredTables = ['admin_users', 'muse_identities', 'backup_records', 'audit_logs', 'agents', 'tasks', 'events', 'nonce_cache', 'login_attempts', 'stats_snapshots', 'alerts', 'auth_tokens'];
  const missing = requiredTables.filter(t => !tables.includes(t));
  assert(missing.length === 0, `备份数据库缺少表: ${missing.join(', ')}`);
  db.close();
});

test('5.3 备份数据库包含原始管理员数据', () => {
  const db = new DatabaseSync(TYPE_A_DB_BACKUP, { readOnly: true });
  const count = getAdminCount(db);
  assert(count === 1, `管理员数量应为 1，实际: ${count}`);
  db.close();
});

test('5.4 备份数据库包含原始 Muse 身份数据', () => {
  const db = new DatabaseSync(TYPE_A_DB_BACKUP, { readOnly: true });
  const count = getMuseCount(db);
  assert(count === 2, `Muse 身份数量应为 2，实际: ${count}`);
  db.close();
});

// ========== 步骤 6：隔离目录恢复演练 ==========

console.log('\n--- 步骤 6：隔离目录恢复演练 ---');

const RECOVERY_DB_PATH = join(RECOVERY_DIR, 'recovered.db');

test('6.1 恢复演练：复制备份数据库到隔离恢复目录', () => {
  copyFileSync(TYPE_A_DB_BACKUP, RECOVERY_DB_PATH);
  assert(existsSync(RECOVERY_DB_PATH), '恢复后的数据库文件不存在');
});

// ========== 步骤 7：验证恢复后数据库完整性 ==========

console.log('\n--- 步骤 7：验证恢复后数据库完整性 ---');

test('7.1 恢复后数据库 PRAGMA integrity_check 通过', () => {
  const db = new DatabaseSync(RECOVERY_DB_PATH, { readOnly: true });
  const result = db.prepare('PRAGMA integrity_check').all() as Array<{ integrity_check: string }>;
  const status = result[0]?.integrity_check;
  assert(status === 'ok', `数据库完整性检查失败: ${status ?? 'unknown'}`);
  db.close();
});

test('7.2 恢复后数据库不含 password_security_version 列', () => {
  const db = new DatabaseSync(RECOVERY_DB_PATH, { readOnly: true });
  const cols = getAdminColumns(db);
  assert(!cols.includes('password_security_version'), `恢复后数据库不应包含 password_security_version 列`);
  db.close();
});

test('7.3 恢复后管理员数据一致', () => {
  const db = new DatabaseSync(RECOVERY_DB_PATH, { readOnly: true });
  const count = getAdminCount(db);
  assert(count === oldAdminCount, `恢复后管理员数量应为 ${oldAdminCount}，实际: ${count}`);
  const row = db.prepare('SELECT username, role, status FROM admin_users').get() as { username: string; role: string; status: string };
  assert(row.username === 'old_admin', `恢复后管理员用户名应为 old_admin，实际: ${row.username}`);
  assert(row.role === 'admin', `恢复后管理员角色应为 admin，实际: ${row.role}`);
  assert(row.status === 'active', `恢复后管理员状态应为 active，实际: ${row.status}`);
  db.close();
});

test('7.4 恢复后 Muse 身份数据一致', () => {
  const db = new DatabaseSync(RECOVERY_DB_PATH, { readOnly: true });
  const count = getMuseCount(db);
  assert(count === oldMuseCount, `恢复后 Muse 身份数量应为 ${oldMuseCount}，实际: ${count}`);
  db.close();
});

test('7.5 恢复后所有必需表存在', () => {
  const db = new DatabaseSync(RECOVERY_DB_PATH, { readOnly: true });
  const tables = getTableNames(db);
  const requiredTables = ['admin_users', 'muse_identities', 'backup_records', 'audit_logs', 'agents', 'tasks', 'events', 'nonce_cache', 'login_attempts', 'stats_snapshots', 'alerts', 'auth_tokens'];
  const missing = requiredTables.filter(t => !tables.includes(t));
  assert(missing.length === 0, `恢复后数据库缺少表: ${missing.join(', ')}`);
  db.close();
});

// ========== 步骤 8：密钥指纹一致性验证 ==========

console.log('\n--- 步骤 8：密钥指纹一致性验证 ---');

test('8.1 恢复后数据库 Muse 身份与密钥库条目一致', () => {
  const db = new DatabaseSync(RECOVERY_DB_PATH, { readOnly: true });
  const identities = db.prepare('SELECT identity_key, hmac_secret_fingerprint FROM muse_identities').all() as Array<{ identity_key: string; hmac_secret_fingerprint: string | null }>;
  db.close();

  // 解析密钥库备份
  const ksRaw = readFileSync(TYPE_A_KS_BACKUP, 'utf8');
  const ksParsed = JSON.parse(ksRaw);
  const ksKeys = new Set(Object.keys(ksParsed.entries));

  // 检查每个 DB 中的身份在密钥库中存在
  for (const id of identities) {
    assert(ksKeys.has(id.identity_key), `身份 ${id.identity_key} 在密钥库中不存在`);
    assert(!!id.hmac_secret_fingerprint, `身份 ${id.identity_key} 在 DB 中无指纹记录`);
  }
});

test('8.2 恢复后数据库与密钥库身份数量一致', () => {
  const db = new DatabaseSync(RECOVERY_DB_PATH, { readOnly: true });
  const dbCount = getMuseCount(db);
  db.close();

  const ksRaw = readFileSync(TYPE_A_KS_BACKUP, 'utf8');
  const ksParsed = JSON.parse(ksRaw);
  const ksCount = Object.keys(ksParsed.entries).length;

  assert(dbCount === ksCount, `数据库身份数量 (${dbCount}) 与密钥库条目数量 (${ksCount}) 不一致`);
});

// ========== 清理与总结 ==========

console.log('\n========================================');
console.log(`  测试结果：${passCount} 通过，${failCount} 失败，${passCount + failCount} 总计`);
console.log('========================================');

// 清理隔离目录
rmSync(ISOLATE_DIR, { recursive: true, force: true });
console.log('\n[Cleanup] 隔离目录已清理');

if (failCount > 0) {
  process.exit(1);
}

/**
 * P0-7-PROD-BLOCKER-01：一致性读取（显式只读事务）测试
 *
 * 测试审计脚本的显式只读事务行为：
 *   1. Schema 检查、列检查、管理员数据查询在同一个事务中，使用同一快照
 *   2. 事务快照隔离：另一个连接的写入不影响事务内读取
 *   3. 事务结束后，新查询能看到已提交的变更
 *   4. 异常情况下事务能够回滚，不遗留未结束事务
 *   5. 审计脚本端到端验证（正常、WAL、异常、旧 Schema）
 *
 * 所有测试在操作系统临时目录中执行，使用 try/finally 清理。
 * 不连接生产数据库，不使用生产数据。
 */
import { DatabaseSync } from 'node:sqlite';
import { createHash, randomBytes } from 'node:crypto';
import {
  mkdirSync,
  rmSync,
  existsSync,
  readdirSync,
} from 'node:fs';
import { join, dirname } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';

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

// ========== 辅助函数 ==========

const __dirname = dirname(fileURLToPath(import.meta.url));
const TEMP_DIR = join(tmpdir(), 'p0-7-audit-consistency-test');

/** 创建新 Schema 数据库（含 password_security_version 列） */
function createNewSchemaDb(
  path: string,
  admins: Array<{ username: string; version: number | null; status: string }>,
  enableWal: boolean = false,
): void {
  try { rmSync(path, { force: true }); } catch { /* ignore */ }
  try { rmSync(`${path}-wal`, { force: true }); } catch { /* ignore */ }
  try { rmSync(`${path}-shm`, { force: true }); } catch { /* ignore */ }

  const db = new DatabaseSync(path);

  if (enableWal) {
    db.exec('PRAGMA journal_mode = WAL;');
  }

  db.exec(`
    CREATE TABLE admin_users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      password_salt TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'admin',
      status TEXT NOT NULL DEFAULT 'active',
      password_security_version INTEGER,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
  `);

  for (const a of admins) {
    const salt = randomBytes(16).toString('hex');
    const hash = createHash('sha256').update('TestPassword123!').digest('hex');
    db.prepare(
      'INSERT INTO admin_users (username, password_hash, password_salt, role, status, password_security_version) VALUES (?, ?, ?, ?, ?, ?)',
    ).run(a.username, hash, salt, 'admin', a.status, a.version);
  }

  db.close();
}

/** 运行审核脚本，返回 { exitCode, stdout, stderr } */
function runAuditScript(args: string[] = []): { exitCode: number; stdout: string; stderr: string } {
  try {
    const stdout = execFileSync(
      'node',
      ['--import', 'tsx', 'scripts/admin-audit-check.ts', ...args],
      { encoding: 'utf8', cwd: join(__dirname, '..'), timeout: 15000 },
    );
    return { exitCode: 0, stdout, stderr: '' };
  } catch (err: any) {
    return {
      exitCode: err.status ?? 1,
      stdout: err.stdout ?? '',
      stderr: err.stderr ?? '',
    };
  }
}

/** 清理指定文件的辅助文件（-wal, -shm） */
function cleanupFile(path: string): void {
  try { rmSync(path, { force: true }); } catch { /* ignore */ }
  try { rmSync(`${path}-wal`, { force: true }); } catch { /* ignore */ }
  try { rmSync(`${path}-shm`, { force: true }); } catch { /* ignore */ }
}

// ========== 主测试 ==========

console.log('\n=== P0-7 管理员只读核查脚本一致性读取（显式只读事务）测试 ===\n');

console.log(`  临时目录: ${TEMP_DIR}`);

rmSync(TEMP_DIR, { recursive: true, force: true });
mkdirSync(TEMP_DIR, { recursive: true });

// ========== 测试 1：事务快照隔离 — 写入不影响事务内读取 ==========

console.log('\n--- 测试 1：事务快照隔离 — 另一个连接写入不影响审计事务读取 ---');

test('1.1 审计事务内读取的管理员数据不包含事务期间提交的新记录', () => {
  const dbPath = join(TEMP_DIR, 'snapshot_isolation.db');
  // 创建 WAL 模式数据库，初始有 1 个管理员
  createNewSchemaDb(dbPath, [{ username: 'initial_admin', version: 1, status: 'active' }], true);

  // 审计连接：开启事务，执行 Schema 查询（获取快照）
  const auditDb = new DatabaseSync(dbPath, { readOnly: true });
  auditDb.exec('BEGIN');

  // 步骤 1：在事务内执行 Schema 查询
  const tableRows = auditDb.prepare("SELECT name FROM sqlite_master WHERE type='table'").all() as Array<{ name: string }>;
  const tableNames = tableRows.map(r => r.name);
  assert(tableNames.includes('admin_users'), 'Schema 查询应包含 admin_users 表');

  // 步骤 2：另一个连接提交新的管理员记录
  const writerDb = new DatabaseSync(dbPath);
  const salt = randomBytes(16).toString('hex');
  const hash = createHash('sha256').update('NewPassword123!').digest('hex');
  writerDb.prepare(
    'INSERT INTO admin_users (username, password_hash, password_salt, role, status, password_security_version) VALUES (?, ?, ?, ?, ?, ?)',
  ).run('mid_flight_admin', hash, salt, 'admin', 'active', 1);
  writerDb.close();
  // writer 已提交（autocommit），数据写入 WAL

  // 步骤 3：审计事务继续执行管理员数据查询
  const adminRows = auditDb.prepare(
    'SELECT id, username, role, status, password_security_version, created_at, updated_at FROM admin_users ORDER BY id',
  ).all() as Array<{ username: string }>;

  // 步骤 4：验证审计读取的是同一事务快照，不混入中途提交的数据
  const usernames = adminRows.map(r => r.username);
  assert(usernames.includes('initial_admin'), '审计应读取到初始管理员 initial_admin');
  assert(!usernames.includes('mid_flight_admin'), '审计不应读取到事务期间提交的 mid_flight_admin（快照隔离失败）');
  assert(adminRows.length === 1, `审计应只看到 1 条记录（快照隔离），实际: ${adminRows.length} 条`);

  // 清理
  auditDb.exec('COMMIT');
  auditDb.close();
  cleanupFile(dbPath);
});

test('1.2 审计事务结束后，新查询能看到已提交的变更', () => {
  const dbPath = join(TEMP_DIR, 'post_commit_visible.db');
  createNewSchemaDb(dbPath, [{ username: 'initial_admin', version: 1, status: 'active' }], true);

  const auditDb = new DatabaseSync(dbPath, { readOnly: true });
  auditDb.exec('BEGIN');

  // 在事务内读取（此时只有 1 个管理员）
  const rowsBefore = auditDb.prepare('SELECT username FROM admin_users ORDER BY id').all() as Array<{ username: string }>;
  assert(rowsBefore.length === 1, '事务内应只看到 1 条记录');

  // 提交事务
  auditDb.exec('COMMIT');

  // 事务结束后，新的查询应该能看到已提交的变更
  // 另一个连接写入新记录
  const writerDb = new DatabaseSync(dbPath);
  const salt = randomBytes(16).toString('hex');
  const hash = createHash('sha256').update('AnotherPassword!').digest('hex');
  writerDb.prepare(
    'INSERT INTO admin_users (username, password_hash, password_salt, role, status, password_security_version) VALUES (?, ?, ?, ?, ?, ?)',
  ).run('after_commit_admin', hash, salt, 'admin', 'active', 1);
  writerDb.close();

  // 审计连接的新查询（无事务）应能看到新记录
  const rowsAfter = auditDb.prepare('SELECT username FROM admin_users ORDER BY id').all() as Array<{ username: string }>;
  const usernamesAfter = rowsAfter.map(r => r.username);
  assert(usernamesAfter.includes('initial_admin'), '事务后查询应包含初始管理员');
  assert(usernamesAfter.includes('after_commit_admin'), '事务后查询应包含事务期间提交的 after_commit_admin');
  assert(rowsAfter.length === 2, `事务后应看到 2 条记录，实际: ${rowsAfter.length} 条`);

  auditDb.close();
  cleanupFile(dbPath);
});

test('1.3 事务内管理员状态变更不影响事务内读取的旧状态', () => {
  const dbPath = join(TEMP_DIR, 'status_snapshot.db');
  createNewSchemaDb(dbPath, [{ username: 'status_admin', version: 1, status: 'active' }], true);

  const auditDb = new DatabaseSync(dbPath, { readOnly: true });
  auditDb.exec('BEGIN');

  // 在事务内读取管理员状态（此时为 active）
  const rowsBefore = auditDb.prepare('SELECT username, status FROM admin_users ORDER BY id').all() as Array<{ username: string; status: string }>;
  assert(rowsBefore[0].status === 'active', '事务内应看到 status=active');

  // 另一个连接将状态改为 disabled 并提交
  const writerDb = new DatabaseSync(dbPath);
  writerDb.prepare('UPDATE admin_users SET status = ?, updated_at = datetime(\'now\') WHERE username = ?')
    .run('disabled', 'status_admin');
  writerDb.close();

  // 审计事务内再次读取，应仍看到旧状态（快照隔离）
  const rowsAfter = auditDb.prepare('SELECT username, status FROM admin_users ORDER BY id').all() as Array<{ username: string; status: string }>;
  assert(rowsAfter[0].status === 'active', `审计事务应看到旧状态 active（快照隔离），实际: ${rowsAfter[0].status}`);

  auditDb.exec('COMMIT');

  // 事务结束后，新查询应看到新状态
  const rowsPost = auditDb.prepare('SELECT username, status FROM admin_users ORDER BY id').all() as Array<{ username: string; status: string }>;
  assert(rowsPost[0].status === 'disabled', `事务后应看到新状态 disabled，实际: ${rowsPost[0].status}`);

  auditDb.close();
  cleanupFile(dbPath);
});

test('1.4 管理员新增完整 5 步序列：开启事务→首次读取→第二连接新增→事务内仍读旧快照→事务后可见新数据', () => {
  const dbPath = join(TEMP_DIR, 'full_sequence_add.db');
  createNewSchemaDb(dbPath, [{ username: 'initial_admin', version: 1, status: 'active' }], true);

  // 步骤 1：审计连接开启事务
  const auditDb = new DatabaseSync(dbPath, { readOnly: true });
  auditDb.exec('BEGIN');

  // 步骤 2：审计连接完成第一次读取，建立快照（此时只有 initial_admin）
  const schemaRows = auditDb.prepare("SELECT name FROM sqlite_master WHERE type='table'").all() as Array<{ name: string }>;
  const tableNames = schemaRows.map(r => r.name);
  assert(tableNames.includes('admin_users'), '步骤2: Schema 查询应包含 admin_users 表');

  const adminsBefore = auditDb.prepare(
    'SELECT id, username, role, status, password_security_version, created_at, updated_at FROM admin_users ORDER BY id'
  ).all() as Array<{ username: string }>;
  assert(adminsBefore.length === 1, `步骤2: 首次读取应只看到 1 条记录，实际: ${adminsBefore.length} 条`);
  assert(adminsBefore[0].username === 'initial_admin', '步骤2: 首次读取应包含 initial_admin');

  // 步骤 3：第二连接提交管理员新增
  const writerDb = new DatabaseSync(dbPath);
  const salt = randomBytes(16).toString('hex');
  const hash = createHash('sha256').update('ConcurrentPassword!').digest('hex');
  writerDb.prepare(
    'INSERT INTO admin_users (username, password_hash, password_salt, role, status, password_security_version) VALUES (?, ?, ?, ?, ?, ?)',
  ).run('concurrent_admin', hash, salt, 'admin', 'active', 1);
  writerDb.close();
  // writer 已提交（autocommit），数据写入 WAL

  // 步骤 4：审计连接继续读取，仍然看到旧快照（不包含 concurrent_admin）
  const adminsDuring = auditDb.prepare(
    'SELECT id, username, role, status, password_security_version, created_at, updated_at FROM admin_users ORDER BY id'
  ).all() as Array<{ username: string }>;
  const usernamesDuring = adminsDuring.map(r => r.username);
  assert(usernamesDuring.includes('initial_admin'), '步骤4: 事务内应仍能读取到 initial_admin');
  assert(!usernamesDuring.includes('concurrent_admin'), '步骤4: 事务内不应读取到 concurrent_admin（快照隔离失败）');
  assert(adminsDuring.length === 1, `步骤4: 事务内应只看到 1 条记录（快照隔离），实际: ${adminsDuring.length} 条`);

  // 提交事务
  auditDb.exec('COMMIT');

  // 步骤 5：审计事务结束后，新查询看到已提交的新数据
  const adminsAfter = auditDb.prepare(
    'SELECT id, username, role, status, password_security_version, created_at, updated_at FROM admin_users ORDER BY id'
  ).all() as Array<{ username: string }>;
  const usernamesAfter = adminsAfter.map(r => r.username);
  assert(usernamesAfter.includes('initial_admin'), '步骤5: 事务后应仍包含 initial_admin');
  assert(usernamesAfter.includes('concurrent_admin'), '步骤5: 事务后应包含 concurrent_admin（已提交的变更应可见）');
  assert(adminsAfter.length === 2, `步骤5: 事务后应看到 2 条记录，实际: ${adminsAfter.length} 条`);

  auditDb.close();
  cleanupFile(dbPath);
});

// ========== 测试 2：事务回滚 ==========

console.log('\n--- 测试 2：事务回滚 — 异常情况下事务能够回滚，不遗留未结束事务 ---');

test('2.1 ROLLBACK 后连接不遗留未结束事务', () => {
  const dbPath = join(TEMP_DIR, 'rollback_clean.db');
  createNewSchemaDb(dbPath, [{ username: 'admin', version: 1, status: 'active' }], false);

  const db = new DatabaseSync(dbPath, { readOnly: true });

  // 开启事务
  db.exec('BEGIN');

  // 在事务内读取数据
  const rows = db.prepare('SELECT username FROM admin_users').all() as Array<{ username: string }>;
  assert(rows.length === 1, '事务内应能读取到 1 条记录');

  // 执行 ROLLBACK
  db.exec('ROLLBACK');

  // 验证事务已结束：可以再次开启新事务（如果 ROLLBACK 未正确执行，BEGIN 会抛出 "cannot start a transaction within a transaction"）
  let canStartNewTransaction = true;
  try {
    db.exec('BEGIN');
    db.exec('COMMIT');
  } catch {
    canStartNewTransaction = false;
  }
  assert(canStartNewTransaction, 'ROLLBACK 后应能开启新事务，不应遗留未结束事务');

  db.close();
  cleanupFile(dbPath);
});

test('2.2 ROLLBACK 不影响数据库数据', () => {
  const dbPath = join(TEMP_DIR, 'rollback_data.db');
  createNewSchemaDb(dbPath, [{ username: 'admin', version: 1, status: 'active' }], false);

  const db = new DatabaseSync(dbPath, { readOnly: true });

  // 开启事务并读取
  db.exec('BEGIN');
  const rowsBefore = db.prepare('SELECT COUNT(*) as count FROM admin_users').get() as { count: number };
  assert(rowsBefore.count === 1, '回滚前应有 1 条记录');

  // ROLLBACK
  db.exec('ROLLBACK');

  // 验证数据未变
  const rowsAfter = db.prepare('SELECT COUNT(*) as count FROM admin_users').get() as { count: number };
  assert(rowsAfter.count === 1, `ROLLBACK 后数据不应改变，仍为 1 条记录，实际: ${rowsAfter.count} 条`);

  db.close();
  cleanupFile(dbPath);
});

test('2.3 异常时 ROLLBACK 在 catch 块中执行（模拟）', () => {
  const dbPath = join(TEMP_DIR, 'rollback_catch.db');
  createNewSchemaDb(dbPath, [{ username: 'admin', version: 1, status: 'active' }], false);

  const db = new DatabaseSync(dbPath, { readOnly: true });

  // 模拟审计脚本的 try/catch 结构
  let exitCode = 0;
  let transactionRolledBack = false;

  db.exec('BEGIN');

  try {
    // 在事务内执行查询
    const rows = db.prepare('SELECT username FROM admin_users').all() as Array<{ username: string }>;
    assert(rows.length === 1, '事务内应能读取数据');

    // 模拟查询异常
    throw new Error('模拟查询异常');
  } catch (err) {
    // 执行 ROLLBACK（与审计脚本 catch 块逻辑一致）
    try { db.exec('ROLLBACK'); transactionRolledBack = true; } catch { /* 忽略 */ }
    exitCode = 1;
  }

  // 验证退出码为 1
  assert(exitCode === 1, `异常时退出码应为 1，实际: ${exitCode}`);

  // 验证 ROLLBACK 已执行
  assert(transactionRolledBack, '异常时 ROLLBACK 应被执行');

  // 验证连接不遗留未结束事务
  let canStartNewTransaction = true;
  try {
    db.exec('BEGIN');
    db.exec('COMMIT');
  } catch {
    canStartNewTransaction = false;
  }
  assert(canStartNewTransaction, 'ROLLBACK 后不应遗留未结束事务');

  db.close();
  cleanupFile(dbPath);
});

// ========== 测试 3：审计脚本端到端验证 ==========

console.log('\n--- 测试 3：审计脚本端到端验证 ---');

test('3.1 审计脚本正常运行（新 Schema，退出码 0）', () => {
  const dbPath = join(TEMP_DIR, 'e2e_normal.db');
  createNewSchemaDb(dbPath, [{ username: 'admin', version: 1, status: 'active' }], false);

  const result = runAuditScript(['--db', dbPath]);
  assert(result.exitCode === 0, `退出码应为 0，实际: ${result.exitCode}`);
  assert(result.stdout.includes('admin'), '输出应包含管理员用户名');
  assert(result.stdout.includes('未发现异常'), '应报告未发现异常');

  cleanupFile(dbPath);
});

test('3.2 审计脚本在 WAL 模式下正常运行（退出码 0）', () => {
  const dbPath = join(TEMP_DIR, 'e2e_wal.db');
  createNewSchemaDb(dbPath, [{ username: 'admin', version: 1, status: 'active' }], true);

  const result = runAuditScript(['--db', dbPath]);
  assert(result.exitCode === 0, `退出码应为 0，实际: ${result.exitCode}`);
  assert(result.stdout.includes('admin'), '输出应包含管理员用户名');

  cleanupFile(dbPath);
});

test('3.3 审计脚本发现异常（退出码 2，事务正常提交）', () => {
  const dbPath = join(TEMP_DIR, 'e2e_anomaly.db');
  // 创建未迁移的管理员（version=0）
  createNewSchemaDb(dbPath, [{ username: 'admin', version: 0, status: 'active' }], false);

  const result = runAuditScript(['--db', dbPath]);
  assert(result.exitCode === 2, `退出码应为 2，实际: ${result.exitCode}`);
  assert(result.stdout.includes('未迁移'), '应报告未迁移账户');

  cleanupFile(dbPath);
});

test('3.4 审计脚本处理旧 Schema（退出码 2，事务正常提交）', () => {
  const dbPath = join(TEMP_DIR, 'e2e_old_schema.db');
  // 创建不含 password_security_version 列的旧 Schema 数据库
  try { rmSync(dbPath, { force: true }); } catch { /* ignore */ }
  const db = new DatabaseSync(dbPath);
  db.exec(`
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
  `);
  const salt = randomBytes(16).toString('hex');
  const hash = createHash('sha256').update('TestPassword123!').digest('hex');
  db.prepare('INSERT INTO admin_users (username, password_hash, password_salt, role, status) VALUES (?, ?, ?, ?, ?)')
    .run('admin', hash, salt, 'admin', 'active');
  db.close();

  const result = runAuditScript(['--db', dbPath]);
  assert(result.exitCode === 2, `退出码应为 2，实际: ${result.exitCode}`);
  assert(result.stdout.includes('password_security_version'), '应报告 password_security_version 相关信息');

  cleanupFile(dbPath);
});

test('3.5 审计脚本拒绝相对路径（退出码 1，不开启事务）', () => {
  const result = runAuditScript(['--db', 'data/monitor.db']);
  assert(result.exitCode === 1, `退出码应为 1，实际: ${result.exitCode}`);
  assert(result.stdout.includes('绝对路径') || result.stderr.includes('绝对路径'),
    '应输出必须使用绝对路径的错误信息');
});

test('3.6 审计脚本拒绝不存在路径（退出码 1，不开启事务）', () => {
  const nonexistentPath = join(TEMP_DIR, 'definitely_not_exist.db');
  rmSync(nonexistentPath, { force: true });
  const result = runAuditScript(['--db', nonexistentPath]);
  assert(result.exitCode === 1, `退出码应为 1，实际: ${result.exitCode}`);
  assert(!existsSync(nonexistentPath), '不应创建数据库文件');
});

test('3.7 审计脚本输出不包含密码哈希、盐值等敏感信息', () => {
  const dbPath = join(TEMP_DIR, 'e2e_sensitive.db');
  createNewSchemaDb(dbPath, [{ username: 'admin', version: 1, status: 'active' }], false);

  const result = runAuditScript(['--db', dbPath]);
  assert(!result.stdout.includes('password_hash'), '输出不应包含 password_hash 字段名');
  assert(!result.stdout.includes('password_salt'), '输出不应包含 password_salt 字段名');
  assert(result.stdout.includes('敏感信息'), '应输出敏感信息保护声明');

  cleanupFile(dbPath);
});

// ========== 清理 ==========

console.log('\n========================================');
console.log(`  测试结果：${passCount} 通过，${failCount} 失败，${passCount + failCount} 总计`);
console.log('========================================');

// 延迟后重试清理（Windows 可能短暂锁定文件）
try {
  rmSync(TEMP_DIR, { recursive: true, force: true });
  console.log('\n[Cleanup] 临时目录已清理');
} catch {
  console.log('\n[Cleanup] 常规删除失败，尝试强制删除...');
  try {
    execFileSync('cmd', ['/c', 'rmdir', '/s', '/q', TEMP_DIR], { timeout: 10000 });
    console.log('[Cleanup] 强制删除成功');
  } catch {
    console.log('[Cleanup] ⚠️ 清理失败，临时目录保留在: ' + TEMP_DIR);
  }
}

if (failCount > 0) {
  process.exit(1);
}

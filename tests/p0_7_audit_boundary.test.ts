/**
 * P0-7-PROD-BLOCKER-01：管理员只读核查脚本边界测试
 *
 * 测试 scripts/admin-audit-check.ts 在各种边界条件下的行为。
 * 所有测试使用临时数据库，不连接生产环境。
 */
import { DatabaseSync } from 'node:sqlite';
import { createHash, randomBytes } from 'node:crypto';
import {
  mkdtempSync,
  rmSync,
  existsSync,
  copyFileSync,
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
// 使用 OS 独立临时目录，不使用项目 data/ 目录，不触碰任何现存文件
const TEMP_DIR = mkdtempSync(join(tmpdir(), 'p0-7-audit-boundary-'));

/** 运行审核脚本，返回 { exitCode, stdout, stderr } */
function runAuditScript(args: string[] = []): { exitCode: number; stdout: string; stderr: string } {
  try {
    const stdout = execFileSync(
      'node',
      ['--import', 'tsx', 'scripts/admin-audit-check.ts', ...args],
      { encoding: 'utf8', cwd: join(__dirname, '..'), timeout: 15000 }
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

/** 创建旧 Schema 数据库（无 password_security_version 列） */
function createOldSchemaDb(path: string, withAdmins: boolean = true, withAnomalies: boolean = false): void {
  try { rmSync(path, { force: true }); } catch { /* ignore */ }
  try { rmSync(`${path}-wal`, { force: true }); } catch { /* ignore */ }
  try { rmSync(`${path}-shm`, { force: true }); } catch { /* ignore */ }

  const db = new DatabaseSync(path);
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

  if (withAdmins) {
    const salt = randomBytes(16).toString('hex');
    const hash = createHash('sha256').update('TestPassword123!').digest('hex');
    db.prepare('INSERT INTO admin_users (username, password_hash, password_salt, role, status) VALUES (?, ?, ?, ?, ?)')
      .run('old_admin', hash, salt, 'admin', 'active');

    if (withAnomalies) {
      db.prepare('INSERT INTO admin_users (username, password_hash, password_salt, role, status) VALUES (?, ?, ?, ?, ?)')
        .run('disabled_admin', hash, salt, 'admin', 'disabled');
    }
  }

  db.close();
}

/** 创建新 Schema 数据库（含 password_security_version 列，允许 NULL 以测试边界情况） */
function createNewSchemaDb(path: string, admins: Array<{ username: string; version: number | null; status: string }>): void {
  try { rmSync(path, { force: true }); } catch { /* ignore */ }
  try { rmSync(`${path}-wal`, { force: true }); } catch { /* ignore */ }
  try { rmSync(`${path}-shm`, { force: true }); } catch { /* ignore */ }

  const db = new DatabaseSync(path);
  // password_security_version 不使用 NOT NULL，以便测试 NULL 边界情况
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
    if (a.version === null) {
      db.prepare('INSERT INTO admin_users (username, password_hash, password_salt, role, status, password_security_version) VALUES (?, ?, ?, ?, ?, ?)')
        .run(a.username, hash, salt, 'admin', a.status, null);
    } else {
      db.prepare('INSERT INTO admin_users (username, password_hash, password_salt, role, status, password_security_version) VALUES (?, ?, ?, ?, ?, ?)')
        .run(a.username, hash, salt, 'admin', a.status, a.version);
    }
  }

  db.close();
}

// ========== 主测试 ==========

console.log('\n=== P0-7 管理员只读核查脚本边界测试 ===\n');

console.log(`  临时目录: ${TEMP_DIR}`);

try {

// ========== 测试 1：只读模式确认 ==========

console.log('--- 测试 1：只读模式确认 ---');

test('1.1 脚本对正常数据库执行成功（退出码 0）', () => {
  const dbPath = join(TEMP_DIR, 'test1.db');
  createNewSchemaDb(dbPath, [{ username: 'admin', version: 1, status: 'active' }]);
  const result = runAuditScript(['--db', dbPath]);
  assert(result.exitCode === 0, `退出码应为 0，实际: ${result.exitCode}`);
  assert(result.stdout.includes('admin'), '输出应包含管理员用户名');
});

test('1.2 脚本以只读模式打开数据库（不创建 WAL 文件）', () => {
  const dbPath = join(TEMP_DIR, 'test1.db');
  // 运行前检查 WAL 文件不存在
  const walExistsBefore = existsSync(`${dbPath}-wal`);
  const result = runAuditScript(['--db', dbPath]);
  assert(result.exitCode === 0, '应执行成功');
  // 只读模式不应创建 WAL 文件
  const walExistsAfter = existsSync(`${dbPath}-wal`);
  assert(!walExistsAfter, '只读模式不应创建 WAL 文件');
});

// ========== 测试 2：不存在的数据库路径 ==========

console.log('\n--- 测试 2：不存在的数据库路径 ---');

test('2.1 不存在的数据库路径返回非零退出码', () => {
  const dbPath = join(TEMP_DIR, 'nonexistent.db');
  const result = runAuditScript(['--db', dbPath]);
  assert(result.exitCode !== 0, `退出码应非零，实际: ${result.exitCode}`);
  assert(result.stdout.includes('不存在') || result.stderr.includes('不存在') || result.stdout.includes('错误') || result.stderr.includes('错误'),
    '应输出错误信息');
});

test('2.2 不存在的数据库路径不会创建数据库文件', () => {
  const dbPath = join(TEMP_DIR, 'should_not_exist.db');
  rmSync(dbPath, { force: true });
  const result = runAuditScript(['--db', dbPath]);
  assert(result.exitCode !== 0, '应返回非零退出码');
  assert(!existsSync(dbPath), '不应创建数据库文件');
});

// ========== 测试 3：旧 Schema 数据库（无 password_security_version） ==========

console.log('\n--- 测试 3：旧 Schema 数据库 ---');

test('3.1 旧 Schema 数据库（无 password_security_version 列）正确识别', () => {
  const dbPath = join(TEMP_DIR, 'test3.db');
  createOldSchemaDb(dbPath, true);
  const result = runAuditScript(['--db', dbPath]);
  assert(result.exitCode === 2, `退出码应为 2（发现异常），实际: ${result.exitCode}`);
  assert(result.stdout.includes('password_security_version 列不存在') || result.stdout.includes('未迁移'),
    '应识别出 password_security_version 列不存在');
});

test('3.2 旧 Schema 数据库标记为异常', () => {
  const dbPath = join(TEMP_DIR, 'test3.db');
  const result = runAuditScript(['--db', dbPath]);
  assert(result.exitCode === 2, `退出码应为 2（发现异常），实际: ${result.exitCode}`);
  assert(result.stdout.includes('异常') || result.stdout.includes('⚠️'),
    '应标记为异常');
});

// ========== 测试 4：异常管理员记录 ==========

console.log('\n--- 测试 4：异常管理员记录 ---');

test('4.1 disabled + version=0 → 标记异常', () => {
  const dbPath = join(TEMP_DIR, 'test4a.db');
  createNewSchemaDb(dbPath, [
    { username: 'active_admin', version: 1, status: 'active' },
    { username: 'disabled_admin', version: 0, status: 'disabled' },
  ]);
  const result = runAuditScript(['--db', dbPath]);
  assert(result.exitCode === 2, `退出码应为 2（发现异常），实际: ${result.exitCode}`);
  assert(result.stdout.includes('disabled_admin'), '应列出 disabled 管理员');
  assert(result.stdout.includes('未迁移') || result.stdout.includes('⚠️'), '应标记未迁移异常');
});

test('4.2 NULL version → 标记异常', () => {
  const dbPath = join(TEMP_DIR, 'test4b.db');
  createNewSchemaDb(dbPath, [
    { username: 'null_version', version: null, status: 'active' },
  ]);
  const result = runAuditScript(['--db', dbPath]);
  assert(result.exitCode === 2, `退出码应为 2（发现异常），实际: ${result.exitCode}`);
  assert(result.stdout.includes('NULL'), '应显示 NULL 版本');
  assert(result.stdout.includes('⚠️') || result.stdout.includes('异常'), '应标记异常');
});

test('4.3 全部 version=1 → 无异常', () => {
  const dbPath = join(TEMP_DIR, 'test4c.db');
  createNewSchemaDb(dbPath, [
    { username: 'admin', version: 1, status: 'active' },
  ]);
  const result = runAuditScript(['--db', dbPath]);
  assert(result.exitCode === 0, `退出码应为 0（无异常），实际: ${result.exitCode}`);
  assert(result.stdout.includes('✅'), '应显示通过标记');
  assert(!result.stdout.includes('⚠️'), '不应有警告');
});

test('4.4 空管理员表 → 标记异常', () => {
  const dbPath = join(TEMP_DIR, 'test4d.db');
  createNewSchemaDb(dbPath, []);
  const result = runAuditScript(['--db', dbPath]);
  assert(result.exitCode === 2, `退出码应为 2（发现异常），实际: ${result.exitCode}`);
  assert(result.stdout.includes('无管理员记录') || result.stdout.includes('总数: 0'), '应显示无管理员');
});

// ========== 测试 5：不输出敏感信息 ==========

console.log('\n--- 测试 5：敏感信息保护 ---');

test('5.1 输出不包含 password_hash', () => {
  const dbPath = join(TEMP_DIR, 'test5.db');
  createNewSchemaDb(dbPath, [{ username: 'admin', version: 1, status: 'active' }]);
  const result = runAuditScript(['--db', dbPath]);
  assert(!result.stdout.includes('password_hash'), '不应输出 password_hash 字段名');
  assert(!result.stdout.includes('password_hash ='), '不应输出 password_hash 值');
});

test('5.2 输出不包含 password_salt', () => {
  const dbPath = join(TEMP_DIR, 'test5.db');
  const result = runAuditScript(['--db', dbPath]);
  assert(!result.stdout.includes('password_salt'), '不应输出 password_salt 字段名');
});

test('5.3 输出不包含 Token 或密钥相关字段', () => {
  const dbPath = join(TEMP_DIR, 'test5.db');
  const result = runAuditScript(['--db', dbPath]);
  const lowerOutput = result.stdout.toLowerCase();
  assert(!lowerOutput.includes('token_secret'), '不应输出 token_secret');
  assert(!lowerOutput.includes('hmac_secret'), '不应输出 hmac_secret');
  assert(!lowerOutput.includes('dpapi'), '不应输出 dpapi 信息');
});

test('5.4 输出包含敏感信息保护声明', () => {
  const dbPath = join(TEMP_DIR, 'test5.db');
  const result = runAuditScript(['--db', dbPath]);
  assert(result.stdout.includes('敏感信息') || result.stdout.includes('未输出'),
    '应包含敏感信息保护声明');
});

// ========== 测试 6：--db 参数只读保护 ==========

console.log('\n--- 测试 6：--db 参数只读保护 ---');

test('6.1 --db 参数指向的数据库不会被修改', () => {
  const dbPath = join(TEMP_DIR, 'test6.db');
  createNewSchemaDb(dbPath, [{ username: 'admin', version: 1, status: 'active' }]);

  // 记录运行前的数据库状态
  const db1 = new DatabaseSync(dbPath, { readOnly: true });
  const beforeState = db1.prepare('SELECT * FROM admin_users').all();
  db1.close();

  const result = runAuditScript(['--db', dbPath]);
  assert(result.exitCode === 0, '应执行成功');

  // 验证数据库未被修改
  const db2 = new DatabaseSync(dbPath, { readOnly: true });
  const afterState = db2.prepare('SELECT * FROM admin_users').all();
  db2.close();

  assert(JSON.stringify(beforeState) === JSON.stringify(afterState), '数据库内容不应被修改');
});

test('6.2 --db 参数指向不存在的路径不会创建文件', () => {
  const dbPath = join(TEMP_DIR, 'protected_nonexistent.db');
  rmSync(dbPath, { force: true });
  const result = runAuditScript(['--db', dbPath]);
  assert(result.exitCode !== 0, '应返回非零退出码');
  assert(!existsSync(dbPath), '不应创建数据库文件（只读保护）');
});

// ========== 测试 7：--db 参数强制指定 ==========

console.log('\n--- 测试 7：--db 参数强制指定 ---');

test('7.1 不传 --db 参数时拒绝执行（退出码 1）', () => {
  const result = runAuditScript([]);
  assert(result.exitCode === 1, `退出码应为 1，实际: ${result.exitCode}`);
  assert(result.stdout.includes('必须显式指定') || result.stderr.includes('必须显式指定'),
    '应输出必须指定路径的错误信息');
});

test('7.2 --db 参数值为空时拒绝执行（退出码 1）', () => {
  const result = runAuditScript(['--db', '']);
  assert(result.exitCode === 1, `退出码应为 1，实际: ${result.exitCode}`);
  assert(result.stdout.includes('空') || result.stderr.includes('空'),
    '应输出参数值为空的错误信息');
});

test('7.3 --db 参数值为空白字符时拒绝执行（退出码 1）', () => {
  const result = runAuditScript(['--db', '   ']);
  assert(result.exitCode === 1, `退出码应为 1，实际: ${result.exitCode}`);
  assert(result.stdout.includes('空') || result.stderr.includes('空'),
    '应输出参数值为空的错误信息');
});

// ========== 测试 8：绝对路径强制校验 ==========

console.log('\n--- 测试 8：绝对路径强制校验 ---');

test('8.1 相对路径 data/monitor.db 被拒绝（退出码 1）', () => {
  const result = runAuditScript(['--db', 'data/monitor.db']);
  assert(result.exitCode === 1, `退出码应为 1，实际: ${result.exitCode}`);
  assert(result.stdout.includes('绝对路径') || result.stderr.includes('绝对路径'),
    '应输出必须使用绝对路径的错误信息');
});

test('8.2 相对路径 ./data/monitor.db 被拒绝（退出码 1）', () => {
  const result = runAuditScript(['--db', './data/monitor.db']);
  assert(result.exitCode === 1, `退出码应为 1，实际: ${result.exitCode}`);
  assert(result.stdout.includes('绝对路径') || result.stderr.includes('绝对路径'),
    '应输出必须使用绝对路径的错误信息');
});

test('8.3 不存在的绝对路径返回退出码 1 且不创建文件', () => {
  const nonexistentAbsPath = join(TEMP_DIR, 'definitely_not_exist.db');
  rmSync(nonexistentAbsPath, { force: true });
  const result = runAuditScript(['--db', nonexistentAbsPath]);
  assert(result.exitCode === 1, `退出码应为 1，实际: ${result.exitCode}`);
  assert(!existsSync(nonexistentAbsPath), '不应创建数据库文件');
});

test('8.4 有效绝对路径指向测试数据库正常审计', () => {
  const dbPath = join(TEMP_DIR, 'abs_path_boundary.db');
  createNewSchemaDb(dbPath, [{ username: 'admin', version: 1, status: 'active' }]);
  const result = runAuditScript(['--db', dbPath]);
  assert(result.exitCode === 0, `退出码应为 0，实际: ${result.exitCode}`);
  assert(result.stdout.includes('admin'), '输出应包含管理员用户名');
});

} finally {
  // ========== 清理（无论测试成功或异常退出均执行） ==========

  console.log('\n========================================');
  console.log(`  测试结果：${passCount} 通过，${failCount} 失败，${passCount + failCount} 总计`);
  console.log('========================================');

  // 延迟后重试清理（Windows 可能短暂锁定文件）
  try {
    rmSync(TEMP_DIR, { recursive: true, force: true });
    console.log('\n[Cleanup] 临时目录已清理');
  } catch {
    // 如果清理失败，使用 shell 命令强制删除
    console.log('\n[Cleanup] 常规删除失败，尝试强制删除...');
    try {
      execFileSync('cmd', ['/c', 'rmdir', '/s', '/q', TEMP_DIR], { timeout: 10000 });
      console.log('[Cleanup] 强制删除成功');
    } catch {
      console.log('[Cleanup] ⚠️ 清理失败，临时目录保留在: ' + TEMP_DIR);
    }
  }
}

if (failCount > 0) {
  process.exit(1);
}

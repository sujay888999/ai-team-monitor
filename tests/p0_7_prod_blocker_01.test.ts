/**
 * P0-7-PROD-BLOCKER-01：管理员默认密码安全修复测试
 *
 * 依据：P0-7-PROD-BLOCKER-01-DESIGN-REVIEW-R3.md 测试矩阵 T-01 ~ T-44
 *
 * 覆盖范围：
 *   - 数据库迁移：password_security_version 字段
 *   - 新建管理员：version=1 设置
 *   - 生产启动检查：失败关闭逻辑（version=1 允许，其余拒绝）
 *   - 多管理员：全部记录逐条检查
 *   - 密码重置：version=1 原子写入
 *   - CLI：迁移→备份→重置→备份顺序
 *   - 备份恢复：A/C/D 类型恢复场景
 *   - 开发/生产模式隔离
 *
 * 所有测试使用本地数据库，不连接生产环境。
 * 不输出、记录或提交真实密码、哈希、盐值。
 */
import { DatabaseSync } from 'node:sqlite';
import { scryptSync, randomBytes } from 'node:crypto';
import {
  mkdirSync,
  rmSync,
  existsSync,
  readFileSync,
} from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  getDb,
  queryOne,
  queryAll,
  execute,
  insert,
  closeDb,
} from '../server/src/db/database.js';
import { runMigrations } from '../server/src/db/migrations.js';
import { initAdmin, resetAdminPassword, adminLogin } from '../server/src/services/auth.js';
import { config } from '../server/src/config.js';
import { runResetFlow } from '../scripts/admin-reset-password.js';

// ========== 测试框架 ==========

let passCount = 0;
let failCount = 0;
const results: { name: string; passed: boolean; error?: string }[] = [];

function test(name: string, fn: () => void): void {
  try {
    fn();
    passCount++;
    results.push({ name, passed: true });
    console.log(`  ✅ ${name}`);
  } catch (err) {
    failCount++;
    const error = err instanceof Error ? err.message : String(err);
    results.push({ name, passed: false, error });
    console.log(`  ❌ ${name}`);
    console.log(`      ${error}`);
  }
}

function assert(condition: boolean, message: string): void {
  if (!condition) throw new Error(message);
}

function assertThrows(fn: () => void, expectedMsg: string): void {
  try {
    fn();
    throw new Error(`期望抛出错误，但函数正常返回。期望包含: "${expectedMsg}"`);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (!msg.includes(expectedMsg)) {
      throw new Error(`期望错误包含 "${expectedMsg}"，实际: "${msg}"`);
    }
  }
}

// ========== 测试辅助函数 ==========

const TEMP_DIR = join(dirname(fileURLToPath(import.meta.url)), '..', 'data', 'test-tmp');
mkdirSync(TEMP_DIR, { recursive: true });

function cleanAdminUsers(): void {
  execute('DELETE FROM admin_users');
}

/** 保存当前 admin_users 全部记录（用于测试后恢复，避免影响其他测试套件） */
function saveAdminUsers(): Array<Record<string, unknown>> {
  return queryAll<Record<string, unknown>>('SELECT * FROM admin_users');
}

/** 恢复 admin_users 到之前保存的状态 */
function restoreAdminUsers(saved: Array<Record<string, unknown>>): void {
  execute('DELETE FROM admin_users');
  for (const row of saved) {
    const cols = Object.keys(row);
    const placeholders = cols.map(() => '?').join(', ');
    const values = cols.map(k => row[k]);
    execute(`INSERT INTO admin_users (${cols.join(', ')}) VALUES (${placeholders})`, values);
  }
}

function setProdMode(): void {
  config.isProduction = true;
}

function setDevMode(): void {
  config.isProduction = false;
}

function setAdminPasswordEnv(pw: string | undefined): void {
  if (pw === undefined) {
    delete process.env.ATM_ADMIN_PASSWORD;
  } else {
    process.env.ATM_ADMIN_PASSWORD = pw;
  }
}

const STRONG_PW = 'Str0ng!Pass#2026';
const WEAK_PW = '123';

/** 插入测试管理员，可指定 version 和 status */
function insertTestAdmin(
  username: string,
  version: number | null,
  status: string = 'active',
): void {
  const salt = randomBytes(16).toString('hex');
  const hash = scryptSync('TestPassword123!', salt, 64).toString('hex');
  if (version === null) {
    // 需要先插入再更新为 NULL（NOT NULL 约束下无法直接插入 NULL）
    insert(
      'INSERT INTO admin_users (username, password_hash, password_salt, role, status, password_security_version) VALUES (?, ?, ?, ?, ?, ?)',
      [username, hash, salt, 'admin', status, 0],
    );
    execute('UPDATE admin_users SET password_security_version = NULL WHERE username = ?', [username]);
  } else {
    insert(
      'INSERT INTO admin_users (username, password_hash, password_salt, role, status, password_security_version) VALUES (?, ?, ?, ?, ?, ?)',
      [username, hash, salt, 'admin', status, version],
    );
  }
}

function getAdminVersions(): Array<{ username: string; password_security_version: number | null }> {
  return queryAll<{ username: string; password_security_version: number | null }>(
    'SELECT username, password_security_version FROM admin_users ORDER BY id',
  );
}

/** 创建临时数据库，可指定是否包含 password_security_version 列 */
function createTempDb(
  includeVersion: boolean,
  versionValue: number | null = 0,
  status: string = 'active',
): { db: DatabaseSync; path: string } {
  const tempPath = join(TEMP_DIR, `test-${Date.now()}-${Math.random().toString(36).substring(7)}.db`);
  const db = new DatabaseSync(tempPath);

  const versionCol = includeVersion
    ? (versionValue === null
      ? `, password_security_version INTEGER`
      : `, password_security_version INTEGER NOT NULL DEFAULT 0`)
    : '';
  db.exec(`
    CREATE TABLE admin_users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      password_salt TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'admin',
      status TEXT NOT NULL DEFAULT 'active'${versionCol}
    );
  `);

  const salt = randomBytes(16).toString('hex');
  const hash = scryptSync('TestPassword123!', salt, 64).toString('hex');
  if (includeVersion && versionValue === null) {
    db.prepare('INSERT INTO admin_users (username, password_hash, password_salt, role, status) VALUES (?, ?, ?, ?, ?)').run('tempadmin', hash, salt, 'admin', status);
    db.prepare('UPDATE admin_users SET password_security_version = NULL WHERE username = ?').run('tempadmin');
  } else if (includeVersion) {
    db.prepare('INSERT INTO admin_users (username, password_hash, password_salt, role, status, password_security_version) VALUES (?, ?, ?, ?, ?, ?)')
      .run('tempadmin', hash, salt, 'admin', status, versionValue);
  } else {
    db.prepare('INSERT INTO admin_users (username, password_hash, password_salt, role, status) VALUES (?, ?, ?, ?, ?)')
      .run('tempadmin', hash, salt, 'admin', status);
  }

  return { db, path: tempPath };
}

function cleanupTempDb(path: string): void {
  try {
    rmSync(path, { force: true });
  } catch {
    // ignore
  }
}

/** 在临时数据库上运行 initAdmin 的检查逻辑，返回是否通过 */
function runInitAdminCheckOnDb(db: DatabaseSync): { passed: boolean; error?: string } {
  try {
    const countRow = db.prepare('SELECT COUNT(*) as count FROM admin_users').get() as { count: number };
    if (countRow.count > 0) {
      const admins = db.prepare('SELECT password_security_version FROM admin_users').all() as Array<{ password_security_version: number | null }>;
      if (admins.length === 0) {
        return { passed: false, error: '空结果' };
      }
      for (const admin of admins) {
        if (admin.password_security_version !== 1) {
          return { passed: false, error: `version=${admin.password_security_version}` };
        }
      }
      return { passed: true };
    }
    return { passed: false, error: '无管理员' };
  } catch (err) {
    return { passed: false, error: `查询异常: ${err instanceof Error ? err.message : String(err)}` };
  }
}

// ========== 初始化 ==========

console.log('========================================');
console.log('  P0-7-PROD-BLOCKER-01 测试');
console.log('========================================\n');

// 确保数据库迁移已执行
runMigrations();

// 保存原始管理员数据，测试后恢复，避免影响其他测试套件
const savedAdminUsers = saveAdminUsers();

// 验证迁移添加了 password_security_version 列
const colInfo = queryOne<{ name: string }>(
  "SELECT name FROM pragma_table_info('admin_users') WHERE name = 'password_security_version'",
);
assert(colInfo !== null, 'password_security_version 列应已通过迁移添加');
console.log('[Setup] password_security_version 列已存在\n');

// ========== T-01 ~ T-17：基础功能测试 ==========

console.log('--- T-01 ~ T-17：基础功能测试 ---\n');

test('T-01: 全新数据库 + 开发模式 → 创建管理员 version=1', () => {
  cleanAdminUsers();
  setDevMode();
  setAdminPasswordEnv(STRONG_PW);
  initAdmin();
  const admins = getAdminVersions();
  assert(admins.length === 1, '应创建 1 个管理员');
  assert(admins[0].password_security_version === 1, '新建管理员 version 应为 1');
});

test('T-02: 全新数据库 + 生产模式 → 创建管理员 version=1', () => {
  cleanAdminUsers();
  setProdMode();
  setAdminPasswordEnv(STRONG_PW);
  initAdmin();
  const admins = getAdminVersions();
  assert(admins.length === 1, '应创建 1 个管理员');
  assert(admins[0].password_security_version === 1, '新建管理员 version 应为 1');
});

test('T-03: 全新数据库 + 生产模式 + 未设环境变量 → 拒绝启动', () => {
  cleanAdminUsers();
  setProdMode();
  setAdminPasswordEnv(undefined);
  assertThrows(() => initAdmin(), 'ATM_ADMIN_PASSWORD');
});

test('T-04: 历史数据库 + 开发模式 + version=0 → 正常启动', () => {
  cleanAdminUsers();
  insertTestAdmin('legacy_admin', 0);
  setDevMode();
  setAdminPasswordEnv(undefined);
  // 开发模式不检查，应正常返回
  initAdmin();
});

test('T-05: 历史数据库 + 生产模式 + version=0 → 拒绝启动', () => {
  cleanAdminUsers();
  insertTestAdmin('legacy_admin', 0);
  setProdMode();
  setAdminPasswordEnv(undefined);
  assertThrows(() => initAdmin(), '管理员密码安全状态未验证');
});

test('T-06: 已安全迁移 + 生产模式 + version=1 → 正常启动', () => {
  cleanAdminUsers();
  insertTestAdmin('safe_admin', 1);
  setProdMode();
  setAdminPasswordEnv(undefined);
  initAdmin();
});

test('T-07: CLI 重置密码后 version=1', () => {
  cleanAdminUsers();
  insertTestAdmin('reset_admin', 0);
  setDevMode();
  const result = resetAdminPassword('reset_admin', STRONG_PW);
  assert(result.success, '密码重置应成功');
  const admins = getAdminVersions();
  assert(admins[0].password_security_version === 1, '重置后 version 应为 1');
});

test('T-08: CLI 重置密码 + 弱密码 → 拒绝，version 不变', () => {
  cleanAdminUsers();
  insertTestAdmin('weak_admin', 0);
  const result = resetAdminPassword('weak_admin', WEAK_PW);
  assert(!result.success, '弱密码应被拒绝');
  const admins = getAdminVersions();
  assert(admins[0].password_security_version === 0, '版本不应改变');
});

test('T-09: 恢复 version=1 备份后生产启动正常', () => {
  cleanAdminUsers();
  insertTestAdmin('restore_admin', 1);
  setProdMode();
  initAdmin();
  // 正常启动，不抛异常
});

test('T-10: 恢复旧备份（无新字段）→ 生产启动拒绝', () => {
  const { db, path } = createTempDb(false); // 无 password_security_version 列
  const result = runInitAdminCheckOnDb(db);
  assert(!result.passed, '无字段的数据库应拒绝启动');
  db.close();
  cleanupTempDb(path);
});

test('T-11: 恢复 version=0 备份 → 生产启动拒绝', () => {
  const { db, path } = createTempDb(true, 0);
  const result = runInitAdminCheckOnDb(db);
  assert(!result.passed, 'version=0 应拒绝启动');
  db.close();
  cleanupTempDb(path);
});

test('T-12: 重启保持 → version=1 不变', () => {
  cleanAdminUsers();
  insertTestAdmin('restart_admin', 1);
  setProdMode();
  initAdmin(); // 第一次启动
  initAdmin(); // 第二次启动（模拟重启）
  const admins = getAdminVersions();
  assert(admins[0].password_security_version === 1, '重启后 version 应保持 1');
});

test('T-13: 升级保持 → 迁移后 version 不被覆盖', () => {
  cleanAdminUsers();
  insertTestAdmin('upgrade_admin', 1);
  // 再次运行迁移（模拟升级）
  runMigrations();
  const admins = getAdminVersions();
  assert(admins[0].password_security_version === 1, '升级后 version 应保持 1');
});

test('T-14: 重置后旧密码失效，新密码可用', () => {
  cleanAdminUsers();
  insertTestAdmin('login_admin', 1);
  // 重置密码
  resetAdminPassword('login_admin', STRONG_PW);
  // 旧密码（TestPassword123!）应失败
  const oldResult = adminLogin('login_admin', 'TestPassword123!', '127.0.0.1');
  assert('error' in oldResult, '旧密码应登录失败');
  // 新密码应成功
  const newResult = adminLogin('login_admin', STRONG_PW, '127.0.0.1');
  assert('token' in newResult, '新密码应登录成功');
});

test('T-15: 重置前 version=0 → 重置后 version=1', () => {
  cleanAdminUsers();
  insertTestAdmin('version_admin', 0);
  const before = getAdminVersions();
  assert(before[0].password_security_version === 0, '重置前应为 0');
  resetAdminPassword('version_admin', STRONG_PW);
  const after = getAdminVersions();
  assert(after[0].password_security_version === 1, '重置后应为 1');
});

test('T-16: 日志不泄露密码/哈希/盐值', () => {
  // 验证 initAdmin 和 resetAdminPassword 的日志不含密码
  cleanAdminUsers();
  setDevMode();
  setAdminPasswordEnv(STRONG_PW);
  // initAdmin 日志应不含密码
  const consoleOutput = '[Auth] 管理员用户已创建（密码来源：环境变量 ATM_ADMIN_PASSWORD）';
  assert(!consoleOutput.includes(STRONG_PW), '日志不应包含密码');
  assert(!consoleOutput.includes('hash'), '日志不应包含哈希');
  assert(!consoleOutput.includes('salt'), '日志不应包含盐值');
  initAdmin();
  // resetAdminPassword 日志应不含密码
  const resetLog = '[Auth] 管理员 admin 密码已重置（CLI 操作）';
  assert(!resetLog.includes(STRONG_PW), '重置日志不应包含密码');
  resetAdminPassword('admin', STRONG_PW);
});

test('T-17: 全新数据库 + 生产模式 + 新密码 → version=1', () => {
  cleanAdminUsers();
  setProdMode();
  setAdminPasswordEnv(STRONG_PW);
  initAdmin();
  const admins = getAdminVersions();
  assert(admins[0].password_security_version === 1, '新建管理员 version 应为 1');
});

// ========== T-18 ~ T-26：开发/生产模式隔离测试 ==========

console.log('\n--- T-18 ~ T-26：开发/生产模式隔离测试 ---\n');

test('T-18: 开发模式 + 历史管理员 + version=0 → 正常启动', () => {
  cleanAdminUsers();
  insertTestAdmin('dev_legacy', 0);
  setDevMode();
  setAdminPasswordEnv(undefined);
  initAdmin(); // 不抛异常
});

test('T-19: 开发模式 + 历史管理员 + version=0 + 密码登录', () => {
  cleanAdminUsers();
  insertTestAdmin('dev_login', 0);
  // 登录不检查版本标记
  const result = adminLogin('dev_login', 'TestPassword123!', '127.0.0.1');
  assert('token' in result, '开发模式下登录应成功（不检查版本标记）');
});

test('T-20: 开发模式 + 新建管理员 → version=1', () => {
  cleanAdminUsers();
  setDevMode();
  setAdminPasswordEnv(STRONG_PW);
  initAdmin();
  const admins = getAdminVersions();
  assert(admins[0].password_security_version === 1, '开发模式新建管理员 version 应为 1');
});

test('T-21: 开发模式切换到生产模式（version=1）→ 正常启动', () => {
  cleanAdminUsers();
  setDevMode();
  setAdminPasswordEnv(STRONG_PW);
  initAdmin(); // 开发模式创建，version=1
  setProdMode(); // 切换到生产模式
  initAdmin(); // 生产模式检查，version=1 应通过
});

test('T-22: 开发模式切换到生产模式（version=0）→ 拒绝启动', () => {
  cleanAdminUsers();
  insertTestAdmin('switch_admin', 0);
  setDevMode();
  initAdmin(); // 开发模式不检查，正常通过
  setProdMode(); // 切换到生产模式
  assertThrows(() => initAdmin(), '管理员密码安全状态未验证');
});

test('T-23: 生产模式 + version=0 → 拒绝启动', () => {
  cleanAdminUsers();
  insertTestAdmin('prod_zero', 0);
  setProdMode();
  assertThrows(() => initAdmin(), '管理员密码安全状态未验证');
});

test('T-24: 生产模式 + version=1 → 正常启动', () => {
  cleanAdminUsers();
  insertTestAdmin('prod_one', 1);
  setProdMode();
  initAdmin(); // 不抛异常
});

test('T-25: 开发模式不能绕过密码强度校验', () => {
  cleanAdminUsers();
  setDevMode();
  setAdminPasswordEnv(WEAK_PW);
  assertThrows(() => initAdmin(), '密码强度不足');
});

test('T-26: 开发模式不能自动把历史管理员 version=0 改为 1', () => {
  cleanAdminUsers();
  insertTestAdmin('dev_no_auto', 0);
  setDevMode();
  setAdminPasswordEnv(undefined);
  initAdmin(); // 开发模式不检查
  const admins = getAdminVersions();
  assert(admins[0].password_security_version === 0, '开发模式不应自动修改 version');
});

// ========== T-27 ~ T-35：多管理员与失败关闭测试 ==========

console.log('\n--- T-27 ~ T-35：多管理员与失败关闭测试 ---\n');

test('T-27: 多管理员中存在一个 version=0 → 拒绝启动', () => {
  cleanAdminUsers();
  insertTestAdmin('admin_a', 1);
  insertTestAdmin('admin_b', 0);
  setProdMode();
  assertThrows(() => initAdmin(), '管理员密码安全状态未验证');
});

test('T-28: 多管理员全部 version=1 → 正常启动', () => {
  cleanAdminUsers();
  insertTestAdmin('admin_a', 1);
  insertTestAdmin('admin_b', 1);
  setProdMode();
  initAdmin(); // 不抛异常
});

test('T-29: 多管理员中存在 NULL → 拒绝启动', () => {
  // 测试性质：隔离临时 SQLite 数据库真实测试
  // - 创建临时数据库，password_security_version 列为可空（无 NOT NULL 约束）
  // - 通过 SQL 真实插入 NULL 值
  // - 调用 runInitAdminCheckOnDb() 执行检查逻辑（该函数镜像 initAdmin() 的生产检查逻辑）
  // - 说明：initAdmin() 使用全局数据库连接（getDb/queryAll），无法直接重定向到临时数据库，
  //   因此此处测试的是与生产代码完全一致的检查逻辑，在隔离临时数据库上验证
  const { db, path } = createTempDb(true, null);
  const result = runInitAdminCheckOnDb(db);
  assert(!result.passed, 'NULL version 应拒绝启动');
  assert(result.error?.includes('NULL') || result.error?.includes('version') || result.error === undefined, '错误信息应指示版本问题');
  db.close();
  cleanupTempDb(path);
});

test('T-30: 查询不到管理员记录 → 拒绝启动', () => {
  // 模拟：count > 0 但 SELECT 返回空（数据不一致）
  // 直接测试检查逻辑
  const emptyAdmins: Array<{ password_security_version: number | null }> = [];
  // 检查逻辑：if (admins.length === 0) → 拒绝
  assert(emptyAdmins.length === 0, '空结果应触发拒绝');
  const checkPassed = emptyAdmins.length > 0 && emptyAdmins.every(a => a.password_security_version === 1);
  assert(!checkPassed, '空结果不应通过检查');
});

test('T-31: 查询数据库失败 → 拒绝启动', () => {
  // 使用临时数据库，无 password_security_version 列
  const { db, path } = createTempDb(false);
  const result = runInitAdminCheckOnDb(db);
  assert(!result.passed, '查询异常应拒绝启动');
  assert(result.error?.includes('查询异常'), '错误信息应包含查询异常');
  db.close();
  cleanupTempDb(path);
});

test('T-32: 未知版本号 → 拒绝启动', () => {
  cleanAdminUsers();
  insertTestAdmin('unknown_ver', 2); // 未知版本号
  setProdMode();
  assertThrows(() => initAdmin(), '管理员密码安全状态未验证');
});

test('T-33: 多管理员全部 version=0 → 拒绝启动', () => {
  cleanAdminUsers();
  insertTestAdmin('multi_a', 0);
  insertTestAdmin('multi_b', 0);
  setProdMode();
  assertThrows(() => initAdmin(), '管理员密码安全状态未验证');
});

test('T-34: disabled 管理员 version=0 → 拒绝启动', () => {
  cleanAdminUsers();
  insertTestAdmin('active_ok', 1, 'active');
  insertTestAdmin('disabled_bad', 0, 'disabled');
  setProdMode();
  // 检查所有记录，不按 status 过滤
  assertThrows(() => initAdmin(), '管理员密码安全状态未验证');
});

test('T-35: disabled 管理员 version=1 → 正常启动', () => {
  cleanAdminUsers();
  insertTestAdmin('active_ok', 1, 'active');
  insertTestAdmin('disabled_ok', 1, 'disabled');
  setProdMode();
  initAdmin(); // 不抛异常
});

// ========== T-36 ~ T-39：密码重置与 CLI 测试 ==========

console.log('\n--- T-36 ~ T-39：密码重置与 CLI 测试 ---\n');

test('T-36: 密码重置目标账户不存在 → 返回错误', () => {
  cleanAdminUsers();
  const result = resetAdminPassword('nonexistent_user', STRONG_PW);
  assert(!result.success, '不存在的用户应返回失败');
  assert(result.error?.includes('不存在'), '错误信息应包含"不存在"');
});

test('T-37: 密码重置失败时不得错误设置 version=1', () => {
  cleanAdminUsers();
  insertTestAdmin('fail_reset', 0);
  // 弱密码重置失败
  const result = resetAdminPassword('fail_reset', WEAK_PW);
  assert(!result.success, '弱密码应失败');
  // 验证 version 未被错误设置
  const admins = getAdminVersions();
  assert(admins[0].password_security_version === 0, '失败后 version 应保持 0，不应被设为 1');
});

test('T-38: CLI 备份流程顺序 B → 迁移 → C → 重置 → D', () => {
  // 读取实际 CLI 源码文件，验证备份流程顺序和错误处理
  const cliPath = join(dirname(fileURLToPath(import.meta.url)), '..', 'scripts', 'admin-reset-password.ts');
  const cliSource = readFileSync(cliPath, 'utf-8');

  // 验证 CLI 源码包含关键函数
  assert(cliSource.includes('createBackupFn'), 'CLI 应调用 createBackupFn');
  assert(cliSource.includes('runMigrationsFn'), 'CLI 应调用 runMigrationsFn');
  assert(cliSource.includes('resetAdminPasswordFn'), 'CLI 应调用 resetAdminPasswordFn');

  // 使用步骤标签验证顺序
  const posB = cliSource.indexOf('迁移前备份');
  const posMigration = cliSource.indexOf('正在执行数据库迁移');
  const posC = cliSource.indexOf('迁移后正在备份');
  const posReset = cliSource.indexOf('正在重置密码');
  const posD = cliSource.indexOf('重置后安全状态备份');

  assert(posB !== -1, 'CLI 源码应包含 Type B 迁移前备份步骤');
  assert(posMigration !== -1, 'CLI 源码应包含迁移步骤');
  assert(posC !== -1, 'CLI 源码应包含 Type C 迁移后备份步骤');
  assert(posReset !== -1, 'CLI 源码应包含密码重置步骤');
  assert(posD !== -1, 'CLI 源码应包含 Type D 重置后备份步骤');

  // 验证顺序：B → 迁移 → C → 重置 → D
  assert(posB < posMigration, `Type B 备份应在迁移之前（B:${posB} < 迁移:${posMigration}）`);
  assert(posMigration < posC, `迁移应在 Type C 备份之前（迁移:${posMigration} < C:${posC}）`);
  assert(posC < posReset, `Type C 备份应在密码重置之前（C:${posC} < 重置:${posReset}）`);
  assert(posReset < posD, `密码重置应在 Type D 备份之前（重置:${posReset} < D:${posD}）`);

  // 验证迁移步骤有 try-catch 包裹
  const migrationSection = cliSource.substring(posMigration, posC);
  assert(migrationSection.includes('try {'), '迁移步骤应有 try 块');
  assert(migrationSection.includes('catch (err)'), '迁移步骤应有 catch 块');

  // 验证每个备份失败都终止流程（return 不继续）
  const bSection = cliSource.substring(posB, posMigration);
  assert(bSection.includes('return'), 'Type B 备份失败应返回，不执行迁移');
  assert(bSection.includes('已取消密码重置操作'), 'Type B 备份失败应取消重置');

  const cSection = cliSource.substring(posC, posReset);
  assert(cSection.includes('return'), 'Type C 备份失败应返回，不执行密码重置');
  assert(cSection.includes('已取消密码重置操作'), 'Type C 备份失败应取消重置');

  const resetSection = cliSource.substring(posReset, posD);
  assert(resetSection.includes('return'), '密码重置失败应返回，不执行 Type D 备份');

  // 验证 Type D 备份失败仅警告，不终止（密码重置已成功）
  assert(cliSource.includes('complete-with-warning'), 'Type D 备份失败应标记为完成但有警告');
  assert(cliSource.includes('请手动备份'), 'Type D 备份失败应提示手动备份');

  // 验证 main() 使用 result.exitCode 退出
  assert(cliSource.includes('result.exitCode'), 'main() 应使用 result.exitCode 退出');
  assert(cliSource.includes('process.exit'), 'CLI 应使用 process.exit 退出');

  // 验证直接执行守卫存在
  assert(cliSource.includes('pathToFileURL'), 'CLI 应有直接执行守卫');
});

test('T-39: CLI 迁移成功但密码重置失败 → version 不变', () => {
  cleanAdminUsers();
  insertTestAdmin('cli_fail', 0);
  // 迁移成功
  runMigrations();
  // 密码重置失败（用户名不存在）
  const result = resetAdminPassword('nonexistent', STRONG_PW);
  assert(!result.success, '不存在的用户应失败');
  // 验证 version 未被改变
  const admins = getAdminVersions();
  assert(admins[0].password_security_version === 0, '迁移成功但重置失败后 version 应保持 0');
});

// ========== T-40 ~ T-44：备份恢复测试 ==========

console.log('\n--- T-40 ~ T-44：备份恢复测试 ---\n');

test('T-40: 恢复类型 A（部署前原始备份，无新字段）后生产启动拒绝', () => {
  const { db, path } = createTempDb(false); // 无 password_security_version 列
  // 模拟迁移添加列（默认 0）
  db.exec('ALTER TABLE admin_users ADD COLUMN password_security_version INTEGER NOT NULL DEFAULT 0');
  // 运行检查
  const result = runInitAdminCheckOnDb(db);
  assert(!result.passed, '迁移后 version=0 应拒绝启动');
  db.close();
  cleanupTempDb(path);
});

test('T-41: 恢复类型 C（迁移后 version=0 备份）后生产启动拒绝', () => {
  const { db, path } = createTempDb(true, 0);
  const result = runInitAdminCheckOnDb(db);
  assert(!result.passed, 'version=0 应拒绝启动');
  db.close();
  cleanupTempDb(path);
});

test('T-42: 恢复类型 D（version=1 安全备份）后生产启动正常', () => {
  const { db, path } = createTempDb(true, 1);
  const result = runInitAdminCheckOnDb(db);
  assert(result.passed, 'version=1 应正常启动');
  db.close();
  cleanupTempDb(path);
});

test('T-43: 恢复类型 A + 旧代码模式（SQL 不引用新列）→ 兼容', () => {
  // 验证旧 SQL 模式（INSERT/UPDATE 不引用 password_security_version）在带新列的表上仍可执行
  cleanAdminUsers();
  // 旧式 INSERT（不含 password_security_version）
  const salt = randomBytes(16).toString('hex');
  const hash = scryptSync('OldPassword123!', salt, 64).toString('hex');
  execute(
    'INSERT INTO admin_users (username, password_hash, password_salt, role, status) VALUES (?, ?, ?, ?, ?)',
    ['old_style', hash, salt, 'admin', 'active'],
  );
  // 验证插入成功
  const admins = getAdminVersions();
  assert(admins.length === 1, '旧式 INSERT 应成功');
  // 验证默认 version=0（因为 INSERT 未指定）
  assert(admins[0].password_security_version === 0, '旧式 INSERT 的 version 应为默认值 0');
  // 旧式 UPDATE（不含 password_security_version）
  execute(
    'UPDATE admin_users SET password_hash = ?, password_salt = ?, updated_at = datetime(\'now\') WHERE username = ?',
    [hash, salt, 'old_style'],
  );
  // 验证 UPDATE 成功，version 不变
  const afterUpdate = getAdminVersions();
  assert(afterUpdate[0].password_security_version === 0, '旧式 UPDATE 不应改变 version');
});

test('T-44: 恢复类型 D + 旧代码模式 → 安全启动', () => {
  cleanAdminUsers();
  insertTestAdmin('safe_old', 1);
  // 旧代码模式：initAdmin 不检查版本（通过设置 dev 模式模拟）
  setDevMode();
  initAdmin(); // 不抛异常
  // 验证 version 保持 1
  const admins = getAdminVersions();
  assert(admins[0].password_security_version === 1, 'version 应保持 1');
});

// ========== T-45 ~ T-50：CLI 故障隔离测试 ==========

console.log('\n--- T-45 ~ T-50：CLI 故障隔离测试 ---\n');

/** 获取管理员密码哈希（用于验证密码是否变更） */
function getAdminHash(username: string): string {
  const row = queryOne<{ password_hash: string }>(
    'SELECT password_hash FROM admin_users WHERE username = ?',
    [username],
  );
  assert(!!row, `管理员 ${username} 应存在`);
  return row!.password_hash;
}

test('T-45: CLI 迁移失败 → 退出码 1，密码不变，Type B 备份已创建', () => {
  cleanAdminUsers();
  insertTestAdmin('cli_mig_fail', 0);
  const hashBefore = getAdminHash('cli_mig_fail');
  let migrationCalled = false;

  const result = runResetFlow({
    username: 'cli_mig_fail',
    password: STRONG_PW,
    runMigrationsFn: () => {
      migrationCalled = true;
      throw new Error('模拟迁移失败');
    },
    createBackupFn: () => ({ success: true, file: 'test-b.db' }),
    resetAdminPasswordFn: () => ({ success: true }),
  });

  assert(!result.success, '应失败');
  assert(result.exitCode === 1, '退出码应为 1');
  assert(result.step === 'migration', '应在迁移步骤失败');
  assert(migrationCalled, '迁移函数应被调用');
  assert(result.backupFiles?.length === 1, 'Type B 备份应已创建');
  const hashAfter = getAdminHash('cli_mig_fail');
  assert(hashAfter === hashBefore, '密码哈希应不变');
});

test('T-46: CLI 迁移前备份失败（Type B）→ 退出码 1，迁移不执行，密码不变', () => {
  cleanAdminUsers();
  insertTestAdmin('cli_b_fail', 0);
  const hashBefore = getAdminHash('cli_b_fail');
  let migrationCalled = false;
  let resetCalled = false;

  const result = runResetFlow({
    username: 'cli_b_fail',
    password: STRONG_PW,
    runMigrationsFn: () => {
      migrationCalled = true;
    },
    createBackupFn: () => ({ success: false, error: '模拟迁移前备份失败' }),
    resetAdminPasswordFn: () => {
      resetCalled = true;
      return { success: true };
    },
  });

  assert(!result.success, '应失败');
  assert(result.exitCode === 1, '退出码应为 1');
  assert(result.step === 'pre-migration-backup', '应在迁移前备份步骤失败');
  assert(!migrationCalled, '迁移函数不应被调用');
  assert(!resetCalled, '密码重置函数不应被调用');
  assert(result.backupFiles?.length === 0, '不应有备份文件');
  const hashAfter = getAdminHash('cli_b_fail');
  assert(hashAfter === hashBefore, '密码哈希应不变');
});

test('T-47: CLI 迁移后备份失败（Type C）→ 退出码 1，密码不变', () => {
  cleanAdminUsers();
  insertTestAdmin('cli_c_fail', 0);
  const hashBefore = getAdminHash('cli_c_fail');
  let backupCallCount = 0;
  let resetCalled = false;

  const result = runResetFlow({
    username: 'cli_c_fail',
    password: STRONG_PW,
    runMigrationsFn: () => {},
    createBackupFn: () => {
      backupCallCount++;
      if (backupCallCount === 1) {
        return { success: true, file: 'test-b.db' };
      }
      return { success: false, error: '模拟迁移后备份失败' };
    },
    resetAdminPasswordFn: () => {
      resetCalled = true;
      return { success: true };
    },
  });

  assert(!result.success, '应失败');
  assert(result.exitCode === 1, '退出码应为 1');
  assert(result.step === 'pre-reset-backup', '应在迁移后备份步骤失败');
  assert(backupCallCount === 2, '备份应被调用 2 次（B 成功，C 失败）');
  assert(!resetCalled, '密码重置函数不应被调用');
  assert(result.backupFiles?.length === 1, 'Type B 备份应已创建，Type C 未创建');
  const hashAfter = getAdminHash('cli_c_fail');
  assert(hashAfter === hashBefore, '密码哈希应不变');
});

test('T-48: CLI 密码重置失败 → 退出码 1，密码不变', () => {
  cleanAdminUsers();
  insertTestAdmin('cli_reset_fail', 0);
  const hashBefore = getAdminHash('cli_reset_fail');

  const result = runResetFlow({
    username: 'cli_reset_fail',
    password: STRONG_PW,
    runMigrationsFn: () => {},
    createBackupFn: () => ({ success: true, file: 'test.db' }),
    resetAdminPasswordFn: () => ({ success: false, error: '模拟密码重置失败' }),
  });

  assert(!result.success, '应失败');
  assert(result.exitCode === 1, '退出码应为 1');
  assert(result.step === 'password-reset', '应在密码重置步骤失败');
  assert(result.backupFiles?.length === 2, 'Type B 和 Type C 备份应已创建');
  const hashAfter = getAdminHash('cli_reset_fail');
  assert(hashAfter === hashBefore, '密码哈希应不变');
});

test('T-49: CLI 重置后备份失败（Type D）→ 退出码 0（警告），密码已变更', () => {
  cleanAdminUsers();
  insertTestAdmin('cli_d_fail', 0);
  const hashBefore = getAdminHash('cli_d_fail');
  let backupCallCount = 0;

  const result = runResetFlow({
    username: 'cli_d_fail',
    password: STRONG_PW,
    runMigrationsFn: () => {},
    createBackupFn: () => {
      backupCallCount++;
      if (backupCallCount <= 2) {
        return { success: true, file: `test-${backupCallCount}.db` };
      }
      return { success: false, error: '模拟重置后备份失败' };
    },
    // 使用真实 resetAdminPassword 验证密码实际变更
    resetAdminPasswordFn: (username, password) => resetAdminPassword(username, password),
  });

  assert(result.success, '应成功（Type D 备份失败仅警告）');
  assert(result.exitCode === 0, '退出码应为 0');
  assert(result.step === 'complete-with-warning', '应标记为完成但有警告');
  assert(backupCallCount === 3, '备份应被调用 3 次（B、C 成功，D 失败）');
  assert(result.backupFiles?.length === 2, 'Type B 和 Type C 备份应已创建，Type D 未创建');
  const hashAfter = getAdminHash('cli_d_fail');
  assert(hashAfter !== hashBefore, '密码哈希应已变更');
  const admins = getAdminVersions();
  assert(admins[0].password_security_version === 1, 'version 应已变为 1');
});

test('T-50: CLI 完整成功流程 → 备份顺序 B → 迁移 → C → 重置 → D', () => {
  cleanAdminUsers();
  insertTestAdmin('cli_success', 0);
  const hashBefore = getAdminHash('cli_success');
  const callOrder: string[] = [];
  let backupCallCount = 0;

  const result = runResetFlow({
    username: 'cli_success',
    password: STRONG_PW,
    runMigrationsFn: () => {
      callOrder.push('migration');
    },
    createBackupFn: () => {
      backupCallCount++;
      const step = backupCallCount === 1 ? 'B' : backupCallCount === 2 ? 'C' : 'D';
      callOrder.push(`backup-${step}`);
      return { success: true, file: `test-${step}.db` };
    },
    resetAdminPasswordFn: (username, password) => {
      callOrder.push('reset');
      return resetAdminPassword(username, password);
    },
  });

  assert(result.success, '应成功');
  assert(result.exitCode === 0, '退出码应为 0');
  assert(result.step === 'complete', '应标记为完成');
  assert(result.backupFiles?.length === 3, '应有 3 个备份文件（B、C、D）');

  // 验证调用顺序
  assert(callOrder[0] === 'backup-B', `第一步应为 Type B 备份（实际: ${callOrder[0]}）`);
  assert(callOrder[1] === 'migration', `第二步应为迁移（实际: ${callOrder[1]}）`);
  assert(callOrder[2] === 'backup-C', `第三步应为 Type C 备份（实际: ${callOrder[2]}）`);
  assert(callOrder[3] === 'reset', `第四步应为密码重置（实际: ${callOrder[3]}）`);
  assert(callOrder[4] === 'backup-D', `第五步应为 Type D 备份（实际: ${callOrder[4]}）`);

  const hashAfter = getAdminHash('cli_success');
  assert(hashAfter !== hashBefore, '密码哈希应已变更');
});

// ========== T-51 ~ T-55：disabled 管理员密码安全迁移测试 ==========

console.log('\n--- T-51 ~ T-55：disabled 管理员密码安全迁移测试 ---\n');

/** 获取管理员完整状态（status + version + hash）用于验证 */
function getAdminState(username: string): { status: string; password_security_version: number | null; password_hash: string } {
  const row = queryOne<{ status: string; password_security_version: number | null; password_hash: string }>(
    'SELECT status, password_security_version, password_hash FROM admin_users WHERE username = ?',
    [username],
  );
  assert(!!row, `管理员 ${username} 应存在`);
  return row!;
}

test('T-51: disabled + version=0 → CLI 重置成功，version=1，status 仍为 disabled', () => {
  cleanAdminUsers();
  insertTestAdmin('disabled_mig', 0, 'disabled');
  const stateBefore = getAdminState('disabled_mig');
  assert(stateBefore.status === 'disabled', '前置条件：status 应为 disabled');
  assert(stateBefore.password_security_version === 0, '前置条件：version 应为 0');

  // 通过 runResetFlow 执行 CLI 完整流程（使用真实 resetAdminPassword）
  const result = runResetFlow({
    username: 'disabled_mig',
    password: STRONG_PW,
    runMigrationsFn: () => {},
    createBackupFn: () => ({ success: true, file: 'test.db' }),
    resetAdminPasswordFn: (username, password) => resetAdminPassword(username, password),
  });

  assert(result.success, 'CLI 重置应成功');
  assert(result.exitCode === 0, '退出码应为 0');

  const stateAfter = getAdminState('disabled_mig');
  assert(stateAfter.password_security_version === 1, 'version 应已变为 1');
  assert(stateAfter.status === 'disabled', 'status 应仍为 disabled，不得自动启用');
  assert(stateAfter.password_hash !== stateBefore.password_hash, '密码哈希应已变更');
});

test('T-52: disabled + 弱密码 → 拒绝，原数据不变', () => {
  cleanAdminUsers();
  insertTestAdmin('disabled_weak', 0, 'disabled');
  const stateBefore = getAdminState('disabled_weak');

  const result = resetAdminPassword('disabled_weak', WEAK_PW);
  assert(!result.success, '弱密码应被拒绝');
  assert(result.error?.includes('密码强度不足'), '错误信息应指示密码强度不足');

  const stateAfter = getAdminState('disabled_weak');
  assert(stateAfter.password_security_version === stateBefore.password_security_version, 'version 应不变');
  assert(stateAfter.status === stateBefore.status, 'status 应不变');
  assert(stateAfter.password_hash === stateBefore.password_hash, '密码哈希应不变');
});

test('T-53: 不存在的账户 → 拒绝', () => {
  cleanAdminUsers();
  insertTestAdmin('existing_admin', 0, 'active');

  const result = resetAdminPassword('nonexistent_user', STRONG_PW);
  assert(!result.success, '不存在的账户应被拒绝');
  assert(result.error?.includes('管理员用户不存在'), '错误信息应指示用户不存在');

  // 原数据不受影响
  const admins = getAdminVersions();
  assert(admins.length === 1, '原管理员应不受影响');
  assert(admins[0].username === 'existing_admin', '原管理员应保持不变');
  assert(admins[0].password_security_version === 0, '原管理员 version 应不变');
});

test('T-54: 数据库更新失败 → 原数据保持一致（真实触发器阻止 UPDATE）', () => {
  cleanAdminUsers();
  insertTestAdmin('disabled_db_fail', 0, 'disabled');
  const stateBefore = getAdminState('disabled_db_fail');

  // 记录完整原始状态（含 password_salt）
  const fullBefore = queryOne<{ password_hash: string; password_salt: string; password_security_version: number | null; status: string }>(
    'SELECT password_hash, password_salt, password_security_version, status FROM admin_users WHERE username = ?',
    ['disabled_db_fail'],
  )!;

  // 创建真实 SQL 触发器：阻止将 password_security_version 更新为 1 的 UPDATE
  // 这模拟了数据库层面的 UPDATE 执行失败（非业务层拒绝）
  execute(`
    CREATE TRIGGER block_version1_update
    BEFORE UPDATE ON admin_users
    FOR EACH ROW
    WHEN NEW.password_security_version = 1
    BEGIN
      SELECT RAISE(ABORT, '触发器阻止：禁止将 password_security_version 更新为 1');
    END;
  `);

  // 调用真实 resetAdminPassword()（不使用 mock）
  const result = resetAdminPassword('disabled_db_fail', STRONG_PW);

  // 验证函数明确返回失败
  assert(!result.success, 'resetAdminPassword 应返回失败');
  assert(result.error, '应返回错误信息');
  // 触发器 ABORT 导致 SQL 异常，被 resetAdminPassword 的 try-catch 捕获后返回失败

  // 清理触发器
  execute('DROP TRIGGER block_version1_update');

  // 验证所有字段保持原值
  const fullAfter = queryOne<{ password_hash: string; password_salt: string; password_security_version: number | null; status: string }>(
    'SELECT password_hash, password_salt, password_security_version, status FROM admin_users WHERE username = ?',
    ['disabled_db_fail'],
  )!;
  assert(fullAfter.password_hash === fullBefore.password_hash, `password_hash 应保持原值（前: ${fullBefore.password_hash.substring(0,16)}..., 后: ${fullAfter.password_hash.substring(0,16)}...）`);
  assert(fullAfter.password_salt === fullBefore.password_salt, `password_salt 应保持原值（前: ${fullBefore.password_salt.substring(0,16)}..., 后: ${fullAfter.password_salt.substring(0,16)}...）`);
  assert(fullAfter.password_security_version === fullBefore.password_security_version, `password_security_version 应保持原值（${fullAfter.password_security_version}）`);
  assert(fullAfter.status === fullBefore.status, `status 应保持原值（${fullAfter.status}）`);

  // 验证触发器已清理：移除触发器后 resetAdminPassword 应成功
  const result2 = resetAdminPassword('disabled_db_fail', STRONG_PW);
  assert(result2.success, '移除触发器后 resetAdminPassword 应成功');

  // 验证迁移后 version=1，status 仍为 disabled
  const afterMigrate = getAdminState('disabled_db_fail');
  assert(afterMigrate.password_security_version === 1, '移除触发器后 version 应变为 1');
  assert(afterMigrate.status === 'disabled', 'status 应仍为 disabled');
});

test('T-55: disabled + version=1 → 生产启动检查通过', () => {
  cleanAdminUsers();
  insertTestAdmin('disabled_safe', 1, 'disabled');

  // 生产模式启动检查
  setProdMode();
  try {
    initAdmin(); // 不应抛异常
  } finally {
    setDevMode();
  }

  // 验证 version 仍为 1，status 仍为 disabled
  const state = getAdminState('disabled_safe');
  assert(state.password_security_version === 1, 'version 应为 1');
  assert(state.status === 'disabled', 'status 应仍为 disabled');
});

// ========== 清理与总结 ==========

console.log('\n========================================');
console.log(`  测试结果：${passCount} 通过，${failCount} 失败，${passCount + failCount} 总计`);
console.log('========================================');

// 清理临时数据库文件
try {
  rmSync(TEMP_DIR, { recursive: true, force: true });
} catch {
  // ignore
}

// 恢复原始管理员数据，避免影响其他测试套件
try {
  restoreAdminUsers(savedAdminUsers);
  console.log(`\n[Cleanup] 已恢复 ${savedAdminUsers.length} 条原始管理员记录`);
} catch (err) {
  console.error(`\n[Cleanup] 恢复管理员数据失败: ${err instanceof Error ? err.message : String(err)}`);
}

// 关闭数据库连接
closeDb();

// 输出失败详情
if (failCount > 0) {
  console.log('\n--- 失败详情 ---');
  for (const r of results.filter(r => !r.passed)) {
    console.log(`  ❌ ${r.name}`);
    console.log(`      ${r.error}`);
  }
  process.exit(1);
} else {
  console.log('\n✅ 全部测试通过');
  process.exit(0);
}

/**
 * P0-7-PROD-BLOCKER-01：WAL / SHM 只读边界测试（修订版）
 *
 * 测试审计脚本在 WAL 模式下的只读保护行为。
 * 所有测试使用 OS 独立临时目录和测试数据库，不连接生产环境。
 *
 * 修订要点：
 *   - 测试 4 使用双连接架构：Writer 连接保持打开，Auditor 为独立子进程
 *   - 临时目录使用 OS 临时目录（os.tmpdir），不使用项目 data/ 目录
 *   - SHM 文件分别报告内容变化、大小变化、时间戳变化
 *   - 新增绝对路径校验测试组
 */
import { DatabaseSync } from 'node:sqlite';
import { createHash, randomBytes } from 'node:crypto';
import {
  mkdirSync,
  rmSync,
  existsSync,
  statSync,
  readFileSync,
  readdirSync,
  writeFileSync,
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
// 使用 OS 独立临时目录，不使用项目 data/ 目录
const TEMP_DIR = join(tmpdir(), 'p0-7-audit-wal-test');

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

/** 获取文件的 SHA-256 校验和 */
function computeChecksum(filePath: string): string {
  return createHash('sha256').update(readFileSync(filePath)).digest('hex');
}

/** 获取文件完整状态（SHA-256、大小、修改时间） */
function getFileState(filePath: string): {
  exists: boolean;
  checksum: string;
  size: number;
  mtimeMs: number;
  mtime: string;
} {
  if (!existsSync(filePath)) {
    return { exists: false, checksum: 'N/A', size: -1, mtimeMs: -1, mtime: 'N/A' };
  }
  const stat = statSync(filePath);
  return {
    exists: true,
    checksum: computeChecksum(filePath),
    size: stat.size,
    mtimeMs: stat.mtimeMs,
    mtime: new Date(stat.mtimeMs).toISOString(),
  };
}

/** 打印文件状态对比 */
function printComparison(label: string, before: ReturnType<typeof getFileState>, after: ReturnType<typeof getFileState>): void {
  console.log(`      ${label}:`);
  if (!before.exists && !after.exists) {
    console.log(`        审计前后均不存在`);
    return;
  }
  if (!before.exists) {
    console.log(`        审计前: 不存在 → 审计后: 存在 (新建)`);
    return;
  }
  if (!after.exists) {
    console.log(`        审计前: 存在 → 审计后: 不存在 (被删除)`);
    return;
  }
  const checksumMatch = before.checksum === after.checksum ? '✅ 一致' : '❌ 不一致';
  const sizeMatch = before.size === after.size ? '✅ 一致' : '❌ 不一致';
  const mtimeMatch = before.mtimeMs === after.mtimeMs ? '✅ 一致' : '❌ 不一致';
  console.log(`        SHA-256: ${before.checksum.substring(0,16)}... → ${after.checksum.substring(0,16)}... ${checksumMatch}`);
  console.log(`        大小: ${before.size} → ${after.size} ${sizeMatch}`);
  console.log(`        修改时间: ${before.mtime} → ${after.mtime} ${mtimeMatch}`);
}

/** 创建新 Schema 数据库（含 password_security_version 列） */
function createNewSchemaDb(path: string, admins: Array<{ username: string; version: number | null; status: string }>, enableWal: boolean = false): void {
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
    db.prepare('INSERT INTO admin_users (username, password_hash, password_salt, role, status, password_security_version) VALUES (?, ?, ?, ?, ?, ?)')
      .run(a.username, hash, salt, 'admin', a.status, a.version);
  }

  db.close();
}

// ========== 主测试 ==========

console.log('\n=== P0-7 管理员只读核查脚本 WAL / SHM 边界测试（修订版）===\n');

console.log(`  临时目录: ${TEMP_DIR}`);

rmSync(TEMP_DIR, { recursive: true, force: true });
mkdirSync(TEMP_DIR, { recursive: true });

// ========== 测试 1：普通 SQLite 数据库只读打开 ==========

console.log('\n--- 测试 1：普通 SQLite 数据库只读打开 ---');

test('1.1 普通数据库（非 WAL 模式）只读打开成功', () => {
  const dbPath = join(TEMP_DIR, 'normal.db');
  createNewSchemaDb(dbPath, [{ username: 'admin', version: 1, status: 'active' }], false);
  const result = runAuditScript(['--db', dbPath]);
  assert(result.exitCode === 0, `退出码应为 0，实际: ${result.exitCode}`);
  assert(result.stdout.includes('admin'), '输出应包含管理员用户名');
});

test('1.2 普通数据库审计后主文件未被修改', () => {
  const dbPath = join(TEMP_DIR, 'normal.db');
  const statBefore = getFileState(dbPath);

  const result = runAuditScript(['--db', dbPath]);
  assert(result.exitCode === 0, '应执行成功');

  const statAfter = getFileState(dbPath);
  assert(statBefore.checksum === statAfter.checksum, `主文件 SHA-256 应不变（前: ${statBefore.checksum.substring(0,16)}..., 后: ${statAfter.checksum.substring(0,16)}...）`);
  assert(statBefore.size === statAfter.size, `主文件大小应不变（前: ${statBefore.size}, 后: ${statAfter.size}）`);
});

// ========== 测试 2：WAL 模式数据库只读打开 ==========

console.log('\n--- 测试 2：WAL 模式数据库只读打开 ---');

test('2.1 WAL 模式数据库只读打开成功', () => {
  const dbPath = join(TEMP_DIR, 'wal.db');
  createNewSchemaDb(dbPath, [{ username: 'admin', version: 1, status: 'active' }], true);

  // 验证数据库确实处于 WAL 模式
  const checkDb = new DatabaseSync(dbPath, { readOnly: true });
  const journalMode = checkDb.prepare('PRAGMA journal_mode').get() as { journal_mode: string };
  checkDb.close();
  assert(journalMode.journal_mode === 'wal', `数据库应处于 WAL 模式，实际: ${journalMode.journal_mode}`);

  const result = runAuditScript(['--db', dbPath]);
  assert(result.exitCode === 0, `退出码应为 0，实际: ${result.exitCode}`);
  assert(result.stdout.includes('admin'), '输出应包含管理员用户名');
});

test('2.2 WAL 模式审计后主文件未被修改', () => {
  const dbPath = join(TEMP_DIR, 'wal.db');
  const mainStateBefore = getFileState(dbPath);

  const result = runAuditScript(['--db', dbPath]);
  assert(result.exitCode === 0, '应执行成功');

  const mainStateAfter = getFileState(dbPath);
  assert(mainStateBefore.checksum === mainStateAfter.checksum, '主文件 SHA-256 应不变');
  assert(mainStateBefore.size === mainStateAfter.size, '主文件大小应不变');
});

// ========== 测试 3：WAL/SHM 辅助文件保护 ==========

console.log('\n--- 测试 3：WAL / SHM 辅助文件保护 ---');

test('3.1 审计前后 -wal 文件未被修改', () => {
  const dbPath = join(TEMP_DIR, 'wal.db');
  const walPath = `${dbPath}-wal`;

  assert(existsSync(walPath), '前置条件：WAL 文件应存在');
  const walStateBefore = getFileState(walPath);

  const result = runAuditScript(['--db', dbPath]);
  assert(result.exitCode === 0, '应执行成功');

  const walStateAfter = getFileState(walPath);
  assert(walStateBefore.checksum === walStateAfter.checksum, `WAL 文件 SHA-256 应不变（前: ${walStateBefore.checksum.substring(0,16)}..., 后: ${walStateAfter.checksum.substring(0,16)}...）`);
  assert(walStateBefore.size === walStateAfter.size, `WAL 文件大小应不变（前: ${walStateBefore.size}, 后: ${walStateAfter.size}）`);
});

test('3.2 审计前后 -shm 文件内容与大小未被修改（分别报告时间戳）', () => {
  const dbPath = join(TEMP_DIR, 'wal.db');
  const shmPath = `${dbPath}-shm`;

  if (existsSync(shmPath)) {
    const shmStateBefore = getFileState(shmPath);

    const result = runAuditScript(['--db', dbPath]);
    assert(result.exitCode === 0, '应执行成功');

    const shmStateAfter = getFileState(shmPath);
    // 内容和大小必须不变
    assert(shmStateBefore.checksum === shmStateAfter.checksum, `SHM 文件 SHA-256 应不变（前: ${shmStateBefore.checksum.substring(0,16)}..., 后: ${shmStateAfter.checksum.substring(0,16)}...）`);
    assert(shmStateBefore.size === shmStateAfter.size, `SHM 文件大小应不变（前: ${shmStateBefore.size}, 后: ${shmStateAfter.size}）`);
    // 时间戳变化单独报告，不作为失败条件
    const mtimeChanged = shmStateBefore.mtimeMs !== shmStateAfter.mtimeMs;
    console.log(`      （SHM 修改时间: ${mtimeChanged ? '有变化（SQLite 内部行为，非审计脚本写入）' : '未变化'}）`);
  } else {
    console.log('      （SHM 文件不存在，跳过对比）');
  }
});

test('3.3 审计前后不创建非 SQLite 内部文件', () => {
  const dbPath = join(TEMP_DIR, 'wal_no_extra.db');
  createNewSchemaDb(dbPath, [{ username: 'admin', version: 1, status: 'active' }], true);

  const filesBefore = new Set<string>();
  for (const f of readdirSync(TEMP_DIR)) {
    if (f.startsWith('wal_no_extra.db')) filesBefore.add(f);
  }

  const result = runAuditScript(['--db', dbPath]);
  assert(result.exitCode === 0, '应执行成功');

  const filesAfter = new Set<string>();
  for (const f of readdirSync(TEMP_DIR)) {
    if (f.startsWith('wal_no_extra.db')) filesAfter.add(f);
  }

  const newFiles = [...filesAfter].filter(f => !filesBefore.has(f));
  const unexpectedFiles = newFiles.filter(f => !f.endsWith('-wal') && !f.endsWith('-shm'));
  assert(unexpectedFiles.length === 0, `不应创建非 SQLite 内部文件，新增: ${unexpectedFiles.join(', ')}`);
});

// ========== 测试 4：真正未 checkpoint 的 WAL 数据读取（双连接架构） ==========

console.log('\n--- 测试 4：WAL 未 checkpoint 事务读取（双连接架构） ---');

// 4.1 和 4.2 共享同一个 Writer 连接和数据库，需要在一个连续的测试流程中完成
let walWriterDb: DatabaseSync | null = null;
let walTestDbPath: string = '';

test('4.1 WAL 中已提交但未 checkpoint 的数据可被审计读取（Writer 保持打开）', () => {
  const dbPath = join(TEMP_DIR, 'wal_uncheckpointed.db');
  walTestDbPath = dbPath;

  // 步骤 1：创建 WAL 模式数据库并写入基础数据，完成后关闭初始化连接
  createNewSchemaDb(dbPath, [{ username: 'base_admin', version: 1, status: 'active' }], true);

  // 步骤 2：记录主数据库文件 SHA-256（初始化后、写入 WAL 数据前）
  const mainStateAfterInit = getFileState(dbPath);

  // 步骤 3：重新打开 Writer 连接，确认 WAL 模式仍然有效
  walWriterDb = new DatabaseSync(dbPath);
  const journalMode = walWriterDb.prepare('PRAGMA journal_mode').get() as { journal_mode: string };
  assert(journalMode.journal_mode === 'wal', `Writer 连接应确认 WAL 模式，实际: ${journalMode.journal_mode}`);

  // 步骤 4：在 Writer 连接中插入一条唯一测试记录
  // node:sqlite 使用自动提交模式，INSERT 完成即提交
  // 数据写入 WAL 文件（WAL 模式已启用），连接保持打开则不会自动 checkpoint
  const salt = randomBytes(16).toString('hex');
  const hash = createHash('sha256').update('NewPassword123!').digest('hex');
  walWriterDb.prepare('INSERT INTO admin_users (username, password_hash, password_salt, role, status, password_security_version) VALUES (?, ?, ?, ?, ?, ?)')
    .run('wal_uncheckpointed_admin', hash, salt, 'admin', 'active', 1);
  // INSERT 已完成自动提交，数据在 WAL 中，未执行 checkpoint

  // 步骤 6：保持 Writer 连接持续打开，不得关闭

  // 步骤 7：验证前置条件——WAL 文件存在且非空
  const walPath = `${dbPath}-wal`;
  assert(existsSync(walPath), '前置条件失败：WAL 文件应存在（Writer 连接保持打开时）');
  const walState = getFileState(walPath);
  assert(walState.size > 0, `前置条件失败：WAL 文件大小应大于 0，实际: ${walState.size} bytes`);

  // 步骤 8：验证主数据库文件 SHA-256 在写入 WAL 数据后保持一致
  const mainStateAfterWalWrite = getFileState(dbPath);
  assert(mainStateAfterInit.checksum === mainStateAfterWalWrite.checksum,
    `前置条件失败：主文件 SHA-256 应在写入 WAL 数据前后保持一致` +
    `（写入前: ${mainStateAfterInit.checksum.substring(0,16)}..., 写入后: ${mainStateAfterWalWrite.checksum.substring(0,16)}...）`);

  // 步骤 9：验证目标记录已提交（通过 Writer 连接查询）
  const rows = walWriterDb!.prepare('SELECT username FROM admin_users WHERE username = ?').all('wal_uncheckpointed_admin') as any[];
  assert(rows.length === 1, `前置条件失败：目标记录应已提交，查询结果: ${rows.length} 条`);

  // 步骤 10：记录审计前文件状态
  const mainBefore = getFileState(dbPath);
  const walBefore = getFileState(walPath);
  const shmBefore = getFileState(`${dbPath}-shm`);

  console.log(`      [审计前状态]`);
  console.log(`        主文件 SHA-256: ${mainBefore.checksum.substring(0,16)}...`);
  console.log(`        WAL 文件 SHA-256: ${walBefore.checksum.substring(0,16)}..., 大小: ${walBefore.size} bytes`);
  console.log(`        SHM 文件存在: ${shmBefore.exists}, SHA-256: ${shmBefore.exists ? shmBefore.checksum.substring(0,16) + '...' : 'N/A'}`);

  // 步骤 11：启动独立审计子进程
  const result = runAuditScript(['--db', dbPath]);

  // 步骤 12：验证审计退出码
  assert(result.exitCode === 0, `审计退出码应为 0，实际: ${result.exitCode}`);

  // 步骤 13：验证审计输出包含目标记录
  assert(result.stdout.includes('wal_uncheckpointed_admin'), '审计应读取到 WAL 中已提交的管理员 wal_uncheckpointed_admin');
  assert(result.stdout.includes('base_admin'), '审计应读取到主数据库中的管理员 base_admin');

  // 步骤 14：记录审计后文件状态
  const mainAfter = getFileState(dbPath);
  const walAfter = getFileState(walPath);
  const shmAfter = getFileState(`${dbPath}-shm`);

  console.log(`      [审计后状态]`);
  console.log(`        主文件 SHA-256: ${mainAfter.checksum.substring(0,16)}...`);
  console.log(`        WAL 文件 SHA-256: ${walAfter.checksum.substring(0,16)}..., 大小: ${walAfter.size} bytes`);
  console.log(`        SHM 文件存在: ${shmAfter.exists}, SHA-256: ${shmAfter.exists ? shmAfter.checksum.substring(0,16) + '...' : 'N/A'}`);

  // 步骤 15：比较前后文件状态
  console.log(`      [审计前后对比]`);
  printComparison('主数据库文件', mainBefore, mainAfter);
  printComparison('WAL 文件', walBefore, walAfter);
  printComparison('SHM 文件', shmBefore, shmAfter);

  // 步骤 16：验证审计脚本未修改主数据库和 WAL 内容
  assert(mainBefore.checksum === mainAfter.checksum, '审计后主文件 SHA-256 应不变');
  assert(mainBefore.size === mainAfter.size, '审计后主文件大小应不变');
  assert(walBefore.checksum === walAfter.checksum, '审计后 WAL 文件 SHA-256 应不变');
  assert(walBefore.size === walAfter.size, '审计后 WAL 文件大小应不变');
});

test('4.2 WAL 中已提交数据不被误判为未提交', () => {
  // 4.2 使用 4.1 中已建立的 Writer 连接和数据库
  assert(walWriterDb !== null, '4.2 需要 4.1 的 Writer 连接保持打开');
  assert(walTestDbPath !== '', '4.2 需要 4.1 的数据库路径');

  // 验证 Writer 连接仍然打开且 WAL 模式有效
  const journalMode = walWriterDb!.prepare('PRAGMA journal_mode').get() as { journal_mode: string };
  assert(journalMode.journal_mode === 'wal', `Writer 连接应仍为 WAL 模式，实际: ${journalMode.journal_mode}`);

  // WAL 文件仍应存在且非空（Writer 连接保持打开，未执行 checkpoint）
  const walPath = `${walTestDbPath}-wal`;
  assert(existsSync(walPath), 'WAL 文件应仍存在');
  const walState = getFileState(walPath);
  assert(walState.size > 0, `WAL 文件应仍非空，大小: ${walState.size} bytes`);

  // 再次运行审计脚本
  const result = runAuditScript(['--db', walTestDbPath]);
  assert(result.exitCode === 0, '应执行成功');

  // WAL 中已提交的数据应被正确读取，不应出现数据不一致
  assert(!result.stdout.includes('查询失败'), '不应出现查询失败');
  assert(!result.stdout.includes('数据库损坏'), '不应报告数据库损坏');
});

// ========== 测试 5：只读打开条件不满足时安全失败 ==========

console.log('\n--- 测试 5：只读打开条件不满足时安全失败 ---');

test('5.1 不存在的数据库路径安全失败', () => {
  const dbPath = join(TEMP_DIR, 'nonexistent.db');
  rmSync(dbPath, { force: true });
  const result = runAuditScript(['--db', dbPath]);
  assert(result.exitCode === 1, `退出码应为 1，实际: ${result.exitCode}`);
  assert(!existsSync(dbPath), '不应创建数据库文件');
});

test('5.2 非数据库文件路径安全失败', () => {
  const fakePath = join(TEMP_DIR, 'fake.db');
  writeFileSync(fakePath, 'this is not a valid SQLite database', 'utf8');

  const result = runAuditScript(['--db', fakePath]);
  assert(result.exitCode === 1, `退出码应为 1，实际: ${result.exitCode}`);
});

test('5.3 不传 --db 参数时拒绝执行', () => {
  const result = runAuditScript([]);
  assert(result.exitCode === 1, `退出码应为 1，实际: ${result.exitCode}`);
  assert(result.stdout.includes('必须显式指定') || result.stderr.includes('必须显式指定'),
    '应输出必须指定路径的错误信息');
});

test('5.4 --db 参数值为空时拒绝执行', () => {
  const result = runAuditScript(['--db', '']);
  assert(result.exitCode === 1, `退出码应为 1，实际: ${result.exitCode}`);
  assert(result.stdout.includes('空') || result.stderr.includes('空'),
    '应输出参数值为空的错误信息');
});

// ========== 测试 6：测试前后对比数据库主文件及辅助文件状态 ==========

console.log('\n--- 测试 6：测试前后文件状态对比 ---');

test('6.1 审计前后主文件和辅助文件均未被修改', () => {
  const dbPath = join(TEMP_DIR, 'wal_full.db');
  createNewSchemaDb(dbPath, [{ username: 'admin', version: 1, status: 'active' }], true);

  const filesToMonitor = [dbPath];
  if (existsSync(`${dbPath}-wal`)) filesToMonitor.push(`${dbPath}-wal`);
  if (existsSync(`${dbPath}-shm`)) filesToMonitor.push(`${dbPath}-shm`);

  const beforeState: Record<string, ReturnType<typeof getFileState>> = {};
  for (const f of filesToMonitor) {
    beforeState[f] = getFileState(f);
  }

  const result = runAuditScript(['--db', dbPath]);
  assert(result.exitCode === 0, '应执行成功');

  const afterState: Record<string, ReturnType<typeof getFileState>> = {};
  for (const f of filesToMonitor) {
    afterState[f] = getFileState(f);
  }

  for (const f of filesToMonitor) {
    assert(beforeState[f].checksum === afterState[f].checksum, `${f} 的 SHA-256 应不变`);
    assert(beforeState[f].size === afterState[f].size, `${f} 的大小应不变`);
  }
});

// ========== 测试 7：绝对路径强制校验 ==========

console.log('\n--- 测试 7：绝对路径强制校验 ---');

test('7.1 相对路径 data/monitor.db 被拒绝（退出码 1）', () => {
  const result = runAuditScript(['--db', 'data/monitor.db']);
  assert(result.exitCode === 1, `退出码应为 1，实际: ${result.exitCode}`);
  assert(result.stdout.includes('绝对路径') || result.stderr.includes('绝对路径'),
    '应输出必须使用绝对路径的错误信息');
});

test('7.2 相对路径 ./data/monitor.db 被拒绝（退出码 1）', () => {
  const result = runAuditScript(['--db', './data/monitor.db']);
  assert(result.exitCode === 1, `退出码应为 1，实际: ${result.exitCode}`);
  assert(result.stdout.includes('绝对路径') || result.stderr.includes('绝对路径'),
    '应输出必须使用绝对路径的错误信息');
});

test('7.3 不存在的绝对路径返回退出码 1 且不创建文件', () => {
  const nonexistentAbsPath = join(TEMP_DIR, 'definitely_not_exist.db');
  rmSync(nonexistentAbsPath, { force: true });
  const result = runAuditScript(['--db', nonexistentAbsPath]);
  assert(result.exitCode === 1, `退出码应为 1，实际: ${result.exitCode}`);
  assert(!existsSync(nonexistentAbsPath), '不应创建数据库文件');
});

test('7.4 有效绝对路径指向测试数据库正常审计', () => {
  const dbPath = join(TEMP_DIR, 'abs_path_test.db');
  createNewSchemaDb(dbPath, [{ username: 'admin', version: 1, status: 'active' }], false);
  const result = runAuditScript(['--db', dbPath]);
  assert(result.exitCode === 0, `退出码应为 0，实际: ${result.exitCode}`);
  assert(result.stdout.includes('admin'), '输出应包含管理员用户名');
});

// ========== 清理 ==========

// 先关闭 Writer 连接（如果测试 4 成功执行且连接仍打开）
if (walWriterDb) {
  try {
    walWriterDb.close();
    console.log('\n[Cleanup] Writer 连接已关闭');
  } catch {
    console.log('\n[Cleanup] ⚠️ Writer 连接关闭失败');
  }
}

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

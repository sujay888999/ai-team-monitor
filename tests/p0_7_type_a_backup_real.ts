/**
 * P0-7-PROD-BLOCKER-01：Type A 备份真实 createBackup → verifyBackupIntegrity → restoreBackup 验证
 *
 * 在隔离环境中调用项目真实的 createBackup()、verifyBackupIntegrity()、restoreBackup()。
 * 不使用文件复制代替恢复函数，不使用 mock 代替真实调用。
 *
 * DPAPI 说明：
 *   本测试使用真实 Windows DPAPI（dpapiProtect）加密测试密钥，
 *   但使用的是测试数据（非生产密钥），因此验证的是 DPAPI API 调用链路，
 *   而非生产密钥的 DPAPI 兼容性。
 *
 * 测试流程：
 *   1. 保存当前数据库和密钥库状态
 *   2. 创建旧 Schema SQLite 数据库（无 password_security_version 列）
 *   3. 使用真实 DPAPI 加密测试密钥，创建测试密钥库
 *   4. 调用真实 createBackup() 创建 Type A 备份
 *   5. 调用真实 verifyBackupIntegrity() 验证备份
 *   6. 调用真实 restoreBackup() 执行恢复
 *   7. 验证恢复流程各步骤
 *   8. 隔离故障测试：损坏备份后调用 restoreBackup()，验证回滚
 *   9. 恢复原始数据库和密钥库状态
 */
import { DatabaseSync } from 'node:sqlite';
import { createHash, randomBytes } from 'node:crypto';
import {
  mkdirSync,
  rmSync,
  existsSync,
  copyFileSync,
  readFileSync,
  writeFileSync,
  statSync,
} from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  getDb,
  closeDb,
  dbPath,
  insert,
  queryOne,
} from '../server/src/db/database.js';
import { createBackup, verifyBackupIntegrity, restoreBackup } from '../server/src/services/backup.js';
import { dpapiProtect, entropyFor } from '../server/src/services/dpapi.js';
import { computeFingerprint, keystorePath } from '../server/src/services/keyStore.js';
import { config } from '../server/src/config.js';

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

// ========== 全局路径 ==========

const __dirname = dirname(fileURLToPath(import.meta.url));
const SAVE_DIR = join(__dirname, '..', 'data', 'test-backup-save');
const TEST_DIR = join(__dirname, '..', 'data', 'test-backup-real');

// ========== 保存/恢复原始状态 ==========

let savedDbPath = '';
let savedDbWalPath = '';
let savedDbShmPath = '';
let savedKeystorePath = '';
let originalDbExists = false;
let originalKeystoreExists = false;

function saveOriginalState(): void {
  closeDb();

  savedDbPath = `${dbPath}.save`;
  savedDbWalPath = `${dbPath}-wal.save`;
  savedDbShmPath = `${dbPath}-shm.save`;
  savedKeystorePath = `${keystorePath()}.save`;

  originalDbExists = existsSync(dbPath);
  originalKeystoreExists = existsSync(keystorePath());

  if (originalDbExists) {
    copyFileSync(dbPath, savedDbPath);
  }
  if (existsSync(`${dbPath}-wal`)) {
    copyFileSync(`${dbPath}-wal`, savedDbWalPath);
  }
  if (existsSync(`${dbPath}-shm`)) {
    copyFileSync(`${dbPath}-shm`, savedDbShmPath);
  }
  if (originalKeystoreExists) {
    copyFileSync(keystorePath(), savedKeystorePath);
  }

  console.log(`[Save] 原始数据库已保存: ${originalDbExists ? savedDbPath : '（无原始数据库）'}`);
  console.log(`[Save] 原始密钥库已保存: ${originalKeystoreExists ? savedKeystorePath : '（无原始密钥库）'}`);
}

function restoreOriginalState(): void {
  closeDb();

  // 删除测试期间创建的临时文件
  try { rmSync(dbPath, { force: true }); } catch { /* ignore */ }
  try { rmSync(`${dbPath}-wal`, { force: true }); } catch { /* ignore */ }
  try { rmSync(`${dbPath}-shm`, { force: true }); } catch { /* ignore */ }
  try { rmSync(keystorePath(), { force: true }); } catch { /* ignore */ }
  try { rmSync(`${keystorePath()}.backup`, { force: true }); } catch { /* ignore */ }

  // 恢复原始文件
  if (originalDbExists) {
    copyFileSync(savedDbPath, dbPath);
  }
  if (existsSync(savedDbWalPath)) {
    copyFileSync(savedDbWalPath, `${dbPath}-wal`);
  }
  if (existsSync(savedDbShmPath)) {
    copyFileSync(savedDbShmPath, `${dbPath}-shm`);
  }
  if (originalKeystoreExists) {
    copyFileSync(savedKeystorePath, keystorePath());
  }

  console.log(`[Restore] 原始数据库已恢复: ${originalDbExists ? dbPath : '（无原始数据库）'}`);
  console.log(`[Restore] 原始密钥库已恢复: ${originalKeystoreExists ? keystorePath() : '（无原始密钥库）'}`);
}

// ========== 创建旧 Schema 数据库 ==========

function createOldSchemaDb(): DatabaseSync {
  // 先删除可能存在的旧文件
  try { rmSync(dbPath, { force: true }); } catch { /* ignore */ }
  try { rmSync(`${dbPath}-wal`, { force: true }); } catch { /* ignore */ }
  try { rmSync(`${dbPath}-shm`, { force: true }); } catch { /* ignore */ }

  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec('PRAGMA foreign_keys = ON;');

  // 旧 Schema：admin_users 不含 password_security_version 列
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

  // 插入测试管理员（旧 Schema，无 password_security_version）
  const salt = randomBytes(16).toString('hex');
  const hash = createHash('sha256').update('TestPassword123!').digest('hex');
  db.prepare('INSERT INTO admin_users (username, password_hash, password_salt, role, status) VALUES (?, ?, ?, ?, ?)')
    .run('old_admin', hash, salt, 'admin', 'active');

  db.close();
  return db;
}

// ========== 创建测试密钥库（真实 DPAPI 加密） ==========

function createTestKeystore(museKeys: string[]): void {
  // 删除可能存在的旧密钥库
  try { rmSync(keystorePath(), { force: true }); } catch { /* ignore */ }
  try { rmSync(`${keystorePath()}.backup`, { force: true }); } catch { /* ignore */ }

  const entries: Record<string, { hmacSecret: string; tokenSecret: string }> = {};

  for (const key of museKeys) {
    const hmacSecret = `test_hmac_secret_${key}_${randomBytes(8).toString('hex')}`;
    const tokenSecret = `test_token_secret_${key}_${randomBytes(8).toString('hex')}`;

    // 使用真实 Windows DPAPI 加密
    const hmacEncrypted = dpapiProtect(Buffer.from(hmacSecret, 'utf8'), entropyFor(key, 'hmac'));
    const tokenEncrypted = dpapiProtect(Buffer.from(tokenSecret, 'utf8'), entropyFor(key, 'token'));

    entries[key] = { hmacSecret: hmacEncrypted, tokenSecret: tokenEncrypted };
  }

  const keystore = { version: 2, entries };
  const content = JSON.stringify(keystore, null, 2);

  mkdirSync(dirname(keystorePath()), { recursive: true });
  writeFileSync(keystorePath(), content, 'utf8');

  console.log(`[KeyStore] 测试密钥库已创建: ${keystorePath()}`);
  console.log(`[KeyStore] 包含 ${museKeys.length} 个身份，使用真实 Windows DPAPI 加密`);
}

// ========== 插入 Muse 身份到旧 Schema 数据库 ==========

function insertMuseIdentities(db: DatabaseSync, museKeys: string[]): void {
  // 先删除已有记录
  db.prepare('DELETE FROM muse_identities').run();

  for (const key of museKeys) {
    const hmacSecret = `test_hmac_secret_${key}_${randomBytes(8).toString('hex')}`;
    const fingerprint = computeFingerprint(hmacSecret);

    db.prepare('INSERT INTO muse_identities (identity_key, hmac_secret_fingerprint, status) VALUES (?, ?, ?)')
      .run(key, fingerprint, 'active');
  }
}

// ========== 主测试 ==========

console.log('\n=== P0-7 Type A 备份真实 createBackup → verifyBackupIntegrity → restoreBackup 验证 ===\n');

// 创建测试目录
rmSync(TEST_DIR, { recursive: true, force: true });
mkdirSync(TEST_DIR, { recursive: true });

// 保存原始状态
saveOriginalState();

const museKeys = ['muse_alpha', 'muse_beta'];
let typeABackupFile = '';
let typeAKeystoreFile = '';

try {
  // ========== 步骤 1：创建旧 Schema 数据库 ==========
  console.log('\n--- 步骤 1：创建旧 Schema 数据库（无 password_security_version） ---');

  createOldSchemaDb();
  const oldDb = new DatabaseSync(dbPath, { readOnly: true });
  const cols = oldDb.prepare('PRAGMA table_info(admin_users)').all() as Array<{ name: string }>;
  oldDb.close();

  test('1.1 旧 Schema 数据库不含 password_security_version 列', () => {
    const colNames = cols.map(c => c.name);
    assert(!colNames.includes('password_security_version'), `不应包含 password_security_version（实际列: ${colNames.join(', ')})`);
  });

  // ========== 步骤 2：创建测试密钥库 ==========
  console.log('\n--- 步骤 2：创建测试密钥库（真实 Windows DPAPI 加密） ---');

  createTestKeystore(museKeys);

  test('2.1 密钥库文件存在', () => {
    assert(existsSync(keystorePath()), `密钥库文件不存在: ${keystorePath()}`);
  });

  test('2.2 密钥库 JSON 结构合法（version=2）', () => {
    const raw = readFileSync(keystorePath(), 'utf8');
    const parsed = JSON.parse(raw);
    assert(parsed.version === 2, `密钥库版本应为 2，实际: ${parsed.version}`);
    assert(typeof parsed.entries === 'object', 'entries 应为对象');
  });

  // ========== 步骤 3：插入 Muse 身份到数据库 ==========
  console.log('\n--- 步骤 3：插入 Muse 身份到数据库 ---');

  const db = getDb();
  insertMuseIdentities(db, museKeys);

  test('3.1 数据库包含 2 个 Muse 身份', () => {
    const row = queryOne<{ count: number }>('SELECT COUNT(*) as count FROM muse_identities')!;
    assert(row.count === 2, `Muse 身份数量应为 2，实际: ${row.count}`);
  });

  // ========== 步骤 4：调用真实 createBackup() ==========
  console.log('\n--- 步骤 4：调用真实 createBackup() 创建 Type A 备份 ---');

  const backupResult = createBackup();

  test('4.1 createBackup() 返回成功', () => {
    assert(backupResult.success, `createBackup 失败: ${backupResult.error}`);
    assert(!!backupResult.file, '备份文件路径应存在');
  });

  typeABackupFile = backupResult.file!;
  typeAKeystoreFile = join(dirname(typeABackupFile), `${typeABackupFile.replace(/\.db$/, '')}.keystore.json`);

  test('4.2 备份记录中包含 keystore_file', () => {
    const record = queryOne<{ keystore_file: string }>(
      'SELECT keystore_file FROM backup_records WHERE backup_file = ?',
      [typeABackupFile],
    )!;
    assert(!!record.keystore_file, '备份记录中应包含 keystore_file');
    typeAKeystoreFile = record.keystore_file;
  });

  // ========== 步骤 5：验证备份文件存在 ==========
  console.log('\n--- 步骤 5：验证备份文件存在 ---');

  test('5.1 数据库备份文件存在', () => {
    assert(existsSync(typeABackupFile), `数据库备份文件不存在: ${typeABackupFile}`);
  });

  test('5.2 密钥库备份文件存在', () => {
    assert(existsSync(typeAKeystoreFile), `密钥库备份文件不存在: ${typeAKeystoreFile}`);
  });

  test('5.3 数据库备份文件非空', () => {
    const size = statSync(typeABackupFile).size;
    assert(size > 0, `数据库备份文件为空（大小: ${size}）`);
  });

  // ========== 步骤 6：调用真实 verifyBackupIntegrity() ==========
  console.log('\n--- 步骤 6：调用真实 verifyBackupIntegrity() 验证备份 ---');

  const integrity = verifyBackupIntegrity(typeABackupFile);

  test('6.1 verifyBackupIntegrity() 返回有效', () => {
    assert(integrity.valid, `完整性验证失败: ${integrity.error}`);
  });

  test('6.2 数据库校验和有效', () => {
    assert(integrity.dbChecksumValid, '数据库校验和应有效');
  });

  test('6.3 密钥库校验和有效', () => {
    assert(integrity.keystoreChecksumValid, '密钥库校验和应有效');
  });

  test('6.4 备份不是 legacy（包含密钥库）', () => {
    assert(!integrity.isLegacy, '备份不应为 legacy（应包含密钥库文件）');
    assert(integrity.hasKeystore, '备份应包含密钥库');
  });

  // ========== 步骤 7：验证备份数据库不含 password_security_version ==========
  console.log('\n--- 步骤 7：验证备份数据库 Schema ---');

  test('7.1 备份数据库不含 password_security_version 列', () => {
    const bdb = new DatabaseSync(typeABackupFile, { readOnly: true });
    const cols = bdb.prepare('PRAGMA table_info(admin_users)').all() as Array<{ name: string }>;
    bdb.close();
    const colNames = cols.map(c => c.name);
    assert(!colNames.includes('password_security_version'), `备份数据库不应包含 password_security_version 列`);
  });

  // ========== 步骤 8：调用真实 restoreBackup() ==========
  console.log('\n--- 步骤 8：调用真实 restoreBackup() 执行恢复 ---');

  // 在恢复前记录当前 DB 状态
  const dbBeforeRestore = new DatabaseSync(dbPath, { readOnly: true });
  const adminCountBefore = dbBeforeRestore.prepare('SELECT COUNT(*) as count FROM admin_users').get() as { count: number };
  const museCountBefore = dbBeforeRestore.prepare('SELECT COUNT(*) as count FROM muse_identities').get() as { count: number };
  dbBeforeRestore.close();

  const restoreResult = restoreBackup(typeABackupFile);

  test('8.1 restoreBackup() 返回成功', () => {
    assert(restoreResult.success, `restoreBackup 失败: ${restoreResult.error}`);
  });

  // ========== 步骤 9：验证恢复后数据库 ==========
  console.log('\n--- 步骤 9：验证恢复后数据库完整性和一致性 ---');

  test('9.1 恢复后数据库 PRAGMA integrity_check 通过', () => {
    const db = new DatabaseSync(dbPath, { readOnly: true });
    const result = db.prepare('PRAGMA integrity_check').all() as Array<{ integrity_check: string }>;
    db.close();
    assert(result[0]?.integrity_check === 'ok', `完整性检查失败: ${result[0]?.integrity_check}`);
  });

  test('9.2 恢复后数据库不含 password_security_version 列', () => {
    const db = new DatabaseSync(dbPath, { readOnly: true });
    const cols = db.prepare('PRAGMA table_info(admin_users)').all() as Array<{ name: string }>;
    db.close();
    assert(!cols.map(c => c.name).includes('password_security_version'), '恢复后不应包含 password_security_version 列');
  });

  test('9.3 恢复后管理员数据一致', () => {
    const db = new DatabaseSync(dbPath, { readOnly: true });
    const count = db.prepare('SELECT COUNT(*) as count FROM admin_users').get() as { count: number };
    db.close();
    assert(count.count === adminCountBefore.count, `管理员数量应一致（${adminCountBefore.count}）`);
  });

  test('9.4 恢复后 Muse 身份数据一致', () => {
    const db = new DatabaseSync(dbPath, { readOnly: true });
    const count = db.prepare('SELECT COUNT(*) as count FROM muse_identities').get() as { count: number };
    db.close();
    assert(count.count === museCountBefore.count, `Muse 身份数量应一致（${museCountBefore.count}）`);
  });

  test('9.5 恢复后数据库与密钥库身份数量一致', () => {
    const db = new DatabaseSync(dbPath, { readOnly: true });
    const dbCount = db.prepare('SELECT COUNT(*) as count FROM muse_identities').get() as { count: number };
    db.close();

    const ksRaw = readFileSync(typeAKeystoreFile, 'utf8');
    const ksParsed = JSON.parse(ksRaw);
    const ksCount = Object.keys(ksParsed.entries).length;

    assert(dbCount.count === ksCount, `数据库身份数量 (${dbCount.count}) 与密钥库条目数量 (${ksCount}) 不一致`);
  });

  // ========== 步骤 10：恢复失败回滚测试 ==========
  console.log('\n--- 步骤 10：隔离故障测试 — 损坏备份后恢复，验证回滚 ---');

  // 创建第二个有效备份
  const backupResult2 = createBackup();
  test('10.1 创建第二个有效备份', () => {
    assert(backupResult2.success, `第二个备份创建失败: ${backupResult2.error}`);
  });

  const backup2File = backupResult2.file!;

  // 记录当前 DB 状态（恢复前的基准）
  const dbBeforeFault = new DatabaseSync(dbPath, { readOnly: true });
  const faultAdminCount = dbBeforeFault.prepare('SELECT COUNT(*) as count FROM admin_users').get() as { count: number };
  const faultMuseCount = dbBeforeFault.prepare('SELECT COUNT(*) as count FROM muse_identities').get() as { count: number };
  const faultAdminHash = dbBeforeFault.prepare('SELECT password_hash FROM admin_users LIMIT 1').get() as { password_hash: string };
  dbBeforeFault.close();

  // 损坏备份文件（修改第一个字节）
  const corruptedFile = `${backup2File}.corrupted`;
  copyFileSync(backup2File, corruptedFile);
  const fd = readFileSync(corruptedFile);
  const buf = Buffer.from(fd);
  buf[0] = (buf[0] + 1) % 256; // 修改第一个字节
  writeFileSync(corruptedFile, buf);

  test('10.2 损坏备份文件后，verifyBackupIntegrity() 应返回无效', () => {
    const integrity = verifyBackupIntegrity(corruptedFile);
    assert(!integrity.valid, '损坏的备份应验证失败');
    assert(integrity.error, '应返回错误信息');
  });

  test('10.3 使用损坏备份调用 restoreBackup() 应返回失败', () => {
    const result = restoreBackup(corruptedFile);
    assert(!result.success, '损坏备份的恢复应失败');
    assert(result.error, '应返回错误信息');
  });

  test('10.4 恢复失败后原数据库未被破坏（管理员数据一致）', () => {
    const db = new DatabaseSync(dbPath, { readOnly: true });
    const count = db.prepare('SELECT COUNT(*) as count FROM admin_users').get() as { count: number };
    const adminHash = db.prepare('SELECT password_hash FROM admin_users LIMIT 1').get() as { password_hash: string };
    db.close();
    assert(count.count === faultAdminCount.count, `管理员数量应不变（${faultAdminCount.count}）`);
    assert(adminHash.password_hash === faultAdminHash.password_hash, '管理员密码哈希应不变');
  });

  test('10.5 恢复失败后原数据库 Muse 身份数据一致', () => {
    const db = new DatabaseSync(dbPath, { readOnly: true });
    const count = db.prepare('SELECT COUNT(*) as count FROM muse_identities').get() as { count: number };
    db.close();
    assert(count.count === faultMuseCount.count, `Muse 身份数量应不变（${faultMuseCount.count}）`);
  });

  test('10.6 恢复失败后原数据库完整性检查通过', () => {
    const db = new DatabaseSync(dbPath, { readOnly: true });
    const result = db.prepare('PRAGMA integrity_check').all() as Array<{ integrity_check: string }>;
    db.close();
    assert(result[0]?.integrity_check === 'ok', `恢复失败后数据库完整性检查应通过: ${result[0]?.integrity_check}`);
  });

  // 清理损坏文件
  try { rmSync(corruptedFile, { force: true }); } catch { /* ignore */ }

  // ========== 步骤 11：删除密钥库后恢复测试 ==========
  console.log('\n--- 步骤 11：隔离故障测试 — 删除密钥库备份后恢复，验证安全失败 ---');

  // 创建第三个有效备份
  const backupResult3 = createBackup();
  const backup3File = backupResult3.file!;

  // 获取密钥库备份文件路径
  const record3 = queryOne<{ keystore_file: string }>(
    'SELECT keystore_file FROM backup_records WHERE backup_file = ?',
    [backup3File],
  )!;
  const backup3KsFile = record3.keystore_file;

  // 删除密钥库备份文件
  rmSync(backup3KsFile, { force: true });

  test('11.1 删除密钥库备份后，verifyBackupIntegrity() 应返回无效', () => {
    const integrity = verifyBackupIntegrity(backup3File);
    assert(!integrity.valid, '缺少密钥库的备份应验证失败');
  });

  test('11.2 删除密钥库备份后，restoreBackup() 应安全失败', () => {
    const result = restoreBackup(backup3File);
    assert(!result.success, '缺少密钥库的恢复应安全失败');
    assert(result.error, '应返回错误信息');
  });

  test('11.3 恢复失败后原数据库完整性仍通过', () => {
    const db = new DatabaseSync(dbPath, { readOnly: true });
    const result = db.prepare('PRAGMA integrity_check').all() as Array<{ integrity_check: string }>;
    db.close();
    assert(result[0]?.integrity_check === 'ok', '恢复失败后数据库完整性应仍通过');
  });
} catch (err) {
  console.error(`\n[错误] 测试过程中发生异常: ${err instanceof Error ? err.message : String(err)}`);
  console.error(`  堆栈: ${err instanceof Error ? err.stack : ''}`);
  failCount++;
} finally {
  // ========== 恢复原始状态 ==========
  console.log('\n--- 恢复原始数据库和密钥库状态 ---');
  restoreOriginalState();

  // 清理测试目录
  rmSync(TEST_DIR, { recursive: true, force: true });
  rmSync(SAVE_DIR, { recursive: true, force: true });
}

// ========== 总结 ==========

console.log('\n========================================');
console.log(`  测试结果：${passCount} 通过，${failCount} 失败，${passCount + failCount} 总计`);
console.log('========================================');

if (failCount > 0) {
  process.exit(1);
}

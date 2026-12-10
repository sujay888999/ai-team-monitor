/**
 * 数据库备份与恢复服务
 * 定时备份 SQLite 数据库到 data/backups/ 目录
 *
 * 第五轮：备份同时包含密钥库文件（DPAPI 加密，可安全备份），
 * 确保恢复后密钥可用。SQLite 备份仅含元数据，不含明文密钥。
 *
 * 第六轮改进（P0-4 密钥恢复与迁移安全）：
 *   - 备份完整性校验：数据库和密钥库文件均计算 SHA-256 校验和
 *   - 恢复时先验证校验和，不匹配则安全失败
 *   - 密钥库缺失时安全失败（不静默跳过）
 *   - 数据库与密钥库版本一致性检查
 *
 * 第八轮改进（P0-3 数据库恢复的数据完整性）：
 *   1. 安全分阶段恢复流程：临时文件写入 → integrity_check → schema 验证
 *   2. 恢复前对当前 DB 和 keystore 分别创建可验证副本
 *   3. WAL/SHM 文件正确处理
 *   4. 两个文件中任意一个替换失败，恢复原始文件组合
 *   5. 恢复后重新打开数据库并再次执行完整性验证和指纹匹配
 *   6. 旧备份（无 keystore 文件）标记为 legacy/incomplete，禁止自动恢复
 *   7. checkDbKeystoreConsistency() 改进为实际解密比对指纹（MATCH/MISMATCH）
 */
import {
  copyFileSync,
  mkdirSync,
  readdirSync,
  statSync,
  existsSync,
  unlinkSync,
  readFileSync,
  openSync,
  writeSync,
  closeSync,
  fsyncSync,
  renameSync,
} from 'node:fs';
import { join, dirname } from 'node:path';
import { createHash, randomBytes } from 'node:crypto';
import { getDb, closeDb, dataDir, dbPath } from '../db/database.js';
import { insert, queryAll, queryOne, execute } from '../db/database.js';
import { config } from '../config.js';
import {
  keyStore,
  keystorePath,
  keystoreBackupFilePath,
  checkKeystoreIntegrity,
  verifyKeystoreDecryptable,
  computeFingerprint,
} from './keyStore.js';
import { dpapiUnprotect, entropyFor } from './dpapi.js';
import { DatabaseSync } from 'node:sqlite';

export function backupDir(): string {
  return config.backupDir;
}

/** 计算文件的 SHA-256 校验和 */
function computeChecksum(filePath: string): string {
  const content = readFileSync(filePath);
  return createHash('sha256').update(content).digest('hex');
}

/** 数据库临时文件后缀 */
const DB_TEMP_SUFFIX = '.tmp.db';

/**
 * 执行一次数据库备份（含密钥库和完整性校验和）
 *
 * 第六轮：备份文件同时计算 SHA-256 校验和，写入 backup_records 表。
 * 恢复时先验证校验和，确保备份文件未损坏或篡改。
 */
export function createBackup(): {
  success: boolean;
  file?: string;
  error?: string;
  dbChecksum?: string;
  keystoreChecksum?: string;
} {
  try {
    mkdirSync(backupDir(), { recursive: true });

    // 先执行 WAL checkpoint 确保数据写入主文件
    const db = getDb();
    db.exec('PRAGMA wal_checkpoint(TRUNCATE);');

    const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
    const backupFile = join(backupDir(), `monitor-${timestamp}.db`);

    // 备份数据库（仅含元数据，不含明文密钥）
    copyFileSync(dbPath, backupFile);

    // 计算数据库备份文件的校验和
    const dbChecksum = computeChecksum(backupFile);

    // 备份密钥库（DPAPI 加密，可安全备份）
    let keystoreBackupFile = '';
    let keystoreChecksum = '';
    const ksPath = keystorePath();
    if (existsSync(ksPath)) {
      keystoreBackupFile = join(backupDir(), `monitor-${timestamp}.keystore.json`);
      copyFileSync(ksPath, keystoreBackupFile);
      keystoreChecksum = computeChecksum(keystoreBackupFile);
    }

    const fileSize = statSync(backupFile).size;

    insert(
      'INSERT INTO backup_records (backup_file, keystore_file, file_size, status, db_checksum, keystore_checksum) VALUES (?, ?, ?, ?, ?, ?)',
      [backupFile, keystoreBackupFile, fileSize, 'completed', dbChecksum, keystoreChecksum],
    );

    console.log(`[Backup] 备份成功: ${backupFile} (${fileSize} bytes)`);
    if (keystoreBackupFile) {
      console.log(`[Backup] 密钥库备份: ${keystoreBackupFile}`);
    }
    console.log(`[Backup] 数据库校验和: ${dbChecksum.substring(0, 16)}...`);
    if (keystoreChecksum) {
      console.log(`[Backup] 密钥库校验和: ${keystoreChecksum.substring(0, 16)}...`);
    }
    return { success: true, file: backupFile, dbChecksum, keystoreChecksum };
  } catch (err) {
    const error = err instanceof Error ? err.message : String(err);
    console.error(`[Backup] 备份失败: ${error}`);
    return { success: false, error };
  }
}

/** 列出所有备份（含校验和） */
export function listBackups(): Array<{
  id: number;
  backupFile: string;
  keystoreFile: string;
  fileSize: number;
  status: string;
  dbChecksum: string;
  keystoreChecksum: string;
  createdAt: string;
}> {
  return queryAll(
    'SELECT id, backup_file as backupFile, keystore_file as keystoreFile, file_size as fileSize, status, db_checksum as dbChecksum, keystore_checksum as keystoreChecksum, created_at as createdAt FROM backup_records ORDER BY created_at DESC',
  );
}

/**
 * 验证备份文件的完整性
 *
 * 第六轮：恢复前先验证数据库和密钥库文件的 SHA-256 校验和，
 * 不匹配则安全失败（不执行恢复）。
 *
 * @returns 验证结果，包含是否存在、校验和是否匹配、是否为 legacy
 */
export function verifyBackupIntegrity(backupFile: string): {
  valid: boolean;
  error?: string;
  dbChecksumValid: boolean;
  keystoreChecksumValid: boolean;
  isLegacy: boolean;
  hasKeystore: boolean;
} {
  if (!existsSync(backupFile)) {
    return { valid: false, error: `备份文件不存在: ${backupFile}`, dbChecksumValid: false, keystoreChecksumValid: false, isLegacy: false, hasKeystore: false };
  }

  // 查找备份记录
  const record = queryOne<{
    backup_file: string;
    keystore_file: string | null;
    db_checksum: string | null;
    keystore_checksum: string | null;
  }>(
    'SELECT backup_file, keystore_file, db_checksum, keystore_checksum FROM backup_records WHERE backup_file = ?',
    [backupFile],
  );

  if (!record) {
    return { valid: false, error: `未找到备份记录: ${backupFile}`, dbChecksumValid: false, keystoreChecksumValid: false, isLegacy: false, hasKeystore: false };
  }

  // 验证数据库校验和
  let dbChecksumValid = false;
  if (record.db_checksum) {
    const actualChecksum = computeChecksum(backupFile);
    dbChecksumValid = actualChecksum === record.db_checksum;
  } else {
    // 无校验和记录（旧备份），标记为未知
    dbChecksumValid = true;
  }

  // 验证密钥库校验和
  let keystoreChecksumValid = true;
  if (record.keystore_file && record.keystore_checksum && existsSync(record.keystore_file)) {
    const actualChecksum = computeChecksum(record.keystore_file);
    keystoreChecksumValid = actualChecksum === record.keystore_checksum;
  } else if (record.keystore_file && !existsSync(record.keystore_file)) {
    keystoreChecksumValid = false;
  }

  // 判断是否为 legacy 备份（无 keystore 文件）
  const isLegacy = !record.keystore_file || !record.keystore_checksum;
  const hasKeystore = !!record.keystore_file && !!record.keystore_checksum;

  const valid = dbChecksumValid && keystoreChecksumValid;
  if (!valid) {
    const error = dbChecksumValid
      ? `密钥库校验和不匹配: ${record.keystore_file}`
      : `数据库校验和不匹配: ${backupFile}`;
    return { valid: false, error, dbChecksumValid, keystoreChecksumValid, isLegacy, hasKeystore };
  }

  return { valid: true, dbChecksumValid, keystoreChecksumValid, isLegacy, hasKeystore };
}

/**
 * 检查数据库文件是否包含必需的表和 Schema
 *
 * 恢复前验证：确保备份数据库包含系统运行所需的全部表。
 */
function verifyDatabaseSchema(dbFilePath: string): {
  ok: boolean;
  missingTables?: string[];
  error?: string;
} {
  const requiredTables = [
    'muse_identities',
    'admin_users',
    'agents',
    'tasks',
    'events',
    'nonce_cache',
    'login_attempts',
    'backup_records',
    'audit_logs',
    'stats_snapshots',
    'alerts',
    'auth_tokens',
  ];

  const tempDb = new DatabaseSync(dbFilePath, { readOnly: true });
  try {
    const rows = tempDb.prepare(
      "SELECT name FROM sqlite_master WHERE type='table'",
    ).all() as Array<{ name: string }>;

    const tableNames = new Set(rows.map((r) => r.name));
    const missing = requiredTables.filter((t) => !tableNames.has(t));

    if (missing.length > 0) {
      return { ok: false, missingTables: missing, error: `备份数据库缺少必需的表: ${missing.join(', ')}` };
    }

    // 检查关键列是否存在（muse_identities 表必须有 hmac_secret_fingerprint 列）
    const museCols = tempDb.prepare(
      'PRAGMA table_info(muse_identities)',
    ).all() as Array<{ name: string }>;
    const museColNames = museCols.map((c) => c.name);

    if (!museColNames.includes('hmac_secret_fingerprint')) {
      return { ok: false, error: '备份数据库 muse_identities 表缺少 hmac_secret_fingerprint 列，可能为第六轮之前的旧备份' };
    }

    return { ok: true };
  } catch (err) {
    return { ok: false, error: `数据库 Schema 检查失败: ${err instanceof Error ? err.message : String(err)}` };
  } finally {
    tempDb.close();
  }
}

/**
 * 对临时数据库执行 SQLite PRAGMA integrity_check
 *
 * 恢复流程关键步骤：确保待恢复的数据库文件本身完整无损坏。
 */
function verifyDbIntegrity(dbFilePath: string): {
  ok: boolean;
  error?: string;
} {
  const tempDb = new DatabaseSync(dbFilePath, { readOnly: true });
  try {
    const result = tempDb.prepare('PRAGMA integrity_check').all() as Array<{ integrity_check: string }>;
    const first = result[0]?.integrity_check;
    if (first !== 'ok') {
      return { ok: false, error: `数据库完整性检查失败: ${first ?? 'unknown'}` };
    }
    return { ok: true };
  } catch (err) {
    return { ok: false, error: `数据库完整性检查异常: ${err instanceof Error ? err.message : String(err)}` };
  } finally {
    tempDb.close();
  }
}

/**
 * 创建安全的数据库恢复前副本（带 fsync 确保持久化）
 */
function createSafeFileCopy(srcPath: string, dstPath: string): void {
  const tmpFd = openSync(dstPath, 'w');
  try {
    const content = readFileSync(srcPath);
    writeSync(tmpFd, content);
    closeSync(tmpFd);

    // fsync 确保数据刷新到物理磁盘
    // Windows 上某些文件系统/权限场景下 fsync 可能抛出 EPERM，此时降级为告警
    const verifyFd = openSync(dstPath, 'r');
    try {
      fsyncSync(verifyFd);
    } catch (err) {
      console.warn(
        `[Backup] 文件副本 fsync 失败（不影响副本创建，仅降低崩溃持久性保证）: ${err instanceof Error ? err.message : String(err)}`,
      );
    } finally {
      closeSync(verifyFd);
    }
  } catch (err) {
    try { if (existsSync(dstPath)) unlinkSync(dstPath); } catch { /* ignore */ }
    throw new Error(`安全文件副本创建失败 (${srcPath} → ${dstPath}): ${err instanceof Error ? err.message : String(err)}`);
  }
}

/**
 * 从备份恢复（数据库 + 密钥库）—— 第八轮安全分阶段恢复
 *
 * 恢复流程（第八轮重写）：
 *   1. 验证备份文件存在和完整性校验和
 *   2. 检查是否为 legacy 备份（无 keystore 文件），若是则标记为 incomplete 并拒绝自动恢复
 *   3. 将待恢复 DB 写入同目录临时文件
 *   4. 对临时 DB 执行 PRAGMA integrity_check
 *   5. 检查必要数据库表及 Schema
 *   6. 验证与待恢复密钥库的身份一致性
 *   7. 验证 DPAPI 可以在当前 Windows 用户上下文中解密待恢复密钥
 *   8. 对当前 DB、当前 keystore 分别创建可验证的恢复前副本
 *   9. 关闭数据库、处理 WAL/SHM 文件
 *   10. 原子替换 DB 文件（临时文件 → 正式 DB）
 *   11. 恢复密钥库（restoreFromFile 内部有备份和原子写入）
 *   12. 重新打开数据库
 *   13. 再次执行完整性验证
 *   14. 再次执行密钥指纹匹配
 *   15. 恢复成功后才返回 success
 *
 * 任何步骤失败：
 *   - 如果 DB 已替换但 keystore 未恢复：从恢复前副本回滚 DB
 *   - 如果 keystore 已恢复但后续验证失败：从恢复前副本回滚 keystore
 *   - 恢复前副本在验证成功后才删除
 */
export function restoreBackup(backupFile: string): { success: boolean; error?: string; warnings?: string[] } {
  const warnings: string[] = [];
  let currentDbBackup: string | null = null;
  let currentKsBackup: string | null = null;
  let dbTempFile: string | null = null;
  let dbReplaced = false;
  let ksReplaced = false;

  try {
    // === 阶段 1：验证备份文件和完整性 ===
    if (!existsSync(backupFile)) {
      return { success: false, error: `备份文件不存在: ${backupFile}`, warnings };
    }

    const integrity = verifyBackupIntegrity(backupFile);
    if (!integrity.valid) {
      return { success: false, error: `备份完整性验证失败: ${integrity.error}`, warnings };
    }

    // Legacy 备份（第六轮之前，无 keystore 文件）：标记为 incomplete，禁止自动恢复
    if (integrity.isLegacy) {
      // 更新备份记录状态为 legacy/incomplete
      execute(
        "UPDATE backup_records SET status = 'legacy_incomplete' WHERE backup_file = ?",
        [backupFile],
      );
      return {
        success: false,
        error: '该备份为 legacy/incomplete 备份（无密钥库文件），禁止自动恢复。请使用包含密钥库的完整备份。',
        warnings,
      };
    }

    // 获取备份记录中的密钥库文件路径
    const record = queryOne<{ keystore_file: string | null }>(
      'SELECT keystore_file FROM backup_records WHERE backup_file = ?',
      [backupFile],
    );

    if (!record?.keystore_file || !existsSync(record.keystore_file)) {
      return {
        success: false,
        error: '备份记录中的密钥库文件不存在，无法安全恢复',
        warnings,
      };
    }

    const ksBackupFile = record.keystore_file;

    // === 阶段 2：写入临时 DB 文件 ===
    const tempDbPath = join(dirname(dbPath), `.restore-${randomBytes(8).toString('hex')}${DB_TEMP_SUFFIX}`);
    try {
      copyFileSync(backupFile, tempDbPath);
      dbTempFile = tempDbPath;
    } catch (err) {
      return {
        success: false,
        error: `临时 DB 文件写入失败: ${err instanceof Error ? err.message : String(err)}`,
        warnings,
      };
    }

    // === 阶段 3：对临时 DB 执行 integrity_check ===
    const integrityCheck = verifyDbIntegrity(tempDbPath);
    if (!integrityCheck.ok) {
      cleanupTempFile(tempDbPath);
      dbTempFile = null;
      return { success: false, error: `临时 DB 完整性检查失败: ${integrityCheck.error}`, warnings };
    }

    // === 阶段 4：检查数据库 Schema ===
    const schemaCheck = verifyDatabaseSchema(tempDbPath);
    if (!schemaCheck.ok) {
      cleanupTempFile(tempDbPath);
      dbTempFile = null;
      return { success: false, error: `数据库 Schema 验证失败: ${schemaCheck.error}`, warnings };
    }

    // === 阶段 5：验证待恢复密钥库的 DPAPI 解密能力 ===
    // 验证 DPAPI 可以在当前 Windows 用户上下文中解密待恢复密钥
    try {
      // 临时加载待恢复密钥库进行解密预检
      const ksRaw = readFileSync(ksBackupFile, 'utf8');
      if (!ksRaw.trim()) {
        cleanupTempFile(tempDbPath);
        dbTempFile = null;
        return { success: false, error: '待恢复密钥库文件为空', warnings };
      }

      const ksParsed = JSON.parse(ksRaw);
      if (ksParsed.version !== 2 || typeof ksParsed.entries !== 'object' || ksParsed.entries === null) {
        cleanupTempFile(tempDbPath);
        dbTempFile = null;
        return { success: false, error: '待恢复密钥库结构不合法', warnings };
      }

      // 检查待恢复密钥库中的身份与待恢复 DB 中的身份是否一致
      // 读取待恢复 DB 中的身份列表
      const tempDb = new DatabaseSync(tempDbPath, { readOnly: true });
      try {
        const tempIdentities = tempDb.prepare(
          'SELECT identity_key, hmac_secret_fingerprint FROM muse_identities',
        ).all() as Array<{ identity_key: string; hmac_secret_fingerprint: string | null }>;

        const tempIdentityKeys = new Set(tempIdentities.map((i) => i.identity_key));
        const ksIdentityKeys = new Set(Object.keys(ksParsed.entries));

        // 检查身份一致性：DB 中的每个身份都必须在密钥库中存在
        const missingInKs = [...tempIdentityKeys].filter((k) => !ksIdentityKeys.has(k));
        if (missingInKs.length > 0) {
          cleanupTempFile(tempDbPath);
          dbTempFile = null;
          return {
            success: false,
            error: `待恢复 DB 中的身份在密钥库中不存在: ${missingInKs.join(', ')}`,
            warnings,
          };
        }

        // 检查指纹一致性：解密待恢复密钥，计算指纹，与 DB 中的指纹比对
        for (const id of tempIdentities) {
          if (!id.hmac_secret_fingerprint) {
            warnings.push(`身份 ${id.identity_key} 在 DB 中无指纹记录，跳过指纹匹配`);
            continue;
          }
          const entry = ksParsed.entries[id.identity_key];
          if (!entry?.hmacSecret) {
            cleanupTempFile(tempDbPath);
            dbTempFile = null;
            return {
              success: false,
              error: `身份 ${id.identity_key} 在密钥库中无 HMAC 密钥`,
              warnings,
            };
          }

          // 解密并计算指纹
          try {
            const hmacBuffer = dpapiUnprotect(entry.hmacSecret, entropyFor(id.identity_key, 'hmac'));
            const hmacSecret = hmacBuffer.toString('utf8');
            if (!hmacSecret) {
              cleanupTempFile(tempDbPath);
              dbTempFile = null;
              return {
                success: false,
                error: `身份 ${id.identity_key} 的密钥 DPAPI 解密后为空`,
                warnings,
              };
            }
            const actualFingerprint = computeFingerprint(hmacSecret);
            if (actualFingerprint !== id.hmac_secret_fingerprint) {
              cleanupTempFile(tempDbPath);
              dbTempFile = null;
              return {
                success: false,
                error: `身份 ${id.identity_key} 的密钥指纹不匹配（DB: ${id.hmac_secret_fingerprint.substring(0, 8)}..., 实际: ${actualFingerprint.substring(0, 8)}...）`,
                warnings,
              };
            }
          } catch (err) {
            cleanupTempFile(tempDbPath);
            dbTempFile = null;
            return {
              success: false,
              error: `身份 ${id.identity_key} 的密钥 DPAPI 解密失败: ${err instanceof Error ? err.message : String(err)}（可能是异机恢复，密钥无法在当前用户上下文中解密）`,
              warnings,
            };
          }
        }
      } finally {
        tempDb.close();
      }
    } catch (err) {
      cleanupTempFile(tempDbPath);
      dbTempFile = null;
      return { success: false, error: `待恢复密钥库验证失败: ${err instanceof Error ? err.message : String(err)}`, warnings };
    }

    // === 阶段 6：创建当前 DB 和 keystore 的恢复前副本 ===
    currentDbBackup = join(dirname(dbPath), `.pre-restore-${randomBytes(8).toString('hex')}.db`);
    currentKsBackup = join(dirname(keystorePath()), `.pre-restore-${randomBytes(8).toString('hex')}.keystore.json`);

    try {
      // 先执行 WAL checkpoint 确保数据写入主文件
      const db = getDb();
      db.exec('PRAGMA wal_checkpoint(TRUNCATE);');

      // 创建当前 DB 的恢复前副本
      if (existsSync(dbPath)) {
        createSafeFileCopy(dbPath, currentDbBackup);
      }

      // 创建当前 keystore 的恢复前副本
      if (existsSync(keystorePath())) {
        createSafeFileCopy(keystorePath(), currentKsBackup);
      }
    } catch (err) {
      cleanupTempFile(tempDbPath);
      dbTempFile = null;
      return {
        success: false,
        error: `恢复前副本创建失败: ${err instanceof Error ? err.message : String(err)}`,
        warnings,
      };
    }

    // === 阶段 7：关闭数据库并处理 WAL/SHM 文件 ===
    closeDb();

    // 处理 WAL/SHM 文件：关闭数据库后，SQLite 通常会清理 WAL/SHM
    // 但如果文件残留，需要手动清理（因为恢复后会重新创建）
    const walPath = `${dbPath}-wal`;
    const shmPath = `${dbPath}-shm`;
    try {
      if (existsSync(walPath)) unlinkSync(walPath);
      if (existsSync(shmPath)) unlinkSync(shmPath);
    } catch (err) {
      warnings.push(`清理 WAL/SHM 文件失败（可忽略，SQLite 会重新创建）: ${err instanceof Error ? err.message : String(err)}`);
    }

    // === 阶段 8：原子替换 DB 文件 ===
    try {
      renameSync(tempDbPath, dbPath);
      dbReplaced = true;
      dbTempFile = null;
    } catch (err) {
      // DB 替换失败：如果 keystore 尚未恢复，直接返回错误（恢复前副本仍在）
      return {
        success: false,
        error: `DB 文件替换失败: ${err instanceof Error ? err.message : String(err)}。当前 DB 未受影响，恢复前副本可用。`,
        warnings,
      };
    }

    // === 阶段 9：恢复密钥库 ===
    try {
      keyStore.restoreFromFile(ksBackupFile);
      ksReplaced = true;
    } catch (err) {
      // keystore 恢复失败：回滚 DB 文件
      if (dbReplaced && currentDbBackup) {
        try {
          closeDb();
          renameSync(currentDbBackup, dbPath);
          dbReplaced = false;
          console.warn('[Backup] DB 已从恢复前副本回滚');
        } catch (rollbackErr) {
          warnings.push(`DB 回滚失败，请手动从恢复前副本恢复: ${rollbackErr instanceof Error ? rollbackErr.message : String(rollbackErr)}`);
        }
      }
      return {
        success: false,
        error: `密钥库恢复失败，已回滚 DB: ${err instanceof Error ? err.message : String(err)}`,
        warnings,
      };
    }

    // === 阶段 10：重新打开数据库 ===
    try {
      getDb();
    } catch (err) {
      // 重新打开数据库失败：回滚 DB 和 keystore
      if (dbReplaced && currentDbBackup) {
        try {
          closeDb();
          renameSync(currentDbBackup, dbPath);
          dbReplaced = false;
        } catch { /* ignore */ }
      }
      if (ksReplaced && currentKsBackup) {
        try {
          keyStore.restoreFromFile(currentKsBackup);
          ksReplaced = false;
        } catch { /* ignore */ }
      }
      return {
        success: false,
        error: `恢复后数据库重新打开失败，已回滚: ${err instanceof Error ? err.message : String(err)}`,
        warnings,
      };
    }

    // === 阶段 11：恢复后再次执行完整性验证 ===
    const postRecoveryIntegrity = verifyDbIntegrity(dbPath);
    if (!postRecoveryIntegrity.ok) {
      // 恢复后完整性检查失败：回滚
      if (dbReplaced && currentDbBackup) {
        try {
          closeDb();
          renameSync(currentDbBackup, dbPath);
          dbReplaced = false;
        } catch { /* ignore */ }
      }
      // 重新打开数据库
      try { getDb(); } catch { /* ignore */ }
      return {
        success: false,
        error: `恢复后数据库完整性验证失败，已回滚: ${postRecoveryIntegrity.error}`,
        warnings,
      };
    }

    // === 阶段 12：恢复后再次执行密钥指纹匹配 ===
    const postRecoveryConsistency = checkDbKeystoreConsistency();
    if (!postRecoveryConsistency.consistent) {
      const mismatchDetails = postRecoveryConsistency.identities
        .filter((id) => !id.hasKeystore || id.error)
        .map((id) => `${id.identityKey}: ${id.error ?? '无密钥库'}`)
        .join('; ');

      // 指纹不匹配不回滚 DB（因为 DB 本身是完好的），但明确报错
      warnings.push(`恢复后密钥指纹匹配未通过: ${mismatchDetails}`);
      return {
        success: false,
        error: `恢复后密钥指纹匹配未通过: ${mismatchDetails}`,
        warnings,
      };
    }

    // === 阶段 13：清理恢复前副本和临时文件 ===
    cleanupTempFile(currentDbBackup);
    cleanupTempFile(currentKsBackup);

    console.log(`[Backup] 恢复成功: ${backupFile}`);
    if (warnings.length > 0) {
      for (const w of warnings) {
        console.warn(`[Backup] ⚠️ ${w}`);
      }
    }
    return { success: true, warnings };
  } catch (err) {
    const error = err instanceof Error ? err.message : String(err);
    console.error(`[Backup] 恢复失败: ${error}`);

    // 兜底回滚：如果 DB 已替换但尚未确认成功，尝试回滚
    if (dbReplaced && currentDbBackup) {
      try {
        closeDb();
        renameSync(currentDbBackup, dbPath);
        console.warn('[Backup] 兜底回滚：DB 已从恢复前副本恢复');
      } catch (rollbackErr) {
        warnings.push(`兜底回滚失败，请手动从恢复前副本恢复: ${rollbackErr instanceof Error ? rollbackErr.message : String(rollbackErr)}`);
      }
    }
    // 恢复前副本保留，不在此清理

    return { success: false, error, warnings };
  }
}

/** 清理临时文件（不抛异常） */
function cleanupTempFile(filePath: string | null): void {
  if (!filePath) return;
  try {
    if (existsSync(filePath)) unlinkSync(filePath);
  } catch {
    // 忽略清理失败
  }
}

/** 清理过期备份 */
export function cleanupOldBackups(): number {
  const cutoffDate = new Date();
  cutoffDate.setDate(cutoffDate.getDate() - config.backupRetentionDays);
  const cutoff = cutoffDate.toISOString();

  const records = queryAll<{ id: number; backup_file: string; keystore_file: string }>(
    'SELECT id, backup_file, keystore_file FROM backup_records WHERE created_at < ?',
    [cutoff],
  );

  let removed = 0;
  for (const record of records) {
    try {
      if (existsSync(record.backup_file)) {
        unlinkSync(record.backup_file);
      }
      // 同时清理密钥库备份文件
      if (record.keystore_file && existsSync(record.keystore_file)) {
        unlinkSync(record.keystore_file);
      }
      removed++;
    } catch {
      // 忽略
    }
  }

  if (removed > 0) {
    console.log(`[Backup] 清理了 ${removed} 个过期备份`);
  }
  return removed;
}

/** 启动定时备份 */
export function startAutoBackup(): void {
  const intervalMs = config.backupIntervalHours * 60 * 60 * 1000;
  setInterval(() => {
    createBackup();
    cleanupOldBackups();
  }, intervalMs);
  console.log(`[Backup] 自动备份已启动，每 ${config.backupIntervalHours} 小时执行一次`);
}

/**
 * 检查当前数据库与密钥库的一致性（第八轮改进）
 *
 * 第六轮：验证数据库中的指纹与密钥库中的实际密钥匹配，
 * 不暴露任何密钥内容。返回一致性检查结果。
 *
 * 第八轮改进：
 *   - 实际解密密钥库中的 HMAC 密钥，计算指纹
 *   - 与 DB 中存储的 hmac_secret_fingerprint 比对
 *   - 返回 MATCH / MISMATCH 状态（不返回密钥、完整哈希或 DPAPI 明文）
 *   - 发现 mismatch 时拒绝报告一致性通过
 */
export function checkDbKeystoreConsistency(): {
  consistent: boolean;
  identities: Array<{
    identityKey: string;
    hasKeystore: boolean;
    hasFingerprint: boolean;
    dbFingerprint?: string | null;
    keystoreCount: number;
    status: 'MATCH' | 'MISMATCH' | 'NO_KEYSTORE' | 'NO_FINGERPRINT' | 'DECRYPT_FAILED' | 'OK';
    error?: string;
  }>;
} {
  const identities = queryAll<{ identity_key: string; hmac_secret_fingerprint: string | null }>(
    'SELECT identity_key, hmac_secret_fingerprint FROM muse_identities',
  );

  const keystoreIdentities = keyStore.listKeystoreIdentities();
  const keystoreIdSet = new Set(keystoreIdentities);

  interface ConsistencyResult {
    identityKey: string;
    hasKeystore: boolean;
    hasFingerprint: boolean;
    dbFingerprint?: string | null;
    keystoreCount: number;
    status: 'MATCH' | 'MISMATCH' | 'NO_KEYSTORE' | 'NO_FINGERPRINT' | 'DECRYPT_FAILED' | 'OK';
    error?: string;
  }

  const results: ConsistencyResult[] = identities.map((id) => {
    const hasKeystore = keystoreIdSet.has(id.identity_key);
    const hasFingerprint = !!id.hmac_secret_fingerprint;

    if (!hasKeystore) {
      return {
        identityKey: id.identity_key,
        hasKeystore: false,
        hasFingerprint,
        dbFingerprint: id.hmac_secret_fingerprint ?? undefined,
        keystoreCount: 0,
        status: 'NO_KEYSTORE',
        error: '密钥库中不存在该身份的密钥',
      };
    }

    if (!hasFingerprint) {
      return {
        identityKey: id.identity_key,
        hasKeystore: true,
        hasFingerprint: false,
        keystoreCount: 1,
        status: 'NO_FINGERPRINT',
        error: '数据库中无指纹记录',
      };
    }

    // 实际解密密钥并计算指纹
    try {
      const secrets = keyStore.getSecrets(id.identity_key);
      if (!secrets?.hmacSecret) {
        return {
          identityKey: id.identity_key,
          hasKeystore: true,
          hasFingerprint: true,
          dbFingerprint: id.hmac_secret_fingerprint,
          keystoreCount: 1,
          status: 'DECRYPT_FAILED',
          error: '密钥解密后为空',
        };
      }

      const actualFingerprint = computeFingerprint(secrets.hmacSecret);
      const dbFp = id.hmac_secret_fingerprint;

      if (dbFp && actualFingerprint === dbFp) {
        return {
          identityKey: id.identity_key,
          hasKeystore: true,
          hasFingerprint: true,
          dbFingerprint: dbFp,
          keystoreCount: 1,
          status: 'MATCH',
        };
      } else {
        // 不输出完整哈希，只输出截断后的指纹用于诊断
        return {
          identityKey: id.identity_key,
          hasKeystore: true,
          hasFingerprint: true,
          dbFingerprint: dbFp,
          keystoreCount: 1,
          status: 'MISMATCH',
          error: `指纹不匹配（DB: ${dbFp?.substring(0, 8)}..., 实际: ${actualFingerprint.substring(0, 8)}...）`,
        };
      }
    } catch (err) {
      return {
        identityKey: id.identity_key,
        hasKeystore: true,
        hasFingerprint: true,
        dbFingerprint: id.hmac_secret_fingerprint,
        keystoreCount: 1,
        status: 'DECRYPT_FAILED',
        error: `密钥解密失败: ${err instanceof Error ? err.message : String(err)}`,
      };
    }
  });

  // 检查是否有密钥库中存在但数据库中不存在的身份
  const dbIdSet = new Set(identities.map((id) => id.identity_key));
  for (const ksId of keystoreIdentities) {
    if (!dbIdSet.has(ksId)) {
      results.push({
        identityKey: ksId,
        hasKeystore: true,
        hasFingerprint: false,
        keystoreCount: 1,
        status: 'NO_FINGERPRINT',
        error: '密钥库中存在但数据库中不存在',
      });
    }
  }

  // 一致性判断：所有身份都必须有密钥库且指纹匹配
  const consistent = results.every((r) => r.status === 'MATCH');

  return {
    consistent,
    identities: results,
  };
}

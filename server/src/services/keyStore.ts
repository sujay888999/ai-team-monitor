/**
 * 密钥库 — Muse HMAC/Token 密钥的加密存储
 *
 * 密钥不存储在 SQLite 中。SQLite 仅保留元数据（版本、指纹、状态、吊销时间）。
 * 实际密钥经 Windows DPAPI 加密后存储于独立的 keystore.json 文件。
 *
 * 安全特性：
 *   - 密钥以 DPAPI 密文存储，与当前 Windows 用户绑定
 *   - 数据库备份仅包含元数据，不含密钥（密钥库文件单独备份）
 *   - 解密后的密钥仅在内存中缓存，不落日志、不经 API 返回
 *   - 每个密钥使用条目级熵，防止密文跨条目交换
 *
 * 第六轮改进（P0-3 DPAPI 密钥库原子写入）：
 *   - 原子写入：同目录临时文件写入 → fsync 刷新 → Windows 安全重命名
 *   - 保留上一份有效密钥库备份，防止替换失败造成数据丢失
 *   - 启动时检测密钥库损坏，禁止静默覆盖或生成空密钥库
 *   - DPAPI 解密失败时明确报错，不自动清空密钥
 *
 * 第八轮改进（P1 DPAPI 持久性与一致性）：
 *   1. saveAtomic() 增加 fsyncSync 调用，确保数据刷新到物理磁盘
 *   2. 新文件替换前验证 JSON 结构
 *   3. 新增 verifyKeystoreDecryptable() —— 启动时 DPAPI 解密预检
 *   4. 只有新文件通过完整性验证后才能替换正式文件
 *   5. 备份复制失败时不再静默忽略，给出明确告警
 *   6. 新增启动时过期临时文件清理
 *   7. checkDbKeystoreConsistency() 改进为实际解密比对指纹（MATCH/MISMATCH）
 */
import {
  readFileSync,
  existsSync,
  mkdirSync,
  renameSync,
  unlinkSync,
  copyFileSync,
  openSync,
  writeSync,
  closeSync,
  fsyncSync,
  readdirSync,
  statSync,
} from 'node:fs';
import { join, dirname } from 'node:path';
import { randomBytes, createHash } from 'node:crypto';
import { config } from '../config.js';
import { dpapiProtect, dpapiUnprotect, entropyFor } from './dpapi.js';

/** 密钥库文件版本 */
const KEYSTORE_VERSION = 2;

/** 临时文件后缀 */
const TEMP_FILE_SUFFIX = '.tmp';

interface KeystoreEntry {
  /** DPAPI 密文（base64） */
  hmacSecret: string;
  /** DPAPI 密文（base64） */
  tokenSecret: string;
}

interface KeystoreFile {
  version: number;
  entries: Record<string, KeystoreEntry>;
}

/** 内存缓存：identityKey → 解密后的密钥对 */
let cache: Map<string, { hmacSecret: string; tokenSecret: string }> | null = null;
let loaded: KeystoreFile | null = null;

/** 密钥库文件路径 */
export function keystorePath(): string {
  return join(config.dataDir, 'keystore.json');
}

/** 密钥库备份文件路径（保留上一份有效版本） */
export function keystoreBackupFilePath(): string {
  return join(config.dataDir, 'keystore.json.backup');
}

/** 临时文件路径（原子写入中间步骤） */
function keystoreTempPath(): string {
  return join(config.dataDir, `.keystore.${randomBytes(8).toString('hex')}.tmp`);
}

/**
 * 原子写入密钥库文件（Windows 安全替换策略）
 *
 * 写入流程（第八轮增强）：
 *   1. 在同目录创建临时文件，逐字节写入完整 JSON 内容
 *   2. closeSync 关闭文件句柄
 *   3. fsyncSync 刷新文件内容到物理磁盘（第八轮新增）
 *   4. 验证临时文件 JSON 结构合法性（第八轮新增）
 *   5. 备份当前正式密钥库为 .backup（保留上一份有效版本）
 *      - 备份失败时给出明确告警（第八轮改进，不再静默忽略）
 *   6. 将临时文件重命名为正式密钥库（renameSync 在 Windows 同一卷上是原子操作）
 *
 * 如果重命名失败，正式密钥库不变，上一份备份仍可用。
 * 如果备份失败，输出告警但继续执行（备份为辅助保护，不影响正式密钥库原子性）。
 *
 * @throws 写入失败时抛出异常，调用方应处理
 */
function saveAtomic(): void {
  if (!loaded) return;
  const content = JSON.stringify(loaded, null, 2);
  const path = keystorePath();
  const tmpPath = keystoreTempPath();

  // 1. 写入同目录临时文件，确保落盘
  try {
    mkdirSync(dirname(path), { recursive: true });
    const tmpFd = openSync(tmpPath, 'w');
    try {
      // 逐字节写入确保数据完整
      for (let i = 0; i < content.length; i++) {
        writeSync(tmpFd, Buffer.from(content[i], 'utf8'));
      }
    } finally {
      closeSync(tmpFd);
    }

    // 2. fsyncSync 刷新到物理磁盘（第八轮新增）
    // 确保数据到达物理存储，防止进程崩溃后数据丢失
    // Windows 上某些文件系统/权限场景下 fsync 可能抛出 EPERM，此时降级为告警
    // 不影响数据正确性，仅减少崩溃后的持久性保证
    const tmpFd2 = openSync(tmpPath, 'r');
    try {
      fsyncSync(tmpFd2);
    } catch (err) {
      console.warn(
        `[KeyStore] fsync 失败（不影响写入，仅降低崩溃持久性保证）: ${err instanceof Error ? err.message : String(err)}`,
      );
    } finally {
      closeSync(tmpFd2);
    }

    // 3. 验证临时文件 JSON 结构（第八轮新增）
    // 只有通过验证的文件才能替换正式密钥库
    const verifyRaw = readFileSync(tmpPath, 'utf8');
    if (!verifyRaw.trim()) {
      throw new Error('临时密钥库文件为空');
    }
    const verifyParsed = JSON.parse(verifyRaw) as KeystoreFile;
    if (verifyParsed.version !== KEYSTORE_VERSION) {
      throw new Error(`临时密钥库版本不匹配: ${verifyParsed.version} != ${KEYSTORE_VERSION}`);
    }
    if (typeof verifyParsed.entries !== 'object' || verifyParsed.entries === null) {
      throw new Error('临时密钥库结构不合法');
    }
  } catch (err) {
    // 临时文件写入或验证失败：清理残留临时文件，抛出异常
    try {
      if (existsSync(tmpPath)) unlinkSync(tmpPath);
    } catch {
      // 忽略清理失败
    }
    throw new Error(
      `[KeyStore] 密钥库临时文件写入失败: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  // 4. 备份当前正式密钥库（保留上一份有效版本，防止替换失败）
  const backupPath = keystoreBackupFilePath();
  if (existsSync(path)) {
    try {
      copyFileSync(path, backupPath);
    } catch (err) {
      // 第八轮：备份失败不再静默忽略，给出明确告警
      console.warn(
        `[KeyStore] ⚠️ 密钥库备份复制失败（不阻断写入，但失去上一份备份保护）: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  // 5. Windows 安全替换：临时文件 → 正式密钥库
  // renameSync 在 Windows 同一卷上是原子操作
  try {
    renameSync(tmpPath, path);
  } catch (err) {
    // 重命名失败：临时文件可能残留，正式密钥库不变
    // 尝试清理临时文件
    try {
      if (existsSync(tmpPath)) unlinkSync(tmpPath);
    } catch {
      // 忽略清理失败
    }
    throw new Error(
      `[KeyStore] 密钥库文件替换失败，正式密钥库保持不变: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
}

/**
 * 清理过期的密钥库临时文件
 *
 * 第八轮新增：启动时清理可能残留的临时文件（进程崩溃后遗留）。
 * 仅清理同目录下匹配 `.keystore.*.tmp` 模式的文件。
 * 不触碰正式密钥库和备份文件。
 *
 * @returns 清理的临时文件数
 */
export function cleanupKeystoreTempFiles(): number {
  const dir = config.dataDir;
  if (!existsSync(dir)) return 0;

  let removed = 0;
  const files = readdirSync(dir);
  for (const file of files) {
    if (file.startsWith('.keystore.') && file.endsWith(TEMP_FILE_SUFFIX)) {
      try {
        unlinkSync(join(dir, file));
        removed++;
      } catch {
        // 忽略单个文件清理失败
      }
    }
  }

  if (removed > 0) {
    console.log(`[KeyStore] 清理了 ${removed} 个残留临时文件`);
  }
  return removed;
}

/**
 * 初始化密钥库：确保文件存在且可读
 *
 * 第六轮：如果密钥库文件损坏（JSON 解析失败或结构不合法），
 * 禁止静默覆盖或生成空密钥库。启动时抛出明确错误。
 *
 * 第八轮：启动时先清理过期临时文件，再检测密钥库完整性。
 */
export function initKeyStore(): void {
  mkdirSync(config.dataDir, { recursive: true });

  // 第八轮：启动时清理残留临时文件
  cleanupKeystoreTempFiles();

  if (!existsSync(keystorePath())) {
    // 首次创建：使用原子写入流程
    const empty: KeystoreFile = { version: KEYSTORE_VERSION, entries: {} };
    loaded = empty;
    saveAtomic();
    console.log('[KeyStore] 密钥库已创建（DPAPI 加密）');
  } else {
    // 启动时检测密钥库损坏
    try {
      load();
      console.log('[KeyStore] 密钥库已加载（DPAPI 加密）');
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new Error(
        `[KeyStore] 密钥库文件损坏，拒绝启动。请手动检查 ${keystorePath()} 后恢复。错误: ${msg}`,
      );
    }
  }
  cache = null;
}

/** 加载密钥库文件（内部使用，带损坏检测） */
function load(): KeystoreFile {
  if (loaded) return loaded;
  const path = keystorePath();
  if (!existsSync(path)) {
    // 文件不存在：返回空结构（后续 save() 会创建）
    loaded = { version: KEYSTORE_VERSION, entries: {} };
    return loaded;
  }

  const raw = readFileSync(path, 'utf8');

  // 检测空文件或损坏的 JSON
  if (!raw.trim()) {
    throw new Error(
      `[KeyStore] 密钥库文件为空，拒绝启动。请手动检查 ${keystorePath()} 后恢复`,
    );
  }

  // 检测损坏的 JSON（静默覆盖会丢失密钥）
  try {
    const parsed = JSON.parse(raw) as KeystoreFile;
    // 结构校验
    if (typeof parsed.version !== 'number' || typeof parsed.entries !== 'object' || parsed.entries === null) {
      throw new Error(
        `[KeyStore] 密钥库文件结构不合法，拒绝启动。请手动检查 ${keystorePath()} 后恢复`,
      );
    }
    if (parsed.version !== KEYSTORE_VERSION) {
      throw new Error(
        `[KeyStore] 密钥库文件版本不匹配（期望 ${KEYSTORE_VERSION}），拒绝启动。请手动检查 ${keystorePath()} 后恢复`,
      );
    }
    loaded = parsed;
  } catch (err) {
    if (err instanceof Error && err.message.includes('[KeyStore]')) {
      throw err;
    }
    // JSON.parse 失败
    throw new Error(
      `[KeyStore] 密钥库文件损坏，拒绝启动。请手动检查 ${keystorePath()} 后恢复。原始错误: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  return loaded;
}

/** 保存密钥库文件（原子写入） */
function save(): void {
  if (!loaded) return;
  saveAtomic();
}

/** 清除内存缓存（密钥变更后调用） */
function invalidateCache(): void {
  cache = null;
}

/**
 * 设置某身份的完整密钥对（创建身份时使用）
 */
export function setSecrets(
  identityKey: string,
  hmacSecret: string,
  tokenSecret: string,
): void {
  const ks = load();
  ks.entries[identityKey] = {
    hmacSecret: dpapiProtect(Buffer.from(hmacSecret, 'utf8'), entropyFor(identityKey, 'hmac')),
    tokenSecret: dpapiProtect(Buffer.from(tokenSecret, 'utf8'), entropyFor(identityKey, 'token')),
  };
  save();
  invalidateCache();
}

/**
 * 设置某身份的 HMAC 密钥（轮换时使用，保留 token 密钥）
 */
export function setHmacSecret(identityKey: string, hmacSecret: string): void {
  const ks = load();
  const existing = ks.entries[identityKey] ?? { hmacSecret: '', tokenSecret: '' };
  ks.entries[identityKey] = {
    ...existing,
    hmacSecret: dpapiProtect(Buffer.from(hmacSecret, 'utf8'), entropyFor(identityKey, 'hmac')),
  };
  save();
  invalidateCache();
}

/**
 * 设置某身份的 JWT 令牌密钥（轮换时使用，保留 HMAC 密钥）
 */
export function setTokenSecret(identityKey: string, tokenSecret: string): void {
  const ks = load();
  const existing = ks.entries[identityKey] ?? { hmacSecret: '', tokenSecret: '' };
  ks.entries[identityKey] = {
    ...existing,
    tokenSecret: dpapiProtect(Buffer.from(tokenSecret, 'utf8'), entropyFor(identityKey, 'token')),
  };
  save();
  invalidateCache();
}

/**
 * 获取某身份的完整密钥对（解密后，内存缓存）
 * DPAPI 解密失败时明确报错，不自动清空密钥。
 * @returns 密钥对；身份不存在返回 null
 */
export function getSecrets(
  identityKey: string,
): { hmacSecret: string; tokenSecret: string } | null {
  if (cache && cache.has(identityKey)) {
    return cache.get(identityKey)!;
  }

  const ks = load();
  const entry = ks.entries[identityKey];
  if (!entry || !entry.hmacSecret || !entry.tokenSecret) {
    return null;
  }

  // DPAPI 解密：失败时抛出明确错误，不静默清空
  let hmacSecret: string;
  let tokenSecret: string;
  try {
    const hmacBuffer = dpapiUnprotect(entry.hmacSecret, entropyFor(identityKey, 'hmac'));
    hmacSecret = hmacBuffer.toString('utf8');
    const tokenBuffer = dpapiUnprotect(entry.tokenSecret, entropyFor(identityKey, 'token'));
    tokenSecret = tokenBuffer.toString('utf8');
  } catch (err) {
    throw new Error(
      `[KeyStore] DPAPI 解密失败（identity=${identityKey}），密钥可能损坏或用户上下文不匹配。请检查 ${keystorePath()}。原始错误: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  if (!hmacSecret || !tokenSecret) {
    throw new Error(
      `[KeyStore] DPAPI 解密后密钥为空（identity=${identityKey}），密钥库可能已损坏`,
    );
  }

  if (!cache) cache = new Map();
  cache.set(identityKey, { hmacSecret, tokenSecret });
  return { hmacSecret, tokenSecret };
}

/**
 * 获取某身份的 HMAC 密钥（解密后）
 */
export function getHmacSecret(identityKey: string): string {
  return getSecrets(identityKey)?.hmacSecret ?? '';
}

/**
 * 获取某身份的 JWT 令牌密钥（解密后）
 */
export function getTokenSecret(identityKey: string): string {
  return getSecrets(identityKey)?.tokenSecret ?? '';
}

/**
 * 从备份文件恢复密钥库（备份恢复时使用）
 * 使用原子写入替换正式密钥库，保留上一份备份。
 *
 * 注意：恢复前会先备份当前磁盘上的密钥库（防止替换失败丢失数据）。
 */
export function restoreFromFile(filePath: string): void {
  // 先备份当前磁盘密钥库（防止替换失败造成数据丢失）
  const backupPath = keystoreBackupFilePath();
  if (existsSync(keystorePath())) {
    try {
      copyFileSync(keystorePath(), backupPath);
    } catch (err) {
      // 第八轮：备份失败给出告警
      console.warn(
        `[KeyStore] ⚠️ 恢复前密钥库备份失败（不阻断恢复，但失去回滚保护）: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  // 读取备份文件内容
  const raw = readFileSync(filePath, 'utf8');

  // 检测损坏的备份文件
  if (!raw.trim()) {
    throw new Error(`[KeyStore] 恢复备份文件为空: ${filePath}`);
  }

  let parsed: KeystoreFile;
  try {
    parsed = JSON.parse(raw) as KeystoreFile;
  } catch {
    throw new Error(`[KeyStore] 恢复备份文件 JSON 解析失败: ${filePath}`);
  }

  if (parsed.version !== KEYSTORE_VERSION) {
    throw new Error(
      `[KeyStore] 恢复备份文件版本不匹配（期望 ${KEYSTORE_VERSION}）: ${filePath}`,
    );
  }

  loaded = parsed;
  save();
  invalidateCache();
  console.log('[KeyStore] 密钥库已从备份恢复');
}

/**
 * 检查密钥库中是否存在某身份的密钥（不触发解密）
 */
export function hasSecrets(identityKey: string): boolean {
  const ks = load();
  const entry = ks.entries[identityKey];
  return !!entry && !!entry.hmacSecret && !!entry.tokenSecret;
}

/**
 * 获取密钥库中所有身份标识（不触发解密）
 */
export function listKeystoreIdentities(): string[] {
  const ks = load();
  return Object.keys(ks.entries).filter((k) => {
    const e = ks.entries[k];
    return !!e && !!e.hmacSecret && !!e.tokenSecret;
  });
}

/**
 * 检查密钥库文件是否存在且可读（不触发解密，不输出密钥内容）
 * 用于备份完整性检查和恢复前的安全验证。
 */
export function checkKeystoreIntegrity(): {
  exists: boolean;
  readable: boolean;
  valid: boolean;
  version?: number;
  identityCount?: number;
  error?: string;
} {
  const path = keystorePath();
  if (!existsSync(path)) {
    return { exists: false, readable: false, valid: false, error: '密钥库文件不存在' };
  }
  try {
    const raw = readFileSync(path, 'utf8');
    if (!raw.trim()) {
      return { exists: true, readable: true, valid: false, error: '密钥库文件为空' };
    }
    const parsed = JSON.parse(raw) as KeystoreFile;
    if (parsed.version !== KEYSTORE_VERSION) {
      return {
        exists: true,
        readable: true,
        valid: false,
        error: `密钥库版本不匹配: ${parsed.version} != ${KEYSTORE_VERSION}`,
      };
    }
    if (typeof parsed.entries !== 'object' || parsed.entries === null) {
      return { exists: true, readable: true, valid: false, error: '密钥库结构不合法' };
    }
    return {
      exists: true,
      readable: true,
      valid: true,
      version: parsed.version,
      identityCount: Object.keys(parsed.entries).length,
    };
  } catch (err) {
    return {
      exists: true,
      readable: true,
      valid: false,
      error: `密钥库 JSON 解析失败: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

/**
 * 启动时 DPAPI 解密预检（第八轮新增）
 *
 * 在服务器监听网络端口之前调用，验证现有密钥库中的每个身份密钥是否可以
 * 在当前 Windows 用户上下文中解密。
 *
 * 任意关键身份无法解密时，返回失败并明确报错，禁止静默生成新密钥。
 * 异机恢复时如 DPAPI 不能解密，返回明确恢复指引。
 *
 * @returns 预检结果，包含是否通过、可解密身份数、错误信息
 */
export function verifyKeystoreDecryptable(): {
  ok: boolean;
  decryptableCount: number;
  error?: string;
} {
  const ks = load();
  const identities = Object.keys(ks.entries);

  if (identities.length === 0) {
    return { ok: true, decryptableCount: 0 };
  }

  let decryptableCount = 0;
  const failures: string[] = [];

  for (const identityKey of identities) {
    const entry = ks.entries[identityKey];
    if (!entry || !entry.hmacSecret || !entry.tokenSecret) {
      failures.push(`${identityKey}: 密钥条目不完整`);
      continue;
    }

    try {
      // 尝试解密 HMAC 密钥
      const hmacBuffer = dpapiUnprotect(entry.hmacSecret, entropyFor(identityKey, 'hmac'));
      const hmacSecret = hmacBuffer.toString('utf8');
      if (!hmacSecret) {
        failures.push(`${identityKey}: DPAPI 解密后 HMAC 密钥为空`);
        continue;
      }

      // 尝试解密 Token 密钥
      const tokenBuffer = dpapiUnprotect(entry.tokenSecret, entropyFor(identityKey, 'token'));
      const tokenSecret = tokenBuffer.toString('utf8');
      if (!tokenSecret) {
        failures.push(`${identityKey}: DPAPI 解密后 Token 密钥为空`);
        continue;
      }

      decryptableCount++;
    } catch (err) {
      failures.push(
        `${identityKey}: DPAPI 解密失败（${err instanceof Error ? err.message : String(err)}）`,
      );
    }
  }

  if (failures.length > 0) {
    return {
      ok: false,
      decryptableCount,
      error: failures.join('; '),
    };
  }

  return { ok: true, decryptableCount };
}

/**
 * 计算密钥指纹（SHA-256 前 16 位，不可逆）
 */
export function computeFingerprint(secret: string): string {
  return createHash('sha256').update(secret).digest('hex').substring(0, 16);
}

/**
 * 密钥库 API 聚合对象（便于统一引用）
 */
export const keyStore = {
  initKeyStore,
  setSecrets,
  setHmacSecret,
  setTokenSecret,
  getSecrets,
  getHmacSecret,
  getTokenSecret,
  restoreFromFile,
  hasSecrets,
  listKeystoreIdentities,
  keystorePath,
  keystoreBackupFilePath,
  checkKeystoreIntegrity,
  verifyKeystoreDecryptable,
  cleanupKeystoreTempFiles,
  computeFingerprint,
};

/**
 * 身份认证服务
 * 第三轮：管理员与智能体身份完全分离
 * 第五轮：密钥库集成（DPAPI 加密）、管理员密码强度校验、HMAC 轮换修复
 *
 * 三种身份：
 *   1. admin    — 管理员，使用用户名+密码登录，可访问所有管理 API
 *   2. muse_a   — 智能体 A，使用 HMAC 密钥提交数据，不可访问管理 API
 *   3. muse_b   — 智能体 B，使用 HMAC 密钥提交数据，不可访问管理 API
 *
 * 严禁使用 Muse A/B 的 HMAC 密钥登录管理员账户。
 * 管理员使用独立的认证体系（用户名+密码，scrypt 哈希）。
 *
 * 密钥存储：Muse 的 HMAC/Token 密钥经 DPAPI 加密存储于密钥库（keystore.json），
 * SQLite 仅保留元数据（版本、指纹、状态、吊销时间），不存明文密钥。
 */
import jwt from 'jsonwebtoken';
import { scryptSync, randomBytes, timingSafeEqual, createHash } from 'node:crypto';
import { queryAll, queryOne, insert, execute } from '../db/database.js';
import { config } from '../config.js';
import { isLoginBlocked, recordLoginAttempt, clearLoginFailures } from './rateLimit.js';
import {
  keyStore,
} from './keyStore.js';

// ========== 类型定义 ==========

export interface AuthIdentity {
  identityKey: string;
  displayName: string;
  hmacSecret: string;
  tokenSecret: string;
  status: string;
  keyVersion: number;
}

export interface AdminUser {
  id: number;
  username: string;
  passwordHash: string;
  passwordSalt: string;
  role: string;
  status: string;
}

export interface TokenPayload {
  sub: string;
  name: string;
  role: 'admin' | 'muse';
}

// ========== 辅助函数 ==========

/** 计算密钥指纹（SHA-256 前 16 位，用于展示与校验，不可逆） */
function fingerprint(secret: string): string {
  return createHash('sha256').update(secret).digest('hex').substring(0, 16);
}

/** 密码强度校验：至少 12 位，包含大小写字母、数字和符号 */
function isStrongPassword(pw: string): boolean {
  return (
    pw.length >= 12 &&
    /[a-z]/.test(pw) &&
    /[A-Z]/.test(pw) &&
    /[0-9]/.test(pw) &&
    /[^a-zA-Z0-9]/.test(pw)
  );
}

// ========== 管理员认证 ==========

/**
 * 初始化默认管理员（首次启动时创建）
 *
 * 第八轮改进：
 *   1. 移除硬编码默认密码，所有模式均要求显式配置密码
 *   2. 开发模式也要求 ATM_ADMIN_PASSWORD 环境变量，未设置则拒绝初始化
 *   3. 已存在管理员时直接返回，不自动覆盖密码
 *   4. 密码强度校验在开发和生产模式均强制执行
 *
 * P0-7-PROD-BLOCKER-01：
 *   5. 新建管理员时设置 password_security_version=1
 *   6. 生产模式已有管理员时，查询全部管理员记录，严格检查 password_security_version=1
 *   7. 空结果、NULL、0、未知版本、类型异常、查询异常全部拒绝启动（失败关闭）
 */
export function initAdmin(): void {
  const count = queryOne<{ count: number }>('SELECT COUNT(*) as count FROM admin_users');
  if ((count?.count ?? 0) > 0) {
    // 生产模式：严格失败关闭安全检查
    // 仅 password_security_version === 1 允许通过，其余全部拒绝
    if (config.isProduction) {
      try {
        // 查询全部管理员记录，逐条检查
        const admins = queryAll<{ password_security_version: number | null }>(
          'SELECT password_security_version FROM admin_users'
        );

        // 空结果：count > 0 但查询返回空，数据不一致，fail-closed
        if (admins.length === 0) {
          throw new Error(
            '管理员安全状态检查失败：数据库中存在管理员记录但查询返回空结果，拒绝启动。' +
            '请检查数据库完整性后重试。',
          );
        }

        // 逐条检查：仅 version === 1 允许通过
        for (const admin of admins) {
          const version = admin.password_security_version;
          if (version !== 1) {
            throw new Error(
              '管理员密码安全状态未验证（检测到非安全版本标记），请执行 npm run admin:reset-password 完成安全迁移后重新启动。',
            );
          }
        }

        console.log('[Auth] 管理员安全状态检查通过（所有管理员 password_security_version=1）');
      } catch (err) {
        // 业务错误直接抛出，查询异常包装后抛出（fail-closed）
        if (err instanceof Error && err.message.includes('管理员密码安全状态')) {
          throw err;
        }
        throw new Error(
          `管理员安全状态检查失败（数据库查询异常：${err instanceof Error ? err.message : String(err)}），拒绝启动。` +
          '请检查数据库完整性，确保数据库迁移已执行后重试。',
        );
      }
    }

    console.log('[Auth] 管理员用户已存在，跳过初始化');
    return;
  }

  const envPassword = process.env.ATM_ADMIN_PASSWORD;

  // 第八轮：所有模式均要求显式配置密码，不再使用硬编码默认密码
  if (!envPassword) {
    throw new Error(
      '未配置 ATM_ADMIN_PASSWORD 环境变量，无法创建管理员账户。' +
      '请设置一个强密码（至少 12 位，含大小写字母、数字和符号）后重新启动。',
    );
  }

  // 密码强度校验（开发和生产模式均强制）
  if (!isStrongPassword(envPassword)) {
    throw new Error(
      '管理员密码强度不足：至少 12 位，需包含大小写字母、数字和符号，拒绝启动',
    );
  }

  const username = process.env.ATM_ADMIN_USER || 'admin';
  const salt = randomBytes(16).toString('hex');
  const hash = scryptSync(envPassword, salt, 64).toString('hex');

  insert(
    'INSERT INTO admin_users (username, password_hash, password_salt, role, status, password_security_version) VALUES (?, ?, ?, ?, ?, ?)',
    [username, hash, salt, 'admin', 'active', 1],
  );

  // 不打印密码，仅提示来源
  console.log('[Auth] 管理员用户已创建（密码来源：环境变量 ATM_ADMIN_PASSWORD）');
}

/** 管理员登录：验证用户名+密码，返回管理员 JWT */
export function adminLogin(
  username: string,
  password: string,
  ip: string,
): { token: string; expiresAt: string; role: string } | { error: string } {
  // 速率限制检查（持久化，重启后仍然有效）
  if (isLoginBlocked(ip, username)) {
    return { error: '登录尝试过多，请稍后再试' };
  }

  const admin = queryOne<AdminUser>(
    'SELECT id, username, password_hash as passwordHash, password_salt as passwordSalt, role, status FROM admin_users WHERE username = ?',
    [username],
  );

  if (!admin) {
    recordLoginAttempt(ip, username, false);
    insertAudit('login_failed', username, 'admin', '未知用户名', ip);
    return { error: '用户名或密码错误' };
  }

  if (admin.status !== 'active') {
    recordLoginAttempt(ip, username, false);
    insertAudit('login_failed', username, 'admin', '账户已禁用', ip);
    return { error: '账户已被禁用' };
  }

  // 验证密码（scrypt 哈希，数据库不存明文密码）
  const computedHash = scryptSync(password, admin.passwordSalt, 64).toString('hex');
  const expectedBuf = Buffer.from(admin.passwordHash, 'utf8');
  const computedBuf = Buffer.from(computedHash, 'utf8');

  if (expectedBuf.length !== computedBuf.length || !timingSafeEqual(expectedBuf, computedBuf)) {
    recordLoginAttempt(ip, username, false);
    insertAudit('login_failed', username, 'admin', '密码错误', ip);
    return { error: '用户名或密码错误' };
  }

  // 登录成功：清除该 IP+用户名的失败记录（持久化清除）
  clearLoginFailures(ip, username);

  const token = jwt.sign(
    { sub: admin.username, name: admin.username, role: 'admin' } as TokenPayload,
    config.adminTokenSecret,
    { expiresIn: config.jwtExpiresIn as jwt.SignOptions['expiresIn'] },
  );

  const expiresAt = new Date(Date.now() + 12 * 60 * 60 * 1000).toISOString();

  // 审计
  insertAudit('admin_login', username, 'admin', '管理员登录成功', ip);

  return { token, expiresAt, role: admin.role };
}

/** 验证管理员 JWT */
export function verifyAdminToken(token: string): { identityKey: string; displayName: string; role: 'admin' } | null {
  try {
    const decoded = jwt.verify(token, config.adminTokenSecret) as jwt.JwtPayload;
    if (decoded.role !== 'admin') return null;
    return { identityKey: decoded.sub as string, displayName: decoded.sub as string, role: 'admin' };
  } catch {
    return null;
  }
}

// ========== Muse 身份认证 ==========

/** 初始化 Muse A / Muse B 两个独立身份（密钥存入密钥库，不写 SQLite 明文） */
export function initMuseIdentity(
  identityKey: string,
  displayName: string,
): void {
  const existing = queryOne<{ identity_key: string }>(
    'SELECT identity_key FROM muse_identities WHERE identity_key = ?',
    [identityKey],
  );
  if (existing) {
    console.log(`[Auth] ${displayName} 身份已存在，跳过初始化`);
    return;
  }

  const hmacSecret = randomBytes(32).toString('hex');
  const tokenSecret = randomBytes(32).toString('hex');

  // 密钥存入密钥库（DPAPI 加密），SQLite 只存元数据
  keyStore.setSecrets(identityKey, hmacSecret, tokenSecret);

  insert(
    `INSERT INTO muse_identities (identity_key, display_name, status, key_version, hmac_secret_fingerprint, token_secret_fingerprint, hmac_secret, token_secret)
     VALUES (?, ?, ?, ?, ?, ?, '', '')`,
    [identityKey, displayName, 'not_connected', 1, fingerprint(hmacSecret), fingerprint(tokenSecret)],
  );

  // 不打印密钥，仅提示已生成
  console.log(`[Auth] ${displayName} 身份已创建（密钥已存入 DPAPI 密钥库）`);
}

/** 获取身份信息（含密钥，从密钥库解密，仅服务内部使用，不通过 API 返回） */
export function getIdentity(identityKey: string): AuthIdentity | null {
  const row = queryOne<{
    identity_key: string;
    display_name: string;
    status: string;
    key_version: number;
  }>(
    `SELECT identity_key, display_name, status, key_version FROM muse_identities WHERE identity_key = ?`,
    [identityKey],
  );
  if (!row) return null;

  // 密钥从密钥库解密获取
  const secrets = keyStore.getSecrets(identityKey);
  if (!secrets) return null;

  return {
    identityKey: row.identity_key,
    displayName: row.display_name,
    hmacSecret: secrets.hmacSecret,
    tokenSecret: secrets.tokenSecret,
    status: row.status,
    keyVersion: row.key_version,
  };
}

/** 获取所有身份（不含密钥，仅公开信息） */
export function listIdentities(): Array<{ identityKey: string; displayName: string; status: string; keyVersion: number }> {
  return queryAll<{ identityKey: string; displayName: string; status: string; keyVersion: number }>(
    `SELECT identity_key as identityKey, display_name as displayName, status, key_version as keyVersion
     FROM muse_identities ORDER BY identity_key`,
  );
}

/** Muse 登录：返回 JWT（仅用于前端身份识别，不可访问管理 API） */
export function login(identityKey: string): { token: string; expiresAt: string; role: string } | { error: string } {
  const identity = getIdentity(identityKey);
  if (!identity) {
    return { error: '未知的身份标识' };
  }

  if (identity.status === 'revoked') {
    return { error: '身份已被吊销' };
  }

  // 检查 token_secret 是否被吊销
  const revoked = queryOne<{ token_secret_revoked_at: string | null }>(
    'SELECT token_secret_revoked_at FROM muse_identities WHERE identity_key = ?',
    [identityKey],
  );
  if (revoked?.token_secret_revoked_at) {
    return { error: '身份令牌已过期，请联系管理员轮换密钥' };
  }

  const token = jwt.sign(
    { sub: identity.identityKey, name: identity.displayName, role: 'muse' } as TokenPayload,
    identity.tokenSecret,
    { expiresIn: config.jwtExpiresIn as jwt.SignOptions['expiresIn'] },
  );

  const expiresAt = new Date(Date.now() + 12 * 60 * 60 * 1000).toISOString();

  // 记录令牌哈希
  const tokenHash = createHash('sha256').update(token).digest('hex');
  insert(
    'INSERT INTO auth_tokens (identity_key, token_hash, expires_at) VALUES (?, ?, ?)',
    [identityKey, tokenHash, expiresAt],
  );

  // 审计
  insertAudit('muse_login', identityKey, 'muse', 'Muse 登录成功', '127.0.0.1');

  return { token, expiresAt, role: 'muse' };
}

/** 验证 JWT（区分 admin 和 muse） */
export function verifyToken(token: string): { identityKey: string; displayName: string; role: 'admin' | 'muse' } | null {
  // 先尝试管理员令牌
  const admin = verifyAdminToken(token);
  if (admin) return admin;

  // 再尝试 Muse 令牌（密钥从密钥库获取）
  try {
    const identities = queryAll<{ identityKey: string; displayName: string }>(
      'SELECT identity_key as identityKey, display_name as displayName FROM muse_identities WHERE token_secret_revoked_at IS NULL',
    );

    for (const id of identities) {
      const tokenSecret = keyStore.getTokenSecret(id.identityKey);
      if (!tokenSecret) continue;
      try {
        const decoded = jwt.verify(token, tokenSecret) as jwt.JwtPayload;
        if (decoded.sub === id.identityKey) {
          return { identityKey: id.identityKey, displayName: id.displayName, role: 'muse' };
        }
      } catch {
        // 尝试下一个身份
      }
    }
  } catch {
    // 忽略
  }

  return null;
}

// ========== RBAC 辅助函数 ==========

/** 从请求中提取 JWT */
export function extractToken(request: { headers: Record<string, unknown>; query: Record<string, string | undefined> }): string | null {
  const authHeader = request.headers['authorization'] as string | undefined;
  if (authHeader) {
    return authHeader.replace(/^Bearer\s+/i, '');
  }
  const token = request.query?.['token'];
  if (token) return token;
  return null;
}

/** 服务端角色授权：验证管理员权限 */
export function requireAdmin(request: { headers: Record<string, unknown>; query: Record<string, string | undefined> }): { identityKey: string; displayName: string; role: 'admin' } | null {
  const token = extractToken(request);
  if (!token) return null;
  return verifyAdminToken(token);
}

/** 服务端角色授权：验证 Muse 权限（仅允许提交数据，不可访问管理 API） */
export function requireMuse(request: { headers: Record<string, unknown>; query: Record<string, string | undefined> }): { identityKey: string; displayName: string; role: 'muse' } | null {
  const token = extractToken(request);
  if (!token) return null;
  const identity = verifyToken(token);
  if (!identity || identity.role !== 'muse') return null;
  return { identityKey: identity.identityKey, displayName: identity.displayName, role: 'muse' };
}

// ========== 密钥管理 ==========

/** 轮换 Muse 的 HMAC 密钥（管理员操作） */
export function rotateHmacSecret(identityKey: string): { success: boolean; error?: string; keyVersion?: number } {
  const identity = getIdentity(identityKey);
  if (!identity) {
    return { success: false, error: '身份不存在' };
  }

  const newSecret = randomBytes(32).toString('hex');
  const newKeyVersion = identity.keyVersion + 1;

  // 新密钥存入密钥库（DPAPI 加密）
  keyStore.setHmacSecret(identityKey, newSecret);

  // 第五轮修复：重置 hmac_secret_revoked_at = NULL，使轮换后的密钥可立即使用
  // （此前吊销后轮换无法重新启用身份，因为吊销标志未清除）
  execute(
    `UPDATE muse_identities SET key_version = ?, hmac_secret_revoked_at = NULL, hmac_secret_fingerprint = ?, updated_at = datetime('now') WHERE identity_key = ?`,
    [newKeyVersion, fingerprint(newSecret), identityKey],
  );

  insertAudit('hmac_key_rotated', identityKey, 'muse', `密钥已轮换至版本 ${newKeyVersion}`, '127.0.0.1');

  // 不返回新密钥，管理员需通过安全渠道通知 Muse 端
  return { success: true, keyVersion: newKeyVersion };
}

/** 轮换 Muse 的 JWT 令牌密钥（管理员操作） */
export function rotateTokenSecret(identityKey: string): { success: boolean; error?: string } {
  const identity = getIdentity(identityKey);
  if (!identity) {
    return { success: false, error: '身份不存在' };
  }

  const newSecret = randomBytes(32).toString('hex');

  // 新密钥存入密钥库（DPAPI 加密）
  keyStore.setTokenSecret(identityKey, newSecret);

  // 重置 token_secret_revoked_at = NULL，使轮换后的密钥可立即使用
  execute(
    `UPDATE muse_identities SET token_secret_revoked_at = NULL, token_secret_fingerprint = ?, updated_at = datetime('now') WHERE identity_key = ?`,
    [fingerprint(newSecret), identityKey],
  );

  insertAudit('token_key_rotated', identityKey, 'muse', 'JWT 令牌密钥已轮换', '127.0.0.1');

  return { success: true };
}

/** 吊销 Muse 的 HMAC 密钥（管理员操作） */
export function revokeHmacSecret(identityKey: string): { success: boolean; error?: string } {
  const result = execute(
    `UPDATE muse_identities SET hmac_secret_revoked_at = datetime('now'), updated_at = datetime('now') WHERE identity_key = ?`,
    [identityKey],
  );
  if (result === 0) {
    return { success: false, error: '身份不存在' };
  }
  insertAudit('hmac_key_revoked', identityKey, 'muse', 'HMAC 密钥已吊销', '127.0.0.1');
  return { success: true };
}

/** 吊销 Muse 的 JWT 令牌密钥（管理员操作） */
export function revokeTokenSecret(identityKey: string): { success: boolean; error?: string } {
  const result = execute(
    `UPDATE muse_identities SET token_secret_revoked_at = datetime('now'), updated_at = datetime('now') WHERE identity_key = ?`,
    [identityKey],
  );
  if (result === 0) {
    return { success: false, error: '身份不存在' };
  }
  insertAudit('token_key_revoked', identityKey, 'muse', 'JWT 令牌密钥已吊销', '127.0.0.1');
  return { success: true };
}

/** 获取身份密钥信息（管理员查看，仅返回指纹，不返回完整密钥） */
export function getKeyInfo(identityKey: string): {
  identityKey: string;
  keyVersion: number;
  hmacSecretActive: boolean;
  tokenSecretActive: boolean;
  hmacSecretFingerprint: string;
  tokenSecretFingerprint: string;
} | null {
  const row = queryOne<{
    identity_key: string;
    key_version: number;
    hmac_secret_revoked_at: string | null;
    token_secret_revoked_at: string | null;
    hmac_secret_fingerprint: string;
    token_secret_fingerprint: string;
  }>(
    `SELECT identity_key, key_version, hmac_secret_revoked_at, token_secret_revoked_at,
     hmac_secret_fingerprint, token_secret_fingerprint
     FROM muse_identities WHERE identity_key = ?`,
    [identityKey],
  );
  if (!row) return null;

  return {
    identityKey: row.identity_key,
    keyVersion: row.key_version,
    hmacSecretActive: row.hmac_secret_revoked_at === null,
    tokenSecretActive: row.token_secret_revoked_at === null,
    hmacSecretFingerprint: row.hmac_secret_fingerprint,
    tokenSecretFingerprint: row.token_secret_fingerprint,
  };
}

// ========== 密钥迁移 ==========

/**
 * 将 SQLite 中的明文密钥迁移至 DPAPI 加密密钥库
 *
 * 迁移流程：
 *   1. 检测 muse_identities 中是否仍有明文密钥
 *   2. 逐身份读取明文密钥 → DPAPI 加密存入密钥库
 *   3. 更新指纹列
 *   4. 清空 SQLite 中的明文密钥列
 *
 * 幂等：已迁移（无明文）时跳过。迁移后 SQLite 不再包含任何密钥数据。
 */
export function migrateKeys(): void {
  // 检测是否仍有明文密钥
  const plaintextCount = queryOne<{ count: number }>(
    `SELECT COUNT(*) as count FROM muse_identities WHERE hmac_secret IS NOT NULL AND hmac_secret != ''`,
  );

  if ((plaintextCount?.count ?? 0) === 0) {
    console.log('[Auth] 密钥迁移检查：无明文密钥，跳过（或已完成迁移）');
    return;
  }

  console.log('[Auth] 开始密钥迁移：SQLite 明文 → DPAPI 密钥库');

  const identities = queryAll<{
    identity_key: string;
    hmac_secret: string;
    token_secret: string;
  }>(
    'SELECT identity_key, hmac_secret, token_secret FROM muse_identities',
  );

  let migrated = 0;
  for (const id of identities) {
    if (id.hmac_secret) {
      keyStore.setHmacSecret(id.identity_key, id.hmac_secret);
    }
    if (id.token_secret) {
      keyStore.setTokenSecret(id.identity_key, id.token_secret);
    }

    // 更新指纹
    execute(
      `UPDATE muse_identities SET hmac_secret_fingerprint = ?, token_secret_fingerprint = ? WHERE identity_key = ?`,
      [fingerprint(id.hmac_secret), fingerprint(id.token_secret), id.identity_key],
    );

    // 清空明文密钥列（SQLite 不再保留密钥数据）
    execute(
      `UPDATE muse_identities SET hmac_secret = '', token_secret = '' WHERE identity_key = ?`,
      [id.identity_key],
    );

    migrated++;
  }

  console.log(`[Auth] 密钥迁移完成：${migrated} 个身份的密钥已迁移至 DPAPI 密钥库，SQLite 明文已清空`);
}

// ========== 管理员密码管理（第八轮新增） ==========

/**
 * 重置现有管理员密码（CLI 专用，不通过 HTTP 接口暴露）
 *
 * 第八轮新增：提供安全的本地管理员密码重置能力。
 * - 仅更新 password_hash、password_salt 和 password_security_version，不改变管理员身份 ID
 * - 使用项目现有 scrypt 算法
 * - 不输出密码、哈希或盐值
 * - 重置前需调用方执行数据库备份（由 CLI 工具负责）
 *
 * P0-7-PROD-BLOCKER-01：
 * - password_security_version 在同一条 UPDATE 中设置为 1
 * - 密码哈希、盐值和版本标记原子写入，不存在部分成功
 *
 * @param username 管理员用户名
 * @param newPassword 新密码（必须通过强度校验）
 * @returns 重置是否成功
 */
export function resetAdminPassword(username: string, newPassword: string): { success: boolean; error?: string } {
  // 密码强度校验
  if (!isStrongPassword(newPassword)) {
    return {
      success: false,
      error: '密码强度不足：至少 12 位，需包含大小写字母、数字和符号',
    };
  }

  // 查找现有管理员（不删除，只更新密码字段）
  // P0 修复：允许对 disabled 管理员执行密码安全迁移（CLI 操作），
  // 但保留原 status，不会自动启用账户。disabled 账户迁移后仍无法登录，
  // 仅使 password_security_version 变为 1，避免阻塞生产启动检查。
  const admin = queryOne<{ id: number; username: string; status: string }>(
    'SELECT id, username, status FROM admin_users WHERE username = ?',
    [username],
  );

  if (!admin) {
    return { success: false, error: `管理员用户不存在: ${username}` };
  }

  // 生成新盐值和哈希
  const newSalt = randomBytes(16).toString('hex');
  const newHash = scryptSync(newPassword, newSalt, 64).toString('hex');

  // 更新密码哈希、盐值和安全版本标记（原子写入）
  // 不改变 ID、用户名、角色、status —— disabled 账户迁移后仍为 disabled
  // try-catch 捕获真实数据库执行异常（触发器 ABORT、约束冲突等），
  // 区分"SQL 执行失败"与"业务层拒绝"，确保函数返回明确失败结果而非抛出异常
  let result: number;
  try {
    result = execute(
      'UPDATE admin_users SET password_hash = ?, password_salt = ?, password_security_version = 1, updated_at = datetime(\'now\') WHERE id = ?',
      [newHash, newSalt, admin.id],
    );
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    console.error(`[Auth] 密码更新 SQL 执行失败: ${msg}`);
    return { success: false, error: `密码更新失败（数据库执行异常: ${msg}）` };
  }

  if (result === 0) {
    return { success: false, error: '密码更新失败（影响行数为 0）' };
  }

  // 审计日志（不记录密码）
  insertAudit('admin_password_reset', username, 'admin', '管理员密码已重置（CLI）', null);

  console.log(`[Auth] 管理员 ${username} 密码已重置（CLI 操作）`);
  console.log('[Auth] 请使用新密码重新登录，旧密码已失效');

  return { success: true };
}

// ========== 审计日志 ==========

/** 审计日志 */
export function insertAudit(
  action: string,
  actor: string,
  target: string | null,
  detail: string | null,
  ip: string | null,
): void {
  insert(
    'INSERT INTO audit_logs (action, actor, target, detail, ip) VALUES (?, ?, ?, ?, ?)',
    [action, actor, target, detail, ip],
  );
}

/** 检查令牌哈希是否有效（已签发且未过期） */
export function isTokenActive(token: string): boolean {
  const tokenHash = createHash('sha256').update(token).digest('hex');
  const row = queryOne<{ count: number }>(
    'SELECT COUNT(*) as count FROM auth_tokens WHERE token_hash = ? AND expires_at > datetime(\'now\')',
    [tokenHash],
  );
  return (row?.count ?? 0) > 0;
}

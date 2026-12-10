/**
 * HMAC 签名验证工具
 * Muse A/B 发送事件时，使用各自的 hmac_secret 对请求体签名
 * 请求头：X-Muse-Identity, X-Muse-Timestamp, X-Muse-Nonce, X-Muse-Signature
 *
 * 签名算法：HMAC-SHA256(secret, "{identityKey}.{timestamp}.{nonce}.{rawBody}")
 * 防重放：时间戳 ±5 分钟 + nonce 原子占用（INSERT OR IGNORE + UNIQUE(nonce, identity_key)）
 *
 * 第五轮改进：
 *   1. 先验签，再原子占用 nonce —— 无效签名请求不再占用 nonce，防止 nonce_cache 膨胀
 *   2. 无效签名限速 —— 每身份失败次数超限后暂时拒绝，防止验签洪泛
 *   3. nonce_cache 容量上限 —— 超过上限时先清理，仍超限则拒绝新 nonce
 *   4. 并发防重放能力不变 —— 验签通过后仍以单条 INSERT OR IGNORE 原子占用 nonce
 *   5. 支持 HMAC 密钥吊销检查
 *   6. 提供 nonce 过期清理
 *
 * 第六轮改进（HMAC 限速 DoS 防护）：
 *   1. IP 预认证限速 —— 身份验证前按 IP 维度限制，防止 IP 洪泛
 *   2. IP+身份维度限速 —— 失败计数绑定来源 IP，攻击者不能跨 IP 锁定合法 Muse
 *   3. 全局资源保护 —— 限制全局总失败数，防止资源耗尽
 *   4. 限速顺序：IP 预认证 → 全局 → 身份验证 → IP+身份 → 验签
 *
 * 第八轮改进（全局限速 DoS 修复）：
 *   1. 移除全局硬阻断 —— 全局失败计数不再阻断合法 Muse 的验签请求
 *   2. 全局机制改为监控告警 —— 全局失败计数仅用于告警日志，不拒绝请求
 *   3. 验签成功仅清除当前 IP 的失败记录 —— 不清除全局计数或其他 IP 的记录
 *   4. 记录全局尝试速率 —— 用于监控，不阻断合法验证
 *   5. 限速顺序：IP 预认证 → 身份验证 → IP+身份 → 验签（全局仅监控）
 */
import { createHmac, timingSafeEqual, randomBytes } from 'node:crypto';
import { queryOne, execute } from '../db/database.js';
import { config } from '../config.js';
import { keyStore } from './keyStore.js';
import {
  isIpPreAuthLimited,
  recordIpPreAuthFailure,
  clearIpPreAuthFailures,
  isIpIdentityHmacLimited,
  recordIpIdentityHmacFailure,
  clearIpIdentityHmacFailures,
  isGlobalHmacFailureHigh,
  recordGlobalHmacFailure,
  clearGlobalHmacFailure,
  recordHmacAttempt,
} from './rateLimit.js';

export interface HmacResult {
  valid: boolean;
  reason?: string;
  identityKey?: string;
  /** 拒绝原因分类，用于审计 */
  rejectCategory?: 'ip_pre_auth' | 'identity' | 'revoked' | 'nonce_format' | 'timestamp' | 'ip_identity' | 'hmac_mismatch' | 'nonce_occupied' | 'nonce_cache_full' | 'key_not_found';
}

/**
 * 验证 HMAC 签名 + 原子占用 nonce
 *
 * 验证顺序（第八轮）：
 *   1. IP 预认证限速（身份验证前，防止 IP 洪泛）
 *   2. 记录全局尝试计数（仅监控，不阻断）
 *   3. 身份标识验证
 *   4. HMAC 密钥吊销检查
 *   5. nonce 格式检查
 *   6. 时间戳偏差检查
 *   7. IP+身份 HMAC 限速（验签前，防止跨 IP 锁定合法 Muse）
 *   8. HMAC 签名验证（先验签，再占用 nonce）
 *   9. 验签通过后原子占用 nonce
 *
 * 安全说明：
 *   - IP 预认证限速在身份验证前检查：即使身份不存在，IP 层面的失败也会被记录，
 *     防止攻击者用伪造身份洪泛。
 *   - IP+身份限速在验签前检查：失败计数绑定来源 IP，攻击者从 IP A 发送伪造 muse_a
 *     签名的失败不影响 IP B（合法 Muse A）的失败额度。
 *   - 全局失败计数仅用于监控告警，不阻断验证：第八轮修复，避免全局锁定导致合法
 *     Muse 无法通过验签、无法清除计数的死锁问题。
 *   - 先验签后占用 nonce：无效签名请求不产生 nonce 记录，攻击者无法通过大量无效签名
 *     撑爆 nonce_cache。验签通过后，nonce 以单条 INSERT OR IGNORE 原子占用，
 *     并发重复请求仍只有一个成功（防重放能力不变）。
 *   - 验签成功仅清除当前 IP 的预认证和 IP+身份失败计数，不清除全局计数或其他 IP 的记录。
 *
 * @param identityKey 请求头中的 Muse 身份标识
 * @param timestamp 请求头中的时间戳（秒）
 * @param nonce 请求头中的一次性随机字符串
 * @param signature 请求头中的签名
 * @param rawBody 原始请求体（UTF-8 字符串）
 * @param ip 请求来源 IP（来自 TCP 对端，不信任 X-Forwarded-For）
 */
export function verifyHmac(
  identityKey: string,
  timestamp: string,
  nonce: string,
  signature: string,
  rawBody: string,
  ip: string,
): HmacResult {
  // 1. IP 预认证限速（身份验证前，防止 IP 洪泛消耗资源）
  if (isIpPreAuthLimited(ip)) {
    return { valid: false, reason: '来源 IP 预认证失败次数过多，已暂时限制', identityKey, rejectCategory: 'ip_pre_auth' };
  }

  // 2. 记录全局尝试计数（仅监控，不阻断）
  // 当全局尝试速率超阈值时，记录告警日志，但不拒绝请求
  const attemptRateExceeded = recordHmacAttempt();
  if (attemptRateExceeded) {
    console.warn(`[HMAC] ⚠️ 全局 HMAC 验证尝试速率超阈值（${config.hmacAttemptRateMax}/分钟），持续监控中`);
  }

  // 3. 验证身份标识（仅查元数据，密钥从密钥库获取）
  const identity = queryOne<{
    identity_key: string;
    status: string;
    hmac_secret_revoked_at: string | null;
  }>(
    'SELECT identity_key, status, hmac_secret_revoked_at FROM muse_identities WHERE identity_key = ?',
    [identityKey],
  );

  if (!identity) {
    // 身份不存在：记录 IP 预认证失败和全局失败
    recordIpPreAuthFailure(ip);
    recordGlobalHmacFailure();
    return { valid: false, reason: `未知的身份标识: ${identityKey}`, rejectCategory: 'identity' };
  }

  // 4. 检查 HMAC 密钥是否被吊销
  if (identity.hmac_secret_revoked_at !== null) {
    recordIpPreAuthFailure(ip);
    recordGlobalHmacFailure();
    return { valid: false, reason: 'HMAC 密钥已被吊销', identityKey, rejectCategory: 'revoked' };
  }

  // 5. 检查必填字段
  if (!nonce) {
    return { valid: false, reason: '缺少 nonce 头', identityKey, rejectCategory: 'nonce_format' };
  }

  // nonce 格式检查（至少 8 字符，最多 128 字符）
  if (nonce.length < 8 || nonce.length > 128) {
    return { valid: false, reason: 'nonce 格式不合法（8-128字符）', identityKey, rejectCategory: 'nonce_format' };
  }

  // 6. 时间戳偏差检查（允许 5 分钟偏差）
  const now = Math.floor(Date.now() / 1000);
  const ts = parseInt(timestamp, 10);
  if (isNaN(ts) || Math.abs(now - ts) > 300) {
    return { valid: false, reason: '时间戳超出允许范围（±5分钟）', identityKey, rejectCategory: 'timestamp' };
  }

  // 7. IP+身份 HMAC 限速（验签前检查，失败计数绑定来源 IP）
  if (isIpIdentityHmacLimited(ip, identityKey)) {
    return { valid: false, reason: '该来源 IP 的 HMAC 验证失败次数过多，已暂时限制', identityKey, rejectCategory: 'ip_identity' };
  }

  // 8. 验证 HMAC 签名（先验签，再占用 nonce）
  const hmacSecret = keyStore.getHmacSecret(identityKey);
  if (!hmacSecret) {
    return { valid: false, reason: '密钥库中未找到该身份的 HMAC 密钥', identityKey, rejectCategory: 'key_not_found' };
  }

  const expected = createHmac('sha256', hmacSecret)
    .update(`${identityKey}.${timestamp}.${nonce}.${rawBody}`, 'utf8')
    .digest('hex');

  const expectedBuf = Buffer.from(expected, 'utf8');
  const receivedBuf = Buffer.from(signature, 'utf8');

  if (expectedBuf.length !== receivedBuf.length || !timingSafeEqual(expectedBuf, receivedBuf)) {
    // 验签失败：记录 IP 预认证、IP+身份、全局失败（不占用 nonce）
    recordIpPreAuthFailure(ip);
    recordIpIdentityHmacFailure(ip, identityKey);
    recordGlobalHmacFailure();

    // 全局失败计数仅用于监控告警，不阻断
    if (isGlobalHmacFailureHigh()) {
      console.warn(`[HMAC] ⚠️ 全局 HMAC 失败计数已达 ${config.hmacGlobalMax}，持续监控中（不阻断合法验证）`);
    }

    return { valid: false, reason: 'HMAC 签名不匹配', identityKey, rejectCategory: 'hmac_mismatch' };
  }

  // 验签成功：清除当前 IP 的预认证和 IP+身份失败计数
  // 第八轮：不清除全局计数（全局仅监控用，由窗口过期自然清除）
  // 不清除其他 IP 的失败记录
  clearIpPreAuthFailures(ip);
  clearIpIdentityHmacFailures(ip, identityKey);

  // 9. 验签通过后，原子占用 nonce
  // nonce_cache 容量检查：超过上限时先清理过期记录，仍超限则拒绝
  if (getNonceCacheCount() >= config.nonceCacheMaxRows) {
    cleanupExpiredNonces();
    if (getNonceCacheCount() >= config.nonceCacheMaxRows) {
      return { valid: false, reason: 'nonce 缓存已满，请稍后再试', identityKey, rejectCategory: 'nonce_cache_full' };
    }
  }

  // execute() 返回 changes（影响行数）：
  // - (nonce, identity_key) 不存在 → 插入成功，changes = 1
  // - 已存在 → INSERT OR IGNORE 忽略，changes = 0
  // 并发请求中只有一个能成功占用，其余返回 changes = 0
  const occupyResult = execute(
    'INSERT OR IGNORE INTO nonce_cache (nonce, identity_key) VALUES (?, ?)',
    [nonce, identityKey],
  );

  if (occupyResult === 0) {
    // nonce 已被使用（并发请求或重放），拒绝
    return { valid: false, reason: 'nonce 已被使用（防重放）', identityKey, rejectCategory: 'nonce_occupied' };
  }

  return { valid: true, identityKey };
}

/**
 * 生成 nonce（供模拟客户端使用）
 */
export function generateNonce(): string {
  return randomBytes(16).toString('hex');
}

/**
 * 生成 HMAC 签名（供模拟客户端使用）
 */
export function generateHmac(
  identityKey: string,
  timestamp: string,
  nonce: string,
  rawBody: string,
  secret: string,
): string {
  return createHmac('sha256', secret)
    .update(`${identityKey}.${timestamp}.${nonce}.${rawBody}`, 'utf8')
    .digest('hex');
}

/**
 * 清理过期的 nonce 记录
 * 删除创建时间早于 nonceExpireSeconds 的 nonce 记录
 */
export function cleanupExpiredNonces(): number {
  const cutoff = new Date(Date.now() - config.nonceExpireSeconds * 1000).toISOString();
  const result = execute(
    'DELETE FROM nonce_cache WHERE created_at < ?',
    [cutoff],
  );
  if (result > 0) {
    console.log(`[HMAC] 清理了 ${result} 条过期 nonce 记录`);
  }
  return result;
}

/**
 * 获取 nonce 缓存中的记录数（用于测试验证和容量检查）
 */
export function getNonceCacheCount(): number {
  const row = queryOne<{ count: number }>('SELECT COUNT(*) as count FROM nonce_cache');
  return row?.count ?? 0;
}

/**
 * 获取指定 identity_key 和 nonce 的记录（用于测试验证）
 */
export function getNonceRecord(nonce: string, identityKey: string): { id: number; nonce: string; identity_key: string } | null {
  return queryOne<{ id: number; nonce: string; identity_key: string }>(
    'SELECT id, nonce, identity_key FROM nonce_cache WHERE nonce = ? AND identity_key = ?',
    [nonce, identityKey],
  );
}

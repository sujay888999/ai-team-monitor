/**
 * 速率限制服务
 *
 * 第五轮改进：
 *   1. 登录失败计数持久化（基于 login_attempts 表），重启后仍然有效
 *   2. 同时支持 IP+用户名 和全局失败限制
 *   3. Muse 数据入口限速（每身份每分钟请求数 + 批量大小限制）
 *   4. HMAC 无效签名限速（每身份失败次数限制，防止 nonce 洪泛）
 *
 * 第六轮改进（HMAC 限速 DoS 防护）：
 *   1. IP 预认证限速 —— 在身份验证前，按 IP 维度限制失败次数，防止 IP 洪泛
 *   2. IP+身份维度限速 —— 失败计数绑定来源 IP，攻击者不能跨 IP 锁定合法 Muse
 *   3. 全局资源保护 —— 限制全局总失败数，防止资源耗尽
 *
 * 第八轮改进（全局限速 DoS 修复）：
 *   1. 移除全局硬阻断 —— 全局失败计数不再阻断合法 Muse 的验签请求
 *   2. 全局机制改为监控告警 —— 全局失败计数仅用于监控和告警，不阻断验证
 *   3. Map 容量上限 —— IP 预认证和 IP+身份 Map 增加最大条目数限制
 *   4. 主动过期清理 —— 新增定时清理过期条目，防止 Map 无限增长
 *   5. 合法验签成功仅清除当前 IP 的失败记录，不清除其他 IP 或全局计数
 *   6. 拒绝原因分类记录 —— 不同限速维度返回不同的拒绝原因，便于审计
 *
 * 不信任未经验证的 X-Forwarded-For：调用方传入的 ip 必须来自 TCP 对端
 * （Fastify 默认 trustProxy=false，request.ip 不采信请求头）。
 */
import { insert, queryOne, execute } from '../db/database.js';
import { config } from '../config.js';

// ========== 登录限速（持久化） ==========

/**
 * 检查登录是否被限制（IP+用户名 + 全局）
 * 基于 login_attempts 表，重启后仍然有效。
 */
export function isLoginBlocked(ip: string, username: string): boolean {
  const windowSeconds = Math.floor(config.loginBlockWindowMs / 1000);

  // IP + 用户名维度
  const row = queryOne<{ count: number }>(
    `SELECT COUNT(*) as count FROM login_attempts
     WHERE ip = ? AND username = ? AND success = 0 AND created_at >= datetime('now', ?)`,
    [ip, username, `-${windowSeconds} seconds`],
  );
  if ((row?.count ?? 0) >= config.maxLoginFailures) {
    return true;
  }

  // 全局维度
  const globalRow = queryOne<{ count: number }>(
    `SELECT COUNT(*) as count FROM login_attempts
     WHERE success = 0 AND created_at >= datetime('now', ?)`,
    [`-${windowSeconds} seconds`],
  );
  if ((globalRow?.count ?? 0) >= config.maxGlobalLoginFailures) {
    return true;
  }

  return false;
}

/**
 * 记录登录尝试（持久化到 login_attempts 表）
 */
export function recordLoginAttempt(ip: string, username: string, success: boolean): void {
  try {
    insert(
      'INSERT INTO login_attempts (ip, username, success) VALUES (?, ?, ?)',
      [ip, username, success ? 1 : 0],
    );
  } catch {
    // 忽略数据库写入失败（限速不因审计写入失败而中断）
  }
}

/**
 * 清除某 IP+用户名的失败记录（登录成功后调用，持久化清除）
 */
export function clearLoginFailures(ip: string, username: string): void {
  execute(
    'DELETE FROM login_attempts WHERE ip = ? AND username = ? AND success = 0',
    [ip, username],
  );
}

// ========== HMAC 失败限速（第八轮：IP 预认证 + IP+身份，全局改为监控） ==========

interface FailRecord {
  count: number;
  firstFailAt: number;
}

/** IP 预认证失败记录：ip → { count, firstFailAt } */
const ipPreAuthFailures = new Map<string, FailRecord>();

/** IP+身份 失败记录：`${ip}:${identityKey}` → { count, firstFailAt } */
const ipIdentityFailures = new Map<string, FailRecord>();

/** 全局失败记录（仅用于监控告警，不阻断验证） */
let globalHmacFailure: FailRecord | null = null;

/** 全局验证尝试计数（用于速率监控，不阻断合法验证） */
let globalHmacAttempts: { count: number; windowStart: number } = { count: 0, windowStart: 0 };

/**
 * 检查某 IP 的预认证失败是否超限
 * 在身份验证前调用，防止 IP 洪泛消耗资源。
 */
export function isIpPreAuthLimited(ip: string): boolean {
  const rec = ipPreAuthFailures.get(ip);
  if (!rec) return false;
  if (Date.now() - rec.firstFailAt > config.hmacIpPreAuthWindowMs) {
    ipPreAuthFailures.delete(ip);
    return false;
  }
  return rec.count >= config.hmacIpPreAuthMax;
}

/**
 * 记录一次 IP 预认证失败
 * Map 达到容量上限时，驱逐最旧的条目，防止无限增长。
 */
export function recordIpPreAuthFailure(ip: string): void {
  const now = Date.now();
  const rec = ipPreAuthFailures.get(ip);
  if (!rec || now - rec.firstFailAt > config.hmacIpPreAuthWindowMs) {
    // 检查容量上限
    if (ipPreAuthFailures.size >= config.rateLimitMapMaxEntries) {
      evictOldestEntries(ipPreAuthFailures, config.rateLimitMapMaxEntries);
    }
    ipPreAuthFailures.set(ip, { count: 1, firstFailAt: now });
  } else {
    rec.count++;
  }
}

/**
 * 清除某 IP 的预认证失败记录（验签成功后调用）
 * 仅清除当前 IP 的记录，不影响其他 IP。
 */
export function clearIpPreAuthFailures(ip: string): void {
  ipPreAuthFailures.delete(ip);
}

/**
 * 检查某 IP+身份的 HMAC 失败是否超限
 * 在身份验证后、验签前调用。
 * 失败计数绑定来源 IP，攻击者不能跨 IP 锁定合法 Muse。
 */
export function isIpIdentityHmacLimited(ip: string, identityKey: string): boolean {
  const key = `${ip}:${identityKey}`;
  const rec = ipIdentityFailures.get(key);
  if (!rec) return false;
  if (Date.now() - rec.firstFailAt > config.hmacIpIdentityWindowMs) {
    ipIdentityFailures.delete(key);
    return false;
  }
  return rec.count >= config.hmacIpIdentityMax;
}

/**
 * 记录一次 IP+身份 HMAC 验签失败
 * Map 达到容量上限时，驱逐最旧的条目，防止无限增长。
 */
export function recordIpIdentityHmacFailure(ip: string, identityKey: string): void {
  const key = `${ip}:${identityKey}`;
  const now = Date.now();
  const rec = ipIdentityFailures.get(key);
  if (!rec || now - rec.firstFailAt > config.hmacIpIdentityWindowMs) {
    // 检查容量上限
    if (ipIdentityFailures.size >= config.rateLimitMapMaxEntries) {
      evictOldestEntries(ipIdentityFailures, config.rateLimitMapMaxEntries);
    }
    ipIdentityFailures.set(key, { count: 1, firstFailAt: now });
  } else {
    rec.count++;
  }
}

/**
 * 清除某 IP+身份的 HMAC 失败记录（验签成功后调用）
 * 仅清除当前 IP+身份的记录，不影响其他 IP。
 */
export function clearIpIdentityHmacFailures(ip: string, identityKey: string): void {
  ipIdentityFailures.delete(`${ip}:${identityKey}`);
}

/**
 * 全局失败计数检查 —— 仅用于监控告警，不阻断验证
 *
 * 第八轮：全局失败计数不再阻断合法 Muse 的验签请求。
 * 此函数仅返回当前全局失败是否超阈值，供调用方记录告警日志，
 * 不用于拒绝请求。
 */
export function isGlobalHmacFailureHigh(): boolean {
  if (!globalHmacFailure) return false;
  if (Date.now() - globalHmacFailure.firstFailAt > config.hmacGlobalWindowMs) {
    globalHmacFailure = null;
    return false;
  }
  return globalHmacFailure.count >= config.hmacGlobalMax;
}

/**
 * 记录一次全局 HMAC 失败（监控用，不阻断验证）
 */
export function recordGlobalHmacFailure(): void {
  const now = Date.now();
  if (!globalHmacFailure || now - globalHmacFailure.firstFailAt > config.hmacGlobalWindowMs) {
    globalHmacFailure = { count: 1, firstFailAt: now };
  } else {
    globalHmacFailure.count++;
  }
}

/**
 * 清除全局 HMAC 失败记录
 *
 * 第八轮：此函数不再在验签成功后调用。
 * 全局计数仅用于监控告警，由窗口过期自然清除。
 * 保留此函数供测试和手动清除使用。
 */
export function clearGlobalHmacFailure(): void {
  globalHmacFailure = null;
}

/**
 * 向后兼容别名 —— 原 isGlobalHmacLimited
 *
 * 第八轮：全局失败计数不再阻断验证，此函数保留为别名以兼容旧测试。
 * 行为与 isGlobalHmacFailureHigh() 相同，仅返回是否超阈值，不用于拒绝请求。
 */
export const isGlobalHmacLimited = isGlobalHmacFailureHigh;

/**
 * 记录一次 HMAC 验证尝试（用于全局速率监控）
 *
 * 第八轮：全局尝试计数用于监控和告警，不阻断合法验证。
 * 当尝试速率超过阈值时，返回 true 供调用方记录告警，
 * 但不拒绝请求。
 */
export function recordHmacAttempt(): boolean {
  const now = Date.now();
  if (now - globalHmacAttempts.windowStart > 60000) {
    globalHmacAttempts = { count: 1, windowStart: now };
    return false;
  }
  globalHmacAttempts.count++;
  return globalHmacAttempts.count > config.hmacAttemptRateMax;
}

/**
 * 驱逐 Map 中最旧的条目
 * 按 firstFailAt 排序，移除最旧的条目直到 Map 大小低于上限。
 */
function evictOldestEntries(map: Map<string, FailRecord>, maxEntries: number): void {
  const entries = Array.from(map.entries());
  entries.sort((a, b) => a[1].firstFailAt - b[1].firstFailAt);
  const toRemove = entries.length - maxEntries + 1;
  for (let i = 0; i < toRemove && i < entries.length; i++) {
    map.delete(entries[i][0]);
  }
}

/**
 * 主动清理过期条目
 *
 * 遍历两个 Map，删除所有已过期的条目。
 * 由定时任务调用，防止 Map 中积累大量已过期的条目。
 *
 * @returns 清理的条目总数
 */
export function cleanupExpiredRateLimitEntries(): number {
  const now = Date.now();
  let removed = 0;

  // 清理 IP 预认证 Map
  for (const [key, rec] of ipPreAuthFailures) {
    if (now - rec.firstFailAt > config.hmacIpPreAuthWindowMs) {
      ipPreAuthFailures.delete(key);
      removed++;
    }
  }

  // 清理 IP+身份 Map
  for (const [key, rec] of ipIdentityFailures) {
    if (now - rec.firstFailAt > config.hmacIpIdentityWindowMs) {
      ipIdentityFailures.delete(key);
      removed++;
    }
  }

  // 清理过期的全局计数
  if (globalHmacFailure && now - globalHmacFailure.firstFailAt > config.hmacGlobalWindowMs) {
    globalHmacFailure = null;
    removed++;
  }

  if (removed > 0) {
    console.log(`[RateLimit] 清理了 ${removed} 条过期限速记录`);
  }

  return removed;
}

// ========== Muse 数据入口限速（内存固定窗口） ==========

interface MuseEventCounter {
  count: number;
  windowStart: number;
}

const museEventCounters = new Map<string, MuseEventCounter>();

/**
 * 检查并记录 Muse 数据入口请求（固定窗口：每分钟）
 * @returns true 表示允许，false 表示已超限
 */
export function checkMuseEventRate(identityKey: string): boolean {
  const now = Date.now();
  const rec = museEventCounters.get(identityKey);
  if (!rec || now - rec.windowStart >= 60000) {
    // 新窗口
    museEventCounters.set(identityKey, { count: 1, windowStart: now });
    return true;
  }
  if (rec.count >= config.museEventMaxPerMinute) {
    return false;
  }
  rec.count++;
  return true;
}

/**
 * 获取当前限速 Map 的条目数（用于测试和监控）
 */
export function getRateLimitMapStats(): {
  ipPreAuthEntries: number;
  ipIdentityEntries: number;
  globalFailureActive: boolean;
} {
  return {
    ipPreAuthEntries: ipPreAuthFailures.size,
    ipIdentityEntries: ipIdentityFailures.size,
    globalFailureActive: globalHmacFailure !== null,
  };
}

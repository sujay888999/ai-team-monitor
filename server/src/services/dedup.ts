/**
 * 事件去重服务
 * 使用 dedup_cache 表 + events 表的 event_id UNIQUE 约束实现双重去重
 */
import { insert, queryOne, execute } from '../db/database.js';

export interface DedupResult {
  accepted: boolean;
  reason?: string;
  eventId?: string;
}

/**
 * 检查事件是否重复
 * @param eventId 客户端生成的唯一事件ID
 * @param identityKey 身份标识
 */
export function checkDuplicate(eventId: string, identityKey: string): DedupResult {
  // 检查 dedup_cache
  const cached = queryOne<{ event_id: string; identity_key: string }>(
    'SELECT event_id, identity_key FROM dedup_cache WHERE event_id = ?',
    [eventId],
  );

  if (cached) {
    // 确认是同一身份的事件
    if (cached.identity_key === identityKey) {
      return { accepted: false, reason: '重复事件（dedup_cache 命中）', eventId };
    }
    // 不同身份使用相同 event_id，也视为重复（全局去重）
    return { accepted: false, reason: '重复事件（全局 event_id 冲突）', eventId };
  }

  // 检查 events 表
  const existing = queryOne<{ event_id: string }>(
    'SELECT event_id FROM events WHERE event_id = ?',
    [eventId],
  );

  if (existing) {
    // 补写入 dedup_cache
    execute(
      'INSERT OR IGNORE INTO dedup_cache (event_id, identity_key) VALUES (?, ?)',
      [eventId, identityKey],
    );
    return { accepted: false, reason: '重复事件（events 表命中）', eventId };
  }

  return { accepted: true, eventId };
}

/**
 * 去重后缓存事件ID
 */
export function cacheEventId(eventId: string, identityKey: string): void {
  execute(
    'INSERT OR IGNORE INTO dedup_cache (event_id, identity_key) VALUES (?, ?)',
    [eventId, identityKey],
  );
}

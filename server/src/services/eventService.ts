/**
 * 事件服务
 * 处理事件接收、存储、推送
 * 写入操作使用事务保证原子性
 */
import { insert, queryAll, queryOne, transaction } from '../db/database.js';
import { checkDuplicate, cacheEventId } from './dedup.js';
import { insertAudit } from './auth.js';

export interface ReceivedEvent {
  eventId: string;
  identityKey: string;
  eventType: string;
  payload: Record<string, unknown>;
  isDemo: boolean;
}

export interface EventResult {
  accepted: boolean;
  reason?: string;
  event?: {
    id: number;
    eventId: string;
    identityKey: string;
    eventType: string;
    receivedAt: string;
  };
}

/**
 * 接收并存储事件（事务写入）
 */
export function receiveEvent(event: ReceivedEvent): EventResult {
  // 去重检查（在事务外进行快速预检）
  const dedup = checkDuplicate(event.eventId, event.identityKey);
  if (!dedup.accepted) {
    return { accepted: false, reason: dedup.reason, event: dedup.eventId ? { eventId: dedup.eventId } as any : undefined };
  }

  // 事务内写入：insert events + cacheEventId + audit，保证原子性
  try {
    const eventRowId = transaction(() => {
      // 二次去重检查（防止并发竞态）
      const dup = checkDuplicate(event.eventId, event.identityKey);
      if (!dup.accepted) {
        return { accepted: false, reason: dup.reason };
      }

      const payloadStr = JSON.stringify(event.payload);
      const id = insert(
        `INSERT INTO events (event_id, identity_key, event_type, payload, is_demo) VALUES (?, ?, ?, ?, ?)`,
        [event.eventId, event.identityKey, event.eventType, payloadStr, event.isDemo ? 1 : 0],
      );

      // 缓存去重
      cacheEventId(event.eventId, event.identityKey);

      // 审计
      insertAudit(
        'event_received',
        event.identityKey,
        `event_id=${event.eventId}, type=${event.eventType}`,
        null,
        '127.0.0.1',
      );

      return { accepted: true, id };
    });

    if (!eventRowId.accepted) {
      return { accepted: false, reason: eventRowId.reason };
    }

    return {
      accepted: true,
      event: {
        id: eventRowId.id ?? 0,
        eventId: event.eventId,
        identityKey: event.identityKey,
        eventType: event.eventType,
        receivedAt: new Date().toISOString(),
      },
    };
  } catch (err) {
    // 可能是 UNIQUE 约束冲突（并发竞态）
    const msg = err instanceof Error ? err.message : String(err);
    if (msg.includes('UNIQUE') || msg.includes('constraint')) {
      return { accepted: false, reason: '重复事件（并发写入冲突）' };
    }
    throw err;
  }
}

/** 获取最近事件（用于时间线） */
export function getRecentEvents(limit = 100, identityKey?: string): Array<{
  id: number;
  eventId: string;
  identityKey: string;
  eventType: string;
  payload: string;
  receivedAt: string;
  isDemo: boolean;
}> {
  if (identityKey) {
    return queryAll(
      `SELECT id, event_id as eventId, identity_key as identityKey, event_type as eventType, payload, received_at as receivedAt, is_demo as isDemo
       FROM events WHERE identity_key = ? ORDER BY received_at DESC LIMIT ?`,
      [identityKey, limit],
    );
  }
  return queryAll(
    `SELECT id, event_id as eventId, identity_key as identityKey, event_type as eventType, payload, received_at as receivedAt, is_demo as isDemo
     FROM events ORDER BY received_at DESC LIMIT ?`,
    [limit],
  );
}

/** 根据 ID 获取事件 */
export function getEventById(eventId: string): Record<string, unknown> | null {
  return queryOne<Record<string, unknown>>(
    `SELECT id, event_id as eventId, identity_key as identityKey, event_type as eventType, payload, received_at as receivedAt, is_demo as isDemo
     FROM events WHERE event_id = ?`,
    [eventId],
  );
}

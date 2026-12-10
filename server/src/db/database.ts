/**
 * SQLite 数据库连接管理
 * 使用 Node.js 内置 node:sqlite（Node 22+），避免 better-sqlite3 原生编译问题
 * 数据库文件位于 D:\AI-Team-Monitor\data\monitor.db
 */
import { DatabaseSync } from 'node:sqlite';
import { mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const DATA_DIR = join(__dirname, '..', '..', '..', 'data');
const DB_PATH = join(DATA_DIR, 'monitor.db');

mkdirSync(DATA_DIR, { recursive: true });

export const dbPath = DB_PATH;
export const dataDir = DATA_DIR;

let db: DatabaseSync | null = null;

export function getDb(): DatabaseSync {
  if (!db) {
    db = new DatabaseSync(DB_PATH);
    db.exec('PRAGMA journal_mode = WAL;');
    db.exec('PRAGMA foreign_keys = ON;');
    console.log(`[DB] SQLite 数据库已打开: ${DB_PATH}`);
  }
  return db;
}

export function closeDb(): void {
  if (db) {
    db.close();
    db = null;
    console.log('[DB] 数据库已关闭');
  }
}

/** 执行查询并返回所有行 */
export function queryAll<T = Record<string, unknown>>(sql: string, params: (string | number | null)[] = []): T[] {
  const db = getDb();
  const stmt = db.prepare(sql);
  return stmt.all(...params) as T[];
}

/** 执行查询并返回第一行 */
export function queryOne<T = Record<string, unknown>>(sql: string, params: (string | number | null)[] = []): T | null {
  const rows = queryAll<T>(sql, params);
  return rows[0] ?? null;
}

/** 执行写入操作，返回影响行数 */
export function execute(sql: string, params: (string | number | null)[] = []): number {
  const db = getDb();
  const stmt = db.prepare(sql);
  const result = stmt.run(...params);
  return Number(result.changes ?? 0);
}

/** 插入数据并返回 lastInsertRowid */
export function insert(sql: string, params: (string | number | null)[] = []): number {
  const db = getDb();
  const stmt = db.prepare(sql);
  const result = stmt.run(...params);
  return Number(result.lastInsertRowid ?? 0);
}

/**
 * 在事务中执行操作
 * 自动 BEGIN / COMMIT，出错时 ROLLBACK
 */
export function transaction<T>(fn: () => T): T {
  const database = getDb();
  database.exec('BEGIN');
  try {
    const result = fn();
    database.exec('COMMIT');
    return result;
  } catch (err) {
    database.exec('ROLLBACK');
    throw err;
  }
}

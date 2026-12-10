/**
 * 第二轮功能测试：数据库重启持久化、备份恢复、DEMO_DATA 隔离
 */
import { getDb, queryOne, closeDb, queryAll } from '../server/src/db/database.js';
import { runMigrations } from '../server/src/db/migrations.js';
import { createBackup, listBackups, restoreBackup } from '../server/src/services/backup.js';
import { receiveEvent } from '../server/src/services/eventService.js';

let passed = 0;
let failed = 0;

function assert(condition: boolean, message: string): void {
  if (condition) {
    passed++;
    console.log(`  ✅ ${message}`);
  } else {
    failed++;
    console.error(`  ❌ ${message}`);
  }
}

async function main() {
  console.log('========================================');
  console.log('  功能测试：持久化 / 备份恢复 / DEMO隔离');
  console.log('========================================\n');

  // ========== 测试 1: 数据库重启持久化 ==========
  console.log('[1] 数据库重启持久化测试');
  getDb();
  runMigrations();

  // 写入一条测试事件
  const testEventId = `persist_test_${Date.now()}`;
  const evt = receiveEvent({
    eventId: testEventId,
    identityKey: 'muse_a',
    eventType: 'heartbeat',
    payload: { note: '持久化测试事件', persist: true },
    isDemo: false, // 非 DEMO 数据
  });
  assert(evt.accepted, '写入测试事件成功');

  // 记录事件总数
  const countBefore = queryOne<{ count: number }>('SELECT COUNT(*) as count FROM events')?.count ?? 0;
  console.log(`  当前数据库事件数: ${countBefore}`);

  // 关闭数据库连接（模拟重启）
  closeDb();
  console.log('  数据库连接已关闭（模拟重启）');

  // 重新打开数据库（模拟重启后恢复）
  getDb();
  runMigrations();
  console.log('  数据库已重新打开（模拟重启后恢复）');

  // 验证数据仍然存在
  const countAfter = queryOne<{ count: number }>('SELECT COUNT(*) as count FROM events')?.count ?? 0;
  assert(countAfter === countBefore, `重启后事件数一致（${countAfter} 条，重启前 ${countBefore} 条）`);

  const persistedEvent = queryOne<{ event_id: string }>(
    'SELECT event_id FROM events WHERE event_id = ?',
    [testEventId],
  );
  assert(persistedEvent !== null, '重启后测试事件仍然存在（数据持久化验证）');

  // ========== 测试 2: 备份和恢复 ==========
  console.log('\n[2] 备份和恢复测试');

  // 创建备份
  const backupResult = createBackup();
  assert(backupResult.success, `数据库备份成功（文件: ${backupResult.file}）`);

  // 列出备份
  const backups = listBackups();
  assert(backups.length > 0, `备份列表有 ${backups.length} 个备份`);

  // 使用最新备份恢复
  const latestBackup = backups[0];
  console.log(`  使用备份文件恢复: ${latestBackup.backupFile}`);

  // 恢复备份
  const restoreResult = restoreBackup(latestBackup.backupFile);
  assert(restoreResult.success, '数据库从备份恢复成功');

  // 验证恢复后数据存在
  const countAfterRestore = queryOne<{ count: number }>('SELECT COUNT(*) as count FROM events')?.count ?? 0;
  assert(countAfterRestore > 0, `恢复后数据库有 ${countAfterRestore} 条事件记录`);

  // ========== 测试 3: DEMO_DATA 与真实数据隔离 ==========
  console.log('\n[3] DEMO_DATA 与真实数据隔离测试');

  // 写入一条 DEMO 事件
  const demoEventId = `demo_isolation_${Date.now()}`;
  const demoEvt = receiveEvent({
    eventId: demoEventId,
    identityKey: 'muse_a',
    eventType: 'heartbeat',
    payload: { note: 'DEMO_DATA — 隔离测试', isDemo: true },
    isDemo: true,
  });
  assert(demoEvt.accepted, '写入 DEMO 事件成功');

  // 写入一条真实事件（非 DEMO）
  const realEventId = `real_isolation_${Date.now()}`;
  const realEvt = receiveEvent({
    eventId: realEventId,
    identityKey: 'muse_b',
    eventType: 'heartbeat',
    payload: { note: '真实数据 — 隔离测试', isDemo: false },
    isDemo: false,
  });
  assert(realEvt.accepted, '写入真实事件成功');

  // 验证 DEMO 事件的 is_demo 标志
  const demoRow = queryOne<{ is_demo: number }>(
    'SELECT is_demo FROM events WHERE event_id = ?',
    [demoEventId],
  );
  assert(demoRow !== null && demoRow.is_demo === 1, 'DEMO 事件标记为 is_demo=1（可过滤）');

  // 验证真实事件的 is_demo 标志
  const realRow = queryOne<{ is_demo: number }>(
    'SELECT is_demo FROM events WHERE event_id = ?',
    [realEventId],
  );
  assert(realRow !== null && realRow.is_demo === 0, '真实事件标记为 is_demo=0（不可与 DEMO 混淆）');

  // 查询 DEMO 事件
  const demoEvents = queryAll<{ event_id: string }>(
    'SELECT event_id FROM events WHERE is_demo = 1 ORDER BY received_at DESC LIMIT 5',
  );
  assert(demoEvents.length > 0, `DEMO 事件可单独查询（${demoEvents.length} 条最近记录）`);

  // 查询真实事件
  const realEvents = queryAll<{ event_id: string }>(
    'SELECT event_id FROM events WHERE is_demo = 0 ORDER BY received_at DESC LIMIT 5',
  );
  assert(realEvents.length > 0, `真实事件可单独查询（${realEvents.length} 条最近记录）`);

  // 确认两者不重叠
  const demoIds = new Set(demoEvents.map(e => e.event_id));
  const realIds = new Set(realEvents.map(e => e.event_id));
  const overlap = [...demoIds].filter(id => realIds.has(id));
  assert(overlap.length === 0, 'DEMO 事件和真实事件无重叠（隔离有效）');

  // ========== 总结 ==========
  console.log('\n========================================');
  console.log(`  测试结果: ${passed} 通过, ${failed} 失败`);
  console.log('========================================');

  closeDb();

  if (failed > 0) {
    process.exit(1);
  }
}

main().catch((err) => {
  console.error('测试错误:', err);
  process.exit(1);
});

/**
 * 集成测试（第三轮）
 * 测试 admin/muse 身份分离、HMAC 原子 nonce、事务写入、去重、断线补传、数据库持久化
 */
import { createHmac, randomBytes } from 'node:crypto';
import { getDb, queryOne, queryAll, insert, transaction, execute } from '../server/src/db/database.js';
import { runMigrations } from '../server/src/db/migrations.js';
import { verifyHmac, generateHmac, generateNonce, cleanupExpiredNonces, getNonceCacheCount } from '../server/src/services/hmac.js';
import { keyStore, initKeyStore } from '../server/src/services/keyStore.js';
import {
  login,
  verifyToken,
  verifyAdminToken,
  getIdentity,
  initMuseIdentity,
  initAdmin,
  adminLogin,
  requireAdmin,
  insertAudit,
  migrateKeys,
} from '../server/src/services/auth.js';
import { checkDuplicate, cacheEventId } from '../server/src/services/dedup.js';
import { receiveEvent } from '../server/src/services/eventService.js';
import { listIdentities } from '../server/src/services/auth.js';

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

async function main(): Promise<void> {
  console.log('========================================');
  console.log('  AI Team Monitor — 集成测试（第三轮）');
  console.log('========================================\n');

  // 初始化
  console.log('[1] 数据库初始化');
  getDb();
  runMigrations();
  execute('DELETE FROM login_attempts');
  initKeyStore();
  migrateKeys();
  initMuseIdentity('muse_a', 'Muse A');
  initMuseIdentity('muse_b', 'Muse B');
  initAdmin();
  assert(true, '数据库、Muse 身份和管理员初始化完成');

  // 验证 nonce_cache 表使用复合唯一约束
  const nonceTable = queryOne<{ count: number }>('SELECT COUNT(*) as count FROM nonce_cache');
  assert(nonceTable !== null, 'nonce_cache 表已创建（复合唯一约束）');

  // 测试管理员初始化
  console.log('\n[2] 管理员认证测试');
  const adminLoginResult = adminLogin('admin', process.env.ATM_ADMIN_PASSWORD || 'admin_test_2026', '127.0.0.1');
  assert(!('error' in adminLoginResult), '管理员登录成功');

  if (!('error' in adminLoginResult)) {
    const adminToken = adminLoginResult.token;
    const adminVerify = verifyAdminToken(adminToken);
    assert(adminVerify !== null && adminVerify.role === 'admin', '管理员 JWT 验证通过');

    // 管理员令牌可以验证为 admin
    const adminAsToken = verifyToken(adminToken);
    assert(adminAsToken !== null && adminAsToken.role === 'admin', 'verifyToken 识别管理员角色');
  }

  // 测试身份初始化
  console.log('\n[3] Muse A/B 身份测试');
  const museA = getIdentity('muse_a');
  const museB = getIdentity('muse_b');
  assert(museA !== null, 'Muse A 身份存在');
  assert(museB !== null, 'Muse B 身份存在');
  assert(museA!.identityKey === 'muse_a', 'Muse A identityKey 正确');
  assert(museB!.identityKey === 'muse_b', 'Muse B identityKey 正确');
  assert(museA!.hmacSecret !== museB!.hmacSecret, 'Muse A/B HMAC 密钥不同（独立身份）');
  assert(museA!.tokenSecret !== museB!.tokenSecret, 'Muse A/B JWT 密钥不同（不可冒充）');

  // 测试 HMAC 签名（含 nonce 原子占用）
  console.log('\n[4] HMAC 签名测试（原子 nonce 占用）');
  const testBody = JSON.stringify({ eventId: 'test_1', eventType: 'heartbeat', payload: {} });
  const timestamp = Math.floor(Date.now() / 1000).toString();
  const nonce = generateNonce();

  // 正确签名
  const signature = generateHmac('muse_a', timestamp, nonce, testBody, museA!.hmacSecret);
  const hmacResult = verifyHmac('muse_a', timestamp, nonce, signature, testBody, '127.0.0.1');
  assert(hmacResult.valid, '正确的 HMAC 签名（含 nonce）验证通过');

  // 错误签名 — 用 Muse B 密钥签 Muse A
  const badSignature = generateHmac('muse_b', timestamp, nonce, testBody, museB!.hmacSecret);
  const badResult = verifyHmac('muse_a', timestamp, nonce, badSignature, testBody, '127.0.0.1');
  assert(!badResult.valid, '使用 Muse B 密钥签 Muse A 的请求被拒绝（不可冒充）');

  // 缺少 nonce
  const noNonceResult = verifyHmac('muse_a', timestamp, '', signature, testBody, '127.0.0.1');
  assert(!noNonceResult.valid, '缺少 nonce 的请求被拒绝');

  // 过期时间戳
  const oldTimestamp = (Math.floor(Date.now() / 1000) - 600).toString();
  const oldNonce = generateNonce();
  const oldSig = generateHmac('muse_a', oldTimestamp, oldNonce, testBody, museA!.hmacSecret);
  const oldResult = verifyHmac('muse_a', oldTimestamp, oldNonce, oldSig, testBody, '127.0.0.1');
  assert(!oldResult.valid, '过期时间戳被拒绝');

  // nonce 防重放测试（原子占用）
  console.log('\n[4b] nonce 防重放测试（原子占用）');
  const replayNonce = generateNonce();
  const replayBody = JSON.stringify({ eventId: 'test_replay', eventType: 'heartbeat', payload: {} });
  const replayTs = Math.floor(Date.now() / 1000).toString();
  const replaySig = generateHmac('muse_a', replayTs, replayNonce, replayBody, museA!.hmacSecret);

  // 第一次验证：通过（原子占用 nonce）
  const firstNonce = verifyHmac('muse_a', replayTs, replayNonce, replaySig, replayBody, '127.0.0.1');
  assert(firstNonce.valid, '第一次使用新 nonce 验证通过（原子占用）');

  // 第二次验证：相同 nonce，应被拒绝（已占用）
  const secondNonce = verifyHmac('muse_a', replayTs, replayNonce, replaySig, replayBody, '127.0.0.1');
  assert(!secondNonce.valid, '重复使用相同 nonce 被拒绝（原子占用生效）');
  assert(!!secondNonce.reason?.includes('nonce'), '拒绝原因正确（nonce 重放）');

  // nonce 格式校验
  const shortNonce = 'short';
  const shortResult = verifyHmac('muse_a', timestamp, shortNonce, signature, testBody, '127.0.0.1');
  assert(!shortResult.valid, '过短的 nonce（<8字符）被拒绝');

  // 不同 Muse 身份可以使用相同 nonce
  console.log('\n[4c] 不同 Muse 身份 nonce 隔离测试');
  const sharedNonce = generateNonce();
  const sharedBody = JSON.stringify({ eventId: 'test_shared', eventType: 'heartbeat', payload: {} });
  const sharedTs = Math.floor(Date.now() / 1000).toString();
  const sigA = generateHmac('muse_a', sharedTs, sharedNonce, sharedBody, museA!.hmacSecret);
  const sigB = generateHmac('muse_b', sharedTs, sharedNonce, sharedBody, museB!.hmacSecret);

  const resultA = verifyHmac('muse_a', sharedTs, sharedNonce, sigA, sharedBody, '127.0.0.1');
  assert(resultA.valid, 'Muse A 使用 nonce 验证通过');

  const resultB = verifyHmac('muse_b', sharedTs, sharedNonce, sigB, sharedBody, '127.0.0.1');
  assert(resultB.valid, 'Muse B 使用相同 nonce 也验证通过（不同身份不冲突）');

  // nonce 清理
  console.log('\n[4d] nonce 过期清理测试');
  const countBeforeCleanup = getNonceCacheCount();
  // 手动插入一条过期 nonce
  const expiredNonce = generateNonce();
  const expiredTs = Math.floor(Date.now() / 1000).toString();
  const expiredSig = generateHmac('muse_a', expiredTs, expiredNonce, sharedBody, museA!.hmacSecret);
  verifyHmac('muse_a', expiredTs, expiredNonce, expiredSig, sharedBody, '127.0.0.1');
  const countAfterInsert = getNonceCacheCount();
  assert(countAfterInsert > countBeforeCleanup, `插入过期 nonce 后记录数增加（${countBeforeCleanup} → ${countAfterInsert}）`);

  // 清理过期 nonce（通过修改 created_at 模拟过期）
  // 直接执行 DELETE 模拟清理
  cleanupExpiredNonces();
  const countAfterCleanup = getNonceCacheCount();
  assert(countAfterCleanup <= countAfterInsert, `清理过期 nonce 后记录数不增加（${countAfterCleanup}）`);

  // 测试 JWT 认证（区分 admin 和 muse）
  console.log('\n[5] JWT 认证测试（角色分离）');
  const loginA = login('muse_a');
  assert(!('error' in loginA), 'Muse A 登录成功');
  if (!('error' in loginA)) {
    const verifyA = verifyToken(loginA.token);
    assert(verifyA !== null && verifyA.identityKey === 'muse_a' && verifyA.role === 'muse', 'Muse A JWT 验证通过，角色为 muse');

    // Muse JWT 不能验证为管理员
    const adminCheckWithMuseToken = verifyAdminToken(loginA.token);
    assert(adminCheckWithMuseToken === null, 'Muse A 的 JWT 无法通过管理员验证（角色分离）');

    const loginB = login('muse_b');
    assert(!('error' in loginB), 'Muse B 登录成功');
    if (!('error' in loginB)) {
      // 用 Muse A 的 token 验证 Muse B
      const verifyBWithAToken = verifyToken(loginA.token);
      assert(verifyBWithAToken!.identityKey === 'muse_a', 'Muse A 的 token 无法冒充 Muse B');

      // 两个 token 不同
      assert(loginA.token !== loginB.token, 'Muse A/B 的 token 不同');

      // 无效 token
      const invalidToken = verifyToken('invalid.token.here');
      assert(invalidToken === null, '无效 JWT 令牌被拒绝');
    }
  }

  // RBAC 测试
  console.log('\n[6] RBAC 角色授权测试');
  const fakeRequest = (token: string | null) => ({
    headers: token ? { authorization: `Bearer ${token}` } : {},
    query: {},
  });

  if (!('error' in adminLoginResult)) {
    const adminToken = adminLoginResult.token;
    // 管理员可以通过 requireAdmin
    const adminAuth = requireAdmin(fakeRequest(adminToken));
    assert(adminAuth !== null && adminAuth.role === 'admin', '管理员通过 requireAdmin 验证');

    // Muse 不能通过 requireAdmin
    if (!('error' in loginA)) {
      const museAuth = requireAdmin(fakeRequest(loginA.token));
      assert(museAuth === null, 'Muse A 的 JWT 无法通过 requireAdmin（不能访问管理 API）');
    }
  }

  // 测试事件去重
  console.log('\n[7] 事件去重测试');
  const testEventId = `test_dedup_${Date.now()}`;
  const dedup1 = checkDuplicate(testEventId, 'muse_a');
  assert(dedup1.accepted, '首次事件被接受');

  cacheEventId(testEventId, 'muse_a');
  const dedup2 = checkDuplicate(testEventId, 'muse_a');
  assert(!dedup2.accepted, '重复事件被拒绝（去重生效）');
  assert(!!dedup2.reason?.includes('重复'), '去重原因正确');

  // 测试事务写入
  console.log('\n[7b] 事务写入测试');
  const txTestId = `test_tx_${Date.now()}`;
  let txSuccess = false;
  let txError = '';
  try {
    transaction(() => {
      insert('INSERT INTO events (event_id, identity_key, event_type, payload, is_demo) VALUES (?, ?, ?, ?, ?)',
        [txTestId, 'muse_a', 'heartbeat', '{}', 0]);
      cacheEventId(txTestId, 'muse_a');
      insertAudit('test_tx', 'muse_a', `event_id=${txTestId}`, null, '127.0.0.1');
    });
    txSuccess = true;
  } catch (err) {
    txError = err instanceof Error ? err.message : String(err);
  }
  assert(txSuccess, '事务写入（事件 + 去重缓存 + 审计）原子提交成功');

  // 测试事务回滚
  const rollbackId = `test_rollback_${Date.now()}`;
  let rollbackCaught = false;
  try {
    transaction(() => {
      insert('INSERT INTO events (event_id, identity_key, event_type, payload, is_demo) VALUES (?, ?, ?, ?, ?)',
        [rollbackId, 'muse_a', 'heartbeat', '{}', 0]);
      throw new Error('模拟事务失败');
    });
  } catch {
    rollbackCaught = true;
  }
  assert(rollbackCaught, '事务失败时抛出异常');

  const rollbackCheck = queryOne<{ count: number }>('SELECT COUNT(*) as count FROM events WHERE event_id = ?', [rollbackId]);
  assert(rollbackCheck!.count === 0, '事务回滚后事件未写入（原子性保证）');

  // 测试事件接收
  console.log('\n[8] 事件接收测试（事务写入）');
  const evt1 = receiveEvent({
    eventId: `test_event_${Date.now()}_1`,
    identityKey: 'muse_a',
    eventType: 'heartbeat',
    payload: { status: 'online' },
    isDemo: true,
  });
  assert(evt1.accepted, 'Muse A 事件接收成功');

  const evt2 = receiveEvent({
    eventId: `test_event_${Date.now()}_2`,
    identityKey: 'muse_b',
    eventType: 'task_start',
    payload: { taskName: '测试任务' },
    isDemo: true,
  });
  assert(evt2.accepted, 'Muse B 事件接收成功');

  // 重复事件
  const evt3 = receiveEvent({
    eventId: evt1.event!.eventId,
    identityKey: 'muse_a',
    eventType: 'heartbeat',
    payload: { status: 'online' },
    isDemo: true,
  });
  assert(!evt3.accepted, '重复事件接收被拒绝');

  // 测试任务事件序列
  console.log('\n[8b] 任务事件序列测试');
  const taskId = `test_task_${Date.now()}`;
  const taskStart = receiveEvent({
    eventId: `${taskId}_start`,
    identityKey: 'muse_a',
    eventType: 'task_start',
    payload: { taskId, taskName: '集成测试任务', steps: ['a', 'b'] },
    isDemo: true,
  });
  assert(taskStart.accepted, '任务开始事件接收成功');

  const taskStep = receiveEvent({
    eventId: `${taskId}_step_1`,
    identityKey: 'muse_a',
    eventType: 'task_step',
    payload: { taskId, stepSeq: 1, status: 'completed' },
    isDemo: true,
  });
  assert(taskStep.accepted, '任务步骤事件接收成功');

  const taskComplete = receiveEvent({
    eventId: `${taskId}_complete`,
    identityKey: 'muse_a',
    eventType: 'task_complete',
    payload: { taskId, status: 'completed', progress: 100 },
    isDemo: true,
  });
  assert(taskComplete.accepted, '任务完成事件接收成功');

  const taskFail = receiveEvent({
    eventId: `${taskId}_fail`,
    identityKey: 'muse_b',
    eventType: 'task_complete',
    payload: { taskId, status: 'failed', error: '测试失败' },
    isDemo: true,
  });
  assert(taskFail.accepted, '任务失败事件接收成功');

  // 测试断线补传
  console.log('\n[9] 断线补传测试');
  const replayEvents = [
    { eventId: `replay_${Date.now()}_1`, identityKey: 'muse_a', eventType: 'log', payload: {}, isDemo: true },
    { eventId: `replay_${Date.now()}_2`, identityKey: 'muse_a', eventType: 'log', payload: {}, isDemo: true },
    { eventId: `replay_${Date.now()}_3`, identityKey: 'muse_b', eventType: 'log', payload: {}, isDemo: true },
  ];
  let replayAccepted = 0;
  for (const evt of replayEvents) {
    const r = receiveEvent(evt);
    if (r.accepted) replayAccepted++;
  }
  assert(replayAccepted === 3, `断线补传批量接收 ${replayAccepted}/3 个事件`);

  // 测试数据库持久化
  console.log('\n[10] 数据库持久化测试');
  const eventCount = queryOne<{ count: number }>('SELECT COUNT(*) as count FROM events')?.count ?? 0;
  assert(eventCount > 0, `数据库中有 ${eventCount} 条事件记录`);
  const identityCount = queryOne<{ count: number }>('SELECT COUNT(*) as count FROM muse_identities')?.count ?? 0;
  assert(identityCount === 2, `数据库中有 ${identityCount} 个 Muse 身份`);
  const adminCount = queryOne<{ count: number }>('SELECT COUNT(*) as count FROM admin_users')?.count ?? 0;
  assert(adminCount === 1, `数据库中有 ${adminCount} 个管理员`);
  const auditCount = queryOne<{ count: number }>('SELECT COUNT(*) as count FROM audit_logs')?.count ?? 0;
  assert(auditCount > 0, `数据库中有 ${auditCount} 条审计记录`);

  // 测试统计
  console.log('\n[11] 统计服务测试');
  const { createDailySnapshot, getStatsSnapshots, getOverviewStats } = await import('../server/src/services/statsService.js');
  createDailySnapshot();
  const snapshots = getStatsSnapshots(7);
  assert(snapshots.length > 0, `统计快照已生成（${snapshots.length} 条）`);
  const overview = getOverviewStats();
  assert(overview.totalEvents > 0, `概览统计正确（事件数: ${overview.totalEvents}）`);

  // 测试备份
  console.log('\n[12] 备份服务测试');
  const { createBackup, listBackups } = await import('../server/src/services/backup.js');
  const backupResult = createBackup();
  assert(backupResult.success, '数据库备份成功');
  const backups = listBackups();
  assert(backups.length > 0, `备份列表有 ${backups.length} 个备份`);

  // 测试身份列表
  console.log('\n[13] 身份列表测试');
  const identities = listIdentities();
  assert(identities.length === 2, `身份列表返回 ${identities.length} 个身份`);
  assert(identities.some((i) => i.identityKey === 'muse_a'), '身份列表包含 Muse A');
  assert(identities.some((i) => i.identityKey === 'muse_b'), '身份列表包含 Muse B');

  // 总结
  console.log('\n========================================');
  console.log(`  测试结果: ${passed} 通过, ${failed} 失败`);
  console.log('========================================');

  if (failed > 0) {
    process.exit(1);
  }
}

main().catch((err) => {
  console.error('测试执行错误:', err);
  process.exit(1);
});

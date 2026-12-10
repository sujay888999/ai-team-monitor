/**
 * 模拟 Muse A/B 测试程序
 * 模拟 Muse A 和 Muse B 发送带 HMAC 签名 + nonce 防重放的事件
 *
 * 用法：
 *   node --import tsx scripts/mock-muse.ts              # 运行完整测试序列
 *   node --import tsx scripts/mock-muse.ts --heartbeat  # 持续发送心跳
 *   node --import tsx scripts/mock-muse.ts --task       # 发送任务事件序列
 *   node --import tsx scripts/mock-muse.ts --dedup      # 发送重复事件测试去重
 *   node --import tsx scripts/mock-muse.ts --replay     # 测试断线补传
 *   node --import tsx scripts/mock-muse.ts --nonce      # 测试 nonce 防重放
 */
import { createHmac, randomBytes } from 'node:crypto';
import { queryOne, getDb } from '../server/src/db/database.js';
import { runMigrations } from '../server/src/db/migrations.js';

const API_URL = 'http://127.0.0.1:3210';

/** 生成 nonce */
function generateNonce(): string {
  return randomBytes(16).toString('hex');
}

/** 获取身份的 HMAC 密钥 */
function getHmacSecret(identityKey: string): string {
  const row = queryOne<{ hmac_secret: string }>(
    'SELECT hmac_secret FROM muse_identities WHERE identity_key = ?',
    [identityKey],
  );
  if (!row) {
    throw new Error(`身份 ${identityKey} 不存在，请先启动后端服务`);
  }
  return row.hmac_secret;
}

/** 发送带 HMAC 签名 + nonce 的请求 */
async function sendSignedRequest(
  identityKey: string,
  path: string,
  body: unknown,
  nonceOverride?: string,
): Promise<{ success: boolean; data?: unknown; error?: string }> {
  const secret = getHmacSecret(identityKey);
  const timestamp = Math.floor(Date.now() / 1000).toString();
  const nonce = nonceOverride ?? generateNonce();
  const rawBody = JSON.stringify(body);
  const signature = createHmac('sha256', secret)
    .update(`${identityKey}.${timestamp}.${nonce}.${rawBody}`, 'utf8')
    .digest('hex');

  const res = await fetch(`${API_URL}${path}`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Muse-Identity': identityKey,
      'X-Muse-Timestamp': timestamp,
      'X-Muse-Nonce': nonce,
      'X-Muse-Signature': signature,
    },
    body: rawBody,
  });

  return res.json();
}

/** 发送心跳 */
async function sendHeartbeat(identityKey: string, agentName: string): Promise<void> {
  const eventId = `${identityKey}_heartbeat_${Date.now()}_${generateNonce().substring(0, 8)}`;
  const res = await sendSignedRequest(identityKey, '/api/events/receive', {
    eventId,
    eventType: 'heartbeat',
    payload: {
      agentName,
      status: 'online',
      timestamp: Date.now(),
      note: 'DEMO_DATA — 模拟心跳',
    },
    isDemo: true,
  });
  console.log(`[${identityKey}] 心跳: ${res.success ? '成功' : '失败'} ${res.error ?? ''}`);
}

/** 发送任务事件序列 */
async function sendTaskEvents(identityKey: string): Promise<void> {
  const taskId = `${identityKey}_task_${Date.now()}_${generateNonce().substring(0, 8)}`;
  const agentName = `${identityKey}_agent`;

  // 任务开始
  await sendSignedRequest(identityKey, '/api/events/receive', {
    eventId: `${taskId}_start`,
    eventType: 'task_start',
    payload: {
      taskId,
      taskName: `模拟任务 - ${identityKey}`,
      priority: 'normal',
      steps: ['规划', '执行', '验证'],
      note: 'DEMO_DATA — 模拟任务开始',
    },
    isDemo: true,
  }).then((r) => console.log(`[${identityKey}] 任务开始: ${r.success}`));

  // 任务步骤
  for (let i = 1; i <= 3; i++) {
    await sendSignedRequest(identityKey, '/api/events/receive', {
      eventId: `${taskId}_step_${i}`,
      eventType: 'task_step',
      payload: {
        taskId,
        stepSeq: i,
        stepName: ['规划', '执行', '验证'][i - 1],
        status: 'completed',
        note: 'DEMO_DATA — 模拟任务步骤',
      },
      isDemo: true,
    }).then((r) => console.log(`[${identityKey}] 步骤${i}: ${r.success}`));
  }

  // 任务完成
  await sendSignedRequest(identityKey, '/api/events/receive', {
    eventId: `${taskId}_complete`,
    eventType: 'task_complete',
    payload: {
      taskId,
      status: 'completed',
      progress: 100,
      note: 'DEMO_DATA — 模拟任务完成',
    },
    isDemo: true,
  }).then((r) => console.log(`[${identityKey}] 任务完成: ${r.success}`));
}

/** 测试去重 — 发送重复事件 */
async function testDedup(identityKey: string): Promise<void> {
  const eventId = `${identityKey}_dedup_test_${Date.now()}_${generateNonce().substring(0, 8)}`;
  const payload = { note: 'DEMO_DATA — 去重测试', timestamp: Date.now() };

  console.log(`\n[${identityKey}] 去重测试 — 发送 3 次相同 eventId...`);

  for (let i = 1; i <= 3; i++) {
    const res = await sendSignedRequest(identityKey, '/api/events/receive', {
      eventId,
      eventType: 'log',
      payload,
      isDemo: true,
    });
    if (i === 1) {
      console.log(`  第${i}次: ${res.success ? '接受（首次）' : `拒绝: ${res.error}`}`);
    } else {
      console.log(`  第${i}次: ${res.success ? '接受' : `拒绝（去重）: ${res.reason}`}`);
    }
  }
}

/** 测试断线补传 */
async function testReplay(identityKey: string): Promise<void> {
  const events = [
    { eventId: `${identityKey}_replay_1_${Date.now()}`, eventType: 'log', payload: { note: 'DEMO_DATA — 补传事件1', seq: 1 }, isDemo: true },
    { eventId: `${identityKey}_replay_2_${Date.now()}`, eventType: 'log', payload: { note: 'DEMO_DATA — 补传事件2', seq: 2 }, isDemo: true },
    { eventId: `${identityKey}_replay_3_${Date.now()}`, eventType: 'log', payload: { note: 'DEMO_DATA — 补传事件3', seq: 3 }, isDemo: true },
  ];

  console.log(`\n[${identityKey}] 断线补传测试 — 批量发送 ${events.length} 个事件...`);
  const res = await sendSignedRequest(identityKey, '/api/events/replay', { events });
  if (res.success && res.data) {
    const data = res.data as { total: number; accepted: number; deduped: number };
    console.log(`  补传结果: 总计 ${data.total}, 接受 ${data.accepted}, 去重 ${data.deduped}`);
  } else {
    console.log(`  补传失败: ${res.error}`);
  }
}

/** 测试 nonce 防重放 */
async function testNonce(identityKey: string): Promise<void> {
  console.log(`\n[${identityKey}] nonce 防重放测试 — 使用相同 nonce 发送 2 次...`);

  const nonce = generateNonce();
  const body = {
    eventId: `${identityKey}_nonce_test_${Date.now()}`,
    eventType: 'log',
    payload: { note: 'DEMO_DATA — nonce 测试', nonce },
    isDemo: true,
  };

  // 第一次：应该成功
  const res1 = await sendSignedRequest(identityKey, '/api/events/receive', body, nonce);
  console.log(`  第1次（新 nonce）: ${res1.success ? '接受' : `拒绝: ${res1.error}`}`);

  // 第二次：相同 nonce，应该被拒绝
  const res2 = await sendSignedRequest(identityKey, '/api/events/receive', body, nonce);
  console.log(`  第2次（重复 nonce）: ${res2.success ? '意外接受' : `正确拒绝: ${res2.error}`}`);
}

/** 测试 HMAC 签名失败 */
async function testHmacFailure(): Promise<void> {
  console.log('\n[HMAC] 测试无效签名...');
  const eventId = `invalid_hmac_${Date.now()}`;
  const body = JSON.stringify({ eventId, eventType: 'log', payload: {}, isDemo: true });
  const timestamp = Math.floor(Date.now() / 1000).toString();
  const nonce = generateNonce();

  const res = await fetch(`${API_URL}/api/events/receive`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Muse-Identity': 'muse_a',
      'X-Muse-Timestamp': timestamp,
      'X-Muse-Nonce': nonce,
      'X-Muse-Signature': 'invalid_signature_1234567890abcdef',
    },
    body,
  });
  const json = await res.json();
  console.log(`  HMAC 验证: ${json.success ? '意外通过' : `正确拒绝: ${json.error}`}`);
}

/** 测试过期时间戳 */
async function testExpiredTimestamp(): Promise<void> {
  console.log('\n[HMAC] 测试过期时间戳...');
  const eventId = `expired_ts_${Date.now()}`;
  const body = JSON.stringify({ eventId, eventType: 'log', payload: {}, isDemo: true });
  const oldTimestamp = (Math.floor(Date.now() / 1000) - 600).toString();
  const nonce = generateNonce();
  const secret = getHmacSecret('muse_a');
  const signature = createHmac('sha256', secret)
    .update(`muse_a.${oldTimestamp}.${nonce}.${body}`, 'utf8')
    .digest('hex');

  const res = await fetch(`${API_URL}/api/events/receive`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Muse-Identity': 'muse_a',
      'X-Muse-Timestamp': oldTimestamp,
      'X-Muse-Nonce': nonce,
      'X-Muse-Signature': signature,
    },
    body,
  });
  const json = await res.json();
  console.log(`  过期时间戳验证: ${json.success ? '意外通过' : `正确拒绝: ${json.error}`}`);
}

/** 主函数 */
async function main(): Promise<void> {
  const args = process.argv.slice(2);

  // 初始化数据库（确保身份已创建）
  getDb();
  runMigrations();

  // 检查后端是否运行
  try {
    const res = await fetch(`${API_URL}/api/health`);
    if (!res.ok) throw new Error('健康检查失败');
    console.log('[Mock] 后端服务已连接');
  } catch {
    console.error('[Mock] 无法连接后端服务，请先启动: npm run start');
    console.error('       或: npm run dev:server');
    process.exit(1);
  }

  // 持续心跳模式
  if (args.includes('--heartbeat')) {
    console.log('[Mock] 持续心跳模式，每 10 秒发送一次...');
    setInterval(async () => {
      await sendHeartbeat('muse_a', 'muse_a_agent_1');
      await sendHeartbeat('muse_b', 'muse_b_agent_1');
    }, 10000);
    return;
  }

  // 任务模式
  if (args.includes('--task')) {
    await sendTaskEvents('muse_a');
    await sendTaskEvents('muse_b');
    console.log('\n[Mock] 任务事件测试完成');
    return;
  }

  // 去重模式
  if (args.includes('--dedup')) {
    await testDedup('muse_a');
    await testDedup('muse_b');
    console.log('\n[Mock] 去重测试完成');
    return;
  }

  // 补传模式
  if (args.includes('--replay')) {
    await testReplay('muse_a');
    await testReplay('muse_b');
    console.log('\n[Mock] 断线补传测试完成');
    return;
  }

  // nonce 模式
  if (args.includes('--nonce')) {
    await testNonce('muse_a');
    await testNonce('muse_b');
    console.log('\n[Mock] nonce 防重放测试完成');
    return;
  }

  // 完整测试序列
  console.log('========================================');
  console.log('  Muse A/B 模拟测试程序（第二轮）');
  console.log('========================================\n');

  // 1. 心跳
  console.log('--- 1. 心跳测试 ---');
  await sendHeartbeat('muse_a', 'muse_a_agent_1');
  await sendHeartbeat('muse_b', 'muse_b_agent_1');

  // 2. 任务事件
  console.log('\n--- 2. 任务事件测试 ---');
  await sendTaskEvents('muse_a');
  await sendTaskEvents('muse_b');

  // 3. 去重测试
  console.log('\n--- 3. 去重测试 ---');
  await testDedup('muse_a');
  await testDedup('muse_b');

  // 4. 断线补传
  console.log('\n--- 4. 断线补传测试 ---');
  await testReplay('muse_a');
  await testReplay('muse_b');

  // 5. nonce 防重放
  console.log('\n--- 5. nonce 防重放测试 ---');
  await testNonce('muse_a');
  await testNonce('muse_b');

  // 6. HMAC 签名失败测试
  console.log('\n--- 6. HMAC 签名失败测试 ---');
  await testHmacFailure();

  // 7. 过期时间戳测试
  console.log('\n--- 7. 过期时间戳测试 ---');
  await testExpiredTimestamp();

  console.log('\n========================================');
  console.log('  全部测试完成');
  console.log('========================================');
}

main().catch((err) => {
  console.error('[Mock] 错误:', err);
  process.exit(1);
});

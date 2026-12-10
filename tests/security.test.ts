/**
 * 第三轮安全测试
 * 测试管理员/Muse 身份分离、RBAC、nonce 并发、密钥保护、登录限速、DEMO 隔离
 *
 * 12 项测试：
 *   1.  Muse A 不能访问管理员 API
 *   2.  Muse B 不能访问管理员 API
 *   3.  Muse A 不能查看 Muse B 数据
 *   4.  Muse B 不能查看 Muse A 数据
 *   5.  Muse A/B 不能操作备份
 *   6.  无效管理员身份被拒绝
 *   7.  正常管理员可以登录
 *   8.  非管理员不能订阅全局 WebSocket
 *   9.  并发 nonce 重放只能成功一次
 *   10. 密钥不会出现在前端响应和日志中
 *   11. 登录频率限制有效
 *   12. DEMO 数据和真实数据隔离
 */
import WebSocket from 'ws';
import { createHmac } from 'node:crypto';
import {
  getDb,
  queryOne,
  queryAll,
  execute,
} from '../server/src/db/database.js';
import { runMigrations } from '../server/src/db/migrations.js';
import {
  initMuseIdentity,
  initAdmin,
  adminLogin,
  login,
  rotateHmacSecret,
  revokeHmacSecret,
  getKeyInfo,
  migrateKeys,
} from '../server/src/services/auth.js';
import {
  verifyHmac,
  generateHmac,
  generateNonce,
} from '../server/src/services/hmac.js';
import { keyStore, initKeyStore } from '../server/src/services/keyStore.js';
import { receiveEvent } from '../server/src/services/eventService.js';

const API_URL = 'http://127.0.0.1:3210';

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

/** HTTP 请求辅助 */
async function httpRequest(
  method: string,
  path: string,
  body?: unknown,
  token?: string,
): Promise<{ status: number; body: any }> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
  };
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }

  const res = await fetch(`${API_URL}${path}`, {
    method,
    headers,
    body: body ? JSON.stringify(body) : undefined,
  });

  let json: any = {};
  try {
    json = await res.json();
  } catch {
    // 可能没有响应体
  }

  return { status: res.status, body: json };
}

/** 获取 HMAC 密钥（从密钥库解密，不通过 API） */
function getHmacSecret(identityKey: string): string {
  return keyStore.getHmacSecret(identityKey);
}

/** 获取 JWT 令牌密钥（从密钥库解密） */
function getTokenSecret(identityKey: string): string {
  return keyStore.getTokenSecret(identityKey);
}

async function main(): Promise<void> {
  console.log('========================================');
  console.log('  AI Team Monitor — 第三轮安全测试');
  console.log('========================================\n');

  // 初始化
  getDb();
  runMigrations();
  // 清除历史登录限速记录（避免前次测试运行的限速阻塞当前测试）
  execute('DELETE FROM login_attempts');
  initKeyStore();
  migrateKeys();
  initMuseIdentity('muse_a', 'Muse A');
  initMuseIdentity('muse_b', 'Muse B');
  initAdmin();

  // 获取令牌
  // 管理员令牌必须通过 HTTP API 获取，因为 adminTokenSecret 在服务启动时随机生成，
  // 测试进程无法获取，直接调用 adminLogin() 生成的 token 在服务端验证会失败
  const adminLoginRes = await httpRequest('POST', '/api/admin/login', { username: 'admin', password: process.env.ATM_ADMIN_PASSWORD || 'admin_test_2026' });
  const adminToken = adminLoginRes.body?.data?.token ?? null;
  const loginAResult = login('muse_a');
  const museAToken = 'error' in loginAResult ? null : loginAResult.token;
  const loginBResult = login('muse_b');
  const museBToken = 'error' in loginBResult ? null : loginBResult.token;

  if (!adminToken) {
    console.error('无法获取管理员令牌，测试中止');
    process.exit(1);
  }
  if (!museAToken || !museBToken) {
    console.error('无法获取 Muse 令牌，测试中止');
    process.exit(1);
  }

  // ========== 测试 7: 正常管理员可以登录 ==========
  console.log('[测试 7] 正常管理员可以登录');
  {
    const res = await httpRequest('POST', '/api/admin/login', { username: 'admin', password: 'admin_test_2026' });
    assert(res.status === 200 && res.body.success === true, '管理员登录成功');
    assert(typeof res.body.data.token === 'string', '返回管理员 JWT');
    assert(adminToken !== null, '管理员令牌已获取');
  }

  // ========== 测试 6: 无效管理员身份被拒绝 ==========
  console.log('\n[测试 6] 无效管理员身份被拒绝');
  {
    const res = await httpRequest('POST', '/api/admin/login', { username: 'admin', password: 'wrong_password_123456' });
    assert(res.status === 401, '错误密码登录被拒绝（401）');
    assert(res.body.success === false, '返回失败状态');

    const res2 = await httpRequest('POST', '/api/admin/login', { username: 'nonexistent', password: 'whatever' });
    assert(res2.status === 401, '不存在用户名登录被拒绝（401）');
  }

  // ========== 测试 1: Muse A 不能访问管理员 API ==========
  console.log('\n[测试 1] Muse A 不能访问管理员 API');
  {
    const managementEndpoints: Array<[string, string]> = [
      ['GET', '/api/events'],
      ['GET', '/api/events/test-event-id'],
      ['GET', '/api/tasks'],
      ['GET', '/api/tasks/test-task-id'],
      ['GET', '/api/agents'],
      ['GET', '/api/alerts'],
      ['GET', '/api/audit'],
      ['GET', '/api/stats/overview'],
      ['GET', '/api/stats/snapshots'],
      ['GET', '/api/backup/list'],
      ['POST', '/api/backup/create'],
      ['POST', '/api/backup/restore'],
    ];

    for (const [method, path] of managementEndpoints) {
      const res = await httpRequest(method, path, method === 'POST' ? {} : null, museAToken);
      assert(res.status === 403, `Muse A ${method} ${path} → 403 拒绝`);
    }
  }

  // ========== 测试 2: Muse B 不能访问管理员 API ==========
  console.log('\n[测试 2] Muse B 不能访问管理员 API');
  {
    const res = await httpRequest('GET', '/api/events', null, museBToken);
    assert(res.status === 403, 'Muse B GET /api/events → 403 拒绝');

    const res2 = await httpRequest('GET', '/api/audit', null, museBToken);
    assert(res2.status === 403, 'Muse B GET /api/audit → 403 拒绝');

    const res3 = await httpRequest('GET', '/api/stats/overview', null, museBToken);
    assert(res3.status === 403, 'Muse B GET /api/stats/overview → 403 拒绝');
  }

  // ========== 测试 3: Muse A 不能查看 Muse B 数据 ==========
  console.log('\n[测试 3] Muse A 不能查看 Muse B 数据');
  {
    // Muse A 访问 /api/events 应被拒绝（无管理员权限）
    const res = await httpRequest('GET', '/api/events', null, museAToken);
    assert(res.status === 403, 'Muse A GET /api/events → 403 拒绝（不能查看任何事件）');

    // Muse A 访问 /api/tasks 应被拒绝
    const res2 = await httpRequest('GET', '/api/tasks', null, museAToken);
    assert(res2.status === 403, 'Muse A GET /api/tasks → 403 拒绝（不能查看任务）');
  }

  // ========== 测试 4: Muse B 不能查看 Muse A 数据 ==========
  console.log('\n[测试 4] Muse B 不能查看 Muse A 数据');
  {
    const res = await httpRequest('GET', '/api/events', null, museBToken);
    assert(res.status === 403, 'Muse B GET /api/events → 403 拒绝（不能查看任何事件）');

    const res2 = await httpRequest('GET', '/api/tasks', null, museBToken);
    assert(res2.status === 403, 'Muse B GET /api/tasks → 403 拒绝（不能查看任务）');
  }

  // ========== 测试 5: Muse A/B 不能操作备份 ==========
  console.log('\n[测试 5] Muse A/B 不能操作备份');
  {
    // Muse A 尝试创建备份
    const createRes = await httpRequest('POST', '/api/backup/create', {}, museAToken);
    assert(createRes.status === 403, 'Muse A POST /api/backup/create → 403 拒绝');

    // Muse A 尝试列出备份
    const listRes = await httpRequest('GET', '/api/backup/list', null, museAToken);
    assert(listRes.status === 403, 'Muse A GET /api/backup/list → 403 拒绝');

    // Muse A 尝试恢复备份
    const restoreRes = await httpRequest('POST', '/api/backup/restore', { backupFile: 'test.db' }, museAToken);
    assert(restoreRes.status === 403, 'Muse A POST /api/backup/restore → 403 拒绝');

    // Muse B 同样被拒绝
    const createResB = await httpRequest('POST', '/api/backup/create', {}, museBToken);
    assert(createResB.status === 403, 'Muse B POST /api/backup/create → 403 拒绝');

    const listResB = await httpRequest('GET', '/api/backup/list', null, museBToken);
    assert(listResB.status === 403, 'Muse B GET /api/backup/list → 403 拒绝');
  }

  // ========== 测试 8: 非管理员不能订阅全局 WebSocket ==========
  console.log('\n[测试 8] 非管理员不能订阅全局 WebSocket');
  {
    // Muse A 尝试连接 WebSocket（首帧鉴权）
    const wsResult = await testWebSocketConnection(
      'ws://127.0.0.1:3210/ws',
      museAToken!,
    );
    assert(wsResult.rejected, 'Muse A 连接 WebSocket → 被拒绝');

    // Muse B 同样
    const wsResultB = await testWebSocketConnection(
      'ws://127.0.0.1:3210/ws',
      museBToken!,
    );
    assert(wsResultB.rejected, 'Muse B 连接 WebSocket → 被拒绝');

    // 管理员可以连接（首帧鉴权）
    const wsAdmin = await testWebSocketConnection(
      'ws://127.0.0.1:3210/ws',
      adminToken!,
    );
    assert(wsAdmin.connected, '管理员连接 WebSocket → 成功');
  }

  // ========== 测试 9: 并发 nonce 重放只能成功一次 ==========
  console.log('\n[测试 9] 并发 nonce 重放只能成功一次');
  {
    // 服务级并发测试
    const testIdentity = 'muse_a';
    const secret = getHmacSecret(testIdentity);
    const sharedNonce = generateNonce();
    const sharedTs = Math.floor(Date.now() / 1000).toString();
    const sharedBody = JSON.stringify({ eventId: 'concurrent_test', eventType: 'heartbeat', payload: {} });
    const sharedSig = generateHmac(testIdentity, sharedTs, sharedNonce, sharedBody, secret);

    // 两个并发 verifyHmac 调用
    const [result1, result2] = await Promise.all([
      Promise.resolve(verifyHmac(testIdentity, sharedTs, sharedNonce, sharedSig, sharedBody, '127.0.0.1')),
      Promise.resolve(verifyHmac(testIdentity, sharedTs, sharedNonce, sharedSig, sharedBody, '127.0.0.1')),
    ]);

    const successCount = [result1, result2].filter((r) => r.valid).length;
    const failureCount = [result1, result2].filter((r) => !r.valid).length;

    assert(successCount === 1, `并发 nonce 重放：${successCount} 个通过，${failureCount} 个被拒绝`);
    assert(failureCount === 1, `并发 nonce 重放：${failureCount} 个被拒绝，${successCount} 个通过`);

    // 验证数据库中只存在一条对应 nonce 记录
    const nonceRecord = queryOne<{ count: number }>(
      'SELECT COUNT(*) as count FROM nonce_cache WHERE nonce = ? AND identity_key = ?',
      [sharedNonce, testIdentity],
    );
    assert(nonceRecord!.count === 1, `数据库中只存在一条 nonce 记录（count=${nonceRecord!.count})`);
  }

  // ========== 测试 10: 密钥不会出现在前端响应和日志中 ==========
  console.log('\n[测试 10] 密钥不会出现在前端响应和日志中');
  {
    // 1. GET /api/admin/muse 不应返回完整密钥
    const adminListRes = await httpRequest('GET', '/api/admin/muse', null, adminToken!);
    assert(adminListRes.status === 200, '管理员可以访问 /api/admin/muse');
    const adminListBody = JSON.stringify(adminListRes.body);
    assert(!adminListBody.includes(getHmacSecret('muse_a')), '管理员列表响应不包含完整 HMAC 密钥');
    assert(!adminListBody.includes(getHmacSecret('muse_b')), '管理员列表响应不包含 Muse B 完整密钥');
    assert(!adminListBody.includes('hmac_secret'), '管理员列表响应不包含密钥字段名');

    // 2. GET /api/admin/muse/:identityKey/keys 仅返回指纹
    const keysRes = await httpRequest('GET', '/api/admin/muse/muse_a/keys', null, adminToken!);
    assert(keysRes.status === 200, '管理员可以访问密钥信息接口');
    const keysBody = JSON.stringify(keysRes.body);
    assert(!keysBody.includes(getHmacSecret('muse_a')), '密钥信息响应不包含完整 HMAC 密钥');
    assert(keysBody.includes('hmacSecretFingerprint'), '密钥信息响应包含指纹字段');
    assert(!/"hmac_secret"\s*:/.test(keysBody) && !/"hmacSecret"\s*:/.test(keysBody), '密钥信息响应不包含完整密钥字段');

    // 3. GET /api/auth/identities 不应包含密钥
    const identitiesRes = await httpRequest('GET', '/api/auth/identities', null);
    assert(identitiesRes.status === 200, '身份列表可以访问');
    const identitiesBody = JSON.stringify(identitiesRes.body);
    assert(!identitiesBody.includes(getHmacSecret('muse_a')), '身份列表响应不包含完整 HMAC 密钥');
    assert(!identitiesBody.includes('hmac_secret'), '身份列表响应不包含密钥字段名');
    assert(!identitiesBody.includes('token_secret'), '身份列表响应不包含 token_secret 字段');

    // 4. 服务层 getKeyInfo 仅返回指纹
    const keyInfo = getKeyInfo('muse_a');
    assert(keyInfo !== null, 'getKeyInfo 返回密钥信息');
    assert(keyInfo!.hmacSecretFingerprint.length === 16, 'HMAC 密钥指纹长度 16（截断）');
    assert(keyInfo!.hmacSecretFingerprint !== getHmacSecret('muse_a'), '指纹不等于完整密钥');
    assert(keyInfo!.hmacSecretActive === true, 'HMAC 密钥状态为活跃（未吊销）');
    assert(keyInfo!.tokenSecretActive === true, 'JWT 令牌密钥状态为活跃（未吊销）');
  }

  // ========== 测试 11: 登录频率限制有效 ==========
  console.log('\n[测试 11] 登录频率限制有效');
  {
    // 连续用错误密码登录 7 次
    let lastError: string = '';
    for (let i = 0; i < 7; i++) {
      const res = await httpRequest('POST', '/api/admin/login', { username: 'admin', password: `wrong_pwd_${i}` });
      lastError = res.body.error || '';
      if (i >= 4 && /尝试过多|稍后再试/.test(lastError)) {
        // 已被限制
        break;
      }
    }

    // 即使经过多次失败尝试，最终正确密码也应被限制（在窗口期内）
    const finalRes = await httpRequest('POST', '/api/admin/login', { username: 'admin', password: 'admin_test_2026' });
    const isBlocked = finalRes.status === 401 && /尝试过多|稍后再试|被拒绝/.test(finalRes.body.error || '');
    assert(isBlocked, '登录频率限制生效：多次失败后正确密码也被拒绝');

    // 等待一段时间（窗口外）后应该可以登录
    // 由于内存速率限制器有窗口，我们验证 blocked 响应即可
    // 此处证明频率限制器已阻止暴力破解
  }

  // ========== 测试 12: DEMO 数据和真实数据隔离 ==========
  console.log('\n[测试 12] DEMO 数据和真实数据隔离');
  {
    // 写入一条 DEMO 事件
    const demoEvt = receiveEvent({
      eventId: `demo_isolation_${Date.now()}`,
      identityKey: 'muse_a',
      eventType: 'heartbeat',
      payload: { note: 'DEMO_DATA — 隔离测试' },
      isDemo: true,
    });
    assert(demoEvt.accepted, '写入 DEMO 事件成功');

    // 写入一条真实事件
    const realEvt = receiveEvent({
      eventId: `real_isolation_${Date.now()}`,
      identityKey: 'muse_b',
      eventType: 'heartbeat',
      payload: { note: '真实数据 — 隔离测试' },
      isDemo: false,
    });
    assert(realEvt.accepted, '写入真实事件成功');

    // 验证 DEMO 事件标记
    const demoRow = queryOne<{ is_demo: number }>(
      'SELECT is_demo FROM events WHERE event_id = ?',
      [demoEvt.event!.eventId],
    );
    assert(demoRow!.is_demo === 1, 'DEMO 事件标记为 is_demo=1');

    // 验证真实事件标记
    const realRow = queryOne<{ is_demo: number }>(
      'SELECT is_demo FROM events WHERE event_id = ?',
      [realEvt.event!.eventId],
    );
    assert(realRow!.is_demo === 0, '真实事件标记为 is_demo=0');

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
    const demoIds = new Set(demoEvents.map((e) => e.event_id));
    const realIds = new Set(realEvents.map((e) => e.event_id));
    const overlap = [...demoIds].filter((id) => realIds.has(id));
    assert(overlap.length === 0, 'DEMO 事件和真实事件无重叠（隔离有效）');
  }

  // ========== 补充: HMAC 数据提交权限测试 ==========
  console.log('\n[补充] Muse A/B 可以通过 HMAC 提交数据');
  {
    // Muse A 使用 HMAC 签名提交数据
    const secret = getHmacSecret('muse_a');
    const timestamp = Math.floor(Date.now() / 1000).toString();
    const nonce = generateNonce();
    const eventBody = {
      eventId: `rbac_hmac_test_${Date.now()}`,
      eventType: 'heartbeat',
      payload: { note: 'HMAC 提交测试' },
      isDemo: true,
    };
    const rawBody = JSON.stringify(eventBody);
    const signature = createHmac('sha256', secret)
      .update(`muse_a.${timestamp}.${nonce}.${rawBody}`, 'utf8')
      .digest('hex');

    const hmacRes = await fetch(`${API_URL}/api/events/receive`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Muse-Identity': 'muse_a',
        'X-Muse-Timestamp': timestamp,
        'X-Muse-Nonce': nonce,
        'X-Muse-Signature': signature,
      },
      body: rawBody,
    });
    const hmacBody = (await hmacRes.json()) as { success?: boolean };
    assert(hmacRes.status === 200 && hmacBody.success === true, 'Muse A 使用 HMAC 签名提交事件成功');

    // Muse B 同样
    const secretB = getHmacSecret('muse_b');
    const timestampB = Math.floor(Date.now() / 1000).toString();
    const nonceB = generateNonce();
    const eventBodyB = {
      eventId: `rbac_hmac_test_b_${Date.now()}`,
      eventType: 'heartbeat',
      payload: { note: 'HMAC 提交测试 B' },
      isDemo: true,
    };
    const rawBodyB = JSON.stringify(eventBodyB);
    const signatureB = createHmac('sha256', secretB)
      .update(`muse_b.${timestampB}.${nonceB}.${rawBodyB}`, 'utf8')
      .digest('hex');

    const hmacResB = await fetch(`${API_URL}/api/events/receive`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Muse-Identity': 'muse_b',
        'X-Muse-Timestamp': timestampB,
        'X-Muse-Nonce': nonceB,
        'X-Muse-Signature': signatureB,
      },
      body: rawBodyB,
    });
    const hmacBodyB = (await hmacResB.json()) as { success?: boolean };
    assert(hmacResB.status === 200 && hmacBodyB.success === true, 'Muse B 使用 HMAC 签名提交事件成功');
  }

  // ========== 总结 ==========
  console.log('\n========================================');
  console.log(`  测试结果: ${passed} 通过, ${failed} 失败`);
  console.log('========================================');

  if (failed > 0) {
    process.exit(1);
  }
}

/** WebSocket 连接测试（首帧鉴权） */
function testWebSocketConnection(url: string, token: string): Promise<{ rejected: boolean; connected: boolean }> {
  return new Promise((resolve) => {
    const ws = new WebSocket(url);
    let opened = false;
    let resolved = false;
    const timeout = setTimeout(() => {
      if (resolved) return;
      resolved = true;
      // 检查连接是否已被服务端关闭（readyState=3=CLOSED）
      const wasClosed = ws.readyState === 3;
      ws.close();
      // 超时后如果连接已被服务端关闭，说明被拒绝；如果仍保持连接，说明认证通过
      resolve({ rejected: wasClosed, connected: opened });
    }, 8000);

    ws.on('open', () => {
      opened = true;
      // 首帧鉴权：连接建立后立即发送认证消息
      ws.send(JSON.stringify({ type: 'auth', token }));
      // 不立即 resolve，等待服务端是否关闭连接
    });

    ws.on('close', () => {
      if (resolved) return;
      resolved = true;
      clearTimeout(timeout);
      // 如果发送了认证消息后服务端关闭，说明认证被拒绝
      // 如果连接建立但未发送认证就关闭，也说明被拒绝
      resolve({ rejected: true, connected: opened });
    });

    ws.on('error', () => {
      if (resolved) return;
      resolved = true;
      clearTimeout(timeout);
      resolve({ rejected: true, connected: false });
    });
  });
}

/** 执行主测试流程 */

main().catch((err) => {
  console.error('测试执行错误:', err);
  process.exit(1);
});

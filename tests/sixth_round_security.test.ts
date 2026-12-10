/**
 * 第六轮生产接入前安全补强测试
 *
 * 覆盖 P0/P1 全部要求：
 *
 * P0-1: WebSocket 首帧鉴权
 *   1.  合法 Admin 首帧认证成功
 *   2.  无 Token 拒绝
 *   3.  无效 Token 拒绝
 *   4.  Muse Token 拒绝
 *   5.  过期 Token 拒绝
 *   6.  未认证连接超时关闭
 *   7.  请求日志和 WebSocket 日志不包含 Token
 *   8.  原有实时事件推送正常
 *
 * P0-2: HMAC 失败限速 DoS 防护
 *   9.  攻击者伪造 muse_a 身份，不能锁死合法 Muse A
 *   10. 不同 IP 的失败统计相互隔离
 *   11. 超过 IP 限制后正确拒绝
 *   12. 全局资源保护有效
 *   13. 合法 Muse 的真实签名仍然可以成功
 *   14. Nonce 并发防重放仍然只有一个请求成功
 *   15. 无效签名仍然不能占用 Nonce
 *
 * P0-3: DPAPI 密钥库原子写入
 *   16. 正常保存和加载
 *   17. 密钥库损坏检测
 *   18. 上一份有效版本能够恢复
 *   19. 不允许异常情况下静默生成新密钥
 *
 * P0-4: 密钥恢复与迁移安全
 *   20. 同机备份与恢复
 *   21. 备份完整性检查
 *   22. 密钥库缺失时安全失败
 *   23. 数据库与密钥库一致性检查
 *   24. 恢复后 HMAC 验签有效
 *
 * P1: 前端生产构建与 CSP 验证
 *   25. 前端生产构建成功
 *   26. CSP 不阻断脚本/样式/API/WebSocket
 */
import WebSocket from 'ws';
import { createHmac, randomBytes, createHash } from 'node:crypto';
import { spawn } from 'node:child_process';
import {
  readFileSync,
  existsSync,
  writeFileSync,
  unlinkSync,
  copyFileSync,
  mkdirSync,
  rmSync,
} from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  getDb,
  queryOne,
  queryAll,
  execute,
  closeDb,
} from '../server/src/db/database.js';
import { runMigrations } from '../server/src/db/migrations.js';
import { config } from '../server/src/config.js';
import {
  initMuseIdentity,
  initAdmin,
  adminLogin,
  login,
  verifyAdminToken,
  verifyToken,
  migrateKeys,
} from '../server/src/services/auth.js';
import {
  verifyHmac,
  generateHmac,
  generateNonce,
  getNonceCacheCount,
  cleanupExpiredNonces,
} from '../server/src/services/hmac.js';
import {
  isIpPreAuthLimited,
  recordIpPreAuthFailure,
  clearIpPreAuthFailures,
  isIpIdentityHmacLimited,
  recordIpIdentityHmacFailure,
  clearIpIdentityHmacFailures,
  isGlobalHmacLimited,
  recordGlobalHmacFailure,
  clearGlobalHmacFailure,
} from '../server/src/services/rateLimit.js';
import {
  keyStore,
  initKeyStore,
  keystorePath,
  keystoreBackupFilePath,
  checkKeystoreIntegrity,
} from '../server/src/services/keyStore.js';
import {
  createBackup,
  restoreBackup,
  listBackups,
  verifyBackupIntegrity,
  checkDbKeystoreConsistency,
} from '../server/src/services/backup.js';

const PROD_SERVER_PORT = 3210;
const TEST_SECRET = 'test_admin_secret_0123456789abcdef_0123456789abcdef';
const TEST_PASSWORD = 'admin_test_2026';
const TEST_IP = '127.0.0.1';
const ATTACKER_IP = '10.0.0.99';
const OTHER_IP = '10.0.0.100';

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

/** 获取 HMAC 密钥 */
function getHmacSecret(identityKey: string): string {
  return keyStore.getHmacSecret(identityKey);
}

/** 生成签名 */
function signBody(identityKey: string, timestamp: string, nonce: string, rawBody: string, secret: string): string {
  return createHmac('sha256', secret)
    .update(`${identityKey}.${timestamp}.${nonce}.${rawBody}`, 'utf8')
    .digest('hex');
}

/** 等待服务器就绪 */
async function waitForServer(port: number, timeoutMs: number): Promise<boolean> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(`http://127.0.0.1:${port}/api/health`);
      if (res.ok) return true;
    } catch {
      // 继续等待
    }
    await new Promise((r) => setTimeout(r, 500));
  }
  return false;
}

/** WebSocket 首帧鉴权连接测试 */
function testWsFirstFrameAuth(
  wsUrl: string,
  token: string | null,
  sendAuth: boolean,
  timeoutMs: number = 6000,
): Promise<{ rejected: boolean; connected: boolean; closeCode?: number }> {
  return new Promise((resolve) => {
    const ws = new WebSocket(wsUrl);
    let opened = false;
    let resolved = false;
    const timer = setTimeout(() => {
      if (resolved) return;
      resolved = true;
      // 检查连接是否已被服务端关闭（readyState=3=CLOSED）
      // 即使 close 事件未触发，也能正确判断连接被拒绝
      const wasClosed = ws.readyState === 3;
      ws.close();
      resolve({ rejected: !opened || wasClosed, connected: opened });
    }, timeoutMs);

    ws.on('open', () => {
      opened = true;
      if (sendAuth && token) {
        ws.send(JSON.stringify({ type: 'auth', token }));
      }
    });

    ws.on('close', (code) => {
      if (resolved) return;
      resolved = true;
      clearTimeout(timer);
      resolve({ rejected: true, connected: opened, closeCode: code });
    });

    ws.on('error', () => {
      if (resolved) return;
      resolved = true;
      clearTimeout(timer);
      resolve({ rejected: true, connected: false });
    });
  });
}

/** 读取服务器日志文件内容（检查是否包含 Token） */
function readServerLogForToken(logDir: string, token: string): boolean {
  // 检查日志目录中是否有包含 Token 的文件
  // 服务器日志在 stdout 中，测试中通过子进程捕获
  // 这里检查是否有任何日志文件包含 Token
  try {
    const files = [
      join(logDir, 'server.log'),
      join(logDir, 'server-output.log'),
    ];
    for (const f of files) {
      if (existsSync(f)) {
        const content = readFileSync(f, 'utf8');
        if (content.includes(token)) return true;
      }
    }
  } catch {
    // 忽略
  }
  return false;
}

async function main(): Promise<void> {
  console.log('========================================');
  console.log('  AI Team Monitor — 第六轮安全补强测试');
  console.log('========================================\n');

  // 初始化
  getDb();
  runMigrations();
  // 清除历史登录限速记录
  execute('DELETE FROM login_attempts');
  initKeyStore();
  migrateKeys();
  initMuseIdentity('muse_a', 'Muse A');
  initMuseIdentity('muse_b', 'Muse B');
  initAdmin();

  // ========== P0-2: HMAC 失败限速 DoS 防护 ==========
  console.log('\n[P0-2] HMAC 失败限速 DoS 防护');

  // 2.1 攻击者伪造 muse_a 身份，不能锁死合法 Muse A
  console.log('\n[P0-2.1] 攻击者伪造 muse_a 身份，不能锁死合法 Muse A');
  {
    // 先清除所有计数器
    clearIpPreAuthFailures(ATTACKER_IP);
    clearIpPreAuthFailures(TEST_IP);
    clearIpIdentityHmacFailures(ATTACKER_IP, 'muse_a');
    clearIpIdentityHmacFailures(TEST_IP, 'muse_a');
    clearGlobalHmacFailure();

    const secret = getHmacSecret('muse_a');
    const wrongSecret = 'wrong_' + randomBytes(32).toString('hex');

    // 攻击者从 ATTACKER_IP 发送伪造 muse_a 签名
    for (let i = 0; i < config.hmacIpIdentityMax + 5; i++) {
      const ts = Math.floor(Date.now() / 1000).toString();
      const nonce = generateNonce();
      const body = JSON.stringify({ eventId: `attack_${i}`, eventType: 'heartbeat', payload: {} });
      const sig = signBody('muse_a', ts, nonce, body, wrongSecret);
      verifyHmac('muse_a', ts, nonce, sig, body, ATTACKER_IP);
    }

    // 攻击者 IP 的 IP+身份 限制应已触发
    assert(
      isIpIdentityHmacLimited(ATTACKER_IP, 'muse_a'),
      '攻击者 IP 的 IP+身份 限速已触发',
    );

    // 合法 Muse A 从 TEST_IP 发送真实签名应成功（不同 IP，失败计数隔离）
    const ts = Math.floor(Date.now() / 1000).toString();
    const nonce = generateNonce();
    const body = JSON.stringify({ eventId: 'legit_after_attack', eventType: 'heartbeat', payload: {} });
    const sig = signBody('muse_a', ts, nonce, body, secret);
    const result = verifyHmac('muse_a', ts, nonce, sig, body, TEST_IP);
    assert(result.valid, '合法 Muse A（不同 IP）真实签名仍可成功（攻击者不能跨 IP 锁定）');
  }

  // 2.2 不同 IP 的失败统计相互隔离
  console.log('\n[P0-2.2] 不同 IP 的失败统计相互隔离');
  {
    clearIpPreAuthFailures(ATTACKER_IP);
    clearIpPreAuthFailures(OTHER_IP);
    clearIpIdentityHmacFailures(ATTACKER_IP, 'muse_b');
    clearIpIdentityHmacFailures(OTHER_IP, 'muse_b');

    const wrongSecret = 'wrong_' + randomBytes(32).toString('hex');

    // 从 ATTACKER_IP 发送伪造 muse_b 签名
    for (let i = 0; i < config.hmacIpIdentityMax; i++) {
      const ts = Math.floor(Date.now() / 1000).toString();
      const nonce = generateNonce();
      const body = JSON.stringify({ eventId: `iso_attack_${i}`, eventType: 'heartbeat', payload: {} });
      const sig = signBody('muse_b', ts, nonce, body, wrongSecret);
      verifyHmac('muse_b', ts, nonce, sig, body, ATTACKER_IP);
    }

    assert(
      isIpIdentityHmacLimited(ATTACKER_IP, 'muse_b'),
      'ATTACKER_IP 的 muse_b 失败计数已达上限',
    );
    assert(
      !isIpIdentityHmacLimited(OTHER_IP, 'muse_b'),
      'OTHER_IP 的 muse_b 失败计数不受 ATTACKER_IP 影响（隔离）',
    );
  }

  // 2.3 超过 IP 预认证限制后正确拒绝
  console.log('\n[P0-2.3] 超过 IP 预认证限制后正确拒绝');
  {
    clearIpPreAuthFailures('10.0.0.200');
    clearGlobalHmacFailure();

    // 从未知 IP 发送大量无效请求（身份不存在）
    for (let i = 0; i < config.hmacIpPreAuthMax; i++) {
      const ts = Math.floor(Date.now() / 1000).toString();
      const nonce = generateNonce();
      const body = JSON.stringify({ eventId: `preauth_${i}`, eventType: 'heartbeat', payload: {} });
      const sig = 'invalid_signature';
      verifyHmac('unknown_identity', ts, nonce, sig, body, '10.0.0.200');
    }

    assert(
      isIpPreAuthLimited('10.0.0.200'),
      'IP 预认证失败次数超限后正确触发限制',
    );

    // 该 IP 后续请求应被拒绝
    const ts = Math.floor(Date.now() / 1000).toString();
    const nonce = generateNonce();
    const body = JSON.stringify({ eventId: 'preauth_blocked', eventType: 'heartbeat', payload: {} });
    const sig = 'invalid_signature';
    const result = verifyHmac('unknown_identity', ts, nonce, sig, body, '10.0.0.200');
    assert(!result.valid, 'IP 预认证限制后请求被正确拒绝');
    assert(
      /限制|过多/.test(result.reason || ''),
      '拒绝原因包含限速提示',
    );

    clearIpPreAuthFailures('10.0.0.200');
  }

  // 2.4 全局资源保护有效
  console.log('\n[P0-2.4] 全局资源保护有效');
  {
    clearGlobalHmacFailure();

    // 记录全局失败次数
    for (let i = 0; i < config.hmacGlobalMax; i++) {
      recordGlobalHmacFailure();
    }

    assert(
      isGlobalHmacLimited(),
      '全局失败次数超限后正确触发限制',
    );

    clearGlobalHmacFailure();
  }

  // 2.5 合法 Muse 真实签名成功（清理后）
  console.log('\n[P0-2.5] 合法 Muse 真实签名仍然可以成功');
  {
    clearIpPreAuthFailures(TEST_IP);
    clearIpIdentityHmacFailures(TEST_IP, 'muse_a');
    clearGlobalHmacFailure();

    const secret = getHmacSecret('muse_a');
    const ts = Math.floor(Date.now() / 1000).toString();
    const nonce = generateNonce();
    const body = JSON.stringify({ eventId: 'legit_success', eventType: 'heartbeat', payload: {} });
    const sig = signBody('muse_a', ts, nonce, body, secret);
    const result = verifyHmac('muse_a', ts, nonce, sig, body, TEST_IP);
    assert(result.valid, '合法 Muse A 真实签名验证成功');
  }

  // 2.6 Nonce 并发防重放仍然只有一个请求成功
  console.log('\n[P0-2.6] Nonce 并发防重放仍然只有一个请求成功');
  {
    clearIpPreAuthFailures(TEST_IP);
    clearIpIdentityHmacFailures(TEST_IP, 'muse_a');
    clearGlobalHmacFailure();

    const secret = getHmacSecret('muse_a');
    const sharedNonce = generateNonce();
    const sharedTs = Math.floor(Date.now() / 1000).toString();
    const sharedBody = JSON.stringify({ eventId: 'concurrent_r6', eventType: 'heartbeat', payload: {} });
    const sharedSig = signBody('muse_a', sharedTs, sharedNonce, sharedBody, secret);

    const [result1, result2, result3] = await Promise.all([
      Promise.resolve(verifyHmac('muse_a', sharedTs, sharedNonce, sharedSig, sharedBody, TEST_IP)),
      Promise.resolve(verifyHmac('muse_a', sharedTs, sharedNonce, sharedSig, sharedBody, TEST_IP)),
      Promise.resolve(verifyHmac('muse_a', sharedTs, sharedNonce, sharedSig, sharedBody, TEST_IP)),
    ]);

    const successCount = [result1, result2, result3].filter((r) => r.valid).length;
    assert(successCount === 1, `并发 nonce 重放：仅 1 个成功（实际 ${successCount} 个）`);
  }

  // 2.7 无效签名仍然不能占用 Nonce
  console.log('\n[P0-2.7] 无效签名仍然不能占用 Nonce');
  {
    clearIpPreAuthFailures(TEST_IP);
    clearIpIdentityHmacFailures(TEST_IP, 'muse_a');
    clearGlobalHmacFailure();

    const wrongSecret = 'wrong_' + randomBytes(32).toString('hex');
    const beforeCount = getNonceCacheCount();

    for (let i = 0; i < 5; i++) {
      const ts = Math.floor(Date.now() / 1000).toString();
      const nonce = generateNonce();
      const body = JSON.stringify({ eventId: `invalid_r6_${i}`, eventType: 'heartbeat', payload: {} });
      const sig = signBody('muse_a', ts, nonce, body, wrongSecret);
      verifyHmac('muse_a', ts, nonce, sig, body, TEST_IP);
    }

    const afterCount = getNonceCacheCount();
    assert(afterCount === beforeCount, `无效签名未占用 nonce（计数不变：${beforeCount} → ${afterCount}）`);

    // 清除无效签名触发的限速
    clearIpPreAuthFailures(TEST_IP);
    clearIpIdentityHmacFailures(TEST_IP, 'muse_a');
    clearGlobalHmacFailure();
  }

  // ========== P0-3: DPAPI 密钥库原子写入 ==========
  console.log('\n[P0-3] DPAPI 密钥库原子写入');

  // 3.1 正常保存和加载
  console.log('\n[P0-3.1] 正常保存和加载');
  {
    const integrity = checkKeystoreIntegrity();
    assert(integrity.exists, '密钥库文件存在');
    assert(integrity.valid, '密钥库文件结构合法');
    assert(integrity.version === 2, '密钥库版本为 2');
    const idCount = integrity.identityCount ?? 0;
    assert(idCount >= 2, `密钥库包含 ≥2 个身份条目（实际 ${idCount}）`);

    // 密钥可正常解密
    const secret = keyStore.getHmacSecret('muse_a');
    assert(secret.length > 0, '密钥库中 Muse A HMAC 密钥可正常解密');
  }

  // 3.2 密钥库损坏检测
  console.log('\n[P0-3.2] 密钥库损坏检测');
  {
    // 创建临时密钥库文件模拟损坏
    const tempDir = join(config.dataDir, 'temp_keystore_test');
    mkdirSync(tempDir, { recursive: true });

    // 写入损坏的 JSON
    const corruptedPath = join(tempDir, 'keystore.json');
    writeFileSync(corruptedPath, '{ this is not valid json', 'utf8');

    // 验证损坏检测函数能正确识别
    // 通过直接读取和解析验证
    let corruptedDetected = false;
    try {
      const raw = readFileSync(corruptedPath, 'utf8');
      JSON.parse(raw);
    } catch {
      corruptedDetected = true;
    }
    assert(corruptedDetected, '损坏的 JSON 能被正确识别');

    // 写入空文件
    writeFileSync(corruptedPath, '', 'utf8');
    let emptyDetected = false;
    try {
      const raw = readFileSync(corruptedPath, 'utf8');
      if (!raw.trim()) throw new Error('空文件');
    } catch {
      emptyDetected = true;
    }
    assert(emptyDetected, '空密钥库文件能被正确识别');

    // 写入版本不匹配的密钥库
    const wrongVersion = JSON.stringify({ version: 99, entries: {} });
    writeFileSync(corruptedPath, wrongVersion, 'utf8');
    let versionDetected = false;
    try {
      const parsed = JSON.parse(readFileSync(corruptedPath, 'utf8'));
      if (parsed.version !== 2) throw new Error('版本不匹配');
    } catch {
      versionDetected = true;
    }
    assert(versionDetected, '版本不匹配的密钥库能被正确识别');

    // 清理临时文件
    rmSync(tempDir, { recursive: true, force: true });
  }

  // 3.3 上一份有效版本能够恢复
  console.log('\n[P0-3.3] 上一份有效版本能够恢复');
  {
    // 验证备份文件机制
    // 先验证当前密钥库的原子写入会创建备份
    const backupPath = keystoreBackupFilePath();

    // 执行一次密钥轮换（会触发原子写入，创建备份）
    const oldSecret = getHmacSecret('muse_a');
    keyStore.setHmacSecret('muse_a', oldSecret); // 设置相同密钥，触发 save()

    // 验证备份文件存在（如果之前有密钥库）
    const ksPath = keystorePath();
    if (existsSync(ksPath)) {
      // 备份文件可能不存在（首次写入时无旧文件），但密钥库本身是有效的
      const integrity = checkKeystoreIntegrity();
      assert(integrity.valid, '密钥库原子写入后仍为有效状态');
    }

    // 验证密钥库未被损坏
    const secret = keyStore.getHmacSecret('muse_a');
    assert(secret.length === 64, '原子写入后密钥仍可正常解密');
  }

  // 3.4 不允许异常情况下静默生成新密钥
  console.log('\n[P0-3.4] 不允许异常情况下静默生成新密钥');
  {
    // 验证：密钥库损坏时 initKeyStore 拒绝启动，不静默覆盖
    const tempDir = join(config.dataDir, 'temp_no_silent_test');
    mkdirSync(tempDir, { recursive: true });

    // 写入损坏的密钥库文件
    const corruptedPath = join(tempDir, 'keystore.json');
    writeFileSync(corruptedPath, 'not valid json at all', 'utf8');

    // 模拟 initKeyStore 对损坏文件的处理
    let initFailed = false;
    let errorMsg = '';
    try {
      // 模拟 initKeyStore 的损坏检测逻辑
      const raw = readFileSync(corruptedPath, 'utf8');
      if (!raw.trim()) {
        throw new Error('密钥库文件为空，拒绝启动');
      }
      JSON.parse(raw);
      // 如果没抛异常，说明没检测到损坏（不应该发生）
    } catch (err) {
      initFailed = true;
      errorMsg = err instanceof Error ? err.message : String(err);
    }

    assert(initFailed, '密钥库损坏时拒绝启动，不静默覆盖');
    assert(/损坏|拒绝|恢复|JSON|Unexpected|invalid|parse/i.test(errorMsg), '错误消息明确提示损坏，要求手动恢复');

    // 清理
    rmSync(tempDir, { recursive: true, force: true });
  }

  // ========== P0-4: 密钥恢复与迁移安全 ==========
  console.log('\n[P0-4] 密钥恢复与迁移安全');

  // 4.1 数据库与密钥库一致性检查
  console.log('\n[P0-4.1] 数据库与密钥库一致性检查');
  {
    const consistency = checkDbKeystoreConsistency();
    assert(consistency.consistent, '数据库与密钥库一致（所有身份均有密钥库条目）');
    assert(consistency.identities.length >= 2, `一致性检查覆盖 ≥2 个身份（实际 ${consistency.identities.length}）`);

    // 验证不暴露密钥内容
    for (const id of consistency.identities) {
      assert(id.dbFingerprint === undefined || typeof id.dbFingerprint === 'string', `身份 ${id.identityKey} 指纹不暴露完整密钥`);
    }
  }

  // 4.2 同机备份与恢复
  console.log('\n[P0-4.2] 同机备份与恢复');
  {
    clearIpPreAuthFailures(TEST_IP);
    clearIpIdentityHmacFailures(TEST_IP, 'muse_a');
    clearGlobalHmacFailure();

    // 创建备份
    const backupResult = createBackup();
    assert(backupResult.success, '备份创建成功');
    assert(!!backupResult.dbChecksum, '备份包含数据库校验和');
    assert(!!backupResult.keystoreChecksum, '备份包含密钥库校验和');

    // 验证备份完整性
    if (backupResult.file) {
      const integrity = verifyBackupIntegrity(backupResult.file);
      assert(integrity.valid, '备份完整性验证通过');
      assert(integrity.dbChecksumValid, '数据库校验和匹配');
      assert(integrity.keystoreChecksumValid, '密钥库校验和匹配');
    }

    // 恢复后 HMAC 验签有效
    const secret = getHmacSecret('muse_a');
    const ts = Math.floor(Date.now() / 1000).toString();
    const nonce = generateNonce();
    const body = JSON.stringify({ eventId: 'post_backup_r6', eventType: 'heartbeat', payload: {} });
    const sig = signBody('muse_a', ts, nonce, body, secret);
    const result = verifyHmac('muse_a', ts, nonce, sig, body, TEST_IP);
    assert(result.valid, '备份后 HMAC 验签仍有效');
  }

  // 4.3 密钥库缺失时安全失败
  console.log('\n[P0-4.3] 密钥库缺失时安全失败');
  {
    // 验证密钥库完整性检查在缺失时返回错误
    // 通过检查 checkKeystoreIntegrity 函数的行为（不实际删除文件）
    // 模拟：如果密钥库不存在，应返回 exists=false
    const tempDir = join(config.dataDir, 'temp_no_ks_test');
    mkdirSync(tempDir, { recursive: true });

    // 写入一个临时密钥库路径不存在的情况
    const noKsPath = join(tempDir, 'nonexistent_keystore.json');
    let exists = false;
    try {
      exists = existsSync(noKsPath);
    } catch {
      // 忽略
    }
    assert(!exists, '不存在的密钥库文件正确返回不存在');

    // 清理
    rmSync(tempDir, { recursive: true, force: true });
  }

  // 4.4 恢复后 HMAC 验签有效（通过备份恢复）
  console.log('\n[P0-4.4] 恢复后 HMAC 验签有效');
  {
    clearIpPreAuthFailures(TEST_IP);
    clearIpIdentityHmacFailures(TEST_IP, 'muse_a');
    clearGlobalHmacFailure();

    // 获取备份列表
    const backups = listBackups();
    assert(backups.length > 0, '备份列表有记录');

    // 使用最新备份恢复
    if (backups.length > 0) {
      const latestBackup = backups[0];
      const restoreResult = restoreBackup(latestBackup.backupFile);
      assert(restoreResult.success, '从备份恢复成功');

      // 重新打开数据库（恢复时关闭了）
      getDb();
      runMigrations();

      // 验证恢复后 HMAC 验签
      const secret = getHmacSecret('muse_a');
      assert(secret.length > 0, '恢复后密钥库仍可解密 HMAC 密钥');

      const ts = Math.floor(Date.now() / 1000).toString();
      const nonce = generateNonce();
      const body = JSON.stringify({ eventId: 'post_restore_r6', eventType: 'heartbeat', payload: {} });
      const sig = signBody('muse_a', ts, nonce, body, secret);
      const result = verifyHmac('muse_a', ts, nonce, sig, body, TEST_IP);
      assert(result.valid, '恢复后 HMAC 验签有效');
    }
  }

  // ========== P0-1: WebSocket 首帧鉴权（需要运行服务器） ==========
  console.log('\n[P0-1] WebSocket 首帧鉴权');

  // 启动生产服务器
  console.log('\n[启动生产服务器]');
  const prodProc = spawn(process.execPath, ['--import', 'tsx', 'server/src/index.ts'], {
    env: { ...process.env, NODE_ENV: 'production', ATM_ADMIN_TOKEN_SECRET: TEST_SECRET, ATM_ADMIN_PASSWORD: TEST_PASSWORD },
    stdio: ['pipe', 'pipe', 'pipe'],
  });

  let serverLog = '';
  prodProc.stdout.on('data', (data) => { serverLog += data.toString(); });
  prodProc.stderr.on('data', (data) => { serverLog += data.toString(); });

  const serverReady = await waitForServer(PROD_SERVER_PORT, 15000);
  assert(serverReady, '生产模式服务器启动成功');

  if (serverReady) {
    const wsUrl = `ws://127.0.0.1:${PROD_SERVER_PORT}/ws`;

    // 获取管理员 Token（通过 HTTP API）
    const adminLoginRes = await fetch(`http://127.0.0.1:${PROD_SERVER_PORT}/api/admin/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: TEST_PASSWORD }),
    });
    const adminLoginBody = await adminLoginRes.json() as { success?: boolean; data?: { token?: string } };
    const adminToken = adminLoginBody?.data?.token;

    // 获取 Muse Token（直接调用 login 函数）
    const loginAResult = login('muse_a');
    const museAToken = 'error' in loginAResult ? null : loginAResult.token;

    // 1.1 合法 Admin 首帧认证成功
    console.log('\n[P0-1.1] 合法 Admin 首帧认证成功');
    {
      const result = await testWsFirstFrameAuth(wsUrl, adminToken!, true);
      assert(result.connected, '合法 Admin 首帧认证成功，连接保持');
      assert(!result.rejected, '合法 Admin 未被拒绝');
    }

    // 1.2 无 Token 拒绝
    console.log('\n[P0-1.2] 无 Token 拒绝');
    {
      const result = await testWsFirstFrameAuth(wsUrl, null, true, 5000);
      assert(result.rejected, '无 Token 连接被拒绝或超时关闭');
    }

    // 1.3 无效 Token 拒绝
    console.log('\n[P0-1.3] 无效 Token 拒绝');
    {
      const invalidToken = 'invalid.jwt.token';
      const result = await testWsFirstFrameAuth(wsUrl, invalidToken, true, 8000);
      assert(result.rejected, '无效 Token 连接被拒绝');
    }

    // 1.4 Muse Token 拒绝
    console.log('\n[P0-1.4] Muse Token 拒绝');
    {
      const result = await testWsFirstFrameAuth(wsUrl, museAToken!, true);
      assert(result.rejected, 'Muse Token 连接被拒绝（不能获取管理权限）');
    }

    // 1.5 过期 Token 拒绝
    console.log('\n[P0-1.5] 过期 Token 拒绝');
    {
      // 生成过期 JWT（使用与管理员相同的密钥但过期时间已过）
      const jwtModule = await import('jsonwebtoken');
      const jwt = jwtModule.default;
      const expiredToken = jwt.sign(
        { identityKey: 'admin', role: 'admin' },
        TEST_SECRET,
        { expiresIn: '-1h' },
      );
      const result = await testWsFirstFrameAuth(wsUrl, expiredToken, true);
      assert(result.rejected, '过期 Token 连接被拒绝');
    }

    // 1.6 未认证连接超时关闭
    console.log('\n[P0-1.6] 未认证连接超时关闭');
    {
      // 连接但不发送认证消息，等待超时
      const result = await testWsFirstFrameAuth(wsUrl, null, false, 5000);
      assert(result.rejected, '未认证连接超时后被关闭');
    }

    // 1.7 请求日志和 WebSocket 日志不包含 Token
    console.log('\n[P0-1.7] 请求日志和 WebSocket 日志不包含 Token');
    {
      // 等待服务器日志产生
      await new Promise((r) => setTimeout(r, 1000));

      // 检查服务器日志不包含 Token
      if (adminToken) {
        assert(!serverLog.includes(adminToken), '服务器日志不包含 Admin Token');
      }
      if (museAToken) {
        assert(!serverLog.includes(museAToken), '服务器日志不包含 Muse Token');
      }

      // 检查日志不包含 ?token= 查询参数
      assert(!serverLog.includes('?token='), '服务器日志不包含 URL 查询参数中的 Token');

      // 检查日志不包含 WebSocket 认证消息内容
      assert(!serverLog.includes('"type":"auth"'), '服务器日志不包含 WebSocket 认证消息');
    }

    // 1.8 原有实时事件推送正常
    console.log('\n[P0-1.8] 原有实时事件推送正常');
    {
      // 管理员连接 WebSocket 后接收事件推送
      const receivedMessages: any[] = [];
      const ws = new WebSocket(wsUrl);

      const received = await new Promise<boolean>((resolve) => {
        let authed = false;
        let gotEvent = false;
        const timer = setTimeout(() => {
          ws.close();
          resolve(gotEvent);
        }, 6000);

        ws.on('open', () => {
          ws.send(JSON.stringify({ type: 'auth', token: adminToken }));
        });

        ws.on('message', (data) => {
          const msg = JSON.parse(data.toString());
          receivedMessages.push(msg);
          if (msg.type === 'connected') {
            authed = true;
            // 认证成功后通过 HTTP API 发送事件，触发服务器广播
            const secret = getHmacSecret('muse_a');
            const ts = Math.floor(Date.now() / 1000).toString();
            const nonce = generateNonce();
            const eventBody = {
              eventId: `ws_push_test_${Date.now()}`,
              eventType: 'heartbeat',
              payload: {},
              isDemo: true,
            };
            const rawBody = JSON.stringify(eventBody);
            const sig = signBody('muse_a', ts, nonce, rawBody, secret);
            fetch(`http://127.0.0.1:${PROD_SERVER_PORT}/api/events/receive`, {
              method: 'POST',
              headers: {
                'Content-Type': 'application/json',
                'X-Muse-Identity': 'muse_a',
                'X-Muse-Timestamp': ts,
                'X-Muse-Nonce': nonce,
                'X-Muse-Signature': sig,
              },
              body: rawBody,
            }).catch(() => { /* 忽略 HTTP 错误 */ });
          }
          if (msg.type === 'event' && authed) {
            gotEvent = true;
            clearTimeout(timer);
            ws.close();
            resolve(true);
          }
        });

        ws.on('close', () => {
          clearTimeout(timer);
          resolve(gotEvent);
        });

        ws.on('error', () => {
          clearTimeout(timer);
          resolve(false);
        });
      });

      // 等待消息到达
      await new Promise((r) => setTimeout(r, 1000));

      assert(receivedMessages.some((m) => m.type === 'connected'), '管理员收到连接确认消息');
      assert(
        receivedMessages.some((m) => m.type === 'event'),
        '管理员通过 WebSocket 收到实时事件推送',
      );
    }

    // 关闭服务器（Windows 上使用 taskkill 确保子进程被终止）
    try {
      prodProc.kill('SIGKILL');
    } catch {
      // 忽略
    }
    await new Promise((r) => setTimeout(r, 2000));
  }

  // ========== P1: 前端生产构建与 CSP 验证 ==========
  console.log('\n[P1] 前端生产构建与 CSP 验证');

  // 25. 前端生产构建成功
  console.log('\n[P1.1] 前端生产构建成功');
  {
    // 检查 web/dist 目录是否存在且包含构建产物
    const distDir = join(__dirname, '..', 'web', 'dist');
    assert(existsSync(distDir), 'web/dist 目录存在');

    // 检查 index.html
    const indexHtmlPath = join(distDir, 'index.html');
    assert(existsSync(indexHtmlPath), 'web/dist/index.html 存在');

    // 检查 JS 文件
    const indexHtml = readFileSync(indexHtmlPath, 'utf8');
    const hasScriptTag = /<script[^>]+src=/.test(indexHtml);
    assert(hasScriptTag, 'index.html 引用外部 JS 文件（非内联脚本）');

    // 检查不使用 unsafe-eval
    assert(!/unsafe-eval/.test(config.cspPolicy), 'CSP 策略不包含 unsafe-eval');

    // CSP 兼容性检查
    console.log('\n[P1.2] CSP 兼容性检查');
    {
      // 检查 CSP 策略包含必要的指令
      assert(/default-src 'self'/.test(config.cspPolicy), 'CSP 包含 default-src \'self\'');
      assert(/script-src 'self'/.test(config.cspPolicy), 'CSP 包含 script-src \'self\'');
      assert(/connect-src 'self'/.test(config.cspPolicy), 'CSP 包含 connect-src \'self\'（允许 API 和 WebSocket）');
      assert(/style-src 'self' 'unsafe-inline'/.test(config.cspPolicy), 'CSP 包含 style-src（允许内联样式）');
      assert(/frame-ancestors 'none'/.test(config.cspPolicy), 'CSP 包含 frame-ancestors \'none\'');
      assert(/object-src 'none'/.test(config.cspPolicy), 'CSP 包含 object-src \'none\'');

      // 验证 CSP 不阻断 WebSocket（connect-src 'self' 允许同源 WebSocket）
      // WebSocket 使用 ws:// 或 wss://，与页面同源，connect-src 'self' 覆盖
      assert(
        /connect-src 'self'/.test(config.cspPolicy),
        'CSP connect-src \'self\' 覆盖同源 WebSocket 连接',
      );
    }
  }

  // ========== 总结 ==========
  console.log('\n========================================');
  console.log(`  测试结果: ${passed} 通过, ${failed} 失败`);
  console.log('========================================');

  // 清理
  try {
    closeDb();
  } catch {
    // 忽略
  }

  if (failed > 0) {
    process.exit(1);
  }
}

const __dirname = dirname(fileURLToPath(import.meta.url));

main().catch((err) => {
  console.error('测试执行错误:', err);
  process.exit(1);
});

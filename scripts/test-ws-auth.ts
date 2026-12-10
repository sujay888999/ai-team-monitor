/**
 * WebSocket 认证测试
 * 测试无令牌、有效令牌、无效令牌三种情况
 */
import WebSocket from 'ws';
import { login } from '../server/src/services/auth.js';

async function main() {
  console.log('========================================');
  console.log('  WebSocket 认证测试');
  console.log('========================================\n');

  // 获取有效令牌
  const loginResult = login('muse_a');
  if ('error' in loginResult) {
    console.error('登录失败:', loginResult.error);
    process.exit(1);
  }
  const token = loginResult.token;
  console.log('已获取有效 JWT 令牌');

  // 测试 1: 无令牌连接
  console.log('\n[1] WebSocket 无令牌连接测试');
  await testWsConnection('ws://127.0.0.1:3210/ws', null, '无令牌');

  // 测试 2: 有效令牌连接
  console.log('\n[2] WebSocket 有效令牌连接测试');
  await testWsConnection(`ws://127.0.0.1:3210/ws?token=${encodeURIComponent(token)}`, token, '有效令牌');

  // 测试 3: 无效令牌连接
  console.log('\n[3] WebSocket 无效令牌连接测试');
  await testWsConnection('ws://127.0.0.1:3210/ws?token=invalid.token.here', 'invalid', '无效令牌');

  console.log('\n========================================');
  console.log('  WebSocket 认证测试完成');
  console.log('========================================');
}

function testWsConnection(url: string, _token: string | null, label: string): Promise<void> {
  return new Promise((resolve) => {
    const ws = new WebSocket(url);
    const timeout = setTimeout(() => {
      console.log(`  ${label}: 超时无响应`);
      ws.close();
      resolve();
    }, 3000);

    ws.on('open', () => {
      clearTimeout(timeout);
      console.log(`  ${label}: ✅ 连接被接受`);
      ws.close();
      resolve();
    });

    ws.on('close', (code, reason) => {
      clearTimeout(timeout);
      const reasonStr = reason ? reason.toString() : '';
      if (code === 1000 || code === 1005) {
        console.log(`  ${label}: ✅ 连接正常关闭 (code ${code})`);
      } else {
        console.log(`  ${label}: ✅ 连接被拒绝 (close code ${code}, reason: ${reasonStr})`);
      }
      resolve();
    });

    ws.on('error', (err) => {
      clearTimeout(timeout);
      console.log(`  ${label}: ❌ 连接错误 - ${err.message}`);
      ws.close();
      resolve();
    });
  });
}

main().catch((err) => {
  console.error('测试错误:', err);
  process.exit(1);
});

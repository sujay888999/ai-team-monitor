/**
 * 应用配置
 * 仅监听 127.0.0.1，不修改防火墙，不创建公网入口
 * 第五轮：管理员密钥持久化、CORS 收紧、CSP、限速与 nonce 容量配置
 * 第八轮：ATM_HOST 可配置监听地址（默认仍为 127.0.0.1）、限速 Map 容量与清理、全局限速监控
 */
import { join, dirname } from 'node:path';
import { randomBytes } from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));

/** 是否生产模式 */
const isProduction = process.env.NODE_ENV === 'production';

// ===== 管理员 JWT 签名密钥 =====
// 生产环境必须通过 ATM_ADMIN_TOKEN_SECRET 环境变量配置，否则拒绝启动。
// 开发/测试环境每次启动生成独立测试密钥（仅用于本地开发，非真实密钥，禁止在生产使用）。
const adminTokenSecret: string = (() => {
  const env = process.env.ATM_ADMIN_TOKEN_SECRET;
  if (env) {
    if (env.length < 32) {
      throw new Error(
        'ATM_ADMIN_TOKEN_SECRET 长度不足 32 字符，请使用足够强度的管理员 JWT 签名密钥',
      );
    }
    return env;
  }
  if (isProduction) {
    throw new Error(
      '生产环境必须配置 ATM_ADMIN_TOKEN_SECRET 环境变量（管理员 JWT 签名密钥，至少 32 字符），拒绝启动',
    );
  }
  // 开发/测试环境：独立测试密钥（随机生成，仅本地使用）
  return randomBytes(32).toString('hex');
})();

// ===== CORS 允许来源 =====
// 生产同源部署默认不开放 CORS。如需跨源访问，通过 ATM_CORS_ORIGINS 显式配置（逗号分隔）。
// 拒绝任意来源和 null origin。
const corsOrigins: string[] = (process.env.ATM_CORS_ORIGINS ?? '')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

// ===== 监听地址 =====
// 第八轮：新增 ATM_HOST 环境变量配置。
// 默认值仍为 127.0.0.1（仅本地回环），不修改防火墙，不开放公网或局域网访问。
// 不允许默认绑定 0.0.0.0。Tailscale 部署时需显式设置精确 Tailscale 接口地址。
// 对 0.0.0.0 提供明确警告，禁止将其作为默认值。
const host: string = (() => {
  const env = process.env.ATM_HOST;
  if (env) {
    // 验证地址合法性：仅允许 IPv4 地址
    // 拒绝 0.0.0.0 并给出明确警告
    if (env === '0.0.0.0') {
      throw new Error(
        'ATM_HOST=0.0.0.0 被禁止：该地址会监听所有网卡，暴露服务到所有网络接口。' +
        '请使用精确的本地地址（127.0.0.1）或 Tailscale 接口地址。',
      );
    }
    // 基本 IPv4 格式校验
    const ipv4Pattern = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
    const match = env.match(ipv4Pattern);
    if (!match) {
      throw new Error(
        `ATM_HOST 地址格式不合法：${env}。仅支持 IPv4 地址（如 127.0.0.1 或 Tailscale 接口 IP）。`,
      );
    }
    // 验证每段在 0-255 范围内
    for (let i = 1; i <= 4; i++) {
      const octet = parseInt(match[i], 10);
      if (octet < 0 || octet > 255) {
        throw new Error(
          `ATM_HOST 地址不合法：${env}。IPv4 地址每段必须在 0-255 范围内。`,
        );
      }
    }
    return env;
  }
  // 默认：仅监听本地回环
  return '127.0.0.1';
})();

export const config = {
  // 监听地址（第八轮：ATM_HOST 可配置，默认 127.0.0.1，禁止 0.0.0.0）
  host,
  port: 3210,

  // 前端开发服务器端口（Vite 代理目标）
  webDevPort: 5173,

  // 是否生产模式
  isProduction,

  // 数据库
  dataDir: join(__dirname, '..', '..', 'data'),
  backupDir: join(__dirname, '..', '..', 'data', 'backups'),
  dbFile: 'monitor.db',

  // JWT
  jwtExpiresIn: '12h',

  // 管理员 JWT 签名密钥（独立认证体系，与 Muse token_secret 完全分离）
  adminTokenSecret,

  // CORS 允许来源（生产同源默认空数组 = 不开放 CORS）
  corsOrigins,

  // Nonce 防重放
  nonceExpireSeconds: 600, // nonce 有效期（10 分钟，与时间戳 ±5 分钟窗口匹配）
  nonceCleanupIntervalMs: 60000, // nonce 清理间隔（每 60 秒）
  nonceCacheMaxRows: 50000, // nonce_cache 容量上限（防止有效请求洪泛撑爆缓存）

  // 登录速率限制
  maxLoginFailures: 5, // 单 IP+用户名最大失败次数
  loginBlockWindowMs: 5 * 60 * 1000, // 限制窗口（5 分钟）
  maxGlobalLoginFailures: 30, // 全局失败上限（窗口内）

  // Muse 数据入口限速
  museEventMaxPerMinute: 120, // 每身份每分钟最大请求数
  museEventMaxBatch: 100, // 单次补传最大事件数

  // HMAC 无效签名限速（第八轮：IP 预认证 + IP+身份 维度，全局改为监控）
  hmacIpPreAuthMax: 20, // 单 IP 预认证最大失败数（身份验证前，防止 IP 洪泛）
  hmacIpPreAuthWindowMs: 5 * 60 * 1000, // IP 预认证限制窗口
  hmacIpIdentityMax: 10, // 单 IP+身份最大 HMAC 失败数（防跨 IP 锁定）
  hmacIpIdentityWindowMs: 5 * 60 * 1000, // IP+身份限制窗口
  hmacGlobalMax: 100, // 全局最大 HMAC 失败数（仅用于监控告警，不阻断验证）
  hmacGlobalWindowMs: 5 * 60 * 1000, // 全局监控窗口
  hmacAttemptRateMax: 300, // 全局每分钟最大验证尝试数（仅监控，不阻断）
  wsAuthTimeoutMs: 3000, // WebSocket 首帧认证超时（毫秒）

  // 限速 Map 容量与清理（第八轮新增）
  rateLimitMapMaxEntries: 10000, // IP 限速 Map 最大条目数（防止无限增长）
  rateLimitCleanupIntervalMs: 60000, // 限速 Map 过期清理间隔（每 60 秒）

  // 备份
  backupIntervalHours: 6,
  backupRetentionDays: 14,

  // 告警
  heartbeatTimeoutSeconds: 120,

  // 生产 CSP 策略（限制 script-src、connect-src、frame-ancestors，不使用 unsafe-eval）
  cspPolicy: [
    "default-src 'self'",
    "script-src 'self'",
    "connect-src 'self'",
    "img-src 'self' data:",
    "style-src 'self' 'unsafe-inline'",
    "object-src 'none'",
    "frame-ancestors 'none'",
    "base-uri 'self'",
    "form-action 'self'",
  ].join('; '),

  // 是否开发模式
  dev: !isProduction,
};

export type AppConfig = typeof config;

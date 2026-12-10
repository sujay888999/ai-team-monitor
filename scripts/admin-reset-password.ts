/**
 * 管理员密码重置 CLI 工具（第八轮新增）
 *
 * 用途：本地控制台重置管理员密码，不通过 HTTP 接口暴露。
 *
 * 安全特性：
 *   - 仅在本机控制台执行，无 HTTP 密码重置接口
 *   - 使用项目现有 scrypt 算法（resetAdminPassword）
 *   - 重置前自动备份数据库（createBackup）
 *   - 只更新密码哈希和盐值，不改变管理员身份 ID
 *   - 密码输入不回显（通过 PowerShell SecureString 读取）
 *   - 不输出密码、哈希或盐值
 *   - 密码重置成功后提示管理员重新登录
 *
 * P0-7-PROD-BLOCKER-01 备份流程（R3 §4.3）：
 *   B：迁移前备份（pre-migration）
 *   迁移：runMigrations()
 *   C：迁移后、密码重置前备份
 *   密码重置：resetAdminPassword()
 *   D：密码重置后的安全备份
 *
 * 每次备份失败都按照安全策略处理，禁止在缺少必要恢复保障时继续操作。
 * 仅 D（重置后备份）失败时输出警告，因为密码重置已成功，不影响结果。
 *
 * 使用方法：
 *   npm run admin:reset-password -- [username]
 *
 * 示例：
 *   npm run admin:reset-password -- admin
 */
import { execFileSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';
import { resetAdminPassword } from '../server/src/services/auth.js';
import { createBackup } from '../server/src/services/backup.js';
import { runMigrations } from '../server/src/db/migrations.js';

/** CLI 执行结果 */
export interface CliResult {
  success: boolean;
  exitCode: number;
  step: string;
  error?: string;
  backupFiles?: string[];
}

/**
 * 通过 PowerShell 安全读取密码（不回显到终端）
 * 使用 SecureString 读取，在内存中转换为明文后返回。
 */
function readPassword(prompt: string): string {
  const psScript = [
    `$pwd = Read-Host -Prompt '${prompt}' -AsSecureString`,
    '$bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($pwd)',
    'try {',
    '  $plain = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)',
    '} finally {',
    '  [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)',
    '}',
    '$plain',
  ].join('\n');

  const result = execFileSync('powershell', ['-NoProfile', '-Command', psScript], {
    encoding: 'utf8',
    maxBuffer: 10 * 1024 * 1024,
  });

  return result.trim();
}

/**
 * 确认密码输入
 */
function confirmPassword(password: string): boolean {
  const confirm = readPassword('请再次输入新密码以确认');
  return confirm === password;
}

/**
 * 执行密码重置完整流程（含备份步骤）
 *
 * 可通过依赖注入替换函数，用于隔离环境测试。
 * 不调用 process.exit()，返回结果对象，由调用方决定退出行为。
 *
 * @param opts 执行参数
 */
export function runResetFlow(opts: {
  username: string;
  password: string;
  runMigrationsFn?: typeof runMigrations;
  createBackupFn?: typeof createBackup;
  resetAdminPasswordFn?: typeof resetAdminPassword;
}): CliResult {
  const runMigrationsFn = opts.runMigrationsFn ?? runMigrations;
  const createBackupFn = opts.createBackupFn ?? createBackup;
  const resetAdminPasswordFn = opts.resetAdminPasswordFn ?? resetAdminPassword;
  const backupFiles: string[] = [];

  // ========== B：迁移前备份 ==========
  console.log('\n[CLI] 迁移前正在备份数据库（Type B）...');
  const backupB = createBackupFn();
  if (!backupB.success) {
    console.error(`[CLI] 迁移前备份失败: ${backupB.error}`);
    console.error('[CLI] 为安全起见，已取消密码重置操作（未执行迁移）');
    return {
      success: false,
      exitCode: 1,
      step: 'pre-migration-backup',
      error: backupB.error,
      backupFiles,
    };
  }
  if (backupB.file) backupFiles.push(backupB.file);
  console.log(`[CLI] 迁移前备份成功: ${backupB.file}`);

  // ========== 迁移 ==========
  console.log('\n[CLI] 正在执行数据库迁移...');
  try {
    runMigrationsFn();
    console.log('[CLI] 数据库迁移完成');
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    console.error(`[CLI] 数据库迁移失败: ${msg}`);
    console.error('[CLI] 为安全起见，已取消密码重置操作（迁移前备份已创建）');
    return {
      success: false,
      exitCode: 1,
      step: 'migration',
      error: msg,
      backupFiles,
    };
  }

  // ========== C：迁移后、密码重置前备份 ==========
  console.log('\n[CLI] 迁移后正在备份数据库（Type C）...');
  const backupC = createBackupFn();
  if (!backupC.success) {
    console.error(`[CLI] 迁移后备份失败: ${backupC.error}`);
    console.error('[CLI] 为安全起见，已取消密码重置操作（迁移前备份已创建）');
    return {
      success: false,
      exitCode: 1,
      step: 'pre-reset-backup',
      error: backupC.error,
      backupFiles,
    };
  }
  if (backupC.file) backupFiles.push(backupC.file);
  console.log(`[CLI] 迁移后备份成功: ${backupC.file}`);

  // ========== 密码重置 ==========
  console.log('\n[CLI] 正在重置密码...');
  const result = resetAdminPasswordFn(opts.username, opts.password);
  if (!result.success) {
    console.error(`[CLI] 密码重置失败: ${result.error}`);
    console.error('[CLI] 数据库备份已创建，如需回滚可使用备份恢复');
    return {
      success: false,
      exitCode: 1,
      step: 'password-reset',
      error: result.error,
      backupFiles,
    };
  }

  // ========== D：重置后安全状态备份 ==========
  console.log('\n[CLI] 密码重置成功，正在创建安全状态备份（Type D）...');
  const backupD = createBackupFn();
  if (!backupD.success) {
    console.error(`[CLI] 警告：密码重置后备份失败: ${backupD.error}`);
    console.error('[CLI] 密码重置已成功，但安全状态备份未创建，请手动备份');
    return {
      success: true,
      exitCode: 0,
      step: 'complete-with-warning',
      error: backupD.error,
      backupFiles,
    };
  }
  if (backupD.file) backupFiles.push(backupD.file);
  console.log(`[CLI] 安全状态备份成功: ${backupD.file}`);

  return {
    success: true,
    exitCode: 0,
    step: 'complete',
    backupFiles,
  };
}

/**
 * CLI 入口函数（交互式）
 */
export function main(): void {
  const args = process.argv.slice(2);
  const username = args[0] || process.env.ATM_ADMIN_USER || 'admin';

  console.log('========================================');
  console.log('  管理员密码重置 CLI（本地控制台）');
  console.log('========================================');
  console.log(`  目标用户: ${username}`);
  console.log('  说明：密码输入不会回显到终端');
  console.log('========================================\n');

  // 1. 读取新密码（不回显）
  const newPassword = readPassword('请输入新密码（至少 12 位，含大小写字母、数字和符号）');

  if (!newPassword) {
    console.error('[CLI] 密码为空，取消操作');
    process.exit(1);
  }

  // 2. 确认密码
  if (!confirmPassword(newPassword)) {
    console.error('[CLI] 两次输入的密码不一致，取消操作');
    process.exit(1);
  }

  // 3. 执行完整流程
  const result = runResetFlow({ username, password: newPassword });

  if (!result.success) {
    console.error(`\n[CLI] 密码重置未完成，当前步骤: ${result.step}`);
    process.exit(result.exitCode);
  }

  // 4. 成功提示
  console.log('\n========================================');
  console.log('  ✅ 密码重置成功');
  console.log('========================================');
  console.log('  请使用新密码重新登录。');
  console.log('  此前签发的管理员 Token 仍然有效（JWT 过期时间为 12 小时）。');
  console.log('  如需使此前签发的 Token 立即失效，请轮换 ATM_ADMIN_TOKEN_SECRET 环境变量。');
  console.log('========================================');

  if (result.step === 'complete-with-warning') {
    console.warn('[CLI] 注意：重置后备份未完成，请手动执行备份。');
  }

  process.exit(0);
}

// 仅在直接执行时运行 main()，被测试导入时不执行
if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  main();
}

/**
 * P0-7-PROD-BLOCKER-01：生产管理员账户只读核查脚本
 *
 * 用途：在获得生产环境访问授权后，以只读方式查询管理员账户状态，
 *       用于部署前核查和部署后验证。
 *
 * 安全约束：
 *   - 只读查询，不修改任何数据
 *   - 不输出密码哈希、盐值、Token、密钥或其他敏感信息
 *   - 可安全在生产环境执行
 *
 * 退出码：
 *   0 — 审计成功且无异常
 *   2 — 审计完成但发现异常
 *   1 — 审计执行失败（数据库不存在、连接失败、查询异常、路径非法等）
 *
 * 使用方法：
 *   必须显式指定数据库绝对路径：
 *   npx tsx scripts/admin-audit-check.ts --db <绝对路径>
 *
 *   不传 --db、传空值、传相对路径时，脚本拒绝执行并返回退出码 1。
 *   脚本输出规范化后的绝对路径，避免因工作目录不同而产生歧义。
 */
import { DatabaseSync } from 'node:sqlite';
import { existsSync } from 'node:fs';
import { join, dirname, isAbsolute, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));

// ========== 参数解析 ==========

function parseArgs(): { dbPath: string } {
  const args = process.argv.slice(2);
  const dbIndex = args.indexOf('--db');

  // 强制要求显式指定 --db 参数，禁止默认路径回退
  if (dbIndex === -1) {
    console.error('[错误] 必须显式指定数据库路径，请使用 --db <绝对路径> 参数');
    console.error('  示例: npx tsx scripts/admin-audit-check.ts --db D:\\生产路径\\data\\monitor.db');
    process.exit(1);
  }

  const dbPath = args[dbIndex + 1];

  // 拒绝空路径
  if (!dbPath || dbPath.trim() === '') {
    console.error('[错误] --db 参数值为空，请提供有效的数据库文件绝对路径');
    process.exit(1);
  }

  // 强制要求绝对路径
  if (!isAbsolute(dbPath)) {
    console.error(`[错误] --db 参数必须为绝对路径，收到相对路径: ${dbPath}`);
    console.error('  请提供操作系统绝对路径，例如:');
    console.error('  Windows: D:\\path\\to\\monitor.db');
    console.error('  Linux/macOS: /path/to/monitor.db');
    process.exit(1);
  }

  // 规范化路径，输出实际使用的绝对路径，避免因工作目录不同产生歧义
  const normalizedPath = resolve(dbPath);

  return { dbPath: normalizedPath };
}

// ========== 主逻辑 ==========

function main(): void {
  const { dbPath } = parseArgs();

  console.log('========================================');
  console.log('  P0-7-PROD-BLOCKER-01 管理员账户只读核查');
  console.log('========================================');
  console.log(`[审计目标] 数据库绝对路径：${dbPath}`);
  console.log('  模式: 只读（不修改任何数据）');
  console.log('========================================\n');

  // 验证数据库文件存在
  if (!existsSync(dbPath)) {
    console.error(`[错误] 数据库文件不存在: ${dbPath}`);
    process.exit(1);
  }

  // 以只读模式打开数据库
  let db: DatabaseSync;
  try {
    db = new DatabaseSync(dbPath, { readOnly: true });
  } catch (err) {
    console.error(`[错误] 无法打开数据库（只读模式）: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }

  // 退出码：0=成功无异常，2=发现异常，1=执行失败
  let exitCode = 0;

  try {
    // 开启显式只读事务（BEGIN DEFERRED），确保 Schema 检查、列检查、
    // 管理员数据查询使用同一事务连接和同一快照。
    // 不使用 BEGIN IMMEDIATE，不主动获取写锁。
    // readOnly: true 模式下 BEGIN/COMMIT/ROLLBACK 为事务控制语句，非写操作。
    db.exec('BEGIN');

    // ========== Schema 预检 ==========
    // 先检查 admin_users 表和 password_security_version 列是否存在
    // 旧 Schema 数据库可能没有该列，需要优雅处理
    console.log('--- 数据库 Schema 检查 ---\n');

    const tableRows = db.prepare("SELECT name FROM sqlite_master WHERE type='table'").all() as Array<{ name: string }>;
    const tableNames = tableRows.map(r => r.name);

    let hasAnomalies = false;

    if (!tableNames.includes('admin_users')) {
      console.log('  ❌ admin_users 表不存在');
      hasAnomalies = true;
    } else {
      // 检查 password_security_version 列是否存在
      const colRows = db.prepare('PRAGMA table_info(admin_users)').all() as Array<{ name: string }>;
      const colNames = colRows.map(r => r.name);

      if (colNames.includes('password_security_version')) {
        console.log('  ✅ password_security_version 列已存在');
      } else {
        console.log('  ❌ password_security_version 列不存在（数据库未迁移）');
        hasAnomalies = true;
      }

      // 检查必需列是否存在
      const requiredCols = ['id', 'username', 'password_hash', 'password_salt', 'role', 'status', 'password_security_version'];
      const missingCols = requiredCols.filter(c => !colNames.includes(c));
      if (missingCols.length > 0) {
        console.log(`  ⚠️ admin_users 表缺少列: ${missingCols.join(', ')}`);
        hasAnomalies = true;
      } else {
        console.log('  ✅ admin_users 表结构完整');
      }
    }

    // ========== 1. 查询全部管理员（不含敏感字段） ==========
    console.log('\n--- 管理员账户清单 ---\n');

    // 根据 Schema 是否存在 password_security_version 列，选择不同的查询
    const colRows2 = db.prepare('PRAGMA table_info(admin_users)').all() as Array<{ name: string }>;
    const colNames2 = colRows2.map(r => r.name);
    const hasVersionCol = colNames2.includes('password_security_version');

    interface AdminRow {
      id: number;
      username: string;
      role: string;
      status: string;
      password_security_version: number | null;
      created_at: string;
      updated_at: string;
    }

    let admins: AdminRow[];

    if (hasVersionCol) {
      admins = db.prepare(
        'SELECT id, username, role, status, password_security_version, created_at, updated_at FROM admin_users ORDER BY id'
      ).all() as AdminRow[];
    } else {
      // 旧 Schema：不查询 password_security_version 列，设为 null
      admins = db.prepare(
        'SELECT id, username, role, status, created_at, updated_at FROM admin_users ORDER BY id'
      ).all() as Array<{ id: number; username: string; role: string; status: string; created_at: string; updated_at: string }>;
      // 补充 password_security_version = null（旧 Schema 无此列，视为未迁移）
      admins = (admins as Array<Partial<AdminRow>>).map(a => ({
        ...a,
        password_security_version: null,
      })) as AdminRow[];
    }

    // 所有数据库查询（Schema 检查、列检查、管理员数据查询）已完成，
    // 提交只读事务，释放快照锁。后续统计和汇总为内存操作，不涉及数据库查询。
    db.exec('COMMIT');

    const totalAdmins = admins.length;

    if (totalAdmins === 0) {
      console.log('  ⚠️ 数据库中无管理员记录');
      hasAnomalies = true;
    } else {
      // 表格输出
      console.log('  序号  用户名            角色    状态      版本    创建时间              更新时间');
      console.log('  ' + '-'.repeat(90));
      for (let i = 0; i < admins.length; i++) {
        const a = admins[i];
        const versionStr = a.password_security_version === null ? 'NULL' : String(a.password_security_version);
        const statusIcon = a.status === 'active' ? 'active' : a.status;
        const versionIcon = a.password_security_version === 1 ? '1 ✅' : a.password_security_version === 0 ? '0 ❌' : versionStr;
        console.log(
          `  ${String(i + 1).padStart(4)}  ${a.username.padEnd(16)}  ${a.role.padEnd(6)}  ${statusIcon.padEnd(8)}  ${versionIcon.padEnd(8)}  ${a.created_at}  ${a.updated_at}`
        );
      }
    }

    console.log(`\n  管理员总数: ${totalAdmins}`);

    // ========== 2. 状态统计 ==========
    console.log('\n--- 状态统计 ---\n');

    const activeCount = admins.filter(a => a.status === 'active').length;
    const disabledCount = admins.filter(a => a.status === 'disabled').length;
    const otherStatusCount = totalAdmins - activeCount - disabledCount;

    console.log(`  active   账户: ${activeCount}`);
    console.log(`  disabled 账户: ${disabledCount}`);
    if (otherStatusCount > 0) {
      console.log(`  其他状态 账户: ${otherStatusCount}`);
    }

    // ========== 3. 版本统计 ==========
    console.log('\n--- 密码安全版本统计 ---\n');

    const version1Count = admins.filter(a => a.password_security_version === 1).length;
    const version0Count = admins.filter(a => a.password_security_version === 0).length;
    const versionNullCount = admins.filter(a => a.password_security_version === null).length;
    const versionOtherCount = totalAdmins - version1Count - version0Count - versionNullCount;

    console.log(`  version=1 （安全）: ${version1Count}`);
    console.log(`  version=0 （未迁移）: ${version0Count}`);
    console.log(`  version=NULL    : ${versionNullCount}`);
    if (versionOtherCount > 0) {
      console.log(`  version=其他     : ${versionOtherCount}`);
    }

    // ========== 4. 异常记录检查 ==========
    console.log('\n--- 异常记录检查 ---\n');

    // 4.1 未迁移账户
    const unmigrated = admins.filter(a => a.password_security_version !== 1);
    if (unmigrated.length > 0) {
      hasAnomalies = true;
      console.log(`  ⚠️ 未迁移账户（version != 1）: ${unmigrated.length} 个`);
      for (const a of unmigrated) {
        const v = a.password_security_version === null ? 'NULL' : String(a.password_security_version);
        console.log(`     - ${a.username} (status=${a.status}, version=${v})`);
      }
    } else {
      console.log(`  ✅ 全部管理员已迁移（version=1）`);
    }

    // 4.2 disabled 账户
    if (disabledCount > 0) {
      console.log(`\n  ℹ️ disabled 账户: ${disabledCount} 个（CLI 可迁移，迁移后仍为 disabled）`);
      for (const a of admins.filter(a => a.status === 'disabled')) {
        const v = a.password_security_version === null ? 'NULL' : String(a.password_security_version);
        const icon = a.password_security_version === 1 ? '✅' : '❌';
        console.log(`     - ${a.username} (version=${v}) ${icon}`);
      }
    }

    // ========== 5. 总结 ==========
    console.log('\n========================================');
    console.log('  核查总结');
    console.log('========================================');
    console.log(`  管理员总数: ${totalAdmins}`);
    console.log(`  active: ${activeCount}, disabled: ${disabledCount}`);
    console.log(`  version=1: ${version1Count}, version=0: ${version0Count}, NULL: ${versionNullCount}`);

    if (hasAnomalies) {
      console.log('\n  ⚠️ 存在异常记录，请检查上述明细');
      exitCode = 2;
    } else {
      console.log('\n  ✅ 未发现异常记录');
    }

    console.log('\n  敏感信息（密码哈希、盐值等）未输出，符合安全约束');
    console.log('========================================');

  } catch (err) {
    // 回滚事务（如果事务已开启但未提交），确保不遗留未结束事务。
    // ROLLBACK 为事务控制语句，非写操作，在 readOnly 模式下可安全执行。
    try { db.exec('ROLLBACK'); } catch { /* 事务可能未开启或已回滚，忽略 */ }
    console.error(`[错误] 查询失败: ${err instanceof Error ? err.message : String(err)}`);
    exitCode = 1;
  } finally {
    db.close();
    console.log('\n[核查完成] 数据库已关闭');
  }

  process.exit(exitCode);
}

main();

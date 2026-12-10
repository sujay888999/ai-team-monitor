/**
 * Windows DPAPI 封装
 * 通过 PowerShell 调用 System.Security.Cryptography.ProtectedData，
 * 对密钥进行 DPAPI 加密/解密（CurrentUser 范围）。
 *
 * DPAPI 保护的数据与当前 Windows 用户和机器绑定，
 * 仅在同一用户上下文下可解密，适合本地部署的密钥保护。
 *
 * 数据以 base64 传递，使用 -EncodedCommand 避免命令行转义和 $ 符号问题。
 */
import { execFileSync } from 'node:child_process';

/**
 * 将 PowerShell 脚本编码为 -EncodedCommand 格式（Base64 UTF-16LE）
 * 避免 -Command 模式下的 $ 符号转义和引号问题。
 */
function encodePsCommand(ps: string): string {
  return Buffer.from(ps, 'utf16le').toString('base64');
}

/**
 * DPAPI 加密
 * @param data 原始数据
 * @param entropy 附加熵（防止密文被跨条目交换）
 * @returns base64 编码的 DPAPI 密文
 */
export function dpapiProtect(data: Buffer, entropy: string): string {
  const dataB64 = data.toString('base64');
  const entropyB64 = Buffer.from(entropy, 'utf8').toString('base64');

  const ps = [
    '$ProgressPreference = "SilentlyContinue";',
    'Add-Type -AssemblyName System.Security;',
    `$data = [Convert]::FromBase64String('${dataB64}');`,
    `$entropy = [Convert]::FromBase64String('${entropyB64}');`,
    `$p = [System.Security.Cryptography.ProtectedData]::Protect($data, $entropy, 'CurrentUser');`,
    '[Convert]::ToBase64String($p)',
  ].join('\n');

  const out = execFileSync('powershell', ['-NoProfile', '-EncodedCommand', encodePsCommand(ps)], {
    encoding: 'utf8',
    maxBuffer: 10 * 1024 * 1024,
  });

  // 过滤可能的 CLIXML 前缀，只保留纯 base64 密文
  const lines = out.trim().split('\n');
  const result = lines[lines.length - 1].trim();
  if (!result) {
    throw new Error('DPAPI 加密失败：PowerShell 无输出');
  }
  return result;
}

/**
 * DPAPI 解密
 * @param blob base64 编码的 DPAPI 密文
 * @param entropy 附加熵（须与加密时一致）
 * @returns 解密后的原始数据
 */
export function dpapiUnprotect(blob: string, entropy: string): Buffer {
  const entropyB64 = Buffer.from(entropy, 'utf8').toString('base64');

  const ps = [
    '$ProgressPreference = "SilentlyContinue";',
    'Add-Type -AssemblyName System.Security;',
    `$blob = [Convert]::FromBase64String('${blob}');`,
    `$entropy = [Convert]::FromBase64String('${entropyB64}');`,
    `$u = [System.Security.Cryptography.ProtectedData]::Unprotect($blob, $entropy, 'CurrentUser');`,
    '[System.Text.Encoding]::UTF8.GetString($u)',
  ].join('\n');

  const out = execFileSync('powershell', ['-NoProfile', '-EncodedCommand', encodePsCommand(ps)], {
    encoding: 'utf8',
    maxBuffer: 10 * 1024 * 1024,
  });

  // 过滤可能的 CLIXML 前缀，只取最后一行纯文本输出
  const lines = out.trim().split('\n');
  const result = lines[lines.length - 1].trim();
  if (!result) {
    throw new Error('DPAPI 解密失败：PowerShell 无输出');
  }
  return Buffer.from(result, 'utf8');
}

/** 生成条目级熵，防止密文跨条目交换 */
export function entropyFor(identityKey: string, purpose: string): string {
  return `${identityKey}:${purpose}`;
}

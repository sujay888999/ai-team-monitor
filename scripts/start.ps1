# AI Team Monitor — Windows 启动脚本
# 启动后端服务（Fastify）和前端开发服务器（Vite）
# 仅监听 127.0.0.1，不修改防火墙

param(
    [string]$BackendPort = "3210",
    [string]$WebPort = "5173"
)

$ErrorActionPreference = "Stop"
$ProjectDir = "D:\AI-Team-Monitor"
$BackendLog = "$ProjectDir\data\logs\backend.log"
$WebLog = "$ProjectDir\data\logs\web.log"

# 创建日志目录
$LogDir = "$ProjectDir\data\logs"
if (-not (Test-Path $LogDir)) {
    New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
}

Write-Host "========================================"
Write-Host "  AI Team Monitor — 启动中..."
Write-Host "========================================"

# 检查 Node.js
$NodeVersion = node -v
if (-not $NodeVersion) {
    Write-Host "[错误] 未找到 Node.js，请先安装 Node.js 22+（推荐 24.x）" -ForegroundColor Red
    exit 1
}
Write-Host "[检查] Node.js: $NodeVersion"

# 检查是否已运行
$BackendRunning = Get-Process -Name "node" -ErrorAction SilentlyContinue | Where-Object {
    $_.CommandLine -match "tsx.*server/src/index" -or $_.CommandLine -match "tsx.*server"
}

if ($BackendRunning) {
    Write-Host "[警告] 后端服务可能已在运行，先停止后再启动" -ForegroundColor Yellow
    Stop-Process -Id $BackendRunning.Id -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
}

# 启动后端
Write-Host ""
Write-Host "[启动] 后端服务 (http://127.0.0.1:$BackendPort)..." -ForegroundColor Green
$BackendProc = Start-Process -FilePath "npx" -ArgumentList "tsx", "server/src/index.ts" `
    -WorkingDirectory $ProjectDir `
    -RedirectStandardOutput $BackendLog `
    -RedirectStandardError "$LogDir\backend-error.log" `
    -WindowStyle Hidden -PassThru

Write-Host "[启动] 后端进程 PID: $($BackendProc.Id)"

# 等待后端启动
$BackendReady = $false
for ($i = 0; $i -lt 15; $i++) {
    Start-Sleep -Seconds 1
    try {
        $Health = Invoke-WebRequest -Uri "http://127.0.0.1:$BackendPort/api/health" -UseBasicParsing -TimeoutSec 2
        if ($Health.StatusCode -eq 200) {
            $BackendReady = $true
            break
        }
    } catch {
        # 继续等待
    }
}

if ($BackendReady) {
    Write-Host "[成功] 后端服务已启动" -ForegroundColor Green
} else {
    Write-Host "[错误] 后端服务启动超时，请查看日志: $BackendLog" -ForegroundColor Red
    Write-Host "       错误日志: $LogDir\backend-error.log" -ForegroundColor Red
    exit 1
}

# 启动前端
Write-Host ""
Write-Host "[启动] 前端服务 (http://127.0.0.1:$WebPort)..." -ForegroundColor Green
$WebProc = Start-Process -FilePath "npx" -ArgumentList "vite", "--config", "web/vite.config.ts" `
    -WorkingDirectory $ProjectDir `
    -RedirectStandardOutput $WebLog `
    -RedirectStandardError "$LogDir\web-error.log" `
    -WindowStyle Hidden -PassThru

Write-Host "[启动] 前端进程 PID: $($WebProc.Id)"

# 等待前端启动
$WebReady = $false
for ($i = 0; $i -lt 15; $i++) {
    Start-Sleep -Seconds 1
    try {
        $WebCheck = Invoke-WebRequest -Uri "http://127.0.0.1:$WebPort/" -UseBasicParsing -TimeoutSec 2
        if ($WebCheck.StatusCode -eq 200) {
            $WebReady = $true
            break
        }
    } catch {
        # 继续等待
    }
}

if ($WebReady) {
    Write-Host "[成功] 前端服务已启动" -ForegroundColor Green
} else {
    Write-Host "[错误] 前端服务启动超时，请查看日志: $WebLog" -ForegroundColor Red
    exit 1
}

# 保存 PID 文件
$PidFile = "$ProjectDir\data\pids.json"
$PidData = @{
    backend_pid = $BackendProc.Id
    web_pid = $WebProc.Id
    started_at = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
}
$PidData | ConvertTo-Json | Set-Content $PidFile -Encoding UTF8

Write-Host ""
Write-Host "========================================"
Write-Host "  AI Team Monitor 已启动"
Write-Host "========================================"
Write-Host "  监控面板: http://127.0.0.1:$WebPort"
Write-Host "  后端 API: http://127.0.0.1:$BackendPort/api"
Write-Host "  WebSocket: ws://127.0.0.1:$BackendPort/ws"
Write-Host "  数据库:   $ProjectDir\data\monitor.db"
Write-Host "  备份目录: $ProjectDir\data\backups"
Write-Host "  日志目录: $LogDir"
Write-Host ""
Write-Host "  PID 文件: $PidFile"
Write-Host "  停止服务: 运行 stop.ps1"
Write-Host "========================================"

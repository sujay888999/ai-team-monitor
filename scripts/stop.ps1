# AI Team Monitor — Windows 停止脚本
# 停止后端服务和前端开发服务器

$ErrorActionPreference = "SilentlyContinue"
$ProjectDir = "D:\AI-Team-Monitor"
$PidFile = "$ProjectDir\data\pids.json"

Write-Host "========================================"
Write-Host "  AI Team Monitor — 停止中..."
Write-Host "========================================"

# 从 PID 文件读取
if (Test-Path $PidFile) {
    $PidData = Get-Content $PidFile -Raw | ConvertFrom-Json
    $BackendPid = $PidData.backend_pid
    $WebPid = $PidData.web_pid

    # 停止后端
    if ($BackendPid) {
        $BackendProc = Get-Process -Id $BackendPid -ErrorAction SilentlyContinue
        if ($BackendProc) {
            Stop-Process -Id $BackendPid -Force
            Write-Host "[停止] 后端服务 PID $BackendPid" -ForegroundColor Green
        }
    }

    # 停止前端
    if ($WebPid) {
        $WebProc = Get-Process -Id $WebPid -ErrorAction SilentlyContinue
        if ($WebProc) {
            Stop-Process -Id $WebPid -Force
            Write-Host "[停止] 前端服务 PID $WebPid" -ForegroundColor Green
        }
    }

    # 删除 PID 文件
    Remove-Item $PidFile -Force
}

# 按端口清理（兜底）
$BackendPort = 3210
$WebPort = 5173

$BackendConn = Get-NetTCPConnection -LocalPort $BackendPort -ErrorAction SilentlyContinue
if ($BackendConn) {
    Stop-Process -Id $BackendConn.OwningProcess -Force -ErrorAction SilentlyContinue
    Write-Host "[停止] 清理端口 $BackendPort 上的进程" -ForegroundColor Green
}

$WebConn = Get-NetTCPConnection -LocalPort $WebPort -ErrorAction SilentlyContinue
if ($WebConn) {
    Stop-Process -Id $WebConn.OwningProcess -Force -ErrorAction SilentlyContinue
    Write-Host "[停止] 清理端口 $WebPort 上的进程" -ForegroundColor Green
}

Write-Host ""
Write-Host "[完成] AI Team Monitor 已停止" -ForegroundColor Green
Write-Host "========================================"

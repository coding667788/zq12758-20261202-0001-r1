# 一键运行全部测试与演示（-I 隔离模式，避免工作目录同名模块污染导入）
$ErrorActionPreference = "Stop"
$env:PYTHONIOENCODING = "utf-8"
Set-Location (Split-Path $PSScriptRoot -Parent)

Write-Host "[1/3] 手工轨迹逐步对拍（2 镜像 / 6 事件参考实现）"
python -I -B tests\crosscheck.py
Write-Host "`n[2/3] 随机差分对拍（300 条轨迹 x 6 步）"
python -I -B tests\fuzz_crosscheck.py
Write-Host "`n[3/3] 场景单元测试"
python -I -B tests\test_audit.py
Write-Host "`n[演示] 三大重点场景端到端走读"
python -I -B demo\demo_audit.py
Write-Host "`n全部通过。"

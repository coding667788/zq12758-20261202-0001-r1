@echo off
REM 一键运行全部测试（隔离模式 -I，避免工作目录中的同名模块污染导入）
setlocal
set PYTHONIOENCODING=utf-8
cd /d "%~dp0\.."
echo [1/3] 手工轨迹逐步对拍（2 镜像 / 6 事件参考实现）
python -I -B tests\crosscheck.py || goto :fail
echo.
echo [2/3] 随机差分对拍（300 条轨迹 x 6 步）
python -I -B tests\fuzz_crosscheck.py || goto :fail
echo.
echo [3/3] 场景单元测试
python -I -B tests\test_audit.py || goto :fail
echo.
echo [演示] 三大重点场景端到端走读
python -I -B demo\demo_audit.py || goto :fail
echo.
echo 全部通过。
exit /b 0
:fail
echo 运行失败。
exit /b 1

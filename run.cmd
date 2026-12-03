@echo off
setlocal
title proxy-probe (pxp)
chcp 65001 >nul
set PYTHONIOENCODING=utf-8
set PYTHONUTF8=1
cd /d "%~dp0"

where uv >nul 2>&1
if errorlevel 1 (
    if exist "%USERPROFILE%\.local\bin\uv.exe" set "PATH=%USERPROFILE%\.local\bin;%PATH%"
)

uv run pxp %*
set "PXP_EXIT=%ERRORLEVEL%"

echo.
if "%~1"=="" (
    if not "%PXP_EXIT%"=="0" pause
) else (
    pause
)
endlocal
exit /b %PXP_EXIT%

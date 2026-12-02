@echo off
chcp 65001 >nul
cd /d "%~dp0"
title Antidetect • Painel de Perfis

:: Elevacao UAC unica na abertura para desligar/religar o cabo Ethernet sem multiplos avisos
:: Usa goto + "if not errorlevel 1" em tempo de execucao (evitando expansao prematura de %errorlevel%)
net session >nul 2>&1
if not errorlevel 1 goto :run_panel
if /I "%~1"=="--elevated" goto :run_panel

set "ANTIDETECT_BAT_SELF=%~f0"
set "ANTIDETECT_BAT_DIR=%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -Command "try { Start-Process -FilePath $env:ANTIDETECT_BAT_SELF -ArgumentList '--elevated' -WorkingDirectory $env:ANTIDETECT_BAT_DIR -Verb RunAs -ErrorAction Stop; exit 0 } catch { exit 1 }" >nul 2>&1
if not errorlevel 1 exit /b 0

:run_panel
echo ==============================================================
echo   Iniciando Dashboard Cyber-Telemetry de Perfis Isolados...
echo ==============================================================

:: Encerra instancia anterior (via API local ou taskkill)
for %%P in (4580 4581 4582) do curl.exe -s -m 1 -X POST http://127.0.0.1:%%P/api/shutdown >nul 2>&1
timeout /t 1 /nobreak >nul
taskkill /F /IM painel.exe >nul 2>&1
taskkill /F /IM launcher.exe >nul 2>&1

if exist "target\release-staging\release\painel.exe" (
    echo Aplicando atualizacao do painel v2.2.0...
    copy /Y "target\release-staging\release\painel.exe" "target\release\painel.exe" >nul 2>&1 && del /F /Q "target\release-staging\release\painel.exe" >nul 2>&1
)

if exist "target\release\painel.exe" (
    "target\release\painel.exe" --open-window
    if errorlevel 1 (
        echo O painel encerrou com erro.
        pause
    )
    goto :eof
)

if exist "target\debug\painel.exe" (
    "target\debug\painel.exe" --open-window
    goto :eof
)

echo Compilando motor local...
cargo build --release -p launcher --bin painel
if errorlevel 1 (
    echo Falha ao compilar o painel.
    pause
    exit /b 1
)

"target\release\painel.exe" --open-window

@echo off
title SpectraCore Real-Time Launcher
cd /d "%~dp0"

:: 1. Otomatis minta izin Administrator (UAC) jika belum Admin
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Meminta akses Administrator...
    powershell -Command "Start-Process '%~f0' -Verb RunAs"
    exit /b
)

:: 2. Instal dependensi otomatis jika belum terpasang
python -c "import websockets, pydivert" >nul 2>&1
if %errorlevel% neq 0 (
    echo Menginstal library yang dibutuhkan...
    pip install -r requirements.txt
)

:: 3. Buka dashboard web di browser setelah 2 detik
start "" cmd /c "timeout /t 2 /nobreak >nul && start "" "%~dp0index.html""

:: 4. Jalankan engine real-time enforcement
echo Menjalankan SpectraCore Real-Time Enforcer...
python spectracore_agent.py --enforce --hotspot-only
pause
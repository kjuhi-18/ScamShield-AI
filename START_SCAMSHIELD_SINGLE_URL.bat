@echo off
setlocal
cd /d "%~dp0"
echo.
echo ============================================
echo       SCAMSHIELD AI - SINGLE URL DEMO
echo ============================================
echo.
where python >nul 2>nul
if errorlevel 1 (
  echo Python was not found in PATH.
  pause
  exit /b 1
)
where cloudflared >nul 2>nul
if errorlevel 1 (
  echo cloudflared was not found in PATH.
  echo Open a new terminal after installing cloudflared.
  pause
  exit /b 1
)
if not exist "frontend\index.html" (
  echo frontend folder is missing. Extract the patch into the project root.
  pause
  exit /b 1
)
echo Starting FastAPI backend in a new window...
start "ScamShield FastAPI" powershell -NoExit -Command "Set-Location '%CD%'; python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000"
timeout /t 4 /nobreak >nul
echo Starting frontend and API reverse proxy in a new window...
start "ScamShield Single-Origin Server" powershell -NoExit -Command "Set-Location '%CD%'; python scamshield_proxy.py"
timeout /t 3 /nobreak >nul
echo Starting ONE Cloudflare Quick Tunnel...
echo When the trycloudflare URL appears, share that single URL.
echo.
cloudflared tunnel --url http://127.0.0.1:8080
echo.
echo Cloudflare tunnel stopped.
pause

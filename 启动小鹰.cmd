@echo off
setlocal
cd /d "%~dp0bridge"
if not exist "..\.env.local" (echo Missing .env.local. See README.md. & pause & exit /b 1)
if not exist "dist\gateway\main.js" (echo Build the bridge first. See README.md. & pause & exit /b 1)
node --env-file=..\.env.local dist\gateway\main.js run
if errorlevel 1 pause

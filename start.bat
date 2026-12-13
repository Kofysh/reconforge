@echo off
setlocal
cd /d "%~dp0"
if errorlevel 1 exit /b 1

if not exist reconforge.toml (
    copy reconforge.example.toml reconforge.toml >nul
    if errorlevel 1 exit /b 1
    echo Configuration locale creee : reconforge.toml
)

call pnpm --dir frontend install --frozen-lockfile
if errorlevel 1 exit /b 1
call pnpm --dir frontend build
if errorlevel 1 exit /b 1

set SQLX_OFFLINE=true
rustup run 1.100.0-x86_64-pc-windows-gnu cargo build -p recon-api --features embed-ui --target x86_64-pc-windows-gnu
if errorlevel 1 exit /b 1

"target\x86_64-pc-windows-gnu\debug\recon-api.exe"
exit /b %errorlevel%

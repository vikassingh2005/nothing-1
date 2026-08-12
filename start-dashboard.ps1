# NetScope web dashboard launcher
# Starts the FastAPI backend and the Next.js frontend in separate windows.
# Requires: Python 3.10+, pip deps (pip install -r backend\requirements.txt),
#           Node 18+, npm deps (npm install in frontend\).

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path

Write-Host "Starting NetScope backend (http://127.0.0.1:8000) ..."
Start-Process python -ArgumentList "-m", "uvicorn", "api.main:app", "--port", "8000" `
    -WorkingDirectory (Join-Path $root "backend") `
    -WindowStyle Normal

Write-Host "Starting NetScope frontend (http://localhost:3000) ..."
Start-Process cmd -ArgumentList "/c", "npm run dev" `
    -WorkingDirectory (Join-Path $root "frontend") `
    -WindowStyle Normal

Write-Host "Dashboard: http://localhost:3000  (open with a browser)"
Write-Host "API docs:   http://127.0.0.1:8000/docs"

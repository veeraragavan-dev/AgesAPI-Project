@echo off
setlocal EnableDelayedExpansion
title AegisAPI Setup

echo ========================================================
echo   AegisAPI - AI-Powered API Security Testing Platform
echo ========================================================
echo.

where python >nul 2>&1
if errorlevel 1 (
  echo [ERROR] Python 3.10+ is not installed or not in PATH.
  pause
  exit /b 1
)

where node >nul 2>&1
if errorlevel 1 (
  echo [ERROR] Node.js 18+ is not installed or not in PATH.
  pause
  exit /b 1
)

echo [1/4] Setting up Python backend virtual environment...
if not exist backend\.venv (
  python -m venv backend\.venv
)
call backend\.venv\Scripts\activate.bat
python -m pip install --upgrade pip
pip install -r backend\requirements.txt
call deactivate

echo [2/4] Installing frontend dependencies...
pushd frontend
call npm install
popd

echo [3/4] Creating environment files if missing...
if not exist backend\.env (
  copy backend\.env.example backend\.env >nul
  echo   Created backend\.env from example. Update JWT_SECRET_KEY, MONGODB_URI, and AI keys!
)
if not exist frontend\.env (
  copy frontend\.env.example frontend\.env >nul
  echo   Created frontend\.env from example.
)

echo [4/4] Setup complete!
echo.
echo Next steps:
echo   1. Ensure MongoDB is running (default: mongodb://localhost:27017)
echo   2. Edit backend\.env with your JWT_SECRET_KEY and optional AI_API_KEY / GEMINI_API_KEY
echo   3. Start backend:  cd backend ^&^& .venv\Scripts\activate ^&^& uvicorn app.main:app --reload
echo   4. Start frontend: cd frontend ^&^& npm run dev
echo.
pause

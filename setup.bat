@echo off
setlocal
cd /d "%~dp0"

title setup - grbtkn

echo.
echo  === setup ===
echo.

set "PY_CMD="
for %%C in ("python" "py -3.12" "py -3.11" "py -3.10" "py -3") do (
    if not defined PY_CMD (
        %%~C -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>nul
        if not errorlevel 1 set "PY_CMD=%%~C"
    )
)

if not defined PY_CMD (
    echo  [!] Python 3.10+ not found.
    echo      Install Python 3.10+ from https://www.python.org/downloads/
    echo      Then run this file again.
    echo.
    pause
    exit /b 1
)

echo  [*] Python detected:
%PY_CMD% --version
echo.

if not exist "requirements.txt" (
    echo  [!] requirements.txt not found in: %~dp0
    echo.
    pause
    exit /b 1
)

echo  [*] Updating pip...
%PY_CMD% -m pip install --upgrade pip --disable-pip-version-check
if errorlevel 1 echo  [.] Pip upgrade skipped.

echo.
echo  [*] Installing modules from requirements.txt...
%PY_CMD% -m pip install -r requirements.txt --disable-pip-version-check
if errorlevel 1 (
    echo  [!] Module installation failed.
    echo.
    pause
    exit /b 1
)

echo.
echo  [*] All modules installed.
echo.

if not exist "main.py" (
    echo  [!] main.py not found in: %~dp0
    echo.
    pause
    exit /b 1
)

echo  [*] Launching main.py...
echo.
cls
%PY_CMD% main.py
set "BUILD_CODE=%errorlevel%"

echo.
if not "%BUILD_CODE%"=="0" (
    echo  [!] main.py exited with code %BUILD_CODE%.
) else (
    echo  [*] Done.
)
echo.
pause
exit /b %BUILD_CODE%

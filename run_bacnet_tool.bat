@echo off
rem ===================================================================
rem  BACnet Test Tool launcher (uses a private venv in .venv)
rem
rem    run_bacnet_tool.bat          check / prepare .venv, then start the UI
rem    run_bacnet_tool.bat debug    start the UI with a console (see errors)
rem    run_bacnet_tool.bat reset    delete and rebuild .venv
rem
rem    set BACNET_PYTHON=C:\path\python.exe   force the Python used to build .venv
rem ===================================================================
setlocal
cd /d "%~dp0"
chcp 65001 >nul
title BACnet Test Tool
set "VENV=%~dp0.venv"
set "VPY=%VENV%\Scripts\python.exe"

if /I "%~1"=="reset" (
    echo Removing .venv ...
    rmdir /s /q "%VENV%" 2>nul
)

rem ---- 1. venv already usable? -------------------------------------
if exist "%VPY%" (
    "%VPY%" -c "import sys" >nul 2>&1 && goto :check
    echo [INFO] .venv is broken ^(base Python moved or removed^), rebuilding ...
    rmdir /s /q "%VENV%" 2>nul
)

rem ---- 2. find a base Python (skip the Microsoft Store stub) --------
set "PY="
if defined BACNET_PYTHON set "PY="%BACNET_PYTHON%""
if not defined PY python -c "import sys" >nul 2>&1 && set "PY=python"
if not defined PY py -3 -c "import sys" >nul 2>&1 && set "PY=py -3"
if not defined PY (
    echo.
    echo [ERROR] Python 3 not found.
    echo         Install Python 3.12 from https://www.python.org/downloads/
    echo         and tick "Add python.exe to PATH" during setup.
    echo.
    start "" https://www.python.org/downloads/
    goto :failed
)
%PY% -c "import sys; sys.exit(sys.version_info < (3, 9))"
if errorlevel 1 (
    echo [ERROR] Python 3.9 or newer is required:
    %PY% --version
    goto :failed
)

rem ---- 3. create the venv -------------------------------------------
echo Creating .venv with:
%PY% -c "import sys; print('   ', sys.version.split()[0], sys.executable)"
%PY% -m venv "%VENV%"
if errorlevel 1 (
    echo [ERROR] Failed to create .venv
    goto :failed
)

rem ---- 4. check versions inside the venv, install what is missing ----
:check
"%VPY%" scripts\check_env.py
set "RC=%errorlevel%"
if "%RC%"=="2" goto :install
if "%RC%"=="3" goto :install
goto :start

:install
echo.
echo Installing packages into .venv ...
"%VPY%" scripts\check_env.py --install
echo.
"%VPY%" scripts\check_env.py
set "RC=%errorlevel%"
if "%RC%"=="2" goto :failed

rem ---- 5. start -----------------------------------------------------
:start
if /I "%~1"=="debug" (
    echo.
    echo Debug mode: close the UI window to quit.
    "%VPY%" -m bacnet_tool
    pause
    exit /b 0
)
"%VPY%" scripts\check_env.py --launch --wait
exit /b 0

:failed
echo.
echo [ERROR] Environment check failed, the tool was not started.
pause
exit /b 2

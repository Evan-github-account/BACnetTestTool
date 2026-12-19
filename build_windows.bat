@echo off
rem Build a Windows distribution that does not include the Python source files.
setlocal
cd /d "%~dp0"

set "VPY=%~dp0.venv\Scripts\python.exe"
if not exist "%VPY%" (
    echo [ERROR] Python environment not found.
    echo         Run run_bacnet_tool.bat once to create .venv, then try again.
    exit /b 2
)

echo Installing application and build dependencies...
"%VPY%" -m pip install --disable-pip-version-check -r requirements.txt "pyinstaller>=6,<7"
if errorlevel 1 (
    echo [ERROR] Dependency installation failed.
    exit /b 2
)

echo Building BACnet Test Tool...
"%VPY%" -m PyInstaller --noconfirm --clean --windowed --onedir ^
    --name BACnetTestTool ^
    --icon "%~dp0assets\app.ico" ^
    --add-data "%~dp0assets\logo.png;assets" ^
    --add-data "%~dp0assets\mark.png;assets" ^
    --add-data "%~dp0assets\app.ico;assets" ^
    --add-data "%~dp0conformance\templates\Delta Template.docx;conformance\templates" ^
    --add-data "%~dp0conformance\checklists\Test Specification (BTL Functionality Checklist-27.0).docx;conformance\checklists" ^
    --collect-data docx ^
    --collect-submodules bacpypes3 ^
    --collect-data matplotlib ^
    --hidden-import matplotlib.backends.backend_tkagg ^
    --distpath "dist" ^
    --workpath "build\pyinstaller" ^
    --specpath "build\pyinstaller" ^
    "%~dp0bacnet_ui.py"
if errorlevel 1 (
    echo [ERROR] Packaging failed.
    exit /b 2
)

echo.
echo Build complete: %~dp0dist\BACnetTestTool\BACnetTestTool.exe
echo Distribute the complete dist\BACnetTestTool folder, not only the EXE.
exit /b 0

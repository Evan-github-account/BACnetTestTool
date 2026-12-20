@echo off
rem Build a Windows distribution that does not include the Python source files.
rem Run from anywhere: scripts\build_windows.bat  (output: dist\BACnetTestTool in the project root)
setlocal
cd /d "%~dp0.."

set "VPY=%CD%\.venv\Scripts\python.exe"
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
    --paths "%CD%" ^
    --icon "%CD%\bacnet_tool\assets\app.ico" ^
    --add-data "%CD%\bacnet_tool\assets\logo.png;bacnet_tool\assets" ^
    --add-data "%CD%\bacnet_tool\assets\mark.png;bacnet_tool\assets" ^
    --add-data "%CD%\bacnet_tool\assets\app.ico;bacnet_tool\assets" ^
    --collect-submodules bacpypes3 ^
    --collect-data matplotlib ^
    --hidden-import matplotlib.backends.backend_tkagg ^
    --distpath "dist" ^
    --workpath "build\pyinstaller" ^
    --specpath "build\pyinstaller" ^
    "%CD%\bacnet_tool\__main__.py"
if errorlevel 1 (
    echo [ERROR] Packaging failed.
    exit /b 2
)

echo.
echo Build complete: %CD%\dist\BACnetTestTool\BACnetTestTool.exe
echo Distribute the complete dist\BACnetTestTool folder, not only the EXE.
exit /b 0

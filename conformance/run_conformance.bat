@echo off
rem Command line conformance test, e.g.
rem   run_conformance.bat --checklist "C:\path\Test Specification.docx" --iut 192.168.1.170:47808 --local 192.168.1.150/24 --tester Evan.Su
rem   run_conformance.bat --list
setlocal
chcp 65001 >nul
set "VPY=%~dp0..\.venv\Scripts\python.exe"
if not exist "%VPY%" (
    echo [ERROR] .venv not found - run ..\run_bacnet_tool.bat once first
    exit /b 2
)
cd /d "%~dp0.."
"%VPY%" -m conformance %*

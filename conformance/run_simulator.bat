@echo off
rem Simulated IUT for trying the tool without hardware (Ctrl+C to stop).
rem Target address in the tool: 127.0.0.1:47809
setlocal
set "VPY=%~dp0..\.venv\Scripts\python.exe"
cd /d "%~dp0.."
"%VPY%" -m conformance.iut_simulator --address 127.0.0.1/8:47809 %*

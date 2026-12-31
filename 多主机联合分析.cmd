@echo off
setlocal
set PYTHONUTF8=1
pushd "%~dp0"
python -B scripts\case_window.py
if errorlevel 1 pause
popd
endlocal

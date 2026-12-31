@echo off
setlocal
set PYTHONUTF8=1
pushd "%~dp0"
python -B trial.py
if errorlevel 1 pause

popd
endlocal

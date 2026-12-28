@echo off
cd /d "%~dp0"
set "PY="
py -3 -c "import sys; sys.exit(sys.version_info < (3, 8))" >nul 2>&1 && set "PY=py -3"
if not defined PY python -c "import sys; sys.exit(sys.version_info < (3, 8))" >nul 2>&1 && set "PY=python"
if not defined PY goto nopython
%PY% vmguard_setup.py %*
pause
exit /b
:nopython
echo Python 3.8 or later is required: https://www.python.org/downloads/
echo Check "Add python.exe to PATH" during installation, then run setup.bat again.
pause
exit /b 1

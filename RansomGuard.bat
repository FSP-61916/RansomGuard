@echo off
rem Double-click launcher. Starts RansomGuard as a desktop program (no console window left open).
cd /d "%~dp0"
where pyw >nul 2>nul && (start "" pyw -3 "%~dp0RansomGuard.pyw" & exit /b 0)
where pythonw >nul 2>nul && (start "" pythonw "%~dp0RansomGuard.pyw" & exit /b 0)
echo Python 3.10 or newer was not found.
echo Install it from https://www.python.org/downloads/ and tick "Add python.exe to PATH", then run this again.
pause

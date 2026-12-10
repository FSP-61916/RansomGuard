@echo off
rem OPTIONAL: builds a single RansomGuard.exe (no Python needed on the target PC) with PyInstaller.
rem Result: dist\RansomGuard.exe  (asks for Administrator rights automatically)
cd /d "%~dp0"
py -3 -m pip install --upgrade pyinstaller || goto :err
py -3 -m PyInstaller --noconfirm --clean --onefile --noconsole --uac-admin --name RansomGuard ^
  --add-data "ransomguard\static;ransomguard\static" --add-data "scripts;scripts" ^
  --hidden-import tkinter --hidden-import tkinter.filedialog --hidden-import tkinter.messagebox ^
  RansomGuard.pyw || goto :err
echo.
echo Built: %~dp0dist\RansomGuard.exe
pause
exit /b 0
:err
echo Build failed.
pause
exit /b 1

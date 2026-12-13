@echo off
setlocal
cd /d "%~dp0" || exit /b 1
if exist "Portable\Start.cmd" goto startapp
copy /b Paket\teil00+Paket\teil01+Paket\teil02+Paket\teil03+Paket\teil04+Paket\teil05 Portable.zip /y || goto failed
powershell.exe -NoProfile -Command "$ErrorActionPreference='Stop'; if ((Get-FileHash -LiteralPath 'Portable.zip' -Algorithm SHA256).Hash -ne 'e4e7a4baf7213228a0eafcf3d89653f2387974d9ebd68b504c28a4efb0df40f7') {throw 'Pruefsumme falsch'}; Expand-Archive -LiteralPath 'Portable.zip' -DestinationPath 'Portable' -Force" || goto failed
:startapp
call "Portable\Start.cmd"
exit /b
:failed
echo Fehler beim Entpacken. Bitte das vollstaendige Branch-Archiv erneut entpacken.
pause
exit /b 1

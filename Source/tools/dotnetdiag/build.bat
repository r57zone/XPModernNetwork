@echo off
rem Builds dotnetdiag.exe with the C# compiler that ships with the .NET Framework (no SDK needed).
set CSC=%windir%\Microsoft.NET\Framework\v3.5\csc.exe
if not exist "%CSC%" set CSC=%windir%\Microsoft.NET\Framework\v2.0.50727\csc.exe
if not exist "%CSC%" set CSC=%windir%\Microsoft.NET\Framework\v4.0.30319\csc.exe
"%CSC%" /nologo /target:exe /out:"%~dp0dotnetdiag.exe" "%~dp0dotnetdiag.cs"
if errorlevel 1 (echo Build failed) else (echo Built dotnetdiag.exe)
pause

@echo off
rem Runs dotnetdiag.exe on the .NET Framework 4.x runtime (CLR 4) instead of CLR 2.0.
set COMPLUS_Version=v4.0.30319
"%~dp0dotnetdiag.exe" %*

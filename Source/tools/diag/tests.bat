@echo off
rem tests.bat - quick HTTPS check of several sites with "diag.exe -u <url>".
rem Edit the list below (one "call :t <url>" per site). Results are shown here and
rem saved in tests_log.txt next to this file: "OK - <url>" if diag.exe returned 0,
rem "ERROR - <url>" if it returned 1. Details of each request precede the verdict.
set LOG=%~dp0tests_log.txt
> "%LOG%" echo Test run %DATE% %TIME%

call :t http://microsoft.com
call :t https://www.microsoft.com
call :t https://reactos.org
call :t https://www.youtube.com
call :t https://web.archive.org
call :t https://github.com
call :t https://duckduckgo.com
call :t https://dzen.ru
call :t https://www.google.com

echo.
echo Results saved in %LOG%
if /i not "%1"=="/q" pause
goto :eof

:t
"%~dp0diag.exe" -u %1 >> "%LOG%"
if errorlevel 1 goto fail
echo OK - %1
>> "%LOG%" echo OK - %1
goto :eof
:fail
echo ERROR - %1
>> "%LOG%" echo ERROR - %1
goto :eof

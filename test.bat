@echo off
setlocal
rem Logic + localhost integration tests (no admin, no Defender changes)
set CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe
if not exist "%CSC%" set CSC=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe
cd /d "%~dp0"
if not exist tests\bin mkdir tests\bin

set REFS=/r:System.Core.dll /r:System.ServiceProcess.dll /r:System.Web.Extensions.dll /r:System.Management.dll /r:System.Xml.dll /r:System.Windows.Forms.dll /r:System.Drawing.dll
set WEB=/resource:src\Server\web\index.html,web.index.html /resource:src\Server\web\app.js,web.app.js /resource:src\Server\web\app.css,web.app.css /resource:src\Server\web\favicon.svg,web.favicon.svg

"%CSC%" /nologo /codepage:65001 /nowarn:0649 /target:exe %REFS% %WEB% /main:PolicyDrop.Tests.TestMain /out:tests\bin\Tests.exe /recurse:src\Common\*.cs /recurse:src\Agent\*.cs /recurse:src\Server\*.cs tests\*.cs
if errorlevel 1 (echo Test build failed & exit /b 1)
tests\bin\Tests.exe
exit /b %errorlevel%

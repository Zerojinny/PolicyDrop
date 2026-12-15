@echo off
setlocal
rem PolicyDrop build: needs only csc.exe (C# 5) from .NET Framework 4.x
set CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe
if not exist "%CSC%" set CSC=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe
cd /d "%~dp0"
if not exist bin mkdir bin

set OPTS=/nologo /codepage:65001 /optimize+ /nowarn:0649 /target:exe /platform:anycpu /win32manifest:app.manifest /win32icon:src\icon\app.ico
set REFS=/r:System.Core.dll /r:System.ServiceProcess.dll /r:System.Web.Extensions.dll /r:System.Management.dll /r:System.Xml.dll /r:System.Windows.Forms.dll /r:System.Drawing.dll
set WEB=/resource:src\Server\web\index.html,web.index.html /resource:src\Server\web\app.js,web.app.js /resource:src\Server\web\app.css,web.app.css /resource:src\Server\web\favicon.svg,web.favicon.svg

"%CSC%" %OPTS% %REFS% /out:bin\PolicyDrop.Agent.exe /recurse:src\Common\*.cs /recurse:src\Agent\*.cs src\AssemblyInfo\Agent.cs
if errorlevel 1 (echo Build failed - agent & exit /b 1)

"%CSC%" %OPTS% %REFS% %WEB% /out:bin\PolicyDrop.Server.exe /recurse:src\Common\*.cs /recurse:src\Server\*.cs src\AssemblyInfo\Server.cs
if errorlevel 1 (echo Build failed - server & exit /b 1)

echo Build OK: %~dp0bin\PolicyDrop.Server.exe, %~dp0bin\PolicyDrop.Agent.exe

@echo off
setlocal
cd /d "%~dp0"

if not defined DEVECO_HOME (
  if exist "C:\Program Files\Huawei\DevEco Studio\tools\hvigor\bin\hvigorw.bat" (
    set "DEVECO_HOME=C:\Program Files\Huawei\DevEco Studio"
  )
)

if not defined DEVECO_HOME (
  echo DEVECO_HOME is not set. Point it to the DevEco Studio installation directory. 1>&2
  exit /b 1
)

if not defined DEVECO_SDK_HOME set "DEVECO_SDK_HOME=%DEVECO_HOME%\sdk"
if not defined NODE_HOME set "NODE_HOME=%DEVECO_HOME%\tools\node"
if not defined JAVA_HOME set "JAVA_HOME=%DEVECO_HOME%\jbr"
set "PATH=%DEVECO_HOME%\tools\hvigor\bin;%NODE_HOME%;%PATH%"

call "%DEVECO_HOME%\tools\hvigor\bin\hvigorw.bat" %*

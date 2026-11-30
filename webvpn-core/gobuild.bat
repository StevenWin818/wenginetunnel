@echo off
setlocal
cd /d "%~dp0"

if exist webvpncore.aar del /Q webvpncore.aar
if exist webvpncore-sources.jar del /Q webvpncore-sources.jar

gomobile bind -target=android/arm64,android/amd64 -androidapi 31 -v -ldflags="-s -w" -trimpath -o webvpncore.aar .
if errorlevel 1 (
    echo [ERROR] gomobile bind failed.
    exit /b 1
)

jar tf webvpncore.aar | findstr /i /c:"jni/arm64-v8a/libgojni.so" >nul
if errorlevel 1 (
    echo [ERROR] arm64-v8a libgojni.so is missing from webvpncore.aar.
    exit /b 1
)

jar tf webvpncore.aar | findstr /i /c:"jni/x86_64/libgojni.so" >nul
if errorlevel 1 (
    echo [ERROR] x86_64 libgojni.so is missing from webvpncore.aar.
    exit /b 1
)

if not exist ..\app\libs mkdir ..\app\libs

move /Y webvpncore.aar ..\app\libs\
if errorlevel 1 (
    echo [ERROR] Failed to move webvpncore.aar to ..\app\libs\.
    exit /b 1
)

move /Y webvpncore-sources.jar ..\app\libs\
if errorlevel 1 (
    echo [ERROR] Failed to move webvpncore-sources.jar to ..\app\libs\.
    exit /b 1
)

echo [OK] webvpncore.aar contains arm64-v8a and x86_64 native libraries.
endlocal

@echo off
setlocal
set CORE=src\platform.c src\crypto.c src\json_util.c src\db.c src\mp4_muxer.c src\media_decoder.c src\rtsp_client.c src\motion.c src\discovery.c src\onvif_ptz.c src\recorder.c src\timeline.c src\storage_sync.c src\camera_node.c src\hub_server.c src\hub_ui.c src\desktop_dock.c src\qr_svg.c

where cmake >nul 2>&1
if %ERRORLEVEL%==0 (
    echo [BUILD] Building with CMake (auto-detecting SQLite3/libcurl/OpenSSL/FFmpeg)...
    cmake -B build -DCMAKE_BUILD_TYPE=Release
    if %ERRORLEVEL% neq 0 exit /b %ERRORLEVEL%
    cmake --build build --config Release
    if %ERRORLEVEL% neq 0 exit /b %ERRORLEVEL%
    ctest --test-dir build -C Release --output-on-failure
    exit /b %ERRORLEVEL%
)

where gcc >nul 2>&1
if %ERRORLEVEL%==0 (
    echo [BUILD] Compiling with MinGW-w64 gcc...
    gcc -std=c11 -O2 -Wall -Wextra -Iinclude -Isrc -o omnirtsp.exe %CORE% src\main.c -lws2_32 -liphlpapi -ladvapi32 -lmpr -lshell32 -luser32 -lgdi32 -static
    if %ERRORLEVEL% neq 0 exit /b %ERRORLEVEL%
    gcc -std=c11 -O2 -Wall -Wextra -Iinclude -Isrc -o omnirtsp_tests.exe %CORE% tests\test_suite.c -lws2_32 -liphlpapi -ladvapi32 -lmpr -lshell32 -luser32 -lgdi32 -static
    echo [OK] Built omnirtsp.exe and omnirtsp_tests.exe
    exit /b 0
)

where cl >nul 2>&1
if %ERRORLEVEL%==0 (
    echo [BUILD] Compiling with MSVC cl.exe...
    cl /nologo /O2 /W3 /D_CRT_SECURE_NO_WARNINGS /Iinclude /Isrc %CORE% src\main.c /Fe:omnirtsp.exe ws2_32.lib iphlpapi.lib advapi32.lib mpr.lib shell32.lib user32.lib gdi32.lib
    if %ERRORLEVEL% neq 0 exit /b %ERRORLEVEL%
    cl /nologo /O2 /W3 /D_CRT_SECURE_NO_WARNINGS /Iinclude /Isrc %CORE% tests\test_suite.c /Fe:omnirtsp_tests.exe ws2_32.lib iphlpapi.lib advapi32.lib mpr.lib shell32.lib user32.lib gdi32.lib
    echo [OK] Built omnirtsp.exe and omnirtsp_tests.exe
    exit /b 0
)

echo [ERROR] Neither CMake, MinGW gcc, nor MSVC cl.exe found in PATH.
exit /b 1

cmake_minimum_required(VERSION 3.16)
project(omnirtsp_c C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

set(CORE_SOURCES
    src/platform.c
    src/crypto.c
    src/json_util.c
    src/db.c
    src/mp4_muxer.c
    src/media_decoder.c
    src/rtsp_client.c
    src/motion.c
    src/discovery.c
    src/onvif_ptz.c
    src/recorder.c
    src/timeline.c
    src/storage_sync.c
    src/camera_node.c
    src/hub_server.c
    src/hub_ui.c
    src/desktop_dock.c
    src/qr_svg.c
)

add_executable(omnirtsp ${CORE_SOURCES} src/main.c)
add_executable(omnirtsp_tests ${CORE_SOURCES} tests/test_suite.c)
target_include_directories(omnirtsp PRIVATE include src)
target_include_directories(omnirtsp_tests PRIVATE include src)

find_package(PkgConfig QUIET)

# Optional native C libraries (auto-enabled when installed via vcpkg / MSYS2 / apt / pkg)
find_package(SQLite3 QUIET)
if(SQLite3_FOUND)
    target_compile_definitions(omnirtsp PRIVATE OMNI_HAVE_SQLITE3)
    target_compile_definitions(omnirtsp_tests PRIVATE OMNI_HAVE_SQLITE3)
    target_link_libraries(omnirtsp PRIVATE SQLite::SQLite3)
    target_link_libraries(omnirtsp_tests PRIVATE SQLite::SQLite3)
endif()

find_package(CURL QUIET)
if(CURL_FOUND)
    target_compile_definitions(omnirtsp PRIVATE OMNI_HAVE_LIBCURL)
    target_compile_definitions(omnirtsp_tests PRIVATE OMNI_HAVE_LIBCURL)
    target_link_libraries(omnirtsp PRIVATE CURL::libcurl)
    target_link_libraries(omnirtsp_tests PRIVATE CURL::libcurl)
endif()

find_package(OpenSSL QUIET)
if(OpenSSL_FOUND)
    target_compile_definitions(omnirtsp PRIVATE OMNI_HAVE_OPENSSL)
    target_compile_definitions(omnirtsp_tests PRIVATE OMNI_HAVE_OPENSSL)
    target_link_libraries(omnirtsp PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    target_link_libraries(omnirtsp_tests PRIVATE OpenSSL::SSL OpenSSL::Crypto)
endif()

if(PkgConfig_FOUND)
    pkg_check_modules(LIBSSH2 QUIET libssh2)
    if(LIBSSH2_FOUND)
        target_compile_definitions(omnirtsp PRIVATE OMNI_HAVE_LIBSSH2)
        target_compile_definitions(omnirtsp_tests PRIVATE OMNI_HAVE_LIBSSH2)
        target_include_directories(omnirtsp PRIVATE ${LIBSSH2_INCLUDE_DIRS})
        target_include_directories(omnirtsp_tests PRIVATE ${LIBSSH2_INCLUDE_DIRS})
        target_link_libraries(omnirtsp PRIVATE ${LIBSSH2_LIBRARIES})
        target_link_libraries(omnirtsp_tests PRIVATE ${LIBSSH2_LIBRARIES})
    endif()
    pkg_check_modules(TURBOJPEG QUIET libturbojpeg)
    if(TURBOJPEG_FOUND)
        target_compile_definitions(omnirtsp PRIVATE OMNI_HAVE_TURBOJPEG)
        target_compile_definitions(omnirtsp_tests PRIVATE OMNI_HAVE_TURBOJPEG)
        target_include_directories(omnirtsp PRIVATE ${TURBOJPEG_INCLUDE_DIRS})
        target_include_directories(omnirtsp_tests PRIVATE ${TURBOJPEG_INCLUDE_DIRS})
        target_link_libraries(omnirtsp PRIVATE ${TURBOJPEG_LIBRARIES})
        target_link_libraries(omnirtsp_tests PRIVATE ${TURBOJPEG_LIBRARIES})
    endif()
    pkg_check_modules(FFMPEG QUIET libavcodec libavformat libswscale libavdevice libavutil)
    if(FFMPEG_FOUND)
        target_compile_definitions(omnirtsp PRIVATE OMNI_HAVE_FFMPEG)
        target_compile_definitions(omnirtsp_tests PRIVATE OMNI_HAVE_FFMPEG)
        target_include_directories(omnirtsp PRIVATE ${FFMPEG_INCLUDE_DIRS})
        target_include_directories(omnirtsp_tests PRIVATE ${FFMPEG_INCLUDE_DIRS})
        target_link_libraries(omnirtsp PRIVATE ${FFMPEG_LIBRARIES})
        target_link_libraries(omnirtsp_tests PRIVATE ${FFMPEG_LIBRARIES})
    endif()
endif()

if(WIN32)
    set_target_properties(omnirtsp PROPERTIES WIN32_EXECUTABLE TRUE)
    target_link_libraries(omnirtsp PRIVATE ws2_32 iphlpapi advapi32 mpr shell32 user32 gdi32)
    target_link_libraries(omnirtsp_tests PRIVATE ws2_32 iphlpapi advapi32 mpr shell32 user32 gdi32)
    if(MSVC)
        target_compile_definitions(omnirtsp PRIVATE _CRT_SECURE_NO_WARNINGS)
        target_compile_definitions(omnirtsp_tests PRIVATE _CRT_SECURE_NO_WARNINGS)
        target_compile_options(omnirtsp PRIVATE /W3 $<$<CONFIG:Release>:/O2>)
        target_link_options(omnirtsp PRIVATE /ENTRY:mainCRTStartup)
    else()
        target_compile_options(omnirtsp PRIVATE -Wall -Wextra -O3 -ffunction-sections -fdata-sections)
        target_compile_options(omnirtsp_tests PRIVATE -Wall -Wextra -O3)
        target_link_options(omnirtsp PRIVATE -mwindows -Wl,--gc-sections -s)
    endif()
else()
    find_package(Threads REQUIRED)
    target_compile_definitions(omnirtsp PRIVATE _GNU_SOURCE _DEFAULT_SOURCE)
    target_compile_definitions(omnirtsp_tests PRIVATE _GNU_SOURCE _DEFAULT_SOURCE)
    target_link_libraries(omnirtsp PRIVATE Threads::Threads m)
    target_link_libraries(omnirtsp_tests PRIVATE Threads::Threads m)
    target_compile_options(omnirtsp PRIVATE -Wall -Wextra -O3 -ffunction-sections -fdata-sections)
    target_compile_options(omnirtsp_tests PRIVATE -Wall -Wextra -O3)
    target_link_options(omnirtsp PRIVATE -Wl,--gc-sections -s)
endif()

enable_testing()
add_test(NAME omnirtsp_unit_tests COMMAND omnirtsp_tests)

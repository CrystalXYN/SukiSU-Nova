
# For more information about using CMake with Android Studio, read the
# documentation: https://d.android.com/studio/projects/add-native-code.html

# Sets the minimum version of CMake required to build the native library.
cmake_minimum_required(VERSION 3.18.1)

project("kernelsu" LANGUAGES C CXX ASM)

find_package(cxx REQUIRED CONFIG)
link_libraries(cxx::cxx)

add_library(kernelsu
        SHARED
        jni.cc
        ksu.cc
        )

target_include_directories(kernelsu PRIVATE . ${CMAKE_CURRENT_SOURCE_DIR}/../../../../..)

find_library(log-lib log)

target_link_libraries(kernelsu ${log-lib})

add_library(adbroot SHARED adbroot.cc)
target_link_libraries(adbroot ${log-lib})

# Wireless debugging pairing (SPAKE2 + AES-GCM) used by the temporary-root
# ADB transport. Native code adapted from Stellar (MPL-2.0).
find_package(boringssl REQUIRED CONFIG)
add_library(adb_pairing SHARED adb_pairing/adb_pairing.cpp)
target_link_libraries(adb_pairing ${log-lib} boringssl::crypto_static cxx::cxx)

# -DKSU_EXPLOITS=dirtyfrag,ghostlock（默认全编；=none 跳过全部，用于只验证 APK 功能/界面）
set(KSU_EXPLOITS "dirtyfrag,ghostlock,cve98260" CACHE STRING "temporary-root native targets to build (comma separated, or none)")
string(REPLACE "," ";" KSU_EXPLOIT_LIST "${KSU_EXPLOITS}")

# DirtyFrag temporary-root exploit (arm64 only)
if(ANDROID_ABI STREQUAL "arm64-v8a")
    if("dirtyfrag" IN_LIST KSU_EXPLOIT_LIST)
        add_subdirectory(dirtyfrag)
    endif()
endif()

# Ghostlock (CVE-2026-43499 / DirtyWrap) temporary-root exploit (arm64 only)
if(ANDROID_ABI STREQUAL "arm64-v8a")
    if("ghostlock" IN_LIST KSU_EXPLOIT_LIST)
        add_subdirectory(ghostlock)
    endif()
endif()

# CVE-2026-98260 (cve-2026-98260-crystal) temporary-root exploit (arm64 only)
if(ANDROID_ABI STREQUAL "arm64-v8a")
    if("cve98260" IN_LIST KSU_EXPLOIT_LIST)
        add_subdirectory(cve98260)
    endif()
endif()

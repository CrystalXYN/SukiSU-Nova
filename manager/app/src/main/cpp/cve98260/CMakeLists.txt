cmake_minimum_required(VERSION 3.18.1)
project("cve98260" LANGUAGES C)

# Isolate from the SukiSU kernel bridge: parent dir link_libraries(cxx::cxx)
# would otherwise pull prefab libc++ into these plain-C executables.
set_property(DIRECTORY PROPERTY LINK_LIBRARIES "")

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

set(CVE98260_DIR "${CMAKE_CURRENT_SOURCE_DIR}")

# One executable per devices/<uname -r>/target.h table (order is mirrored in
# Cve98260Runner.TARGET_RELEASES; keep both lists in sync).
set(CVE98260_PROFILE_0 "6.1.134-android14-11-o-g5b336363ebad")
set(CVE98260_PROFILE_1 "6.1.138-android14-11-g6ab8c9a86a33-ab14396278")
set(CVE98260_PROFILE_2 "6.1.157-android14-11-o-gac098c5fe3f2")
set(CVE98260_PROFILE_3 "6.1.157-android14-11-o-gc2dad16af736")
set(CVE98260_PROFILE_4 "6.1.162-android14-11-gddab21e1a7ae-ab16416853")
set(CVE98260_PROFILE_5 "6.6.118-android15-8-g9bc34d5b0c79-abogki537459655-4k")
set(CVE98260_PROFILE_COUNT 6)

foreach(i RANGE 0 5)
    set(profile_dir "${CVE98260_PROFILE_${i}}")
    set(target_name "c98260_${i}")
    add_executable(${target_name} 98260.c)
    set_target_properties(${target_name} PROPERTIES
        PREFIX "lib"
        SUFFIX ".so"
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_LIBRARY_OUTPUT_DIRECTORY}"
    )
    target_compile_definitions(${target_name} PRIVATE
        "TARGET_HEADER=\"${CVE98260_DIR}/devices/${profile_dir}/target.h\""
    )
    target_compile_options(${target_name} PRIVATE
        -std=gnu11
        -O2
        -fPIE
        -fno-stack-protector
        -pthread
        -Wall
        -Wextra
        -Wno-unused-parameter
        -Wno-sign-compare
        -Wno-format-truncation
    )
    target_link_options(${target_name} PRIVATE
        -pie
        -pthread
        -rdynamic
        -Wl,-z,max-page-size=16384
        -Wl,-z,common-page-size=16384
    )
    find_library(log-lib log)
    target_link_libraries(${target_name} ${log-lib})
endforeach()

# boot.img -> HOCON profile（与 98260 同仓库 tools/bootimg_to_profile.c）。
add_executable(bootimg_to_profile bootimg_to_profile.c)
set_target_properties(bootimg_to_profile PROPERTIES
    PREFIX "lib"
    SUFFIX ".so"
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_LIBRARY_OUTPUT_DIRECTORY}"
)
target_compile_options(bootimg_to_profile PRIVATE
    -std=gnu11
    -O2
    -fPIE
    -Wall
    -Wextra
    -Wno-unused-parameter
    -Wno-sign-compare
    -Wno-format-truncation
)
target_link_options(bootimg_to_profile PRIVATE
    -pie
    -rdynamic
    -Wl,-z,max-page-size=16384
    -Wl,-z,common-page-size=16384
)
target_link_libraries(bootimg_to_profile z)

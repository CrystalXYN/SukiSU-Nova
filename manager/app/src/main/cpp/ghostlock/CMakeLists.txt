cmake_minimum_required(VERSION 3.18.1)

# Isolate from the SukiSU kernel bridge: ANDROID_STL=none is set globally, so
# libc++ is linked explicitly as static archives below. Note that a bare
# link_libraries() does NOT clear the inherited directory property; the
# prefab libc++ headers would then collide with the NDK libc++.
set_property(DIRECTORY PROPERTY LINK_LIBRARIES "")

set(GH_CORE "${CMAKE_CURRENT_SOURCE_DIR}/core")

set(GH_CXX_SOURCES
    core/main.cpp
    core/attack/ops.cpp
    core/profile/entry.cpp
    core/platform/fs.cpp
    core/platform/io.cpp
    core/platform/selinux.cpp
    core/platform/proc.cpp
    core/platform/marker_gate.cpp
    core/memory/address_space.cpp
    core/memory/heap_context.cpp
    core/race/pi_race.cpp
    core/route/route_controller.cpp
    core/route/route_middleware.cpp
    core/race/threads.cpp
    core/route/tcp_zerocopy_route.cpp
    core/route/select_stack_route.cpp
    core/route/multicast_waiter_route.cpp
    core/memory/payload_builder.cpp
    core/session/runtime_config.cpp
    core/session/root_preflight.cpp
    core/profile/binary.cpp
    core/support/bytes.cpp
    core/support/log_flush.cpp
    core/race/thread_ops.cpp
    core/race/failure.cpp
    core/attack/startup_diagnostics.cpp
    core/memory/payload_page_pool.cpp
    core/memory/skb_payload_builder.cpp
    core/memory/kernel_page_preparer.cpp
    core/session/exploit_session.cpp
    core/session/root_child_frontend.cpp
    core/session/umh_forward_frontend.cpp
    core/session/umh_gate_service.cpp
    core/session/backend/cve_2026_43499_backend.cpp
    core/session/backend/cve_2026_145930_backend.cpp
    core/session/backend/cve_2026_145930/ktls_page_cache_writer.cpp
    core/session/backend/cve_2026_145930/ktls_platform_linux.cpp
    core/session/backend/cve_2026_145930/crash_dump_bridge.cpp
    core/session/backend/cve_2026_145930/crash_dump_runner_linux.cpp
    core/session/backend/cve_2026_145930/patch_transaction.cpp
    core/session/backend/cve_2026_145930/elf64_aarch64.cpp
    core/session/backend/cve_2026_145930/module_image_patcher.cpp
    core/session/backend/cve_2026_145930/init_payload_builder.cpp
    core/session/backend/cve_2026_145930/hook_planner.cpp
    core/session/backend/cve_2026_145930/umh_gate.cpp
    core/session/backend/cve_2026_145930/init_payload_linked_adapter.cpp
    core/session/backend/cve_2026_145930/dirtywrap_procedure.cpp
    core/session/handoff_probe.cpp
    core/session/victim_process.cpp
    core/session/victim_context.cpp
    core/support/native_resource.cpp
    core/support/run_state.cpp
)

set(GH_ASM_SOURCES
    core/session/backend/cve_2026_145930/payloads/init_hook_aarch64.S
)

add_executable(lsprivilege ${GH_CXX_SOURCES} ${GH_ASM_SOURCES})
set_target_properties(lsprivilege PROPERTIES
    PREFIX "lib"
    SUFFIX ".so"
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_LIBRARY_OUTPUT_DIRECTORY}"
)
target_include_directories(lsprivilege PRIVATE "${GH_CORE}")
# SukiSU configures ANDROID_STL=none, which adds -nostdinc++; restore the NDK
# libc++ headers explicitly for this C++23 executable.
target_include_directories(lsprivilege SYSTEM PRIVATE
    "${CMAKE_SYSROOT}/usr/include/c++/v1"
)
target_compile_definitions(lsprivilege PRIVATE TARGET_CONFIG_H="kernel/target.h")
target_compile_options(lsprivilege PRIVATE
    -O2
    -std=c++23
    -fno-rtti
    -fexceptions
    -fno-lto
    -ffunction-sections
    -fdata-sections
    -Wall
    -Wextra
    -Wconversion
    -Wsign-conversion
    -Wno-unused-parameter
    -Wno-sign-compare
    -Wno-unused-function
)
set(GH_STL_DIR "${CMAKE_SYSROOT}/usr/lib/aarch64-linux-android")
target_link_libraries(lsprivilege PRIVATE
    "${GH_STL_DIR}/libc++_static.a"
    "${GH_STL_DIR}/libc++abi.a"
    log
)
target_link_options(lsprivilege PRIVATE
    -fno-lto
    -pthread
    -Wl,--gc-sections
    -Wl,-z,max-page-size=16384
)

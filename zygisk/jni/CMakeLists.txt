cmake_minimum_required(VERSION 3.22)
project(zygisk_riskstub C)

# Build a single Zygisk Next module so (module.c + ZN API header).
# The module is loaded by Zygisk into target app processes; it does not dlopen itself.

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -O2 -fvisibility=hidden -ffunction-sections -fdata-sections -mno-outline-atomics -Wall -Wextra")
set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -Wl,--gc-sections -Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/export.map")

add_library(zygisk_riskstub SHARED
    module.c
)

# Ensure only zn_module / zn_companion_module are exported.
target_include_directories(zygisk_riskstub PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

set_target_properties(zygisk_riskstub PROPERTIES
    OUTPUT_NAME "zygisk_riskstub"
)

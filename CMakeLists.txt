cmake_minimum_required(VERSION 3.10)
project(compat-runtime C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# ========================
# Includes
# ========================
include_directories(include src)

# ========================
# Compiler flags
# ========================
add_compile_options(
    -Wall -Wextra -Wpedantic
    -fvisibility=hidden
    -g
    -D_DEFAULT_SOURCE
)

# ========================
# Source files
# ========================
file(GLOB_RECURSE PE_SRC "src/pe/*.c")
file(GLOB_RECURSE NT_SRC "src/nt/*.c")
file(GLOB_RECURSE DRIVER_SRC "src/driver/*.c")

# ========================
# Library: core runtime
# ========================
add_library(runtime
    ${PE_SRC}
    ${NT_SRC}
    ${DRIVER_SRC}
)

# ========================
# Main executable
# ========================
add_executable(run_driver
    src/tools/run_driver.c
)

target_link_libraries(run_driver runtime m)

# ========================
# Tests
# ========================
add_executable(test_pe_loader tests/test_pe_loader.c)
target_link_libraries(test_pe_loader runtime m)

add_executable(test_pe_reloc tests/test_pe_reloc.c)
target_link_libraries(test_pe_reloc runtime m)

add_executable(test_pe_imports tests/test_pe_imports.c)
target_link_libraries(test_pe_imports runtime m)

add_executable(test_iat_debug tests/test_iat_debug.c)
target_link_libraries(test_iat_debug runtime m)

add_executable(test_iat_write tests/test_iat_write.c)
target_link_libraries(test_iat_write runtime m)

add_executable(test_execution_trace tests/test_execution_trace.c)
target_link_libraries(test_execution_trace runtime m)

add_executable(test_driver_runtime tests/test_driver_runtime.c)
target_link_libraries(test_driver_runtime runtime m)

add_executable(test_driver_ioctl tests/test_driver_ioctl.c)
target_link_libraries(test_driver_ioctl runtime m)
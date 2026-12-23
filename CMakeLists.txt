cmake_minimum_required(VERSION 3.10)
project(compat-runtime C ASM)

enable_testing()

find_package(CURL REQUIRED)
find_package(ZLIB REQUIRED)
find_package(OpenSSL REQUIRED)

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
    -D_GNU_SOURCE
)

# ========================
# Source files
# ========================
file(GLOB_RECURSE PE_SRC "src/pe/*.c")
file(GLOB_RECURSE NT_SRC "src/nt/*.c")
list(REMOVE_ITEM NT_SRC "${CMAKE_SOURCE_DIR}/src/nt/backends/unicorn_backend.c")
file(GLOB_RECURSE PLATFORM_SRC "src/nt/platform/*.c")
file(GLOB_RECURSE DRIVER_SRC "src/driver/*.c")
file(GLOB_RECURSE TRACE_SRC "src/trace/*.c")
file(GLOB_RECURSE RUNTIME_SRC "src/runtime/*.c")

# ========================
# Library: core runtime
# ========================
add_library(runtime
    ${PE_SRC}
    ${NT_SRC}
    ${PLATFORM_SRC}
    ${DRIVER_SRC}
    ${TRACE_SRC}
    ${RUNTIME_SRC}
    src/runtime/native_stack.S
)

if(WIN32)
    target_link_libraries(runtime PUBLIC advapi32)
endif()

if(NOT WIN32)
    target_link_libraries(runtime PUBLIC dl)
endif()
target_link_libraries(runtime PUBLIC CURL::libcurl ZLIB::ZLIB OpenSSL::Crypto)

# ========================
# Main executable
# ========================
add_executable(run_driver
    examples/run_driver.c
)

target_link_libraries(run_driver runtime m)

add_executable(lwk_ipc_server
    src/tools/lwk_ipc_server.c
)

target_link_libraries(lwk_ipc_server runtime m)

# ========================
# Tests
# ========================
add_executable(test_pe_loader tests/test_pe_loader.c)
target_link_libraries(test_pe_loader runtime m)

add_executable(test_translated_exec tests/test_translated_exec.c)
target_link_libraries(test_translated_exec m)

add_executable(test_translated_context tests/test_translated_context.c)
target_link_libraries(test_translated_context m)
target_compile_definitions(test_translated_context PRIVATE
    TEST_SOURCE_DIR="${CMAKE_SOURCE_DIR}")

add_executable(test_nt_image_fetch tests/test_nt_image_fetch.c)
target_link_libraries(test_nt_image_fetch runtime m)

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

add_executable(test_amd64_unwind tests/test_amd64_unwind.c)
target_link_libraries(test_amd64_unwind runtime m)
add_test(NAME amd64_unwind COMMAND test_amd64_unwind)
add_test(NAME translated_exec COMMAND test_translated_exec)
add_test(NAME translated_context COMMAND test_translated_context)

if(NOT WIN32)
    add_executable(test_rktrace_tf tests/test_rktrace_tf.c)
    add_executable(test_guest_db_roundtrip tests/test_guest_db_roundtrip.c)
    add_executable(test_perf_hwbp_stepout tests/test_perf_hwbp_stepout.c)
    add_executable(test_deep_probe_engine tests/test_deep_probe_engine.c)
    add_test(NAME deep_probe_engine COMMAND test_deep_probe_engine)
endif()

add_executable(test_debug_flags tests/test_debug_flags.c)
target_link_libraries(test_debug_flags runtime m)
add_test(NAME debug_flags COMMAND test_debug_flags)

add_executable(test_tsc_control tests/test_tsc_control.c)
target_link_libraries(test_tsc_control runtime m)
add_test(NAME tsc_control COMMAND test_tsc_control)

add_executable(test_driver_runtime tests/test_driver_runtime.c)
target_link_libraries(test_driver_runtime runtime m)

add_executable(test_driver_ioctl tests/test_driver_ioctl.c)
target_link_libraries(test_driver_ioctl runtime m)

add_executable(test_driver_ioctl_matrix tests/test_driver_ioctl_matrix.c)
target_link_libraries(test_driver_ioctl_matrix runtime m)

# IRP unit tests
add_executable(test_irp_create_basic tests/irp/test_irp_create_basic.c)
target_link_libraries(test_irp_create_basic runtime m)

add_executable(test_irp_buffered_create tests/irp/test_irp_buffered_create.c)
target_link_libraries(test_irp_buffered_create runtime m)

add_executable(test_irp_buffered_copy_back tests/irp/test_irp_buffered_copy_back.c)
target_link_libraries(test_irp_buffered_copy_back runtime m)

add_executable(test_irp_buffered_copy_back_information tests/irp/test_irp_buffered_copy_back_information.c)
target_link_libraries(test_irp_buffered_copy_back_information runtime m)

add_executable(test_irp_buffered_copy_back_clamped tests/irp/test_irp_buffered_copy_back_clamped.c)
target_link_libraries(test_irp_buffered_copy_back_clamped runtime m)

add_executable(test_irp_buffered_input_output_same_system_buffer tests/irp/test_irp_buffered_input_output_same_system_buffer.c)
target_link_libraries(test_irp_buffered_input_output_same_system_buffer runtime m)

add_executable(test_irp_device_control_layout_offsets tests/irp/test_irp_device_control_layout_offsets.c)
target_link_libraries(test_irp_device_control_layout_offsets runtime m)

add_executable(test_irp_get_device_control_info_buffered tests/irp/test_irp_get_device_control_info_buffered.c)
target_link_libraries(test_irp_get_device_control_info_buffered runtime m)

add_executable(test_irp_direct_mdl_byte_count tests/irp/test_irp_direct_mdl_byte_count.c)
target_link_libraries(test_irp_direct_mdl_byte_count runtime m)

add_executable(test_irp_buffer_sentinel tests/irp/test_irp_buffer_sentinel.c)
target_link_libraries(test_irp_buffer_sentinel runtime m)
add_test(NAME irp_buffer_sentinel COMMAND test_irp_buffer_sentinel)

add_executable(test_irp_completion_contract tests/irp/test_irp_completion_contract.c)
target_link_libraries(test_irp_completion_contract runtime m)
add_test(NAME irp_completion_contract COMMAND test_irp_completion_contract)

add_executable(test_runtime_fixture_persistent tests/test_runtime_fixture_persistent.c)
target_link_libraries(test_runtime_fixture_persistent runtime m)

# Dispatch unit tests
add_executable(test_dispatch_sets_stack_device_object tests/dispatch/test_dispatch_sets_stack_device_object.c)
target_link_libraries(test_dispatch_sets_stack_device_object runtime m)

add_executable(test_dispatch_missing_handler tests/dispatch/test_dispatch_missing_handler.c)
target_link_libraries(test_dispatch_missing_handler runtime m)

add_executable(test_dispatch_calls_registered_handler tests/dispatch/test_dispatch_calls_registered_handler.c)
target_link_libraries(test_dispatch_calls_registered_handler runtime m)

# Misc unit tests
add_executable(test_ioctl_method_decode tests/test_ioctl_method_decode.c)
target_link_libraries(test_ioctl_method_decode runtime m)

add_executable(test_ntstatus_decode tests/test_ntstatus_decode.c)
target_link_libraries(test_ntstatus_decode runtime m)

add_executable(test_abi_integrity tests/test_abi_integrity.c)
target_link_libraries(test_abi_integrity runtime m)

add_executable(test_driver_runtime_api tests/test_driver_runtime_api.c)
target_link_libraries(test_driver_runtime_api runtime m)

add_executable(test_device_namespace tests/test_device_namespace.c)
target_link_libraries(test_device_namespace runtime m)
add_test(NAME device_namespace COMMAND test_device_namespace)

add_executable(test_irp_guest_dispatch tests/irp/test_irp_guest_dispatch.c)
target_link_libraries(test_irp_guest_dispatch runtime m)
add_test(NAME irp_guest_dispatch COMMAND test_irp_guest_dispatch)

add_executable(test_runtime_mdl_helpers tests/test_runtime_mdl_helpers.c)
target_link_libraries(test_runtime_mdl_helpers runtime m)

add_executable(test_import_registry tests/test_import_registry.c)
target_link_libraries(test_import_registry runtime m)

add_executable(test_import_audit_sioctl tests/test_import_audit_sioctl.c)
target_link_libraries(test_import_audit_sioctl runtime m)

add_executable(test_import_audit_categories tests/test_import_audit_categories.c)
target_link_libraries(test_import_audit_categories runtime m)

add_executable(test_import_pointer_identity tests/test_import_pointer_identity.c)
target_link_libraries(test_import_pointer_identity runtime m)

add_executable(test_guest_export_binding tests/test_guest_export_binding.c)
target_link_libraries(test_guest_export_binding runtime m)

add_executable(test_address_space_mode tests/test_address_space_mode.c)
target_link_libraries(test_address_space_mode runtime m)

add_executable(test_address_space_registry tests/test_address_space_registry.c)
target_link_libraries(test_address_space_registry runtime m)

add_executable(test_guest_resources tests/test_guest_resources.c)
target_link_libraries(test_guest_resources runtime m)
add_test(NAME guest_resources COMMAND test_guest_resources)

add_executable(test_native_frames tests/test_native_frames.c)
target_link_libraries(test_native_frames runtime m)
add_test(NAME native_frames COMMAND test_native_frames)
if(NOT WIN32)
    add_executable(test_native_guest_stack tests/test_native_guest_stack.c)
    target_link_libraries(test_native_guest_stack runtime m)
    add_test(NAME native_guest_stack COMMAND test_native_guest_stack)
    add_executable(test_native_nested tests/test_native_nested.c)
    target_link_libraries(test_native_nested runtime m)
    add_test(NAME native_nested COMMAND test_native_nested)
endif()
add_test(NAME address_space_registry COMMAND test_address_space_registry)

add_executable(test_guest_translation_contract tests/test_guest_translation_contract.c)
target_link_libraries(test_guest_translation_contract runtime m)
add_test(NAME guest_translation_contract COMMAND test_guest_translation_contract)

add_executable(test_runtime_snapshot tests/test_runtime_snapshot.c)
target_link_libraries(test_runtime_snapshot runtime m)
add_test(NAME runtime_snapshot COMMAND test_runtime_snapshot)

add_executable(test_guest_memory_operand tests/test_guest_memory_operand.c)
target_link_libraries(test_guest_memory_operand runtime m)
add_test(NAME guest_memory_operand COMMAND test_guest_memory_operand)

add_executable(test_guest_copy tests/test_guest_copy.c)
target_link_libraries(test_guest_copy runtime m)
add_test(NAME guest_copy COMMAND test_guest_copy)

add_executable(test_list_entry tests/test_list_entry.c)
target_link_libraries(test_list_entry runtime m)
add_test(NAME list_entry COMMAND test_list_entry)

add_executable(test_loader_objects tests/test_loader_objects.c)
target_link_libraries(test_loader_objects runtime m)
add_test(NAME loader_objects COMMAND test_loader_objects)

add_executable(test_file_image tests/test_file_image.c)
target_link_libraries(test_file_image runtime m)
add_test(NAME file_image COMMAND test_file_image)

add_executable(test_file_names tests/test_file_names.c)
target_link_libraries(test_file_names runtime m)
add_test(NAME file_names COMMAND test_file_names)

add_executable(test_fs_core tests/test_fs_core.c)
target_link_libraries(test_fs_core runtime m)
add_test(NAME fs_core COMMAND test_fs_core)

add_executable(test_file_api tests/test_file_api.c)
target_link_libraries(test_file_api runtime m)
add_test(NAME file_api COMMAND test_file_api)

add_executable(test_crt_strings tests/test_crt_strings.c)
target_link_libraries(test_crt_strings runtime m)
add_test(NAME crt_strings COMMAND test_crt_strings)

add_executable(test_privileged_register tests/test_privileged_register.c)
target_link_libraries(test_privileged_register runtime m)
add_test(NAME privileged_register COMMAND test_privileged_register)

add_executable(test_pe_import_contract tests/test_pe_import_contract.c)
target_link_libraries(test_pe_import_contract runtime m)
add_test(NAME pe_import_contract COMMAND test_pe_import_contract)

add_executable(test_ntstatus tests/test_ntstatus.c)
target_link_libraries(test_ntstatus runtime m)
add_test(NAME ntstatus COMMAND test_ntstatus)

add_executable(test_ntcrt_stubs tests/test_ntcrt_stubs.c)
target_link_libraries(test_ntcrt_stubs runtime m)

add_executable(test_pool_stubs tests/test_pool_stubs.c)
target_link_libraries(test_pool_stubs runtime m)

add_executable(test_ci_stubs tests/test_ci_stubs.c)
target_link_libraries(test_ci_stubs runtime m)
add_test(NAME ci_stubs COMMAND test_ci_stubs)

add_executable(test_file_stubs tests/test_file_stubs.c)
target_link_libraries(test_file_stubs runtime m)

add_executable(test_time_stubs tests/test_time_stubs.c)
target_link_libraries(test_time_stubs runtime m)

add_executable(test_determinism tests/test_determinism.c)
target_link_libraries(test_determinism runtime m)
add_test(NAME determinism COMMAND test_determinism)

add_executable(test_trap_stubs tests/test_trap_stubs.c)
target_link_libraries(test_trap_stubs runtime m)

add_executable(test_sync_stubs tests/test_sync_stubs.c)
target_link_libraries(test_sync_stubs runtime m)

add_executable(test_thread_environment tests/test_thread_environment.c)
target_link_libraries(test_thread_environment runtime m)

add_executable(test_windows_driver_entry_contract
    tests/test_windows_driver_entry_contract.c)
target_link_libraries(test_windows_driver_entry_contract runtime m)

add_executable(test_system_stubs tests/test_system_stubs.c)
target_link_libraries(test_system_stubs runtime m)

add_executable(test_kernel_environment tests/test_kernel_environment.c)
target_link_libraries(test_kernel_environment runtime m)

add_executable(test_kernel_profile tests/test_kernel_profile.c)
target_link_libraries(test_kernel_profile runtime m)

add_executable(test_physical_memory tests/test_physical_memory.c)
target_link_libraries(test_physical_memory runtime m)
add_test(NAME physical_memory COMMAND test_physical_memory)

add_executable(test_page_table tests/test_page_table.c)
target_link_libraries(test_page_table runtime m)
add_test(NAME page_table COMMAND test_page_table)

add_executable(test_kernel_boot_state tests/test_kernel_boot_state.c)
target_link_libraries(test_kernel_boot_state runtime m)
add_test(NAME kernel_boot_state COMMAND test_kernel_boot_state)

add_executable(test_kernel_runtime_globals tests/test_kernel_runtime_globals.c)
target_link_libraries(test_kernel_runtime_globals runtime m)
add_test(NAME kernel_runtime_globals COMMAND test_kernel_runtime_globals)

add_executable(test_kernel_execution_context tests/test_kernel_execution_context.c)
target_link_libraries(test_kernel_execution_context runtime m)
add_executable(test_processor_control_region tests/test_processor_control_region.c)
target_link_libraries(test_processor_control_region runtime m)
add_test(NAME processor_control_region COMMAND test_processor_control_region)

add_executable(test_module_runtime tests/test_module_runtime.c)
target_link_libraries(test_module_runtime runtime m)
add_test(NAME module_runtime COMMAND test_module_runtime)

add_executable(test_environment_foundations tests/test_environment_foundations.c)
target_link_libraries(test_environment_foundations runtime m)

add_executable(test_process_registry tests/test_process_registry.c)
target_link_libraries(test_process_registry runtime m)

add_executable(test_cng_verify_modes tests/test_cng_verify_modes.c)
target_link_libraries(test_cng_verify_modes runtime m)

add_executable(test_stub_override tests/test_stub_override.c)
target_link_libraries(test_stub_override runtime m)
add_test(NAME stub_override COMMAND test_stub_override)

add_executable(test_cpu_callbacks tests/test_cpu_callbacks.c)
target_link_libraries(test_cpu_callbacks runtime m)

add_executable(test_runtime_callback_pipeline tests/test_runtime_callback_pipeline.c)
target_link_libraries(test_runtime_callback_pipeline runtime m)

add_executable(test_kuser_shared_data_mapping tests/test_kuser_shared_data_mapping.c)
target_link_libraries(test_kuser_shared_data_mapping runtime m)

add_executable(test_kuser_shared_data_patch tests/test_kuser_shared_data_patch.c)
target_link_libraries(test_kuser_shared_data_patch runtime m)

add_executable(test_pe_delay_imports_resolve_basic tests/test_pe_delay_imports_resolve_basic.c)
target_link_libraries(test_pe_delay_imports_resolve_basic runtime m)

add_executable(test_pe_delay_imports_fallback_scan tests/test_pe_delay_imports_fallback_scan.c)
target_link_libraries(test_pe_delay_imports_fallback_scan runtime m)

add_executable(test_delay_import_diag tests/test_delay_import_diag.c)
target_link_libraries(test_delay_import_diag runtime m)

set(TARGET_DRIVER_PATH "${CMAKE_SOURCE_DIR}/data/drivers/target_driver_newest.sys"
    CACHE FILEPATH "PE image used by target-driver integration tests")
if(EXISTS "${TARGET_DRIVER_PATH}")
    add_executable(test_import_audit_target_driver tests/test_import_audit_target_driver.c)

    target_link_libraries(test_import_audit_target_driver runtime)

    target_compile_definitions(test_import_audit_target_driver PRIVATE
        TARGET_DRIVER_PATH="${TARGET_DRIVER_PATH}"
    )

    add_executable(lwk-runtime
        src/tools/lwk_runtime.c
    )

    target_link_libraries(lwk-runtime runtime)
    if(NOT WIN32)
        target_link_libraries(lwk-runtime dl)
    endif()

    target_compile_definitions(lwk-runtime PRIVATE
        TARGET_DRIVER_PATH="${TARGET_DRIVER_PATH}"
    )

    # Opt-in Unicorn CPU backend (LWK_CPU_BACKEND=unicorn).  Native stays the
    # default; this only adds a switchable execution engine for comparisons.
    option(LWK_WITH_UNICORN "Build the optional Unicorn CPU backend" OFF)
    if(LWK_WITH_UNICORN)
        set(LWK_UNICORN_INCLUDE_DIR
            "/root/workplace/kernemul/build-x64/_deps/unicorn-src/include"
            CACHE PATH "Unicorn public headers")
        set(LWK_UNICORN_LIBRARY
            "/root/workplace/kernemul/build-x64/_deps/unicorn-build/libunicorn.a"
            CACHE FILEPATH "Unicorn static library (patched build)")
        if(NOT EXISTS "${LWK_UNICORN_INCLUDE_DIR}/unicorn/unicorn.h")
            message(FATAL_ERROR "Unicorn headers not found at ${LWK_UNICORN_INCLUDE_DIR}")
        endif()
        if(NOT EXISTS "${LWK_UNICORN_LIBRARY}")
            message(FATAL_ERROR "Unicorn library not found at ${LWK_UNICORN_LIBRARY}")
        endif()
        target_compile_definitions(lwk-runtime PRIVATE
            LWK_HAVE_UNICORN=1
        )
        target_compile_definitions(runtime PRIVATE
            LWK_HAVE_UNICORN=1
        )
        # The backend symbol is called from runtime/entry_stack.c, so the
        # implementation and Unicorn link dependencies belong to the shared
        # runtime library; every executable linking runtime then resolves it.
        target_sources(runtime PRIVATE
            src/nt/backends/unicorn_backend.c
        )
        target_include_directories(runtime PUBLIC
            "${LWK_UNICORN_INCLUDE_DIR}"
        )
        get_filename_component(LWK_UNICORN_LIB_DIR "${LWK_UNICORN_LIBRARY}" DIRECTORY)
        # libunicorn.a references per-arch register helpers from every
        # *-softmmu archive; group them so the static link resolves.
        file(GLOB LWK_UNICORN_ARCH_LIBS "${LWK_UNICORN_LIB_DIR}/lib*-softmmu.a")
        target_link_libraries(runtime PUBLIC
            -Wl,--start-group
            "${LWK_UNICORN_LIBRARY}"
            ${LWK_UNICORN_ARCH_LIBS}
            "${LWK_UNICORN_LIB_DIR}/libunicorn-common.a"
            -Wl,--end-group
            pthread m dl
        )
    endif()

    if(NOT WIN32)
        target_link_options(lwk-runtime PRIVATE -rdynamic)
    endif()

    if(WIN32)
        add_executable(test_state_watch
            tests/test_state_watch.c
        )
        target_link_libraries(test_state_watch runtime)
        target_link_libraries(test_state_watch user32)
    endif()
else()
    message(STATUS "target_driver.sys not found; skipping target driver tests")
endif()


# ========================
# Python differential verifier
# ========================
set(LWK_CHUNK_PYTHON "/root/.pyenv/versions/3.10.14/bin/python3.10")
if(NOT EXISTS "${LWK_CHUNK_PYTHON}")
    find_package(Python3 3.10 COMPONENTS Interpreter QUIET)
    set(LWK_CHUNK_PYTHON "${Python3_EXECUTABLE}")
endif()
if(EXISTS "${LWK_CHUNK_PYTHON}")
    add_test(NAME chunk_verifier_python
        COMMAND ${LWK_CHUNK_PYTHON} -m unittest discover
                -s ${CMAKE_SOURCE_DIR}/lwk-tools/tests
                -p test_chunk_verify.py -q)
    add_test(NAME chunk_domains_python
        COMMAND ${LWK_CHUNK_PYTHON} -m unittest discover
                -s ${CMAKE_SOURCE_DIR}/lwk-tools/tests
                -p test_chunk_domains.py -q)
    add_test(NAME chunk_ctrl_python
        COMMAND ${LWK_CHUNK_PYTHON} -m unittest discover
                -s ${CMAKE_SOURCE_DIR}/lwk-tools/tests
                -p test_chunk_ctrl.py -q)
endif()

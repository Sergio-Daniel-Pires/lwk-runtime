#include "runtime/lwk_runtime_internal.h"
#include "nt/cpuid_emulation.h"
#include "nt/guest_address_profile.h"
#include "runtime/breakpoints.h"
#include "runtime/diagnostic_hooks.h"
#include "runtime/entry_stack.h"
#include "runtime/exec_probes.h"
#include "runtime/native_backend.h"
#include "runtime/post_driver.h"
#include "runtime/runtime_state.h"
#include "runtime/step_profile.h"
#include "runtime/target_probes.h"
#include "runtime/trace_state.h"
#include "runtime/harness_environment.h"

#ifdef _WIN32

int main(void) {
    fprintf(stderr, "=== LWK Windows minimal DriverEntry test (VEH KUSER emulation) ===\n");
    fflush(stderr);

    lwk_windows_install_kuser_veh();

    DRIVER_RUNTIME runtime = {0};
    NTSTATUS status = driver_runtime_load(&runtime, harness_target_driver_path());
    if (!NT_SUCCESS(status)) {
        fprintf(stderr, "driver_runtime_load failed: 0x%08X\n", status);
        return 1;
    }

    fprintf(stderr, "DriverEntry succeeded: status=0x%08X DeviceObject=%p\n",
            status, runtime.DriverObject.DeviceObject);
    driver_runtime_unload(&runtime);
    return 0;
}

#else /* !_WIN32 */

static void lwk_runtime_usage(const char* program) {
    fprintf(stderr,
            "usage: %s <driver.sys> [--ipc-socket PATH]\n"
            "\n"
            "Runs a Windows x86_64 kernel driver in the modeled LWK runtime.\n"
            "\n"
            "Defaults: native execution (single-step is opt-in with\n"
            "LWK_SINGLE_STEP=1 or LWK_TRACE_FROM_ENTRY=1), LWK address mode\n"
            "hybrid, real cached ntoskrnl image, Windows minimal GS/KPCR\n"
            "profile, and post-DriverEntry system-thread scheduling.\n"
            "\n"
            "Options:\n"
            "  --driver PATH       driver image (same as positional argument)\n"
            "  --ipc-socket PATH   expose the loaded driver device over AF_UNIX\n"
            "  -h, --help          show this help\n"
            "  --version           print runtime version\n",
            program);
}

static int lwk_runtime_parse_args(int argc, char** argv,
                                  const char** driver_arg,
                                  const char** ipc_socket) {
    *driver_arg = NULL;
    *ipc_socket = NULL;
    for (int i = 1; i < argc; ++i) {
        const char* arg = argv[i];
        if (!arg || !*arg) continue;
        if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
            lwk_runtime_usage(argv[0]);
            return 1;
        }
        if (strcmp(arg, "--version") == 0) {
            printf("lwk-runtime 0.2.0\n");
            return 1;
        }
        if (strcmp(arg, "--driver") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "%s: --driver requires a path\n", argv[0]);
                return -1;
            }
            *driver_arg = argv[++i];
            continue;
        }
        if (strcmp(arg, "--ipc-socket") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "%s: --ipc-socket requires a path\n", argv[0]);
                return -1;
            }
            *ipc_socket = argv[++i];
            continue;
        }
        if (strcmp(arg, "--") == 0) {
            if (i + 1 < argc) *driver_arg = argv[++i];
            break;
        }
        if (arg[0] == '-') {
            fprintf(stderr, "%s: unknown option %s\n", argv[0], arg);
            lwk_runtime_usage(argv[0]);
            return -1;
        }
        if (!*driver_arg) *driver_arg = arg;
        else {
            fprintf(stderr, "%s: unexpected argument %s\n", argv[0], arg);
            lwk_runtime_usage(argv[0]);
            return -1;
        }
    }
    return 0;
}

static int lwk_harness_main(int argc, char** argv) {
    const char* driver_arg = NULL;
    const char* ipc_socket = NULL;
    int parse_rc = lwk_runtime_parse_args(argc, argv, &driver_arg, &ipc_socket);
    if (parse_rc > 0) return 0;
    if (parse_rc < 0) return 2;
    if (driver_arg) {
        if (setenv("LWK_TARGET_DRIVER_PATH", driver_arg, 1) != 0) {
            fprintf(stderr, "lwk-runtime: failed to set driver path: %s\n",
                    strerror(errno));
            return 1;
        }
    } else {
        const char* env_driver = getenv("LWK_TARGET_DRIVER_PATH");
        if (!env_driver || !*env_driver) {
            lwk_runtime_usage(argv[0]);
            return 2;
        }
    }
    if (ipc_socket && *ipc_socket) {
        if (setenv("LWK_POST_DRIVER_IPC_SOCKET", ipc_socket, 1) != 0) {
            fprintf(stderr, "lwk-runtime: failed to set IPC socket: %s\n",
                    strerror(errno));
            return 1;
        }
    }
    cache_hot_env_flags();
    step_profile_init();
    fprintf(stderr, "[TRAP_AUDIT] enabled=%d (set LWK_TRAP_AUDIT=1 to restore)\n",
            g_trap_audit_enabled);
    int exit_code = 1;
    int crashed = 0;
    NTSTATUS status = STATUS_ACCESS_VIOLATION;
    PE_IMAGE image;
    LWK_KERNEL_RUNTIME kernel_runtime;
    PE_IMAGE* kernel_image = NULL;
    DRIVER_OBJECT driver;
    memset(&image, 0, sizeof(image));
    memset(&kernel_runtime, 0, sizeof(kernel_runtime));
    memset(&driver, 0, sizeof(driver));
    if (initialize_guest_address_profile() != 0) return 1;

    struct sigaction old_segv;
    struct sigaction old_trap;
    if (install_signal_handlers(&old_segv, &old_trap) != 0) {
        fprintf(stderr, "failed to install signal handlers\n");
        return 1;
    }

    LWK_HARNESS_ENVIRONMENT_CONFIG env_config;
    memset(&env_config, 0, sizeof(env_config));
    lwk_harness_configure_environment(&env_config);

    LWK_HARNESS_KERNEL_SELECTION kernel_selection;
    memset(&kernel_selection, 0, sizeof(kernel_selection));
    if (lwk_harness_load_driver_image(&kernel_selection, &image,
                                      env_config.no_single_step,
                                      env_config.single_step_after) != 0)
        goto cleanup;
    if (lwk_harness_bootstrap_kernel_environment(&kernel_selection, &image,
                                                 &kernel_runtime,
                                                 &kernel_image) != 0)
        goto cleanup;
    if (lwk_harness_register_driver_module_and_probe(&image, kernel_image) != 0)
        goto cleanup;
    dispatch_initialize(&driver);
    driver.DriverStart = (void*)(uintptr_t)image.guest_base;
    driver.DriverSize = (ULONG)image.image_size;
    /* The I/O manager sets DriverInit to the image entry point and
     * DriverName to \Driver\<service>. */
    driver.DriverInit = (PVOID)(uintptr_t)image.guest_entry_point;
    {
        static LWK_GUEST_OBJECT driver_name_object;
        if (lwk_guest_kernel_alloc(32, 2, "DriverEntry.DriverName",
                                   &driver_name_object) == 0) {
            WCHAR* name = (WCHAR*)driver_name_object.host_ptr;
            size_t chars = lwk_utf16_from_ascii(name, 16, "\\Driver\\vgk");
            driver.DriverName.Length = (USHORT)(chars * sizeof(WCHAR));
            driver.DriverName.MaximumLength =
                (USHORT)((chars + 1) * sizeof(WCHAR));
            driver.DriverName.Buffer =
                (WCHAR*)(uintptr_t)driver_name_object.guest_va;
        }
    }
    /* DriverObject->DriverSection is read by the packer at [DriverObject+0x28]
     * (Kernemul chain 0x1658A24..0x16593E9 -> cmovne at 0x165945C).  A NULL
     * section selects the 0xD59863 handler; a loader-provided section selects
     * the 0x30046F handler.  Model the loader object so the guest sees a normal
     * driver load instead of a bare zero field. */
    static LWK_DRIVER_ENTRY_OBJECTS entry_loader_objects;
    static int entry_loader_ready = 0;
    if (!entry_loader_ready &&
        lwk_driver_entry_build_guest_objects("vgk.sys",
                                             &entry_loader_objects) == 0) {
        driver.DriverSection =
            (PVOID)(uintptr_t)entry_loader_objects.driver_section.guest_va;
        driver.DriverExtension =
            (PVOID)(uintptr_t)entry_loader_objects.driver_extension.guest_va;
        entry_loader_ready = 1;
        fprintf(stderr, "[ENTRY_LOADER_PROFILE] section=0x%016" PRIX64
                        " extension=0x%016" PRIX64 "\n",
                entry_loader_objects.driver_section.guest_va,
                entry_loader_objects.driver_extension.guest_va);
    } else if (!entry_loader_ready) {
        fprintf(stderr, "warning: guest driver loader profile unavailable\n");
    }

    static WCHAR registry_buffer[128];
    lwk_utf16_from_ascii(registry_buffer, sizeof(registry_buffer) / sizeof(registry_buffer[0]),
                         "\\Registry\\Machine\\System\\CurrentControlSet\\Services\\vgk");
    UNICODE_STRING registry_path = {
        .Length = (USHORT)(lwk_utf16_len(registry_buffer) * sizeof(WCHAR)),
        .MaximumLength = (USHORT)(lwk_utf16_len(registry_buffer) * sizeof(WCHAR)),
        .Buffer = registry_buffer
    };
    DRIVER_OBJECT* entry_driver = &driver;
    UNICODE_STRING* entry_registry = &registry_path;

    runtime_trap_reset();
    lwk_object_manager_init();
    ptr_classify_init(g_image_base, g_image_end,
                      0x700000000000ULL, 0x708000000000ULL,
                      0, 0);
    runtime_trace_init();
    if (setup_guest_entry_arguments(&driver, &registry_path, registry_buffer,
                                    &entry_driver, &entry_registry) < 0) {
        fprintf(stderr, "guest entry argument setup failed\n");
        goto cleanup;
    }
    if (entry_loader_ready) {
        if (lwk_driver_entry_link_driver_object(&entry_loader_objects,
                                                g_driver_object_guest) != 0) {
            fprintf(stderr,
                    "warning: DriverExtension->DriverObject link failed\n");
        }
    }
    exercise_target_guest_code_map();
    apply_continuation_base_model();

    lwk_harness_setup_kuser();
    PDRIVER_INITIALIZE entry;
    memcpy(&entry, &image.entry_point, sizeof(entry));
    lwk_harness_install_probes(&image, env_config.no_single_step,
                               env_config.trace_from_entry,
                               env_config.trace_entry_offset,
                               env_config.allow_pairs_configured);
    lwk_harness_setup_gs_kpcr_environment();
    lwk_harness_publish_environment_graph(&image, &driver,
                                          &entry_loader_objects,
                                          entry_loader_ready);
    if (sigsetjmp(g_crash_jump, 1) == 0) {
        log_mute(1);
        if (lwk_harness_run_fidelity_probes(&image) != 0) {
            log_mute(0);
            goto cleanup;
        }
        int call_result = call_driver_entry_on_clean_stack(
            entry, entry_driver, entry_registry);
        log_mute(0);

        if (call_result != 0) {
            fprintf(stderr, "clean-stack DriverEntry trampoline failed\n");
            goto cleanup;
        }
        status = g_driver_status;
        if (getenv("LWK_UC_FN_ENTRY") && *getenv("LWK_UC_FN_ENTRY"))
            goto cleanup;
        run_post_driver_phase(g_driver_status);
        {
            const char* exec_probe = getenv("LWK_EXEC_PROBE_RIP");
            const char* exec_probe_defer = getenv("LWK_EXEC_PROBE_DEFER");
            int defer_probe = exec_probe_defer && *exec_probe_defer &&
                              strcmp(exec_probe_defer, "0") != 0;
            if (exec_probe && *exec_probe && defer_probe) {
                release_cpuid_hwbp();
                if (install_exec_probe_list(exec_probe) == 0)
                    fprintf(stderr,
                            "[EXEC_PROBE_DEFER] installed after DriverEntry\n");
                else
                    fprintf(stderr,
                            "[EXEC_PROBE_DEFER] install failed\n");
            }
        }
        {
            const char* dump_devices =
                getenv("LWK_POST_DRIVER_DUMP_DEVICE");
            if (dump_devices && *dump_devices)
                post_driver_log_device_namespace("after-driver");
            post_driver_probe_device_ioctl();
            post_driver_probe_lifecycle();
#ifndef _WIN32
            post_driver_ipc_server();
#endif
        }
        g_target_host_backing_leaks = g_host_backing_leaks_total;
        run_strict_unsupported_negative_test();
        if (lwk_address_mode_is_strict() && getenv("LWK_IMAGE_EXEC_ALIAS")) {
            LwkAddressSpaceMetrics strict_metrics;
            lwk_address_space_metrics(&strict_metrics);
            int strict_ok = strict_metrics.raw_fallback_reads == 0 &&
                            strict_metrics.raw_fallback_writes == 0 &&
                            strict_metrics.raw_fallback_execs == 0 &&
                            strict_metrics.legacy_register_rewrite_fallbacks == 0 &&
                            g_executed_host_image_rips == 0 &&
                            g_host_image_pointer_leaks == 0 &&
                            g_host_object_pointer_leaks == 0 &&
                            g_host_buffer_pointer_leaks == 0 &&
                            g_host_backing_leaks_total == 0 &&
                            g_unsupported_faults_seen ==
                                g_unsupported_faults_fail_closed &&
                            g_strict_negative_test_pass;
            fprintf(stderr, "strict_image_runtime_gate=%s raw=(%" PRIu64 ",%" PRIu64
                            ",%" PRIu64 ") rewrites=%" PRIu64
                            " host_rips=%" PRIu64 " host_leaks=(image=%" PRIu64
                            ",object=%" PRIu64 ",buffer=%" PRIu64
                            ",total=%" PRIu64 ") unsupported=(%" PRIu64
                            "/%" PRIu64 ") negative=%d\n",
                    strict_ok ? "PASS" : "FAIL",
                    strict_metrics.raw_fallback_reads,
                    strict_metrics.raw_fallback_writes,
                    strict_metrics.raw_fallback_execs,
                    strict_metrics.legacy_register_rewrite_fallbacks,
                    g_executed_host_image_rips, g_host_image_pointer_leaks,
                    g_host_object_pointer_leaks, g_host_buffer_pointer_leaks,
                    g_host_backing_leaks_total, g_unsupported_faults_seen,
                    g_unsupported_faults_fail_closed,
                    g_strict_negative_test_pass);
            if (!strict_ok) exit_code = 3;
        }
    } else {
        log_mute(0);
        crashed = 1;
        status = STATUS_ACCESS_VIOLATION;
        if (g_loop_trace_active) loop_trace_stop(NULL, "crash");
        fprintf(stderr,
                "[CRASH_CONTEXT] signal=%d fault_address=0x%016" PRIXPTR
                " error_code=0x%016" PRIXPTR
                " rip=0x%016" PRIX64 " rsp=0x%016" PRIX64
                " rflags=0x%016" PRIX64
                " rax=0x%016" PRIX64 " rcx=0x%016" PRIX64
                " rdx=0x%016" PRIX64 " r8=0x%016" PRIX64
                " r9=0x%016" PRIX64 "\n",
                g_crash.signal_number, g_crash.fault_address,
                g_crash.error_code, g_crash.regs.rip,
                g_crash.regs.gpr[4], g_crash.regs.rflags,
                g_crash.regs.gpr[0], g_crash.regs.gpr[1],
                g_crash.regs.gpr[2], g_crash.regs.gpr[8],
                g_crash.regs.gpr[9]);
    }
    /* A fault can siglongjmp out of native guest execution without passing
     * through the return gate.  Drop the thread-scoped trap before any report,
     * logging, or cleanup code re-enters host libc/VDSO. */
    if (lwk_tsc_pin_disarm() != 0) {
        fprintf(stderr, "[RDTSC_PIN_NATIVE] failed to disarm after guest exit"
                        " errno=%d\n", errno);
        crashed = 1;
        status = STATUS_ACCESS_VIOLATION;
    }

    lwk_harness_print_reports(status, crashed);
    if (exit_code != 3)
        exit_code = (!crashed && NT_SUCCESS(status)) ? 0 : 2;

cleanup:
    lwk_harness_cleanup_runtime(&old_segv, &old_trap, &driver);
    return exit_code;
}

int main(int argc, char** argv) {
    return lwk_harness_main(argc, argv);
}

#endif /* !_WIN32 */

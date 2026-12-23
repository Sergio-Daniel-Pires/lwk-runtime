#include "runtime/lwk_runtime_internal.h"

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

int main(int argc, char** argv) {
    return lwk_harness_main(argc, argv);
}

#endif /* !_WIN32 */

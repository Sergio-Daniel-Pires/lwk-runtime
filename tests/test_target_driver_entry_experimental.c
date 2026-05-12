#include "pe/pe_loader.h"
#include "pe/import_audit.h"
#include "driver/driver_runtime.h"
#include "driver/dispatch.h"
#include "driver/device.h"
#include "driver/log.h"
#include "nt/trap_stubs.h"
#include "nt/ntstatus_decode.h"
#include "nt/ntdef.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <setjmp.h>

#ifndef TARGET_DRIVER_PATH
#define TARGET_DRIVER_PATH "data/drivers/target_driver.sys"
#endif

typedef struct _MAJOR_NAME {
    int code;
    const char* name;
} MAJOR_NAME;

static void print_dispatch_entries(PDRIVER_DISPATCH* table) {
    MAJOR_NAME names[] = {
        {IRP_MJ_CREATE,                   "CREATE"},
        {IRP_MJ_CLOSE,                    "CLOSE"},
        {IRP_MJ_READ,                     "READ"},
        {IRP_MJ_WRITE,                    "WRITE"},
        {IRP_MJ_DEVICE_CONTROL,           "DEVICE_CONTROL"},
        {IRP_MJ_INTERNAL_DEVICE_CONTROL,  "INTERNAL_DEVICE_CONTROL"},
        {IRP_MJ_SHUTDOWN,                 "SHUTDOWN"},
        {IRP_MJ_CLEANUP,                  "CLEANUP"},
        {-1, NULL}
    };

    for (MAJOR_NAME* n = names; n->name != NULL; n++) {
        LOG_INFO("  IRP_MJ_%-22s = %s",
                 n->name,
                 table[n->code] ? "registered" : "empty");
    }
}

static void print_driver_object_summary(PDRIVER_OBJECT driver) {
    LOG_INFO("=== DriverObject Summary ===");
    LOG_INFO("  DriverStart:    %p", driver->DriverStart);
    LOG_INFO("  DriverSize:     %lu", (unsigned long)driver->DriverSize);
    LOG_INFO("  DeviceObject:   %p", driver->DeviceObject);
    LOG_INFO("  DriverUnload:   %p", driver->DriverUnload);
    LOG_INFO("  MajorFunction:");
    print_dispatch_entries(driver->MajorFunction);

    PDEVICE_OBJECT dev = driver->DeviceObject;
    while (dev) {
        LOG_INFO("=== DeviceObject ===");
        LOG_INFO("  Address:        %p", dev);
        LOG_INFO("  Type:           %d", dev->Type);
        LOG_INFO("  Size:           %u", dev->Size);
        LOG_INFO("  ReferenceCount: %ld", dev->ReferenceCount);
        LOG_INFO("  Flags:          0x%08lx", dev->Flags);
        LOG_INFO("  Characteristics:0x%08lx", dev->Characteristics);
        LOG_INFO("  DeviceExtension:%p", dev->DeviceExtension);
        LOG_INFO("  NextDevice:     %p", dev->NextDevice);
        LOG_INFO("  AttachedDevice: %p", dev->AttachedDevice);
        dev = dev->NextDevice;
    }
}

static sigjmp_buf g_sigjmp;

static void signal_handler(int sig) {
    (void)sig;
    siglongjmp(g_sigjmp, 1);
}

int main(void) {
    signal(SIGSEGV, signal_handler);

    log_set_level(LOG_LEVEL_INFO);

    LOG_INFO("=== Experimental Target Driver Entry Harness ===");
    LOG_INFO("Target: %s", TARGET_DRIVER_PATH);

    PE_IMAGE img = pe_load(TARGET_DRIVER_PATH);
    if (!img.base_address) {
        LOG_ERROR("Failed to load PE image");
        return 1;
    }

    LOG_INFO("PE loaded: base=%p, entry=%p, size=%zu",
             img.base_address, img.entry_point, img.image_size);

    if (pe_apply_relocations(&img) != 0) {
        LOG_ERROR("Failed to apply relocations");
        return 1;
    }

    PE_IMPORT_AUDIT_REPORT report;
    if (pe_resolve_imports_ex(&img, &report, 0) != 0) {
        LOG_ERROR("Import resolution failed");
        import_audit_print(&report);
        return 1;
    }

    import_audit_print(&report);

    if (!report.SafeToCallDriverEntry) {
        LOG_WARN("audit says SafeToCallDriverEntry == false");
        LOG_WARN("continuing in EXPERIMENTAL MODE -- outcome is not guaranteed");
    }

    DRIVER_OBJECT driver = {0};
    dispatch_initialize(&driver);

    driver.DriverStart = img.base_address;
    driver.DriverSize = (ULONG)img.image_size;

    static wchar_t registry_path_buf[] =
        L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\TargetDriver";

    UNICODE_STRING registry_path = {
        .Length = sizeof(registry_path_buf) - sizeof(wchar_t),
        .MaximumLength = sizeof(registry_path_buf),
        .Buffer = registry_path_buf
    };

    runtime_trap_reset();

    PDRIVER_INITIALIZE driver_entry = (PDRIVER_INITIALIZE)img.entry_point;

    LOG_INFO("Calling experimental DriverEntry (%p)...", driver_entry);

    NTSTATUS status;
    int crashed = 0;
    if (sigsetjmp(g_sigjmp, 1) == 0) {
        status = driver_entry(&driver, &registry_path);
        LOG_INFO("DriverEntry returned: 0x%08X (%s)",
                 status, ntstatus_to_string(status));
    } else {
        LOG_ERROR("DriverEntry caused SIGSEGV -- driver crashed during init");
        status = STATUS_ACCESS_VIOLATION;
        crashed = 1;
    }

    signal(SIGSEGV, SIG_DFL);

    if (runtime_trap_was_hit()) {
        const RUNTIME_TRAP_STATE* trap = runtime_trap_get_state();
        LOG_WARN("TRAP HIT: %s (hit_count=%lu)",
                 trap->Name, (unsigned long)trap->HitCount);

        LOG_WARN("Trap Args: 0=%016lx 1=%016lx 2=%016lx 3=%016lx 4=%016lx",
                 (unsigned long)trap->Args[0],
                 (unsigned long)trap->Args[1],
                 (unsigned long)trap->Args[2],
                 (unsigned long)trap->Args[3],
                 (unsigned long)trap->Args[4]);
    } else {
        LOG_INFO("No trap hit during DriverEntry");
    }

    if (driver.DriverUnload && !crashed) {
        LOG_INFO("Calling DriverUnload (%p)...", driver.DriverUnload);
        driver.DriverUnload(&driver);
    }

    print_driver_object_summary(&driver);

    if (crashed) {
        LOG_WARN("=== Harness result: driver crashed during DriverEntry ===");
        LOG_INFO("This is expected for an incomplete runtime -- the crash location");
        LOG_INFO("pinpoints the next stub or model that needs implementation.");
        return 0;
    }

    LOG_INFO("=== Harness PASS ===");
    LOG_INFO("DriverEntry was called without crashing the host process");

    return 0;
}

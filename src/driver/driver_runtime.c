#include "driver/driver_runtime.h"
#include "driver/dispatch.h"
#include "driver/device.h"
#include "driver/irp.h"
#include "driver/log.h"
#include "nt/ioctl_decode.h"
#include "pe/import_audit.h"
#include "pe/pe_delay_import.h"
#include "nt/kuser_shared_data.h"
#include "nt/runtime_trace.h"
#include "nt/trace_ring.h"
#include "nt/runtime_crt_isolated.h"
#include "nt/platform/platform.h"
#include "nt/thread_environment.h"
#include <string.h>
#include <stdlib.h>

#ifdef _WIN32
#include <windows.h>
#include <intrin.h>

typedef struct {
    PDRIVER_INITIALIZE Entry;
    PDRIVER_OBJECT DriverObject;
    UNICODE_STRING* RegistryPath;
    int SkipDriverEntry;
    int NoLibcDuringDriverEntry;
    uint64_t EntryR8;
    uint64_t EntryR9;
    uint64_t EntryRax;
    uint64_t EntryR11;
    NTSTATUS Result;
} driverentry_thread_args_t;

static DWORD WINAPI driverentry_thread_start(LPVOID param) {
    driverentry_thread_args_t* a = (driverentry_thread_args_t*)param;
    if (a->SkipDriverEntry) {
        a->Result = STATUS_SUCCESS;
        return 0;
    }

    if (a->NoLibcDuringDriverEntry)
        runtime_crt_set_libc_allowed(0);

    if (getenv("LWK_WINDOWS_ENTRY_PROFILE")) {
        LOG_INFO("[WINDOWS_ENTRY_PROFILE] RCX=%p RDX=%p R8=0x%016llX "
                 "R9=0x%016llX RAX=0x%016llX R10=%p R11=0x%016llX",
                 (void*)a->DriverObject, (void*)a->RegistryPath,
                 (unsigned long long)a->EntryR8,
                 (unsigned long long)a->EntryR9,
                 (unsigned long long)a->EntryRax,
                 (void*)a->Entry,
                 (unsigned long long)a->EntryR11);
    }

    a->Result = lwk_driver_entry_call(a->Entry, a->DriverObject, a->RegistryPath,
                                      a->EntryR8, a->EntryR9, a->EntryRax, a->EntryR11);

    if (a->NoLibcDuringDriverEntry)
        runtime_crt_set_libc_allowed(1);

    return (DWORD)(uint32_t)a->Result;
}
#endif

NTSTATUS driver_runtime_load(DRIVER_RUNTIME* Runtime, const char* DriverPath) {
    if (!Runtime || !DriverPath) {
        return STATUS_INVALID_PARAMETER;
    }

    memset(Runtime, 0, sizeof(*Runtime));

    LOG_DEBUG("Loading driver: %s", DriverPath);

    Runtime->Image = pe_load(DriverPath);
    if (!Runtime->Image.base_address) {
        LOG_ERROR("pe_load failed for: %s", DriverPath);
        return STATUS_UNSUCCESSFUL;
    }

    LOG_DEBUG("Image loaded at %p, entry %p, size %zu",
              Runtime->Image.base_address,
              Runtime->Image.entry_point,
              Runtime->Image.image_size);

    lwk_state_watch_set_image((uintptr_t)Runtime->Image.base_address,
                              (uintptr_t)Runtime->Image.base_address + Runtime->Image.image_size);

    if (pe_apply_relocations(&Runtime->Image) != 0) {
        LOG_ERROR("pe_apply_relocations failed");
        return STATUS_UNSUCCESSFUL;
    }

    PE_IMPORT_AUDIT_REPORT report;
    if (pe_resolve_imports_ex(&Runtime->Image, &report, 0) != 0) {
        if (log_dev_enabled()) import_audit_print(&report);
        LOG_ERROR("pe_resolve_imports failed");
        return STATUS_UNSUCCESSFUL;
    }
    if (log_dev_enabled()) import_audit_print(&report);

    PE_IMPORT_AUDIT_REPORT delay_report;
    if (pe_resolve_delay_imports_ex(&Runtime->Image, &delay_report) != 0) {
        if (log_dev_enabled()) import_audit_print(&delay_report);
        LOG_ERROR("pe_resolve_delay_imports failed");
        return STATUS_UNSUCCESSFUL;
    }
    if (log_dev_enabled()) import_audit_print(&delay_report);

    if (!report.SafeToCallDriverEntry) {
        LOG_ERROR("Refusing to call DriverEntry: %d unresolved, %d blockers, %d safety traps",
                  report.Unresolved, report.Blockers, report.SafetyTraps);
        return STATUS_NOT_IMPLEMENTED;
    }

    dispatch_initialize(&Runtime->DriverObject);

    Runtime->DriverObject.DriverStart = Runtime->Image.base_address;
    Runtime->DriverObject.DriverSize = (ULONG)Runtime->Image.image_size;

    static wchar_t registry_path_buf[] =
        L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\CompatRuntime";

    UNICODE_STRING registry_path = {
        .Length = sizeof(registry_path_buf) - sizeof(wchar_t),
        .MaximumLength = sizeof(registry_path_buf),
        .Buffer = registry_path_buf
    };

    PDRIVER_INITIALIZE driver_entry =
        (PDRIVER_INITIALIZE)Runtime->Image.entry_point;

    // Must be initialized before executing any driver code: vgk reads KUSER_SHARED_DATA early.
    int kuser_rc = lwk_kuser_shared_data_init();
    if (kuser_rc == KUSER_SHARED_DATA_MAP_UNSUPPORTED
#ifdef _WIN32
        || kuser_rc == KUSER_SHARED_DATA_MAP_OK /* always patch on Windows, no SIGSEGV redirect */
#endif
        ) {
        // Fixed mapping is impossible in user-mode Windows; patch absolute refs to our shadow page.
        runtime_patch_kuser_shared_data_references(Runtime->Image.base_address, Runtime->Image.image_size);
    }

#ifdef _WIN32
    // Optional TF-based provenance for the first moment EAX/RAX becomes a specific status.
    // Enable with: LWK_WATCH_STATUS=0xD4494E49  (hex or decimal).
    uint32_t watch_status = 0;
    int watch_enabled = 0;
    int no_libc_during_driverentry = 0;
    int skip_driverentry = 0;
    uint64_t entry_r8 = (uintptr_t)&Runtime->DriverObject;
    uint64_t entry_r9 = 0;
    uint64_t entry_rax = 0;
    uint64_t entry_r11 = 0;
    {
        const char* no_libc = getenv("LWK_NO_LIBC_DURING_DRIVERENTRY");
        no_libc_during_driverentry = (no_libc && no_libc[0] && atoi(no_libc));

        const char* skip = getenv("LWK_SKIP_DRIVERENTRY");
        skip_driverentry = (skip && skip[0] && atoi(skip));

        const char* e8 = getenv("LWK_ENTRY_R8");
        const char* e9 = getenv("LWK_ENTRY_R9");
        const char* eax = getenv("LWK_ENTRY_RAX");
        const char* e11 = getenv("LWK_ENTRY_R11");
        if (e8 && e8[0]) entry_r8 = strtoull(e8, NULL, 0);
        if (e9 && e9[0]) entry_r9 = strtoull(e9, NULL, 0);
        if (eax && eax[0]) entry_rax = strtoull(eax, NULL, 0);
        if (e11 && e11[0]) entry_r11 = strtoull(e11, NULL, 0);

        const char* ws = getenv("LWK_WATCH_STATUS");
        if (ws && ws[0]) {
            unsigned long long v = strtoull(ws, NULL, 0);
            watch_status = (uint32_t)v;
            watch_enabled = 1;
            lwk_windows_status_watch_configure(watch_status, 1);

            // Optional: restrict which registers can trigger.
            // LWK_WATCH_REG=r11 (supported: rax, rcx, rdx, rbx, rsi, rdi, r8, r9, r10, r11, r12, r13, r14, r15, any)
            const char* wr = getenv("LWK_WATCH_REG");
            uint32_t mask = 0;
            if (!wr || !wr[0] || strcmp(wr, "any") == 0) {
                mask = 0;
            } else if (strcmp(wr, "rax") == 0) mask = (1u << 0);
            else if (strcmp(wr, "rcx") == 0) mask = (1u << 1);
            else if (strcmp(wr, "rdx") == 0) mask = (1u << 2);
            else if (strcmp(wr, "rbx") == 0) mask = (1u << 3);
            else if (strcmp(wr, "rsi") == 0) mask = (1u << 4);
            else if (strcmp(wr, "rdi") == 0) mask = (1u << 5);
            else if (strcmp(wr, "r8")  == 0) mask = (1u << 6);
            else if (strcmp(wr, "r9")  == 0) mask = (1u << 7);
            else if (strcmp(wr, "r10") == 0) mask = (1u << 8);
            else if (strcmp(wr, "r11") == 0) mask = (1u << 9);
            else if (strcmp(wr, "r12") == 0) mask = (1u << 10);
            else if (strcmp(wr, "r13") == 0) mask = (1u << 11);
            else if (strcmp(wr, "r14") == 0) mask = (1u << 12);
            else if (strcmp(wr, "r15") == 0) mask = (1u << 13);
            lwk_windows_status_watch_set_regmask(mask);

            // Enable extra provenance around a specific guest image offset.
            // Defaults to 0x304DD36 (the RCX/R11 pipeline observed for target_driver).
            {
                const char* to = getenv("LWK_WATCH_TARGET_OFF");
                uint32_t off = 0x304DD36u;
                if (to && to[0]) off = (uint32_t)strtoull(to, NULL, 0);
                lwk_windows_status_watch_set_target_off(off);
            }

            // Optional experiment: bypass the [rsp+0xd8] gate (forces it to 0).
            {
                const char* b = getenv("LWK_BYPASS_SLOT_D8");
                int enabled = (b && b[0] && strtoull(b, NULL, 0) != 0);
                lwk_windows_status_watch_set_bypass_slot_d8(enabled);
            }
        }
    }

    NTSTATUS result;
    int state_watch_on = 0;
    {
        const char* sw = getenv("LWK_STATE_WATCH");
        state_watch_on = (sw && sw[0] && atoi(sw));
    }
    (void)watch_enabled;
    driverentry_thread_args_t args = {
        .Entry = driver_entry,
        .DriverObject = &Runtime->DriverObject,
        .RegistryPath = &registry_path,
        .SkipDriverEntry = skip_driverentry,
        .NoLibcDuringDriverEntry = no_libc_during_driverentry,
        .EntryR8 = entry_r8,
        .EntryR9 = entry_r9,
        .EntryRax = entry_rax,
        .EntryR11 = entry_r11,
        .Result = 0,
    };

    if (state_watch_on) lwk_state_watch_arm(0, 0x800, "state");

    HANDLE th = CreateThread(NULL, 0, driverentry_thread_start, &args, 0, NULL);
    if (!th) {
        lwk_state_watch_disarm();
        lwk_windows_status_watch_configure(0, 0);
        lwk_windows_status_watch_set_regmask(0);
        lwk_windows_status_watch_set_target_off(0);
        lwk_windows_status_watch_set_bypass_slot_d8(0);
        return STATUS_UNSUCCESSFUL;
    }

    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);

    lwk_state_watch_disarm();
    lwk_windows_status_watch_configure(0, 0);
    lwk_windows_status_watch_set_regmask(0);
    lwk_windows_status_watch_set_target_off(0);
    lwk_windows_status_watch_set_bypass_slot_d8(0);
    result = args.Result;
#else
    NTSTATUS result = driver_entry(&Runtime->DriverObject, &registry_path);
#endif

    if (!NT_SUCCESS(result)) {
        LOG_ERROR("DriverEntry returned 0x%08X", result);

        // Extra context for the first Windows post-KUSER blocker.
        if ((uint32_t)result == 0xD4494E49u) {
            LOG_ERROR("FIRST_STATUS_D4494E49: last_stub=%s", runtime_trace_last_stub());
            LOG_ERROR("FIRST_STATUS_D4494E49: last_failure_stub=%s status=0x%08X",
                      runtime_trace_last_failure_stub(), (uint32_t)runtime_trace_last_failure_status());
            trace_ring_dump(128);
        }
        return result;
    }

    if (!Runtime->DriverObject.DeviceObject) {
        LOG_ERROR("Driver did not create a DeviceObject");
        return STATUS_UNSUCCESSFUL;
    }

    if (!Runtime->DriverObject.MajorFunction[IRP_MJ_DEVICE_CONTROL]) {
        LOG_ERROR("Driver did not register IRP_MJ_DEVICE_CONTROL handler");
        return STATUS_UNSUCCESSFUL;
    }

    Runtime->DeviceObject = Runtime->DriverObject.DeviceObject;
    Runtime->Loaded = 1;

    LOG_DEBUG("Driver loaded: DeviceObject=%p, DEVICE_CONTROL handler=%p",
             Runtime->DeviceObject,
             Runtime->DriverObject.MajorFunction[IRP_MJ_DEVICE_CONTROL]);

    return STATUS_SUCCESS;
}

NTSTATUS driver_runtime_device_io_control(
    DRIVER_RUNTIME* Runtime,
    ULONG IoControlCode,
    void* InputBuffer,
    ULONG InputBufferLength,
    void* OutputBuffer,
    ULONG OutputBufferLength,
    ULONG* BytesReturned
) {
    if (!Runtime || !Runtime->Loaded || !Runtime->DeviceObject) {
        return STATUS_INVALID_PARAMETER;
    }

    KPROCESSOR_MODE previous_mode = runtime_get_previous_mode();
    runtime_set_previous_mode(UserMode);

    LOG_INFO("IOCTL 0x%08X (method=%s, input=%lu, output=%lu)",
             IoControlCode,
             ioctl_method_to_string(IOCTL_METHOD(IoControlCode)),
             (unsigned long)InputBufferLength,
             (unsigned long)OutputBufferLength);

    PIRP irp = irp_create_device_control(
        IoControlCode,
        InputBuffer,
        InputBufferLength,
        OutputBuffer,
        OutputBufferLength
    );

    if (!irp) {
        LOG_ERROR("irp_create_device_control failed");
        runtime_set_previous_mode(previous_mode);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    NTSTATUS dispatch_status = dispatch_irp(
        &Runtime->DriverObject,
        Runtime->DeviceObject,
        IRP_MJ_DEVICE_CONTROL,
        irp
    );

    NTSTATUS io_status = irp->IoStatus.Status;
    ULONG information = (ULONG)irp->IoStatus.Information;

    if (BytesReturned) {
        *BytesReturned = information;
    }

    LOG_INFO("  dispatch: 0x%08X, io: 0x%08X, bytes: %lu",
             dispatch_status, io_status, (unsigned long)information);

    irp_free(irp);
    runtime_set_previous_mode(previous_mode);

    return io_status;
}

void driver_runtime_unload(DRIVER_RUNTIME* Runtime) {
    if (!Runtime || !Runtime->Loaded) {
        return;
    }

    LOG_INFO("Unloading driver %p", Runtime->Image.base_address);

    if (Runtime->DriverObject.DriverUnload) {
        Runtime->DriverObject.DriverUnload(&Runtime->DriverObject);
    }

    Runtime->Loaded = 0;
    Runtime->DeviceObject = NULL;
}

void driver_runtime_print_info(DRIVER_RUNTIME* Runtime) {
    if (!Runtime) {
        LOG_INFO("DRIVER_RUNTIME: NULL");
        return;
    }

    LOG_INFO("=== DRIVER_RUNTIME ===");
    LOG_INFO("  Loaded: %d", Runtime->Loaded);
    LOG_INFO("  Image base: %p", Runtime->Image.base_address);
    LOG_INFO("  Image size: %zu", Runtime->Image.image_size);
    LOG_INFO("  Entry point: %p", Runtime->Image.entry_point);
    LOG_INFO("  DeviceObject: %p", Runtime->DeviceObject);

    if (Runtime->Loaded) {
        dispatch_print_table(&Runtime->DriverObject);
        device_print_all();
    }
}

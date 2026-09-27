#include <stdio.h>
#include <stdarg.h>
#include <stdint.h>
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

#include "nt/ntdef.h"
#include "driver/device.h"
#include "driver/irp.h"
#include "driver/mdl.h"
#include "nt/runtime_event_trace.h"
#include "nt/runtime_trace.h"
#include "driver/log.h"
#include "nt/guest_module_registry.h"
#include "nt/guest_ptr.h"
#include "nt/sync_stubs.h"
#include "nt/thread_environment.h"
#include "nt/trap_stubs.h"
#include "driver/driver_entry_env.h"

extern void lwk_test_rtlpc_milestone(uint64_t pc, uint64_t result)
    __attribute__((weak));

// DbgPrint stub
__attribute__((ms_abi))
int DbgPrint(const char* fmt) {
    if (!fmt) return 0;

    if ((fmt[0] == '.' && fmt[1] == '\0') ||
        (fmt[0] == '%' && fmt[1] == 'c' && fmt[2] == '\0')) {
        return 0;
    }

    if (!log_dev_enabled()) return 0;

    fprintf(stderr, "[DbgPrint] fmt=%p text=\"", (void*)fmt);

    for (int i = 0; i < 200; i++) {
        unsigned char c = ((const unsigned char*)fmt)[i];
        if (c == 0) break;

        if (c >= 32 && c <= 126) {
            fputc(c, stderr);
        } else {
            fprintf(stderr, "\\x%02x", c);
        }
    }

    fprintf(stderr, "\"\n");
    fflush(stderr);
    return 0;
}

// RtlInitUnicodeString stub
__attribute__((ms_abi))
void lwk_stub_RtlInitUnicodeString(PUNICODE_STRING dst, const uint16_t* src) {
    if (!dst) return;

    if (!src) {
        dst->Length = 0;
        dst->MaximumLength = 0;
        dst->Buffer = NULL;
        return;
    }

    size_t char_count = 0;
    while (src[char_count]) char_count++;

    size_t byte_len = char_count * sizeof(uint16_t);

    dst->Length = (uint16_t)byte_len;
    dst->MaximumLength = (uint16_t)(byte_len + sizeof(uint16_t));
    dst->Buffer = (uint16_t*)src;
}

// IRQL stub
__attribute__((ms_abi))
KIRQL KeGetCurrentIrql(void) {
    return runtime_get_current_irql();
}

// Priority 1 stubs (must implement)

// IoCreateDevice stub
// Returns STATUS_SUCCESS (0) and creates a real DEVICE_OBJECT
__attribute__((ms_abi))
int IoCreateDevice(
    void* DriverObject,      // IN: Driver object
    ULONG DeviceExtensionSize, // IN: Size of device extension
    void* DeviceName,        // IN: Optional device name
    ULONG DeviceType, // IN: Device type
    ULONG DeviceCharacteristics, // IN: Device characteristics
    int Exclusive,           // IN: Exclusive device
    void** DeviceObject      // OUT: Created device object
) {
    (void)DeviceName;
    (void)Exclusive;
    if (log_dev_enabled()) printf("[IoCreateDevice] Creating device object (Type: 0x%X, Char: 0x%X)\n",
           DeviceType, DeviceCharacteristics);
    runtime_trace_event("IoCreateDevice",
        (uintptr_t)DriverObject, DeviceType, DeviceCharacteristics,
        (uintptr_t)DeviceObject, 0, 0, NULL);

    PDRIVER_OBJECT driver_host = (PDRIVER_OBJECT)DriverObject;
    guest_ptr_result_t driver_translation = runtime_guest_to_host(
        (uint64_t)(uintptr_t)DriverObject, sizeof(DRIVER_OBJECT),
        GUEST_ACCESS_STRUCT);
    if (driver_translation.host_ptr)
        driver_host = (PDRIVER_OBJECT)driver_translation.host_ptr;

    // Stubs operate on host backing, never on the guest identity.
    PDEVICE_OBJECT device = NULL;
    uint64_t guest_device = 0;
    int guest_driver = driver_translation.host_ptr &&
                       (uint64_t)(uintptr_t)DriverObject !=
                       (uint64_t)(uintptr_t)driver_host;
    NTSTATUS create_status = guest_driver
        ? device_create_guest(driver_host, (uint64_t)(uintptr_t)DriverObject,
                              DeviceExtensionSize, &device, &guest_device)
        : (device = device_create(driver_host, DeviceExtensionSize),
           device ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES);
    if (!device || !NT_SUCCESS(create_status)) {
        runtime_trace_event("IoCreateDevice", 0,0,0,0, 0, STATUS_INSUFFICIENT_RESOURCES, "FAIL: no memory");
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    // Set device type and characteristics
    device->Flags = 0;
    device->Characteristics = DeviceCharacteristics;
    if (guest_device) {
        guest_ptr_result_t guest_device_translation = runtime_guest_to_host(
            guest_device, sizeof(DEVICE_OBJECT), GUEST_ACCESS_WRITE);
        void* guest_extension = NULL;
        if (guest_device_translation.host_ptr)
            guest_extension = ((PDEVICE_OBJECT)guest_device_translation.host_ptr)->DeviceExtension;
        if (guest_device_translation.host_ptr)
            memcpy(guest_device_translation.host_ptr, device, sizeof(DEVICE_OBJECT));
        if (guest_device_translation.host_ptr) {
            PDEVICE_OBJECT guest_view = (PDEVICE_OBJECT)guest_device_translation.host_ptr;
            guest_view->DriverObject = DriverObject;
            guest_view->DeviceExtension = guest_extension;
        }
    }

    // Attach device to driver
    NTSTATUS status = device_attach_to_driver(driver_host, device);
    if (!NT_SUCCESS(status)) {
        device_destroy(device);
        return status;
    }
    if (guest_driver) driver_host->DeviceObject = (PDEVICE_OBJECT)(uintptr_t)guest_device;

    // Set output parameter
    if (DeviceObject) {
        *DeviceObject = (guest_device != 0) ? (void*)(uintptr_t)guest_device
            : (runtime_host_to_guest(device, &guest_device)
            ? (void*)(uintptr_t)guest_device : device);
    }

    if (log_dev_enabled()) printf("[IoCreateDevice] Device created at %p (Extension: %p)\n",
           (void*)device, device->DeviceExtension);

    return STATUS_SUCCESS;
}

// IoCreateSymbolicLink stub
// Returns STATUS_SUCCESS (0)
__attribute__((ms_abi))
int IoCreateSymbolicLink(
    void* SymbolicLinkName,  // IN: Symbolic link name
    void* DeviceName         // IN: Device name
) {
    (void)SymbolicLinkName;
    (void)DeviceName;
    if (log_dev_enabled()) printf("[IoCreateSymbolicLink] Creating modeled symbolic link\n");
    return 0; // STATUS_SUCCESS
}

// IofCompleteRequest stub
// Completes an IRP with current status
__attribute__((ms_abi))
void IofCompleteRequest(
    void* Irp,               // IN: I/O request packet
    unsigned char PriorityBoost // IN: Priority boost
) {
    if (log_dev_enabled()) printf("[IofCompleteRequest] Completing IRP %p (PriorityBoost: %u)\n",
           Irp, PriorityBoost);

    // Complete the IRP using our IRP management system
    if (Irp) {
        PIRP real_irp = (PIRP)Irp;
        irp_complete(real_irp, real_irp->IoStatus.Status, real_irp->IoStatus.Information);
    }
}

// IoDeleteDevice stub
// Returns STATUS_SUCCESS (0)
__attribute__((ms_abi))
int IoDeleteDevice(void* DeviceObject) {
    if (log_dev_enabled()) printf("[IoDeleteDevice] Deleting device object %p\n", DeviceObject);

    // Use device management system to properly destroy the device
    if (DeviceObject) {
        guest_ptr_result_t translation = runtime_guest_to_host(
            (uint64_t)(uintptr_t)DeviceObject, sizeof(DEVICE_OBJECT),
            GUEST_ACCESS_STRUCT);
        PDEVICE_OBJECT host_device = translation.host_ptr
            ? (PDEVICE_OBJECT)translation.host_ptr : (PDEVICE_OBJECT)DeviceObject;
        uint64_t guest_device = (uint64_t)(uintptr_t)DeviceObject;
        if (runtime_guest_to_host(guest_device, sizeof(DEVICE_OBJECT),
                                  GUEST_ACCESS_STRUCT).host_ptr)
            device_destroy_guest(host_device, guest_device);
        else
            device_destroy(host_device);
    }

    return 0; // STATUS_SUCCESS
}

// IoDeleteSymbolicLink stub
// Returns STATUS_SUCCESS (0)
__attribute__((ms_abi))
int IoDeleteSymbolicLink(void* SymbolicLinkName) {
    (void)SymbolicLinkName;
    if (log_dev_enabled()) printf("[IoDeleteSymbolicLink] Deleting modeled symbolic link\n");
    return 0; // STATUS_SUCCESS
}

// ProbeForRead validates the complete guest range. Exception delivery remains
// a deterministic trap until the execution harness provides SEH unwinding.
__attribute__((ms_abi))
void lwk_stub_ProbeForRead(
    const void* Address,     // IN: Address to probe
    unsigned long long Length,    // IN: Length to probe
    unsigned long Alignment  // IN: Required alignment
) {
    if (log_dev_enabled()) printf("[ProbeForRead] Probing address %p (length: %llu, alignment: %lu)\n", Address, (unsigned long long)Length, Alignment);
    fflush(stdout);
    lwk_probe_result_t result = runtime_probe_guest_read(
        (uint64_t)(uintptr_t)Address, Length, Alignment,
        (int)runtime_get_previous_mode());
    if (result != LWK_PROBE_OK) {
        runtime_probe_fault((uint64_t)(uintptr_t)Address, Length,
                            Alignment, (uint64_t)result);
    }
}

// Priority 2 stubs (memory / MDL)

// IoAllocateMdl stub
__attribute__((ms_abi))
void* IoAllocateMdl(
    void* VirtualAddress,    // IN: Virtual address
    unsigned long Length,    // IN: Length
    int SecondaryBuffer,     // IN: Secondary buffer flag
    int ChargeQuota,         // IN: Charge quota flag
    void* Irp                // IN: Optional IRP
) {
    (void)SecondaryBuffer;
    (void)ChargeQuota;
    (void)Irp;
    void* mdl = malloc(RUNTIME_MDL_SIZE);
    if (!mdl) return NULL;

    mdl_runtime_init(mdl, VirtualAddress, Length);

    if (log_dev_enabled()) printf("[IoAllocateMdl] VA=%p Length=%lu MDL=%p\n",
           VirtualAddress, Length, mdl);

    return mdl;
}

// IoFreeMdl stub
__attribute__((ms_abi))
void IoFreeMdl(void* Mdl) {
    if (log_dev_enabled()) printf("[IoFreeMdl] Freeing MDL %p\n", Mdl);
    if (Mdl) free(Mdl);
}

// MmProbeAndLockPages stub
__attribute__((ms_abi))
int MmProbeAndLockPages(
    void* Mdl,               // IN: MDL
    int AccessMode,          // IN: Access mode
    int Operation            // IN: Operation
) {
    if (log_dev_enabled()) printf("[MmProbeAndLockPages] MDL=%p, Mode=%d, Op=%d\n", Mdl, AccessMode, Operation);
    mdl_runtime_set_pages_locked(Mdl);
    return 0;  // STATUS_SUCCESS
}

// MmUnlockPages stub
__attribute__((ms_abi))
void MmUnlockPages(void* Mdl) {
    if (log_dev_enabled()) printf("[MmUnlockPages] Unlocking MDL %p\n", Mdl);
    mdl_runtime_clear_pages_locked(Mdl);
}

// MmMapLockedPagesSpecifyCache stub
__attribute__((ms_abi))
void* MmMapLockedPagesSpecifyCache(
    void* Mdl,               // IN: MDL
    int AccessMode,          // IN: Access mode
    void* MemoryType,        // IN: Memory type
    int CacheType,           // IN: Cache type
    void* RequestedAddress,  // IN: Requested address
    unsigned long BugCheckOnFailure, // IN: Bug check on failure
    unsigned long Priority   // IN: Priority
) {
    (void)AccessMode;
    (void)MemoryType;
    (void)CacheType;
    (void)RequestedAddress;
    (void)BugCheckOnFailure;
    (void)Priority;
    if (Mdl) {
        void* va = mdl_runtime_get_mapped_system_va(Mdl);
        ULONG byte_count = mdl_runtime_get_byte_count(Mdl);
        if (log_dev_enabled()) printf("[MmMapLockedPagesSpecifyCache] MDL=%p Returning VA=%p ByteCount=%lu\n",
               Mdl, va, (unsigned long)byte_count);
        return va;
    }
    return NULL;
}

// ---- RTL UNICODE_STRING helpers ----

__attribute__((ms_abi))
NTSTATUS lwk_stub_RtlCopyUnicodeString(PUNICODE_STRING dest, const UNICODE_STRING* src) {
    if (!dest || !src) return 0xC000000D;  // STATUS_INVALID_PARAMETER
    if (dest->MaximumLength == 0) return 0xC0000023;  // STATUS_BUFFER_TOO_SMALL

    USHORT copy = src->Length;
    if (copy > dest->MaximumLength) copy = dest->MaximumLength;

    if (dest->Buffer && src->Buffer && copy > 0)
        memcpy(dest->Buffer, src->Buffer, copy);

    dest->Length = copy;

    // NUL terminate if there's room
    if (dest->MaximumLength >= copy + sizeof(uint16_t) && dest->Buffer)
        dest->Buffer[copy / sizeof(uint16_t)] = 0;

    return 0;  // STATUS_SUCCESS
}

__attribute__((ms_abi))
NTSTATUS lwk_stub_RtlAppendUnicodeStringToString(PUNICODE_STRING dest, const UNICODE_STRING* src) {
    if (!dest || !src) return 0xC000000D;

    USHORT dest_bytes = dest->Length;
    USHORT needed = dest_bytes + src->Length;

    if (needed > dest->MaximumLength) return 0xC0000023;  // STATUS_BUFFER_TOO_SMALL

    if (dest->Buffer && src->Buffer && src->Length > 0) {
        uint16_t* append_pos = dest->Buffer + (dest_bytes / sizeof(uint16_t));
        memcpy(append_pos, src->Buffer, src->Length);
    }

    dest->Length = needed;

    // NUL terminate if room
    if (dest->MaximumLength >= needed + sizeof(uint16_t) && dest->Buffer)
        dest->Buffer[needed / sizeof(uint16_t)] = 0;

    return 0;
}

__attribute__((ms_abi))
void lwk_stub_RtlFreeUnicodeString(PUNICODE_STRING us) {
    if (!us) return;
    if (us->Buffer) {
        free(us->Buffer);
        us->Buffer = NULL;
    }
    us->Length = 0;
    us->MaximumLength = 0;
}

#ifndef _WIN32
__attribute__((ms_abi))
NTSTATUS lwk_stub_RtlAnsiStringToUnicodeString(PUNICODE_STRING dest, const void* src, int allocate) {
    (void)dest; (void)src; (void)allocate;
    return 0xC00000BB;
}
#endif

// -- Patch 2: stubs for unresolved imports --

__attribute__((ms_abi))
int lwk_stub_C_specific_handler(void* ExceptionRecord, void* EstablisherFrame,
                                  void* ContextRecord, void* DispatcherContext) {
    (void)ExceptionRecord; (void)EstablisherFrame;
    (void)ContextRecord; (void)DispatcherContext;
    return 0;
}

#ifndef _WIN32
__attribute__((ms_abi))
int __C_specific_handler(void* ExceptionRecord, void* EstablisherFrame,
                          void* ContextRecord, void* DispatcherContext) {
    (void)ExceptionRecord; (void)EstablisherFrame;
    (void)ContextRecord; (void)DispatcherContext;
    return 0;
}
#endif

__attribute__((ms_abi, force_align_arg_pointer))
void* RtlPcToFileHeader(void* PcValue, void** BaseOfImage) {
    runtime_trace_stub_call("RtlPcToFileHeader");
    uintptr_t rsp = 0;
    __asm__ volatile ("mov %%rsp, %0" : "=r"(rsp));
    fprintf(stderr,
            "[RTLPC_STUB_ENTRY] pc=%p base_out=%p rsp=0x%016" PRIXPTR
            " return=%p\n", PcValue, (void*)BaseOfImage, rsp,
            __builtin_return_address(0));
    uint64_t pc = (uint64_t)(uintptr_t)PcValue;
    uint64_t base = lwk_guest_module_find_base(pc);
    if (lwk_test_rtlpc_milestone)
        lwk_test_rtlpc_milestone(pc, 0);
    if (BaseOfImage) {
        uintptr_t out = (uintptr_t)BaseOfImage;
        guest_ptr_result_t mapped = runtime_guest_to_host(
            out, sizeof(base), GUEST_ACCESS_WRITE);
        if (!mapped.host_ptr || !mapped.exact || mapped.available_bytes < sizeof(base)) {
            /* The experimental harness uses the native host stack as the
             * shared guest stack.  Accept that ABI output pointer when it is
             * clearly a canonical user-space host address. */
            if (out >= UINT64_C(0x0000700000000000) &&
                out < UINT64_C(0x0000800000000000)) {
                memcpy((void*)out, &base, sizeof(base));
                fprintf(stderr, "[RTLPC_STUB_HOST_STACK_OUT] out=%p\n",
                        (void*)out);
            } else {
            runtime_pointer_translation_fault(out, sizeof(base), GUEST_ACCESS_WRITE,
                                              mapped.fail_reason ? 1 : 0);
            fprintf(stderr, "[RTLPC_STUB_FAULT] invalid guest BaseOfImage=0x%016" PRIXPTR
                            " reason=%s\n", out,
                    mapped.fail_reason ? mapped.fail_reason : "bounds");
            return NULL;
            }
        }
        if (mapped.host_ptr)
            memcpy(mapped.host_ptr, &base, sizeof(base));
    }
    fprintf(stderr, "[RTLPC_STUB_RESULT] pc=0x%016" PRIX64
                    " module_base=0x%016" PRIX64 " out=%p\n",
            pc, base, (void*)BaseOfImage);
    if (lwk_test_rtlpc_milestone)
        lwk_test_rtlpc_milestone(pc, base);
    return (void*)(uintptr_t)base;
}

__attribute__((ms_abi))
void KeInitializeGuardedMutex(void* Mutex) {
    (void)Mutex;
}

__attribute__((ms_abi))
void KeAcquireGuardedMutex(void* Mutex) {
    (void)Mutex;
}

__attribute__((ms_abi))
void KeReleaseGuardedMutex(void* Mutex) {
    (void)Mutex;
}

__attribute__((ms_abi))
char ExGetPreviousMode(void) {
    return (char)runtime_get_previous_mode();
}

__attribute__((ms_abi))
void ExInitializeRundownProtection(void* RunRef) {
    (void)RunRef;
}

__attribute__((ms_abi))
void ExWaitForRundownProtectionRelease(void* RunRef) {
    (void)RunRef;
}

__attribute__((ms_abi))
int strcpy_s(char* dst, uint64_t dst_size, const char* src) {
    if (!dst || dst_size == 0 || !src) return 22;
    size_t i;
    for (i = 0; i < dst_size && src[i]; i++)
        dst[i] = src[i];
    if (i == dst_size) { dst[--i] = 0; return 34; }
    dst[i] = 0;
    return 0;
}

__attribute__((ms_abi))
void MmUnmapLockedPages(void* BaseAddress, void* Mdl) {
    (void)BaseAddress; (void)Mdl;
}

__attribute__((ms_abi))
uint64_t MmAllocatePagesForMdl(int64_t LowAddress, int64_t HighAddress,
                                int64_t SkipBytes, uint64_t TotalBytes) {
    (void)LowAddress; (void)HighAddress; (void)SkipBytes;
    return TotalBytes;
}

__attribute__((ms_abi))
void MmFreePagesFromMdl(void* MemoryDescriptorList) {
    (void)MemoryDescriptorList;
}

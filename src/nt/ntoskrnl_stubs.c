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
#include "nt/amd64_unwind.h"
#include "nt/c_specific_handler.h"
#include "nt/pool_stubs.h"
#include "nt/sync_stubs.h"
#include "nt/thread_environment.h"
#include "nt/trap_stubs.h"
#include "driver/driver_entry_env.h"
#include "nt/data_exports.h"
#include "nt/system_stubs.h"
#include "nt/page_table.h"
#include "nt/kuser_shared_data.h"
#include "nt/mm_independent.h"
#include "runtime/address_space.h"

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

// DbgPrompt raises a debug-service breakpoint; with no debugger handler the
// guest sees no prompt response and receives 0 bytes (Kernemul contract).
__attribute__((ms_abi))
uint32_t DbgPrompt(const char* Prompt, void* Response, uint32_t Length) {
    (void)Prompt;
    (void)Response;
    (void)Length;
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

// RtlInitAnsiString / RtlInitString (same ntoskrnl export RVA 0x47EDB0)
__attribute__((ms_abi))
void lwk_stub_RtlInitAnsiString(PANSI_STRING dst, const char* src) {
    if (!dst) return;
    ANSI_STRING out;
    memset(&out, 0, sizeof(out));
    out.Buffer = (char*)src;
    if (src) {
        const char* text = NULL;
        size_t len = 0;
        if (runtime_guest_string_span((uint64_t)(uintptr_t)src,
                                      &text, &len) != 0 || !text) {
            guest_ptr_result_t tr = runtime_guest_to_host(
                (uint64_t)(uintptr_t)src, GUEST_STRING_MAX_BOUND,
                GUEST_ACCESS_STRING);
            if (tr.host_ptr) {
                text = (const char*)tr.host_ptr;
                size_t cap = tr.available_bytes < GUEST_STRING_MAX_BOUND
                    ? tr.available_bytes : GUEST_STRING_MAX_BOUND;
                len = strnlen(text, cap);
            }
        }
        if (text) {
            out.Length = (USHORT)len;
            out.MaximumLength = (USHORT)(len + 1);
        } else {
            out.Buffer = NULL;
        }
    }
    guest_ptr_result_t tr = runtime_guest_to_host(
        (uint64_t)(uintptr_t)dst, sizeof(out), GUEST_ACCESS_WRITE);
    if (tr.host_ptr && tr.available_bytes >= sizeof(out))
        memcpy(tr.host_ptr, &out, sizeof(out));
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
    (void)Exclusive;
    char device_name[256];
    int have_device_name = DeviceName &&
        device_read_guest_unicode_string((uint64_t)(uintptr_t)DeviceName,
                                         device_name, sizeof(device_name)) == 0;
    if (log_dev_enabled()) {
        if (have_device_name)
            printf("[IoCreateDevice] Creating device object name=\"%s\" (Type: 0x%X, Char: 0x%X)\n",
                   device_name, DeviceType, DeviceCharacteristics);
        else
            printf("[IoCreateDevice] Creating device object (Type: 0x%X, Char: 0x%X)\n",
                   DeviceType, DeviceCharacteristics);
    }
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
    device->DeviceType = DeviceType;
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
    if (have_device_name) {
        NTSTATUS name_status = device_set_name(device, device_name);
        if (!NT_SUCCESS(name_status) && log_dev_enabled())
            printf("[IoCreateDevice] name registration failed: 0x%08X\n",
                   (unsigned)name_status);
    }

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
// Registers the symbolic link in the modeled namespace and returns status.
__attribute__((ms_abi))
int IoCreateSymbolicLink(
    void* SymbolicLinkName,  // IN: Symbolic link name
    void* DeviceName         // IN: Device name
) {
    char link_name[256];
    char target_name[256];
    int have_link = SymbolicLinkName &&
        device_read_guest_unicode_string((uint64_t)(uintptr_t)SymbolicLinkName,
                                         link_name, sizeof(link_name)) == 0;
    int have_target = DeviceName &&
        device_read_guest_unicode_string((uint64_t)(uintptr_t)DeviceName,
                                         target_name, sizeof(target_name)) == 0;
    if (!have_link || !have_target) {
        if (log_dev_enabled())
            printf("[IoCreateSymbolicLink] name unreadable (link=%d target=%d); "
                   "keeping legacy success\n", have_link, have_target);
        return STATUS_SUCCESS;
    }
    NTSTATUS status = device_create_symbolic_link(link_name, target_name);
    if (log_dev_enabled())
        printf("[IoCreateSymbolicLink] %s -> %s status=0x%08X\n",
               link_name, target_name, (unsigned)status);
    return status;
}

__attribute__((ms_abi))
int IoRegisterShutdownNotification(void* DeviceObject) {
    if (!DeviceObject) return STATUS_INVALID_PARAMETER;
    guest_ptr_result_t tr = runtime_guest_to_host(
        (uint64_t)(uintptr_t)DeviceObject, sizeof(DEVICE_OBJECT),
        GUEST_ACCESS_WRITE);
    if (!tr.host_ptr) return STATUS_INVALID_PARAMETER;
    PDEVICE_OBJECT dev = (PDEVICE_OBJECT)tr.host_ptr;
    dev->Flags |= 0x00000800u; /* DO_SHUTDOWN_REGISTERED */
    NTSTATUS status = device_register_shutdown_notification(
        (uint64_t)(uintptr_t)DeviceObject);
    if (log_dev_enabled())
        printf("[IoRegisterShutdownNotification] device=%p flags=0x%x"
               " status=0x%08X\n", DeviceObject, dev->Flags,
               (unsigned)status);
    return status;
}

__attribute__((ms_abi))
void IoUnregisterShutdownNotification(void* DeviceObject) {
    if (!DeviceObject) return;
    device_unregister_shutdown_notification(
        (uint64_t)(uintptr_t)DeviceObject);
    guest_ptr_result_t tr = runtime_guest_to_host(
        (uint64_t)(uintptr_t)DeviceObject, sizeof(DEVICE_OBJECT),
        GUEST_ACCESS_WRITE);
    if (!tr.host_ptr) return;
    PDEVICE_OBJECT dev = (PDEVICE_OBJECT)tr.host_ptr;
    dev->Flags &= ~0x00000800u;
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

    // Complete the IRP using our IRP management system, preserving the full
    // 64-bit Information width for explicit finalization by the runtime.
    if (Irp) {
        PIRP real_irp = irp_resolve_pointer(Irp);
        if (!real_irp) real_irp = (PIRP)Irp;
        if (!NT_SUCCESS(irp_complete_ex(real_irp,
                                        real_irp->IoStatus.Status,
                                        real_irp->IoStatus.Information))) {
            LOG_ERROR("IofCompleteRequest rejected for IRP %p", Irp);
        }
    }
}

// IoDeleteDevice stub
// Returns STATUS_SUCCESS (0)
__attribute__((ms_abi))
int IoDeleteDevice(void* DeviceObject) {
    if (log_dev_enabled()) printf("[IoDeleteDevice] Deleting device object %p\n", DeviceObject);

    // Use device management system to properly destroy the device
    if (DeviceObject) {
        uint64_t guest_device = (uint64_t)(uintptr_t)DeviceObject;
        guest_ptr_result_t translation = runtime_guest_to_host(
            guest_device, sizeof(DEVICE_OBJECT), GUEST_ACCESS_STRUCT);
        if (!translation.host_ptr &&
            device_destroy((PDEVICE_OBJECT)DeviceObject) != STATUS_SUCCESS) {
            LOG_WARN("IoDeleteDevice: unknown device %p", DeviceObject);
        } else if (translation.host_ptr) {
            /* Match the guest metadata by its guest VA; the host backing of
             * the guest view is not the canonical host device pointer. */
            if (device_destroy_guest(NULL, guest_device) != STATUS_SUCCESS &&
                translation.host_ptr != (void*)DeviceObject)
                (void)device_destroy((PDEVICE_OBJECT)translation.host_ptr);
        }
    }

    return 0; // STATUS_SUCCESS
}

// IoDeleteSymbolicLink stub
// Returns STATUS_SUCCESS (0)
__attribute__((ms_abi))
int IoDeleteSymbolicLink(void* SymbolicLinkName) {
    char link_name[256];
    if (SymbolicLinkName &&
        device_read_guest_unicode_string((uint64_t)(uintptr_t)SymbolicLinkName,
                                         link_name, sizeof(link_name)) == 0) {
        NTSTATUS status = device_delete_symbolic_link(link_name);
        if (log_dev_enabled())
            printf("[IoDeleteSymbolicLink] %s status=0x%08X\n",
                   link_name, (unsigned)status);
        return status;
    }
    if (log_dev_enabled()) printf("[IoDeleteSymbolicLink] unreadable name\n");
    return STATUS_SUCCESS;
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
    void* mdl = mdl_runtime_alloc(VirtualAddress, Length);
    if (!mdl) return NULL;

    if (log_dev_enabled()) printf("[IoAllocateMdl] VA=%p Length=%lu MDL=%p\n",
           VirtualAddress, Length, mdl);

    return mdl;
}

// IoFreeMdl stub
__attribute__((ms_abi))
void IoFreeMdl(void* Mdl) {
    runtime_trace_stub_call("IoFreeMdl");
    if (log_dev_enabled()) printf("[IoFreeMdl] Freeing MDL %p\n", Mdl);
    mdl_runtime_free(Mdl);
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
    int CacheType,           // IN: Cache type
    void* RequestedAddress,  // IN: Requested address
    ULONG BugCheckOnFailure, // IN: Bug check on failure
    ULONG Priority           // IN: Priority
) {
    runtime_trace_stub_call("MmMapLockedPagesSpecifyCache");
    (void)AccessMode;
    (void)CacheType;
    (void)RequestedAddress;
    (void)BugCheckOnFailure;
    (void)Priority;
    if (Mdl) {
        void* va = NULL;
        if (mdl_runtime_map_locked_pages(Mdl, &va)) {
            ULONG byte_count = mdl_runtime_get_byte_count(Mdl);
            if (log_dev_enabled())
                printf("[MmMapLockedPagesSpecifyCache] MDL=%p Returning VA=%p ByteCount=%lu\n",
                       Mdl, va, (unsigned long)byte_count);
            return va;
        }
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
    guest_ptr_result_t us_translation = runtime_guest_to_host(
        (uint64_t)(uintptr_t)us, sizeof(*us), GUEST_ACCESS_WRITE);
    if (!us_translation.host_ptr) return;
    PUNICODE_STRING host_us = (PUNICODE_STRING)us_translation.host_ptr;
    if (host_us->Buffer) {
        guest_ptr_result_t buffer_translation = runtime_guest_to_host(
            (uint64_t)(uintptr_t)host_us->Buffer, host_us->MaximumLength,
            GUEST_ACCESS_FREE);
        if (buffer_translation.host_ptr || buffer_translation.exact)
            ExFreePoolWithTag(host_us->Buffer, 0);
        host_us->Buffer = NULL;
    }
    host_us->Length = 0;
    host_us->MaximumLength = 0;
}

#ifndef _WIN32
__attribute__((ms_abi))
NTSTATUS lwk_stub_RtlAnsiStringToUnicodeString(PUNICODE_STRING dest,
                                               const void* src,
                                               uint8_t allocate) {
    if (!dest || !src) return NTSTATUS_VALUE(0xC000000D); /* STATUS_INVALID_PARAMETER */

    ANSI_STRING source;
    guest_ptr_result_t src_struct = runtime_guest_to_host(
        (uint64_t)(uintptr_t)src, sizeof(source), GUEST_ACCESS_READ);
    if (!src_struct.host_ptr || src_struct.available_bytes < sizeof(source))
        return NTSTATUS_VALUE(0xC0000005); /* STATUS_ACCESS_VIOLATION */
    memcpy(&source, src_struct.host_ptr, sizeof(source));

    uint8_t* narrow = NULL;
    size_t narrow_len = source.Length;
    if (narrow_len && source.Buffer) {
        guest_ptr_result_t src_buf = runtime_guest_to_host(
            (uint64_t)(uintptr_t)source.Buffer, narrow_len, GUEST_ACCESS_READ);
        if (!src_buf.host_ptr || src_buf.available_bytes < narrow_len)
            return NTSTATUS_VALUE(0xC0000005); /* STATUS_ACCESS_VIOLATION */
        narrow = (uint8_t*)src_buf.host_ptr;
    } else if (!source.Buffer) {
        narrow_len = 0;
    }

    size_t length = narrow_len * sizeof(uint16_t);
    size_t needed = length + sizeof(uint16_t);
    if (needed > 0xFFFFu) return NTSTATUS_VALUE(0xC00000F0); /* STATUS_INVALID_PARAMETER_2 */

    guest_ptr_result_t dst_struct = runtime_guest_to_host(
        (uint64_t)(uintptr_t)dest, sizeof(UNICODE_STRING), GUEST_ACCESS_WRITE);
    if (!dst_struct.host_ptr || dst_struct.available_bytes < sizeof(UNICODE_STRING))
        return NTSTATUS_VALUE(0xC0000005); /* STATUS_ACCESS_VIOLATION */
    UNICODE_STRING out;
    memcpy(&out, dst_struct.host_ptr, sizeof(out));

    if (allocate) {
        uint16_t* guest_buffer = (uint16_t*)ExAllocatePoolWithTag(
            0, needed, UINT32_C(0x67727453));
        if (!guest_buffer) return NTSTATUS_VALUE(0xC0000017); /* STATUS_NO_MEMORY */
        out.Buffer = (WCHAR*)guest_buffer;
        out.MaximumLength = (USHORT)needed;
    } else if (needed > out.MaximumLength || !out.Buffer) {
        return NTSTATUS_VALUE(0x80000005); /* STATUS_BUFFER_OVERFLOW */
    }

    guest_ptr_result_t dst_buf = runtime_guest_to_host(
        (uint64_t)(uintptr_t)out.Buffer, needed, GUEST_ACCESS_WRITE);
    if (!dst_buf.host_ptr || dst_buf.available_bytes < needed)
        return NTSTATUS_VALUE(0xC0000005); /* STATUS_ACCESS_VIOLATION */
    uint16_t* wide = (uint16_t*)dst_buf.host_ptr;
    for (size_t i = 0; i < narrow_len; ++i)
        wide[i] = (uint16_t)narrow[i];
    wide[narrow_len] = 0;

    out.Length = (USHORT)length;
    memcpy(dst_struct.host_ptr, &out, sizeof(out));
    return STATUS_SUCCESS;
}
#endif

// -- Patch 2: stubs for unresolved imports --

__attribute__((ms_abi))
int lwk_stub_C_specific_handler(void* ExceptionRecord, void* EstablisherFrame,
                                void* ContextRecord, void* DispatcherContext) {
    runtime_trace_stub_call("__C_specific_handler");
    fprintf(stderr, "[C_SPECIFIC_ENTER] er=%p est=%p ctx=%p dc=%p\n",
            ExceptionRecord, EstablisherFrame, ContextRecord, DispatcherContext);
    if (!ExceptionRecord || !DispatcherContext) return 1;
    LWK_WIN64_DISPATCHER_CONTEXT dc;
    LWK_WIN64_EXCEPTION_RECORD er;
    if (lwk_guest_read((uint64_t)(uintptr_t)DispatcherContext, &dc, sizeof(dc)) != STATUS_SUCCESS ||
        lwk_guest_read((uint64_t)(uintptr_t)ExceptionRecord, &er, sizeof(er)) != STATUS_SUCCESS) {
        fprintf(stderr, "[C_SPECIFIC_DBG] read failed\n");
        return 1;
    }
    if (!dc.handler_data) { fprintf(stderr, "[C_SPECIFIC_DBG] no handler_data dc=0x%llx\n", (unsigned long long)dc.control_pc); return 1; }
    uint32_t count = 0;
    if (!lwk_guest_read_u32(dc.handler_data, &count) || count > 65536) {
        fprintf(stderr, "[C_SPECIFIC_DBG] count read failed hd=0x%llx\n", (unsigned long long)dc.handler_data);
        return 1;
    }
    fprintf(stderr, "[C_SPECIFIC_DBG] control=0x%llx image=0x%llx hd=0x%llx count=%u flags=0x%x\n",
            (unsigned long long)dc.control_pc, (unsigned long long)dc.image_base,
            (unsigned long long)dc.handler_data, count, er.exception_flags);
    uint64_t control_rva = dc.control_pc >= dc.image_base ?
        dc.control_pc - dc.image_base : 0;
    uint32_t flags = er.exception_flags;
    if (flags & 0x66u) {
        /* Unwinding passes are routed by RtlUnwindEx; nothing to dispatch on
         * this first-chance path.  Returning ContinueSearch matches the
         * language-handler contract without inventing finally execution. */
        return 1;
    }
    for (uint32_t i = dc.scope_index; i < count; ++i) {
        uint32_t rec[4];
        uint64_t rec_addr = dc.handler_data + 4 + (uint64_t)i * 16;
        if (lwk_guest_read(rec_addr, rec, sizeof(rec)) != STATUS_SUCCESS) break;
        if (control_rva < rec[0] || control_rva >= rec[1]) continue;
        if (rec[3] == 0) continue; /* __finally scope: runs only on unwind */
        int verdict = 1; /* EXCEPTION_EXECUTE_HANDLER */
        if (rec[2] != 1) {
            struct { void* ExceptionRecord; void* ContextRecord; } ep = {
                ExceptionRecord, ContextRecord
            };
            LWK_GUEST_CALL filter = {
                dc.image_base + rec[2],
                (uint64_t)(uintptr_t)&ep,
                (uint64_t)(uintptr_t)EstablisherFrame,
                0, 0, 0, 0, 0
            };
            if (lwk_guest_call_msabi(&filter) != 0) return 1;
            verdict = (int32_t)(uint32_t)filter.result_rax;
        }
        if (verdict < 0) return 0; /* EXCEPTION_CONTINUE_EXECUTION */
        if (verdict == 0) continue; /* EXCEPTION_CONTINUE_SEARCH */
        uint64_t target_ip = dc.image_base + rec[3];
        uint64_t target_field =
            (uint64_t)(uintptr_t)DispatcherContext +
            offsetof(LWK_WIN64_DISPATCHER_CONTEXT, target_ip);
        if (!guest_ptr_write(target_field, &target_ip, sizeof(target_ip)))
            return 1;
        fprintf(stderr,
                "[C_SPECIFIC_HANDLER] scope=%u control_rva=0x%llx -> target=0x%016" PRIx64
                " establisher=0x%016" PRIx64 " filter=0x%x\n",
                i, (unsigned long long)control_rva, target_ip,
                (uint64_t)(uintptr_t)EstablisherFrame, rec[2]);
        return 2;
    }
    return 1;
}

#ifndef _WIN32
__attribute__((ms_abi))
int __C_specific_handler(void* ExceptionRecord, void* EstablisherFrame,
                          void* ContextRecord, void* DispatcherContext) {
    return lwk_stub_C_specific_handler(ExceptionRecord, EstablisherFrame,
                                       ContextRecord, DispatcherContext);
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
            runtime_pointer_translation_fault(out, sizeof(base), GUEST_ACCESS_WRITE,
                                              mapped.fail_reason ? 1 : 0);
            fprintf(stderr, "[RTLPC_STUB_FAULT] invalid guest BaseOfImage=0x%016" PRIXPTR
                            " reason=%s\n", out,
                    mapped.fail_reason ? mapped.fail_reason : "bounds");
            return NULL;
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
    if (!Mutex) return;
    guest_ptr_result_t tr = runtime_guest_to_host(
        (uint64_t)(uintptr_t)Mutex, 0x30, GUEST_ACCESS_WRITE);
    if (!tr.host_ptr || tr.available_bytes < 0x30) return;
    uint8_t* body = (uint8_t*)tr.host_ptr;
    memset(body, 0, 0x30);
    uint32_t count = 1;
    uint16_t header_size = 1;
    uint8_t header_type = 6;
    uint64_t self = (uint64_t)(uintptr_t)Mutex + 0x20;
    memcpy(body + 0x00, &count, sizeof(count));
    memcpy(body + 0x18, &header_size, sizeof(header_size));
    body[0x1a] = header_type;
    memcpy(body + 0x20, &self, sizeof(self));
    memcpy(body + 0x28, &self, sizeof(self));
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
    if (!RunRef) return;
    /* Shared ntoskrnl implementation at the collapsed RVA:
     *   mov qword ptr [rcx], 0; ret */
    guest_ptr_result_t tr = runtime_guest_to_host(
        (uint64_t)(uintptr_t)RunRef, sizeof(uint64_t), GUEST_ACCESS_WRITE);
    if (!tr.host_ptr || tr.available_bytes < sizeof(uint64_t)) return;
    uint64_t zero = 0;
    memcpy(tr.host_ptr, &zero, sizeof(zero));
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
    runtime_trace_stub_call("MmUnmapLockedPages");
    (void)BaseAddress;
    mdl_runtime_unmap_locked_pages(Mdl);
    if (log_dev_enabled())
        printf("[MmUnmapLockedPages] BaseAddress=%p MDL=%p\n", BaseAddress, Mdl);
}

__attribute__((ms_abi))
uint64_t MmAllocatePagesForMdl(int64_t LowAddress, int64_t HighAddress,
                                int64_t SkipBytes, uint64_t TotalBytes) {
    runtime_trace_stub_call("MmAllocatePagesForMdl");
    (void)LowAddress; (void)HighAddress; (void)SkipBytes;
    void* mdl = mdl_runtime_alloc_pages(TotalBytes);
    if (log_dev_enabled())
        printf("[MmAllocatePagesForMdl] TotalBytes=%llu MDL=%p\n",
               (unsigned long long)TotalBytes, mdl);
    return (uint64_t)(uintptr_t)mdl;
}

__attribute__((ms_abi))
void MmFreePagesFromMdl(void* MemoryDescriptorList) {
    runtime_trace_stub_call("MmFreePagesFromMdl");
    if (log_dev_enabled())
        printf("[MmFreePagesFromMdl] MDL=%p owned=%d\n", MemoryDescriptorList,
               mdl_runtime_owns_pages(MemoryDescriptorList));
    mdl_runtime_free_pages(MemoryDescriptorList);
}

__attribute__((ms_abi))
void MmBuildMdlForNonPagedPool(void* MemoryDescriptorList) {
    if (!MemoryDescriptorList) return;
    /* Nonpaged pool pages are already resident; building the MDL locks them
     * and fills the PFN array from the modeled page tables. */
    mdl_runtime_set_pages_locked(MemoryDescriptorList);
    mdl_runtime_build_pfns(MemoryDescriptorList);
    RUNTIME_MDL_VIEW* mdl = (RUNTIME_MDL_VIEW*)MemoryDescriptorList;
    if (log_dev_enabled())
        printf("[MmBuildMdlForNonPagedPool] MDL=%p VA=%p Length=%lu\n",
               MemoryDescriptorList, mdl->StartVa,
               (unsigned long)mdl->ByteCount);
}

__attribute__((ms_abi))
void lwk_stub_ProbeForWrite(
    const void* Address,
    unsigned long long Length,
    unsigned long Alignment
) {
    if (log_dev_enabled())
        printf("[ProbeForWrite] Probing address %p (length: %llu, alignment: %lu)\n",
               Address, (unsigned long long)Length, Alignment);
    lwk_probe_result_t result = runtime_probe_guest_write(
        (uint64_t)(uintptr_t)Address, Length, Alignment,
        (int)runtime_get_previous_mode());
    if (result != LWK_PROBE_OK) {
        runtime_probe_fault((uint64_t)(uintptr_t)Address, Length,
                            Alignment, (uint64_t)result);
    }
}

__attribute__((ms_abi))
uint8_t ExAcquireRundownProtection(void* RunRef) {
    runtime_trace_stub_call("ExAcquireRundownProtection");
    (void)RunRef;
    return 1;
}

__attribute__((ms_abi))
void ExReleaseRundownProtection(void* RunRef) {
    (void)RunRef;
}

__attribute__((ms_abi))
void* ExAllocateCacheAwareRundownProtection(unsigned short Flags) {
    runtime_trace_stub_call("ExAllocateCacheAwareRundownProtection");
    (void)Flags;
    return ExAllocatePoolWithTag(0, 0x100, UINT32_C(0x444E5552));
}

__attribute__((ms_abi))
void ExFreeCacheAwareRundownProtection(void* RunRef) {
    if (!RunRef) return;
    ExFreePoolWithTag(RunRef, UINT32_C(0x444E5552));
}

__attribute__((ms_abi))
uint8_t ExAcquireRundownProtectionCacheAwareEx(void* RunRef, unsigned long Flags) {
    runtime_trace_stub_call("ExAcquireRundownProtectionCacheAwareEx");
    (void)RunRef;
    (void)Flags;
    return 1;
}

__attribute__((ms_abi))
void ExReleaseRundownProtectionCacheAwareEx(void* RunRef, unsigned long Flags) {
    (void)RunRef;
    (void)Flags;
}

__attribute__((ms_abi))
void ExWaitForRundownProtectionReleaseCacheAware(void* RunRef) {
    (void)RunRef;
}

__attribute__((ms_abi))
int DbgPrintEx(unsigned long ComponentId, unsigned long Level, const char* fmt, ...) {
    (void)ComponentId;
    (void)Level;
    return DbgPrint(fmt);
}

__attribute__((ms_abi))
long KeSetActualBasePriorityThread(void* Thread, long Priority) {
    runtime_trace_stub_call("KeSetActualBasePriorityThread");
    (void)Thread;
    (void)Priority;
    return 8;
}

__attribute__((ms_abi))
long KeSetBasePriorityThread(void* Thread, long Increment) {
    runtime_trace_stub_call("KeSetBasePriorityThread");
    uint64_t thread_va = (uint64_t)(uintptr_t)Thread;
    if (!thread_va) return 0;
    uint64_t process_va = 0;
    int8_t old_base = 8;
    int8_t saturation = 0;
    int8_t process_base = 8;
    guest_ptr_result_t tr = runtime_guest_to_host(
        thread_va + 0x220u, sizeof(process_va), GUEST_ACCESS_READ);
    if (tr.host_ptr && tr.available_bytes >= sizeof(process_va))
        memcpy(&process_va, tr.host_ptr, sizeof(process_va));
    tr = runtime_guest_to_host(thread_va + 0x233u, sizeof(old_base),
                               GUEST_ACCESS_READ);
    if (tr.host_ptr && tr.available_bytes >= sizeof(old_base))
        memcpy(&old_base, tr.host_ptr, sizeof(old_base));
    tr = runtime_guest_to_host(thread_va + 0x285u, sizeof(saturation),
                               GUEST_ACCESS_READ);
    if (tr.host_ptr && tr.available_bytes >= sizeof(saturation))
        memcpy(&saturation, tr.host_ptr, sizeof(saturation));
    if (process_va) {
        tr = runtime_guest_to_host(process_va + 0x90u, sizeof(process_base),
                                   GUEST_ACCESS_READ);
        if (tr.host_ptr && tr.available_bytes >= sizeof(process_base))
            memcpy(&process_base, tr.host_ptr, sizeof(process_base));
    }
    /* nt!KeSetBasePriorityThread (build 28000.3779, RVA 0x3ED5E0):
     * Thread->ApcState.Process at +0x220, Thread->BasePriority at +0x233,
     * Thread->Saturation at +0x285, Process->BasePriority at +0x90. */
    long old_increment = (long)old_base - (long)process_base;
    if (saturation != 0) old_increment = 16L * (long)saturation;
    int8_t new_saturation = 0;
    long new_base;
    if (Increment >= 16) {
        new_saturation = 1;
        new_base = (process_base >= 16) ? 31 : 15;
    } else if (Increment <= -16) {
        new_saturation = -1;
        new_base = (process_base >= 16) ? 16 : 1;
    } else {
        new_base = (long)process_base + Increment;
        if (process_base >= 16) {
            if (new_base < 16) new_base = 16;
            if (new_base > 31) new_base = 31;
        } else {
            if (new_base < 1) new_base = 1;
            if (new_base > 15) new_base = 15;
        }
    }
    int8_t new_base8 = (int8_t)new_base;
    tr = runtime_guest_to_host(thread_va + 0x233u, sizeof(new_base8),
                               GUEST_ACCESS_WRITE);
    if (tr.host_ptr && tr.available_bytes >= sizeof(new_base8))
        memcpy(tr.host_ptr, &new_base8, sizeof(new_base8));
    tr = runtime_guest_to_host(thread_va + 0x285u, sizeof(new_saturation),
                               GUEST_ACCESS_WRITE);
    if (tr.host_ptr && tr.available_bytes >= sizeof(new_saturation))
        memcpy(tr.host_ptr, &new_saturation, sizeof(new_saturation));
    const char* diag = getenv("LWK_CALLBACK_DIAG");
    if (diag && *diag && strcmp(diag, "0") != 0)
        fprintf(stderr,
                "[KE_SET_BASE_PRIORITY] thread=0x%016" PRIX64
                " increment=%ld proc=0x%016" PRIX64
                " proc_base=%d old_base=%d old_sat=%d new_base=%ld"
                " new_sat=%d old_inc=%ld\n",
                thread_va, Increment, process_va, (int)process_base,
                (int)old_base, (int)saturation, new_base,
                (int)new_saturation, old_increment);
    return old_increment;
}

__attribute__((ms_abi))
unsigned long KeQueryActiveProcessorCountEx(unsigned short GroupNumber) {
    runtime_trace_stub_call("KeQueryActiveProcessorCountEx");
    unsigned long result = (GroupNumber == 0xffffu || GroupNumber == 0)
        ? (unsigned long)KeNumberProcessors : 0;
    if (getenv("LWK_DIAG_RT"))
        fprintf(stderr, "[DIAG_RT] KeQueryActiveProcessorCountEx group=0x%x -> %lu"
                        " KeNumberProcessors=%u LwkCurrentProcessorNumber=%u\n",
                (unsigned)GroupNumber, result, (unsigned)KeNumberProcessors,
                (unsigned)LwkCurrentProcessorNumber);
    return result;
}

__attribute__((ms_abi))
unsigned long KeGetCurrentProcessorNumberEx(void* ProcessorNumber) {
    uint32_t current = LwkCurrentProcessorNumber;
    if (current >= KeNumberProcessors && KeNumberProcessors)
        current = 0;
    if (ProcessorNumber) {
        guest_ptr_result_t tr = runtime_guest_to_host(
            (uint64_t)(uintptr_t)ProcessorNumber, 4, GUEST_ACCESS_WRITE);
        if (tr.host_ptr && tr.available_bytes >= 4) {
            uint8_t number[4] = { 0, 0, (uint8_t)current, 0 }; /* Group(16), Number, Reserved */
            memcpy(tr.host_ptr, number, sizeof(number));
        }
    }
    return (unsigned long)current;
}

__attribute__((ms_abi))
void* MmGetSystemRoutineAddress(UNICODE_STRING* SystemRoutineName) {
    runtime_trace_stub_call("MmGetSystemRoutineAddress");
    if (!SystemRoutineName) return NULL;
    guest_ptr_result_t tr = runtime_guest_to_host(
        (uint64_t)(uintptr_t)SystemRoutineName, sizeof(UNICODE_STRING),
        GUEST_ACCESS_READ);
    if (!tr.host_ptr || tr.available_bytes < sizeof(UNICODE_STRING)) return NULL;
    UNICODE_STRING name;
    memcpy(&name, tr.host_ptr, sizeof(name));
    if (!name.Buffer || !name.Length) return NULL;
    size_t chars = name.Length / sizeof(uint16_t);
    if (chars >= 256) chars = 255;
    guest_ptr_result_t ntr = runtime_guest_to_host(
        (uint64_t)(uintptr_t)name.Buffer, chars * sizeof(uint16_t),
        GUEST_ACCESS_READ);
    if (!ntr.host_ptr || ntr.available_bytes < chars * sizeof(uint16_t)) return NULL;
    const uint16_t* wide = (const uint16_t*)ntr.host_ptr;
    char ascii[256];
    for (size_t i = 0; i < chars; ++i) {
        uint16_t c = wide[i];
        if (c >= 0x80) return NULL;
        ascii[i] = (char)c;
    }
    ascii[chars] = '\0';
    uint64_t va = 0;
    if (lwk_guest_module_find_export("ntoskrnl.exe", ascii, &va) == 0 && va) {
        if (getenv("LWK_DIAG_RT"))
            fprintf(stderr, "[DIAG_RT] MmGetSystemRoutineAddress name=%s -> 0x%016"
                            PRIx64 "\n", ascii, va);
        return (void*)(uintptr_t)va;
    }
    if (getenv("LWK_DIAG_RT"))
        fprintf(stderr, "[DIAG_RT] MmGetSystemRoutineAddress name=%s -> NULL\n",
                ascii);
    return NULL;
}

__attribute__((ms_abi))
void lwk_stub_KdCopyDataBlock(void* Buffer) {
    runtime_trace_stub_call("KdCopyDataBlock");
    if (getenv("LWK_DIAG_RT"))
        fprintf(stderr, "[DIAG_RT] KdCopyDataBlock buffer=%p\n", Buffer);
    if (!Buffer) return;
    LWK_MODULE module;
    if (lwk_guest_module_find("ntoskrnl.exe", &module) != 0) return;
    /* ntoskrnl 28000's KdCopyDataBlock copies 0x3A8 bytes from the
     * KdDebuggerDataBlock body (7*0x80 + 0x28).  The driver sizes its
     * buffer from KDBG->Size, which is 0x3A8 on 28000.  Keep a fallback
     * for callers that only registered the historical 0x3A0 core. */
    const size_t core_len = 0x3a0;
    const size_t tail_len = 8;
    const size_t copy_len = core_len + tail_len;
    uint64_t src_guest = module.guest_base + UINT64_C(0xE01070);
    uint64_t dst_guest = (uint64_t)(uintptr_t)Buffer;
    guest_ptr_result_t src = runtime_guest_to_host(
        src_guest, copy_len, GUEST_ACCESS_READ);
    if (!src.host_ptr || src.available_bytes < core_len)
        return;
    guest_ptr_result_t dst = runtime_guest_to_host(
        dst_guest, copy_len, GUEST_ACCESS_WRITE);
    if (dst.host_ptr && dst.available_bytes >= copy_len &&
        src.available_bytes >= copy_len) {
        memcpy(dst.host_ptr, src.host_ptr, copy_len);
        return;
    }
    dst = runtime_guest_to_host(dst_guest, core_len, GUEST_ACCESS_WRITE);
    if (!dst.host_ptr || dst.available_bytes < core_len)
        return;
    memcpy(dst.host_ptr, src.host_ptr, core_len);
    if (src.available_bytes >= copy_len) {
        guest_ptr_result_t tail_dst = runtime_guest_to_host(
            dst_guest + core_len, tail_len, GUEST_ACCESS_WRITE);
        if (tail_dst.host_ptr && tail_dst.available_bytes >= tail_len)
            memcpy(tail_dst.host_ptr, (const uint8_t*)src.host_ptr + core_len,
                   tail_len);
    }
}

static int lwk_stub_read_guest_u32(uint64_t va, uint32_t* out) {
    if (!out) return -1;
    guest_ptr_result_t tr = runtime_guest_to_host(
        va, sizeof(uint32_t), GUEST_ACCESS_READ);
    if (!tr.host_ptr || tr.available_bytes < sizeof(uint32_t)) return -1;
    memcpy(out, tr.host_ptr, sizeof(*out));
    return 0;
}

static int lwk_stub_read_guest_u64(uint64_t va, uint64_t* out) {
    if (!out) return -1;
    guest_ptr_result_t tr = runtime_guest_to_host(
        va, sizeof(uint64_t), GUEST_ACCESS_READ);
    if (!tr.host_ptr || tr.available_bytes < sizeof(uint64_t)) return -1;
    memcpy(out, tr.host_ptr, sizeof(*out));
    return 0;
}

static uint32_t lwk_stub_read_kuser_u32(uint32_t offset, uint32_t fallback) {
    uint32_t value = fallback;
    if (lwk_stub_read_guest_u32(
            (uint64_t)KUSER_SHARED_DATA_ADDRESS + offset, &value) != 0)
        return fallback;
    return value;
}

__attribute__((ms_abi))
int KeInitializeCrashDumpHeader(unsigned long DumpType, unsigned long Flags,
                                void* Buffer, unsigned long BufferSize,
                                unsigned long* BufferNeeded) {
    runtime_trace_stub_call("KeInitializeCrashDumpHeader");
    const unsigned long dump_header_size = 0x2000u;
    if (BufferNeeded) {
        guest_ptr_result_t needed = runtime_guest_to_host(
            (uint64_t)(uintptr_t)BufferNeeded, sizeof(*BufferNeeded),
            GUEST_ACCESS_WRITE);
        if (needed.host_ptr && needed.available_bytes >= sizeof(*BufferNeeded))
            memcpy(needed.host_ptr, &dump_header_size, sizeof(dump_header_size));
    }
    /* Match ntoskrnl 28000 KeInitializeCrashDumpHeader validation codes. */
    if (DumpType != 1) return (int)0xC00000EFu;
    if (Flags != 0) return (int)0xC00000F0u;
    if (BufferSize < dump_header_size) return (int)0xC00000F2u;
    if (!Buffer) return STATUS_ACCESS_VIOLATION;
    LWK_MODULE module;
    if (lwk_guest_module_find("ntoskrnl.exe", &module) != 0)
        return STATUS_UNSUCCESSFUL;
    guest_ptr_result_t hdr = runtime_guest_to_host(
        (uint64_t)(uintptr_t)Buffer, dump_header_size, GUEST_ACCESS_WRITE);
    if (!hdr.host_ptr || hdr.available_bytes < dump_header_size)
        return STATUS_ACCESS_VIOLATION;
    uint8_t* h = (uint8_t*)hdr.host_ptr;

    /* The real helper pre-fills the whole 0x2000 header with the repeating
     * "PAGEPAGE" qword (aligned to the buffer pointer's bit 2). */
    const uint64_t page_pattern = UINT64_C(0x4547415045474150);
    if (((uintptr_t)Buffer & 4u) == 0) {
        for (size_t off = 0; off < dump_header_size; off += 8)
            memcpy(h + off, &page_pattern, 8);
    } else {
        uint32_t signature = 0x45474150u;
        memcpy(h, &signature, 4);
        for (size_t off = 4; off < 0x1ffcu; off += 8)
            memcpy(h + off, &page_pattern, 8);
        memcpy(h + 0x1ffc, &signature, 4);
    }

    uint32_t signature = 0x45474150u; /* 'PAGE' */
    uint32_t valid_dump = 0x34365544u; /* 'DU64' */
    uint32_t build = (uint32_t)lwk_profile_build_number();
    uint64_t kdbg = module.guest_base + UINT64_C(0xE01070);
    uint64_t cr3 = lwk_page_table_current_cr3();
    uint64_t pfn_db = UINT64_C(0xFFFFFA8000000000);
    (void)lwk_stub_read_guest_u64(module.guest_base + UINT64_C(0xFC1D88),
                                   &pfn_db);
    uint64_t loaded = 0;
    if (lwk_guest_module_find_export("ntoskrnl.exe", "PsLoadedModuleList",
                                     &loaded) != 0)
        loaded = 0;
    uint64_t active = 0;
    if (lwk_guest_module_find_export("ntoskrnl.exe", "PsActiveProcessHead",
                                     &active) != 0)
        active = module.guest_base + UINT64_C(0xF0B520);
    uint32_t num_procs = (uint32_t)(KeNumberProcessors ? KeNumberProcessors : 1);
    uint32_t machine = 0x8664u;
    memcpy(h + 0x00, &signature, 4);
    memcpy(h + 0x04, &valid_dump, 4);
    /* MajorVersion is the high nibble of NtBuildNumber; MinorVersion is its
     * low word. */
    uint32_t nt_build_raw = 0;
    uint64_t nt_build_va = 0;
    uint32_t major = 0;
    if (lwk_guest_module_find_export("ntoskrnl.exe", "NtBuildNumber",
                                     &nt_build_va) == 0 &&
        lwk_stub_read_guest_u32(nt_build_va, &nt_build_raw) == 0) {
        major = nt_build_raw >> 28;
        build = nt_build_raw & 0xffffu;
    } else {
        major = 0xFu;
    }
    memcpy(h + 0x08, &major, 4);
    memcpy(h + 0x0C, &build, 4);
    memcpy(h + 0x10, &cr3, 8);
    memcpy(h + 0x18, &pfn_db, 8);
    memcpy(h + 0x20, &loaded, 8);
    memcpy(h + 0x28, &active, 8);
    memcpy(h + 0x30, &machine, 4);
    memcpy(h + 0x34, &num_procs, 4);
    /* BugCheckCode/Parameters (arguments 3..7 to the helper) are zero. */
    memset(h + 0x38, 0, 0x24);
    memcpy(h + 0x80, &kdbg, 8);

    /* Physical memory block: with the modeled [nt+0xFC1CA8] null the real
     * helper clears the 0x2bc-byte physical-memory descriptor instead of
     * enumerating runs. */
    memset(h + 0x88, 0, 0x2bc);
    /* Triage/debugger area is zero-initialised by the real helper. */
    memset(h + 0x348, 0, 0xbb8);

    uint32_t dump_type = (uint32_t)DumpType;
    memcpy(h + 0xF98, &dump_type, 4);
    uint32_t bugcheck = 0x80000003u;
    uint32_t value1 = 1u;
    uint32_t value0 = 0u;
    memcpy(h + 0xF00, &bugcheck, 4);
    memcpy(h + 0xF04, &value1, 4);
    memcpy(h + 0xF08, &(uint64_t){0}, 8);
    memcpy(h + 0xF10, &(uint64_t){0}, 8);
    memcpy(h + 0xF18, &value0, 4);
    uint32_t system_low = lwk_stub_read_kuser_u32(0x14, 0);
    uint32_t system_high = lwk_stub_read_kuser_u32(0x18, 0);
    uint32_t interrupt_low = lwk_stub_read_kuser_u32(0x08, 0);
    uint32_t interrupt_high = lwk_stub_read_kuser_u32(0x0C, 0);
    memcpy(h + 0xFA8, &system_low, 4);
    memcpy(h + 0xFAC, &system_high, 4);
    memcpy(h + 0x1030, &interrupt_low, 4);
    memcpy(h + 0x1034, &interrupt_high, 4);
    uint8_t product_type_valid = 0;
    {
        uint32_t valid_word = lwk_stub_read_kuser_u32(0x268, 0);
        product_type_valid = (uint8_t)(valid_word & 0xFFu);
    }
    uint32_t product_type = lwk_stub_read_kuser_u32(0x264, 1);
    if (!product_type_valid) product_type = 1;
    memcpy(h + 0x1040, &product_type, 4);
    uint32_t kuser_2d0 = lwk_stub_read_kuser_u32(0x2D0, 0);
    uint32_t kuser_2c4 = lwk_stub_read_kuser_u32(0x2C4, 0);
    memcpy(h + 0x1044, &kuser_2d0, 4);
    uint8_t crash_flags = 4; /* KeInitializeCrashDumpHeader helper stamps 4. */
    memcpy(h + 0x104E, &crash_flags, 1);
    uint32_t extended_flags = 0;
    uint32_t secure_boot_flag = 0;
    if (lwk_stub_read_guest_u32(
            module.guest_base + UINT64_C(0xFC1B84), &secure_boot_flag) == 0 &&
        (secure_boot_flag & 0xFFu) != 0)
        extended_flags = 0x800u;
    memcpy(h + 0x1050, &extended_flags, 4);
    memcpy(h + 0x1054, &kuser_2c4, 4);
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
uint32_t RtlRandomEx(uint32_t* Seed) {
    if (!Seed) return 0;
    guest_ptr_result_t tr = runtime_guest_to_host(
        (uint64_t)(uintptr_t)Seed, sizeof(uint32_t), GUEST_ACCESS_READ);
    if (!tr.host_ptr || tr.available_bytes < sizeof(uint32_t)) return 0;
    uint32_t seed = 0;
    memcpy(&seed, tr.host_ptr, sizeof(seed));
    const uint32_t multiplier = 0x7FFFFFEDu;
    const uint32_t increment = 0x7FFFFFC3u;
    const uint32_t modulus = 0x7FFFFFFFu;
    uint32_t value = (uint32_t)(((uint64_t)seed * multiplier + increment) % modulus);
    guest_ptr_result_t tw = runtime_guest_to_host(
        (uint64_t)(uintptr_t)Seed, sizeof(uint32_t), GUEST_ACCESS_WRITE);
    if (tw.host_ptr && tw.available_bytes >= sizeof(uint32_t))
        memcpy(tw.host_ptr, &value, sizeof(value));
    return value;
}

__attribute__((ms_abi))
NTSTATUS RtlStringFromGUID(const void* Guid, void* GuidString) {
    runtime_trace_stub_call("RtlStringFromGUID");
    if (!Guid || !GuidString) return NTSTATUS_VALUE(0xC000000D);
    guest_ptr_result_t gr = runtime_guest_to_host(
        (uint64_t)(uintptr_t)Guid, 16, GUEST_ACCESS_READ);
    if (!gr.host_ptr || gr.available_bytes < 16)
        return NTSTATUS_VALUE(0xC0000005);
    const uint8_t* g = (const uint8_t*)gr.host_ptr;
    uint32_t d1 = (uint32_t)g[0] | ((uint32_t)g[1] << 8) |
                  ((uint32_t)g[2] << 16) | ((uint32_t)g[3] << 24);
    uint16_t d2 = (uint16_t)(g[4] | ((uint16_t)g[5] << 8));
    uint16_t d3 = (uint16_t)(g[6] | ((uint16_t)g[7] << 8));
    char ascii[40];
    snprintf(ascii, sizeof(ascii),
             "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
             d1, d2, d3, g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]);
    size_t chars = strlen(ascii);
    size_t bytes = (chars + 1) * sizeof(uint16_t);
    uint16_t* guest_buffer = (uint16_t*)ExAllocatePoolWithTag(
        0, bytes, UINT32_C(0x47545352)); /* 'RSTG' */
    if (!guest_buffer) return NTSTATUS_VALUE(0xC0000017);
    guest_ptr_result_t bw = runtime_guest_to_host(
        (uint64_t)(uintptr_t)guest_buffer, bytes, GUEST_ACCESS_WRITE);
    if (!bw.host_ptr || bw.available_bytes < bytes) {
        ExFreePoolWithTag(guest_buffer, 0);
        return NTSTATUS_VALUE(0xC0000005);
    }
    uint16_t* dst = (uint16_t*)bw.host_ptr;
    for (size_t i = 0; i < chars; ++i) dst[i] = (uint8_t)ascii[i];
    dst[chars] = 0;
    UNICODE_STRING out;
    memset(&out, 0, sizeof(out));
    out.Length = (USHORT)(chars * sizeof(uint16_t));
    out.MaximumLength = (USHORT)bytes;
    out.Buffer = guest_buffer;
    guest_ptr_result_t sw = runtime_guest_to_host(
        (uint64_t)(uintptr_t)GuidString, sizeof(out), GUEST_ACCESS_WRITE);
    if (!sw.host_ptr || sw.available_bytes < sizeof(out)) {
        ExFreePoolWithTag(guest_buffer, 0);
        return NTSTATUS_VALUE(0xC0000005);
    }
    memcpy(sw.host_ptr, &out, sizeof(out));
    return STATUS_SUCCESS;
}


/* Undocumented independent-page allocator used by the target's later init
 * phase.  The pages are page-aligned, writable kernel objects in the modeled
 * high kernel arena; protections are tracked on the address-space region. */
typedef struct {
    uint64_t guest;
    size_t size;
    void* host;
} LWK_INDEP_PAGE_ALLOC;
static LWK_INDEP_PAGE_ALLOC g_indep_allocs[64];
static unsigned g_indep_alloc_count;

static LWK_INDEP_PAGE_ALLOC* indep_find(uint64_t guest) {
    for (unsigned i = 0; i < g_indep_alloc_count; ++i)
        if (g_indep_allocs[i].guest == guest) return &g_indep_allocs[i];
    return NULL;
}

static uint32_t indep_permissions_for_protect(uint32_t protect) {
    protect &= 0xffu;
    switch (protect) {
        case 0x10: return LWK_REGION_PERM_EXEC; /* PAGE_EXECUTE */
        case 0x20: return LWK_REGION_PERM_READ | LWK_REGION_PERM_EXEC;
        case 0x40: return LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE |
                           LWK_REGION_PERM_EXEC;
        case 0x80: return LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE | LWK_REGION_PERM_EXEC;
        case 0x01: return LWK_REGION_PERM_READ;
        case 0x02: return LWK_REGION_PERM_READ | LWK_REGION_PERM_EXEC;
        case 0x04: return LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE;
        default:   return LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE;
    }
}

__attribute__((ms_abi))
void* MmAllocateIndependentPagesEx(size_t NumberOfBytes, uint32_t Node,
                                   uint32_t Flags, uint32_t Reserved) {
    runtime_trace_stub_call("MmAllocateIndependentPagesEx");
    (void)Node; (void)Flags; (void)Reserved;
    if (!NumberOfBytes) return NULL;
    if (NumberOfBytes > SIZE_MAX - 0xFFF) return NULL;
    size_t rounded = (NumberOfBytes + 0xFFF) & ~(size_t)0xFFF;
    LWK_GUEST_OBJECT obj;
    if (lwk_guest_kernel_alloc_paged(rounded, 0xFFF + 1,
                                     "MmAllocateIndependentPagesEx", &obj) != 0)
        return NULL;
    if (g_indep_alloc_count < sizeof(g_indep_allocs)/sizeof(g_indep_allocs[0])) {
        g_indep_allocs[g_indep_alloc_count].guest = obj.guest_va;
        g_indep_allocs[g_indep_alloc_count].size = rounded;
        g_indep_allocs[g_indep_alloc_count].host = obj.host_ptr;
        ++g_indep_alloc_count;
    }
    if (getenv("LWK_MM_INDEP_DIAG"))
        fprintf(stderr, "[MM_INDEP_ALLOC] bytes=0x%zx rounded=0x%zx node=0x%x"
                        " flags=0x%x guest=0x%016" PRIX64 "\n",
                NumberOfBytes, rounded, Node, Flags, obj.guest_va);
    return (void*)(uintptr_t)obj.guest_va;
}

__attribute__((ms_abi))
void* MmAllocateIndependentPages(size_t NumberOfBytes, uint32_t Node) {
    runtime_trace_stub_call("MmAllocateIndependentPages");
    return MmAllocateIndependentPagesEx(NumberOfBytes, Node, 0, 0);
}

__attribute__((ms_abi))
int MmSetPageProtection(void* VirtualAddress, size_t NumberOfBytes,
                        uint32_t NewProtect) {
    runtime_trace_stub_call("MmSetPageProtection");
    uint64_t base = (uint64_t)(uintptr_t)VirtualAddress;
    if (getenv("LWK_MM_INDEP_DIAG"))
        fprintf(stderr, "[MM_INDEP_PROTECT] guest=0x%016" PRIX64
                        " bytes=0x%zx protect=0x%x\n",
                base, NumberOfBytes, NewProtect);
    if (!base || !NumberOfBytes) return 0;
    uint32_t perms = indep_permissions_for_protect(NewProtect);
    if (lwk_address_space_set_permissions(base, perms) != 0)
        return 0;
    return 1;
}

__attribute__((ms_abi))
void MmFreeIndependentPages(void* BaseAddress, size_t NumberOfBytes) {
    runtime_trace_stub_call("MmFreeIndependentPages");
    uint64_t base = (uint64_t)(uintptr_t)BaseAddress;
    LWK_INDEP_PAGE_ALLOC* rec = indep_find(base);
    if (!rec) return;
    if (getenv("LWK_MM_INDEP_DIAG"))
        fprintf(stderr, "[MM_INDEP_FREE] guest=0x%016" PRIX64 " bytes=0x%zx\n",
                base, NumberOfBytes);
    lwk_page_provider_unregister_range(rec->guest, rec->size);
    lwk_address_space_unregister(rec->guest);
    /* host belongs to the guest-object arena on Linux (or calloc on Win32). */
    lwk_guest_kernel_free(rec->host);
    rec->guest = 0;
    rec->size = 0;
    rec->host = NULL;
}

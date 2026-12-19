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

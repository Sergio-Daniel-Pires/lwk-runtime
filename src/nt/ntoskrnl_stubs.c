#include <stdio.h>
#include <stdarg.h>
#include <stdint.h>
#include <wchar.h>
#include <stdlib.h>
#include <string.h>

#include "nt/ntdef.h"
#include "driver/device.h"
#include "driver/irp.h"

// DbgPrint stub
__attribute__((ms_abi))
int DbgPrint(const char* fmt) {
    if (!fmt) return 0;

    if ((fmt[0] == '.' && fmt[1] == '\0') ||
        (fmt[0] == '%' && fmt[1] == 'c' && fmt[2] == '\0')) {
        return 0;
    }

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
void RtlInitUnicodeString(PUNICODE_STRING dst, const wchar_t* src) {
    if (!dst) return;

    if (!src) {
        dst->Length = 0;
        dst->MaximumLength = 0;
        dst->Buffer = NULL;
        return;
    }

    size_t len = wcslen(src) * sizeof(wchar_t);

    dst->Length = (uint16_t)len;
    dst->MaximumLength = (uint16_t)(len + sizeof(wchar_t));
    dst->Buffer = (uint16_t*)src;
}

// IRQL stub
__attribute__((ms_abi))
int KeGetCurrentIrql() {
    return 0;
}

// Priority 1 stubs (must implement)

// IoCreateDevice stub
// Returns STATUS_SUCCESS (0) and creates a real DEVICE_OBJECT
__attribute__((ms_abi))
int IoCreateDevice(
    void* DriverObject,      // IN: Driver object
    unsigned long DeviceExtensionSize, // IN: Size of device extension
    void* DeviceName,        // IN: Optional device name
    unsigned long DeviceType, // IN: Device type
    unsigned long DeviceCharacteristics, // IN: Device characteristics
    int Exclusive,           // IN: Exclusive device
    void** DeviceObject      // OUT: Created device object
) {
    printf("[IoCreateDevice] Creating device object (Type: 0x%lx, Char: 0x%lx)\n",
           DeviceType, DeviceCharacteristics);

    // Create the device object using our device management system
    PDEVICE_OBJECT device = device_create((PDRIVER_OBJECT)DriverObject, DeviceExtensionSize);
    if (!device) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    // Set device type and characteristics
    device->Flags = 0;
    device->Characteristics = DeviceCharacteristics;

    // Attach device to driver
    NTSTATUS status = device_attach_to_driver((PDRIVER_OBJECT)DriverObject, device);
    if (!NT_SUCCESS(status)) {
        device_destroy(device);
        return status;
    }

    // Set output parameter
    if (DeviceObject) {
        *DeviceObject = device;
    }

    printf("[IoCreateDevice] Device created at %p (Extension: %p)\n",
           device, device->DeviceExtension);

    return STATUS_SUCCESS;
}

// IoCreateSymbolicLink stub
// Returns STATUS_SUCCESS (0)
__attribute__((ms_abi))
int IoCreateSymbolicLink(
    void* SymbolicLinkName,  // IN: Symbolic link name
    void* DeviceName         // IN: Device name
) {
    printf("[IoCreateSymbolicLink] Creating modeled symbolic link\n");
    return 0; // STATUS_SUCCESS
}

// IofCompleteRequest stub
// Completes an IRP with current status
__attribute__((ms_abi))
void IofCompleteRequest(
    void* Irp,               // IN: I/O request packet
    unsigned char PriorityBoost // IN: Priority boost
) {
    printf("[IofCompleteRequest] Completing IRP %p (PriorityBoost: %u)\n",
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
    printf("[IoDeleteDevice] Deleting device object %p\n", DeviceObject);

    // Use device management system to properly destroy the device
    if (DeviceObject) {
        device_destroy((PDEVICE_OBJECT)DeviceObject);
    }

    return 0; // STATUS_SUCCESS
}

// IoDeleteSymbolicLink stub
// Returns STATUS_SUCCESS (0)
__attribute__((ms_abi))
int IoDeleteSymbolicLink(void* SymbolicLinkName) {
    printf("[IoDeleteSymbolicLink] Deleting modeled symbolic link\n");
    return 0; // STATUS_SUCCESS
}

// ProbeForRead stub (Priority 3 - safe to stub as no-op)
__attribute__((ms_abi))
void ProbeForRead(
    const void* Address,     // IN: Address to probe
    unsigned long Length,    // IN: Length to probe
    unsigned long Alignment  // IN: Required alignment
) {
    printf("[ProbeForRead] Probing address %p (length: %lu, alignment: %lu)\n", Address, Length, Alignment);
    fflush(stdout);
    // No-op for compatibility layer
}

// __C_specific_handler stub (Priority 3 - safe to stub)
__attribute__((ms_abi))
int __C_specific_handler(
    void* ExceptionRecord,   // IN: Exception record
    void* EstablisherFrame,  // IN: Establisher frame
    void* ContextRecord,     // IN: Context record
    void* DispatcherContext  // IN: Dispatcher context
) {
    printf("[__C_specific_handler] Handling exception\n");
    return 0; // ExceptionContinueExecution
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
    printf("[IoAllocateMdl] Allocating MDL for VA=%p, Length=%lu\n", VirtualAddress, Length);

    // Allocate realistic MDL struct (~56 bytes minimum on x64)
    void* mdl = malloc(256);
    if (!mdl) return NULL;
    memset(mdl, 0, 256);

    // MDL layout (simplified):
    // +0x00: Next (PVOID)
    // +0x08: Size (CSHORT)
    // +0x0A: MdlFlags (CSHORT)
    // +0x10: Process (PVOID)
    // +0x18: MappedSystemVa (PVOID) — set by MmMapLockedPagesSpecifyCache
    // +0x20: StartVa (PVOID)
    // +0x28: ByteCount (ULONG)
    // +0x2C: ByteOffset (ULONG)
    *(void**)((char*)mdl + 0x18) = VirtualAddress;       // Store for MmMapLockedPagesSpecifyCache
    *(void**)((char*)mdl + 0x20) = VirtualAddress;        // StartVa
    *(unsigned long*)((char*)mdl + 0x28) = Length;       // ByteCount

    short* size = (short*)((char*)mdl + 0x08);
    *size = 56;  // MDL size

    return mdl;
}

// IoFreeMdl stub
__attribute__((ms_abi))
void IoFreeMdl(void* Mdl) {
    printf("[IoFreeMdl] Freeing MDL %p\n", Mdl);
    if (Mdl) free(Mdl);
}

// MmProbeAndLockPages stub
__attribute__((ms_abi))
int MmProbeAndLockPages(
    void* Mdl,               // IN: MDL
    int AccessMode,          // IN: Access mode
    int Operation            // IN: Operation
) {
    printf("[MmProbeAndLockPages] MDL=%p, Mode=%d, Op=%d\n", Mdl, AccessMode, Operation);
    // Set MDL_PAGES_LOCKED flag at +0x0A
    if (Mdl) {
        short* flags = (short*)((char*)Mdl + 0x0A);
        *flags |= 0x01;  // MDL_PAGES_LOCKED
    }
    return 0;  // STATUS_SUCCESS
}

// MmUnlockPages stub
__attribute__((ms_abi))
void MmUnlockPages(void* Mdl) {
    printf("[MmUnlockPages] Unlocking MDL %p\n", Mdl);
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
    printf("[MmMapLockedPagesSpecifyCache] MDL=%p\n", Mdl);

    // Return the VirtualAddress stored in the MDL at +0x18
    if (Mdl) {
        void* va = *(void**)((char*)Mdl + 0x18);
        *(void**)((char*)Mdl + 0x18) = va;  // Set MappedSystemVa
        printf("[MmMapLockedPagesSpecifyCache] Returning VA=%p\n", va);
        return va;
    }
    return NULL;
}

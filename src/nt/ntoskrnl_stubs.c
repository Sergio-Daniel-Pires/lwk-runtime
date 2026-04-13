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
int DbgPrint(const char* fmt, ...) {
    va_list args;
    va_start(args, fmt);

    printf("[DbgPrint] ");
    vprintf(fmt, args);
    printf("\n");

    va_end(args);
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
    
    // If we have a real IRP, mark it as completed
    // Note: In real Windows, this would do more complex completion processing
    // For our simple implementation, we just acknowledge the completion
    
    // The actual completion status should have been set by the driver
    // before calling IofCompleteRequest
}

// IoDeleteDevice stub
// Returns STATUS_SUCCESS (0)
__attribute__((ms_abi))
int IoDeleteDevice(void* DeviceObject) {
    printf("[IoDeleteDevice] Deleting modeled device object\n");
    
    // Free the modeled device object if it was allocated by IoCreateDevice
    if (DeviceObject) {
        free(DeviceObject);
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
    printf("[IoAllocateMdl] Allocating runtime MDL\n");
    
    // Allocate runtime MDL structure
    void* runtime_mdl = malloc(128); // Simple runtime allocation
    if (!runtime_mdl) {
        return NULL;
    }
    
    memset(runtime_mdl, 0, 128);
    return runtime_mdl;
}

// IoFreeMdl stub
__attribute__((ms_abi))
void IoFreeMdl(void* Mdl) {
    printf("[IoFreeMdl] Freeing runtime MDL\n");
    
    if (Mdl) {
        free(Mdl);
    }
}

// MmProbeAndLockPages stub
__attribute__((ms_abi))
int MmProbeAndLockPages(
    void* Mdl,               // IN: MDL
    int AccessMode,          // IN: Access mode
    int Operation            // IN: Operation
) {
    printf("[MmProbeAndLockPages] Probing and locking pages\n");
    return 0; // STATUS_SUCCESS
}

// MmUnlockPages stub
__attribute__((ms_abi))
void MmUnlockPages(void* Mdl) {
    printf("[MmUnlockPages] Unlocking pages\n");
    // No-op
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
    printf("[MmMapLockedPagesSpecifyCache] Mapping locked pages\n");
    
    // Return a modeled mapped address
    static char runtime_buffer[4096];
    return runtime_buffer;
}

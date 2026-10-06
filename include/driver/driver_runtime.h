#ifndef DRIVER_RUNTIME_H
#define DRIVER_RUNTIME_H

#include "nt/ntdef.h"
#include "pe/pe_loader.h"
#include "driver/driver_entry_env.h"
#include "nt/kernel_profile.h"
#include "nt/kernel_execution_context.h"
#include "nt/kernel_runtime.h"
#include "runtime/guest_resources.h"
#include "runtime/native_stack.h"
#include "runtime/host_stacks.h"
#include "runtime/native_frames.h"

typedef struct _DRIVER_RUNTIME {
    PE_IMAGE Image;
    DRIVER_OBJECT DriverObject;
    LWK_GUEST_OBJECT DriverObjectObject;
    LWK_DRIVER_ENTRY_OBJECTS DriverEntryObjects;
    LWK_GUEST_UNICODE_STRING RegistryPathObject;
    PDRIVER_OBJECT DriverObjectHost;
    uint64_t DriverObjectGuest;
    uint64_t RegistryPathGuest;
    uint64_t DeviceObjectGuest;
    LWK_DRIVER_ENTRY_CPU_CONTEXT EntryCpuContext;
    LWK_DRIVER_ENTRY_STACK_CONTEXT EntryStackContext;
    LWK_KERNEL_PROFILE KernelProfile;
    LWK_KERNEL_EXECUTION_CONTEXT KernelExecutionContext;
    PDEVICE_OBJECT DeviceObject;
    int Loaded;
    LWK_GUEST_STACK NativeGuestStack;
    LWK_GUEST_RETURN_GATE NativeReturnGate;
    LWK_NATIVE_CONTEXT NativeContext;
    LWK_NATIVE_FRAME_STACK NativeFrames;
    int NativeEntryActive;
    LWK_HOST_SIGNAL_STACK NativeSignalStack;
} DRIVER_RUNTIME;

NTSTATUS driver_runtime_load(DRIVER_RUNTIME* Runtime, const char* DriverPath);
NTSTATUS driver_runtime_load_with_kernel(DRIVER_RUNTIME* Runtime,
                                          const char* DriverPath,
                                          const LWK_KERNEL_RUNTIME* Kernel);

NTSTATUS driver_runtime_device_io_control(
    DRIVER_RUNTIME* Runtime,
    ULONG IoControlCode,
    void* InputBuffer,
    ULONG InputBufferLength,
    void* OutputBuffer,
    ULONG OutputBufferLength,
    ULONG* BytesReturned
);

void driver_runtime_unload(DRIVER_RUNTIME* Runtime);

void driver_runtime_print_info(DRIVER_RUNTIME* Runtime);

#endif

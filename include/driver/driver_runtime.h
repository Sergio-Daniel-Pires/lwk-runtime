#ifndef DRIVER_RUNTIME_H
#define DRIVER_RUNTIME_H

#include "nt/ntdef.h"
#include "pe/pe_loader.h"

typedef struct _DRIVER_RUNTIME {
    PE_IMAGE Image;
    DRIVER_OBJECT DriverObject;
    PDEVICE_OBJECT DeviceObject;
    int Loaded;
} DRIVER_RUNTIME;

NTSTATUS driver_runtime_load(DRIVER_RUNTIME* Runtime, const char* DriverPath);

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

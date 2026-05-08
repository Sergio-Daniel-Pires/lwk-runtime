#include "nt/ntdef.h"
#include "driver/log.h"
#include <stdlib.h>
#include <string.h>

// ============================================
// IRP Management Implementation
// ============================================

typedef struct _IOCTL_INFO {
    ULONG IoControlCode;
    void* InputBuffer;
    ULONG InputBufferLength;
    void* OutputBuffer;
    ULONG OutputBufferLength;
} IOCTL_INFO;

PIRP irp_create(void) {
    LOG_DEBUG("Creating new IRP");

    size_t total_size = sizeof(IRP) + sizeof(IO_STACK_LOCATION);
    PIRP irp = (PIRP)malloc(total_size);
    if (!irp) {
        LOG_ERROR("Failed to allocate memory for IRP");
        return NULL;
    }

    memset(irp, 0, total_size);

    irp->Type = 6;
    irp->Size = (unsigned short)sizeof(IRP);
    irp->IoStatus.Status = STATUS_SUCCESS;
    irp->IoStatus.Information = 0;
    irp->StackCount = 1;
    irp->CurrentLocation = 0;
    irp->Cancel = 0;
    irp->CancelIrql = 0;

    PIO_STACK_LOCATION stack = (PIO_STACK_LOCATION)((char*)irp + sizeof(IRP));
    irp->Tail.Overlay.CurrentStackLocation = stack;

    LOG_DEBUG("IRP created at %p (stack location at %p)", irp, stack);
    return irp;
}

PIRP irp_create_device_control(ULONG IoControlCode,
                               void* InputBuffer,
                               ULONG InputBufferLength,
                               void* OutputBuffer,
                               ULONG OutputBufferLength) {
    LOG_DEBUG("Creating device control IRP (IOCTL: 0x%08X)", IoControlCode);

    PIRP irp = irp_create();
    if (!irp) {
        return NULL;
    }

    IOCTL_INFO* ioctl_info = (IOCTL_INFO*)malloc(sizeof(IOCTL_INFO));
    if (!ioctl_info) {
        free(irp);
        LOG_ERROR("Failed to allocate IOCTL info");
        return NULL;
    }

    ioctl_info->IoControlCode = IoControlCode;
    ioctl_info->InputBuffer = InputBuffer;
    ioctl_info->InputBufferLength = InputBufferLength;
    ioctl_info->OutputBuffer = OutputBuffer;
    ioctl_info->OutputBufferLength = OutputBufferLength;

    irp->UserBuffer = ioctl_info;

    // Allocate a minimal runtime MDL for METHOD_IN_DIRECT
    // Real MDL is ~56 bytes on x64; alloc 512 for safety
    void* runtime_mdl = malloc(512);
    if (runtime_mdl) {
        memset(runtime_mdl, 0, 512);
        // MDL->StartVa at +0x18 (approximate, works for field access up to 512 bytes)
        ((void**)runtime_mdl)[3] = OutputBuffer;  // offset +0x18 = StartVa / MappedSystemVa area
        ((unsigned long*)runtime_mdl)[10] = OutputBufferLength;  // offset +0x28 = ByteCount area
    }
    irp->MdlAddress = runtime_mdl;

    PIO_STACK_LOCATION stack = irp->Tail.Overlay.CurrentStackLocation;
    stack->MajorFunction = IRP_MJ_DEVICE_CONTROL;
    stack->MinorFunction = 0;
    stack->Flags = 0;
    stack->Control = 0;
    stack->OutputBufferLength = OutputBufferLength;
    stack->InputBufferLength = InputBufferLength;
    stack->IoControlCode = IoControlCode;
    stack->Type3InputBuffer = InputBuffer;

    irp->AssociatedIrp.SystemBuffer = InputBuffer;

    LOG_DEBUG("Device control IRP created at %p (IOCTL info at %p)", irp, ioctl_info);
    return irp;
}

NTSTATUS irp_get_device_control_info(PIRP Irp,
                                     ULONG* IoControlCode,
                                     void** InputBuffer,
                                     ULONG* InputBufferLength,
                                     void** OutputBuffer,
                                     ULONG* OutputBufferLength) {
    if (!Irp || !Irp->UserBuffer) {
        LOG_ERROR("Invalid IRP or no IOCTL info");
        return STATUS_INVALID_PARAMETER;
    }

    IOCTL_INFO* ioctl_info = (IOCTL_INFO*)Irp->UserBuffer;

    if (IoControlCode) *IoControlCode = ioctl_info->IoControlCode;
    if (InputBuffer) *InputBuffer = ioctl_info->InputBuffer;
    if (InputBufferLength) *InputBufferLength = ioctl_info->InputBufferLength;
    if (OutputBuffer) *OutputBuffer = ioctl_info->OutputBuffer;
    if (OutputBufferLength) *OutputBufferLength = ioctl_info->OutputBufferLength;

    return STATUS_SUCCESS;
}

void irp_complete(PIRP Irp, NTSTATUS Status, ULONG Information) {
    if (!Irp) {
        LOG_ERROR("Cannot complete NULL IRP");
        return;
    }

    LOG_DEBUG("Completing IRP %p (Status: 0x%08X, Information: %lu)",
              Irp, Status, Information);

    Irp->IoStatus.Status = Status;
    Irp->IoStatus.Information = Information;
}

void irp_free(PIRP Irp) {
    if (!Irp) {
        return;
    }

    LOG_DEBUG("Freeing IRP %p", Irp);

    if (Irp->UserBuffer) {
        free(Irp->UserBuffer);
    }

    free(Irp);
}

void irp_print(PIRP Irp) {
    if (!Irp) {
        LOG_ERROR("Cannot print NULL IRP");
        return;
    }

    LOG_INFO("=== IRP %p ===", Irp);
    LOG_INFO("  Type: %d, Size: %u", Irp->Type, Irp->Size);
    LOG_INFO("  IoStatus: Status=0x%08X, Information=%lu",
             Irp->IoStatus.Status, Irp->IoStatus.Information);
    LOG_INFO("  StackCount: %d, CurrentLocation: %d",
             Irp->StackCount, Irp->CurrentLocation);
    LOG_INFO("  Cancel: %d, CancelIrql: %d", Irp->Cancel, Irp->CancelIrql);
    LOG_INFO("  UserBuffer: %p, MdlAddress: %p", Irp->UserBuffer, Irp->MdlAddress);

    if (Irp->UserBuffer) {
        IOCTL_INFO* info = (IOCTL_INFO*)Irp->UserBuffer;
        LOG_INFO("  IOCTL Info:");
        LOG_INFO("    Code: 0x%08X", info->IoControlCode);
        LOG_INFO("    Input: %p (%lu bytes)", info->InputBuffer, info->InputBufferLength);
        LOG_INFO("    Output: %p (%lu bytes)", info->OutputBuffer, info->OutputBufferLength);
    }
}

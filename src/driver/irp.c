#include "nt/ntdef.h"
#include "nt/ioctl_decode.h"
#include "nt/ntstatus_decode.h"
#include "driver/log.h"
#include "driver/mdl.h"
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <sys/mman.h>
#endif
#include "nt/platform/platform.h"
#include "nt/thread_environment.h"

static void* alloc_low32(size_t size) {
    void* ptr = lwk_vm_map(NULL, size,
                           LWK_VM_PROT_RW,
                           LWK_VM_MAP_PRIVATE | LWK_VM_MAP_ANON | LWK_VM_MAP_32BIT);
    return ptr;
}

static void free_low32(void* ptr, size_t size) {
    if (ptr) lwk_vm_unmap(ptr, size);
}


// ============================================
// IRP Management Implementation
// ============================================

typedef struct _IOCTL_INFO {
    ULONG IoControlCode;
    ULONG Method;

    void* OriginalInputBuffer;
    ULONG InputBufferLength;

    void* OriginalOutputBuffer;
    ULONG OutputBufferLength;

    void* LowInputBuffer;
    void* LowOutputBuffer;

    size_t LowInputAllocSize;
    size_t LowOutputAllocSize;
    int completed;
    int contract_violation;
} IOCTL_INFO;

typedef struct _IRP_PRIVATE_STATE {
    PIRP irp;
    IOCTL_INFO* info;
    struct _IRP_PRIVATE_STATE* next;
} IRP_PRIVATE_STATE;

static IRP_PRIVATE_STATE* g_irp_private_states;

static IOCTL_INFO* irp_private_lookup(PIRP irp) {
    for (IRP_PRIVATE_STATE* state = g_irp_private_states; state; state = state->next) {
        if (state->irp == irp) return state->info;
    }
    return NULL;
}

static int irp_private_insert(PIRP irp, IOCTL_INFO* info) {
    IRP_PRIVATE_STATE* state = (IRP_PRIVATE_STATE*)malloc(sizeof(*state));
    if (!state) return 0;
    state->irp = irp;
    state->info = info;
    state->next = g_irp_private_states;
    g_irp_private_states = state;
    return 1;
}

static IOCTL_INFO* irp_private_remove(PIRP irp) {
    IRP_PRIVATE_STATE** link = &g_irp_private_states;
    while (*link) {
        if ((*link)->irp == irp) {
            IRP_PRIVATE_STATE* state = *link;
            IOCTL_INFO* info = state->info;
            *link = state->next;
            free(state);
            return info;
        }
        link = &(*link)->next;
    }
    return NULL;
}

void irp_free(PIRP Irp);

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
    irp->RequestorMode = (char)runtime_get_previous_mode();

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

    void* input_low = NULL;
    void* output_low = NULL;
    ULONG method = IOCTL_METHOD(IoControlCode);

    LOG_DEBUG("IOCTL decode:");
    LOG_DEBUG("  code        = 0x%08X", IoControlCode);
    LOG_DEBUG("  device type = 0x%04lX", (unsigned long)IOCTL_DEVICE_TYPE(IoControlCode));
    LOG_DEBUG("  function    = 0x%03lX", (unsigned long)IOCTL_FUNCTION(IoControlCode));
    LOG_DEBUG("  method      = %s (%lu)", ioctl_method_to_string(method), (unsigned long)method);
    LOG_DEBUG("  access      = %s (%lu)", ioctl_access_to_string(IOCTL_ACCESS(IoControlCode)), (unsigned long)IOCTL_ACCESS(IoControlCode));

    size_t input_alloc_size = InputBufferLength;
    size_t output_alloc_size = OutputBufferLength;

    IOCTL_INFO* ioctl_info = (IOCTL_INFO*)alloc_low32(sizeof(IOCTL_INFO));
    if (!ioctl_info) {
        free(irp);
        LOG_ERROR("Failed to allocate IOCTL info");
        return NULL;
    }

    memset(ioctl_info, 0, sizeof(IOCTL_INFO));

    if (method == METHOD_BUFFERED) {
        /*
         * METHOD_BUFFERED uses a single system buffer for both input and output.
         * The input is copied into AssociatedIrp.SystemBuffer; the driver may
         * overwrite the same buffer with output before completing the IRP.
         */
        size_t system_alloc_size = input_alloc_size > output_alloc_size
            ? input_alloc_size : output_alloc_size;

        input_low = system_alloc_size ? alloc_low32(system_alloc_size) : NULL;
        if (system_alloc_size && !input_low) {
            free_low32(ioctl_info, sizeof(IOCTL_INFO));
            irp_free(irp);
            LOG_ERROR("Failed to allocate low32 METHOD_BUFFERED system buffer");
            return NULL;
        }

        if (input_low) memset(input_low, 0, system_alloc_size);

        if (input_low && InputBuffer && InputBufferLength > 0) {
            memcpy(input_low, InputBuffer, InputBufferLength);
        }

        output_low = input_low;
        input_alloc_size = system_alloc_size;
        output_alloc_size = system_alloc_size;
    } else if (method == METHOD_NEITHER) {
        input_low = InputBuffer;
        output_low = OutputBuffer;
        input_alloc_size = 0;
        output_alloc_size = 0;
    } else {
        /*
         * Temporary fallback for non-buffered methods.
         *
         * This keeps the old behavior for METHOD_IN_DIRECT, METHOD_OUT_DIRECT
         * and METHOD_NEITHER until they get proper per-method semantics.
         */
        if (InputBuffer && InputBufferLength > 0) {
            input_low = alloc_low32(input_alloc_size);
            if (!input_low) {
                free_low32(ioctl_info, sizeof(IOCTL_INFO));
                irp_free(irp);
                LOG_ERROR("Failed to allocate low32 input buffer");
                return NULL;
            }

            memset(input_low, 0, input_alloc_size);
            memcpy(input_low, InputBuffer, InputBufferLength);
        }

        if (OutputBuffer && OutputBufferLength > 0) {
            output_low = alloc_low32(output_alloc_size);
            if (!output_low) {
                if (input_low) free_low32(input_low, input_alloc_size);
                free_low32(ioctl_info, sizeof(IOCTL_INFO));
                irp_free(irp);
                LOG_ERROR("Failed to allocate low32 output buffer");
                return NULL;
            }

            memset(output_low, 0, output_alloc_size);
        }
    }

    LOG_DEBUG("input range:  %p - %p (%zu bytes)",
              input_low,
              input_low ? (char*)input_low + input_alloc_size : NULL,
              input_alloc_size);

    LOG_DEBUG("output range: %p - %p (%zu bytes)",
              output_low,
              output_low ? (char*)output_low + output_alloc_size : NULL,
              output_alloc_size);

    ioctl_info->IoControlCode = IoControlCode;
    ioctl_info->Method = method;
    ioctl_info->OriginalInputBuffer = InputBuffer;
    ioctl_info->InputBufferLength = InputBufferLength;
    ioctl_info->OriginalOutputBuffer = OutputBuffer;
    ioctl_info->OutputBufferLength = OutputBufferLength;
    ioctl_info->LowInputBuffer = input_low;
    ioctl_info->LowOutputBuffer = output_low;
    ioctl_info->LowInputAllocSize = input_alloc_size;
    ioctl_info->LowOutputAllocSize = output_alloc_size;

    if (!irp_private_insert(irp, ioctl_info)) {
        free_low32(input_low, input_alloc_size);
        if (output_low && output_low != input_low)
            free_low32(output_low, output_alloc_size);
        free_low32(ioctl_info, sizeof(IOCTL_INFO));
        free(irp);
        return NULL;
    }

    // Runtime-modeled MDL for METHOD_IN_DIRECT
    void* runtime_mdl = method == METHOD_NEITHER ? NULL : alloc_low32(RUNTIME_MDL_SIZE);
    if (runtime_mdl) {
        mdl_runtime_init(runtime_mdl, output_low, OutputBufferLength);
        LOG_DEBUG("runtime MDL:");
        LOG_DEBUG("  mdl        = %p", runtime_mdl);
        LOG_DEBUG("  buffer     = %p", output_low);
        LOG_DEBUG("  byte_count = %lu (logical)", (unsigned long)OutputBufferLength);
        LOG_DEBUG("  alloc_size = %zu (internal)", output_alloc_size);
    }
    irp->MdlAddress = method == METHOD_BUFFERED ? NULL : runtime_mdl;
    if (method == METHOD_BUFFERED && runtime_mdl)
        free_low32(runtime_mdl, RUNTIME_MDL_SIZE);

    irp->AssociatedIrp.SystemBuffer = input_low;

    if (method == METHOD_BUFFERED) {
        irp->UserBuffer = NULL;
    } else {
        irp->UserBuffer = output_low;
    }

    PIO_STACK_LOCATION stack = irp->Tail.Overlay.CurrentStackLocation;
    stack->MajorFunction = IRP_MJ_DEVICE_CONTROL;
    stack->MinorFunction = 0;
    stack->Flags = 0;
    stack->Control = 0;
    stack->OutputBufferLength = OutputBufferLength;
    stack->InputBufferLength = InputBufferLength;
    stack->IoControlCode = IoControlCode;
    stack->Type3InputBuffer = method == METHOD_NEITHER ? InputBuffer : NULL;

    LOG_DEBUG("IOCTL method=%lu", method);
    LOG_DEBUG("Device control IRP created at %p (IOCTL info at %p)", irp, ioctl_info);
    return irp;
}

NTSTATUS irp_get_device_control_info(PIRP Irp,
                                     ULONG* IoControlCode,
                                     void** InputBuffer,
                                     ULONG* InputBufferLength,
                                     void** OutputBuffer,
                                     ULONG* OutputBufferLength) {
    IOCTL_INFO* ioctl_info = Irp ? irp_private_lookup(Irp) : NULL;
    if (!Irp || !ioctl_info) {
        LOG_ERROR("Invalid IRP or no IOCTL info");
        return STATUS_INVALID_PARAMETER;
    }

    if (IoControlCode) *IoControlCode = ioctl_info->IoControlCode;
    if (InputBuffer) *InputBuffer = ioctl_info->LowInputBuffer;
    if (InputBufferLength) *InputBufferLength = ioctl_info->InputBufferLength;
    if (OutputBuffer) *OutputBuffer = ioctl_info->LowOutputBuffer;
    if (OutputBufferLength) *OutputBufferLength = ioctl_info->OutputBufferLength;

    return STATUS_SUCCESS;
}

void irp_complete(PIRP Irp, NTSTATUS Status, ULONG Information) {
    if (!Irp) {
        LOG_ERROR("Cannot complete NULL IRP");
        return;
    }

    LOG_DEBUG("Completing IRP %p (Status: 0x%08X %s, Information: %lu)",
              Irp,
              Status,
              ntstatus_to_string(Status),
              Information);

    IOCTL_INFO* info = irp_private_lookup(Irp);
    if (info && info->completed) {
        LOG_ERROR("IRP %p completed more than once", Irp);
        return;
    }
    Irp->IoStatus.Status = Status;
    Irp->IoStatus.Information = Information;
    if (info) {
        info->completed = 1;
        if ((uint64_t)Information > info->OutputBufferLength) {
            info->contract_violation = 1;
            LOG_ERROR("IRP completion Information=%u exceeds OutputBufferLength=%u",
                      Information, info->OutputBufferLength);
        } else if (info->OriginalOutputBuffer && Information > 0) {
            void* source = info->Method == METHOD_BUFFERED
                ? info->LowInputBuffer : info->LowOutputBuffer;
            if (source)
                memcpy(info->OriginalOutputBuffer, source, Information);
        }
    }
}

void irp_free(PIRP Irp) {
    if (!Irp) return;

    LOG_DEBUG("Freeing IRP %p", Irp);

    IOCTL_INFO* info = irp_private_remove(Irp);

    if (info) {
        if (info->LowInputBuffer && info->LowInputAllocSize) {
            free_low32(info->LowInputBuffer, info->LowInputAllocSize);
        }

        if (info->LowOutputBuffer && info->LowOutputAllocSize &&
            info->LowOutputBuffer != info->LowInputBuffer) {
            free_low32(info->LowOutputBuffer, info->LowOutputAllocSize);
        }

        free_low32(info, sizeof(IOCTL_INFO));
    }

    if (Irp->MdlAddress) free_low32(Irp->MdlAddress, RUNTIME_MDL_SIZE);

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

    IOCTL_INFO* info = irp_private_lookup(Irp);
    if (info) {
        LOG_INFO("  IOCTL Info:");
        LOG_INFO("    Code: 0x%08X", info->IoControlCode);
        LOG_INFO("    Method: %lu", info->Method);
        LOG_INFO("    Input: %p (%lu bytes)", info->LowInputBuffer, info->InputBufferLength);
        LOG_INFO("    Output: %p (%lu bytes)", info->LowOutputBuffer, info->OutputBufferLength);
    }
}

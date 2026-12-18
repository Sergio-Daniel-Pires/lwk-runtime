#include "nt/ntdef.h"
#include "nt/ioctl_decode.h"
#include "nt/ntstatus_decode.h"
#include "driver/log.h"
#include "driver/mdl.h"
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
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
} IOCTL_INFO;

/*
 * Host-only owner/request state. This is deliberately kept outside the guest
 * IRP layout (IRP remains 0xC8 bytes); the irp->IoStatus fields are outputs,
 * never the source of truth for whether the driver explicitly completed.
 */
typedef struct _IRP_PRIVATE_STATE {
    PIRP irp;
    IOCTL_INFO* info;
    uint64_t request_id;
    int completed;
    int finalized;
    int dispatched;
    int dispatch_active;
    int pending;
    int contract_violation;
    int completion_violation;
    unsigned dispatch_count;
    unsigned completion_count;
    unsigned duplicate_completions;
    NTSTATUS completion_status;
    uint64_t completion_information;
    struct _IRP_PRIVATE_STATE* next;
} IRP_PRIVATE_STATE;

static IRP_PRIVATE_STATE* g_irp_private_states;
static uint64_t g_next_request_id = 1;

static IRP_PRIVATE_STATE* irp_state_lookup(PIRP irp) {
    if (!irp) return NULL;
    for (IRP_PRIVATE_STATE* state = g_irp_private_states; state; state = state->next) {
        if (state->irp == irp) return state;
    }
    return NULL;
}

static IRP_PRIVATE_STATE* irp_state_insert(PIRP irp) {
    IRP_PRIVATE_STATE* state = (IRP_PRIVATE_STATE*)calloc(1, sizeof(*state));
    if (!state) return NULL;
    state->irp = irp;
    state->request_id = g_next_request_id++;
    if (state->request_id == 0) state->request_id = g_next_request_id++;
    state->next = g_irp_private_states;
    g_irp_private_states = state;
    return state;
}

static IRP_PRIVATE_STATE* irp_state_remove(PIRP irp) {
    if (!irp) return NULL;
    IRP_PRIVATE_STATE** link = &g_irp_private_states;
    while (*link) {
        if ((*link)->irp == irp) {
            IRP_PRIVATE_STATE* state = *link;
            *link = state->next;
            state->next = NULL;
            return state;
        }
        link = &(*link)->next;
    }
    return NULL;
}

static IOCTL_INFO* irp_private_lookup(PIRP irp) {
    IRP_PRIVATE_STATE* state = irp_state_lookup(irp);
    return state ? state->info : NULL;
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

    if (!irp_state_insert(irp)) {
        LOG_ERROR("Failed to allocate private IRP state");
        free(irp);
        return NULL;
    }

    LOG_DEBUG("IRP created at %p (stack location at %p)", irp, stack);
    return irp;
}

PIRP irp_create_device_control(ULONG IoControlCode,
                               void* InputBuffer,
                               ULONG InputBufferLength,
                               void* OutputBuffer,
                               ULONG OutputBufferLength) {
    LOG_DEBUG("Creating device control IRP (IOCTL: 0x%08X)", IoControlCode);

    if ((InputBufferLength > 0 && !InputBuffer) ||
        (OutputBufferLength > 0 && !OutputBuffer)) {
        LOG_ERROR("Invalid IOCTL buffer contract: input=%p/%lu output=%p/%lu",
                  InputBuffer, (unsigned long)InputBufferLength,
                  OutputBuffer, (unsigned long)OutputBufferLength);
        return NULL;
    }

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
        irp_free(irp);
        LOG_ERROR("Failed to allocate IOCTL info");
        return NULL;
    }

    memset(ioctl_info, 0, sizeof(IOCTL_INFO));

    if (method == METHOD_BUFFERED) {
        /*
         * METHOD_BUFFERED uses a single system buffer for both input and output.
         * Allocate exactly max(input, output); the input is copied first and
         * final output is bounded by the original OutputBufferLength.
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
         * This keeps the old behavior for METHOD_IN_DIRECT and
         * METHOD_OUT_DIRECT until they get proper per-method semantics.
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

    IRP_PRIVATE_STATE* state = irp_state_lookup(irp);
    if (!state || state->info) {
        free_low32(input_low, input_alloc_size);
        if (output_low && output_low != input_low)
            free_low32(output_low, output_alloc_size);
        free_low32(ioctl_info, sizeof(IOCTL_INFO));
        irp_free(irp);
        return NULL;
    }
    state->info = ioctl_info;

    // Runtime-modeled MDL for METHOD_IN_DIRECT / METHOD_OUT_DIRECT
    void* runtime_mdl = NULL;
    if (method != METHOD_NEITHER && method != METHOD_BUFFERED) {
        runtime_mdl = alloc_low32(RUNTIME_MDL_SIZE);
        if (!runtime_mdl) {
            state->info = NULL;
            free_low32(input_low, input_alloc_size);
            if (output_low && output_low != input_low)
                free_low32(output_low, output_alloc_size);
            free_low32(ioctl_info, sizeof(IOCTL_INFO));
            irp_free(irp);
            LOG_ERROR("Failed to allocate runtime MDL");
            return NULL;
        }
        mdl_runtime_init(runtime_mdl, output_low, OutputBufferLength);
        LOG_DEBUG("runtime MDL:");
        LOG_DEBUG("  mdl        = %p", runtime_mdl);
        LOG_DEBUG("  buffer     = %p", output_low);
        LOG_DEBUG("  byte_count = %lu (logical)", (unsigned long)OutputBufferLength);
        LOG_DEBUG("  alloc_size = %zu (internal)", output_alloc_size);
    }
    irp->MdlAddress = runtime_mdl;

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

uint64_t irp_get_request_id(PIRP Irp) {
    IRP_PRIVATE_STATE* state = irp_state_lookup(Irp);
    return state ? state->request_id : 0;
}

static NTSTATUS irp_complete_state(IRP_PRIVATE_STATE* state,
                                   NTSTATUS Status,
                                   uint64_t Information) {
    if (!state) return STATUS_INVALID_HANDLE;

    if (state->completed) {
        state->duplicate_completions++;
        state->contract_violation = 1;
        LOG_ERROR("IRP %p (request %llu) completed more than once",
                  state->irp, (unsigned long long)state->request_id);
        return STATUS_UNSUCCESSFUL;
    }

    if (Status == STATUS_PENDING) {
        state->pending = 1;
        state->contract_violation = 1;
        LOG_ERROR("IRP %p (request %llu) completion status cannot be STATUS_PENDING",
                  state->irp, (unsigned long long)state->request_id);
        return STATUS_INVALID_DEVICE_REQUEST;
    }

    state->completed = 1;
    state->completion_count++;
    state->completion_status = Status;
    state->completion_information = Information;

    PIRP irp = state->irp;
    if (irp) {
        irp->IoStatus.Status = Status;
        irp->IoStatus.Information = Information;
    }

    IOCTL_INFO* info = state->info;
    if (info) {
        if (Information > (uint64_t)info->OutputBufferLength ||
            Information > (uint64_t)UINT32_MAX) {
            state->contract_violation = 1;
            state->completion_violation = 1;
            LOG_ERROR("IRP %p completion Information=%llu exceeds OutputBufferLength=%lu",
                      state->irp, (unsigned long long)Information,
                      (unsigned long)info->OutputBufferLength);
        }
    } else if (Information > (uint64_t)UINT32_MAX) {
        state->contract_violation = 1;
        state->completion_violation = 1;
        LOG_ERROR("IRP %p completion Information=%llu exceeds 32-bit width",
                  state->irp, (unsigned long long)Information);
    }

    LOG_DEBUG("Completed IRP %p (request %llu, Status: 0x%08X %s, Information: %llu)",
              state->irp,
              (unsigned long long)state->request_id,
              Status,
              ntstatus_to_string(Status),
              (unsigned long long)Information);
    return STATUS_SUCCESS;
}

NTSTATUS irp_complete_ex(PIRP Irp, NTSTATUS Status, uint64_t Information) {
    IRP_PRIVATE_STATE* state = irp_state_lookup(Irp);
    if (!state) {
        LOG_ERROR("Cannot complete unknown/stale IRP %p", Irp);
        return STATUS_INVALID_HANDLE;
    }
    return irp_complete_state(state, Status, Information);
}

NTSTATUS irp_complete_request(PIRP Irp,
                              uint64_t RequestId,
                              NTSTATUS Status,
                              uint64_t Information) {
    IRP_PRIVATE_STATE* state = irp_state_lookup(Irp);
    if (!state || RequestId == 0 || state->request_id != RequestId) {
        LOG_ERROR("Completion rejected: IRP %p request_id=%llu (expected live token)",
                  Irp, (unsigned long long)RequestId);
        return STATUS_INVALID_HANDLE;
    }
    return irp_complete_state(state, Status, Information);
}

NTSTATUS irp_finalize(PIRP Irp) {
    IRP_PRIVATE_STATE* state = irp_state_lookup(Irp);
    if (!state) return STATUS_INVALID_HANDLE;
    if (!state->completed) return STATUS_INVALID_DEVICE_REQUEST;
    if (state->finalized) {
        return state->completion_violation ? STATUS_BUFFER_TOO_SMALL : STATUS_SUCCESS;
    }

    IOCTL_INFO* info = state->info;
    if (info && !state->completion_violation) {
        uint64_t information = state->completion_information;
        if (information > (uint64_t)info->OutputBufferLength ||
            information > (uint64_t)UINT32_MAX) {
            state->contract_violation = 1;
            state->completion_violation = 1;
            LOG_ERROR("IRP %p finalize rejected oversized Information=%llu (OutputBufferLength=%lu)",
                      Irp, (unsigned long long)information,
                      (unsigned long)info->OutputBufferLength);
        } else if (information > 0) {
            void* source = info->Method == METHOD_BUFFERED
                ? info->LowInputBuffer : info->LowOutputBuffer;
            if (!source || !info->OriginalOutputBuffer) {
                state->contract_violation = 1;
                state->completion_violation = 1;
                LOG_ERROR("IRP %p finalize missing output backing (source=%p output=%p)",
                          Irp, source, info->OriginalOutputBuffer);
            } else {
                memcpy(info->OriginalOutputBuffer, source, (size_t)information);
            }
        }
    }

    state->finalized = 1;
    return state->completion_violation ? STATUS_BUFFER_TOO_SMALL : STATUS_SUCCESS;
}

void irp_complete(PIRP Irp, NTSTATUS Status, ULONG Information) {
    if (!Irp) {
        LOG_ERROR("Cannot complete NULL IRP");
        return;
    }
    if (NT_SUCCESS(irp_complete_ex(Irp, Status, Information)))
        (void)irp_finalize(Irp);
}

int irp_is_completed(PIRP Irp) {
    IRP_PRIVATE_STATE* state = irp_state_lookup(Irp);
    return state ? state->completed : 0;
}

int irp_is_finalized(PIRP Irp) {
    IRP_PRIVATE_STATE* state = irp_state_lookup(Irp);
    return state ? state->finalized : 0;
}

int irp_has_completion_violation(PIRP Irp) {
    IRP_PRIVATE_STATE* state = irp_state_lookup(Irp);
    return state ? state->contract_violation : 0;
}

NTSTATUS irp_get_completion_status(PIRP Irp) {
    IRP_PRIVATE_STATE* state = irp_state_lookup(Irp);
    if (!state || !state->completed) return STATUS_INVALID_DEVICE_REQUEST;
    return state->completion_status;
}

uint64_t irp_get_completion_information(PIRP Irp) {
    IRP_PRIVATE_STATE* state = irp_state_lookup(Irp);
    if (!state || !state->completed) return 0;
    return state->completion_information;
}

unsigned irp_get_duplicate_completion_count(PIRP Irp) {
    IRP_PRIVATE_STATE* state = irp_state_lookup(Irp);
    return state ? state->duplicate_completions : 0;
}

NTSTATUS irp_dispatch_begin(PIRP Irp) {
    IRP_PRIVATE_STATE* state = irp_state_lookup(Irp);
    if (!state || state->completed || state->finalized ||
        state->dispatch_active) {
        return STATUS_INVALID_DEVICE_REQUEST;
    }
    state->dispatch_active = 1;
    state->dispatched = 1;
    state->dispatch_count++;
    return STATUS_SUCCESS;
}

void irp_dispatch_end(PIRP Irp) {
    IRP_PRIVATE_STATE* state = irp_state_lookup(Irp);
    if (state) state->dispatch_active = 0;
}

void irp_free(PIRP Irp) {
    if (!Irp) return;

    IRP_PRIVATE_STATE* precheck = irp_state_lookup(Irp);
    if (!precheck) {
        LOG_ERROR("Refusing to free unknown/stale IRP %p", Irp);
        return;
    }
    if (precheck->dispatch_active) {
        LOG_ERROR("Refusing to free IRP %p while dispatch is active (request %llu)",
                  Irp, (unsigned long long)precheck->request_id);
        return;
    }

    LOG_DEBUG("Freeing IRP %p", Irp);

    IRP_PRIVATE_STATE* state = irp_state_remove(Irp);
    if (!state) return;

    IOCTL_INFO* info = state->info;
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

    free(state);
    free(Irp);
}

NTSTATUS irp_free_request(PIRP Irp, uint64_t RequestId) {
    IRP_PRIVATE_STATE* state = irp_state_lookup(Irp);
    if (!state || RequestId == 0 || state->request_id != RequestId) {
        LOG_ERROR("Free rejected: IRP %p request_id=%llu",
                  Irp, (unsigned long long)RequestId);
        return STATUS_INVALID_HANDLE;
    }
    if (state->dispatch_active) {
        LOG_ERROR("Free rejected while dispatch active: IRP %p request_id=%llu",
                  Irp, (unsigned long long)RequestId);
        return STATUS_UNSUCCESSFUL;
    }
    irp_free(Irp);
    return STATUS_SUCCESS;
}

void irp_print(PIRP Irp) {
    if (!Irp) {
        LOG_ERROR("Cannot print NULL IRP");
        return;
    }

    LOG_INFO("=== IRP %p ===", Irp);
    LOG_INFO("  Type: %d, Size: %u", Irp->Type, Irp->Size);
    LOG_INFO("  IoStatus: Status=0x%08X, Information=%llu",
             Irp->IoStatus.Status,
             (unsigned long long)Irp->IoStatus.Information);
    LOG_INFO("  StackCount: %d, CurrentLocation: %d",
             Irp->StackCount, Irp->CurrentLocation);
    LOG_INFO("  Cancel: %d, CancelIrql: %d", Irp->Cancel, Irp->CancelIrql);
    LOG_INFO("  UserBuffer: %p, MdlAddress: %p", Irp->UserBuffer, Irp->MdlAddress);

    IRP_PRIVATE_STATE* state = irp_state_lookup(Irp);
    if (state) {
        LOG_INFO("  Request: id=%llu completed=%d finalized=%d dispatch_active=%d violations=%d dup=%u",
                 (unsigned long long)state->request_id,
                 state->completed, state->finalized, state->dispatch_active,
                 state->contract_violation, state->duplicate_completions);
    }

    IOCTL_INFO* info = state ? state->info : NULL;
    if (info) {
        LOG_INFO("  IOCTL Info:");
        LOG_INFO("    Code: 0x%08X", info->IoControlCode);
        LOG_INFO("    Method: %lu", info->Method);
        LOG_INFO("    Input: %p (%lu bytes)", info->LowInputBuffer, info->InputBufferLength);
        LOG_INFO("    Output: %p (%lu bytes)", info->LowOutputBuffer, info->OutputBufferLength);
    }
}

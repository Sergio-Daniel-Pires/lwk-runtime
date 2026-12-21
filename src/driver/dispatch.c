#include "driver/dispatch.h"
#include "driver/irp.h"
#include "nt/ntdef.h"
#include "pe/pe_loader.h"
#include "nt/ioctl_decode.h"
#include "nt/ntstatus_decode.h"
#include "nt/guest_module_registry.h"
#include "nt/guest_ptr.h"
#include "nt/amd64_unwind.h"
#include "runtime/guest_resources.h"
#include "driver/log.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

void dispatch_initialize_table(PDRIVER_OBJECT DriverObject) {
    if (!DriverObject) {
        LOG_ERROR("Cannot initialize NULL driver object");
        return;
    }

    LOG_DEBUG("Initializing dispatch table for driver %p", DriverObject);

    for (int i = 0; i < IRP_MJ_FUNCTION_COUNT; i++) {
        DriverObject->MajorFunction[i] = NULL;
    }

}

void dispatch_initialize_loader_profile(PDRIVER_OBJECT DriverObject,
                                         const PE_IMAGE* Image) {
    if (!DriverObject) return;
    memset(DriverObject, 0, sizeof(*DriverObject));
    DriverObject->Type = 4;
    DriverObject->Size = 0x150;
    DriverObject->Flags = 0x2;
    if (Image) {
        DriverObject->DriverStart = (PVOID)(uintptr_t)Image->guest_base;
        DriverObject->DriverSize = (ULONG)Image->image_size;
    }
    dispatch_initialize_table(DriverObject);
}

void dispatch_initialize_guest_loader_profile(PDRIVER_OBJECT DriverObject,
                                               const PE_IMAGE* Image,
                                               const LWK_MODULE* Module,
                                               const LWK_DRIVER_ENTRY_OBJECTS* Objects) {
    if (!DriverObject || !Module || !Objects) return;
    dispatch_initialize_loader_profile(DriverObject, Image);
    DriverObject->DriverSection = (PVOID)(uintptr_t)Module->driver_section_guest_va;
    DriverObject->DriverExtension = (PVOID)(uintptr_t)Objects->driver_extension.guest_va;
    for (int i = 0; i < IRP_MJ_FUNCTION_COUNT; ++i)
        DriverObject->MajorFunction[i] =
            (PDRIVER_DISPATCH)(uintptr_t)Objects->default_dispatch.guest_va;
}

void dispatch_initialize(PDRIVER_OBJECT DriverObject) {
    if (!DriverObject) {
        LOG_ERROR("Cannot initialize NULL driver object");
        return;
    }
    memset(DriverObject, 0, sizeof(*DriverObject));
    DriverObject->Type = 4;
    DriverObject->Size = (USHORT)sizeof(DRIVER_OBJECT);
    dispatch_initialize_table(DriverObject);
}

NTSTATUS dispatch_register(PDRIVER_OBJECT DriverObject,
                          int MajorFunction,
                          PDRIVER_DISPATCH Handler) {
    if (!DriverObject) {
        LOG_ERROR("Cannot register handler for NULL driver object");
        return STATUS_INVALID_PARAMETER;
    }

    if (MajorFunction < 0 || MajorFunction >= IRP_MJ_FUNCTION_COUNT) {
        LOG_ERROR("Invalid major function code: %d", MajorFunction);
        return STATUS_INVALID_PARAMETER;
    }

    LOG_DEBUG("Registering handler %p for major function %d in driver %p",
              Handler, MajorFunction, DriverObject);

    DriverObject->MajorFunction[MajorFunction] = Handler;
    return STATUS_SUCCESS;
}

PDRIVER_DISPATCH dispatch_lookup(PDRIVER_OBJECT DriverObject, int MajorFunction) {
    if (!DriverObject) {
        LOG_ERROR("Cannot lookup handler for NULL driver object");
        return NULL;
    }

    if (MajorFunction < 0 || MajorFunction >= IRP_MJ_FUNCTION_COUNT) {
        LOG_ERROR("Invalid major function code: %d", MajorFunction);
        return NULL;
    }

    return DriverObject->MajorFunction[MajorFunction];
}

int dispatch_handler_is_guest(PDRIVER_DISPATCH Handler) {
    uint64_t address = (uint64_t)(uintptr_t)Handler;
    if (!address) return 0;
    if (address >= UINT64_C(0xFFFF900000000000)) return 1;
    if (lwk_guest_module_find_base(address) != 0) {
        void* translated = NULL;
        if (lwk_exec_translate(address, &translated, NULL) == 0 && translated)
            return 1;
    }
    return 0;
}

NTSTATUS dispatch_irp(PDRIVER_OBJECT DriverObject,
                     PDEVICE_OBJECT DeviceObject,
                     int MajorFunction,
                     PIRP Irp) {
    if (!DriverObject || !Irp) {
        LOG_ERROR("Invalid parameters to dispatch_irp");
        return STATUS_INVALID_PARAMETER;
    }

    LOG_DEBUG("Dispatching IRP %p (MajorFunction: %d) to driver %p",
              Irp, MajorFunction, DriverObject);

    PDRIVER_DISPATCH handler = dispatch_lookup(DriverObject, MajorFunction);
    if (!handler) {
        LOG_WARN("No handler registered for major function %d", MajorFunction);

        if (Irp) {
            (void)irp_complete_ex(Irp, STATUS_NOT_IMPLEMENTED, 0);
        }

        return STATUS_NOT_IMPLEMENTED;
    }

    PIO_STACK_LOCATION stack = irp_get_current_stack_location(Irp);
    if (stack) {
        stack->DeviceObject = DeviceObject;
        if (!stack->FileObject)
            stack->FileObject = Irp->Tail.Overlay.OriginalFileObject;
        stack->MajorFunction = (UCHAR)MajorFunction;
    }

    if (irp_dispatch_begin(Irp) != STATUS_SUCCESS) {
        LOG_ERROR("IRP %p cannot begin dispatch (request %llu)",
                  Irp, (unsigned long long)irp_get_request_id(Irp));
        Irp->IoStatus.Status = STATUS_INVALID_DEVICE_REQUEST;
        Irp->IoStatus.Information = 0;
        return STATUS_INVALID_DEVICE_REQUEST;
    }

    uint64_t guest_irp = irp_get_guest_va(Irp);
    uint64_t handled_irp = guest_irp ? guest_irp : (uint64_t)(uintptr_t)Irp;
    int guest_handler = dispatch_handler_is_guest(handler);

    if (guest_handler) {
        /* Guest dispatch handlers expect their own kernel stack: they pass
         * stack-local pointers to modeled APIs (FS/format/BCrypt helpers),
         * which must translate guest VAs rather than host pointers.  Allocate
         * a fresh registered guest stack for this dispatch and release it
         * before returning on every path. */
        LWK_GUEST_STACK guest_stack;
        memset(&guest_stack, 0, sizeof(guest_stack));
        if (lwk_guest_stack_create_owned(&guest_stack, UINT64_C(0x49525044),
                                         0, 0x100000) != 0) {
            LOG_ERROR("IRP %p guest dispatch stack allocation failed", Irp);
            irp_dispatch_end(Irp);
            if (!irp_is_completed(Irp)) {
                Irp->IoStatus.Status = STATUS_INSUFFICIENT_RESOURCES;
                Irp->IoStatus.Information = 0;
            }
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        uint64_t guest_rsp =
            (guest_stack.guest_base + guest_stack.size - 0x200) &
            ~UINT64_C(0xF);
        if (lwk_guest_stack_preflight(&guest_stack, guest_rsp,
                                      "DISPATCH_IRP") != 0) {
            LOG_ERROR("IRP %p guest dispatch stack preflight failed", Irp);
            (void)lwk_guest_stack_destroy(&guest_stack);
            irp_dispatch_end(Irp);
            if (!irp_is_completed(Irp)) {
                Irp->IoStatus.Status = STATUS_INSUFFICIENT_RESOURCES;
                Irp->IoStatus.Information = 0;
            }
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        LWK_GUEST_CALL call = {
            .entry = (uint64_t)(uintptr_t)handler,
            .rcx = (uint64_t)(uintptr_t)DeviceObject,
            .rdx = handled_irp,
            .rsp = guest_rsp,
        };
        int guest_rc = lwk_guest_call_msabi(&call);
        (void)lwk_guest_stack_destroy(&guest_stack);
        irp_dispatch_end(Irp);
        if (guest_rc != 0) {
            if (!irp_is_completed(Irp)) {
                Irp->IoStatus.Status = STATUS_NOT_SUPPORTED;
                Irp->IoStatus.Information = 0;
            }
            return STATUS_NOT_SUPPORTED;
        }
        NTSTATUS status = (NTSTATUS)(uint32_t)call.result_rax;
        if (!irp_is_completed(Irp)) {
            Irp->IoStatus.Status = status;
            Irp->IoStatus.Information = 0;
        }
        return status;
    }

    LOG_INFO("Invoking driver dispatch: MajorFunction=%d Handler=%p", MajorFunction, handler);
    LOG_DEBUG("Calling handler %p for IRP %p", handler, Irp);

    // Dump stack location for debugging
    if (stack) {
        if (getenv("LWK_DIAG")) printf("[DBG] CurrentStackLocation = %p\n", (void*)stack);
        if (getenv("LWK_DIAG")) printf("[DBG]   MajorFunction    = %d\n", stack->MajorFunction);
        if (getenv("LWK_DIAG")) printf("[DBG]   OutputBufferLen  = %u (0x%X)\n", stack->OutputBufferLength, stack->OutputBufferLength);
        if (getenv("LWK_DIAG")) printf("[DBG]   InputBufferLen   = %u (0x%X)\n", stack->InputBufferLength, stack->InputBufferLength);
        if (getenv("LWK_DIAG")) printf("[DBG]   IoControlCode    = 0x%08X\n", stack->IoControlCode);
        if (getenv("LWK_DIAG")) printf("[DBG]   IOCTL Method     = %s (%lu)\n",
               ioctl_method_to_string(IOCTL_METHOD(stack->IoControlCode)),
               (unsigned long)IOCTL_METHOD(stack->IoControlCode));
        if (getenv("LWK_DIAG")) printf("[DBG]   IOCTL Function   = 0x%03lX\n",
               (unsigned long)IOCTL_FUNCTION(stack->IoControlCode));
        if (getenv("LWK_DIAG")) printf("[DBG]   IOCTL DeviceType = 0x%04lX\n",
               (unsigned long)IOCTL_DEVICE_TYPE(stack->IoControlCode));
        if (getenv("LWK_DIAG")) printf("[DBG]   IOCTL Access     = %s (%lu)\n",
               ioctl_access_to_string(IOCTL_ACCESS(stack->IoControlCode)),
               (unsigned long)IOCTL_ACCESS(stack->IoControlCode));
        if (getenv("LWK_DIAG")) printf("[DBG]   DeviceObject     = %p\n", (void*)stack->DeviceObject);
        if (getenv("LWK_DIAG")) printf("[DBG]   SystemBuffer     = %p\n", Irp->AssociatedIrp.SystemBuffer);
        if (getenv("LWK_DIAG")) printf("[DBG]   MdlAddress       = %p\n", Irp->MdlAddress);
        fflush(stdout);
    }

    NTSTATUS status;
    if (guest_irp) {
        status = ((PDRIVER_DISPATCH)handler)(
            DeviceObject, (PIRP)(uintptr_t)handled_irp);
    } else {
        status = handler(DeviceObject, Irp);
    }
    irp_dispatch_end(Irp);

    LOG_DEBUG("Handler returned status: 0x%08X (%s)", status, ntstatus_to_string(status));
    return status;
}

void dispatch_print_table(PDRIVER_OBJECT DriverObject) {
    if (!DriverObject) {
        LOG_ERROR("Cannot print dispatch table for NULL driver object");
        return;
    }

    LOG_INFO("=== Dispatch Table for Driver %p ===", DriverObject);

    int registered_count = 0;
    for (int i = 0; i < IRP_MJ_FUNCTION_COUNT; i++) {
        if (DriverObject->MajorFunction[i] != NULL) {
            LOG_INFO("  IRP_MJ_%02d: %p", i, DriverObject->MajorFunction[i]);
            registered_count++;
        }
    }

    if (registered_count == 0) {
        LOG_INFO("  No dispatch handlers registered");
    } else {
        LOG_INFO("  Total registered handlers: %d", registered_count);
    }
}

NTSTATUS dispatch_set_unload(PDRIVER_OBJECT DriverObject,
                           PDRIVER_UNLOAD UnloadHandler) {
    if (!DriverObject) {
        LOG_ERROR("Cannot set unload handler for NULL driver object");
        return STATUS_INVALID_PARAMETER;
    }

    LOG_DEBUG("Setting unload handler %p for driver %p", UnloadHandler, DriverObject);

    DriverObject->DriverUnload = UnloadHandler;
    return STATUS_SUCCESS;
}

NTSTATUS dispatch_call_unload(PDRIVER_OBJECT DriverObject) {
    if (!DriverObject) {
        LOG_ERROR("Cannot call unload for NULL driver object");
        return STATUS_INVALID_PARAMETER;
    }

    if (!DriverObject->DriverUnload) {
        LOG_DEBUG("No unload handler registered for driver %p", DriverObject);
        return STATUS_SUCCESS;
    }

    LOG_DEBUG("Calling unload handler %p for driver %p",
              DriverObject->DriverUnload, DriverObject);

    DriverObject->DriverUnload(DriverObject);
    return STATUS_SUCCESS;
}

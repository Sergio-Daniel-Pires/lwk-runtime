#include "nt/ntdef.h"
#include "driver/log.h"
#include <stdio.h>

// ============================================
// Dispatch System Implementation
// ============================================

/**
 * @brief Initialize a driver object's dispatch table
 * 
 * @param DriverObject The driver object to initialize
 */
void dispatch_initialize(PDRIVER_OBJECT DriverObject) {
    if (!DriverObject) {
        LOG_ERROR("Cannot initialize NULL driver object");
        return;
    }
    
    LOG_DEBUG("Initializing dispatch table for driver %p", DriverObject);
    
    // Clear all dispatch pointers
    for (int i = 0; i < IRP_MJ_MAXIMUM_FUNCTION; i++) {
        DriverObject->MajorFunction[i] = NULL;
    }
    
    // Initialize driver object fields
    DriverObject->Type = 4;                     // IO_TYPE_DRIVER
    DriverObject->Size = (unsigned short)sizeof(DRIVER_OBJECT);
    DriverObject->DeviceObject = NULL;          // No devices yet
    DriverObject->Flags = 0;
    DriverObject->DriverUnload = NULL;          // No unload handler by default
}

/**
 * @brief Register a dispatch handler for a specific major function
 * 
 * @param DriverObject The driver object
 * @param MajorFunction The major function code (IRP_MJ_*)
 * @param Handler The dispatch handler function
 * @return NTSTATUS STATUS_SUCCESS or error code
 */
NTSTATUS dispatch_register(PDRIVER_OBJECT DriverObject, 
                          int MajorFunction, 
                          PDRIVER_DISPATCH Handler) {
    if (!DriverObject) {
        LOG_ERROR("Cannot register handler for NULL driver object");
        return STATUS_INVALID_PARAMETER;
    }
    
    if (MajorFunction < 0 || MajorFunction >= IRP_MJ_MAXIMUM_FUNCTION) {
        LOG_ERROR("Invalid major function code: %d", MajorFunction);
        return STATUS_INVALID_PARAMETER;
    }
    
    LOG_DEBUG("Registering handler %p for major function %d in driver %p", 
              Handler, MajorFunction, DriverObject);
    
    DriverObject->MajorFunction[MajorFunction] = Handler;
    return STATUS_SUCCESS;
}

/**
 * @brief Lookup a dispatch handler for a specific major function
 * 
 * @param DriverObject The driver object
 * @param MajorFunction The major function code (IRP_MJ_*)
 * @return PDRIVER_DISPATCH The handler function, or NULL if not registered
 */
PDRIVER_DISPATCH dispatch_lookup(PDRIVER_OBJECT DriverObject, int MajorFunction) {
    if (!DriverObject) {
        LOG_ERROR("Cannot lookup handler for NULL driver object");
        return NULL;
    }
    
    if (MajorFunction < 0 || MajorFunction >= IRP_MJ_MAXIMUM_FUNCTION) {
        LOG_ERROR("Invalid major function code: %d", MajorFunction);
        return NULL;
    }
    
    return DriverObject->MajorFunction[MajorFunction];
}

/**
 * @brief Dispatch an IRP to the appropriate handler
 * 
 * @param DriverObject The driver object
 * @param DeviceObject The target device object
 * @param MajorFunction The major function code (IRP_MJ_*)
 * @param Irp The IRP to dispatch
 * @return NTSTATUS Result from the dispatch handler
 */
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
    
    // Lookup the handler
    PDRIVER_DISPATCH handler = dispatch_lookup(DriverObject, MajorFunction);
    if (!handler) {
        LOG_WARN("No handler registered for major function %d", MajorFunction);
        
        // Complete the IRP with not implemented status
        if (Irp) {
            Irp->IoStatus.Status = STATUS_NOT_IMPLEMENTED;
            Irp->IoStatus.Information = 0;
        }
        
        return STATUS_NOT_IMPLEMENTED;
    }
    
    LOG_DEBUG("Calling handler %p for IRP %p", handler, Irp);
    
    // Call the handler
    NTSTATUS status = handler(DeviceObject, Irp);
    
    LOG_DEBUG("Handler returned status: 0x%08X", status);
    return status;
}

/**
 * @brief Print information about a driver's dispatch table
 * 
 * @param DriverObject The driver object
 */
void dispatch_print_table(PDRIVER_OBJECT DriverObject) {
    if (!DriverObject) {
        LOG_ERROR("Cannot print dispatch table for NULL driver object");
        return;
    }
    
    LOG_INFO("=== Dispatch Table for Driver %p ===", DriverObject);
    
    int registered_count = 0;
    for (int i = 0; i < IRP_MJ_MAXIMUM_FUNCTION; i++) {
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

/**
 * @brief Set the driver unload handler
 * 
 * @param DriverObject The driver object
 * @param UnloadHandler The unload handler function
 * @return NTSTATUS STATUS_SUCCESS or error code
 */
NTSTATUS dispatch_set_unload(PDRIVER_OBJECT DriverObject, 
                           void (*UnloadHandler)(PDRIVER_OBJECT DriverObject)) {
    if (!DriverObject) {
        LOG_ERROR("Cannot set unload handler for NULL driver object");
        return STATUS_INVALID_PARAMETER;
    }
    
    LOG_DEBUG("Setting unload handler %p for driver %p", UnloadHandler, DriverObject);
    
    DriverObject->DriverUnload = UnloadHandler;
    return STATUS_SUCCESS;
}

/**
 * @brief Call the driver's unload handler if registered
 * 
 * @param DriverObject The driver object
 * @return NTSTATUS STATUS_SUCCESS or error code
 */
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
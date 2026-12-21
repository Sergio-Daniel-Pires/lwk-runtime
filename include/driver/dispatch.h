#ifndef DISPATCH_H
#define DISPATCH_H

#include "nt/ntdef.h"
#include "nt/guest_module_registry.h"
#include "driver/driver_entry_env.h"
#include "pe/pe_loader.h"

/**
 * @brief Initialize a driver object's dispatch table
 * 
 * @param DriverObject The driver object to initialize
 */
void dispatch_initialize(PDRIVER_OBJECT DriverObject);
void dispatch_initialize_table(PDRIVER_OBJECT DriverObject);
void dispatch_initialize_loader_profile(PDRIVER_OBJECT DriverObject,
                                         const PE_IMAGE* Image);
void dispatch_initialize_guest_loader_profile(PDRIVER_OBJECT DriverObject,
                                               const PE_IMAGE* Image,
                                               const LWK_MODULE* Module,
                                               const LWK_DRIVER_ENTRY_OBJECTS* Objects);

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
                          PDRIVER_DISPATCH Handler);

/**
 * @brief Lookup a dispatch handler for a specific major function
 * 
 * @param DriverObject The driver object
 * @param MajorFunction The major function code (IRP_MJ_*)
 * @return PDRIVER_DISPATCH The handler function, or NULL if not registered
 */
PDRIVER_DISPATCH dispatch_lookup(PDRIVER_OBJECT DriverObject, int MajorFunction);

/** True when a handler address resolves to modeled guest image code. */
int dispatch_handler_is_guest(PDRIVER_DISPATCH Handler);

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
                     PIRP Irp);

/**
 * @brief Print information about a driver's dispatch table
 * 
 * @param DriverObject The driver object
 */
void dispatch_print_table(PDRIVER_OBJECT DriverObject);

/**
 * @brief Set the driver unload handler
 * 
 * @param DriverObject The driver object
 * @param UnloadHandler The unload handler function
 * @return NTSTATUS STATUS_SUCCESS or error code
 */
NTSTATUS dispatch_set_unload(PDRIVER_OBJECT DriverObject, 
                           PDRIVER_UNLOAD UnloadHandler);

/**
 * @brief Call the driver's unload handler if registered
 * 
 * @param DriverObject The driver object
 * @return NTSTATUS STATUS_SUCCESS or error code
 */
NTSTATUS dispatch_call_unload(PDRIVER_OBJECT DriverObject);

#endif // DISPATCH_H

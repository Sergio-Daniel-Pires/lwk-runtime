#ifndef DEVICE_H
#define DEVICE_H

#include "nt/ntdef.h"

/**
 * @brief Create a new DEVICE_OBJECT
 * 
 * @param DriverObject The driver that owns this device
 * @param DeviceExtensionSize Size of device extension (0 if none)
 * @return PDEVICE_OBJECT Newly created device object, or NULL on failure
 */
PDEVICE_OBJECT device_create(PDRIVER_OBJECT DriverObject, ULONG DeviceExtensionSize);
NTSTATUS device_create_guest(PDRIVER_OBJECT DriverObjectHost,
                             uint64_t DriverObjectGuest,
                             ULONG DeviceExtensionSize,
                             PDEVICE_OBJECT* HostDevice,
                             uint64_t* GuestDevice);

/**
 * @brief Attach a device to a driver's device chain
 * 
 * @param DriverObject The driver to attach the device to
 * @param DeviceObject The device to attach
 * @return NTSTATUS STATUS_SUCCESS or error code
 */
NTSTATUS device_attach_to_driver(PDRIVER_OBJECT DriverObject, PDEVICE_OBJECT DeviceObject);

/**
 * @brief Find a device by driver
 * 
 * @param DriverObject The driver that owns the device
 * @return PDEVICE_OBJECT First device in driver's chain, or NULL if none
 */
PDEVICE_OBJECT device_find_by_driver(PDRIVER_OBJECT DriverObject);

/**
 * @brief Find a device in the global registry
 * 
 * @param predicate Function that returns true for the desired device
 * @param context Context to pass to predicate
 * @return PDEVICE_OBJECT Found device, or NULL if not found
 */
PDEVICE_OBJECT device_find(int (*predicate)(PDEVICE_OBJECT device, void* context), void* context);

/**
 * @brief Destroy a device object
 * 
 * @param DeviceObject The device to destroy
 * @return NTSTATUS STATUS_SUCCESS or error code
 */
NTSTATUS device_destroy(PDEVICE_OBJECT DeviceObject);
NTSTATUS device_destroy_guest(PDEVICE_OBJECT HostDevice, uint64_t GuestDevice);

/**
 * @brief Get the device extension from a device object
 * 
 * @param DeviceObject The device object
 * @return void* Pointer to device extension, or NULL if none
 */
void* device_get_extension(PDEVICE_OBJECT DeviceObject);

/**
 * @brief Print information about all registered devices
 */
void device_print_all(void);

#endif // DEVICE_H

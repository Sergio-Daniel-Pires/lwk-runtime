#include "nt/ntdef.h"
#include "driver/log.h"
#include <stdlib.h>
#include <string.h>

// ============================================
// Global Device Registry (Simple Linked List)
// ============================================

static PDEVICE_OBJECT device_list_head = NULL;

// ============================================
// Device Creation and Management
// ============================================

/**
 * @brief Create a new DEVICE_OBJECT
 * 
 * @param DriverObject The driver that owns this device
 * @param DeviceExtensionSize Size of device extension (0 if none)
 * @return PDEVICE_OBJECT Newly created device object, or NULL on failure
 */
PDEVICE_OBJECT device_create(PDRIVER_OBJECT DriverObject, ULONG DeviceExtensionSize) {
    LOG_DEBUG("Creating device object (extension size: %lu)", DeviceExtensionSize);
    
    // Calculate total size: DEVICE_OBJECT + DeviceExtension
    size_t total_size = sizeof(DEVICE_OBJECT) + DeviceExtensionSize;
    
    // Allocate memory for the device object
    PDEVICE_OBJECT device = (PDEVICE_OBJECT)malloc(total_size);
    if (!device) {
        LOG_ERROR("Failed to allocate memory for device object");
        return NULL;
    }
    
    // Zero out the entire allocation
    memset(device, 0, total_size);
    
    // Initialize basic fields
    device->Type = 3;                     // IO_TYPE_DEVICE
    device->Size = (unsigned short)sizeof(DEVICE_OBJECT);
    device->ReferenceCount = 1;
    device->DriverObject = DriverObject;
    
    // Set device extension pointer if extension was requested
    if (DeviceExtensionSize > 0) {
        device->DeviceExtension = (void*)((uint8_t*)device + sizeof(DEVICE_OBJECT));
        LOG_DEBUG("Device extension allocated at %p", device->DeviceExtension);
    }
    
    // Add to global device list
    device->NextDevice = device_list_head;
    device_list_head = device;
    
    LOG_DEBUG("Device object created at %p", device);
    return device;
}

/**
 * @brief Attach a device to a driver's device chain
 * 
 * @param DriverObject The driver to attach the device to
 * @param DeviceObject The device to attach
 * @return NTSTATUS STATUS_SUCCESS or error code
 */
NTSTATUS device_attach_to_driver(PDRIVER_OBJECT DriverObject, PDEVICE_OBJECT DeviceObject) {
    if (!DriverObject || !DeviceObject) {
        LOG_ERROR("Invalid parameters to device_attach_to_driver");
        return STATUS_INVALID_PARAMETER;
    }
    
    LOG_DEBUG("Attaching device %p to driver %p", DeviceObject, DriverObject);
    
    // Link the device into the driver's device chain
    DeviceObject->NextDevice = DriverObject->DeviceObject;
    DriverObject->DeviceObject = DeviceObject;
    
    return STATUS_SUCCESS;
}

/**
 * @brief Find a device by driver
 * 
 * @param DriverObject The driver that owns the device
 * @return PDEVICE_OBJECT First device in driver's chain, or NULL if none
 */
PDEVICE_OBJECT device_find_by_driver(PDRIVER_OBJECT DriverObject) {
    if (!DriverObject) {
        return NULL;
    }
    
    return DriverObject->DeviceObject;
}

/**
 * @brief Find a device in the global registry
 * 
 * @param predicate Function that returns true for the desired device
 * @param context Context to pass to predicate
 * @return PDEVICE_OBJECT Found device, or NULL if not found
 */
PDEVICE_OBJECT device_find(int (*predicate)(PDEVICE_OBJECT device, void* context), void* context) {
    PDEVICE_OBJECT current = device_list_head;
    
    while (current) {
        if (predicate(current, context)) {
            return current;
        }
        current = current->NextDevice;
    }
    
    return NULL;
}

/**
 * @brief Destroy a device object
 * 
 * @param DeviceObject The device to destroy
 * @return NTSTATUS STATUS_SUCCESS or error code
 */
NTSTATUS device_destroy(PDEVICE_OBJECT DeviceObject) {
    if (!DeviceObject) {
        return STATUS_INVALID_PARAMETER;
    }
    
    LOG_DEBUG("Destroying device object %p", DeviceObject);
    
    // Remove from global device list
    if (device_list_head == DeviceObject) {
        device_list_head = DeviceObject->NextDevice;
    } else {
        PDEVICE_OBJECT prev = device_list_head;
        while (prev && prev->NextDevice != DeviceObject) {
            prev = prev->NextDevice;
        }
        if (prev) {
            prev->NextDevice = DeviceObject->NextDevice;
        }
    }
    
    // Free the device object
    free(DeviceObject);
    
    return STATUS_SUCCESS;
}

/**
 * @brief Get the device extension from a device object
 * 
 * @param DeviceObject The device object
 * @return void* Pointer to device extension, or NULL if none
 */
void* device_get_extension(PDEVICE_OBJECT DeviceObject) {
    if (!DeviceObject) {
        return NULL;
    }
    
    return DeviceObject->DeviceExtension;
}

/**
 * @brief Print information about all registered devices
 */
void device_print_all(void) {
    LOG_INFO("=== Registered Devices ===");
    
    PDEVICE_OBJECT current = device_list_head;
    int count = 0;
    
    while (current) {
        LOG_INFO("Device %d: %p (Driver: %p, Next: %p, Extension: %p)",
                count++, current, current->DriverObject, 
                current->NextDevice, current->DeviceExtension);
        current = current->NextDevice;
    }
    
    if (count == 0) {
        LOG_INFO("No devices registered");
    }
}
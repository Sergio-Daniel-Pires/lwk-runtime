#include "nt/ntdef.h"
#include "driver/log.h"
#include "driver/driver_entry_env.h"
#include "runtime/address_space.h"
#include <stdlib.h>
#include <string.h>

// ============================================
// Global Device Registry (Simple Linked List)
// ============================================

typedef struct _DEVICE_REGISTRY_ENTRY {
    PDEVICE_OBJECT device;
    struct _DEVICE_REGISTRY_ENTRY* next;
} DEVICE_REGISTRY_ENTRY;
static DEVICE_REGISTRY_ENTRY* device_registry;
typedef struct _GUEST_DEVICE_META {
    PDEVICE_OBJECT host_device;
    LWK_GUEST_OBJECT guest_device;
    LWK_GUEST_OBJECT guest_extension;
    struct _GUEST_DEVICE_META* next;
} GUEST_DEVICE_META;
static GUEST_DEVICE_META* guest_devices;
NTSTATUS device_destroy(PDEVICE_OBJECT DeviceObject);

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
    device->DeviceType = 0;
    device->StackSize = 1;
    device->Flags = 0x80;                 // DO_DEVICE_INITIALIZING
    
    // Set device extension pointer if extension was requested
    if (DeviceExtensionSize > 0) {
        device->DeviceExtension = (void*)((uint8_t*)device + sizeof(DEVICE_OBJECT));
        LOG_DEBUG("Device extension allocated at %p", device->DeviceExtension);
    }
    
    DEVICE_REGISTRY_ENTRY* entry = calloc(1, sizeof(*entry));
    if (!entry) {
        free(device);
        return NULL;
    }
    entry->device = device;
    entry->next = device_registry;
    device_registry = entry;
    
    LOG_DEBUG("Device object created at %p", device);
    return device;
}

NTSTATUS device_create_guest(PDRIVER_OBJECT DriverObjectHost,
                             uint64_t DriverObjectGuest,
                             ULONG DeviceExtensionSize,
                             PDEVICE_OBJECT* HostDevice,
                             uint64_t* GuestDevice) {
    PDEVICE_OBJECT host = device_create(DriverObjectHost, DeviceExtensionSize);
    LWK_GUEST_OBJECT guest = {0};
    if (!host) return STATUS_INSUFFICIENT_RESOURCES;
    if (lwk_guest_kernel_alloc(sizeof(*host), 0x10,
                               "IoCreateDevice.DeviceObject", &guest) != 0) {
        device_destroy(host);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    memcpy(guest.host_ptr, host, sizeof(*host));
    PDEVICE_OBJECT guest_device = (PDEVICE_OBJECT)guest.host_ptr;
    guest_device->DriverObject = (PDRIVER_OBJECT)(uintptr_t)DriverObjectGuest;
    guest_device->NextDevice = NULL;
    guest_device->DeviceExtension = NULL;
    if (DeviceExtensionSize) {
        LWK_GUEST_OBJECT extension = {0};
        if (lwk_guest_kernel_alloc(DeviceExtensionSize, 0x10,
                                   "IoCreateDevice.DeviceExtension", &extension) != 0) {
            device_destroy(host);
            lwk_driver_entry_free_object(&guest);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        memcpy(extension.host_ptr, host->DeviceExtension, DeviceExtensionSize);
        guest_device->DeviceExtension = (void*)(uintptr_t)extension.guest_va;
        GUEST_DEVICE_META* meta = calloc(1, sizeof(*meta));
        if (!meta) {
            lwk_driver_entry_free_object(&extension);
            device_destroy(host);
            lwk_driver_entry_free_object(&guest);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        meta->host_device = host;
        meta->guest_device = guest;
        meta->guest_extension = extension;
        meta->next = guest_devices;
        guest_devices = meta;
    } else {
        GUEST_DEVICE_META* meta = calloc(1, sizeof(*meta));
        if (!meta) {
            device_destroy(host);
            lwk_driver_entry_free_object(&guest);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        meta->host_device = host;
        meta->guest_device = guest;
        meta->next = guest_devices;
        guest_devices = meta;
    }
    if (HostDevice) *HostDevice = host;
    if (GuestDevice) *GuestDevice = guest.guest_va;
    return STATUS_SUCCESS;
}

NTSTATUS device_destroy_guest(PDEVICE_OBJECT HostDevice, uint64_t GuestDevice) {
    GUEST_DEVICE_META** link = &guest_devices;
    while (*link) {
        GUEST_DEVICE_META* meta = *link;
        if (meta->host_device == HostDevice && meta->guest_device.guest_va == GuestDevice) {
            *link = meta->next;
            lwk_driver_entry_free_object(&meta->guest_extension);
            lwk_driver_entry_free_object(&meta->guest_device);
            free(meta);
            return device_destroy(HostDevice);
        }
        link = &meta->next;
    }
    return STATUS_OBJECT_NAME_NOT_FOUND;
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
    for (DEVICE_REGISTRY_ENTRY* entry = device_registry; entry; entry = entry->next) {
        if (predicate(entry->device, context)) return entry->device;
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
    DEVICE_REGISTRY_ENTRY** link = &device_registry;
    while (*link && (*link)->device != DeviceObject) link = &(*link)->next;
    if (!*link) return STATUS_OBJECT_NAME_NOT_FOUND;
    DEVICE_REGISTRY_ENTRY* entry = *link;
    *link = entry->next;
    free(entry);
    if (DeviceObject->DriverObject && DeviceObject->DriverObject->DeviceObject == DeviceObject) {
        DeviceObject->DriverObject->DeviceObject = DeviceObject->NextDevice;
    } else if (DeviceObject->DriverObject) {
        PDEVICE_OBJECT current = DeviceObject->DriverObject->DeviceObject;
        while (current && current->NextDevice != DeviceObject) current = current->NextDevice;
        if (current) current->NextDevice = DeviceObject->NextDevice;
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
    
    DEVICE_REGISTRY_ENTRY* entry = device_registry;
    int count = 0;
    
    while (entry) {
        PDEVICE_OBJECT current = entry->device;
        LOG_INFO("Device %d: %p (Driver: %p, Next: %p, Extension: %p)",
                count++, current, current->DriverObject, 
                current->NextDevice, current->DeviceExtension);
        entry = entry->next;
    }
    
    if (count == 0) {
        LOG_INFO("No devices registered");
    }
}

#include "nt/ntdef.h"
#include "nt/nt_file_defs.h"
#include "driver/log.h"
#include "driver/device.h"
#include "driver/driver_entry_env.h"
#include "runtime/address_space.h"
#include "nt/guest_ptr.h"
#include <ctype.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LWK_DEVICE_NAME_MAX 256

// ============================================
// Global Device Registry (Simple Linked List)
// ============================================

typedef struct _DEVICE_REGISTRY_ENTRY {
    PDEVICE_OBJECT device;
    char* name;
    struct _DEVICE_REGISTRY_ENTRY* next;
} DEVICE_REGISTRY_ENTRY;
static DEVICE_REGISTRY_ENTRY* device_registry;

typedef struct _SYMBOLIC_LINK_ENTRY {
    char* link_name;
    char* target_name;
    PDEVICE_OBJECT target_device;
    struct _SYMBOLIC_LINK_ENTRY* next;
} SYMBOLIC_LINK_ENTRY;
static SYMBOLIC_LINK_ENTRY* symbolic_links;

typedef struct _GUEST_DEVICE_META {
    PDEVICE_OBJECT host_device;
    LWK_GUEST_OBJECT guest_device;
    LWK_GUEST_OBJECT guest_extension;
    struct _GUEST_DEVICE_META* next;
} GUEST_DEVICE_META;
static GUEST_DEVICE_META* guest_devices;

#define LWK_MAX_SHUTDOWN_DEVICES 16
typedef struct _SHUTDOWN_DEVICE_ENTRY {
    uint64_t guest_va;
    PDEVICE_OBJECT host_device;
} SHUTDOWN_DEVICE_ENTRY;
static SHUTDOWN_DEVICE_ENTRY g_shutdown_devices[LWK_MAX_SHUTDOWN_DEVICES];
static size_t g_shutdown_device_count;
NTSTATUS device_destroy(PDEVICE_OBJECT DeviceObject);
static void device_drop_shutdown_for_host(PDEVICE_OBJECT host_device);

static char* dup_string(const char* text) {
    if (!text) return NULL;
    size_t length = strlen(text);
    if (length == 0 || length >= LWK_DEVICE_NAME_MAX) return NULL;
    char* copy = (char*)malloc(length + 1);
    if (!copy) return NULL;
    memcpy(copy, text, length + 1);
    return copy;
}

static int ascii_case_equal(const char* a, const char* b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b))
            return 0;
        ++a;
        ++b;
    }
    return *a == '\0' && *b == '\0';
}

static int ascii_prefix_case_equal(const char* text, const char* prefix) {
    if (!text || !prefix) return 0;
    while (*prefix) {
        if (!*text ||
            tolower((unsigned char)*text) != tolower((unsigned char)*prefix))
            return 0;
        ++text;
        ++prefix;
    }
    return 1;
}

/* \??, \DosDevices and the Win32 \\. prefix all address the same object
 * manager directory.  Keep one canonical spelling for links so a link created
 * as \DosDevices\x is found by a \??\x or \\.\x lookup. */
static int canonical_link_name(const char* input, char* output, size_t output_size) {
    if (!input || !output || output_size == 0) return -1;
    const char* rest = input;
    const char* prefix = "\\??\\";
    if (strncmp(input, "\\\\?\\", 4) == 0) {
        rest = input + 4;
    } else if (strncmp(input, "\\??\\", 4) == 0) {
        rest = input + 4;
    } else if (ascii_prefix_case_equal(input, "\\DosDevices\\")) {
        rest = input + 12;
    } else if (strncmp(input, "\\\\.\\", 4) == 0) {
        rest = input + 4;
    } else {
        /* Not a link namespace prefix: keep it verbatim. */
        if (strlen(input) >= output_size) return -1;
        strcpy(output, input);
        return 0;
    }
    int written = snprintf(output, output_size, "%s%s", prefix, rest);
    if (written < 0 || (size_t)written >= output_size) return -1;
    return 0;
}

static DEVICE_REGISTRY_ENTRY* device_entry_lookup(PDEVICE_OBJECT device) {
    for (DEVICE_REGISTRY_ENTRY* entry = device_registry; entry; entry = entry->next)
        if (entry->device == device) return entry;
    return NULL;
}

static int device_is_registered_host(PDEVICE_OBJECT device) {
    return device && device_entry_lookup(device) != NULL;
}

static DEVICE_REGISTRY_ENTRY* device_entry_by_name(const char* name) {
    if (!name || !*name) return NULL;
    for (DEVICE_REGISTRY_ENTRY* entry = device_registry; entry; entry = entry->next) {
        if (entry->name && ascii_case_equal(entry->name, name))
            return entry;
    }
    return NULL;
}

static SYMBOLIC_LINK_ENTRY* symbolic_link_by_canonical(const char* canonical) {
    for (SYMBOLIC_LINK_ENTRY* link = symbolic_links; link; link = link->next) {
        if (ascii_case_equal(link->link_name, canonical)) return link;
    }
    return NULL;
}

static void device_detach_symbolic_links(PDEVICE_OBJECT device) {
    for (SYMBOLIC_LINK_ENTRY* link = symbolic_links; link; link = link->next) {
        if (link->target_device == device) link->target_device = NULL;
    }
}

int device_read_guest_unicode_string(uint64_t guest_unicode_string_va,
                                     char* out, size_t out_size) {
    if (!out || out_size == 0) return -1;
    out[0] = '\0';
    if (!guest_unicode_string_va) return -1;
    guest_ptr_result_t descriptor = runtime_guest_to_host(
        guest_unicode_string_va, sizeof(LWK_GUEST_UNICODE_STRING64),
        GUEST_ACCESS_READ);
    if (!descriptor.host_ptr ||
        descriptor.available_bytes < sizeof(LWK_GUEST_UNICODE_STRING64))
        return -1;
    LWK_GUEST_UNICODE_STRING64 us;
    memcpy(&us, descriptor.host_ptr, sizeof(us));
    const uint16_t* units = NULL;
    size_t count = 0;
    if (lwk_guest_unicode_string_validate(&us, &units, &count) !=
        LWK_STRING_VALID)
        return -1;
    if (count >= out_size) return -1;
    for (size_t i = 0; i < count; ++i) {
        uint16_t ch = units ? units[i] : 0;
        if (ch == 0 || ch > 0x7e) {
            out[i] = (ch == 0 || ch > 0x7f) ? '?' : (char)ch;
        } else if (ch < 0x20) {
            out[i] = '?';
        } else {
            out[i] = (char)ch;
        }
    }
    out[count] = '\0';
    return 0;
}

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
        if (meta->guest_device.guest_va == GuestDevice &&
            (!HostDevice || meta->host_device == HostDevice)) {
            device_unregister_shutdown_notification(GuestDevice);
            *link = meta->next;
            PDEVICE_OBJECT host_device = meta->host_device;
            uint64_t guest_device = meta->guest_device.guest_va;
            lwk_driver_entry_free_object(&meta->guest_extension);
            lwk_driver_entry_free_object(&meta->guest_device);
            free(meta);
            /* The guest-visible DriverObject field holds the guest VA, not
             * the host backing pointer used by device_destroy().  Clear it
             * before destroying the host device so the host chain walk does
             * not dereference a guest address. */
            if (host_device && host_device->DriverObject &&
                host_device->DriverObject->DeviceObject ==
                    (PDEVICE_OBJECT)(uintptr_t)guest_device)
                host_device->DriverObject->DeviceObject = NULL;
            return device_destroy(host_device);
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
    free(entry->name);
    free(entry);
    device_detach_symbolic_links(DeviceObject);
    if (DeviceObject->DriverObject) {
        PDRIVER_OBJECT driver = DeviceObject->DriverObject;
        PDEVICE_OBJECT current = driver->DeviceObject;
        if (current == DeviceObject) {
            driver->DeviceObject = DeviceObject->NextDevice;
        } else if (device_is_registered_host(current)) {
            /* Only walk host pointers.  A guest-visible DriverObject holds a
             * guest device VA; never dereference that as a host pointer. */
            unsigned guard = 0;
            while (current && current->NextDevice != DeviceObject &&
                   device_is_registered_host(current->NextDevice) &&
                   guard++ < 1024u)
                current = current->NextDevice;
            if (current && current->NextDevice == DeviceObject)
                current->NextDevice = DeviceObject->NextDevice;
        }
    }
    
    /* Free the device object */
    device_drop_shutdown_for_host(DeviceObject);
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
        LOG_INFO("Device %d: %s %p (Driver: %p, Next: %p, Extension: %p)",
                count++, entry->name ? entry->name : "<unnamed>", current,
                current->DriverObject, current->NextDevice,
                current->DeviceExtension);
        entry = entry->next;
    }
    
    if (count == 0) {
        LOG_INFO("No devices registered");
    }
}

const char* device_get_name(PDEVICE_OBJECT DeviceObject) {
    DEVICE_REGISTRY_ENTRY* entry = device_entry_lookup(DeviceObject);
    return entry ? entry->name : NULL;
}

NTSTATUS device_set_name(PDEVICE_OBJECT DeviceObject, const char* Name) {
    if (!DeviceObject || !Name || !*Name) return STATUS_INVALID_PARAMETER;
    if (strlen(Name) >= LWK_DEVICE_NAME_MAX) return STATUS_INVALID_PARAMETER;
    DEVICE_REGISTRY_ENTRY* entry = device_entry_lookup(DeviceObject);
    if (!entry) return STATUS_OBJECT_NAME_NOT_FOUND;
    for (DEVICE_REGISTRY_ENTRY* other = device_registry; other; other = other->next) {
        if (other != entry && other->name && ascii_case_equal(other->name, Name))
            return STATUS_OBJECT_NAME_COLLISION;
    }
    char* copy = dup_string(Name);
    if (!copy) return STATUS_INSUFFICIENT_RESOURCES;
    free(entry->name);
    entry->name = copy;
    return STATUS_SUCCESS;
}

PDEVICE_OBJECT device_find_by_name(const char* Name) {
    if (!Name || !*Name) return NULL;
    DEVICE_REGISTRY_ENTRY* entry = device_entry_by_name(Name);
    if (entry) return entry->device;

    char canonical[LWK_DEVICE_NAME_MAX];
    if (canonical_link_name(Name, canonical, sizeof(canonical)) != 0) return NULL;
    SYMBOLIC_LINK_ENTRY* link = symbolic_link_by_canonical(canonical);
    if (!link) return NULL;
    if (link->target_device)
        return link->target_device;
    if (!link->target_name) return NULL;
    entry = device_entry_by_name(link->target_name);
    if (entry) {
        link->target_device = entry->device;
        return entry->device;
    }
    return NULL;
}

PDEVICE_OBJECT device_resolve_name(const char* Name, char* ResolvedTarget,
                                   size_t ResolvedTargetSize) {
    if (ResolvedTarget && ResolvedTargetSize) ResolvedTarget[0] = '\0';
    if (!Name || !*Name) return NULL;
    DEVICE_REGISTRY_ENTRY* entry = device_entry_by_name(Name);
    if (entry) {
        if (ResolvedTarget && ResolvedTargetSize && entry->name)
            snprintf(ResolvedTarget, ResolvedTargetSize, "%s", entry->name);
        return entry->device;
    }
    char canonical[LWK_DEVICE_NAME_MAX];
    if (canonical_link_name(Name, canonical, sizeof(canonical)) != 0) return NULL;
    SYMBOLIC_LINK_ENTRY* link = symbolic_link_by_canonical(canonical);
    if (!link) return NULL;
    if (!link->target_name) return NULL;
    if (ResolvedTarget && ResolvedTargetSize)
        snprintf(ResolvedTarget, ResolvedTargetSize, "%s", link->target_name);
    entry = device_entry_by_name(link->target_name);
    if (entry) link->target_device = entry->device;
    return entry ? entry->device : NULL;
}

NTSTATUS device_create_symbolic_link(const char* LinkName,
                                     const char* TargetName) {
    if (!LinkName || !*LinkName || !TargetName || !*TargetName)
        return STATUS_INVALID_PARAMETER;
    char canonical[LWK_DEVICE_NAME_MAX];
    if (canonical_link_name(LinkName, canonical, sizeof(canonical)) != 0)
        return STATUS_INVALID_PARAMETER;
    if (symbolic_link_by_canonical(canonical))
        return STATUS_OBJECT_NAME_COLLISION;
    SYMBOLIC_LINK_ENTRY* link = (SYMBOLIC_LINK_ENTRY*)calloc(1, sizeof(*link));
    if (!link) return STATUS_INSUFFICIENT_RESOURCES;
    link->link_name = dup_string(canonical);
    link->target_name = dup_string(TargetName);
    if (!link->link_name || !link->target_name) {
        free(link->link_name);
        free(link->target_name);
        free(link);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    DEVICE_REGISTRY_ENTRY* target = device_entry_by_name(TargetName);
    if (target) link->target_device = target->device;
    link->next = symbolic_links;
    symbolic_links = link;
    return STATUS_SUCCESS;
}

NTSTATUS device_delete_symbolic_link(const char* LinkName) {
    if (!LinkName || !*LinkName) return STATUS_INVALID_PARAMETER;
    char canonical[LWK_DEVICE_NAME_MAX];
    if (canonical_link_name(LinkName, canonical, sizeof(canonical)) != 0)
        return STATUS_INVALID_PARAMETER;
    SYMBOLIC_LINK_ENTRY** cursor = &symbolic_links;
    while (*cursor) {
        SYMBOLIC_LINK_ENTRY* link = *cursor;
        if (ascii_case_equal(link->link_name, canonical)) {
            *cursor = link->next;
            free(link->link_name);
            free(link->target_name);
            free(link);
            return STATUS_SUCCESS;
        }
        cursor = &link->next;
    }
    return STATUS_OBJECT_NAME_NOT_FOUND;
}

uint64_t device_get_guest_address(PDEVICE_OBJECT DeviceObject) {
    for (GUEST_DEVICE_META* meta = guest_devices; meta; meta = meta->next) {
        if (meta->host_device == DeviceObject) return meta->guest_device.guest_va;
    }
    return 0;
}

size_t device_count(void) {
    size_t count = 0;
    for (DEVICE_REGISTRY_ENTRY* entry = device_registry; entry; entry = entry->next)
        ++count;
    return count;
}

PDEVICE_OBJECT device_at(size_t Index) {
    size_t i = 0;
    for (DEVICE_REGISTRY_ENTRY* entry = device_registry; entry; entry = entry->next) {
        if (i++ == Index) return entry->device;
    }
    return NULL;
}

size_t device_symbolic_link_count(void) {
    size_t count = 0;
    for (SYMBOLIC_LINK_ENTRY* link = symbolic_links; link; link = link->next)
        ++count;
    return count;
}

int device_symbolic_link_at(size_t Index, const char** LinkName,
                            const char** TargetName,
                            PDEVICE_OBJECT* TargetDevice) {
    size_t i = 0;
    for (SYMBOLIC_LINK_ENTRY* link = symbolic_links; link; link = link->next) {
        if (i++ != Index) continue;
        if (LinkName) *LinkName = link->link_name;
        if (TargetName) *TargetName = link->target_name;
        if (TargetDevice) *TargetDevice = link->target_device;
        return 0;
    }
    return -1;
}

void device_namespace_reset(void) {
    /* Clear shutdown registrations before destroying host devices so no
     * entry holds a pointer into freed memory. */
    device_shutdown_notification_reset();
    while (device_registry) {
        PDEVICE_OBJECT device = device_registry->device;
        /* Do not recurse through symbolic links during teardown. */
        device_destroy(device);
    }
    while (symbolic_links) {
        SYMBOLIC_LINK_ENTRY* link = symbolic_links;
        symbolic_links = link->next;
        free(link->link_name);
        free(link->target_name);
        free(link);
    }
}

NTSTATUS device_register_shutdown_notification(uint64_t GuestDeviceObject) {
    if (!GuestDeviceObject) return STATUS_INVALID_PARAMETER;
    for (size_t i = 0; i < g_shutdown_device_count; ++i) {
        if (g_shutdown_devices[i].guest_va == GuestDeviceObject) {
            if (g_shutdown_devices[i].host_device)
                g_shutdown_devices[i].host_device->Flags |= 0x00000800u;
            return STATUS_SUCCESS;
        }
    }
    if (g_shutdown_device_count >= LWK_MAX_SHUTDOWN_DEVICES)
        return STATUS_INSUFFICIENT_RESOURCES;
    PDEVICE_OBJECT host = NULL;
    for (GUEST_DEVICE_META* meta = guest_devices; meta; meta = meta->next) {
        if (meta->guest_device.guest_va == GuestDeviceObject) {
            host = meta->host_device;
            break;
        }
    }
    if (host) host->Flags |= 0x00000800u; /* DO_SHUTDOWN_REGISTERED */
    SHUTDOWN_DEVICE_ENTRY* entry =
        &g_shutdown_devices[g_shutdown_device_count++];
    entry->guest_va = GuestDeviceObject;
    entry->host_device = host;
    return STATUS_SUCCESS;
}

void device_unregister_shutdown_notification(uint64_t GuestDeviceObject) {
    for (size_t i = 0; i < g_shutdown_device_count; ++i) {
        if (g_shutdown_devices[i].guest_va != GuestDeviceObject) continue;
        if (g_shutdown_devices[i].host_device)
            g_shutdown_devices[i].host_device->Flags &= ~0x00000800u;
        g_shutdown_devices[i] = g_shutdown_devices[g_shutdown_device_count - 1];
        --g_shutdown_device_count;
        return;
    }
}

void device_shutdown_notification_reset(void) {
    for (size_t i = 0; i < g_shutdown_device_count; ++i) {
        if (g_shutdown_devices[i].host_device)
            g_shutdown_devices[i].host_device->Flags &= ~0x00000800u;
    }
    g_shutdown_device_count = 0;
    memset(g_shutdown_devices, 0, sizeof(g_shutdown_devices));
}

static void device_drop_shutdown_for_host(PDEVICE_OBJECT host_device) {
    size_t i = 0;
    while (i < g_shutdown_device_count) {
        if (g_shutdown_devices[i].host_device != host_device) {
            ++i;
            continue;
        }
        g_shutdown_devices[i] =
            g_shutdown_devices[g_shutdown_device_count - 1];
        --g_shutdown_device_count;
    }
}

size_t device_shutdown_notification_count(void) {
    return g_shutdown_device_count;
}

int device_shutdown_notification_at(size_t Index, uint64_t* GuestDeviceObject,
                                    PDEVICE_OBJECT* HostDeviceObject) {
    if (Index >= g_shutdown_device_count) return -1;
    if (GuestDeviceObject)
        *GuestDeviceObject = g_shutdown_devices[Index].guest_va;
    if (HostDeviceObject)
        *HostDeviceObject = g_shutdown_devices[Index].host_device;
    return 0;
}

NTSTATUS device_file_object_create(PDEVICE_OBJECT DeviceObject,
                                   LWK_GUEST_OBJECT* OutObject) {
    if (!DeviceObject || !OutObject) return STATUS_INVALID_PARAMETER;
    memset(OutObject, 0, sizeof(*OutObject));
    if (lwk_guest_kernel_alloc(sizeof(LWK_DEVICE_FILE_OBJECT), 0x10,
                               "DeviceFileObject", OutObject) != 0)
        return STATUS_INSUFFICIENT_RESOURCES;
    LWK_DEVICE_FILE_OBJECT* file =
        (LWK_DEVICE_FILE_OBJECT*)OutObject->host_ptr;
    memset(file, 0, sizeof(*file));
    file->Type = 5;
    file->Size = (uint16_t)sizeof(*file);
    uint64_t device_guest = device_get_guest_address(DeviceObject);
    file->DeviceObject = (void*)(uintptr_t)(device_guest
        ? device_guest : (uint64_t)(uintptr_t)DeviceObject);
    /* Default CreateFile(GENERIC_READ|GENERIC_WRITE, share all) access. */
    file->ReadAccess = 1;
    file->WriteAccess = 1;
    file->SharedRead = 1;
    file->SharedWrite = 1;
    file->SharedDelete = 1;
    return STATUS_SUCCESS;
}

void device_file_object_destroy(LWK_GUEST_OBJECT* Object) {
    if (Object) lwk_driver_entry_free_object(Object);
}

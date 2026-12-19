#ifndef DEVICE_H
#define DEVICE_H

#include "nt/ntdef.h"
#include "driver/driver_entry_env.h"
#include <stddef.h>
#include <stdint.h>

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

/* Windows x64 FILE_OBJECT prefix needed when a guest driver receives
 * IRP_MJ_CREATE/DEVICE_CONTROL/CLOSE for a device.  This is a device-open
 * file object, distinct from the simplified FS FILE_OBJECT used by fs_core. */
typedef struct _LWK_DEVICE_FILE_OBJECT {
    uint16_t Type;                       /* +0x00 */
    uint16_t Size;                       /* +0x02 */
    uint32_t Reserved04;                 /* +0x04 */
    void* DeviceObject;                  /* +0x08 */
    void* Vpb;                           /* +0x10 */
    void* FsContext;                     /* +0x18 */
    void* FsContext2;                    /* +0x20 */
    void* SectionObjectPointer;          /* +0x28 */
    void* PrivateCacheMap;               /* +0x30 */
    int32_t FinalStatus;                 /* +0x38 */
    uint32_t Reserved3c;                 /* +0x3c */
    void* RelatedFileObject;             /* +0x40 */
    uint8_t LockOperation;               /* +0x48 */
    uint8_t DeletePending;               /* +0x49 */
    uint8_t ReadAccess;                  /* +0x4a */
    uint8_t WriteAccess;                 /* +0x4b */
    uint8_t DeleteAccess;                /* +0x4c */
    uint8_t SharedRead;                  /* +0x4d */
    uint8_t SharedWrite;                 /* +0x4e */
    uint8_t SharedDelete;                /* +0x4f */
    uint32_t Flags;                      /* +0x50 */
    uint32_t Reserved54;                 /* +0x54 */
    UNICODE_STRING FileName;             /* +0x58 */
    uint8_t Tail[0xE0 - 0x68];           /* +0x68..+0xdf */
} LWK_DEVICE_FILE_OBJECT;
_Static_assert(sizeof(LWK_DEVICE_FILE_OBJECT) == 0xE0,
               "LWK_DEVICE_FILE_OBJECT size mismatch");
_Static_assert(offsetof(LWK_DEVICE_FILE_OBJECT, DeviceObject) == 0x08,
               "DeviceObject offset mismatch");
_Static_assert(offsetof(LWK_DEVICE_FILE_OBJECT, FsContext) == 0x18,
               "FsContext offset mismatch");
_Static_assert(offsetof(LWK_DEVICE_FILE_OBJECT, FsContext2) == 0x20,
               "FsContext2 offset mismatch");
_Static_assert(offsetof(LWK_DEVICE_FILE_OBJECT, FileName) == 0x58,
               "FileName offset mismatch");

NTSTATUS device_file_object_create(PDEVICE_OBJECT DeviceObject,
                                   LWK_GUEST_OBJECT* OutObject);
void device_file_object_destroy(LWK_GUEST_OBJECT* Object);

/* Named device / symbolic-link namespace (I/O manager identity). */
const char* device_get_name(PDEVICE_OBJECT DeviceObject);
NTSTATUS device_set_name(PDEVICE_OBJECT DeviceObject, const char* Name);
PDEVICE_OBJECT device_find_by_name(const char* Name);
PDEVICE_OBJECT device_resolve_name(const char* Name, char* ResolvedTarget,
                                   size_t ResolvedTargetSize);
NTSTATUS device_create_symbolic_link(const char* LinkName,
                                     const char* TargetName);
NTSTATUS device_delete_symbolic_link(const char* LinkName);
uint64_t device_get_guest_address(PDEVICE_OBJECT DeviceObject);
int device_read_guest_unicode_string(uint64_t GuestUnicodeStringVa,
                                     char* Out, size_t OutSize);
size_t device_count(void);
PDEVICE_OBJECT device_at(size_t Index);
size_t device_symbolic_link_count(void);
int device_symbolic_link_at(size_t Index, const char** LinkName,
                            const char** TargetName,
                            PDEVICE_OBJECT* TargetDevice);
void device_namespace_reset(void);

/* Shutdown notifications: devices registered with
 * IoRegisterShutdownNotification must receive IRP_MJ_SHUTDOWN. */
NTSTATUS device_register_shutdown_notification(uint64_t GuestDeviceObject);
void device_unregister_shutdown_notification(uint64_t GuestDeviceObject);
void device_shutdown_notification_reset(void);
size_t device_shutdown_notification_count(void);
int device_shutdown_notification_at(size_t Index, uint64_t* GuestDeviceObject,
                                    PDEVICE_OBJECT* HostDeviceObject);

#endif // DEVICE_H

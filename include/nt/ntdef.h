#ifndef NTDEF_H
#define NTDEF_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

// ============================================
// Base NT Types
// ============================================
typedef void* PVOID;
typedef uint32_t ULONG;
typedef uint16_t USHORT;
typedef uint8_t  UCHAR;
typedef int32_t  LONG;
typedef int32_t  NTSTATUS;
typedef uint64_t UINT64;
typedef uint64_t SIZE_T;

#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)

// ============================================
// Common NTSTATUS Codes
// ============================================
#define STATUS_SUCCESS                  0x00000000L
#define STATUS_NOT_IMPLEMENTED          0xC0000002L
#define STATUS_INVALID_PARAMETER        0xC000000DL
#define STATUS_INSUFFICIENT_RESOURCES   0xC000009AL
#define STATUS_OBJECT_NAME_NOT_FOUND    0xC0000034L

// ============================================
// NT Strings (UTF-16)
// ============================================
typedef struct _UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    uint16_t* Buffer;
} UNICODE_STRING, *PUNICODE_STRING;

// ============================================
// IRP Major Function Codes
// ============================================
#define IRP_MJ_CREATE                   0x00
#define IRP_MJ_CLOSE                    0x02
#define IRP_MJ_READ                     0x03
#define IRP_MJ_WRITE                    0x04
#define IRP_MJ_DEVICE_CONTROL           0x0E
#define IRP_MJ_INTERNAL_DEVICE_CONTROL  0x0F
#define IRP_MJ_SHUTDOWN                 0x10
#define IRP_MJ_CLEANUP                  0x12
#define IRP_MJ_MAXIMUM_FUNCTION         28

// ============================================
// Device Object Structure
// ============================================
struct _DEVICE_OBJECT {
    short Type;
    unsigned short Size;
    long ReferenceCount;
    struct _DRIVER_OBJECT* DriverObject;
    struct _DEVICE_OBJECT* NextDevice;
    struct _DEVICE_OBJECT* AttachedDevice;
    void* DeviceExtension;
    unsigned long Flags;
    unsigned long Characteristics;
};

typedef struct _DEVICE_OBJECT DEVICE_OBJECT, *PDEVICE_OBJECT;

// ============================================
// IRP Structure (Minimal)
// ============================================
struct _IRP {
    short Type;
    unsigned short Size;
    void* MdlAddress;
    void* UserBuffer;
    union {
        struct {
            long Status;
            unsigned long Information;
        } IoStatus;
    };
    char StackCount;
    char CurrentLocation;
    char Cancel;
    char CancelIrql;
    void* Tail;
};

typedef struct _IRP IRP, *PIRP;

// ============================================
// Driver Dispatch Function Type
// ============================================
typedef NTSTATUS (*PDRIVER_DISPATCH)(PDEVICE_OBJECT DeviceObject, PIRP Irp);

// ============================================
// Driver Object Structure
// ============================================
struct _DRIVER_OBJECT {
    short Type;
    unsigned short Size;
    PDEVICE_OBJECT DeviceObject;           // First device in driver's device chain
    unsigned long Flags;
    PVOID DriverStart;
    ULONG DriverSize;
    PVOID DriverSection;
    PVOID DriverExtension;
    PUNICODE_STRING DriverName;
    PDRIVER_DISPATCH MajorFunction[IRP_MJ_MAXIMUM_FUNCTION];
    void (*DriverUnload)(struct _DRIVER_OBJECT* DriverObject);
};

typedef struct _DRIVER_OBJECT DRIVER_OBJECT, *PDRIVER_OBJECT;

#endif

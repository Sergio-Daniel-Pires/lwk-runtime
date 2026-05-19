#ifndef NTDEF_H
#define NTDEF_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <winternl.h>  /* UNICODE_STRING, NTSTATUS */
/* MinGW may define UNICODE_STRING as a struct, not a macro */
#endif

// ============================================
// Base NT Types
// ============================================
typedef void* PVOID;
#ifndef _WIN32
typedef uint32_t ULONG;
typedef uint16_t USHORT;
typedef uint8_t  UCHAR;
typedef int32_t  LONG;
typedef int32_t  NTSTATUS;
typedef struct _UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    uint16_t* Buffer;
} UNICODE_STRING, *PUNICODE_STRING;
#endif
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
#define STATUS_INVALID_DEVICE_REQUEST    0xC0000010L
#define STATUS_BUFFER_TOO_SMALL          0xC0000023L
#define STATUS_ACCESS_VIOLATION          0xC0000005L
#define STATUS_ACCESS_DENIED            0xC0000022L
#define STATUS_INFO_LENGTH_MISMATCH     0xC0000004L
#define STATUS_INVALID_INFO_CLASS       0xC0000003L
#define STATUS_UNSUCCESSFUL              0xC0000001L
#define STATUS_INVALID_HANDLE            0xC0000008L
#define STATUS_NOT_SUPPORTED            0xC00000BBL
#define STATUS_OBJECT_TYPE_MISMATCH      0xC0000024L

// ============================================
// NT Strings (UTF-16)
// ============================================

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
// IOCTL helpers
// ============================================
#define METHOD_BUFFERED                 0
#define METHOD_IN_DIRECT                1
#define METHOD_OUT_DIRECT               2
#define METHOD_NEITHER                  3

#define IOCTL_METHOD(code)              ((code) & 0x3)

// ============================================
// I/O Status Block
// ============================================
#ifndef _WIN32
typedef struct _IO_STATUS_BLOCK {
    NTSTATUS Status;                     // +0x00 (4 bytes)
    // 4 bytes padding
    uint64_t Information;                // +0x08 (ULONG_PTR on x64)
} IO_STATUS_BLOCK, *PIO_STATUS_BLOCK;
#endif

// Forward declarations for mutual references
struct _DEVICE_OBJECT;
typedef struct _DEVICE_OBJECT DEVICE_OBJECT, *PDEVICE_OBJECT;
struct _IRP;
typedef struct _IRP IRP, *PIRP;

// ============================================
// I/O Stack Location
// ============================================
typedef struct _IO_STACK_LOCATION {
    UCHAR  MajorFunction;                // +0x00
    UCHAR  MinorFunction;                // +0x01
    UCHAR  Flags;                        // +0x02
    UCHAR  Control;                      // +0x03
    uint8_t _pad04[4];                   // +0x04

    ULONG OutputBufferLength;            // +0x08
    uint8_t _pad0C[4];                   // +0x0C

    ULONG InputBufferLength;             // +0x10
    uint8_t _pad14[4];                   // +0x14

    ULONG IoControlCode;                 // +0x18
    uint8_t _pad1C[4];                   // +0x1C

    PDEVICE_OBJECT DeviceObject;         // +0x20
    PVOID FileObject;                    // +0x28
    PVOID CompletionRoutine;             // +0x30
    PVOID Context;                       // +0x38
} IO_STACK_LOCATION, *PIO_STACK_LOCATION;

_Static_assert(offsetof(IO_STACK_LOCATION, OutputBufferLength) == 0x08, "OutputBufferLength offset mismatch");
_Static_assert(offsetof(IO_STACK_LOCATION, InputBufferLength) == 0x10, "InputBufferLength offset mismatch");
_Static_assert(offsetof(IO_STACK_LOCATION, IoControlCode) == 0x18, "IoControlCode offset mismatch");
_Static_assert(offsetof(IO_STACK_LOCATION, DeviceObject) == 0x20, "DeviceObject offset mismatch");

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
// IRP Overlay and Tail
// ============================================
typedef struct _IRP_OVERLAY {
    uint8_t _pad[64];                    // skip KDEVICE_QUEUE_ENTRY + DriverContext[4]
    PIO_STACK_LOCATION CurrentStackLocation;
} IRP_OVERLAY;

typedef union _IRP_TAIL {
    IRP_OVERLAY Overlay;
} IRP_TAIL;

// ============================================
// IRP Structure (Windows x64 compatible layout)
// ============================================
struct _IRP {
    short Type;                          // +0x00
    unsigned short Size;                 // +0x02
    uint8_t _pad04[4];                   // +0x04
    void* MdlAddress;                    // +0x08
    ULONG Flags;                         // +0x10
    uint8_t _pad14[4];                   // +0x14
    union {                              // +0x18
        void* SystemBuffer;
    } AssociatedIrp;
    uint8_t _pad20[16];                  // +0x20 (LIST_ENTRY ThreadListEntry)
    IO_STATUS_BLOCK IoStatus;            // +0x30
    char RequestorMode;                  // +0x40
    char PendingReturned;                // +0x41
    char StackCount;                     // +0x42
    char CurrentLocation;                // +0x43
    char Cancel;                         // +0x44
    char CancelIrql;                     // +0x45
    uint8_t _pad46[2];                   // +0x46
    void* UserIosb;                      // +0x48
    void* UserEvent;                     // +0x50
    uint8_t _pad58[16];                  // +0x58 (union Overlay)
    void* CancelRoutine;                 // +0x68
    void* UserBuffer;                    // +0x70
    IRP_TAIL Tail;                       // +0x78
    void* RuntimeContext;                 // runtime-only metadata pointer
};

typedef struct _IRP IRP, *PIRP;

// Compile-time offset validation
_Static_assert(offsetof(struct _IRP, AssociatedIrp) == 0x18, "IRP AssociatedIrp offset mismatch");
_Static_assert(offsetof(struct _IRP, UserBuffer) == 0x70, "IRP UserBuffer offset mismatch");
_Static_assert(offsetof(struct _IRP, StackCount) == 0x42, "IRP StackCount offset mismatch");
_Static_assert(offsetof(struct _IRP, CurrentLocation) == 0x43, "IRP CurrentLocation offset mismatch");
_Static_assert(offsetof(struct _IRP, Tail.Overlay.CurrentStackLocation) == 0xB8, "IRP CurrentStackLocation offset mismatch");

// ============================================
// Driver Dispatch Function Type
// ============================================
typedef NTSTATUS (__attribute__((ms_abi)) *PDRIVER_DISPATCH)(PDEVICE_OBJECT DeviceObject, PIRP Irp);

// ============================================
// Driver Object Structure
// ============================================
struct _DRIVER_OBJECT {
    short Type;
    unsigned short Size;
    PDEVICE_OBJECT DeviceObject;
    unsigned long Flags;
    PVOID DriverStart;
    ULONG DriverSize;
    PVOID DriverSection;
    PVOID DriverExtension;
    UNICODE_STRING DriverName;
    PUNICODE_STRING HardwareDatabase;
    PVOID FastIoDispatch;
    NTSTATUS (__attribute__((ms_abi)) *DriverInit)(struct _DRIVER_OBJECT* DriverObject, PUNICODE_STRING RegistryPath);
    void (__attribute__((ms_abi)) *DriverStartIo)(PDEVICE_OBJECT DeviceObject, PIRP Irp);
    void (__attribute__((ms_abi)) *DriverUnload)(struct _DRIVER_OBJECT* DriverObject);
    PDRIVER_DISPATCH MajorFunction[IRP_MJ_MAXIMUM_FUNCTION];
};

typedef struct _DRIVER_OBJECT DRIVER_OBJECT, *PDRIVER_OBJECT;
typedef NTSTATUS (__attribute__((ms_abi)) *PDRIVER_INITIALIZE)(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath);
typedef void (__attribute__((ms_abi)) *PDRIVER_STARTIO)(PDEVICE_OBJECT DeviceObject, PIRP Irp);
typedef void (__attribute__((ms_abi)) *PDRIVER_UNLOAD)(PDRIVER_OBJECT DriverObject);

#endif

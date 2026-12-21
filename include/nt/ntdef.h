#ifndef NTDEF_H
#define NTDEF_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "nt/abi_x64.h"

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
typedef uint16_t WCHAR;
typedef WCHAR* PWSTR;
typedef const WCHAR* PCWSTR;
typedef uint32_t ULONG;
typedef uint16_t USHORT;
typedef uint8_t  UCHAR;
typedef int32_t  LONG;
typedef int32_t  NTSTATUS;
typedef struct _UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR* Buffer;
} UNICODE_STRING, *PUNICODE_STRING;
#endif
#ifdef _WIN32
_Static_assert(sizeof(WCHAR) == 2, "Windows WCHAR must be 16-bit");
#else
_Static_assert(sizeof(WCHAR) == 2, "guest WCHAR must be 16-bit");
#endif
typedef uint64_t UINT64;
typedef uint64_t SIZE_T;

#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)

// ============================================
// Common NTSTATUS Codes
// ============================================
#define NTSTATUS_VALUE(v) ((NTSTATUS)(int32_t)(UINT32_C(v)))
#define STATUS_SUCCESS                  NTSTATUS_VALUE(0x00000000)
#define STATUS_PENDING                  NTSTATUS_VALUE(0x00000103)
#define STATUS_NOT_IMPLEMENTED          NTSTATUS_VALUE(0xC0000002)
#define STATUS_INVALID_PARAMETER        NTSTATUS_VALUE(0xC000000D)
#define STATUS_INSUFFICIENT_RESOURCES   NTSTATUS_VALUE(0xC000009A)
#define STATUS_OBJECT_NAME_NOT_FOUND    NTSTATUS_VALUE(0xC0000034)
#define STATUS_PROCEDURE_NOT_FOUND      NTSTATUS_VALUE(0xC000007A)
#define STATUS_INVALID_IMAGE_HASH       NTSTATUS_VALUE(0xC0000428)
#define STATUS_INVALID_DEVICE_REQUEST   NTSTATUS_VALUE(0xC0000010)
#define STATUS_BUFFER_TOO_SMALL          NTSTATUS_VALUE(0xC0000023)
#define STATUS_ACCESS_VIOLATION          NTSTATUS_VALUE(0xC0000005)
#define STATUS_ACCESS_DENIED             NTSTATUS_VALUE(0xC0000022)
#define STATUS_INFO_LENGTH_MISMATCH      NTSTATUS_VALUE(0xC0000004)
#define STATUS_INVALID_INFO_CLASS        NTSTATUS_VALUE(0xC0000003)
#define STATUS_UNSUCCESSFUL              NTSTATUS_VALUE(0xC0000001)
#define STATUS_INVALID_HANDLE            NTSTATUS_VALUE(0xC0000008)
#define STATUS_INVALID_CID               NTSTATUS_VALUE(0xC000000B)
#define STATUS_NOT_SUPPORTED             NTSTATUS_VALUE(0xC00000BB)
#define STATUS_OBJECT_TYPE_MISMATCH      NTSTATUS_VALUE(0xC0000024)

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
#define IRP_MJ_MAXIMUM_FUNCTION         0x1B
#define IRP_MJ_FUNCTION_COUNT           (IRP_MJ_MAXIMUM_FUNCTION + 1)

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

    PVOID Type3InputBuffer;              // +0x20
    PDEVICE_OBJECT DeviceObject;         // +0x28
    PVOID FileObject;                    // +0x30
    PVOID CompletionRoutine;             // +0x38
    PVOID Context;                       // +0x40
} IO_STACK_LOCATION, *PIO_STACK_LOCATION;

_Static_assert(offsetof(IO_STACK_LOCATION, OutputBufferLength) == 0x08, "OutputBufferLength offset mismatch");
_Static_assert(offsetof(IO_STACK_LOCATION, InputBufferLength) == 0x10, "InputBufferLength offset mismatch");
_Static_assert(offsetof(IO_STACK_LOCATION, IoControlCode) == 0x18, "IoControlCode offset mismatch");
_Static_assert(offsetof(IO_STACK_LOCATION, Type3InputBuffer) == 0x20, "Type3InputBuffer offset mismatch");
_Static_assert(offsetof(IO_STACK_LOCATION, DeviceObject) == 0x28, "DeviceObject offset mismatch");
_Static_assert(offsetof(IO_STACK_LOCATION, FileObject) == 0x30, "FileObject offset mismatch");
_Static_assert(offsetof(IO_STACK_LOCATION, CompletionRoutine) == 0x38, "CompletionRoutine offset mismatch");
_Static_assert(offsetof(IO_STACK_LOCATION, Context) == 0x40, "Context offset mismatch");
_Static_assert(sizeof(IO_STACK_LOCATION) == 0x48, "IO_STACK_LOCATION size mismatch");

// ============================================
// Device Object Structure
// ============================================
struct _DEVICE_OBJECT {
    USHORT Type;
    USHORT Size;
    LONG ReferenceCount;
    struct _DRIVER_OBJECT* DriverObject;
    struct _DEVICE_OBJECT* NextDevice;
    struct _DEVICE_OBJECT* AttachedDevice;
    PVOID CurrentIrp;
    PVOID Timer;
    ULONG Flags;
    ULONG Characteristics;
    PVOID Vpb;
    PVOID DeviceExtension;
    ULONG DeviceType;
    UCHAR StackSize;
    UCHAR _pad4D[3];
    ULONG QueueState;
    ULONG AlignmentRequirement;
    PVOID DeviceQueue;
    PVOID Dpc;
    ULONG ActiveThreadCount;
    ULONG _pad88;
    PVOID SecurityDescriptor;
    PVOID DeviceLock;
    USHORT SectorSize;
    UCHAR Spare1;
    UCHAR _pad113;
    PVOID DeviceObjectExtension;
    PVOID Reserved;
};

typedef struct _DEVICE_OBJECT DEVICE_OBJECT, *PDEVICE_OBJECT;

_Static_assert(offsetof(DEVICE_OBJECT, Flags) == 0x30, "DEVICE_OBJECT Flags offset mismatch");
_Static_assert(offsetof(DEVICE_OBJECT, Vpb) == 0x38, "DEVICE_OBJECT Vpb offset mismatch");
_Static_assert(offsetof(DEVICE_OBJECT, DeviceExtension) == 0x40, "DEVICE_OBJECT DeviceExtension offset mismatch");
_Static_assert(offsetof(DEVICE_OBJECT, DeviceType) == 0x48, "DEVICE_OBJECT DeviceType offset mismatch");
_Static_assert(offsetof(DEVICE_OBJECT, StackSize) == 0x4C, "DEVICE_OBJECT StackSize offset mismatch");
_Static_assert(offsetof(DEVICE_OBJECT, DeviceQueue) == 0x58, "DEVICE_OBJECT DeviceQueue offset mismatch");

// ============================================
// IRP Overlay and Tail
// ============================================
typedef struct _IRP_OVERLAY {
    uint8_t _pad[64];                    // KDEVICE_QUEUE_ENTRY + DriverContext[4]
    PIO_STACK_LOCATION CurrentStackLocation;
    PVOID OriginalFileObject;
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
};

typedef struct _IRP IRP, *PIRP;

// Compile-time offset validation
_Static_assert(offsetof(struct _IRP, AssociatedIrp) == 0x18, "IRP AssociatedIrp offset mismatch");
_Static_assert(offsetof(struct _IRP, UserBuffer) == 0x70, "IRP UserBuffer offset mismatch");
_Static_assert(offsetof(struct _IRP, StackCount) == 0x42, "IRP StackCount offset mismatch");
_Static_assert(offsetof(struct _IRP, CurrentLocation) == 0x43, "IRP CurrentLocation offset mismatch");
_Static_assert(offsetof(struct _IRP, Tail.Overlay.CurrentStackLocation) == 0xB8, "IRP CurrentStackLocation offset mismatch");
_Static_assert(offsetof(struct _IRP, Tail.Overlay.OriginalFileObject) == 0xC0, "IRP OriginalFileObject offset mismatch");
_Static_assert(sizeof(struct _IRP) == 0xC8, "IRP size mismatch");

// ============================================
// Driver Dispatch Function Type
// ============================================
typedef NTSTATUS (__attribute__((ms_abi)) *PDRIVER_DISPATCH)(PDEVICE_OBJECT DeviceObject, PIRP Irp);

// ============================================
// Driver Object Structure
// ============================================
struct _DRIVER_OBJECT {
    int16_t Type;
    uint16_t Size;
    PDEVICE_OBJECT DeviceObject;
    ULONG Flags;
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
    PDRIVER_DISPATCH MajorFunction[IRP_MJ_FUNCTION_COUNT];
};

typedef struct _DRIVER_OBJECT DRIVER_OBJECT, *PDRIVER_OBJECT;
typedef NTSTATUS (__attribute__((ms_abi)) *PDRIVER_INITIALIZE)(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath);
typedef void (__attribute__((ms_abi)) *PDRIVER_STARTIO)(PDEVICE_OBJECT DeviceObject, PIRP Irp);
typedef void (__attribute__((ms_abi)) *PDRIVER_UNLOAD)(PDRIVER_OBJECT DriverObject);

#ifndef _WIN32
typedef char CHAR;
typedef struct _ANSI_STRING {
    USHORT Length;
    USHORT MaximumLength;
    CHAR* Buffer;
} ANSI_STRING, *PANSI_STRING, STRING, *PSTRING;
_Static_assert(sizeof(ANSI_STRING) == 0x10, "ANSI_STRING size mismatch");
_Static_assert(offsetof(ANSI_STRING, Buffer) == 0x08,
               "ANSI_STRING Buffer offset mismatch");
#endif

_Static_assert(sizeof(UNICODE_STRING) == 0x10, "UNICODE_STRING size mismatch");
_Static_assert(offsetof(UNICODE_STRING, Buffer) == 0x08, "UNICODE_STRING Buffer offset mismatch");
_Static_assert(sizeof(DRIVER_OBJECT) == 0x150, "DRIVER_OBJECT size mismatch");
_Static_assert(offsetof(DRIVER_OBJECT, DeviceObject) == 0x08, "DRIVER_OBJECT DeviceObject offset mismatch");
_Static_assert(offsetof(DRIVER_OBJECT, Flags) == 0x10, "DRIVER_OBJECT Flags offset mismatch");
_Static_assert(offsetof(DRIVER_OBJECT, DriverStart) == 0x18, "DRIVER_OBJECT DriverStart offset mismatch");
_Static_assert(offsetof(DRIVER_OBJECT, DriverSize) == 0x20, "DRIVER_OBJECT DriverSize offset mismatch");
_Static_assert(offsetof(DRIVER_OBJECT, DriverSection) == 0x28, "DRIVER_OBJECT DriverSection offset mismatch");
_Static_assert(offsetof(DRIVER_OBJECT, DriverExtension) == 0x30, "DRIVER_OBJECT DriverExtension offset mismatch");
_Static_assert(offsetof(DRIVER_OBJECT, DriverName) == 0x38, "DRIVER_OBJECT DriverName offset mismatch");
_Static_assert(offsetof(DRIVER_OBJECT, DriverUnload) == 0x68, "DRIVER_OBJECT DriverUnload offset mismatch");
_Static_assert(offsetof(DRIVER_OBJECT, MajorFunction) == 0x70, "DRIVER_OBJECT MajorFunction offset mismatch");

#endif

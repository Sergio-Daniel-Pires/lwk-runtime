#ifndef NTDEF_H
#define NTDEF_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

// Tipos base NT
typedef void* PVOID;
typedef uint32_t ULONG;
typedef uint16_t USHORT;
typedef uint8_t  UCHAR;
typedef int32_t  LONG;
typedef int32_t  NTSTATUS;
typedef uint64_t UINT64;
typedef uint64_t SIZE_T;

#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)

// Strings NT (UTF-16)
typedef struct _UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    uint16_t* Buffer;
} UNICODE_STRING, *PUNICODE_STRING;

// Driver Object e IRP
typedef struct _DRIVER_OBJECT DRIVER_OBJECT, *PDRIVER_OBJECT;
typedef struct _DEVICE_OBJECT DEVICE_OBJECT, *PDEVICE_OBJECT;
typedef struct _IRP IRP, *PIRP;

typedef NTSTATUS (*PDRIVER_DISPATCH)(PDEVICE_OBJECT DeviceObject, PIRP Irp);

struct _DRIVER_OBJECT {
    PVOID DriverStart;
    ULONG DriverSize;
    PUNICODE_STRING DriverName;
    PDRIVER_DISPATCH MajorFunction[28]; // IRP_MJ_MAXIMUM_FUNCTION
    void (*DriverUnload)(PDRIVER_OBJECT DriverObject);
};

// ... stubs e extensões sob demanda ...

#endif

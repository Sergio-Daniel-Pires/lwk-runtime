#ifndef REGISTRY_STUBS_H
#define REGISTRY_STUBS_H

#include "nt/ntdef.h"

__attribute__((ms_abi)) NTSTATUS ZwOpenKey(
    void** KeyHandle,
    ULONG DesiredAccess,
    void* ObjectAttributes);

__attribute__((ms_abi)) NTSTATUS ZwQueryValueKey(
    void* KeyHandle,
    void* ValueName,
    ULONG KeyValueInformationClass,
    void* KeyValueInformation,
    ULONG Length,
    ULONG* ResultLength);

NTSTATUS lwk_registry_handle_close(void* Handle);

#endif

#ifndef REGISTRY_STUBS_H
#define REGISTRY_STUBS_H

#include "nt/ntdef.h"

__attribute__((ms_abi)) NTSTATUS ZwOpenKey(
    void** KeyHandle,
    unsigned long DesiredAccess,
    void* ObjectAttributes);

__attribute__((ms_abi)) NTSTATUS ZwQueryValueKey(
    void* KeyHandle,
    void* ValueName,
    unsigned long KeyValueInformationClass,
    void* KeyValueInformation,
    unsigned long Length,
    unsigned long* ResultLength);

NTSTATUS lwk_registry_handle_close(void* Handle);

#endif

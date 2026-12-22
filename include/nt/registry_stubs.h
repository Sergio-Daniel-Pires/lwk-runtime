#ifndef REGISTRY_STUBS_H
#define REGISTRY_STUBS_H

#include "nt/ntdef.h"

__attribute__((ms_abi)) NTSTATUS ZwOpenKey(
    void** KeyHandle,
    ULONG DesiredAccess,
    void* ObjectAttributes);

__attribute__((ms_abi)) NTSTATUS ZwCreateKey(
    void** KeyHandle,
    ULONG DesiredAccess,
    void* ObjectAttributes,
    ULONG TitleIndex,
    void* Class,
    ULONG CreateOptions,
    ULONG* Disposition);

__attribute__((ms_abi)) NTSTATUS ZwQueryValueKey(
    void* KeyHandle,
    void* ValueName,
    ULONG KeyValueInformationClass,
    void* KeyValueInformation,
    ULONG Length,
    ULONG* ResultLength);

__attribute__((ms_abi)) NTSTATUS ZwSetValueKey(
    void* KeyHandle,
    void* ValueName,
    ULONG TitleIndex,
    ULONG Type,
    void* Data,
    ULONG DataSize);

__attribute__((ms_abi)) NTSTATUS ZwDeleteValueKey(
    void* KeyHandle,
    void* ValueName);

NTSTATUS lwk_registry_handle_close(void* Handle);

#endif

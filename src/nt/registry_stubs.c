#include "nt/registry_stubs.h"
#include "driver/log.h"
#include "nt/runtime_trace.h"
#include "nt/guest_ptr.h"
#include "nt/utf16.h"
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#endif

typedef struct _LWK_OBJECT_ATTRIBUTES {
    ULONG Length;
    void* RootDirectory;
    PUNICODE_STRING ObjectName;
    ULONG Attributes;
    void* SecurityDescriptor;
    void* SecurityQualityOfService;
} LWK_OBJECT_ATTRIBUTES;

typedef struct _LWK_REGISTRY_HANDLE_ENTRY {
    int InUse;
    uint64_t HandleValue;
    void* NativeHandle;
    char DebugPath[512];
} LWK_REGISTRY_HANDLE_ENTRY;

typedef struct _KEY_VALUE_PARTIAL_INFORMATION_LOCAL {
    ULONG TitleIndex;
    ULONG Type;
    ULONG DataLength;
    unsigned char Data[1];
} KEY_VALUE_PARTIAL_INFORMATION_LOCAL;

typedef struct _KEY_VALUE_FULL_INFORMATION_LOCAL {
    ULONG TitleIndex;
    ULONG Type;
    ULONG DataOffset;
    ULONG DataLength;
    ULONG NameLength;
    WCHAR Name[1];
} KEY_VALUE_FULL_INFORMATION_LOCAL;

static LWK_REGISTRY_HANDLE_ENTRY g_registry_handles[32];
#ifdef _WIN32
static uint64_t g_next_registry_handle = 0x7000;
#endif

#ifdef _WIN32
static size_t registry_host_wcslen(const wchar_t* s) {
    size_t n = 0;
    if (!s) return 0;
    while (s[n]) ++n;
    return n;
}
#endif

#ifdef _WIN32
static int registry_path_has_prefix(const uint16_t* s, size_t chars,
                                    const char* prefix) {
    return lwk_utf16_has_ascii_prefix(s, chars, prefix);
}
#endif

#ifdef _WIN32
static int registry_dup_unicode_string(PUNICODE_STRING src, wchar_t* out, size_t out_cch) {
    if (!src || !src->Buffer || !out || out_cch == 0) return 0;

    uint64_t guest_buffer = (uint64_t)(uintptr_t)src->Buffer;
    const WCHAR* utf16 = src->Buffer;
    guest_ptr_result_t translated = runtime_guest_to_host(
        guest_buffer, src->Length, GUEST_ACCESS_WSTRING);
    if (translated.host_ptr) utf16 = (const WCHAR*)translated.host_ptr;
    size_t chars = src->Length / sizeof(WCHAR);
    if (chars + 1 > out_cch) return 0;

    for (size_t i = 0; i < chars; ++i) out[i] = (wchar_t)utf16[i];
    out[chars] = (wchar_t)0;
    return 1;
}
#endif

#ifdef _WIN32
static void registry_wide_to_ascii(char* dst, size_t dst_sz, const wchar_t* src) {
    if (!dst || dst_sz == 0) return;
    size_t i = 0;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    for (; src[i] != 0 && i + 1 < dst_sz; ++i) {
        wchar_t ch = src[i];
        dst[i] = (ch >= 32 && ch <= 126) ? (char)ch : '?';
    }
    dst[i] = '\0';
}
#endif

static LWK_REGISTRY_HANDLE_ENTRY* registry_find_entry(uint64_t handle) {
    for (size_t i = 0; i < sizeof(g_registry_handles) / sizeof(g_registry_handles[0]); ++i) {
        if (g_registry_handles[i].InUse && g_registry_handles[i].HandleValue == handle) {
            return &g_registry_handles[i];
        }
    }
    return NULL;
}

#ifdef _WIN32
static uint64_t registry_store_handle(void* native_handle, const char* debug_path) {
    for (size_t i = 0; i < sizeof(g_registry_handles) / sizeof(g_registry_handles[0]); ++i) {
        if (!g_registry_handles[i].InUse) {
            g_registry_handles[i].InUse = 1;
            g_registry_handles[i].HandleValue = g_next_registry_handle++;
            g_registry_handles[i].NativeHandle = native_handle;
            if (debug_path) {
                strncpy(g_registry_handles[i].DebugPath, debug_path, sizeof(g_registry_handles[i].DebugPath) - 1);
                g_registry_handles[i].DebugPath[sizeof(g_registry_handles[i].DebugPath) - 1] = '\0';
            } else {
                g_registry_handles[i].DebugPath[0] = '\0';
            }
            return g_registry_handles[i].HandleValue;
        }
    }
    return 0;
}
#endif

#ifdef _WIN32
static NTSTATUS registry_query_native(void* native_handle,
                                      const wchar_t* value_name,
                                      unsigned long info_class,
                                      void* info,
                                      unsigned long length,
                                      unsigned long* result_length) {
    DWORD type = 0;
    DWORD data_len = 0;
    LONG rc = RegQueryValueExW((HKEY)native_handle, value_name, NULL, &type, NULL, &data_len);
    if (rc != ERROR_SUCCESS) {
        return (rc == ERROR_FILE_NOT_FOUND) ? STATUS_OBJECT_NAME_NOT_FOUND : STATUS_UNSUCCESSFUL;
    }

    void* data = NULL;
    if (data_len) {
        data = malloc(data_len);
        if (!data) return STATUS_INSUFFICIENT_RESOURCES;
        rc = RegQueryValueExW((HKEY)native_handle, value_name, NULL, &type, (LPBYTE)data, &data_len);
        if (rc != ERROR_SUCCESS) {
            free(data);
            return (rc == ERROR_FILE_NOT_FOUND) ? STATUS_OBJECT_NAME_NOT_FOUND : STATUS_UNSUCCESSFUL;
        }
    }

    NTSTATUS status = STATUS_INVALID_INFO_CLASS;
    if (info_class == 1 || info_class == 4) {
        size_t name_chars = value_name ? registry_host_wcslen(value_name) : 0;
        size_t name_bytes = name_chars * sizeof(wchar_t);
        size_t header = offsetof(KEY_VALUE_FULL_INFORMATION_LOCAL, Name);
        size_t data_offset = (header + name_bytes + sizeof(unsigned long) - 1) & ~(sizeof(unsigned long) - 1);
        size_t needed = data_offset + data_len;
        if (result_length) *result_length = (unsigned long)needed;
        if (!info || length < needed) {
            free(data);
            return STATUS_BUFFER_TOO_SMALL;
        }

        KEY_VALUE_FULL_INFORMATION_LOCAL* out = (KEY_VALUE_FULL_INFORMATION_LOCAL*)info;
        memset(out, 0, length);
        out->TitleIndex = 0;
        out->Type = type;
        out->DataOffset = (unsigned long)data_offset;
        out->DataLength = data_len;
        out->NameLength = (unsigned long)name_bytes;
        if (name_bytes) memcpy(out->Name, value_name, name_bytes);
        if (data_len) memcpy((unsigned char*)out + data_offset, data, data_len);
        status = STATUS_SUCCESS;
    } else if (info_class == 2 || info_class == 3) {
        size_t needed = offsetof(KEY_VALUE_PARTIAL_INFORMATION_LOCAL, Data) + data_len;
        if (result_length) *result_length = (unsigned long)needed;
        if (!info || length < needed) {
            free(data);
            return STATUS_BUFFER_TOO_SMALL;
        }

        KEY_VALUE_PARTIAL_INFORMATION_LOCAL* out = (KEY_VALUE_PARTIAL_INFORMATION_LOCAL*)info;
        memset(out, 0, length);
        out->TitleIndex = 0;
        out->Type = type;
        out->DataLength = data_len;
        if (data_len) memcpy(out->Data, data, data_len);
        status = STATUS_SUCCESS;
    }

    free(data);
    return status;
}
#endif

NTSTATUS lwk_registry_handle_close(void* Handle) {
    LWK_REGISTRY_HANDLE_ENTRY* entry = registry_find_entry((uint64_t)(uintptr_t)Handle);
    if (!entry) return STATUS_INVALID_HANDLE;

#ifdef _WIN32
    if (entry->NativeHandle) {
        RegCloseKey((HKEY)entry->NativeHandle);
    }
#endif
    memset(entry, 0, sizeof(*entry));
    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
NTSTATUS ZwOpenKey(void** KeyHandle, ULONG DesiredAccess, void* ObjectAttributes) {
    runtime_trace_stub_call("ZwOpenKey");

    if (!KeyHandle || !ObjectAttributes) return STATUS_INVALID_PARAMETER;

#ifdef _WIN32
    void** key_handle_host = KeyHandle;
    guest_ptr_result_t key_out = runtime_guest_to_host(
        (uint64_t)(uintptr_t)KeyHandle, sizeof(*KeyHandle), GUEST_ACCESS_WRITE);
    if (key_out.host_ptr) key_handle_host = (void**)key_out.host_ptr;
    LWK_OBJECT_ATTRIBUTES* oa_host = (LWK_OBJECT_ATTRIBUTES*)ObjectAttributes;
    guest_ptr_result_t oa_translation = runtime_guest_to_host(
        (uint64_t)(uintptr_t)ObjectAttributes, sizeof(*oa_host), GUEST_ACCESS_READ);
    if (oa_translation.host_ptr) oa_host = (LWK_OBJECT_ATTRIBUTES*)oa_translation.host_ptr;
#endif

#ifdef _WIN32
    LWK_OBJECT_ATTRIBUTES* oa = oa_host;
    if (!oa->ObjectName || !oa->ObjectName->Buffer) return STATUS_INVALID_PARAMETER;

    PUNICODE_STRING object_name = oa->ObjectName;
    guest_ptr_result_t name_translation = runtime_guest_to_host(
        (uint64_t)(uintptr_t)oa->ObjectName, sizeof(*object_name), GUEST_ACCESS_READ);
    if (name_translation.host_ptr) object_name = (PUNICODE_STRING)name_translation.host_ptr;

    wchar_t path[512];
    if (!registry_dup_unicode_string(object_name, path, sizeof(path) / sizeof(path[0]))) {
        return STATUS_INVALID_PARAMETER;
    }

    HKEY root = HKEY_LOCAL_MACHINE;
    const wchar_t* subkey = path;

    size_t path_chars = registry_host_wcslen(path);
    if (registry_path_has_prefix((const uint16_t*)path, path_chars, "\\Registry\\Machine\\")) {
        subkey = path + strlen("\\Registry\\Machine\\");
        root = HKEY_LOCAL_MACHINE;
    } else if (registry_path_has_prefix((const uint16_t*)path, path_chars, "\\Registry\\User\\")) {
        subkey = path + strlen("\\Registry\\User\\");
        root = HKEY_USERS;
    } else if (oa->RootDirectory) {
        LWK_REGISTRY_HANDLE_ENTRY* root_entry = registry_find_entry((uint64_t)(uintptr_t)oa->RootDirectory);
        if (!root_entry || !root_entry->NativeHandle) return STATUS_INVALID_HANDLE;
        root = (HKEY)root_entry->NativeHandle;
    } else {
        return STATUS_INVALID_PARAMETER;
    }

    while (subkey[0] == L'\\') {
        ++subkey;
    }

    HKEY native_key = NULL;
    LONG rc = RegOpenKeyExW(root, subkey, 0, (REGSAM)(DesiredAccess ? DesiredAccess : KEY_READ), &native_key);
    if (rc != ERROR_SUCCESS) {
        return (rc == ERROR_FILE_NOT_FOUND) ? STATUS_OBJECT_NAME_NOT_FOUND : STATUS_UNSUCCESSFUL;
    }

    char debug_subkey[256];
    registry_wide_to_ascii(debug_subkey, sizeof(debug_subkey), subkey);

    char debug_path[512];
    if (root == HKEY_LOCAL_MACHINE) {
        snprintf(debug_path, sizeof(debug_path), "HKLM\\%s", debug_subkey);
    } else if (root == HKEY_USERS) {
        snprintf(debug_path, sizeof(debug_path), "HKU\\%s", debug_subkey);
    } else {
        debug_path[0] = '\0';
    }

    uint64_t handle = registry_store_handle(native_key, debug_path);
    if (!handle) {
        RegCloseKey(native_key);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    *key_handle_host = (void*)(uintptr_t)handle;
    LOG_DEBUG("[ZwOpenKey] path='%ls' handle=0x%llx", path, (unsigned long long)handle);
    return STATUS_SUCCESS;
#else
    (void)DesiredAccess; (void)ObjectAttributes;
    return STATUS_NOT_IMPLEMENTED;
#endif
}

__attribute__((ms_abi))
NTSTATUS ZwQueryValueKey(void* KeyHandle,
                         void* ValueName,
                         ULONG KeyValueInformationClass,
                         void* KeyValueInformation,
                         ULONG Length,
                         ULONG* ResultLength) {
    runtime_trace_stub_call("ZwQueryValueKey");

    if (!KeyHandle) return STATUS_INVALID_HANDLE;

#ifdef _WIN32
    LWK_REGISTRY_HANDLE_ENTRY* entry = registry_find_entry((uint64_t)(uintptr_t)KeyHandle);
    if (!entry || !entry->NativeHandle) return STATUS_INVALID_HANDLE;

    wchar_t value_name[256];
    const wchar_t* value_name_ptr = NULL;
    if (ValueName) {
        PUNICODE_STRING us = (PUNICODE_STRING)ValueName;
        guest_ptr_result_t us_translation = runtime_guest_to_host(
            (uint64_t)(uintptr_t)ValueName, sizeof(*us), GUEST_ACCESS_READ);
        if (us_translation.host_ptr) us = (PUNICODE_STRING)us_translation.host_ptr;
        if (us->Length == 0) {
            value_name_ptr = NULL;
        } else if (!registry_dup_unicode_string(us, value_name, sizeof(value_name) / sizeof(value_name[0]))) {
            return STATUS_INVALID_PARAMETER;
        } else {
            value_name_ptr = value_name;
        }
    }

    void* info_host = KeyValueInformation;
    guest_ptr_result_t info_translation = runtime_guest_to_host(
        (uint64_t)(uintptr_t)KeyValueInformation, Length, GUEST_ACCESS_WRITE);
    if (info_translation.host_ptr) info_host = info_translation.host_ptr;
    ULONG* result_length_host = ResultLength;
    guest_ptr_result_t result_translation = runtime_guest_to_host(
        (uint64_t)(uintptr_t)ResultLength, sizeof(*ResultLength), GUEST_ACCESS_WRITE);
    if (result_translation.host_ptr) result_length_host = (ULONG*)result_translation.host_ptr;

    NTSTATUS status = registry_query_native(entry->NativeHandle,
                                             value_name_ptr,
                                             KeyValueInformationClass,
                                             info_host,
                                             Length,
                                             result_length_host);
    if (status == STATUS_SUCCESS) {
        LOG_DEBUG("[ZwQueryValueKey] handle=0x%llx value='%ls' class=%lu",
                  (unsigned long long)(uintptr_t)KeyHandle,
                  value_name_ptr ? value_name_ptr : L"(default)",
                  KeyValueInformationClass);
    }
    return status;
#else
    (void)ValueName; (void)KeyValueInformationClass; (void)KeyValueInformation; (void)Length; (void)ResultLength;
    return STATUS_NOT_IMPLEMENTED;
#endif
}

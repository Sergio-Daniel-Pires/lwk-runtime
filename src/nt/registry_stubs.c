#include "nt/registry_stubs.h"
#include "driver/log.h"
#include "nt/runtime_trace.h"
#include "nt/guest_ptr.h"
#include "nt/utf16.h"
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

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
static uint64_t g_next_registry_handle = 0x7000;
static LWK_REGISTRY_HANDLE_ENTRY* registry_find_entry(uint64_t handle);
#ifndef _WIN32
static int lwk_stub_write_bytes(uint64_t guest_va, const void* bytes, size_t size);
#endif

#ifndef _WIN32
#define LWK_MODEL_REG_VALUE_MAX 256
#define LWK_MODEL_REG_KEY_MAX 64
typedef struct _LWK_MODEL_REG_VALUE {
    int InUse;
    char KeyPath[512];
    char ValueName[256];
    uint32_t Type;
    uint32_t DataLength;
    uint8_t Data[2048];
} LWK_MODEL_REG_VALUE;
typedef struct _LWK_MODEL_REG_KEY {
    int InUse;
    char Path[512];
} LWK_MODEL_REG_KEY;
static LWK_MODEL_REG_VALUE g_model_reg_values[LWK_MODEL_REG_VALUE_MAX];
static LWK_MODEL_REG_KEY g_model_reg_keys[LWK_MODEL_REG_KEY_MAX];
static int g_model_reg_seeded;

static int registry_ascii_equal_ci(const char* a, const char* b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        char ca = (*a >= 'A' && *a <= 'Z') ? (char)(*a - 'A' + 'a') : *a;
        char cb = (*b >= 'A' && *b <= 'Z') ? (char)(*b - 'A' + 'a') : *b;
        if (ca != cb) return 0;
        ++a; ++b;
    }
    return *a == 0 && *b == 0;
}

static int registry_trace_enabled(void) {
    const char* v = getenv("LWK_REGISTRY_TRACE");
    return v && *v && strcmp(v, "0") != 0;
}

static int registry_guest_read_unicode_string(const void* guest_us,
                                              char* out, size_t cap) {
    if (!guest_us || !out || !cap) return -1;
    guest_ptr_result_t us_tr = runtime_guest_to_host(
        (uint64_t)(uintptr_t)guest_us, sizeof(UNICODE_STRING), GUEST_ACCESS_READ);
    if (!us_tr.host_ptr) return -1;
    UNICODE_STRING us;
    memcpy(&us, us_tr.host_ptr, sizeof(us));
    size_t chars = us.Length / sizeof(uint16_t);
    if (chars + 1 > cap) chars = cap - 1;
    if (!chars) { out[0] = '\0'; return 0; }
    guest_ptr_result_t buf_tr = runtime_guest_to_host(
        (uint64_t)(uintptr_t)us.Buffer, us.Length, GUEST_ACCESS_READ);
    if (!buf_tr.host_ptr) return -1;
    const uint16_t* units = (const uint16_t*)buf_tr.host_ptr;
    for (size_t i = 0; i < chars; ++i) {
        uint16_t ch = units[i];
        out[i] = (ch < 0x80) ? (char)((ch >= 'A' && ch <= 'Z') ? ch - 'A' + 'a' : ch) : '?';
    }
    out[chars] = '\0';
    return 0;
}

static int registry_guest_read_attributes(void* guest_oa, char* path,
                                          size_t path_cap) {
    if (!guest_oa || !path || !path_cap) return -1;
    guest_ptr_result_t oa_tr = runtime_guest_to_host(
        (uint64_t)(uintptr_t)guest_oa, sizeof(LWK_OBJECT_ATTRIBUTES), GUEST_ACCESS_READ);
    if (!oa_tr.host_ptr) return -1;
    LWK_OBJECT_ATTRIBUTES oa;
    memcpy(&oa, oa_tr.host_ptr, sizeof(oa));
    if (!oa.ObjectName) return -1;
    char raw[512];
    if (registry_guest_read_unicode_string(oa.ObjectName, raw, sizeof(raw)) != 0)
        return -1;
    char combined[512];
    if (oa.RootDirectory) {
        LWK_REGISTRY_HANDLE_ENTRY* root = registry_find_entry((uint64_t)(uintptr_t)oa.RootDirectory);
        if (root && root->InUse && root->DebugPath[0]) {
            snprintf(combined, sizeof(combined), "%s/%s", root->DebugPath, raw);
        } else {
            snprintf(combined, sizeof(combined), "%s", raw);
        }
    } else {
        snprintf(combined, sizeof(combined), "%s", raw);
    }
    const char* p = combined;
    const char* prefixes[] = {
        "\\registry\\machine\\", "\\registry\\user\\",
        "/registry/machine/", "/registry/user/", "\\", "/"
    };
    for (;;) {
        int stripped = 0;
        for (size_t i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); ++i) {
            size_t n = strlen(prefixes[i]);
            if (strncasecmp(p, prefixes[i], n) == 0) {
                p += n;
                stripped = 1;
                break;
            }
        }
        if (!stripped) break;
    }
    size_t out_len = 0;
    for (; *p && out_len + 1 < path_cap; ++p) {
        char c = *p;
        if (c == '\\') c = '/';
        if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
        if (c == '/' && out_len && path[out_len - 1] == '/') continue;
        path[out_len++] = c;
    }
    while (out_len && path[out_len - 1] == '/') --out_len;
    path[out_len] = '\0';
    return out_len ? 0 : -1;
}

static void registry_model_add_key(const char* path) {
    if (!path || !*path) return;
    for (size_t i = 0; i < LWK_MODEL_REG_KEY_MAX; ++i) {
        if (g_model_reg_keys[i].InUse &&
            registry_ascii_equal_ci(g_model_reg_keys[i].Path, path))
            return;
    }
    for (size_t i = 0; i < LWK_MODEL_REG_KEY_MAX; ++i) {
        if (!g_model_reg_keys[i].InUse) {
            g_model_reg_keys[i].InUse = 1;
            strncpy(g_model_reg_keys[i].Path, path,
                    sizeof(g_model_reg_keys[i].Path) - 1);
            g_model_reg_keys[i].Path[sizeof(g_model_reg_keys[i].Path) - 1] = '\0';
            return;
        }
    }
}

static int registry_model_key_exists(const char* path) {
    for (size_t i = 0; i < LWK_MODEL_REG_KEY_MAX; ++i) {
        if (g_model_reg_keys[i].InUse &&
            registry_ascii_equal_ci(g_model_reg_keys[i].Path, path))
            return 1;
    }
    return 0;
}

static void registry_model_add_value_bytes(const char* key, const char* name,
                                           uint32_t type, const void* data,
                                           uint32_t data_len) {
    if (!key || !*key || !name) return;
    if (data_len > sizeof(((LWK_MODEL_REG_VALUE*)0)->Data)) return;
    LWK_MODEL_REG_VALUE* slot = NULL;
    for (size_t i = 0; i < LWK_MODEL_REG_VALUE_MAX; ++i) {
        LWK_MODEL_REG_VALUE* v = &g_model_reg_values[i];
        if (v->InUse && registry_ascii_equal_ci(v->KeyPath, key) &&
            registry_ascii_equal_ci(v->ValueName, name)) {
            slot = v;
            break;
        }
        if (!v->InUse && !slot) slot = v;
    }
    if (!slot) return;
    memset(slot, 0, sizeof(*slot));
    slot->InUse = 1;
    strncpy(slot->KeyPath, key, sizeof(slot->KeyPath) - 1);
    strncpy(slot->ValueName, name, sizeof(slot->ValueName) - 1);
    slot->Type = type;
    slot->DataLength = data_len;
    if (data_len && data) memcpy(slot->Data, data, data_len);
}

static void registry_model_add_value_dword(const char* key, const char* name,
                                           uint32_t value) {
    registry_model_add_value_bytes(key, name, 4 /* REG_DWORD */, &value, 4);
}

static void registry_model_add_value_sz(const char* key, const char* name,
                                        const char* ascii) {
    uint16_t utf16[256];
    size_t chars = ascii ? strlen(ascii) : 0;
    if (chars > 254) chars = 254;
    for (size_t i = 0; i < chars; ++i) utf16[i] = (uint8_t)ascii[i];
    utf16[chars] = 0;
    registry_model_add_value_bytes(key, name, 1 /* REG_SZ */, utf16,
                                   (uint32_t)((chars + 1) * sizeof(uint16_t)));
}

static void registry_model_seed(void) {
    if (g_model_reg_seeded) return;
    g_model_reg_seeded = 1;

    static const char* const keys[] = {
        "system/currentcontrolset/services/vgk",
        "system/controlset001/services/vgk",
        "system/currentcontrolset/services/vgc",
        "system/controlset001/services/vgc",
        "system/currentcontrolset/services/target_driver_orig",
        "hardware/resourcemap/system resources/physical memory",
        "software/microsoft/windows nt/currentversion",
        NULL
    };
    for (size_t i = 0; keys[i]; ++i) registry_model_add_key(keys[i]);

    static const char* const vgk_keys[] = {
        "system/currentcontrolset/services/vgk",
        "system/controlset001/services/vgk",
        NULL
    };
    for (size_t i = 0; vgk_keys[i]; ++i) {
        const char* key = vgk_keys[i];
        registry_model_add_value_dword(key, "Type", 1);
        registry_model_add_value_dword(key, "Start", 1);
        registry_model_add_value_dword(key, "ErrorControl", 1);
        registry_model_add_value_sz(key, "Group", "Base");
        registry_model_add_value_sz(key, "DisplayName", "vgk");
        registry_model_add_value_sz(key, "ImagePath",
                                    "C:\\Program Files\\Riot Vanguard\\vgk.sys");
        registry_model_add_value_sz(key, "ObjectName", "LocalSystem");
    }
    static const char* const vgc_keys[] = {
        "system/currentcontrolset/services/vgc",
        "system/controlset001/services/vgc",
        NULL
    };
    for (size_t i = 0; vgc_keys[i]; ++i) {
        const char* key = vgc_keys[i];
        registry_model_add_value_dword(key, "Type", 0x10);
        registry_model_add_value_dword(key, "Start", 2);
        registry_model_add_value_dword(key, "ErrorControl", 1);
        registry_model_add_value_sz(key, "DisplayName", "vgc");
        registry_model_add_value_sz(key, "ImagePath",
                                    "C:\\Program Files\\Riot Vanguard\\vgc.exe");
        registry_model_add_value_sz(key, "ObjectName", "LocalSystem");
    }
    {
        /* HARDWARE\ResourceMap\System Resources\Physical Memory\.Translated
         * is a REG_RESOURCE_LIST (type 8).  It mirrors the modeled physical
         * memory profile: one 4 GiB range at PFN 0x100000.  Split into two
         * CmResourceTypeMemory descriptors so each Length fits the 32-bit
         * CM_PARTIAL_RESOURCE_DESCRIPTOR.Memory.Length field. */
        uint8_t resource_list[60];
        memset(resource_list, 0, sizeof(resource_list));
        uint8_t* p = resource_list;
        uint32_t count = 1;
        memcpy(p, &count, 4); p += 4;
        uint32_t iface = 0, bus = 0;
        memcpy(p, &iface, 4); p += 4;
        memcpy(p, &bus, 4); p += 4;
        uint16_t version = 1, revision = 1;
        memcpy(p, &version, 2); p += 2;
        memcpy(p, &revision, 2); p += 2;
        uint32_t partial_count = 2;
        memcpy(p, &partial_count, 4); p += 4;
        const uint64_t starts[2] = { UINT64_C(0x100000000),
                                     UINT64_C(0x180000000) };
        for (int i = 0; i < 2; ++i) {
            uint8_t type = 3; /* CmResourceTypeMemory */
            uint8_t share = 0;
            uint16_t flags = 0;
            uint32_t len = 0x80000000u;
            memcpy(p, &type, 1); p += 1;
            memcpy(p, &share, 1); p += 1;
            memcpy(p, &flags, 2); p += 2;
            memcpy(p, &starts[i], 8); p += 8;
            memcpy(p, &len, 4); p += 4;
            p += 4; /* union padding */
        }
        registry_model_add_value_bytes(
            "hardware/resourcemap/system resources/physical memory",
            ".translated", 8 /* REG_RESOURCE_LIST */,
            resource_list, (uint32_t)sizeof(resource_list));
    }
    const char* version_key = "software/microsoft/windows nt/currentversion";
    registry_model_add_value_sz(version_key, "ProductName", "Windows 10 Pro");
    registry_model_add_value_sz(version_key, "CurrentVersion", "6.3");
    registry_model_add_value_sz(version_key, "CurrentBuildNumber", "19045");
    registry_model_add_value_sz(version_key, "CurrentBuild", "19045");
    registry_model_add_value_dword(version_key, "CurrentMajorVersionNumber", 10);
    registry_model_add_value_dword(version_key, "CurrentMinorVersionNumber", 0);
    registry_model_add_value_dword(version_key, "UBR", 0);
    registry_model_add_value_sz(version_key, "EditionID", "Professional");
    registry_model_add_value_sz(version_key, "InstallationType", "Client");
}

static uint64_t registry_model_store_handle(const char* path) {
    for (size_t i = 0; i < sizeof(g_registry_handles) / sizeof(g_registry_handles[0]); ++i) {
        if (!g_registry_handles[i].InUse) {
            g_registry_handles[i].InUse = 1;
            g_registry_handles[i].HandleValue = g_next_registry_handle++;
            g_registry_handles[i].NativeHandle = NULL;
            strncpy(g_registry_handles[i].DebugPath, path,
                    sizeof(g_registry_handles[i].DebugPath) - 1);
            g_registry_handles[i].DebugPath[sizeof(g_registry_handles[i].DebugPath) - 1] = '\0';
            return g_registry_handles[i].HandleValue;
        }
    }
    return 0;
}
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
    (void)DesiredAccess;
    registry_model_seed();
    char path[512];
    if (registry_guest_read_attributes(ObjectAttributes, path, sizeof(path)) != 0)
        return STATUS_INVALID_PARAMETER;
    int allowed = registry_model_key_exists(path);
    if (registry_trace_enabled()) {
        fprintf(stderr, "[REGISTRY_TRACE] op=open path=\"%s\" status=0x%08X\n",
                path, allowed ? 0u : (uint32_t)STATUS_OBJECT_NAME_NOT_FOUND);
    }
    if (!allowed) {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    uint64_t handle = registry_model_store_handle(path);
    if (!handle) return STATUS_INSUFFICIENT_RESOURCES;
    guest_ptr_result_t out = runtime_guest_to_host(
        (uint64_t)(uintptr_t)KeyHandle, sizeof(void*), GUEST_ACCESS_WRITE);
    if (!out.host_ptr || out.available_bytes < sizeof(uint64_t))
        return STATUS_ACCESS_VIOLATION;
    uint64_t hv = handle;
    memcpy(out.host_ptr, &hv, sizeof(hv));
    return STATUS_SUCCESS;
#endif
}

__attribute__((ms_abi))
NTSTATUS ZwCreateKey(void** KeyHandle, ULONG DesiredAccess,
                     void* ObjectAttributes, ULONG TitleIndex, void* Class,
                     ULONG CreateOptions, ULONG* Disposition) {
    runtime_trace_stub_call("ZwCreateKey");
    (void)DesiredAccess; (void)TitleIndex; (void)Class; (void)CreateOptions;
    if (!KeyHandle || !ObjectAttributes) return STATUS_INVALID_PARAMETER;
    if (Disposition) {
        uint64_t guest_disposition = (uint64_t)(uintptr_t)Disposition;
        uint32_t value = 1; /* REG_CREATED_NEW_KEY */
        guest_ptr_result_t tr = runtime_guest_to_host(
            guest_disposition, sizeof(value), GUEST_ACCESS_WRITE);
        if (tr.host_ptr && tr.available_bytes >= sizeof(value))
            memcpy(tr.host_ptr, &value, sizeof(value));
    }
#ifdef _WIN32
    return STATUS_NOT_IMPLEMENTED;
#else
    registry_model_seed();
    char path[512];
    if (registry_guest_read_attributes(ObjectAttributes, path, sizeof(path)) != 0)
        return STATUS_INVALID_PARAMETER;
    registry_model_add_key(path);
    uint64_t handle = registry_model_store_handle(path);
    if (!handle) return STATUS_INSUFFICIENT_RESOURCES;
    guest_ptr_result_t out = runtime_guest_to_host(
        (uint64_t)(uintptr_t)KeyHandle, sizeof(uint64_t), GUEST_ACCESS_WRITE);
    if (!out.host_ptr || out.available_bytes < sizeof(uint64_t))
        return STATUS_ACCESS_VIOLATION;
    uint64_t hv = handle;
    memcpy(out.host_ptr, &hv, sizeof(hv));
    return STATUS_SUCCESS;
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
    registry_model_seed();
    LWK_REGISTRY_HANDLE_ENTRY* entry = registry_find_entry((uint64_t)(uintptr_t)KeyHandle);
    if (!entry || !entry->InUse) return STATUS_INVALID_HANDLE;
    char value_name[256] = "";
    if (ValueName &&
        registry_guest_read_unicode_string(ValueName, value_name,
                                           sizeof(value_name)) != 0)
        return STATUS_INVALID_PARAMETER;
    if (registry_trace_enabled()) {
        fprintf(stderr, "[REGISTRY_TRACE] op=query_value key=\"%s\" value=\"%s\" class=%lu length=%lu\n",
                entry->DebugPath, value_name, (unsigned long)KeyValueInformationClass,
                (unsigned long)Length);
    }
    LWK_MODEL_REG_VALUE* found = NULL;
    for (size_t i = 0; i < LWK_MODEL_REG_VALUE_MAX; ++i) {
        LWK_MODEL_REG_VALUE* v = &g_model_reg_values[i];
        if (!v->InUse) continue;
        if (!registry_ascii_equal_ci(v->KeyPath, entry->DebugPath)) continue;
        if (!registry_ascii_equal_ci(v->ValueName, value_name)) continue;
        found = v;
        break;
    }
    if (!found) return STATUS_OBJECT_NAME_NOT_FOUND;
    if (KeyValueInformationClass == 1 || KeyValueInformationClass == 4) {
        /* KeyValueFullInformation: header + value name + aligned data. */
        uint32_t name_bytes = (uint32_t)strlen(value_name) * 2u;
        uint32_t data_offset = (20u + name_bytes + 7u) & ~7u;
        uint32_t needed = data_offset + found->DataLength;
        if (ResultLength) {
            guest_ptr_result_t tr = runtime_guest_to_host(
                (uint64_t)(uintptr_t)ResultLength, sizeof(ULONG), GUEST_ACCESS_WRITE);
            if (tr.host_ptr && tr.available_bytes >= sizeof(ULONG)) {
                uint32_t needed32 = needed;
                memcpy(tr.host_ptr, &needed32, sizeof(needed32));
            }
        }
        if (!KeyValueInformation || Length < needed) return STATUS_BUFFER_TOO_SMALL;
        uint8_t header[20] = {0};
        memcpy(header + 4, &found->Type, 4);
        memcpy(header + 8, &data_offset, 4);
        memcpy(header + 12, &found->DataLength, 4);
        memcpy(header + 16, &name_bytes, 4);
        uint64_t base = (uint64_t)(uintptr_t)KeyValueInformation;
        if (!lwk_stub_write_bytes(base, header, sizeof(header)))
            return STATUS_ACCESS_VIOLATION;
        uint16_t name_utf16[128];
        size_t name_chars = strlen(value_name);
        if (name_chars > 127) name_chars = 127;
        for (size_t i = 0; i < name_chars; ++i)
            name_utf16[i] = (uint8_t)value_name[i];
        if (name_chars &&
            !lwk_stub_write_bytes(base + 20, name_utf16,
                                  name_chars * sizeof(uint16_t)))
            return STATUS_ACCESS_VIOLATION;
        if (found->DataLength &&
            !lwk_stub_write_bytes(base + data_offset, found->Data,
                                  found->DataLength))
            return STATUS_ACCESS_VIOLATION;
        if (registry_trace_enabled())
            fprintf(stderr, "[REGISTRY_TRACE] op=query_value_ok key=\"%s\" value=\"%s\" type=%u size=%u\n",
                    entry->DebugPath, value_name, found->Type, found->DataLength);
        return STATUS_SUCCESS;
    }
    if (KeyValueInformationClass == 2 || KeyValueInformationClass == 3) {
        uint32_t needed = 12 + found->DataLength;
        if (ResultLength) {
            guest_ptr_result_t tr = runtime_guest_to_host(
                (uint64_t)(uintptr_t)ResultLength, sizeof(ULONG), GUEST_ACCESS_WRITE);
            if (tr.host_ptr && tr.available_bytes >= sizeof(ULONG)) {
                uint32_t needed32 = needed;
                memcpy(tr.host_ptr, &needed32, sizeof(needed32));
            }
        }
        if (!KeyValueInformation || Length < needed) return STATUS_BUFFER_TOO_SMALL;
        uint8_t header[12] = {0};
        memcpy(header + 4, &found->Type, 4);
        memcpy(header + 8, &found->DataLength, 4);
        if (!lwk_stub_write_bytes((uint64_t)(uintptr_t)KeyValueInformation,
                                  header, sizeof(header)))
            return STATUS_ACCESS_VIOLATION;
        if (found->DataLength &&
            !lwk_stub_write_bytes((uint64_t)(uintptr_t)KeyValueInformation + 12,
                                  found->Data, found->DataLength))
            return STATUS_ACCESS_VIOLATION;
        return STATUS_SUCCESS;
    }
    return STATUS_NOT_SUPPORTED;
#endif
}

#ifndef _WIN32
static int lwk_stub_write_bytes(uint64_t guest_va, const void* bytes, size_t size) {
    if (!guest_va || !bytes || !size) return 0;
    uint64_t cur = guest_va;
    const uint8_t* src = (const uint8_t*)bytes;
    size_t remaining = size;
    while (remaining) {
        guest_ptr_result_t tr = runtime_guest_to_host(cur, remaining, GUEST_ACCESS_WRITE);
        if (!tr.host_ptr) {
            tr = runtime_guest_to_host(cur, 1, GUEST_ACCESS_WRITE);
            if (!tr.host_ptr) return 0;
        }
        size_t chunk = tr.available_bytes ? tr.available_bytes : remaining;
        if (chunk > remaining) chunk = remaining;
        memcpy(tr.host_ptr, src, chunk);
        cur += chunk;
        src += chunk;
        remaining -= chunk;
    }
    return 1;
}
#endif

__attribute__((ms_abi))
NTSTATUS ZwSetValueKey(void* KeyHandle, void* ValueName, ULONG TitleIndex,
                       ULONG Type, void* Data, ULONG DataSize) {
    runtime_trace_stub_call("ZwSetValueKey");
    (void)TitleIndex;
#ifdef _WIN32
    (void)KeyHandle; (void)ValueName; (void)Type; (void)Data; (void)DataSize;
    return STATUS_NOT_IMPLEMENTED;
#else
    registry_model_seed();
    LWK_REGISTRY_HANDLE_ENTRY* entry = registry_find_entry((uint64_t)(uintptr_t)KeyHandle);
    if (!entry || !entry->InUse) return STATUS_INVALID_HANDLE;
    if (DataSize > sizeof(((LWK_MODEL_REG_VALUE*)0)->Data))
        return STATUS_INVALID_PARAMETER;
    char value_name[256] = "";
    if (ValueName && registry_guest_read_unicode_string(
            ValueName, value_name, sizeof(value_name)) != 0)
        return STATUS_INVALID_PARAMETER;
    if (registry_trace_enabled()) {
        fprintf(stderr, "[REGISTRY_TRACE] op=set_value key=\"%s\" value=\"%s\" type=%lu size=%lu\n",
                entry->DebugPath, value_name, (unsigned long)Type,
                (unsigned long)DataSize);
    }
    LWK_MODEL_REG_VALUE* slot = NULL;
    for (size_t i = 0; i < LWK_MODEL_REG_VALUE_MAX; ++i) {
        LWK_MODEL_REG_VALUE* v = &g_model_reg_values[i];
        if (v->InUse && registry_ascii_equal_ci(v->KeyPath, entry->DebugPath) &&
            registry_ascii_equal_ci(v->ValueName, value_name)) {
            slot = v;
            break;
        }
        if (!v->InUse && !slot) slot = v;
    }
    if (!slot) return STATUS_INSUFFICIENT_RESOURCES;
    memset(slot, 0, sizeof(*slot));
    slot->InUse = 1;
    strncpy(slot->KeyPath, entry->DebugPath, sizeof(slot->KeyPath) - 1);
    strncpy(slot->ValueName, value_name, sizeof(slot->ValueName) - 1);
    slot->Type = Type;
    slot->DataLength = DataSize;
    if (DataSize) {
        guest_ptr_result_t tr = runtime_guest_to_host(
            (uint64_t)(uintptr_t)Data, DataSize, GUEST_ACCESS_READ);
        if (!tr.host_ptr || tr.available_bytes < DataSize)
            return STATUS_ACCESS_VIOLATION;
        memcpy(slot->Data, tr.host_ptr, DataSize);
    }
    return STATUS_SUCCESS;
#endif
}

__attribute__((ms_abi))
NTSTATUS ZwDeleteValueKey(void* KeyHandle, void* ValueName) {
    runtime_trace_stub_call("ZwDeleteValueKey");
#ifdef _WIN32
    (void)KeyHandle; (void)ValueName;
    return STATUS_NOT_IMPLEMENTED;
#else
    registry_model_seed();
    LWK_REGISTRY_HANDLE_ENTRY* entry = registry_find_entry(
        (uint64_t)(uintptr_t)KeyHandle);
    if (!entry || !entry->InUse) return STATUS_INVALID_HANDLE;
    char value_name[256] = "";
    if (ValueName && registry_guest_read_unicode_string(
            ValueName, value_name, sizeof(value_name)) != 0)
        return STATUS_INVALID_PARAMETER;
    if (registry_trace_enabled()) {
        fprintf(stderr, "[REGISTRY_TRACE] op=delete_value key=\"%s\" value=\"%s\"\n",
                entry->DebugPath, value_name);
    }
    for (size_t i = 0; i < LWK_MODEL_REG_VALUE_MAX; ++i) {
        LWK_MODEL_REG_VALUE* v = &g_model_reg_values[i];
        if (v->InUse && registry_ascii_equal_ci(v->KeyPath, entry->DebugPath) &&
            registry_ascii_equal_ci(v->ValueName, value_name)) {
            memset(v, 0, sizeof(*v));
            return STATUS_SUCCESS;
        }
    }
    return STATUS_OBJECT_NAME_NOT_FOUND;
#endif
}

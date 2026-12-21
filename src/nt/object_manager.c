#include "nt/object_manager.h"
#include "driver/log.h"
#include <string.h>

static LWK_HANDLE_ENTRY g_handle_table[LWK_MAX_HANDLES];
static uint64_t g_next_handle = 0x1000;

LWK_OBJECT_TYPE g_lwk_file_object_type = { "File", LWK_OBJECT_TYPE_FILE };

void lwk_object_manager_init(void) {
    memset(g_handle_table, 0, sizeof(g_handle_table));
}

void* lwk_object_table_create_handle(void* object, uint32_t object_type, uint64_t* out_handle_value) {
    if (!object || !out_handle_value) return NULL;

    for (int i = 0; i < LWK_MAX_HANDLES; i++) {
        if (!g_handle_table[i].InUse) {
            uint64_t handle_val = g_next_handle;
            g_next_handle += 4;

            g_handle_table[i].HandleValue = handle_val;
            g_handle_table[i].Object = object;
            g_handle_table[i].ObjectType = object_type;
            g_handle_table[i].InUse = true;

            *out_handle_value = handle_val;

            LOG_INFO("[LWK_OBJECT] create handle 0x%lx -> object %p (type=%u)",
                     (unsigned long)handle_val, object, object_type);

            return object;
        }
    }

    LOG_WARN("[LWK_OBJECT] handle table full");
    return NULL;
}

NTSTATUS lwk_object_table_reference_by_handle_any(uint64_t handle, void** out_object,
                                                  uint32_t* out_type) {
    if (!handle || !out_object) {
        return STATUS_INVALID_PARAMETER;
    }

    for (int i = 0; i < LWK_MAX_HANDLES; i++) {
        if (g_handle_table[i].InUse && g_handle_table[i].HandleValue == handle) {
            *out_object = g_handle_table[i].Object;
            if (out_type) *out_type = g_handle_table[i].ObjectType;

            LOG_INFO("[LWK_OBJECT] reference handle 0x%lx -> object %p (type=%u)",
                     (unsigned long)handle, g_handle_table[i].Object,
                     g_handle_table[i].ObjectType);

            return STATUS_SUCCESS;
        }
    }

    LOG_WARN("[LWK_OBJECT] handle 0x%lx not in table", (unsigned long)handle);
    return STATUS_INVALID_HANDLE;
}

NTSTATUS lwk_object_table_reference_by_handle(uint64_t handle, uint32_t expected_type, void** out_object) {
    if (!handle || !out_object) {
        return STATUS_INVALID_PARAMETER;
    }

    for (int i = 0; i < LWK_MAX_HANDLES; i++) {
        if (g_handle_table[i].InUse && g_handle_table[i].HandleValue == handle) {
            if (g_handle_table[i].ObjectType != expected_type) {
                LOG_WARN("[LWK_OBJECT] handle 0x%lx type mismatch: expected=%u got=%u",
                         (unsigned long)handle, expected_type, g_handle_table[i].ObjectType);
                return STATUS_OBJECT_TYPE_MISMATCH;
            }

            *out_object = g_handle_table[i].Object;

            LOG_INFO("[LWK_OBJECT] reference handle 0x%lx -> object %p",
                     (unsigned long)handle, g_handle_table[i].Object);

            return STATUS_SUCCESS;
        }
    }

    LOG_WARN("[LWK_OBJECT] handle 0x%lx not in table", (unsigned long)handle);
    return STATUS_INVALID_HANDLE;
}

void lwk_object_table_set_native_handle(uint64_t lwk_handle, void* native_handle) {
    for (int i = 0; i < LWK_MAX_HANDLES; i++) {
        if (g_handle_table[i].InUse && g_handle_table[i].HandleValue == lwk_handle) {
            g_handle_table[i].NativeHandle = native_handle;
            return;
        }
    }
}

void* lwk_object_table_get_native_handle(uint64_t lwk_handle) {
    for (int i = 0; i < LWK_MAX_HANDLES; i++) {
        if (g_handle_table[i].InUse && g_handle_table[i].HandleValue == lwk_handle) {
            return g_handle_table[i].NativeHandle;
        }
    }
    return NULL;
}

void lwk_object_table_close_handle(uint64_t handle) {
    if (!handle) return;

    for (int i = 0; i < LWK_MAX_HANDLES; i++) {
        if (g_handle_table[i].InUse && g_handle_table[i].HandleValue == handle) {
            LOG_INFO("[LWK_OBJECT] close handle 0x%lx (object %p)",
                     (unsigned long)handle, g_handle_table[i].Object);
            g_handle_table[i].InUse = false;
            return;
        }
    }
}

int lwk_object_table_is_live_handle(uint64_t handle, uint32_t* out_type) {
    if (!handle) return 0;
    for (int i = 0; i < LWK_MAX_HANDLES; i++) {
        if (g_handle_table[i].InUse && g_handle_table[i].HandleValue == handle) {
            if (out_type) *out_type = g_handle_table[i].ObjectType;
            return 1;
        }
    }
    return 0;
}

const char* lwk_object_manager_describe_pointer(const void* ptr) {
    if (!ptr) return "NULL";

    for (int i = 0; i < LWK_MAX_HANDLES; i++) {
        if (g_handle_table[i].InUse && g_handle_table[i].Object == ptr) {
            switch (g_handle_table[i].ObjectType) {
                case LWK_OBJECT_TYPE_FILE: return "FILE_OBJECT (active handle)";
                case LWK_OBJECT_TYPE_THREAD: return "THREAD_OBJECT (active handle)";
                case LWK_OBJECT_TYPE_SECTION: return "SECTION_OBJECT (active handle)";
                case LWK_OBJECT_TYPE_DEVICE: return "DEVICE_OBJECT (active handle)";
                default: return "OBJECT (active handle, unknown type)";
            }
        }
        if (g_handle_table[i].Object == ptr && !g_handle_table[i].InUse) {
            return "FREED OBJECT (handle closed)";
        }
    }

    for (int i = 0; i < LWK_MAX_HANDLES; i++) {
        if (g_handle_table[i].InUse && g_handle_table[i].Object) {
            const uint8_t* obj_start = (const uint8_t*)g_handle_table[i].Object;
            const uint8_t* obj_end = obj_start + sizeof(FILE_OBJECT);
            if ((const uint8_t*)ptr >= obj_start && (const uint8_t*)ptr < obj_end) {
                return "inside FILE_OBJECT (active handle)";
            }
        }
    }

    return "unknown (not in object manager)";
}

// === Ownership tracking ===
// Simple pointer-to-ownership map. Limited to 512 entries.
#define MAX_OWNERSHIP_ENTRIES 512
static struct {
    const void* ptr;
    obj_ownership_t ownership;
} g_ownership_map[MAX_OWNERSHIP_ENTRIES];
static int g_ownership_count = 0;

void lwk_object_set_ownership(void* ptr, obj_ownership_t ownership) {
    if (!ptr) return;
    // Update existing entry if present
    for (int i = 0; i < g_ownership_count; i++) {
        if (g_ownership_map[i].ptr == ptr) {
            g_ownership_map[i].ownership = ownership;
            return;
        }
    }
    if (g_ownership_count < MAX_OWNERSHIP_ENTRIES) {
        g_ownership_map[g_ownership_count++] = (typeof(g_ownership_map[0])){ptr, ownership};
    }
}

obj_ownership_t lwk_object_get_ownership(const void* ptr) {
    for (int i = 0; i < g_ownership_count; i++)
        if (g_ownership_map[i].ptr == ptr)
            return g_ownership_map[i].ownership;
    return 0; // unknown
}

// === Double-free detection ===
#define MAX_FREED_TRACK 1024
static const void* g_freed_ptrs[MAX_FREED_TRACK];
static int g_freed_count = 0;

void lwk_pool_mark_freed(void* ptr) {
    if (!ptr) return;
    if (g_freed_count < MAX_FREED_TRACK)
        g_freed_ptrs[g_freed_count++] = ptr;
}

int lwk_pool_is_freed(const void* ptr) {
    for (int i = 0; i < g_freed_count; i++)
        if (g_freed_ptrs[i] == ptr) return 1;
    return 0;
}

void lwk_pool_mark_allocated(void* ptr) {
    (void)ptr; // tracking: remove from freed set if re-allocated
}

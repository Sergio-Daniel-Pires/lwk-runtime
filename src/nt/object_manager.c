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

const char* lwk_object_manager_describe_pointer(const void* ptr) {
    if (!ptr) return "NULL";

    for (int i = 0; i < LWK_MAX_HANDLES; i++) {
        if (g_handle_table[i].InUse && g_handle_table[i].Object == ptr) {
            switch (g_handle_table[i].ObjectType) {
                case LWK_OBJECT_TYPE_FILE: return "FILE_OBJECT (active handle)";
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

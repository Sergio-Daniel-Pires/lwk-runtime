#ifndef OBJECT_MANAGER_H
#define OBJECT_MANAGER_H

#include "nt/ntdef.h"
#include "nt/pointer_provenance.h"

#define LWK_OBJECT_TYPE_FILE    1
#define LWK_OBJECT_TYPE_THREAD  2
#define LWK_OBJECT_TYPE_DEVICE  3
#define LWK_OBJECT_TYPE_SECTION 4
#define LWK_OBJECT_TYPE_EVENT   5
#define LWK_MAX_HANDLES         256

// === Object ownership ===
typedef enum {
    OBJ_OWNED    = 1,  // Caller owns, must free
    OBJ_BORROWED = 2,  // Caller borrows, must NOT free
    OBJ_PINNED   = 3,  // Pinned in memory, lifetime managed externally
    OBJ_TEMP     = 4,  // Temporary/stack, valid only within current call
    OBJ_COPIED   = 5,  // Copy made, caller owns the copy
} obj_ownership_t;

// Fail-fast: assert that an object pointer is in the handle table and alive
#define ASSERT_OBJECT_LIVE(ptr, stub) do { \
    uintptr_t _p = (uintptr_t)(ptr); \
    const char* _d = lwk_object_manager_describe_pointer((const void*)_p); \
    if (!_d || _d[0] == '?') { \
        ptr_die(_p, PTR_CLASS_UNKNOWN, stub, __FILE__, __LINE__, "ASSERT_OBJECT_LIVE"); \
    } \
} while(0)

// Fail-fast: assert caller owns this object (may free it)
#define ASSERT_OWNED(ptr, stub) do { \
    uintptr_t _p = (uintptr_t)(ptr); \
    obj_ownership_t _o = lwk_object_get_ownership((const void*)_p); \
    if (_o != OBJ_OWNED) { \
        ptr_die(_p, PTR_CLASS_UNKNOWN, stub "[not owned]", \
                __FILE__, __LINE__, "ASSERT_OWNED"); \
    } \
} while(0)

// Fail-fast: assert caller borrows this object (must NOT free it)
#define ASSERT_BORROWED(ptr, stub) do { \
    uintptr_t _p = (uintptr_t)(ptr); \
    obj_ownership_t _o = lwk_object_get_ownership((const void*)_p); \
    if (_o != OBJ_BORROWED && _o != OBJ_PINNED) { \
        ptr_die(_p, PTR_CLASS_UNKNOWN, stub "[not borrowed]", \
                __FILE__, __LINE__, "ASSERT_BORROWED"); \
    } \
} while(0)

typedef struct _LWK_OBJECT_TYPE {
    const char* Name;
    uint32_t TypeId;
} LWK_OBJECT_TYPE;

extern LWK_OBJECT_TYPE g_lwk_file_object_type;

typedef struct _FILE_OBJECT {
    uint16_t Type;
    uint16_t Size;
    void* DeviceObject;
    void* FsContext;
    void* FsContext2;
    uint32_t Flags;
    void* SectionObjectPointer;
    void* PrivateCacheMap;
    NTSTATUS FinalStatus;
    void* RelatedFileObject;
    uint8_t _padding[128];
} FILE_OBJECT;

typedef struct _LWK_HANDLE_ENTRY {
    uint64_t HandleValue;
    void* Object;
    uint32_t ObjectType;
    bool InUse;
    void* NativeHandle;  /* real NT HANDLE when backend is native */
} LWK_HANDLE_ENTRY;

void lwk_object_manager_init(void);
void* lwk_object_table_create_handle(void* object, uint32_t object_type, uint64_t* out_handle_value);
NTSTATUS lwk_object_table_reference_by_handle(uint64_t handle, uint32_t expected_type, void** out_object);
NTSTATUS lwk_object_table_reference_by_handle_any(uint64_t handle, void** out_object,
                                                  uint32_t* out_type);
void lwk_object_table_close_handle(uint64_t handle);
int lwk_object_table_is_live_handle(uint64_t handle, uint32_t* out_type);
const char* lwk_object_manager_describe_pointer(const void* ptr);

/* Native NT backend: store/retrieve the real NT HANDLE */
void  lwk_object_table_set_native_handle(uint64_t lwk_handle, void* native_handle);
void* lwk_object_table_get_native_handle(uint64_t lwk_handle);

// Ownership tracking
void        lwk_object_set_ownership(void* ptr, obj_ownership_t ownership);
obj_ownership_t lwk_object_get_ownership(const void* ptr);

// Double-free detection
void lwk_pool_mark_freed(void* ptr);
int  lwk_pool_is_freed(const void* ptr);  // 1 = already freed (double-free!)
void lwk_pool_mark_allocated(void* ptr);

#endif

#ifndef POINTER_PROVENANCE_H
#define POINTER_PROVENANCE_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

// === Pointer classes ===
typedef enum {
    PTR_CLASS_IMAGE    = 1,  // Driver PE image [g_image_base, g_image_end)
    PTR_CLASS_POOL     = 2,  // Kernel pool [pool_base, pool_end)
    PTR_CLASS_STACK    = 3,  // Guest stack (near RSP)
    PTR_CLASS_KUSER    = 4,  // KUSER_SHARED_DATA
    PTR_CLASS_HOST     = 5,  // Host/runtime/test binary
    PTR_CLASS_LIBC     = 6,  // libc / system libraries
    PTR_CLASS_LOW32    = 7,  // Suspiciously low (< 0x10000) — likely truncated
    PTR_CLASS_UNKNOWN  = 8,  // Unclassified / potentially dangerous
} ptr_class_t;

// === Provenance tracking ===
typedef struct {
    uint64_t    ptr;           // The pointer value
    ptr_class_t class;         // Current classification
    uint64_t    alloc_site;    // RIP that allocated (if known)
    uint64_t    last_writer;   // RIP that last wrote to this pointer's target
    uint64_t    last_reader;   // RIP that last read this pointer
    uint32_t    alloc_tag;     // Pool tag (if pool allocation)
    uint32_t    flags;         // ALIVE=1, FREED=0, PINNED=2, etc.
} ptr_prov_t;

#define PTR_PROV_ALIVE  0x01
#define PTR_PROV_FREED  0x00
#define PTR_PROV_PINNED 0x02
#define PTR_PROV_TEMP   0x04
#define PTR_PROV_COPIED 0x08

// === Fail-fast asserts ===
// These fire immediately on detection — no delayed explosion 5000 instructions later.

// Assert that a pointer is a valid host pointer (safe to pass to libc).
// Crashes immediately with a diagnostic message if the pointer is a guest ptr.
#define ASSERT_HOST_PTR(ptr, stub_name) do { \
    uintptr_t _p = (uintptr_t)(ptr); \
    ptr_class_t _c = ptr_classify(_p); \
    if (_c != PTR_CLASS_HOST && _c != PTR_CLASS_LIBC) { \
        ptr_die(_p, _c, stub_name, __FILE__, __LINE__, "ASSERT_HOST_PTR"); \
    } \
} while(0)

// Assert that a guest pointer has been translated to host before use.
// If the pointer is still a guest address, crash immediately.
#define ASSERT_GUEST_TRANSLATED(ptr, stub_name) do { \
    uintptr_t _p = (uintptr_t)(ptr); \
    ptr_class_t _c = ptr_classify(_p); \
    if (_c == PTR_CLASS_IMAGE || _c == PTR_CLASS_POOL || _c == PTR_CLASS_LOW32) { \
        ptr_die(_p, _c, stub_name, __FILE__, __LINE__, "ASSERT_GUEST_TRANSLATED"); \
    } \
} while(0)

// === API ===

// Classify a pointer value
ptr_class_t ptr_classify(uintptr_t p);

// Initialize classification context (call once at startup)
void ptr_classify_init(uintptr_t image_base, uintptr_t image_end,
                       uintptr_t pool_base,  uintptr_t pool_end,
                       uintptr_t kuser_base, uintptr_t kuser_end);

// Fatal: print diagnostic and abort
void ptr_die(uintptr_t ptr, ptr_class_t class, const char* stub,
             const char* file, int line, const char* assert_type);

#ifdef __cplusplus
}
#endif

#endif // POINTER_PROVENANCE_H

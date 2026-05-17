#ifndef TRACE_RING_H
#define TRACE_RING_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

// === Ring buffer size ===
#define TRACE_RING_SIZE 4096

// === Event types ===
typedef enum {
    TRACE_HOST_LIBC_CALL   = 1,
    TRACE_STUB_ENTER       = 2,
    TRACE_STUB_EXIT        = 3,
    TRACE_BAD_PTR          = 4,
    TRACE_PTR_ARG          = 5,
    TRACE_INDIRECT_CALL    = 6,
    TRACE_SINGLESTEP       = 7,
    TRACE_POOL_ALLOC       = 8,
    TRACE_POOL_FREE        = 9,
    TRACE_MEM_WRITE_PTR    = 10,
} trace_event_type_t;

// === Libc function IDs (stored in a3 for TRACE_HOST_LIBC_CALL) ===
#define TRACE_HOST_STRSTR    1
#define TRACE_HOST_FPRINTF   2
#define TRACE_HOST_WRITE     3
#define TRACE_HOST_VSNPRINTF 4
#define TRACE_HOST_STRLEN    5
#define TRACE_HOST_STRCMP    6
#define TRACE_HOST_STRCHR    7
#define TRACE_HOST_MEMCPY    8
#define TRACE_HOST_MEMMOVE   9
#define TRACE_HOST_SNPRINTF  10

// === Event structure (natural alignment, 64 bytes) ===
typedef struct {
    uint32_t step;       // global event counter
    uint32_t type;       // trace_event_type_t
    uint32_t flags;      // extra flags
    uint32_t ptr_class;  // guest_region_kind_t (compact)
    uint64_t rip;        // RIP at event time
    uint64_t a0;         // arg0
    uint64_t a1;         // arg1
    uint64_t a2;         // arg2
    uint64_t a3;         // arg3 (or libc fn id / stub id)
    uint64_t caller;     // return address
} trace_event_t;

// === API ===

// Enable/disable ring recording (default: on, unless LWK_TRACE=0)
void trace_ring_set_enabled(int enabled);
int  trace_ring_is_enabled(void);

// Insert event into ring buffer
void trace_ring_put(uint32_t type, uint32_t flags,
                    uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
                    uint64_t caller, uint32_t ptr_class);

// Signal-safe dump of last N events to stderr
void trace_ring_dump(int last_n);

// Global step counter (for diagnostics)
extern uint32_t g_trace_step;

// === Convenience macros ===

#define TRACE_BAD_PTR(ptr, ctx_class) do { \
    uint64_t _ptr = (uint64_t)(uintptr_t)(ptr); \
    trace_ring_put(TRACE_BAD_PTR, 0, _ptr, 0, 0, 0, \
                   (uint64_t)(uintptr_t)__builtin_return_address(0), \
                   (ctx_class)); \
} while(0)

#define TRACE_HOST_CALL(fn_id, a0, a1, a2) do { \
    trace_ring_put(TRACE_HOST_LIBC_CALL, 0, \
                   (uint64_t)(uintptr_t)(a0), (uint64_t)(uintptr_t)(a1), \
                   (uint64_t)(uintptr_t)(a2), (uint64_t)(fn_id), \
                   (uint64_t)(uintptr_t)__builtin_return_address(0), \
                   (uint32_t)(uintptr_t)(a0)); \
} while(0)

#define TRACE_STUB_ENTER(stub_id, a0, a1) do { \
    trace_ring_put(TRACE_STUB_ENTER, 0, \
                   (uint64_t)(uintptr_t)(a0), (uint64_t)(uintptr_t)(a1), \
                   0, (uint64_t)(stub_id), \
                   (uint64_t)(uintptr_t)__builtin_return_address(0), \
                   (uint32_t)(uintptr_t)(a0)); \
} while(0)

#define TRACE_STUB_EXIT(stub_id, retval) do { \
    trace_ring_put(TRACE_STUB_EXIT, 0, \
                   (uint64_t)(uintptr_t)(retval), 0, 0, (uint64_t)(stub_id), \
                   (uint64_t)(uintptr_t)__builtin_return_address(0), \
                   0); \
} while(0)

#define TRACE_INDIRECT_CALL(target, rip, caller) do { \
    trace_ring_put(TRACE_INDIRECT_CALL, 0, \
                   (uint64_t)(uintptr_t)(target), (uint64_t)(rip), \
                   0, 0, \
                   (uint64_t)(uintptr_t)(caller), 0); \
} while(0)

#define TRACE_POOL_ALLOC(ptr, size, tag, caller) do { \
    trace_ring_put(TRACE_POOL_ALLOC, 0, \
                   (uint64_t)(uintptr_t)(ptr), (uint64_t)(size), \
                   (uint64_t)(tag), 0, \
                   (uint64_t)(uintptr_t)(caller), 0); \
} while(0)

#define TRACE_POOL_FREE(ptr, caller) do { \
    trace_ring_put(TRACE_POOL_FREE, 0, \
                   (uint64_t)(uintptr_t)(ptr), 0, 0, 0, \
                   (uint64_t)(uintptr_t)(caller), 0); \
} while(0)

// Stub IDs for TRACE_STUB_ENTER/EXIT
#define STUB_SWPRINTF_S    1
#define STUB_VSWPRINTF_S   2
#define STUB_VSNWPRINTF    3
#define STUB_SNPRINTF_S    4
#define STUB_VSPRINTF_S    5
#define STUB_STRLEN        6
#define STUB_STRCMP        7
#define STUB_STRCHR        8
#define STUB_IOCREATEFILE  9
#define STUB_ZWWRITEFILE   10
#define STUB_ZWREADFILE    11
#define STUB_ZWCLOSE       12
#define STUB_EXALLOC       13
#define STUB_EXFREE        14
#define STUB_KEREGCB       15
#define STUB_KEDEREGCB     16
#define STUB_MEMCPY        17
#define STUB_MEMSET        18
#define STUB_BCRYPTOPEN    19
#define STUB_BCRYPTGET     20
#define STUB_BCRYPTCREATE  21
#define STUB_BCRYPTHASH    22
#define STUB_BCRYPTFINISH  23
#define STUB_BCRYPTDESTROY 24
#define STUB_BCRYPTCLOSE   25
#define STUB_BCRYPTVERIFY  26
#define STUB_BCRYPTIMPORT  27
#define STUB_ZWOPENFILE    28
#define STUB_ZWQUERYINFO   29

#ifdef __cplusplus
}
#endif

#endif // TRACE_RING_H

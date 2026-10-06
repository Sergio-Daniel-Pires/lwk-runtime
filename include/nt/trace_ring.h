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
    TRACE_CONTROL_TRANSFER = 11,
    TRACE_ESCAPE           = 12,
    TRACE_RET              = 13,
    TRACE_TRUNC_CANDIDATE  = 14,
    TRACE_KUSER_READ       = 15,
} trace_event_type_t;

// === Opcode category flags for TRACE_SINGLESTEP (stored in a3 low byte) ===
#define SS_OP_CALL        1
#define SS_OP_JMP         2
#define SS_OP_RET         3
#define SS_OP_INDIRECT    4
#define SS_OP_COND_BR     5
#define SS_OP_OTHER       0

// === Escape kinds for TRACE_ESCAPE (stored in a2) ===
#define ESCAPE_VIA_CALL   1
#define ESCAPE_VIA_JMP    2
#define ESCAPE_VIA_RET    3
#define ESCAPE_VIA_INDIR  4
#define ESCAPE_VIA_OTHER  5

// === Target classes for pointer classification ===
#define PTR_CLASS_IMAGE   1
#define PTR_CLASS_POOL    2
#define PTR_CLASS_STACK   3
#define PTR_CLASS_KUSER   4
#define PTR_CLASS_HOST    5
#define PTR_CLASS_LIBC    6
#define PTR_CLASS_UNKNOWN 7
#define PTR_CLASS_LOW32   8
#define PTR_CLASS_OBJECT  9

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

// Variant that allows specifying RIP explicitly (useful for exception handlers).
void trace_ring_put_rip(uint32_t type, uint32_t flags,
                        uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
                        uint64_t caller, uint32_t ptr_class, uint64_t rip);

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

// Scan ring for last STUB_EXIT with given stub_id, returns 0 if params not found
int trace_ring_find_stub_exit(uint32_t stub_id, uint64_t* out_retval);

// Payload write tracking for bootstatus buffer
void trace_ring_set_payload_track(uint64_t guest_ea, size_t len);
int  trace_ring_get_payload_track(uint64_t* out_ea, size_t* out_len);
void trace_ring_set_read_track(uint64_t guest_ea, size_t len);
int  trace_ring_get_read_track(uint64_t* out_ea, size_t* out_len);

#ifdef __cplusplus
}
#endif

#endif // TRACE_RING_H

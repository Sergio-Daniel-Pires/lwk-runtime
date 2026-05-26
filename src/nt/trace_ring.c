#include "nt/trace_ring.h"
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "nt/platform/platform.h"

// === Ring buffer state ===
static trace_event_t g_ring[TRACE_RING_SIZE];
static uint32_t g_head = 0;
uint32_t g_trace_step = 0;

// Trace enable (default: on; LWK_TRACE=0 disables)
static int g_trace_enabled = -1;

// Write a single char to stderr (signal-safe)
static void ring_putc(char c) {
    write(STDERR_FILENO, &c, 1);
}

// Write a string to stderr (signal-safe)
static void ring_puts(const char* s) {
    if (!s) return;
    size_t len = 0;
    while (s[len]) len++;
    write(STDERR_FILENO, s, len);
}

// Write hex uint64 to stderr (signal-safe, no printf)
static void ring_puthex64(uint64_t v) {
    char buf[19];
    int i = 18;
    buf[i--] = 0;
    if (v == 0) {
        ring_puts("0x0");
        return;
    }
    while (v && i >= 2) {
        unsigned d = v & 0xF;
        buf[i--] = d < 10 ? '0' + d : 'a' + d - 10;
        v >>= 4;
    }
    buf[i--] = 'x';
    buf[i--] = '0';
    ring_puts(&buf[i + 1]);
}

// Write hex uint32 to stderr (signal-safe)
static void ring_puthex32(uint32_t v) {
    ring_puthex64((uint64_t)v);
}

// Write decimal unsigned to stderr (signal-safe)
static void ring_putdec(uint32_t v) {
    char buf[12];
    int i = 11;
    buf[i--] = 0;
    if (v == 0) {
        ring_putc('0');
        return;
    }
    while (v && i >= 0) {
        buf[i--] = '0' + (v % 10);
        v /= 10;
    }
    ring_puts(&buf[i + 1]);
}

// === Ring enable/disable ===

void trace_ring_set_enabled(int enabled) {
    g_trace_enabled = enabled ? 1 : 0;
}

int trace_ring_is_enabled(void) {
    if (g_trace_enabled < 0) {
        const char* v = getenv("LWK_TRACE");
        g_trace_enabled = (v && v[0] == '0') ? 0 : 1;
    }
    return g_trace_enabled;
}

// === API ===

void trace_ring_put(uint32_t type, uint32_t flags,
                    uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
                    uint64_t caller, uint32_t ptr_class) {
    if (!trace_ring_is_enabled()) return;

    uint32_t idx = g_head % TRACE_RING_SIZE;
    g_head++;

    trace_event_t* e = &g_ring[idx];
    memset(e, 0, sizeof(*e));
    e->step      = g_trace_step++;
    e->type      = type;
    e->flags     = flags;
    e->ptr_class = ptr_class;
    e->caller    = caller;
    e->rip       = 0;
    e->a0        = a0;
    e->a1        = a1;
    e->a2        = a2;
    e->a3        = a3;
}

void trace_ring_put_rip(uint32_t type, uint32_t flags,
                        uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
                        uint64_t caller, uint32_t ptr_class, uint64_t rip) {
    if (!trace_ring_is_enabled()) return;

    uint32_t idx = g_head % TRACE_RING_SIZE;
    g_head++;

    trace_event_t* e = &g_ring[idx];
    memset(e, 0, sizeof(*e));
    e->step      = g_trace_step++;
    e->type      = type;
    e->flags     = flags;
    e->ptr_class = ptr_class;
    e->caller    = caller;
    e->rip       = rip;
    e->a0        = a0;
    e->a1        = a1;
    e->a2        = a2;
    e->a3        = a3;
}

static const char* ring_type_name(uint32_t type) {
    switch (type) {
        case TRACE_HOST_LIBC_CALL:   return "HOST_LIBC_CALL";
        case TRACE_STUB_ENTER:       return "STUB_ENTER";
        case TRACE_STUB_EXIT:        return "STUB_EXIT";
        case TRACE_BAD_PTR:          return "BAD_PTR";
        case TRACE_PTR_ARG:          return "PTR_ARG";
        case TRACE_INDIRECT_CALL:    return "INDIRECT_CALL";
        case TRACE_SINGLESTEP:       return "SINGLESTEP";
        case TRACE_POOL_ALLOC:       return "POOL_ALLOC";
        case TRACE_POOL_FREE:        return "POOL_FREE";
        case TRACE_MEM_WRITE_PTR:    return "MEM_WRITE_PTR";
        case TRACE_CONTROL_TRANSFER: return "CTRL_TRANSFER";
        case TRACE_ESCAPE:           return "ESCAPE";
        case TRACE_RET:              return "RET";
        case TRACE_TRUNC_CANDIDATE:  return "TRUNC_CAND";
        case TRACE_KUSER_READ:       return "KUSER_READ";
        default:                     return "?";
    }
}

static const char* ring_host_fn_name(uint32_t fn_id) {
    switch (fn_id) {
        case TRACE_HOST_STRSTR:    return "strstr";
        case TRACE_HOST_FPRINTF:   return "fprintf";
        case TRACE_HOST_WRITE:     return "write";
        case TRACE_HOST_VSNPRINTF: return "vsnprintf";
        case TRACE_HOST_STRLEN:    return "strlen";
        case TRACE_HOST_STRCMP:    return "strcmp";
        case TRACE_HOST_STRCHR:    return "strchr";
        case TRACE_HOST_MEMCPY:    return "memcpy";
        case TRACE_HOST_MEMMOVE:   return "memmove";
        case TRACE_HOST_SNPRINTF:  return "snprintf";
        default:                   return "?";
    }
}

static const char* ring_stub_name(uint32_t stub_id) {
    switch (stub_id) {
        case STUB_SWPRINTF_S:  return "swprintf_s";
        case STUB_VSWPRINTF_S: return "vswprintf_s";
        case STUB_VSNWPRINTF:  return "_vsnwprintf";
        case STUB_SNPRINTF_S:  return "_snprintf_s";
        case STUB_VSPRINTF_S:  return "vsprintf_s";
        case STUB_STRLEN:      return "strlen";
        case STUB_STRCMP:      return "strcmp";
        case STUB_STRCHR:      return "strchr";
        case STUB_IOCREATEFILE:return "IoCreateFileEx";
        case STUB_ZWWRITEFILE: return "ZwWriteFile";
        case STUB_ZWREADFILE:  return "ZwReadFile";
        case STUB_ZWCLOSE:     return "ZwClose";
        case STUB_EXALLOC:     return "ExAllocatePool";
        case STUB_EXFREE:      return "ExFreePool";
        case STUB_KEREGCB:     return "KeRegBugChkCB";
        case STUB_KEDEREGCB:   return "KeDeregBugChkCB";
        case STUB_MEMCPY:      return "memcpy";
        case STUB_MEMSET:      return "memset";
        case STUB_BCRYPTOPEN:  return "BCryptOpenAlg";
        case STUB_BCRYPTGET:   return "BCryptGetProp";
        case STUB_BCRYPTCREATE:return "BCryptCreateHash";
        case STUB_BCRYPTHASH:  return "BCryptHashData";
        case STUB_BCRYPTFINISH:return "BCryptFinishHash";
        case STUB_BCRYPTDESTROY:return "BCryptDestroyHash";
        case STUB_BCRYPTCLOSE: return "BCryptCloseAlg";
        case STUB_BCRYPTVERIFY:return "BCryptVerifySig";
        case STUB_BCRYPTIMPORT:return "BCryptImportKey";
        case STUB_ZWOPENFILE:  return "ZwOpenFile";
        case STUB_ZWQUERYINFO: return "ZwQueryInfo";
        default:               return "?";
    }
}

static void ring_dump_event(const trace_event_t* e) {
    ring_putc('[');
    ring_putdec(e->step);
    ring_puts("] ");
    ring_puts(ring_type_name(e->type));
    ring_putc(' ');

    switch (e->type) {
    case TRACE_HOST_LIBC_CALL:
        ring_puts("fn=");
        ring_puts(ring_host_fn_name((uint32_t)e->a3));
        ring_puts(" a0=");
        ring_puthex64(e->a0);
        if (e->a1) { ring_puts(" a1="); ring_puthex64(e->a1); }
        ring_puts(" caller=");
        ring_puthex64(e->caller);
        break;
    case TRACE_BAD_PTR:
        ring_puts("ptr=");
        ring_puthex64(e->a0);
        ring_puts(" class=");
        ring_puthex32(e->ptr_class);
        ring_puts(" caller=");
        ring_puthex64(e->caller);
        break;
    case TRACE_STUB_ENTER:
        ring_puts("stub=");
        ring_puts(ring_stub_name((uint32_t)e->a3));
        ring_puts(" arg=");
        ring_puthex64(e->a0);
        break;
    case TRACE_STUB_EXIT:
        ring_puts("stub=");
        ring_puts(ring_stub_name((uint32_t)e->a3));
        ring_puts(" ret=0x");
        ring_puthex64(e->a0);
        break;
    case TRACE_INDIRECT_CALL:
        ring_puts("target=");
        ring_puthex64(e->a0);
        ring_puts(" rip=");
        ring_puthex64(e->a1);
        ring_puts(" caller=");
        ring_puthex64(e->caller);
        break;
    case TRACE_KUSER_READ:
        ring_puts("fault=");
        ring_puthex64(e->a0);
        ring_puts(" shadow=");
        ring_puthex64(e->a1);
        ring_puts(" off=");
        ring_puthex64(e->a3);
        ring_puts(" val=");
        ring_puthex64(e->a2);
        ring_puts(" rip=");
        ring_puthex64(e->rip);
        break;
    case TRACE_POOL_ALLOC:
        ring_puts("ptr=");
        ring_puthex64(e->a0);
        ring_puts(" sz=");
        ring_putdec((uint32_t)e->a1);
        ring_puts(" tag=0x");
        ring_puthex32((uint32_t)e->a2);
        ring_puts(" caller=");
        ring_puthex64(e->caller);
        break;
    case TRACE_POOL_FREE:
        ring_puts("ptr=");
        ring_puthex64(e->a0);
        ring_puts(" caller=");
        ring_puthex64(e->caller);
        break;
    case TRACE_SINGLESTEP:
        ring_puts("off=0x");
        ring_puthex32((uint32_t)e->a0);
        ring_puts(" bytes=");
        ring_puthex64(e->a1);
        ring_puts(" rsp=");
        ring_puthex64(e->caller);
        ring_puts(" rax_old=");
        ring_puthex64(e->a2);
        ring_puts(" rax=");
        ring_puthex64(e->a3);
        break;
    case TRACE_CONTROL_TRANSFER:
        ring_puts("from=0x");
        ring_puthex32((uint32_t)e->a0);
        ring_puts(" -> 0x");
        ring_puthex64(e->a1);
        break;
    case TRACE_ESCAPE:
        ring_puts("last_img=0x");
        ring_puthex32((uint32_t)e->a0);
        ring_puts(" -> 0x");
        ring_puthex64(e->a1);
        ring_puts(" via=");
        ring_putdec((uint32_t)e->a2);
        break;
    case TRACE_RET:
        ring_puts("from=0x");
        ring_puthex32((uint32_t)e->a0);
        ring_puts(" -> [rsp]=0x");
        ring_puthex64(e->a1);
        break;
    case TRACE_TRUNC_CANDIDATE:
        ring_puts("fault=0x");
        ring_puthex64(e->a0);
        ring_puts(" reg_lo=0x");
        ring_puthex32((uint32_t)e->a1);
        ring_puts(" delta=0x");
        ring_puthex32((uint32_t)e->a2);
        break;
    default:
        ring_puts("a0=");
        ring_puthex64(e->a0);
        ring_puts(" a1=");
        ring_puthex64(e->a1);
        ring_puts(" a2=");
        ring_puthex64(e->a2);
        break;
    }
    ring_putc('\n');
}

void trace_ring_dump(int last_n) {
    uint32_t total = g_head;
    if ((uint32_t)last_n > total) last_n = (int)total;
    uint32_t start = total - (uint32_t)last_n;

    ring_puts("\n=== TRACE RING (");
    ring_putdec(last_n);
    ring_puts(" of ");
    ring_putdec(total);
    ring_puts(" events) ===\n");

    for (uint32_t i = start; i < total; i++) {
        const trace_event_t* e = &g_ring[i % TRACE_RING_SIZE];
        if (e->type == 0) continue;
        ring_dump_event(e);
    }

    ring_puts("=== END TRACE RING ===\n\n");
}

int trace_ring_find_stub_exit(uint32_t stub_id, uint64_t* out_retval) {
    uint32_t total = g_head;
    uint32_t limit = total < 1024 ? total : 1024;
    for (uint32_t i = total - 1; i > total - limit; i--) {
        const trace_event_t* e = &g_ring[i % TRACE_RING_SIZE];
        if (e->type == TRACE_STUB_EXIT && (uint32_t)e->a3 == stub_id) {
            if (out_retval) *out_retval = e->a0;
            return 1;
        }
    }
    return 0;
}

// Payload write tracking
static uint64_t g_payload_ea = 0;
static size_t   g_payload_len = 0;

void trace_ring_set_payload_track(uint64_t guest_ea, size_t len) {
    g_payload_ea = guest_ea;
    g_payload_len = len;
}

int trace_ring_get_payload_track(uint64_t* out_ea, size_t* out_len) {
    if (!g_payload_ea || !g_payload_len) return 0;
    if (out_ea) *out_ea = g_payload_ea;
    if (out_len) *out_len = g_payload_len;
    return 1;
}

// Read tracking for bootstatus buffer
static uint64_t g_read_ea = 0;
static size_t   g_read_len = 0;

void trace_ring_set_read_track(uint64_t guest_ea, size_t len) {
    g_read_ea = guest_ea;
    g_read_len = len;
}

int trace_ring_get_read_track(uint64_t* out_ea, size_t* out_len) {
    if (!g_read_ea || !g_read_len) return 0;
    if (out_ea) *out_ea = g_read_ea;
    if (out_len) *out_len = g_read_len;
    return 1;
}

#include "nt/ntcrt_stubs.h"
#include "nt/runtime_event_trace.h"
#include "nt/guest_ptr.h"
#include "nt/trace_ring.h"
#include "driver/log.h"
#include <string.h>
#include <stdlib.h>
#include "trace/trace_dfg.h"
#include <stdarg.h>

extern int g_dfg_enabled;
extern void* pool_kernel_translate(void* addr);

static const char* classify_arg(uintptr_t v) {
    if (v == 0) return "ZERO";
    if (v < 0x1000) return "SMALL_INT";
    if (v >= 0x700000000000ULL && v < 0x708000000000ULL) return "POOL_PTR";
    if (v >= 0xFFFF800000000000ULL && v < 0xFFFF810000000000ULL) return "POOL_PTR(legacy)";
    if (v >= 0xFFFFF78000000000ULL && v < 0xFFFFF78000001000ULL) return "KUSER_PTR";
    if (v >= 0x7F0000000000ULL && v < 0x800000000000ULL) return "STACK_PTR";
    if (v >= 0x560000000000ULL && v < 0x570000000000ULL) return "HOST_PTR";
    if (v >= 0x140000000ULL && v < 0x170000000ULL) return "IMAGE_PTR";
    if (v < 0x10000) return "SMALL_INT";
    if (v > 0x10000 && v < 0x800000000000ULL) return "USER_PTR";
    if (v > 0x800000000000ULL) return "KERNEL_OR_ENC";
    return "GARBAGE";
}

// Returns 1 if the pointer looks like a Windows VA that is NOT a valid host pointer.
// Safe host pointers: IMAGE_PTR range (0x140000000+), HOST_PTR range, STACK_PTR range.
// Unsafe: USER_PTR (0x10000 - 0x7FFFFFFFFFFF), KERNEL_OR_ENC, GARBAGE, SMALL_INT.
static int is_foreign_ptr(uintptr_t p) {
    const char* cls = classify_arg(p);
    // These are safe: they exist in the host process address space
    if (p >= 0x700000000000ULL && p < 0x708000000000ULL) return 0;  // POOL_PTR (mapped)
    if (p >= 0x140000000ULL && p < 0x170000000ULL) return 0;  // IMAGE_PTR
    if (p >= 0x560000000000ULL && p < 0x570000000000ULL) return 0;  // HOST_PTR (approx)
    if (p >= 0x7F0000000000ULL && p < 0x800000000000ULL) return 0;  // STACK_PTR
    if (p == 0) return 1;
    if (p < 0x10000) return 1;
    // Kernel pool addresses (0xFFFF8000xxxxxxxx) are not host pointers
    if (p >= 0xFFFF800000000000ULL && p < 0xFFFFFF0000000000ULL) return 1;
    // Reject anything that looks like a truncated Windows user address
    if (p < 0x800000000000ULL && p > 0x10000) return 1;
    return 0;  // default: allow
}

// Translate a guest pointer to host pointer (kernel pool -> host backing)
// Primary: use the centralized guest_ptr layer. Fallback: pool_kernel_translate.
extern void* pool_kernel_translate(void* addr);

static inline const char* safe_str_ptr(const char* p) {
    if (!p) return NULL;
    uint64_t gp = (uint64_t)(uintptr_t)p;
    guest_ptr_result_t gr = runtime_guest_to_host(gp, GUEST_STRING_MAX_BOUND, GUEST_ACCESS_STRING);
    if (gr.host_ptr && gr.exact) {
        if (gr.region == GUEST_REGION_STACK) {
            guest_ptr_detect_host_leak(gp, "safe_str_ptr(stack pass-through)");
        }
        return (const char*)gr.host_ptr;
    }
    // Fallback to old translator for non-exact matches
    void* translated = pool_kernel_translate((void*)p);
    if (translated != (void*)p) {
        return (const char*)translated;
    }
    // If raw fallback is allowed, pass through raw (legacy)
    if (guest_ptr_allow_raw_fallback()) {
        return p;
    }
    // Hard fail
    LOG_WARN("[safe_str_ptr] translation failed: ptr=%p region=%s reason=%s",
             p, gr.region_name, gr.fail_reason ? gr.fail_reason : "?");
    guest_ptr_detect_host_leak(gp, "safe_str_ptr");
    return NULL;
}

static inline const uint16_t* safe_wstr_ptr(const uint16_t* p) {
    if (!p) return NULL;
    uint64_t gp = (uint64_t)(uintptr_t)p;
    guest_ptr_result_t gr = runtime_guest_to_host(gp, GUEST_STRING_MAX_BOUND, GUEST_ACCESS_WSTRING);
    if (gr.host_ptr && gr.exact) {
        return (const uint16_t*)gr.host_ptr;
    }
    void* translated = pool_kernel_translate((void*)p);
    if (translated != (void*)p) {
        return (const uint16_t*)translated;
    }
    if (guest_ptr_allow_raw_fallback()) {
        return p;
    }
    LOG_WARN("[safe_wstr_ptr] translation failed: ptr=%p region=%s reason=%s",
             p, gr.region_name, gr.fail_reason ? gr.fail_reason : "?");
    guest_ptr_detect_host_leak(gp, "safe_wstr_ptr");
    return NULL;
}

#define RUNTIME_FORMAT_MAX 4096
#define RUNTIME_OUTPUT_MAX 8192

typedef uint16_t WCHAR16;
typedef __builtin_ms_va_list ms_va_list;

// ---- WCHAR16 minimal helpers (no libc wide functions) ----

static void w16_format_preview(const WCHAR16* fmt, char* out, size_t out_cap) {
    size_t i = 0;
    if (!out || out_cap == 0) return;
    if (!fmt) { strcpy(out, "<null>"); return; }
    // Diagnostic: detect truncated/host pointers used as format strings
    {
        uintptr_t fp = (uintptr_t)fmt;
        if (fp > 0 && fp < 0x800000000000ULL) {
            LOG_WARN("[STRING_ARG_TRUNC?] w16_format_preview fmt=%p class=%s low32=0x%08x",
                     (void*)fp, classify_arg(fp), (uint32_t)fp);
        }
    }
    while (fmt[i] && i + 1 < out_cap) {
        uint16_t ch = fmt[i];
        out[i] = (ch >= 0x20 && ch <= 0x7e) ? (char)ch : '?';
        i++;
    }
    out[i] = 0;
}

static int w16_putc(WCHAR16* out, size_t cap, size_t* pos, char c) {
    if (!out || !pos || cap == 0) return -1;
    if (*pos + 1 >= cap) { out[cap - 1] = 0; return -1; }
    out[*pos] = (WCHAR16)(unsigned char)c;
    (*pos)++;
    out[*pos] = 0;
    return 0;
}

static int w16_put_ascii(WCHAR16* out, size_t cap, size_t* pos, const char* s) {
    if (!s) s = "(null)";
    while (*s) { if (w16_putc(out, cap, pos, *s++) != 0) return -1; }
    return 0;
}

static int w16_put_uint(WCHAR16* out, size_t cap, size_t* pos,
                        unsigned long long value, int base, int width,
                        int zero_pad, int uppercase) {
    char fmt[16], tmp[64];
    if (base == 16)
        snprintf(fmt, sizeof(fmt), "%%%s%d%s", zero_pad ? "0" : "", width, uppercase ? "llX" : "llx");
    else
        snprintf(fmt, sizeof(fmt), "%%%s%dllu", zero_pad ? "0" : "", width);
    snprintf(tmp, sizeof(tmp), fmt, value);
    return w16_put_ascii(out, cap, pos, tmp);
}

static int w16_put_int(WCHAR16* out, size_t cap, size_t* pos,
                       long long value, int width, int zero_pad) {
    char fmt[16], tmp[64];
    snprintf(fmt, sizeof(fmt), "%%%s%dlld", zero_pad ? "0" : "", width);
    snprintf(tmp, sizeof(tmp), fmt, value);
    return w16_put_ascii(out, cap, pos, tmp);
}

// ---- Existing utf16 helpers ----

static size_t utf16_strnlen(const uint16_t* s, size_t max) {
    size_t n = 0;
    while (n < max && s[n]) n++;
    return n;
}

static int utf16_to_ascii_lossy(const uint16_t* src, char* dst, size_t dst_size) {
    if (!src || !dst || dst_size == 0) return -1;
    size_t i;
    for (i = 0; i + 1 < dst_size && src[i]; i++) {
        dst[i] = (src[i] <= 0x7F) ? (char)src[i] : '?';
    }
    dst[i] = '\0';
    return 0;
}

static int ascii_to_utf16(const char* src, uint16_t* dst, size_t dst_count) {
    if (!src || !dst || dst_count == 0) return -1;
    size_t i;
    for (i = 0; i + 1 < dst_count && src[i]; i++) {
        dst[i] = (uint16_t)(unsigned char)src[i];
    }
    dst[i] = 0;
    return 0;
}

__attribute__((ms_abi))
size_t runtime_strnlen(const char* s, size_t maxlen) {
    if (!s) return 0;
    size_t n = 0;
    while (n < maxlen && s[n]) n++;
    return n;
}

__attribute__((ms_abi))
int strncpy_s(char* dst, size_t dst_size, const char* src, size_t count) {
    if (!dst || dst_size == 0) return 22;
    if (!src || count == 0) { dst[0] = '\0'; return 0; }

    size_t i;
    int truncated = 0;

    for (i = 0; i < count && i + 1 < dst_size && src[i]; i++) {
        dst[i] = src[i];
    }
    if (i < dst_size) dst[i] = '\0';

    if (i < count && src[i] != '\0') truncated = 1;

    return truncated ? 34 : 0;
}

__attribute__((ms_abi))
size_t runtime_wcslen16(const uint16_t* s) {
    if (!s) return 0;
    size_t n = 0;
    while (s[n]) n++;
    return n;
}

__attribute__((ms_abi))
int wcscpy_s(uint16_t* dst, size_t dst_count, const uint16_t* src) {
    if (!dst || dst_count == 0) return 22;
    if (!src) { dst[0] = 0; return 0; }

    size_t slen = runtime_wcslen16(src);
    if (slen + 1 > dst_count) { dst[0] = 0; return 34; }

    for (size_t i = 0; i <= slen && i < dst_count; i++) {
        dst[i] = src[i];
    }

    return 0;
}

__attribute__((ms_abi))
int wcscat_s(uint16_t* dst, size_t dst_count, const uint16_t* src) {
    if (!dst || dst_count == 0) return 22;
    if (!src) return 0;

    size_t dlen = runtime_wcslen16(dst);
    size_t slen = runtime_wcslen16(src);

    if (dlen + slen + 1 > dst_count) { dst[0] = 0; return 34; }

    for (size_t i = 0; i <= slen && dlen + i < dst_count; i++) {
        dst[dlen + i] = src[i];
    }

    return 0;
}

// === Narrow-char minimal formatter (no libc) ===

static int char_putc(char* out, size_t cap, size_t* pos, char c) {
    if (!out || !pos || cap == 0) return -1;
    if (*pos + 1 >= cap) { out[cap - 1] = 0; return -1; }
    out[*pos] = c; (*pos)++; out[*pos] = 0;
    return 0;
}

static int char_put_str(char* out, size_t cap, size_t* pos, const char* s) {
    if (!s) s = "(null)";
    uintptr_t sp = (uintptr_t)s;
    if (sp > 0x10000 && sp != (uintptr_t)(ptrdiff_t)"(null)") {
        guest_ptr_result_t gr = runtime_guest_to_host(sp, GUEST_STRING_MAX_BOUND, GUEST_ACCESS_STRING);
        int safe = (gr.exact && (gr.region == GUEST_REGION_POOL ||
                                  gr.region == GUEST_REGION_STACK ||
                                  gr.region == GUEST_REGION_IMAGE));
        if (!safe) {
            LOG_WARN("[BAD_STR_ARG] char_vformat %%s ptr=%p class=%s region=%s",
                     (void*)sp, classify_arg(sp), gr.region_name);
            s = "<bad-str>";
        }
    }
    while (*s) { if (char_putc(out, cap, pos, *s++) != 0) return -1; }
    return 0;
}

static int char_put_uint(char* out, size_t cap, size_t* pos,
                         unsigned long long v, int base, int w, int zp, int up) {
    char t[64]; int i = 0;
    if (v == 0) t[i++] = '0';
    else for (; v; v /= (unsigned)base) {
        unsigned d = (unsigned)(v % (unsigned)base);
        t[i++] = (char)(d < 10 ? '0' + d : (up ? 'A' : 'a') + d - 10);
    }
    while (i < w) t[i++] = zp ? '0' : ' ';
    for (int j = i - 1; j >= 0; j--) if (char_putc(out, cap, pos, t[j]) != 0) return -1;
    return 0;
}

static int char_put_int(char* out, size_t cap, size_t* pos, long long v, int w, int zp) {
    if (v < 0) { if (char_putc(out, cap, pos, '-') != 0) return -1; v = -v; }
    return char_put_uint(out, cap, pos, (unsigned long long)v, 10, w, zp, 0);
}

static int char_vformat_minimal(char* b, size_t sz, const char* f, ms_va_list a) {
    size_t p = 0;
    if (!b || !sz) return -1; b[0] = 0; if (!f) return -1;
    while (*f && p + 1 < sz) {
        if (*f != '%') { if (char_putc(b, sz, &p, *f++) != 0) return -1; continue; }
        f++;
        int zp = 0, w = 0, ll = 0, l = 0, h = 0;
        if (*f == '0') { zp = 1; f++; }
        while (*f >= '0' && *f <= '9') { w = w * 10 + (*f - '0'); f++; }
        if (*f == 'l') { l = 1; f++; if (*f == 'l') { ll = 1; l = 0; f++; } }
        if (*f == 'h') { h = 1; f++; }
        char s = *f++;
        if (s == '%') { char_putc(b, sz, &p, '%'); continue; }
        if (s == 's') { char_put_str(b, sz, &p, __builtin_va_arg(a, const char*)); continue; }
        if (s == 'p') { char_put_uint(b, sz, &p, (uintptr_t)__builtin_va_arg(a, void*), 16, 0, 0, 0); continue; }
        if (s == 'c') { char_putc(b, sz, &p, (char)__builtin_va_arg(a, int)); continue; }
        unsigned long long v = h ? (unsigned short)__builtin_va_arg(a, unsigned)
                              : ll ? __builtin_va_arg(a, unsigned long long)
                              : l  ? __builtin_va_arg(a, unsigned long)
                              :       __builtin_va_arg(a, unsigned);
        if (s == 'd' || s == 'i') char_put_int(b, sz, &p, (long long)v, w, zp);
        else char_put_uint(b, sz, &p, v, s == 'x' || s == 'X' ? 16 : 10, w, zp, s == 'X');
    }
    b[p] = 0; return (int)p;
}

// === _snprintf_s ===

__attribute__((ms_abi))
int _snprintf_s(char* buffer, size_t sizeOfBuffer, size_t count, const char* format, ...) {
    if (!buffer || sizeOfBuffer == 0) return 22;
    if (!format) return 22;

    // Diagnostic: detect truncated/host pointers
    {
        uintptr_t bp = (uintptr_t)buffer;
        uintptr_t fp = (uintptr_t)format;
        if (fp > 0 && fp < 0x800000000000ULL && fp > 0x10000) {
            LOG_WARN("[STRING_ARG_TRUNC?] _snprintf_s fmt=%p class=%s low32=0x%08x",
                     (void*)fp, classify_arg(fp), (uint32_t)fp);
        }
        if (bp > 0 && bp < 0x800000000000ULL && bp > 0x10000) {
            LOG_WARN("[STRING_ARG_TRUNC?] _snprintf_s buf=%p class=%s low32=0x%08x",
                     (void*)bp, classify_arg(bp), (uint32_t)bp);
        }
    }

    size_t limit;
    int allow_truncate = 0;

    if (count == (size_t)-1) {
        limit = sizeOfBuffer;
        allow_truncate = 1;
    } else if (count < sizeOfBuffer) {
        limit = count + 1;
    } else {
        limit = sizeOfBuffer;
    }

    ms_va_list args;
    __builtin_ms_va_start(args, format);
    int written = char_vformat_minimal(buffer, limit, format, args);
    __builtin_ms_va_end(args);

    buffer[sizeOfBuffer - 1] = '\0';

    if ((size_t)written >= limit && !allow_truncate) {
        return 34;
    }

    return written >= 0 ? written : 34;
}

__attribute__((ms_abi))
int vsprintf_s(char* buffer, size_t sizeOfBuffer, const char* format, va_list args) {
    if (!buffer || sizeOfBuffer == 0) return 22;
    if (!format) return 22;

    {
        uintptr_t bp = (uintptr_t)buffer;
        uintptr_t fp = (uintptr_t)format;
        if (fp > 0 && fp < 0x800000000000ULL && fp > 0x10000) {
            LOG_WARN("[STRING_ARG_TRUNC?] vsprintf_s fmt=%p class=%s low32=0x%08x",
                     (void*)fp, classify_arg(fp), (uint32_t)fp);
        }
        if (bp > 0 && bp < 0x800000000000ULL && bp > 0x10000) {
            LOG_WARN("[STRING_ARG_TRUNC?] vsprintf_s buf=%p class=%s low32=0x%08x",
                     (void*)bp, classify_arg(bp), (uint32_t)bp);
        }
    }

    int written = vsnprintf(buffer, sizeOfBuffer, format, args);

    buffer[sizeOfBuffer - 1] = '\0';

    if ((size_t)written >= sizeOfBuffer) {
        return 34;
    }

    return written >= 0 ? written : 34;
}

// ---- WCHAR16 minimal format parser ----

static int w16_vformat_minimal(WCHAR16* buffer, size_t sizeOfBuffer,
                               const WCHAR16* format, ms_va_list args) {
    size_t pos = 0;
    if (!buffer || sizeOfBuffer == 0) return -1;
    buffer[0] = 0;
    if (!format) return -1;

    size_t i = 0;
    while (format[i] != 0) {
        uint16_t ch = format[i];
        if (ch != '%') {
            if (ch <= 0x7f) { w16_putc(buffer, sizeOfBuffer, &pos, (char)ch); }
            else {
                if (pos + 1 >= sizeOfBuffer) { buffer[sizeOfBuffer - 1] = 0; return -1; }
                buffer[pos++] = ch; buffer[pos] = 0;
            }
            i++; continue;
        }
        i++;
        if (format[i] == '%') { w16_putc(buffer, sizeOfBuffer, &pos, '%'); i++; continue; }

        int zero_pad = 0, width = 0, length_h = 0, length_l = 0, length_ll = 0;
        if (format[i] == '0') { zero_pad = 1; i++; }
        while (format[i] >= '0' && format[i] <= '9') { width = width * 10 + (format[i] - '0'); i++; }
        if (format[i] == 'h') { length_h = 1; i++; }
        else if (format[i] == 'l') { i++; if (format[i] == 'l') { length_ll = 1; i++; } else { length_l = 1; } }
        // Windows %I64 / %I32 length modifiers
        else if (format[i] == 'I') { i++; if (format[i] == '6' && format[i+1] == '4') { length_ll = 1; i += 2; } else if (format[i] == '3' && format[i+1] == '2') { length_l = 1; i += 2; } }

        uint16_t spec = format[i];
        if (spec == 0) break;
        i++;

        switch (spec) {
            case 'u': case 'd': case 'i': case 'x': case 'X': {
                unsigned long long v;
                if (length_h)      v = (unsigned long long)(unsigned short)__builtin_va_arg(args, unsigned int);
                else if (length_ll) v = __builtin_va_arg(args, unsigned long long);
                else if (length_l)  v = __builtin_va_arg(args, unsigned long);
                else                v = __builtin_va_arg(args, unsigned int);

                if (spec == 'd' || spec == 'i') {
                    if (w16_put_int(buffer, sizeOfBuffer, &pos, (long long)v, width, zero_pad) != 0)
                        return -1;
                } else {
                    int base = (spec == 'x' || spec == 'X') ? 16 : 10;
                    if (w16_put_uint(buffer, sizeOfBuffer, &pos, v, base, width, zero_pad, spec == 'X') != 0)
                        return -1;
                }
                break;
            }
            case 's': {
                const WCHAR16* s = __builtin_va_arg(args, const WCHAR16*);
                if (!s) s = (const WCHAR16*)L"(null)";
                {
                    uintptr_t sp = (uintptr_t)s;
                    if (sp != (uintptr_t)L"(null)" && sp > 0x10000) {
                        guest_ptr_result_t gr = runtime_guest_to_host(sp, GUEST_STRING_MAX_BOUND, GUEST_ACCESS_WSTRING);
                        int safe = (gr.exact && (gr.region == GUEST_REGION_POOL ||
                                                  gr.region == GUEST_REGION_STACK ||
                                                  gr.region == GUEST_REGION_IMAGE));
                        if (!safe) {
                            void* caller = __builtin_return_address(0);
                            TRACE_BAD_PTR(s, (uint32_t)gr.region);
                            LOG_WARN("[BAD_STR_ARG] w16_vformat %%s ptr=%p class=%s region=%s reason=%s caller=%p",
                                     (void*)sp, classify_arg(sp),
                                     gr.region_name,
                                     gr.fail_reason ? gr.fail_reason : "?",
                                     caller);
                            const char* bad = "<bad-str>";
                            while (*bad) {
                                if (pos + 1 >= sizeOfBuffer) { buffer[sizeOfBuffer - 1] = 0; return -1; }
                                buffer[pos++] = (WCHAR16)*bad++; buffer[pos] = 0;
                            }
                            break;
                        }
                    }
                }
                while (*s) {
                    if (pos + 1 >= sizeOfBuffer) { buffer[sizeOfBuffer - 1] = 0; return -1; }
                    buffer[pos++] = *s++; buffer[pos] = 0;
                }
                break;
            }
            case 'S': {
                const char* s = __builtin_va_arg(args, const char*);
                {
                    uintptr_t sp = (uintptr_t)s;
                    if (sp > 0x10000) {
                        guest_ptr_result_t gr = runtime_guest_to_host(sp, GUEST_STRING_MAX_BOUND, GUEST_ACCESS_STRING);
                        int safe = (gr.exact && (gr.region == GUEST_REGION_POOL ||
                                                  gr.region == GUEST_REGION_STACK ||
                                                  gr.region == GUEST_REGION_IMAGE));
                        if (!safe) {
                            void* caller = __builtin_return_address(0);
                            TRACE_BAD_PTR(s, (uint32_t)gr.region);
                            LOG_WARN("[BAD_STR_ARG] w16_vformat %%S ptr=%p class=%s region=%s reason=%s caller=%p",
                                     (void*)sp, classify_arg(sp),
                                     gr.region_name,
                                     gr.fail_reason ? gr.fail_reason : "?",
                                     caller);
                            const char* bad = "<bad-str>";
                            if (w16_put_ascii(buffer, sizeOfBuffer, &pos, bad) != 0) return -1;
                            break;
                        }
                    }
                }
                if (w16_put_ascii(buffer, sizeOfBuffer, &pos, s) != 0) return -1;
                break;
            }
            case 'c':
                w16_putc(buffer, sizeOfBuffer, &pos, (char)__builtin_va_arg(args, int));
                break;
            default:
                buffer[0] = 0;
                return -1;
        }
    }
    buffer[pos] = 0;
    return (int)pos;
}

__attribute__((ms_abi))
int vswprintf_s(uint16_t* buffer, size_t sizeOfBuffer, const uint16_t* format, ms_va_list args) {
    if (!buffer || sizeOfBuffer == 0) return 22;
    if (!format) return 22;
    TRACE_STUB_ENTER(STUB_VSWPRINTF_S, buffer, format);

    char fmt_preview[256];
    w16_format_preview(format, fmt_preview, sizeof(fmt_preview));

    unsigned long long arg0 = 0;
    if (fmt_preview[0] == '%') {
        ms_va_list sniff;
        __builtin_ms_va_copy(sniff, args);
        arg0 = __builtin_va_arg(sniff, unsigned long long);
        __builtin_ms_va_end(sniff);
    }

    void* caller = __builtin_return_address(0);
    LOG_INFO("[vswprintf_s] buf=%p size=%zu fmt='%s' arg0=0x%llx caller=%p",
             (void*)buffer, sizeOfBuffer, fmt_preview, arg0, caller);

    if (g_dfg_enabled) {
        if (arg0 == 0xE0000050ULL || arg0 == 0xE000006BULL || arg0 == 0xE000006CULL ||
            arg0 == 0x1000004AULL || arg0 == 0x1000004EULL) {
            char dlbl[128]; snprintf(dlbl, sizeof(dlbl), "VANGUARD_LOG arg=0x%llX", arg0);
            char dd[256]; snprintf(dd, sizeof(dd), "fmt='%s' caller=%p", fmt_preview, caller);
            uint64_t n = dfg_add_node(DFG_NODE_LOG, 0, 0, dlbl, arg0, dd);
            (void)n;
            dfg_track_semantic_node(n);
        }
    }

    if (arg0 == 0xE000006BULL || arg0 == 0x1000004AULL || arg0 == 0x1000004EULL) {
        fprintf(stderr, "[SWPRINTF_STATUS] value=0x%llx caller=%p fmt='%s'\n",
                arg0, caller, fmt_preview);
    }

    // For E000006B, also dump the full output buffer (the formatted log line)
    int ret = w16_vformat_minimal((WCHAR16*)buffer, sizeOfBuffer, (const WCHAR16*)format, args);

    LOG_INFO("[vswprintf_s] result=%d buf=%p class=%s fmt='%s'",
             ret, (void*)buffer, classify_arg((uintptr_t)buffer), fmt_preview);
    TRACE_STUB_EXIT(STUB_VSWPRINTF_S, ret);
    return ret;
}

__attribute__((ms_abi))
int swprintf_s(uint16_t* buffer, size_t sizeOfBuffer, const uint16_t* format, ...) {
    uintptr_t r9_val, r8_val;
    __asm__ volatile("mov %%r9, %0" : "=r"(r9_val));
    __asm__ volatile("mov %%r8, %0" : "=r"(r8_val));

    if (!buffer || sizeOfBuffer == 0) return 22;
    if (!format) return 22;
    TRACE_STUB_ENTER(STUB_SWPRINTF_S, buffer, format);

    char fmt_preview[256];
    w16_format_preview(format, fmt_preview, sizeof(fmt_preview));

    // Clamp garbage sizes: w16_vformat_minimal will crash with 14EB sizes
    if (sizeOfBuffer > 0x100000) {
        sizeOfBuffer = 0; // will cause ret=-1 or empty output
    }

    LOG_INFO("[swprintf_s] buf=%p size=%zu fmt='%s' R8=0x%lx R9=0x%lx",
             (void*)buffer, sizeOfBuffer, fmt_preview, (unsigned long)r8_val, (unsigned long)r9_val);

    // Translate kernel pool addresses to host backing memory
    void* translated_buf = pool_kernel_translate(buffer);
    if (translated_buf != buffer) {
        LOG_INFO("[POOL_KERNEL_BUF] buf translation: %p -> %p", (void*)buffer, translated_buf);
        buffer = (uint16_t*)translated_buf;
    }

    // ALSO translate the format string pointer (it might be in kernel pool too)
    const uint16_t* translated_fmt = safe_wstr_ptr(format);
    if (translated_fmt != format) {
        LOG_INFO("[POOL_KERNEL_FMT] fmt translation: %p -> %p", (void*)format, (void*)translated_fmt);
        format = translated_fmt;
    }

    ms_va_list args;
    __builtin_ms_va_start(args, format);

    int ret = w16_vformat_minimal((WCHAR16*)buffer, sizeOfBuffer, (const WCHAR16*)format, args);
    __builtin_ms_va_end(args);

    // Dump full log line for status-related messages
    TRACE_HOST_CALL(TRACE_HOST_STRSTR, fmt_preview, "%s", 0);
    if (strstr(fmt_preview, "%s")) {
        TRACE_HOST_CALL(TRACE_HOST_STRSTR, fmt_preview, "[!]", 0);
        if (strstr(fmt_preview, "[!]")) {
            char log_line[600]; int lp = 0;
            for (size_t i = 0; i < (size_t)ret && lp < 590; i++)
                log_line[lp++] = (buffer[i] < 0x7f && buffer[i] >= 0x20) ? (char)buffer[i] : '?';
            log_line[lp] = 0;
            fprintf(stderr, "[VANGUARD_LOG] %s\n", log_line);
        }
    }

    // Detect and log the Logs path formatting
    TRACE_HOST_CALL(TRACE_HOST_STRSTR, fmt_preview, "\\Logs\\", 0);
    if (strstr(fmt_preview, "\\Logs\\")) {
        LOG_INFO("[swprintf_s] log-path: buf=%p class=%s size=%zu",
                 (void*)buffer, classify_arg((uintptr_t)buffer), sizeOfBuffer);
    }

    TRACE_STUB_EXIT(STUB_SWPRINTF_S, ret);
    return ret;
}

// ATOMIC_FF25 wrapper: called from singlestep handler with raw ms_abi register values
// Must use __attribute__((ms_abi)) to match Windows x64 calling convention
__attribute__((ms_abi))
int lwk_atomic_swprintf_s_msabi(
    uint16_t* buffer,
    size_t sizeOfBuffer,
    const uint16_t* format,
    uint64_t a0,
    uint64_t a1,
    uint64_t a2,
    uint64_t a3,
    uint64_t a4)
{
    if (!buffer || sizeOfBuffer == 0 || !format) return -1;

    // Translate kernel pool addresses
    extern void* pool_kernel_translate(void* addr);
    buffer = (uint16_t*)pool_kernel_translate(buffer);

    // Build synthetic va_list from raw args
    uint64_t va_buf[5] = {a0, a1, a2, a3, a4};
    char* ms_va = (char*)va_buf;

    int ret = w16_vformat_minimal((WCHAR16*)buffer, sizeOfBuffer, (const WCHAR16*)format, ms_va);

    // Log the result
    char fmt[256], out[256];
    w16_format_preview(format, fmt, sizeof(fmt));
    w16_format_preview(buffer, out, sizeof(out));
    LOG_INFO("[ATOMIC_SWPRINTF] ret=%d buf=%p size=%zu fmt='%s' out='%s' a0=0x%lx",
             ret, (void*)buffer, sizeOfBuffer, fmt, out, (unsigned long)a0);

    return ret;
}

__attribute__((ms_abi))
int _vsnwprintf(uint16_t* buffer, size_t count, const uint16_t* format, ms_va_list args) {
    if (!buffer || count == 0) return -1;
    if (!format) return -1;

    char fmt_preview[256];
    w16_format_preview(format, fmt_preview, sizeof(fmt_preview));
    LOG_INFO("[_vsnwprintf] buf=%p count=%zu fmt='%s'", (void*)buffer, count, fmt_preview);

    // Catch C0000365 trace
    if (args && fmt_preview[0] == '%' && (fmt_preview[1] == 'X' || fmt_preview[1] == 'x')) {
        uintptr_t first_arg = *(uintptr_t*)args;
        if (first_arg == 0xC0000365ULL || first_arg == 0xC0000365) {
            void* caller2 = __builtin_return_address(0);
            LOG_ERROR("[C0000365_TRACE] _vsnwprintf fmt='%s' first_arg=0x%lx buf=%p count=%zu caller=%p",
                      fmt_preview, (unsigned long)first_arg, (void*)buffer, count, caller2);

            if (g_dfg_enabled) {
                uint64_t n = dfg_add_node(DFG_NODE_STATUS, 0, 0,
                                          "STATUS C0000365 (Vanguard log)",
                                          0xC0000365ULL,
                                          "formatted by _vsnwprintf as '%X?'");
                (void)n;
                dfg_track_semantic_node(n);
            }
        }
    }

    int ret = w16_vformat_minimal((WCHAR16*)buffer, count, (const WCHAR16*)format, args);

    LOG_INFO("[_vsnwprintf] result=%d buf=%p class=%s fmt='%s'",
             ret, (void*)buffer, classify_arg((uintptr_t)buffer), fmt_preview);

    if (ret >= 0 && (size_t)ret >= count) return -1;
    return ret;
}

__attribute__((ms_abi))
NTSTATUS RtlDuplicateUnicodeString(
    ULONG Flags,
    const UNICODE_STRING* SourceString,
    UNICODE_STRING* DestinationString
) {
    if (!SourceString || !DestinationString) {
        return STATUS_INVALID_PARAMETER;
    }

    memset(DestinationString, 0, sizeof(*DestinationString));

    if (SourceString->Length == 0) {
        if (Flags & RTL_DUPLICATE_UNICODE_STRING_ALLOCATE_NULL_STRING) {
            DestinationString->Buffer = (uint16_t*)malloc(sizeof(uint16_t));
            if (!DestinationString->Buffer) {
                return STATUS_INSUFFICIENT_RESOURCES;
            }
            DestinationString->Buffer[0] = 0;
            DestinationString->MaximumLength = sizeof(uint16_t);
        }
        DestinationString->Length = 0;
        return STATUS_SUCCESS;
    }

    USHORT byteLength = SourceString->Length;
    USHORT copyLength = byteLength;

    if (Flags & RTL_DUPLICATE_UNICODE_STRING_NULL_TERMINATE) {
        copyLength += sizeof(uint16_t);
    }

    uint16_t* buf = (uint16_t*)malloc(copyLength);
    if (!buf) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    memcpy(buf, SourceString->Buffer, byteLength);

    if (Flags & RTL_DUPLICATE_UNICODE_STRING_NULL_TERMINATE) {
        buf[byteLength / sizeof(uint16_t)] = 0;
    }

    DestinationString->Length = byteLength;
    DestinationString->MaximumLength = copyLength;
    DestinationString->Buffer = buf;

    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
int runtime_strcmp(const char* a, const char* b) {
    const char* ha = safe_str_ptr(a);
    const char* hb = safe_str_ptr(b);
    LOG_INFO("[strcmp] a=%p->%p b=%p->%p", a, ha, b, hb);

    if (!ha || !hb) {
        LOG_WARN("[strcmp] NULL after translate: a=%p(%s) b=%p(%s)",
                 a, classify_arg((uintptr_t)a), b, classify_arg((uintptr_t)b));
        return 1;
    }

    runtime_trace_event("strcmp", (uintptr_t)ha, (uintptr_t)hb, 0, 0, 0, 0, NULL);
    return strcmp(ha, hb);
}

__attribute__((ms_abi))
size_t runtime_strlen(const char* s) {
    const char* hs = safe_str_ptr(s);
    LOG_INFO("[strlen] s=%p->%p", s, hs);

    if (!hs) {
        LOG_WARN("[strlen] NULL after translate: s=%p(%s)",
                 s, classify_arg((uintptr_t)s));
        return 0;
    }

    runtime_trace_event("strlen", (uintptr_t)hs, 0, 0, 0, 0, 0, NULL);
    return strlen(hs);
}

__attribute__((ms_abi))
void* runtime_memcpy(void* dst, const void* src, size_t n) {
    LOG_INFO("[memcpy] dst=%p src=%p n=%zu", dst, src, n);

    if (!dst || !src) {
        LOG_WARN("[memcpy] NULL argument: dst=%p src=%p", dst, src);
        return dst;
    }

    if ((uintptr_t)src < 0x10000) {
        LOG_WARN("[memcpy] suspicious src pointer: %p", src);
        return dst;
    }

    runtime_trace_event("memcpy", (uintptr_t)dst, (uintptr_t)src, n, 0, 0, 0, NULL);
    return memcpy(dst, src, n);
}

__attribute__((ms_abi))
void* runtime_memset(void* dst, int c, size_t n) {
    LOG_INFO("[memset] dst=%p c=%d n=%zu", dst, c, n);

    if (!dst) {
        LOG_WARN("[memset] NULL dst");
        return NULL;
    }

    if ((uintptr_t)dst < 0x10000) {
        LOG_WARN("[memset] suspicious dst pointer: %p", dst);
        return NULL;
    }

    runtime_trace_event("memset", (uintptr_t)dst, c, n, 0, 0, 0, NULL);
    return memset(dst, c, n);
}

__attribute__((ms_abi))
char* runtime_strchr(const char* s, int c) {
    const char* hs = safe_str_ptr(s);
    LOG_INFO("[strchr] s=%p->%p c=%d", s, hs, c);

    if (!hs) {
        LOG_WARN("[strchr] NULL after translate: s=%p(%s)",
                 s, classify_arg((uintptr_t)s));
        return NULL;
    }

    runtime_trace_event("strchr", (uintptr_t)hs, c, 0, 0, 0, 0, NULL);
    return strchr(hs, c);
}

__attribute__((ms_abi))
int RtlPrefixUnicodeString(const void* String1, const void* String2, int CaseInSensitive) {
    if (!String1 || !String2) return 0;
    (void)CaseInSensitive;
    return 0;
}

__attribute__((ms_abi))
NTSTATUS RtlMultiByteToUnicodeN(void* UnicodeString, unsigned long MaxBytesInUnicodeString, unsigned long* BytesInUnicodeString, const char* MultiByteString, unsigned long BytesInMultiByteString) {
    (void)UnicodeString;
    (void)MaxBytesInUnicodeString;
    (void)MultiByteString;
    (void)BytesInMultiByteString;
    if (BytesInUnicodeString) *BytesInUnicodeString = 0;
    return STATUS_SUCCESS;
}

#include "nt/ntcrt_stubs.h"
#include "nt/amd64_unwind.h"
#include "nt/kuser_shared_data.h"
#include "nt/pointer_provenance.h"
#include "nt/runtime_event_trace.h"
#include "nt/runtime_trace.h"
#include "nt/guest_ptr.h"
#include "runtime/address_space.h"
#include "nt/trace_ring.h"
#include "nt/runtime_crt_isolated.h"
#include "nt/pool_stubs.h"
#include "driver/log.h"
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <stdio.h>
#include "trace/trace_dfg.h"
#include <stdarg.h>
#include <inttypes.h>

extern int g_dfg_enabled;
extern void* pool_kernel_translate(void* addr);

static const char* classify_arg(uintptr_t v) {
    if (v == 0) return "ZERO";
    if (v < 0x1000) return "SMALL_INT";
    switch (ptr_classify(v)) {
        case PTR_CLASS_IMAGE: return "IMAGE_PTR";
        case PTR_CLASS_POOL: return "POOL_PTR";
        case PTR_CLASS_STACK: return "STACK_PTR";
        case PTR_CLASS_KUSER: return "KUSER_PTR";
        case PTR_CLASS_OBJECT: return "GUEST_OBJECT_PTR";
        case PTR_CLASS_LOW32: return "LOW32_PTR";
        case PTR_CLASS_HOST:
        case PTR_CLASS_LIBC: return "HOST_PTR";
        case PTR_CLASS_UNKNOWN:
        default: return "UNKNOWN_PTR";
    }
}

// Returns 1 if the pointer looks like a Windows VA that is NOT a valid host pointer.
// Safe host pointers: IMAGE_PTR range (0x140000000+), HOST_PTR range, STACK_PTR range.
// Unsafe: USER_PTR (0x10000 - 0x7FFFFFFFFFFF), KERNEL_OR_ENC, GARBAGE, SMALL_INT.
// Translate a guest pointer to host pointer (kernel pool -> host backing)
// Primary: use the centralized guest_ptr layer. Fallback: pool_kernel_translate.
extern void* pool_kernel_translate(void* addr);

static inline const char* safe_str_ptr(const char* p) {
    if (!p) return NULL;
    uint64_t gp = (uint64_t)(uintptr_t)p;
    const char* text = NULL;
    size_t bytes = 0;
    if (runtime_guest_string_span(gp, &text, &bytes) == 0 && text)
        return text;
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
        lwk_address_space_record_raw_fallback(LWK_REGION_PERM_READ);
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
    const uint16_t* units = NULL;
    size_t chars = 0;
    if (runtime_guest_wstring_span(gp, &units, &chars) == 0 && units)
        return units;
    guest_ptr_result_t gr = runtime_guest_to_host(gp, GUEST_STRING_MAX_BOUND, GUEST_ACCESS_WSTRING);
    if (gr.host_ptr && gr.exact) {
        return (const uint16_t*)gr.host_ptr;
    }
    void* translated = pool_kernel_translate((void*)p);
    if (translated != (void*)p) {
        return (const uint16_t*)translated;
    }
    if (guest_ptr_allow_raw_fallback()) {
        lwk_address_space_record_raw_fallback(LWK_REGION_PERM_READ);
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
        /* A guest string only needs to live in its own registered region; it
         * does not need 16 KiB of headroom.  The old bound check rejected small
         * kernel buffers and substituted <bad-str> into real paths. */
        const char* host = NULL;
        size_t bytes = 0;
        if (runtime_guest_string_span(sp, &host, &bytes) != 0 || !host) {
            LOG_WARN("[BAD_STR_ARG] char_vformat %%s ptr=%p class=%s",
                     (void*)sp, classify_arg(sp));
            s = "<bad-str>";
        } else {
            for (size_t i = 0; i < bytes; ++i)
                if (char_putc(out, cap, pos, host[i]) != 0) return -1;
            return 0;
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
    if (!b || !sz) return -1;
    b[0] = 0;
    if (!f) return -1;
    while (*f && p + 1 < sz) {
        if (*f != '%') { if (char_putc(b, sz, &p, *f++) != 0) return -1; continue; }
        f++;
        int zp = 0, w = 0, ll = 0, h = 0;
        if (*f == '0') { zp = 1; f++; }
        while (*f >= '0' && *f <= '9') { w = w * 10 + (*f - '0'); f++; }
        if (*f == 'l') { f++; if (*f == 'l') { ll = 1; f++; } }
        else if (*f == 'I') {
            f++;
            if (*f == '6' && f[1] == '4') { ll = 1; f += 2; }
            else if (*f == '3' && f[1] == '2') { f += 2; }
            else { ll = 1; }  // bare %I == size_t (64-bit on x64)
        }
        if (*f == 'h') { h = 1; f++; }
        char s = *f++;
        if (s == '%') { char_putc(b, sz, &p, '%'); continue; }
        if (s == 's') { char_put_str(b, sz, &p, __builtin_va_arg(a, const char*)); continue; }
        if (s == 'p') { char_put_uint(b, sz, &p, (uintptr_t)__builtin_va_arg(a, void*), 16, 0, 0, 0); continue; }
        if (s == 'c') { char_putc(b, sz, &p, (char)__builtin_va_arg(a, int)); continue; }
        /* Windows LLP64: %lu/%ld/%lx are 32-bit, %llu/%I64u are 64-bit. */
        unsigned long long v;
        if (h)       v = (unsigned int)__builtin_va_arg(a, unsigned int) & 0xFFFFu;
        else if (ll) v = __builtin_va_arg(a, unsigned long long);
        else         v = (unsigned int)__builtin_va_arg(a, unsigned int);
        if (s == 'd' || s == 'i') {
            long long sv;
            if (ll)      sv = (long long)v;
            else if (h)  sv = (long long)(int16_t)(uint16_t)v;
            else         sv = (long long)(int32_t)(uint32_t)v;
            char_put_int(b, sz, &p, sv, w, zp);
        } else {
            char_put_uint(b, sz, &p, v, s == 'x' || s == 'X' ? 16 : 10, w, zp, s == 'X');
        }
    }
    b[p] = 0; return (int)p;
}

// === _snprintf_s ===

#ifndef _WIN32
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

    if ((size_t)written + 1 >= limit && !allow_truncate) {
        return 34;
    }

    return written >= 0 ? written : 34;
}
#endif

#ifndef _WIN32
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

    // Translate guest pointers to host before calling libc vsnprintf
    guest_ptr_result_t br = runtime_guest_to_host((uint64_t)(uintptr_t)buffer, sizeOfBuffer, GUEST_ACCESS_WRITE);
    guest_ptr_result_t fr = runtime_guest_to_host((uint64_t)(uintptr_t)format, sizeOfBuffer, GUEST_ACCESS_READ);
    char* host_buf = br.host_ptr ? (char*)br.host_ptr : buffer;
    const char* host_fmt = fr.host_ptr ? (const char*)fr.host_ptr : format;

    int written = vsnprintf(host_buf, sizeOfBuffer, host_fmt, args);

    host_buf[sizeOfBuffer - 1] = '\0';

    if ((size_t)written >= sizeOfBuffer) {
        return 34;
    }

    return written >= 0 ? written : 34;
}
#endif

// ---- WCHAR16 minimal format parser ----

static int g_s_track_count = 0;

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
            if (ch <= 0x7f) { if (w16_putc(buffer, sizeOfBuffer, &pos, (char)ch) != 0) return -1; }
            else {
                if (pos + 1 >= sizeOfBuffer) { buffer[sizeOfBuffer - 1] = 0; return -1; }
                buffer[pos++] = ch; buffer[pos] = 0;
            }
            i++; continue;
        }
        i++;
        if (format[i] == '%') { if (w16_putc(buffer, sizeOfBuffer, &pos, '%') != 0) return -1; i++; continue; }

        int zero_pad = 0, width = 0, length_h = 0, length_l = 0, length_ll = 0;
        if (format[i] == '0') { zero_pad = 1; i++; }
        while (format[i] >= '0' && format[i] <= '9') { width = width * 10 + (format[i] - '0'); i++; }
        if (format[i] == 'h') { length_h = 1; i++; }
        else if (format[i] == 'l') { i++; if (format[i] == 'l') { length_ll = 1; i++; } else { length_l = 1; } }
        // Windows %I / %I64 / %I32 length modifiers (%I == size_t)
        else if (format[i] == 'I') {
            i++;
            if (format[i] == '6' && format[i+1] == '4') { length_ll = 1; i += 2; }
            else if (format[i] == '3' && format[i+1] == '2') { length_l = 1; i += 2; }
            else { length_ll = 1; }
        }

        uint16_t spec = format[i];
        if (spec == 0) break;
        i++;

        switch (spec) {
            case 'u': case 'd': case 'i': case 'x': case 'X': {
                /* Windows LLP64: long (%lu/%ld/%lx) is 32-bit; long long and
                 * bare %I size_t are 64-bit. */
                unsigned long long v;
                if (length_h)       v = (unsigned int)__builtin_va_arg(args, unsigned int) & 0xFFFFu;
                else if (length_ll) v = __builtin_va_arg(args, unsigned long long);
                else if (length_l)  v = (unsigned int)__builtin_va_arg(args, unsigned int);
                else                v = (unsigned int)__builtin_va_arg(args, unsigned int);

                if (spec == 'd' || spec == 'i') {
                    long long sv;
                    if (length_ll)      sv = (long long)v;
                    else if (length_h)  sv = (long long)(int16_t)(uint16_t)v;
                    else                sv = (long long)(int32_t)(uint32_t)v;
                    if (w16_put_int(buffer, sizeOfBuffer, &pos, sv, width, zero_pad) != 0)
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
                const WCHAR16* null_text = (const WCHAR16*)(uintptr_t)L"(null)";
                const WCHAR16* host_s = s;
                g_s_track_count++;  // track which %s this is
                if (!s) s = null_text;

                // Capture 3rd %s value (the E000006C/E000006B/E0000050 value field)
                if (g_s_track_count == 3 && getenv("LWK_DUMP_SWPRINTF")) {
                    // Patch-probe: write value to buffer before format reads it
                    const char* patch = getenv("LWK_PATCH_E000006C");
                    if (patch && s && s != null_text) {
                        guest_ptr_result_t gr = runtime_guest_to_host((uintptr_t)s, 32, GUEST_ACCESS_WRITE);
                        if (gr.host_ptr && gr.exact) {
                            uint16_t* wp = (uint16_t*)gr.host_ptr;
                            size_t wl = 0; while (patch[wl] && wl < 15) { wp[wl] = (uint16_t)(unsigned char)patch[wl]; wl++; }
                            wp[wl] = 0;
                        }
                    }
                    write(STDERR_FILENO, "[SWPRINTF_ARG4] ptr=0x", 21);
                    uint64_t pv = (uint64_t)(uintptr_t)s; char hb[17]; int hi = 16; hb[hi] = 0;
                    if (pv == 0) hb[--hi] = '0';
                    else while (pv && hi > 0) { hb[hi] = "0123456789abcdef"[pv & 0xF]; pv >>= 4; hi--; }
                    write(STDERR_FILENO, hb + hi + 1, 16 - hi - 1);
                    // Read first chars from the value buffer
                    if (s && s != null_text) {
                        guest_ptr_result_t gr = runtime_guest_to_host((uintptr_t)s, 128, GUEST_ACCESS_WSTRING);
                        if (gr.host_ptr) {
                            write(STDERR_FILENO, " val=", 5);
                            const uint16_t* vp = (const uint16_t*)gr.host_ptr;
                            for (int vi = 0; vi < 128 && vp[vi]; vi++) {
                                if (vp[vi] < 128) { char c = (char)vp[vi]; write(STDERR_FILENO, &c, 1); }
                                else write(STDERR_FILENO, "?", 1);
                            }
                        }
                    } else {
                        if (!s) write(STDERR_FILENO, " NULL", 5);
                        else write(STDERR_FILENO, " (null)", 7);
                    }
                    write(STDERR_FILENO, "\n", 1);
                }
                {
                    uintptr_t sp = (uintptr_t)s;
                    if (sp != (uintptr_t)L"(null)" && sp > 0x10000) {
                        const uint16_t* host = NULL;
                        size_t chars = 0;
                        if (runtime_guest_wstring_span(sp, &host, &chars) != 0 ||
                            !host) {
                            TRACE_BAD_PTR(s, 0);
                            LOG_WARN("[BAD_STR_ARG] w16_vformat %%s ptr=%p class=%s",
                                     (void*)sp, classify_arg(sp));
                            const char* bad = "<bad-str>";
                            while (*bad) {
                                if (pos + 1 >= sizeOfBuffer) { buffer[sizeOfBuffer - 1] = 0; return -1; }
                                buffer[pos++] = (WCHAR16)*bad++; buffer[pos] = 0;
                            }
                            break;
                        }
                        for (size_t i = 0; i < chars; ++i) {
                            if (pos + 1 >= sizeOfBuffer) { buffer[sizeOfBuffer - 1] = 0; return -1; }
                            buffer[pos++] = (WCHAR16)host[i]; buffer[pos] = 0;
                        }
                        break;
                    }
                }
                while (*host_s) {
                    if (pos + 1 >= sizeOfBuffer) { buffer[sizeOfBuffer - 1] = 0; return -1; }
                    buffer[pos++] = *host_s++; buffer[pos] = 0;
                }
                break;
            }
            case 'S': {
                const char* s = __builtin_va_arg(args, const char*);
                const char* host_s = s;
                {
                    uintptr_t sp = (uintptr_t)s;
                    if (sp > 0x10000) {
                        const char* host = NULL;
                        size_t bytes = 0;
                        if (runtime_guest_string_span(sp, &host, &bytes) != 0 ||
                            !host) {
                            TRACE_BAD_PTR(s, 0);
                            LOG_WARN("[BAD_STR_ARG] w16_vformat %%S ptr=%p class=%s",
                                     (void*)sp, classify_arg(sp));
                            const char* bad = "<bad-str>";
                            if (w16_put_ascii(buffer, sizeOfBuffer, &pos, bad) != 0) return -1;
                            break;
                        }
                        host_s = host;
                    }
                }
                if (w16_put_ascii(buffer, sizeOfBuffer, &pos, host_s) != 0) return -1;
                break;
            }
            case 'c':
                if (w16_putc(buffer, sizeOfBuffer, &pos, (char)__builtin_va_arg(args, int)) != 0) return -1;
                break;
            case 'p': {
                uint64_t value = (uint64_t)(uintptr_t)__builtin_va_arg(args, void*);
                if (w16_put_ascii(buffer, sizeOfBuffer, &pos, "0x") != 0 ||
                    w16_put_uint(buffer, sizeOfBuffer, &pos, value, 16,
                                 width, zero_pad, 0) != 0)
                    return -1;
                break;
            }
            default:
                buffer[0] = 0;
                return -1;
        }
    }
    buffer[pos] = 0;
    return (int)pos;
}

#ifndef _WIN32
__attribute__((ms_abi))
int vswprintf_s(uint16_t* buffer, size_t sizeOfBuffer, const uint16_t* format, ms_va_list args) {
    if (!buffer || sizeOfBuffer == 0 || !format) {
        if (buffer && sizeOfBuffer) buffer[0] = 0;
        return -1;
    }
    TRACE_STUB_ENTER(STUB_VSWPRINTF_S, buffer, format);

    char fmt_preview[256];
    w16_format_preview(format, fmt_preview, sizeof(fmt_preview));
    if (getenv("LWK_DUMP_SWPRINTF")) {
        write(STDERR_FILENO, "[SWPRINTF_FMT] ", 15);
        write(STDERR_FILENO, fmt_preview, strnlen(fmt_preview, sizeof(fmt_preview)));
        write(STDERR_FILENO, "\n", 1);
        const uint64_t* raw = (const uint64_t*)(uintptr_t)args;
        for (int ri = 0; ri < 6; ++ri) {
            char buf[64];
            int n = snprintf(buf, sizeof(buf), "  [SWPRINTF_RAW] arg%d=0x%016" PRIx64 "\n",
                             ri, raw ? raw[ri] : 0);
            write(STDERR_FILENO, buf, (size_t)n);
        }
    }

    int ret = w16_vformat_minimal((WCHAR16*)buffer, sizeOfBuffer, (const WCHAR16*)format, args);
    if (ret < 0 && buffer && sizeOfBuffer) buffer[0] = 0;
    if (getenv("LWK_DUMP_SWPRINTF") && ret > 0 && buffer) {
        guest_ptr_result_t r = runtime_guest_to_host(
            (uint64_t)(uintptr_t)buffer, (size_t)(ret + 1) * 2,
            GUEST_ACCESS_READ);
        if (r.host_ptr && r.exact) {
            char msgbuf[512]; int mpos = 0;
            for (int wi = 0; wi < ret && wi < 256 && mpos < 500; wi++) {
                uint16_t wc = ((const uint16_t*)r.host_ptr)[wi];
                if (wc == 0) break;
                msgbuf[mpos++] = (wc < 128) ? (char)wc : '?';
            }
            msgbuf[mpos] = 0;
            write(STDERR_FILENO, "[SWPRINTF_V] ", 13);
            write(STDERR_FILENO, msgbuf, (size_t)mpos);
            write(STDERR_FILENO, "\n", 1);
        }
    }
    TRACE_STUB_EXIT(STUB_VSWPRINTF_S, ret);
    return ret;
}
#endif

#ifndef _WIN32
__attribute__((ms_abi))
int swprintf_s(uint16_t* buffer, size_t sizeOfBuffer, const uint16_t* format, ...) {
    if (!buffer || sizeOfBuffer == 0 || !format) {
        if (buffer && sizeOfBuffer) buffer[0] = 0;
        return -1;
    }
    TRACE_STUB_ENTER(STUB_SWPRINTF_S, buffer, format);

    char fmt_preview[256];
    w16_format_preview(format, fmt_preview, sizeof(fmt_preview));
    if (getenv("LWK_DUMP_SWPRINTF")) {
        write(STDERR_FILENO, "[SWPRINTF_S_FMT] ", 17);
        write(STDERR_FILENO, fmt_preview, strnlen(fmt_preview, sizeof(fmt_preview)));
        write(STDERR_FILENO, "\n", 1);
    }

    // Clamp garbage sizes: w16_vformat_minimal will crash with 14EB sizes
    if (sizeOfBuffer > 0x100000) {
        sizeOfBuffer = 0;
    }

    ms_va_list args;
    __builtin_ms_va_start(args, format);

    if (getenv("LWK_DUMP_SWPRINTF")) g_s_track_count = 0;  // reset for new format call

    int ret = w16_vformat_minimal((WCHAR16*)buffer, sizeOfBuffer, (const WCHAR16*)format, args);
    __builtin_ms_va_end(args);

    if (ret < 0 && buffer && sizeOfBuffer) buffer[0] = 0;

    // Dump driver log messages (behind env var for debugging)
    if (getenv("LWK_DUMP_SWPRINTF") && ret > 0 && buffer) {
        guest_ptr_result_t r = runtime_guest_to_host((uint64_t)(uintptr_t)buffer, (size_t)(ret+1)*2, GUEST_ACCESS_READ);
        if (r.host_ptr && r.exact) {
            char msgbuf[512]; int mpos = 0;
            for (int wi = 0; wi < ret && wi < 256 && mpos < 500; wi++) {
                uint16_t wc = ((const uint16_t*)r.host_ptr)[wi];
                if (wc == 0) break;
                if (wc < 128) msgbuf[mpos++] = (char)wc;
                else msgbuf[mpos++] = '?';
            }
            msgbuf[mpos] = 0;
            write(STDERR_FILENO, "[SWPRINTF] ", 11);
            write(STDERR_FILENO, msgbuf, mpos);
            write(STDERR_FILENO, "\n", 1);

            // Log the last stub calls when error appears
            if (strstr(msgbuf, "E0000050") || strstr(msgbuf, "E000006C")) {
                write(STDERR_FILENO, ">>> ", 4);
                write(STDERR_FILENO, msgbuf, mpos);
                write(STDERR_FILENO, "\n", 1);
                trace_ring_dump(64);
            }
        }
    }

    TRACE_STUB_EXIT(STUB_SWPRINTF_S, ret);
    return ret;
}
#endif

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

    return ret;
}

#ifndef _WIN32
__attribute__((ms_abi))
int _vsnwprintf(uint16_t* buffer, size_t count, const uint16_t* format, ms_va_list args) {
    if (!buffer || count == 0) return -1;
    if (!format) return -1;

    char fmt_preview[256];
    w16_format_preview(format, fmt_preview, sizeof(fmt_preview));
    LOG_DEBUG("[_vsnwprintf] buf=%p count=%zu fmt='%s'", (void*)buffer, count, fmt_preview);

    // Catch C0000365 trace
    if (args && fmt_preview[0] == '%' && (fmt_preview[1] == 'X' || fmt_preview[1] == 'x')) {
        uintptr_t first_arg = *(uintptr_t*)args;
        if (first_arg == 0xC0000365ULL || first_arg == 0xC0000365) {
            void* caller2 = __builtin_return_address(0);
            if (getenv("LWK_WATCH_C365"))
                fprintf(stderr, "[C0000365_TRACE] _vsnwprintf fmt='%s' first_arg=0x%lx buf=%p count=%zu caller=%p\n",
                          fmt_preview, (unsigned long)first_arg, (void*)buffer, count, caller2);
            if (getenv("LWK_DIAG") || log_dev_enabled())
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

    if (ret >= 0 && (size_t)ret >= count) return -1;
    if (getenv("LWK_DUMP_SWPRINTF") && ret > 0 && buffer) {
        guest_ptr_result_t r = runtime_guest_to_host(
            (uint64_t)(uintptr_t)buffer, (size_t)(ret + 1) * 2,
            GUEST_ACCESS_READ);
        if (r.host_ptr && r.exact) {
            char msgbuf[512]; int mpos = 0;
            for (int wi = 0; wi < ret && wi < 256 && mpos < 500; wi++) {
                uint16_t wc = ((const uint16_t*)r.host_ptr)[wi];
                if (wc == 0) break;
                msgbuf[mpos++] = (wc < 128) ? (char)wc : '?';
            }
            msgbuf[mpos] = 0;
            write(STDERR_FILENO, "[VSNWPRINTF_V] ", 15);
            write(STDERR_FILENO, msgbuf, (size_t)mpos);
            write(STDERR_FILENO, "\n", 1);
        }
    }
    return ret;
}
#endif

__attribute__((ms_abi))
NTSTATUS RtlDuplicateUnicodeString(
    ULONG Flags,
    const UNICODE_STRING* SourceString,
    UNICODE_STRING* DestinationString
) {
    uint64_t source_guest = (uint64_t)(uintptr_t)SourceString;
    uint64_t destination_guest = (uint64_t)(uintptr_t)DestinationString;
    guest_ptr_result_t source_translation = runtime_guest_to_host(
        source_guest, sizeof(UNICODE_STRING), GUEST_ACCESS_STRUCT);
    guest_ptr_result_t destination_translation = runtime_guest_to_host(
        destination_guest, sizeof(UNICODE_STRING), GUEST_ACCESS_WRITE);

    if (!SourceString || !DestinationString) {
        return STATUS_INVALID_PARAMETER;
    }
    if (!source_translation.host_ptr || !destination_translation.host_ptr) {
        return STATUS_ACCESS_VIOLATION;
    }

    const UNICODE_STRING* source =
        (const UNICODE_STRING*)source_translation.host_ptr;
    UNICODE_STRING* destination =
        (UNICODE_STRING*)destination_translation.host_ptr;

    memset(destination, 0, sizeof(*destination));

    if ((source->Length & 1u) != 0) {
        return STATUS_INVALID_PARAMETER;
    }

    if (source->Length == 0) {
        if (Flags & RTL_DUPLICATE_UNICODE_STRING_ALLOCATE_NULL_STRING) {
            uint16_t* guest_buffer = (uint16_t*)ExAllocatePoolWithTag(
                0, sizeof(uint16_t), UINT32_C(0x72746C52));
            if (!guest_buffer) {
                return STATUS_INSUFFICIENT_RESOURCES;
            }
            guest_ptr_result_t buffer_translation = runtime_guest_to_host(
                (uint64_t)(uintptr_t)guest_buffer, sizeof(uint16_t),
                GUEST_ACCESS_WRITE);
            if (!buffer_translation.host_ptr) {
                ExFreePoolWithTag(guest_buffer, UINT32_C(0x72746C52));
                return STATUS_ACCESS_VIOLATION;
            }
            *(uint16_t*)buffer_translation.host_ptr = 0;
            destination->Buffer = guest_buffer;
            destination->MaximumLength = sizeof(uint16_t);
        }
        destination->Length = 0;
        return STATUS_SUCCESS;
    }

    USHORT byteLength = source->Length;
    USHORT copyLength = byteLength;

    if (Flags & RTL_DUPLICATE_UNICODE_STRING_NULL_TERMINATE) {
        copyLength += sizeof(uint16_t);
    }

    uint16_t* guest_buffer = (uint16_t*)ExAllocatePoolWithTag(
        0, copyLength, UINT32_C(0x72746C52));
    if (!guest_buffer) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    guest_ptr_result_t source_buffer_translation = runtime_guest_to_host(
        (uint64_t)(uintptr_t)source->Buffer, byteLength, GUEST_ACCESS_READ);
    guest_ptr_result_t destination_buffer_translation = runtime_guest_to_host(
        (uint64_t)(uintptr_t)guest_buffer, copyLength, GUEST_ACCESS_WRITE);
    if (!source_buffer_translation.host_ptr ||
        !destination_buffer_translation.host_ptr) {
        ExFreePoolWithTag(guest_buffer, UINT32_C(0x72746C52));
        return STATUS_ACCESS_VIOLATION;
    }

    memcpy(destination_buffer_translation.host_ptr,
           source_buffer_translation.host_ptr, byteLength);

    if (Flags & RTL_DUPLICATE_UNICODE_STRING_NULL_TERMINATE) {
        ((uint16_t*)destination_buffer_translation.host_ptr)[
            byteLength / sizeof(uint16_t)] = 0;
    }

    destination->Length = byteLength;
    destination->MaximumLength = copyLength;
    destination->Buffer = guest_buffer;

    return STATUS_SUCCESS;
}

__attribute__((ms_abi))
int runtime_strcmp(const char* a, const char* b) {
    TRACE_STUB_ENTER(STUB_STRCMP, (uint64_t)(uintptr_t)a, (uint64_t)(uintptr_t)b);
    const char* ha = safe_str_ptr(a);
    const char* hb = safe_str_ptr(b);
    LOG_DEBUG("[strcmp] a=%p->%p b=%p->%p", a, ha, b, hb);

    if (!ha || !hb) {
        LOG_WARN("[strcmp] NULL after translate: a=%p(%s) b=%p(%s)",
                 a, classify_arg((uintptr_t)a), b, classify_arg((uintptr_t)b));
        TRACE_STUB_EXIT(STUB_STRCMP, 1);
        return 1;
    }

    runtime_trace_event("strcmp", (uintptr_t)ha, (uintptr_t)hb, 0, 0, 0, 0, NULL);
    int ret = runtime_strcmp_safe(ha, hb);
    static int trace_strcmp = -1;
    if (trace_strcmp < 0)
        trace_strcmp = getenv("LWK_STRCMP_TRACE") != NULL;
    if (trace_strcmp)
        fprintf(stderr, "[STRCMP_TRACE] a=\"%s\" b=\"%s\" ret=%d\n",
                ha, hb, ret);
    TRACE_STUB_EXIT(STUB_STRCMP, (uint64_t)ret);
    return ret;
}

__attribute__((ms_abi))
int runtime_stricmp(const char* a, const char* b) {
    TRACE_STUB_ENTER(STUB_STRCMP, (uint64_t)(uintptr_t)a, (uint64_t)(uintptr_t)b);
    const char* ha = (const char*)safe_str_ptr(a);
    const char* hb = (const char*)safe_str_ptr(b);
    if (!ha || !hb) {
        TRACE_STUB_EXIT(STUB_STRCMP, 1);
        return 1;
    }
    unsigned char ca, cb;
    do {
        ca = (unsigned char)*ha++;
        cb = (unsigned char)*hb++;
        if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb - 'A' + 'a');
    } while (ca && ca == cb);
    int ret = (int)ca - (int)cb;
    TRACE_STUB_EXIT(STUB_STRCMP, (uint64_t)ret);
    return ret;
}

__attribute__((ms_abi))
SIZE_T runtime_RtlCompareMemory(const void* a, const void* b, SIZE_T length) {
    runtime_trace_stub_call("RtlCompareMemory");
    if (!length || !a || !b) return 0;
    guest_ptr_result_t ta = runtime_guest_to_host(
        (uint64_t)(uintptr_t)a, (size_t)length, GUEST_ACCESS_READ);
    guest_ptr_result_t tb = runtime_guest_to_host(
        (uint64_t)(uintptr_t)b, (size_t)length, GUEST_ACCESS_READ);
    if (!ta.host_ptr || !tb.host_ptr || ta.available_bytes < length ||
        tb.available_bytes < length)
        return 0;
    const unsigned char* pa = (const unsigned char*)ta.host_ptr;
    const unsigned char* pb = (const unsigned char*)tb.host_ptr;
    SIZE_T i = 0;
    while (i < length && pa[i] == pb[i]) ++i;
    return i;
}

__attribute__((ms_abi))
void lwk_stub_chkstk(void) {
}

__attribute__((ms_abi))
size_t runtime_strlen(const char* s) {
    TRACE_STUB_ENTER(STUB_STRLEN, (uint64_t)(uintptr_t)s, 0);
    const char* hs = safe_str_ptr(s);
    LOG_DEBUG("[strlen] s=%p->%p", s, hs);

    if (!hs) {
        LOG_WARN("[strlen] NULL after translate: s=%p(%s)",
                 s, classify_arg((uintptr_t)s));
        TRACE_STUB_EXIT(STUB_STRLEN, 0);
        return 0;
    }

    runtime_trace_event("strlen", (uintptr_t)hs, 0, 0, 0, 0, 0, NULL);
    size_t ret = runtime_strlen_safe(hs);
    TRACE_STUB_EXIT(STUB_STRLEN, (uint64_t)ret);
    return ret;
}

__attribute__((ms_abi))
void* runtime_memcpy(void* dst, const void* src, size_t n) {
    TRACE_STUB_ENTER(STUB_MEMCPY, (uint64_t)(uintptr_t)dst, (uint64_t)n);
    LOG_DEBUG("[memcpy] dst=%p src=%p n=%zu", dst, src, n);

    if (!dst || !src) {
        LOG_WARN("[memcpy] NULL argument: dst=%p src=%p", dst, src);
        TRACE_STUB_EXIT(STUB_MEMCPY, (uint64_t)(uintptr_t)dst);
        return dst;
    }

    if ((uintptr_t)src < 0x10000) {
        LOG_WARN("[memcpy] suspicious src pointer: %p", src);
        TRACE_STUB_EXIT(STUB_MEMCPY, (uint64_t)(uintptr_t)dst);
        return dst;
    }

    runtime_trace_event("memcpy", (uintptr_t)dst, (uintptr_t)src, n, 0, 0, 0, NULL);
    void* ret = runtime_memcpy_safe(dst, src, n);
    TRACE_STUB_EXIT(STUB_MEMCPY, (uint64_t)(uintptr_t)ret);
    return ret;
}

__attribute__((ms_abi))
void* runtime_memset(void* dst, int c, size_t n) {
    TRACE_STUB_ENTER(STUB_MEMSET, (uint64_t)(uintptr_t)dst, (uint64_t)n);
    LOG_DEBUG("[memset] dst=%p c=%d n=%zu", dst, c, n);

    if (!dst) {
        LOG_WARN("[memset] NULL dst");
        TRACE_STUB_EXIT(STUB_MEMSET, 0);
        return NULL;
    }

    if ((uintptr_t)dst < 0x10000) {
        LOG_WARN("[memset] suspicious dst pointer: %p", dst);
        TRACE_STUB_EXIT(STUB_MEMSET, 0);
        return NULL;
    }

    runtime_trace_event("memset", (uintptr_t)dst, c, n, 0, 0, 0, NULL);
    void* ret = runtime_memset_safe(dst, c, n);
    TRACE_STUB_EXIT(STUB_MEMSET, (uint64_t)(uintptr_t)ret);
    return ret;
}

__attribute__((ms_abi))
char* runtime_strchr(const char* s, int c) {
    TRACE_STUB_ENTER(STUB_STRCHR, (uint64_t)(uintptr_t)s, (uint64_t)c);
    const char* hs = safe_str_ptr(s);
    LOG_DEBUG("[strchr] s=%p->%p c=%d", s, hs, c);

    if (!hs) {
        LOG_WARN("[strchr] NULL after translate: s=%p(%s)",
                 s, classify_arg((uintptr_t)s));
        TRACE_STUB_EXIT(STUB_STRCHR, 0);
        return NULL;
    }

    runtime_trace_event("strchr", (uintptr_t)hs, c, 0, 0, 0, 0, NULL);
    char* ret = runtime_strchr_safe(hs, c);
    TRACE_STUB_EXIT(STUB_STRCHR, (uint64_t)(uintptr_t)ret);
    return ret;
}

#ifndef _WIN32
__attribute__((ms_abi))
int RtlPrefixUnicodeString(const void* String1, const void* String2, int CaseInSensitive) {
    if (!String1 || !String2) return 0;
    (void)CaseInSensitive;
    return 0;
}
#endif


__attribute__((ms_abi))
NTSTATUS RtlMultiByteToUnicodeN(void* UnicodeString, ULONG MaxBytesInUnicodeString, ULONG* BytesInUnicodeString, const char* MultiByteString, ULONG BytesInMultiByteString) {
    (void)UnicodeString;
    (void)MaxBytesInUnicodeString;
    (void)MultiByteString;
    (void)BytesInMultiByteString;
    if (BytesInUnicodeString) *BytesInUnicodeString = 0;
    return STATUS_SUCCESS;
}

#ifndef _WIN32
static int32_t lwk_qsort_compare_guest(void* comparator, uint64_t base,
                                       uint64_t width, size_t a, size_t b) {
    if (!comparator || width == 0) return 0;
    LWK_GUEST_CALL call = {
        .entry = (uint64_t)(uintptr_t)comparator,
        .rcx = base + (uint64_t)a * width,
        .rdx = base + (uint64_t)b * width,
    };
    if (lwk_guest_call_msabi_native(&call) != 0) return 0;
    return (int32_t)(uint32_t)call.result_rax;
}

__attribute__((ms_abi))
void lwk_stub_qsort(void* Base, uint64_t NumOfElements,
                    uint64_t SizeOfElements, void* PtFuncCompare) {
    runtime_trace_stub_call("qsort");
    if (!Base || !PtFuncCompare || SizeOfElements == 0 || NumOfElements < 2)
        return;
    if (NumOfElements > SIZE_MAX / SizeOfElements) return;
    size_t total = (size_t)(NumOfElements * SizeOfElements);
    guest_ptr_result_t mapping = runtime_guest_to_host(
        (uint64_t)(uintptr_t)Base, total, GUEST_ACCESS_WRITE);
    if (!mapping.host_ptr || mapping.available_bytes < total) return;
    uint8_t* elements = (uint8_t*)malloc(total);
    size_t* order = (size_t*)malloc((size_t)NumOfElements * sizeof(size_t));
    size_t* temp = (size_t*)malloc((size_t)NumOfElements * sizeof(size_t));
    if (!elements || !order || !temp) {
        free(elements); free(order); free(temp);
        return;
    }
    memcpy(elements, mapping.host_ptr, total);
    size_t count = (size_t)NumOfElements;
    for (size_t i = 0; i < count; ++i) order[i] = i;
    /* Stable bottom-up merge sort; the comparator is guest code. */
    for (size_t width = 1; width < count; width <<= 1) {
        for (size_t left = 0; left < count; left += 2 * width) {
            size_t mid = left + width;
            size_t right = mid + width;
            if (mid > count) mid = count;
            if (right > count) right = count;
            size_t i = left, j = mid, k = left;
            while (i < mid && j < right) {
                int32_t cmp = lwk_qsort_compare_guest(
                    PtFuncCompare, (uint64_t)(uintptr_t)Base,
                    SizeOfElements, order[i], order[j]);
                if (cmp <= 0) temp[k++] = order[i++];
                else temp[k++] = order[j++];
            }
            while (i < mid) temp[k++] = order[i++];
            while (j < right) temp[k++] = order[j++];
        }
        for (size_t i = 0; i < count; ++i) order[i] = temp[i];
    }
    uint8_t* sorted = (uint8_t*)malloc(total);
    if (!sorted) {
        free(elements); free(order); free(temp);
        return;
    }
    for (size_t i = 0; i < count; ++i)
        memcpy(sorted + i * (size_t)SizeOfElements,
               elements + order[i] * (size_t)SizeOfElements,
               (size_t)SizeOfElements);
    memcpy(mapping.host_ptr, sorted, total);
    fprintf(stderr, "[QSORT] base=0x%016" PRIx64 " count=%" PRIu64
                    " width=%" PRIu64 " comparator=0x%016" PRIx64 "\n",
            (uint64_t)(uintptr_t)Base, NumOfElements, SizeOfElements,
            (uint64_t)(uintptr_t)PtFuncCompare);
    free(sorted);
    free(elements); free(order); free(temp);
}

__attribute__((ms_abi))
void* lwk_stub_bsearch(const void* Key, const void* Base,
                       uint64_t NumOfElements, uint64_t SizeOfElements,
                       void* PtFuncCompare) {
    runtime_trace_stub_call("bsearch");
    if (!Key || !Base || !PtFuncCompare || SizeOfElements == 0 ||
        NumOfElements == 0)
        return NULL;
    uint64_t low = 0, high = NumOfElements;
    while (low < high) {
        uint64_t mid = low + (high - low) / 2;
        uint64_t at = (uint64_t)(uintptr_t)Base + mid * SizeOfElements;
        LWK_GUEST_CALL call = {
            .entry = (uint64_t)(uintptr_t)PtFuncCompare,
            .rcx = (uint64_t)(uintptr_t)Key,
            .rdx = at,
        };
        if (lwk_guest_call_msabi_native(&call) != 0) return NULL;
        int32_t cmp = (int32_t)(uint32_t)call.result_rax;
        if (cmp == 0) return (void*)(uintptr_t)at;
        if (cmp < 0) high = mid; else low = mid + 1;
    }
    return NULL;
}
#endif

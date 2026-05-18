#include "nt/runtime_crt_isolated.h"
#include "nt/pointer_provenance.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

static int g_libc_allowed = 1;

void runtime_crt_set_libc_allowed(int allowed) {
    g_libc_allowed = allowed;
}

// Manual loops — no libc, no NSS, no locale init
static void* manual_memcpy(void* dst, const void* src, size_t n) {
    unsigned char* d = (unsigned char*)dst;
    const unsigned char* s = (const unsigned char*)src;
    for (size_t i = 0; i < n; i++) d[i] = s[i];
    return dst;
}
static void* manual_memset(void* dst, int c, size_t n) {
    unsigned char* d = (unsigned char*)dst;
    for (size_t i = 0; i < n; i++) d[i] = (unsigned char)c;
    return dst;
}
static size_t manual_strlen(const char* s) {
    size_t n = 0; while (*s++) n++; return n;
}
static int manual_strcmp(const char* a, const char* b) {
    while (*a && *a == *b) { a++; b++; }
    return *(unsigned char*)a - *(unsigned char*)b;
}
static int manual_strncmp(const char* a, const char* b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (!a[i] || a[i] != b[i]) return (unsigned char)a[i] - (unsigned char)b[i];
    }
    return 0;
}
static char* manual_strchr(const char* s, int c) {
    while (*s) { if (*s == (char)c) return (char*)s; s++; }
    return NULL;
}
// Minimal vsnprintf: supports only %s, %d, %x, %p, %lu, %lx
static int manual_vsnprintf(char* buf, size_t sz, const char* fmt, va_list args) {
    size_t pos = 0;
    if (!buf || !sz) return 0;
    buf[0] = 0;
    if (!fmt) return 0;
    for (size_t i = 0; fmt[i] && pos + 1 < sz; i++) {
        if (fmt[i] != '%') { buf[pos++] = fmt[i]; continue; }
        i++;
        int pad = 0; while (fmt[i] >= '0' && fmt[i] <= '9') { pad = pad * 10 + (fmt[i] - '0'); i++; }
        char spec = fmt[i]; if (!spec) break;
        if (spec == 's') {
            const char* s = va_arg(args, const char*);
            if (!s) s = "(nil)";
            while (*s && pos + 1 < sz) buf[pos++] = *s++;
        } else if (spec == 'd' || spec == 'u') {
            long long v = va_arg(args, long long);
            if (v < 0 && spec == 'd') { buf[pos++] = '-'; v = -v; }
            char tmp[32]; int ti = 0;
            do { tmp[ti++] = '0' + (v % 10); v /= 10; } while (v);
            while (pad > ti) { buf[pos++] = ' '; pad--; }
            while (ti > 0) buf[pos++] = tmp[--ti];
        } else if (spec == 'x' || spec == 'X' || spec == 'p') {
            if (spec == 'p' && pos + 2 < sz) { buf[pos++] = '0'; buf[pos++] = 'x'; }
            unsigned long long v = spec == 'p' ? (uintptr_t)va_arg(args, void*) : va_arg(args, unsigned long long);
            char tmp[32]; int ti = 0;
            const char* hex = (spec == 'X') ? "0123456789ABCDEF" : "0123456789abcdef";
            do { tmp[ti++] = hex[v & 0xF]; v >>= 4; } while (v);
            while (ti > 0) buf[pos++] = tmp[--ti];
        } else if (spec == 'l' && fmt[i+1] == 'u') { i++; // %lu
            unsigned long v = va_arg(args, unsigned long);
            char tmp[32]; int ti = 0;
            do { tmp[ti++] = '0' + (v % 10); v /= 10; } while (v);
            while (ti > 0) buf[pos++] = tmp[--ti];
        } else if (spec == 'l' && fmt[i+1] == 'x') { i++; // %lx
            unsigned long v = va_arg(args, unsigned long);
            char tmp[32]; int ti = 0;
            do { tmp[ti++] = "0123456789abcdef"[v & 0xF]; v >>= 4; } while (v);
            while (ti > 0) buf[pos++] = tmp[--ti];
        } else { buf[pos++] = '?'; } // unknown
    }
    buf[pos] = 0;
    return (int)pos;
}

void* runtime_memcpy_safe(void* dst, const void* src, size_t n) {
    ASSERT_HOST_PTR(dst, "memcpy(dst)");
    ASSERT_HOST_PTR(src, "memcpy(src)");
    if (!g_libc_allowed) return manual_memcpy(dst, src, n);
    return memcpy(dst, src, n);
}
void* runtime_memmove_safe(void* dst, const void* src, size_t n) {
    ASSERT_HOST_PTR(dst, "memmove(dst)");
    ASSERT_HOST_PTR(src, "memmove(src)");
    if (!g_libc_allowed) return manual_memcpy(dst, src, n);
    return memmove(dst, src, n);
}
void* runtime_memset_safe(void* dst, int c, size_t n) {
    ASSERT_HOST_PTR(dst, "memset(dst)");
    if (!g_libc_allowed) return manual_memset(dst, c, n);
    return memset(dst, c, n);
}
size_t runtime_strlen_safe(const char* s) {
    ASSERT_HOST_PTR(s, "strlen(s)");
    if (!g_libc_allowed) return manual_strlen(s);
    return strlen(s);
}
int runtime_strcmp_safe(const char* a, const char* b) {
    ASSERT_HOST_PTR(a, "strcmp(a)");
    ASSERT_HOST_PTR(b, "strcmp(b)");
    if (!g_libc_allowed) return manual_strcmp(a, b);
    return strcmp(a, b);
}
int runtime_strncmp_safe(const char* a, const char* b, size_t n) {
    ASSERT_HOST_PTR(a, "strncmp(a)");
    ASSERT_HOST_PTR(b, "strncmp(b)");
    if (!g_libc_allowed) return manual_strncmp(a, b, n);
    return strncmp(a, b, n);
}
char* runtime_strchr_safe(const char* s, int c) {
    ASSERT_HOST_PTR(s, "strchr(s)");
    if (!g_libc_allowed) return manual_strchr(s, c);
    return strchr(s, c);
}
int runtime_vsnprintf_safe(char* buf, size_t sz, const char* fmt, va_list args) {
    ASSERT_HOST_PTR(buf, "vsnprintf(buf)");
    ASSERT_HOST_PTR(fmt, "vsnprintf(fmt)");
    if (!g_libc_allowed) return manual_vsnprintf(buf, sz, fmt, args);
    return vsnprintf(buf, sz, fmt, args);
}

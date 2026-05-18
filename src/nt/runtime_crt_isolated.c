#include "nt/runtime_crt_isolated.h"
#include "nt/pointer_provenance.h"
#include <string.h>
#include <stdio.h>

// Thin wrappers — the real protection is ASSERT_HOST_PTR() at the stub boundary.
// These wrappers exist as a single point to add instrumentation/auditing later.

void* runtime_memcpy_safe(void* dst, const void* src, size_t n) {
    ASSERT_HOST_PTR(dst, "memcpy(dst)");
    ASSERT_HOST_PTR(src, "memcpy(src)");
    return memcpy(dst, src, n);
}

void* runtime_memmove_safe(void* dst, const void* src, size_t n) {
    ASSERT_HOST_PTR(dst, "memmove(dst)");
    ASSERT_HOST_PTR(src, "memmove(src)");
    return memmove(dst, src, n);
}

void* runtime_memset_safe(void* dst, int c, size_t n) {
    ASSERT_HOST_PTR(dst, "memset(dst)");
    return memset(dst, c, n);
}

size_t runtime_strlen_safe(const char* s) {
    ASSERT_HOST_PTR(s, "strlen(s)");
    return strlen(s);
}

int runtime_strcmp_safe(const char* a, const char* b) {
    ASSERT_HOST_PTR(a, "strcmp(a)");
    ASSERT_HOST_PTR(b, "strcmp(b)");
    return strcmp(a, b);
}

int runtime_strncmp_safe(const char* a, const char* b, size_t n) {
    ASSERT_HOST_PTR(a, "strncmp(a)");
    ASSERT_HOST_PTR(b, "strncmp(b)");
    return strncmp(a, b, n);
}

char* runtime_strchr_safe(const char* s, int c) {
    ASSERT_HOST_PTR(s, "strchr(s)");
    return strchr(s, c);
}

int runtime_vsnprintf_safe(char* buf, size_t sz, const char* fmt, va_list args) {
    ASSERT_HOST_PTR(buf, "vsnprintf(buf)");
    ASSERT_HOST_PTR(fmt, "vsnprintf(fmt)");
    return vsnprintf(buf, sz, fmt, args);
}

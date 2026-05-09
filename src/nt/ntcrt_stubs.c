#include "nt/ntcrt_stubs.h"
#include <string.h>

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

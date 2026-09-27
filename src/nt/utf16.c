#include "nt/utf16.h"

size_t lwk_utf16_len(const uint16_t* s) {
    size_t n = 0;
    if (!s) return 0;
    while (s[n]) ++n;
    return n;
}

size_t lwk_utf16_from_ascii(uint16_t* dst, size_t dst_chars, const char* src) {
    size_t i = 0;
    if (!dst || !dst_chars || !src) return 0;
    while (src[i] && i + 1 < dst_chars) {
        dst[i] = (uint16_t)(unsigned char)src[i];
        ++i;
    }
    dst[i] = 0;
    return i;
}

int lwk_utf16_has_ascii_prefix(const uint16_t* src, size_t src_chars,
                               const char* prefix) {
    size_t i = 0;
    if (!src || !prefix) return 0;
    while (prefix[i]) {
        if (i >= src_chars || src[i] != (uint16_t)(unsigned char)prefix[i])
            return 0;
        ++i;
    }
    return 1;
}

#ifndef LWK_UTF16_H
#define LWK_UTF16_H

#include <stddef.h>
#include <stdint.h>

size_t lwk_utf16_len(const uint16_t* s);
size_t lwk_utf16_from_ascii(uint16_t* dst, size_t dst_chars, const char* src);
int lwk_utf16_has_ascii_prefix(const uint16_t* src, size_t src_chars,
                               const char* prefix);

#endif

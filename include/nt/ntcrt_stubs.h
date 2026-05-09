#ifndef NTCRT_STUBS_H
#define NTCRT_STUBS_H

#include <stdint.h>
#include <stddef.h>

__attribute__((ms_abi)) size_t runtime_strnlen(const char* s, size_t maxlen);
__attribute__((ms_abi)) int strncpy_s(char* dst, size_t dst_size, const char* src, size_t count);
__attribute__((ms_abi)) size_t runtime_wcslen16(const uint16_t* s);
__attribute__((ms_abi)) int wcscpy_s(uint16_t* dst, size_t dst_count, const uint16_t* src);
__attribute__((ms_abi)) int wcscat_s(uint16_t* dst, size_t dst_count, const uint16_t* src);

#endif

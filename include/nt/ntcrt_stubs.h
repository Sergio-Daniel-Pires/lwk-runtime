#ifndef NTCRT_STUBS_H
#define NTCRT_STUBS_H

#include <stdint.h>
#include <stddef.h>
#include <stdarg.h>
#include "nt/ntdef.h"

#define RTL_DUPLICATE_UNICODE_STRING_NULL_TERMINATE      1
#define RTL_DUPLICATE_UNICODE_STRING_ALLOCATE_NULL_STRING 2

__attribute__((ms_abi)) size_t runtime_strnlen(const char* s, size_t maxlen);
__attribute__((ms_abi)) int strncpy_s(char* dst, size_t dst_size, const char* src, size_t count);
__attribute__((ms_abi)) size_t runtime_wcslen16(const uint16_t* s);
__attribute__((ms_abi)) int wcscpy_s(uint16_t* dst, size_t dst_count, const uint16_t* src);
__attribute__((ms_abi)) int wcscat_s(uint16_t* dst, size_t dst_count, const uint16_t* src);

int _snprintf_s(char* buffer, size_t sizeOfBuffer, size_t count, const char* format, ...);
__attribute__((ms_abi)) int vsprintf_s(char* buffer, size_t sizeOfBuffer, const char* format, va_list args);
int swprintf_s(uint16_t* buffer, size_t sizeOfBuffer, const uint16_t* format, ...);
__attribute__((ms_abi)) int vswprintf_s(uint16_t* buffer, size_t sizeOfBuffer, const uint16_t* format, va_list args);
__attribute__((ms_abi)) int _vsnwprintf(uint16_t* buffer, size_t count, const uint16_t* format, va_list args);

__attribute__((ms_abi))
NTSTATUS RtlDuplicateUnicodeString(
    ULONG Flags,
    const UNICODE_STRING* SourceString,
    UNICODE_STRING* DestinationString
);

#endif

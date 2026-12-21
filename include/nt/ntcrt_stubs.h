#ifndef NTCRT_STUBS_H
#define NTCRT_STUBS_H

#include <stdint.h>
#include <stddef.h>
#include <stdarg.h>
#include "nt/ntdef.h"

#define RTL_DUPLICATE_UNICODE_STRING_NULL_TERMINATE      1
#define RTL_DUPLICATE_UNICODE_STRING_ALLOCATE_NULL_STRING 2

typedef __builtin_ms_va_list ms_va_list;

__attribute__((ms_abi)) size_t runtime_strnlen(const char* s, size_t maxlen);
__attribute__((ms_abi)) int strncpy_s(char* dst, size_t dst_size, const char* src, size_t count);
__attribute__((ms_abi)) size_t runtime_wcslen16(const uint16_t* s);
__attribute__((ms_abi)) int wcscpy_s(uint16_t* dst, size_t dst_count, const uint16_t* src);
__attribute__((ms_abi)) int wcscat_s(uint16_t* dst, size_t dst_count, const uint16_t* src);

__attribute__((ms_abi)) int _snprintf_s(char* buffer, size_t sizeOfBuffer, size_t count, const char* format, ...);
__attribute__((ms_abi)) int vsprintf_s(char* buffer, size_t sizeOfBuffer, const char* format, va_list args);
__attribute__((ms_abi)) int swprintf_s(uint16_t* buffer, size_t sizeOfBuffer, const uint16_t* format, ...);
__attribute__((ms_abi)) int vswprintf_s(uint16_t* buffer, size_t sizeOfBuffer, const uint16_t* format, ms_va_list args);
__attribute__((ms_abi)) int _vsnwprintf(uint16_t* buffer, size_t count, const uint16_t* format, ms_va_list args);

__attribute__((ms_abi))
NTSTATUS RtlDuplicateUnicodeString(
    ULONG Flags,
    const UNICODE_STRING* SourceString,
    UNICODE_STRING* DestinationString
);

__attribute__((ms_abi))
int runtime_strcmp(const char* a, const char* b);

__attribute__((ms_abi))
size_t runtime_strlen(const char* s);

__attribute__((ms_abi))
void* runtime_memcpy(void* dst, const void* src, size_t n);

__attribute__((ms_abi))
void* runtime_memset(void* dst, int c, size_t n);

__attribute__((ms_abi))
char* runtime_strchr(const char* s, int c);

__attribute__((ms_abi))
int runtime_stricmp(const char* a, const char* b);

__attribute__((ms_abi))
SIZE_T runtime_RtlCompareMemory(const void* a, const void* b, SIZE_T length);

/* Windows x64 stack-probe helper: preserves all argument registers and
 * returns with RSP unchanged; the caller subtracts the frame afterwards. */
__attribute__((ms_abi))
void lwk_stub_chkstk(void);

#ifndef _WIN32
__attribute__((ms_abi)) int RtlPrefixUnicodeString(const void* String1, const void* String2, int CaseInSensitive);
#endif
__attribute__((ms_abi)) NTSTATUS RtlMultiByteToUnicodeN(void* UnicodeString, ULONG MaxBytesInUnicodeString, ULONG* BytesInUnicodeString, const char* MultiByteString, ULONG BytesInMultiByteString);
#ifndef _WIN32
__attribute__((ms_abi)) void lwk_stub_qsort(void* Base, uint64_t NumOfElements,
    uint64_t SizeOfElements, void* PtFuncCompare);
__attribute__((ms_abi)) void* lwk_stub_bsearch(const void* Key, const void* Base,
    uint64_t NumOfElements, uint64_t SizeOfElements, void* PtFuncCompare);
#endif

#endif

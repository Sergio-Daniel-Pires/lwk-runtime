#ifndef NT_ABI_X64_H
#define NT_ABI_X64_H

#include <stdint.h>

/* Guest widths are fixed even when the runtime is compiled on LP64 hosts. */
typedef uint8_t  LWK_UCHAR;
typedef uint16_t LWK_USHORT;
typedef uint32_t LWK_ULONG;
typedef int32_t  LWK_LONG;
typedef uint64_t LWK_ULONG_PTR;
typedef uint64_t LWK_SIZE_T;

#if UINTPTR_MAX == UINT64_MAX
_Static_assert(sizeof(void*) == 8, "AMD64 guest requires 64-bit host pointers");
#endif
_Static_assert(sizeof(LWK_UCHAR) == 1, "UCHAR width mismatch");
_Static_assert(sizeof(LWK_USHORT) == 2, "USHORT width mismatch");
_Static_assert(sizeof(LWK_ULONG) == 4, "ULONG width mismatch");
_Static_assert(sizeof(LWK_LONG) == 4, "LONG width mismatch");
_Static_assert(sizeof(LWK_ULONG_PTR) == 8, "ULONG_PTR width mismatch");
_Static_assert(sizeof(LWK_SIZE_T) == 8, "SIZE_T width mismatch");

#endif

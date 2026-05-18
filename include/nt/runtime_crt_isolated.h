#ifndef RUNTIME_CRT_ISOLATED_H
#define RUNTIME_CRT_ISOLATED_H

#include <stddef.h>
#include <stdint.h>
#include <stdarg.h>

#ifdef __cplusplus
extern "C" {
#endif

// CRT wrappers with guest-pointer validation.
// NEVER call libc directly from stubs. Use these wrappers.
void*  runtime_memcpy_safe(void* dst, const void* src, size_t n);
void*  runtime_memmove_safe(void* dst, const void* src, size_t n);
void*  runtime_memset_safe(void* dst, int c, size_t n);
size_t runtime_strlen_safe(const char* s);
int    runtime_strcmp_safe(const char* a, const char* b);
int    runtime_strncmp_safe(const char* a, const char* b, size_t n);
char*  runtime_strchr_safe(const char* s, int c);
int    runtime_vsnprintf_safe(char* buf, size_t sz, const char* fmt, va_list args);

#ifdef __cplusplus
}
#endif

#endif // RUNTIME_CRT_ISOLATED_H

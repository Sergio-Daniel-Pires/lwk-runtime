#include "nt/ntcrt_stubs.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#define RUNTIME_FORMAT_MAX 4096
#define RUNTIME_OUTPUT_MAX 8192

static size_t utf16_strnlen(const uint16_t* s, size_t max) {
    size_t n = 0;
    while (n < max && s[n]) n++;
    return n;
}

static int utf16_to_ascii_lossy(const uint16_t* src, char* dst, size_t dst_size) {
    if (!src || !dst || dst_size == 0) return -1;
    size_t i;
    for (i = 0; i + 1 < dst_size && src[i]; i++) {
        dst[i] = (src[i] <= 0x7F) ? (char)src[i] : '?';
    }
    dst[i] = '\0';
    return 0;
}

static int ascii_to_utf16(const char* src, uint16_t* dst, size_t dst_count) {
    if (!src || !dst || dst_count == 0) return -1;
    size_t i;
    for (i = 0; i + 1 < dst_count && src[i]; i++) {
        dst[i] = (uint16_t)(unsigned char)src[i];
    }
    dst[i] = 0;
    return 0;
}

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

int _snprintf_s(char* buffer, size_t sizeOfBuffer, size_t count, const char* format, ...) {
    if (!buffer || sizeOfBuffer == 0) return 22;
    if (!format) return 22;

    size_t limit;
    int allow_truncate = 0;

    if (count == (size_t)-1) {
        limit = sizeOfBuffer;
        allow_truncate = 1;
    } else if (count < sizeOfBuffer) {
        limit = count + 1;
    } else {
        limit = sizeOfBuffer;
    }

    va_list args;
    va_start(args, format);
    int written = vsnprintf(buffer, limit, format, args);
    va_end(args);

    buffer[sizeOfBuffer - 1] = '\0';

    if ((size_t)written >= limit && !allow_truncate) {
        return 34;
    }

    return written >= 0 ? written : 34;
}

__attribute__((ms_abi))
int vsprintf_s(char* buffer, size_t sizeOfBuffer, const char* format, va_list args) {
    if (!buffer || sizeOfBuffer == 0) return 22;
    if (!format) return 22;

    int written = vsnprintf(buffer, sizeOfBuffer, format, args);

    buffer[sizeOfBuffer - 1] = '\0';

    if ((size_t)written >= sizeOfBuffer) {
        return 34;
    }

    return written >= 0 ? written : 34;
}

__attribute__((ms_abi))
int vswprintf_s(uint16_t* buffer, size_t sizeOfBuffer, const uint16_t* format, va_list args) {
    if (!buffer || sizeOfBuffer == 0) return 22;
    if (!format) return 22;

    char fmt_ascii[RUNTIME_FORMAT_MAX];
    utf16_to_ascii_lossy(format, fmt_ascii, sizeof(fmt_ascii));

    char tmp[RUNTIME_OUTPUT_MAX];
    int written = vsnprintf(tmp, sizeof(tmp), fmt_ascii, args);

    if (written < 0) {
        buffer[0] = 0;
        return 34;
    }

    size_t wchars = (size_t)written;
    int truncated = 0;
    if (wchars + 1 > sizeOfBuffer) {
        wchars = sizeOfBuffer - 1;
        truncated = 1;
    }

    ascii_to_utf16(tmp, buffer, wchars + 1);
    if (sizeOfBuffer > 0) buffer[sizeOfBuffer - 1] = 0;

    return truncated ? 34 : written;
}

int swprintf_s(uint16_t* buffer, size_t sizeOfBuffer, const uint16_t* format, ...) {
    va_list args;
    va_start(args, format);
    int ret = vswprintf_s(buffer, sizeOfBuffer, format, args);
    va_end(args);
    return ret;
}

__attribute__((ms_abi))
int _vsnwprintf(uint16_t* buffer, size_t count, const uint16_t* format, va_list args) {
    if (!buffer || count == 0) return -1;
    if (!format) return -1;

    char fmt_ascii[RUNTIME_FORMAT_MAX];
    utf16_to_ascii_lossy(format, fmt_ascii, sizeof(fmt_ascii));

    char tmp[RUNTIME_OUTPUT_MAX];
    int written = vsnprintf(tmp, sizeof(tmp), fmt_ascii, args);

    if (written < 0) {
        if (count > 0) buffer[0] = 0;
        return -1;
    }

    size_t wchars = (size_t)written;
    int truncated = 0;
    if (wchars >= count && count > 0) {
        wchars = count - 1;
        truncated = 1;
    } else if (wchars >= count) {
        wchars = 0;
    }

    ascii_to_utf16(tmp, buffer, count);
    if (count > 0) buffer[count - 1] = 0;

    return truncated ? -1 : wchars;
}

__attribute__((ms_abi))
NTSTATUS RtlDuplicateUnicodeString(
    ULONG Flags,
    const UNICODE_STRING* SourceString,
    UNICODE_STRING* DestinationString
) {
    if (!SourceString || !DestinationString) {
        return STATUS_INVALID_PARAMETER;
    }

    memset(DestinationString, 0, sizeof(*DestinationString));

    if (SourceString->Length == 0) {
        if (Flags & RTL_DUPLICATE_UNICODE_STRING_ALLOCATE_NULL_STRING) {
            DestinationString->Buffer = (uint16_t*)malloc(sizeof(uint16_t));
            if (!DestinationString->Buffer) {
                return STATUS_INSUFFICIENT_RESOURCES;
            }
            DestinationString->Buffer[0] = 0;
            DestinationString->MaximumLength = sizeof(uint16_t);
        }
        DestinationString->Length = 0;
        return STATUS_SUCCESS;
    }

    USHORT byteLength = SourceString->Length;
    USHORT copyLength = byteLength;

    if (Flags & RTL_DUPLICATE_UNICODE_STRING_NULL_TERMINATE) {
        copyLength += sizeof(uint16_t);
    }

    uint16_t* buf = (uint16_t*)malloc(copyLength);
    if (!buf) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    memcpy(buf, SourceString->Buffer, byteLength);

    if (Flags & RTL_DUPLICATE_UNICODE_STRING_NULL_TERMINATE) {
        buf[byteLength / sizeof(uint16_t)] = 0;
    }

    DestinationString->Length = byteLength;
    DestinationString->MaximumLength = copyLength;
    DestinationString->Buffer = buf;

    return STATUS_SUCCESS;
}

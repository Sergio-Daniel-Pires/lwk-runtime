#include "nt/ntcrt_stubs.h"
#include "nt/guest_ptr.h"
#include "nt/pool_stubs.h"
#include "nt/pointer_provenance.h"
#include "runtime/address_space.h"
#include "driver/log.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static int failures = 0;

static void check(int cond, const char* msg) {
    if (!cond) { printf("FAIL: %s\n", msg); failures++; }
}

static void check_str(const char* a, const char* b, const char* msg) {
    if (strcmp(a, b) != 0) {
        printf("FAIL: %s (got \"%s\", expected \"%s\")\n", msg, a, b);
        failures++;
    }
}

static uint16_t* guest_walloc(size_t units) {
    return (uint16_t*)ExAllocatePoolWithTag(0, units * sizeof(uint16_t),
                                            UINT32_C(0x54535455));
}

static void guest_wfree(uint16_t* p) {
    ExFreePoolWithTag(p, UINT32_C(0x54535455));
}

static uint16_t* guest_wtranslate(uint16_t* p, size_t units, guest_access_t access) {
    guest_ptr_result_t translated = runtime_guest_to_host(
        (uint64_t)(uintptr_t)p, units * sizeof(uint16_t), access);
    return (uint16_t*)translated.host_ptr;
}

static void check_guest_buffer(const UNICODE_STRING* value, const char* msg) {
    guest_ptr_result_t translated = runtime_guest_to_host(
        (uint64_t)(uintptr_t)value->Buffer,
        value->MaximumLength,
        GUEST_ACCESS_READ);
    check(value->Buffer == NULL ||
              lwk_address_space_lookup_guest((uint64_t)(uintptr_t)value->Buffer),
          msg);
    check(value->Buffer == NULL || translated.host_ptr != NULL,
          "RtlDupUStr Buffer translates to host backing");
}

extern void __attribute__((ms_abi)) lwk_stub_RtlInitAnsiString(void* dst, const void* src);
extern NTSTATUS __attribute__((ms_abi)) lwk_stub_RtlAnsiStringToUnicodeString(
    UNICODE_STRING* dest, const void* src, uint8_t allocate);

static int call_vsprintf_s(char* dst, size_t dst_size, const char* fmt, ...) {
    va_list args;
    va_start(args, fmt);
    int ret = vsprintf_s(dst, dst_size, fmt, args);
    va_end(args);
    return ret;
}

static int __attribute__((ms_abi)) call_vswprintf_s(uint16_t* dst,
                                                     size_t dst_count,
                                                     const uint16_t* fmt, ...) {
    ms_va_list args;
    __builtin_ms_va_start(args, fmt);
    int ret = vswprintf_s(dst, dst_count, fmt, args);
    __builtin_ms_va_end(args);
    return ret;
}

static int __attribute__((ms_abi)) call_vsnwprintf(uint16_t* dst,
                                                   size_t count,
                                                   const uint16_t* fmt, ...) {
    ms_va_list args;
    __builtin_ms_va_start(args, fmt);
    int ret = _vsnwprintf(dst, count, fmt, args);
    __builtin_ms_va_end(args);
    return ret;
}

int main(void) {
    log_set_level(LOG_LEVEL_WARN);
    ptr_classify_init(0, 0, 0x700000000000ULL, 0x708000000000ULL, 0, 0);

    // ---------- _snprintf_s ----------
    {
        char dst[64];
        memset(dst, 0xFF, sizeof(dst));
        int r = _snprintf_s(dst, sizeof(dst), (size_t)-1, "hello");
        check(r == 5, "_snprintf_s hello ret");
        check_str(dst, "hello", "_snprintf_s hello content");
    }
    {
        char dst[64];
        memset(dst, 0xFF, sizeof(dst));
        int r = _snprintf_s(dst, sizeof(dst), (size_t)-1, "num=%d", 42);
        check(r >= 6, "_snprintf_s num ret");
        check_str(dst, "num=42", "_snprintf_s num content");
    }
    {
        char dst[4];
        memset(dst, 0xFF, sizeof(dst));
        int r = _snprintf_s(dst, sizeof(dst), sizeof(dst) - 1, "abcdef");
        check(r == 34, "_snprintf_s trunc ret 34");
        check_str(dst, "abc", "_snprintf_s trunc content");
        check(dst[3] == '\0', "_snprintf_s trunc NUL");
    }
    {
        int r = _snprintf_s(NULL, 64, (size_t)-1, "x");
        check(r == 22, "_snprintf_s NULL dst 22");
        (void)r;
    }
    {
        char dst[8];
        int r = _snprintf_s(dst, 0, (size_t)-1, "x");
        check(r == 22, "_snprintf_s size 0 22");
        (void)r;
    }
    {
        char dst[8];
        int r = _snprintf_s(dst, sizeof(dst), (size_t)-1, NULL);
        check(r == 22, "_snprintf_s NULL fmt 22");
        (void)r;
    }
    {
        char dst[8];
        memset(dst, 0xFF, sizeof(dst));
        int r = _snprintf_s(dst, sizeof(dst), (size_t)-1, "ok");
        check(r == 2, "_snprintf_s TRUNCATE ok ret");
        check_str(dst, "ok", "_snprintf_s TRUNCATE ok content");
    }

    {
        char dst[64];
        char fmt[] = "%lu ; %lu";
        memset(dst, 0xFF, sizeof(dst));
        int r = _snprintf_s(dst, sizeof(dst), (size_t)-1, fmt,
                            (uint64_t)10, (uint64_t)0x600000000000ULL);
        check(r >= 6, "_snprintf_s %lu width ret");
        check_str(dst, "10 ; 0", "_snprintf_s %lu truncates to 32 bits");
    }

    // ---------- vsprintf_s ----------
    {
        char dst[64];
        memset(dst, 0xFF, sizeof(dst));
        int r = call_vsprintf_s(dst, sizeof(dst), "%s", "world");
        check(r == 5, "vsprintf_s str ret");
        check_str(dst, "world", "vsprintf_s str content");
    }
    {
        char dst[64];
        memset(dst, 0xFF, sizeof(dst));
        int r = call_vsprintf_s(dst, sizeof(dst), "v=%d", 100);
        check(r == 5, "vsprintf_s num ret");
        check_str(dst, "v=100", "vsprintf_s num content");
    }
    {
        char dst[4];
        memset(dst, 0xFF, sizeof(dst));
        int r = call_vsprintf_s(dst, sizeof(dst), "abcdef");
        check(r == 34, "vsprintf_s trunc ret 34");
        check_str(dst, "abc", "vsprintf_s trunc content");
    }
    {
        char dst[8];
        int r = call_vsprintf_s(dst, sizeof(dst), "test");
        check(r == 4, "vsprintf_s NULL format proxy");
        (void)r;
        (void)dst;
    }

    // ---------- swprintf_s ----------
    {
        uint16_t dst[64];
        uint16_t fmt[] = { 'h', 'e', 'l', 'l', 'o', 0 };
        memset(dst, 0xFF, sizeof(dst));
        int r = swprintf_s(dst, 64, fmt);
        check(r == 5, "swprintf_s hello ret");
        check(dst[0] == 'h' && dst[1] == 'e' && dst[2] == 'l' && dst[5] == 0,
              "swprintf_s hello content");
    }
    {
        uint16_t dst[64];
        uint16_t fmt[] = { 'o', 'k', 0 };
        memset(dst, 0xFF, sizeof(dst));
        int r = swprintf_s(dst, 64, fmt);
        check(r == 2, "swprintf_s simple ret");
        check(dst[0] == 'o' && dst[1] == 'k' && dst[2] == 0,
              "swprintf_s simple content");
    }
    {
        uint16_t dst[4];
        uint16_t fmt[] = { 'a', 'b', 'c', 'd', 'e', 'f', 0 };
        memset(dst, 0xFF, sizeof(dst));
        int r = swprintf_s(dst, 4, fmt);
         check(r < 0, "swprintf_s trunc ret negative");
        check(dst[3] == 0, "swprintf_s trunc NUL");
    }
    {
        int r = swprintf_s(NULL, 64, NULL);
        check(r < 0, "swprintf_s NULL dst negative");
        (void)r;
    }
    {
        uint16_t dst[8];
        int r = swprintf_s(dst, 8, NULL);
        check(r < 0, "swprintf_s NULL fmt negative");
        (void)r;
    }

    // ---------- swprintf_s %lu width (Windows long == 32-bit) ----------
    {
        uint16_t dst[64];
        uint16_t fmt[] = { '%','l','u',' ',';',' ','%','l','u',' ',';',' ','%','l','u','\n',0 };
        memset(dst, 0xFF, sizeof(dst));
        int r = swprintf_s(dst, 64, fmt,
                           (uint64_t)10,
                           (uint64_t)0x600000000000ULL,
                           (uint64_t)0xF2707E6D00004A65ULL);
        uint16_t expected[] = { '1','0',' ',';',' ','0',' ',';',' ','1','9','0','4','5','\n',0 };
        check(r == 15, "swprintf_s %lu width ret");
        check(memcmp(dst, expected, sizeof(expected)) == 0,
              "swprintf_s %lu truncates to 32 bits");
    }
    {
        uint16_t dst[64];
        uint16_t fmt[] = { '%','d',' ',';',' ','%','d',0 };
        memset(dst, 0xFF, sizeof(dst));
        int r = swprintf_s(dst, 64, fmt, (int32_t)-5, (int32_t)0x7FFFFFFF);
        uint16_t expected[] = { '-','5',' ',';',' ','2','1','4','7','4','8','3','6','4','7',0 };
        check(r == 15, "swprintf_s signed width ret");
        check(memcmp(dst, expected, sizeof(expected)) == 0,
              "swprintf_s signed int sign-extends");
    }

    // ---------- vswprintf_s ----------
    {
        uint16_t dst[64];
        uint16_t fmt[] = { 'h', 'i', 0 };
        memset(dst, 0xFF, sizeof(dst));
        int r = call_vswprintf_s(dst, 64, fmt);
        check(r == 2, "vswprintf_s hi ret");
        check(dst[0] == 'h' && dst[1] == 'i' && dst[2] == 0,
              "vswprintf_s hi content");
    }
    {
        uint16_t dst[64];
        uint16_t fmt[] = { 'x', 0 };
        memset(dst, 0xFF, sizeof(dst));
        int r = call_vswprintf_s(dst, 64, fmt);
        check(r == 1, "vswprintf_s simple ret");
        check(dst[0] == 'x' && dst[1] == 0,
              "vswprintf_s simple content");
    }
    {
        uint16_t dst[4];
        uint16_t fmt[] = { 'a', 'b', 'c', 'd', 'e', 0 };
        memset(dst, 0xFF, sizeof(dst));
        int r = call_vswprintf_s(dst, 4, fmt);
        check(r < 0, "vswprintf_s trunc ret negative");
        check(dst[3] == 0, "vswprintf_s trunc NUL");
    }

    // ---------- _vsnwprintf ----------
    {
        uint16_t dst[64];
        uint16_t fmt[] = { 'w', 'i', 'd', 'e', 0 };
        memset(dst, 0xFF, sizeof(dst));
        int r = call_vsnwprintf(dst, 64, fmt);
        check(r == 4, "_vsnwprintf wide ret");
        check(dst[0] == 'w' && dst[1] == 'i' && dst[2] == 'd' && dst[3] == 'e' && dst[4] == 0,
              "_vsnwprintf wide content");
    }
    {
        uint16_t dst[4];
        uint16_t fmt[] = { 'a', 'b', 'c', 'd', 'e', 0 };
        memset(dst, 0xFF, sizeof(dst));
        int r = call_vsnwprintf(dst, 4, fmt);
        check(r == -1, "_vsnwprintf trunc ret -1");
        check(dst[3] == 0, "_vsnwprintf trunc NUL");
    }
    {
        uint16_t dst[4];
        uint16_t fmt[] = { 'x', 0 };
        memset(dst, 0xFF, sizeof(dst));
        int r = call_vsnwprintf(dst, 1, fmt);
        check(r == -1, "_vsnwprintf count=1 ret -1");
        check(dst[0] == 0, "_vsnwprintf count=1 NUL");
        (void)r;
    }

    // ---------- RtlInitAnsiString / RtlInitString ----------
    {
        uint16_t* src_units = guest_walloc(4);
        uint16_t* dst_units = guest_walloc(8);
        guest_ptr_result_t src = runtime_guest_to_host(
            (uint64_t)(uintptr_t)src_units, 4, GUEST_ACCESS_WRITE);
        memcpy(src.host_ptr, "hello", 6);
        lwk_stub_RtlInitAnsiString(dst_units, src_units);
        guest_ptr_result_t dst = runtime_guest_to_host(
            (uint64_t)(uintptr_t)dst_units, sizeof(ANSI_STRING), GUEST_ACCESS_READ);
        ANSI_STRING* out = (ANSI_STRING*)dst.host_ptr;
        check(out && out->Length == 5 && out->MaximumLength == 6 &&
                  out->Buffer == (char*)src_units,
              "RtlInitAnsiString counted string layout");
        lwk_stub_RtlInitAnsiString(dst_units, NULL);
        check(out && out->Length == 0 && out->MaximumLength == 0 &&
                  out->Buffer == NULL,
              "RtlInitAnsiString NULL source clears descriptor");
        guest_wfree(src_units);
        guest_wfree(dst_units);
    }

    // ---------- RtlAnsiStringToUnicodeString ----------
    {
        uint16_t* src_units = guest_walloc(3);
        uint16_t* dst_units = guest_walloc(8);
        guest_ptr_result_t src = runtime_guest_to_host(
            (uint64_t)(uintptr_t)src_units, 6, GUEST_ACCESS_WRITE);
        memcpy(src.host_ptr, "abc", 4);
        ANSI_STRING ansi = {
            .Length = 3, .MaximumLength = 4, .Buffer = (char*)src_units
        };
        uint16_t* struct_units = guest_walloc(8);
        guest_ptr_result_t host_struct = runtime_guest_to_host(
            (uint64_t)(uintptr_t)struct_units, sizeof(ANSI_STRING),
            GUEST_ACCESS_WRITE);
        memcpy(host_struct.host_ptr, &ansi, sizeof(ansi));
        UNICODE_STRING out = {0};
        guest_ptr_result_t host_out = runtime_guest_to_host(
            (uint64_t)(uintptr_t)dst_units, sizeof(UNICODE_STRING),
            GUEST_ACCESS_WRITE);
        memcpy(host_out.host_ptr, &out, sizeof(out));
        NTSTATUS s = lwk_stub_RtlAnsiStringToUnicodeString(
            (UNICODE_STRING*)dst_units, struct_units, 1);
        memcpy(&out, host_out.host_ptr, sizeof(out));
        check(s == STATUS_SUCCESS && out.Length == 6 &&
                  out.MaximumLength == 8 && out.Buffer != NULL,
              "RtlAnsiStringToUnicodeString allocate layout");
        guest_ptr_result_t wide = runtime_guest_to_host(
            (uint64_t)(uintptr_t)out.Buffer, 8, GUEST_ACCESS_READ);
        uint16_t* w = (uint16_t*)wide.host_ptr;
        check(wide.host_ptr && w[0] == 'a' && w[1] == 'b' && w[2] == 'c' &&
                  w[3] == 0,
              "RtlAnsiStringToUnicodeString widen bytes and NUL");
        ExFreePoolWithTag(out.Buffer, UINT32_C(0x67727453));
        guest_wfree(struct_units);
        guest_wfree(dst_units);
        guest_wfree(src_units);
    }

    // ---------- RtlDuplicateUnicodeString ----------
    {
        uint16_t* src_buf = guest_walloc(4);
        uint16_t* src_host = guest_wtranslate(src_buf, 4, GUEST_ACCESS_WRITE);
        src_host[0] = 't'; src_host[1] = 'e'; src_host[2] = 's'; src_host[3] = 't';
        UNICODE_STRING src = { .Length = 4 * sizeof(uint16_t), .MaximumLength = 4 * sizeof(uint16_t), .Buffer = src_buf };
        UNICODE_STRING dst;
        NTSTATUS s = RtlDuplicateUnicodeString(0, &src, &dst);
        check(s == STATUS_SUCCESS, "RtlDupUStr normal ret");
        check(dst.Length == src.Length, "RtlDupUStr Length preserved");
        check(dst.Buffer != NULL, "RtlDupUStr Buffer not NULL");
        check(dst.Buffer != src.Buffer, "RtlDupUStr Buffer is copy, not same");
        uint16_t* dst_host = guest_wtranslate(dst.Buffer, 4, GUEST_ACCESS_READ);
        check(dst_host[0] == 't' && dst_host[1] == 'e' && dst_host[2] == 's' && dst_host[3] == 't',
              "RtlDupUStr content matches");
        check_guest_buffer(&dst, "RtlDupUStr normal Buffer is guest registered");
        guest_wfree(dst.Buffer);
        guest_wfree(src_buf);
    }
    {
        uint16_t* src_buf = guest_walloc(2);
        uint16_t* src_host = guest_wtranslate(src_buf, 2, GUEST_ACCESS_WRITE);
        src_host[0] = 'a'; src_host[1] = 'b';
        UNICODE_STRING src = { .Length = 2 * sizeof(uint16_t), .MaximumLength = 2 * sizeof(uint16_t), .Buffer = src_buf };
        UNICODE_STRING dst;
        RtlDuplicateUnicodeString(RTL_DUPLICATE_UNICODE_STRING_NULL_TERMINATE, &src, &dst);
        check(dst.MaximumLength == src.Length + sizeof(uint16_t), "RtlDupUStr NUL_TERM maxlen");
        uint16_t* dst_host = guest_wtranslate(dst.Buffer, 3, GUEST_ACCESS_READ);
        check(dst_host[2] == 0, "RtlDupUStr NUL_TERM char");
        check_guest_buffer(&dst, "RtlDupUStr NUL_TERM Buffer is guest registered");
        guest_wfree(dst.Buffer);
        guest_wfree(src_buf);
    }
    {
        UNICODE_STRING dst;
        NTSTATUS s = RtlDuplicateUnicodeString(0, NULL, &dst);
        check(s == (NTSTATUS)STATUS_INVALID_PARAMETER, "RtlDupUStr NULL src error");
    }
    {
        uint16_t* src_buf = guest_walloc(1);
        uint16_t* src_host = guest_wtranslate(src_buf, 1, GUEST_ACCESS_WRITE);
        src_host[0] = 'x';
        UNICODE_STRING src = { .Length = sizeof(uint16_t), .MaximumLength = sizeof(uint16_t), .Buffer = src_buf };
        NTSTATUS s = RtlDuplicateUnicodeString(0, &src, NULL);
        check(s == (NTSTATUS)STATUS_INVALID_PARAMETER, "RtlDupUStr NULL dst error");
        guest_wfree(src_buf);
    }
    {
        UNICODE_STRING src = { .Length = sizeof(uint16_t), .MaximumLength = sizeof(uint16_t),
                               .Buffer = (uint16_t*)(uintptr_t)0x1234 };
        UNICODE_STRING dst;
        NTSTATUS s = RtlDuplicateUnicodeString(0, &src, &dst);
        check(s == (NTSTATUS)STATUS_ACCESS_VIOLATION,
              "RtlDupUStr invalid source buffer error");
    }
    {
        uint16_t* src_buf = guest_walloc(1);
        uint16_t* src_host = guest_wtranslate(src_buf, 1, GUEST_ACCESS_WRITE);
        src_host[0] = 'x';
        UNICODE_STRING src = { .Length = sizeof(uint16_t), .MaximumLength = sizeof(uint16_t),
                               .Buffer = src_buf };
        NTSTATUS s = RtlDuplicateUnicodeString(
            0, &src, (UNICODE_STRING*)(uintptr_t)0x1234);
        check(s == (NTSTATUS)STATUS_ACCESS_VIOLATION,
              "RtlDupUStr invalid destination struct error");
        guest_wfree(src_buf);
    }
    {
        UNICODE_STRING src = { .Length = 0, .MaximumLength = 0, .Buffer = NULL };
        UNICODE_STRING dst;
        NTSTATUS s = RtlDuplicateUnicodeString(0, &src, &dst);
        check(s == STATUS_SUCCESS, "RtlDupUStr empty string no crash");
        check(dst.Length == 0, "RtlDupUStr empty string Length 0");
        check(dst.Buffer == NULL, "RtlDupUStr empty string Buffer NULL");
    }
    {
        UNICODE_STRING src = { .Length = 0, .MaximumLength = 0, .Buffer = NULL };
        UNICODE_STRING dst;
        NTSTATUS s = RtlDuplicateUnicodeString(RTL_DUPLICATE_UNICODE_STRING_ALLOCATE_NULL_STRING, &src, &dst);
        check(s == STATUS_SUCCESS, "RtlDupUStr empty ALLOC_NULL");
        check(dst.Length == 0, "RtlDupUStr empty ALLOC_NULL Length 0");
        check(dst.Buffer != NULL, "RtlDupUStr empty ALLOC_NULL Buffer not NULL");
        uint16_t* dst_host = guest_wtranslate(dst.Buffer, 1, GUEST_ACCESS_READ);
        check(dst_host && dst_host[0] == 0, "RtlDupUStr empty ALLOC_NULL NUL char");
        check_guest_buffer(&dst, "RtlDupUStr empty ALLOC_NULL Buffer is guest registered");
        guest_wfree(dst.Buffer);
    }
    {
        uint16_t* src_buf = guest_walloc(5);
        uint16_t* src_host = guest_wtranslate(src_buf, 5, GUEST_ACCESS_WRITE);
        src_host[0] = 'h'; src_host[1] = 'e'; src_host[2] = 'l'; src_host[3] = 'l'; src_host[4] = 'o';
        UNICODE_STRING src = { .Length = 5 * sizeof(uint16_t), .MaximumLength = 5 * sizeof(uint16_t), .Buffer = src_buf };
        UNICODE_STRING dst;
        RtlDuplicateUnicodeString(RTL_DUPLICATE_UNICODE_STRING_NULL_TERMINATE, &src, &dst);
        check(dst.Length == src.Length, "RtlDupUStr NUL_TERM Length unchanged");
        check_guest_buffer(&dst, "RtlDupUStr final Buffer is guest registered");
        guest_wfree(dst.Buffer);
        guest_wfree(src_buf);
    }

    if (failures > 0) {
        printf("FAIL: %d failure(s)\n", failures);
        return 1;
    }

    printf("PASS\n");
    return 0;
}

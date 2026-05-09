#include "nt/ntcrt_stubs.h"
#include "driver/log.h"
#include <stdio.h>
#include <string.h>

static int failures = 0;

static void check(int cond, const char* msg) {
    if (!cond) { printf("FAIL: %s\n", msg); failures++; }
}

static void check_z(size_t a, size_t b, const char* msg) {
    if (a != b) { printf("FAIL: %s (got %zu, expected %zu)\n", msg, a, b); failures++; }
}

static void check_str(const char* a, const char* b, const char* msg) {
    if (strcmp(a, b) != 0) {
        printf("FAIL: %s (got \"%s\", expected \"%s\")\n", msg, a, b);
        failures++;
    }
}

static int call_vsprintf_s(char* dst, size_t dst_size, const char* fmt, ...) {
    va_list args;
    va_start(args, fmt);
    int ret = vsprintf_s(dst, dst_size, fmt, args);
    va_end(args);
    return ret;
}

static int call_vswprintf_s(uint16_t* dst, size_t dst_count, const uint16_t* fmt, ...) {
    va_list args;
    va_start(args, fmt);
    int ret = vswprintf_s(dst, dst_count, fmt, args);
    va_end(args);
    return ret;
}

static int call_vsnwprintf(uint16_t* dst, size_t count, const uint16_t* fmt, ...) {
    va_list args;
    va_start(args, fmt);
    int ret = _vsnwprintf(dst, count, fmt, args);
    va_end(args);
    return ret;
}

int main(void) {
    log_set_level(LOG_LEVEL_WARN);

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
        uint16_t fmt[] = { 'n', '=', '%', 'd', 0 };
        memset(dst, 0xFF, sizeof(dst));
        int r = swprintf_s(dst, 64, fmt, 123);
        check(r >= 5, "swprintf_s num ret");
        check(dst[0] == 'n' && dst[1] == '=' && dst[2] == '1' && dst[3] == '2' && dst[4] == '3' && dst[5] == 0,
              "swprintf_s num content");
    }
    {
        uint16_t dst[4];
        uint16_t fmt[] = { 'a', 'b', 'c', 'd', 'e', 'f', 0 };
        memset(dst, 0xFF, sizeof(dst));
        int r = swprintf_s(dst, 4, fmt);
        check(r == 34, "swprintf_s trunc ret 34");
        check(dst[3] == 0, "swprintf_s trunc NUL");
    }
    {
        int r = swprintf_s(NULL, 64, NULL);
        check(r == 22, "swprintf_s NULL dst");
        (void)r;
    }
    {
        uint16_t dst[8];
        int r = swprintf_s(dst, 8, NULL);
        check(r == 22, "swprintf_s NULL fmt");
        (void)r;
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
        uint16_t fmt[] = { 'v', '=', '%', 'd', 0 };
        memset(dst, 0xFF, sizeof(dst));
        int r = call_vswprintf_s(dst, 64, fmt, 77);
        check(r >= 4, "vswprintf_s num ret");
        check(dst[0] == 'v' && dst[1] == '=' && dst[2] == '7' && dst[3] == '7',
              "vswprintf_s num content");
    }
    {
        uint16_t dst[4];
        uint16_t fmt[] = { 'a', 'b', 'c', 'd', 'e', 0 };
        memset(dst, 0xFF, sizeof(dst));
        int r = call_vswprintf_s(dst, 4, fmt);
        check(r == 34, "vswprintf_s trunc ret 34");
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

    if (failures > 0) {
        printf("FAIL: %d failure(s)\n", failures);
        return 1;
    }

    printf("PASS\n");
    return 0;
}

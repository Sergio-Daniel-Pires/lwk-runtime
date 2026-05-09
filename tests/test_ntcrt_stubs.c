#include "nt/ntcrt_stubs.h"
#include "driver/log.h"
#include <stdio.h>
#include <string.h>

static int failures = 0;

static void check(int cond, const char* msg) {
    if (!cond) { printf("FAIL: %s\n", msg); failures++; }
}

static void check_u32(uint32_t a, uint32_t b, const char* msg) {
    if (a != b) { printf("FAIL: %s (got %u, expected %u)\n", msg, a, b); failures++; }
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

int main(void) {
    log_set_level(LOG_LEVEL_WARN);

    // --- runtime_strnlen ---
    check_z(runtime_strnlen("hello", 10), 5, "strnlen hello");
    check_z(runtime_strnlen("hello", 3), 3, "strnlen hello limit 3");
    check_z(runtime_strnlen("", 10), 0, "strnlen empty");
    check_z(runtime_strnlen(NULL, 10), 0, "strnlen NULL");

    // --- strlen ---
    check_z(strlen("hello"), 5, "strlen hello");
    check_z(strlen(""), 0, "strlen empty");

    // --- strcmp ---
    check(strcmp("abc", "abc") == 0, "strcmp equal");
    check(strcmp("abc", "abd") < 0, "strcmp less");
    check(strcmp("abd", "abc") > 0, "strcmp greater");
    check(strcmp("", "") == 0, "strcmp empty");

    // --- strchr ---
    check(strchr("hello", 'l') != NULL, "strchr found");
    check(strchr("hello", 'x') == NULL, "strchr not found");
    check(strchr("hello", 'h') != NULL, "strchr first char");
    check(strchr("hello", 'o') != NULL, "strchr last char");
    check(strchr("hello", '\0') != NULL, "strchr null terminator");
    check(strchr("", 'a') == NULL, "strchr empty string");

    // --- strncpy_s ---
    {
        char dst[64];
        memset(dst, 0xFF, sizeof(dst));
        int r = strncpy_s(dst, sizeof(dst), "test", 5);
        check(r == 0, "strncpy_s return 0");
        check_str(dst, "test", "strncpy_s basic");
    }
    {
        char dst[8];
        memset(dst, 0xFF, sizeof(dst));
        int r = strncpy_s(dst, sizeof(dst), "hello world", 12);
        check(r == 34, "strncpy_s overflow return");
        check_str(dst, "hello w", "strncpy_s overflow truncated");
    }
    {
        char dst[8];
        int r = strncpy_s(NULL, sizeof(dst), "x", 2);
        check(r == 22, "strncpy_s NULL dst");
        (void)r;
    }
    {
        char dst[8];
        dst[0] = 'A';
        int r = strncpy_s(dst, sizeof(dst), NULL, 8);
        check(r == 0, "strncpy_s NULL src");
        check(dst[0] == '\0', "strncpy_s NULL src clears dst");
        (void)r;
    }

    // --- runtime_wcslen16 ---
    {
        uint16_t ws[] = { 'h', 'e', 'l', 'l', 'o', 0 };
        check_z(runtime_wcslen16(ws), 5, "wcslen16 hello");
    }
    {
        uint16_t ws[] = { 0 };
        check_z(runtime_wcslen16(ws), 0, "wcslen16 empty");
    }
    check_z(runtime_wcslen16(NULL), 0, "wcslen16 NULL");

    // --- wcscpy_s ---
    {
        uint16_t dst[64];
        uint16_t src[] = { 'w', 'i', 'd', 'e', 0 };
        memset(dst, 0xFF, sizeof(dst));
        int r = wcscpy_s(dst, 64, src);
        check(r == 0, "wcscpy_s return 0");
        check(dst[0] == 'w', "wcscpy_s dst[0]");
        check(dst[1] == 'i', "wcscpy_s dst[1]");
        check(dst[4] == 0, "wcscpy_s null term");
    }
    {
        uint16_t dst[4];
        uint16_t src[] = { 'h', 'e', 'l', 'l', 'o', 'w', 'o', 'r', 'l', 'd', 0 };
        int r = wcscpy_s(dst, 4, src);
        check(r == 34, "wcscpy_s overflow return");
        check(dst[0] == 0, "wcscpy_s overflow cleared");
    }
    {
        uint16_t dst[4];
        int r = wcscpy_s(NULL, 4, NULL);
        check(r == 22, "wcscpy_s NULL dst");
        (void)r;
    }

    // --- wcscat_s ---
    {
        uint16_t dst[64] = { 'a', 'b', 'c', 0 };
        uint16_t src[] = { 'd', 'e', 'f', 0 };
        int r = wcscat_s(dst, 64, src);
        check(r == 0, "wcscat_s return 0");
        check(dst[0] == 'a', "wcscat_s keep dst start");
        check(dst[3] == 'd', "wcscat_s appended");
        check(dst[6] == 0, "wcscat_s null term");
    }
    {
        uint16_t dst[6] = { 'A', 'B', 0 };
        uint16_t src[] = { 'X', 'Y', 'Z', 'W', 0 };
        int r = wcscat_s(dst, 6, src);
        check(r == 34, "wcscat_s overflow return");
        check(dst[0] == 0, "wcscat_s overflow cleared");
    }
    {
        uint16_t dst[8] = { 'H', 0 };
        int r = wcscat_s(NULL, 8, NULL);
        check(r == 22, "wcscat_s NULL dst");
        (void)r;
    }
    {
        uint16_t dst[8] = { 'H', 0 };
        int r = wcscat_s(dst, 8, NULL);
        check(r == 0, "wcscat_s NULL src");
        check(dst[0] == 'H', "wcscat_s NULL src no change");
        (void)r;
    }

    if (failures > 0) {
        printf("FAIL: %d failure(s)\n", failures);
        return 1;
    }

    printf("PASS\n");
    return 0;
}

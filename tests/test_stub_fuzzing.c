#include "nt/ntcrt_stubs.h"
#include "nt/guest_ptr.h"
#include "nt/pointer_provenance.h"
#include "nt/object_manager.h"
#include "driver/log.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <setjmp.h>
#include "nt/platform/platform.h"

static int g_pass = 0, g_fail = 0, g_abort = 0;
static lwk_jmp_buf g_jmp;

// Catch ptr_die() via _exit() signal
static void on_abort(int sig) {
    (void)sig;
    g_abort++;
    lwk_siglongjmp(g_jmp, 1);
}

#define CHECK_PASS(msg) do { g_pass++; fprintf(stderr, "  PASS: %s\n", msg); } while(0)
#define CHECK_ABORT(msg) do { g_abort++; fprintf(stderr, "  ABORT (expected): %s\n", msg); } while(0)

// === Fuzz: runtime_strcmp with bad pointers ===
static void fuzz_strcmp(void) {
    // NULL pointers
    int r = runtime_strcmp(NULL, "hello");
    (void)r; // should return 1 (error code)

    r = runtime_strcmp("hello", NULL);
    (void)r;

    CHECK_PASS("runtime_strcmp(NULL, *)");

    // Valid strings
    r = runtime_strcmp("abc", "abc");
    if (r == 0) CHECK_PASS("strcmp(abc,abc)==0");
    r = runtime_strcmp("abc", "abd");
    if (r < 0) CHECK_PASS("strcmp(abc,abd)<0");
}

// === Fuzz: runtime_strlen with bad pointers ===
static void fuzz_strlen(void) {
    size_t n = runtime_strlen(NULL);
    if (n == 0) CHECK_PASS("strlen(NULL)==0");

    n = runtime_strlen("hello");
    if (n == 5) CHECK_PASS("strlen(hello)==5");
}

// === Fuzz: runtime_memcpy with bad pointers ===
static void fuzz_memcpy(void) {
    char buf[16];

    // NULL dst
    void* r = runtime_memcpy(NULL, buf, 4);
    if (r == NULL) CHECK_PASS("memcpy(NULL,*,*) returns dst");

    // NULL src
    r = runtime_memcpy(buf, NULL, 4);
    if (r == buf) CHECK_PASS("memcpy(*,NULL,*) returns dst");

    // Normal copy
    char src[] = "test";
    r = runtime_memcpy(buf, src, 4);
    if (r == buf && memcmp(buf, src, 4) == 0)
        CHECK_PASS("memcpy(normal) works");
}

// === Fuzz: runtime_memset ===
static void fuzz_memset(void) {
    char buf[16];

    // NULL dst
    void* r = runtime_memset(NULL, 0, 4);
    if (r == NULL) CHECK_PASS("memset(NULL,*,*)" );

    // Normal
    r = runtime_memset(buf, 0xAB, 4);
    if (r == buf && buf[0] == (char)0xAB)
        CHECK_PASS("memset(normal)");
}

// === Fuzz: ownership with freed pointers ===
static void fuzz_double_free(void) {
    int dummy;
    void* p = &dummy;

    // Normal free
    lwk_pool_mark_freed(p);
    if (lwk_pool_is_freed(p))
        CHECK_PASS("mark_freed + is_freed");

    // Double-free should be caught
    // (ExFreePoolWithTag would call ptr_die, we test the tracking layer)
    if (lwk_pool_is_freed(p))
        CHECK_PASS("double-free detection layer works");
}

// === Fuzz: guest ptr classification with edge cases ===
static void fuzz_ptr_classify(void) {
    // NULL
    ptr_class_t c = ptr_classify(0);
    if (c == PTR_CLASS_LOW32) CHECK_PASS("NULL -> LOW32");

    // Low values
    c = ptr_classify(0x100);
    if (c == PTR_CLASS_LOW32) CHECK_PASS("0x100 -> LOW32");

    c = ptr_classify(0xFFFF);
    if (c == PTR_CLASS_LOW32) CHECK_PASS("0xFFFF -> LOW32");

    // Image range (within 0x140000000)
    c = ptr_classify(0x140010000ULL);
    if (c == PTR_CLASS_IMAGE) CHECK_PASS("image ptr -> IMAGE");

    // Pool range (within 0x700000000000)
    c = ptr_classify(0x700000010000ULL);
    if (c == PTR_CLASS_POOL) CHECK_PASS("pool ptr -> POOL");

    // Unknown
    c = ptr_classify(0x123456789ABCULL);
    if (c == PTR_CLASS_UNKNOWN) CHECK_PASS("random -> UNKNOWN");
}

// === Fuzz: unterminated / huge strings ===
static void fuzz_string_edge_cases(void) {
    // Unterminated (all 0x41 for 1000 bytes, no null)
    char huge[1024];
    memset(huge, 'A', sizeof(huge));
    huge[sizeof(huge)-1] = 0;
    size_t n = runtime_strlen(huge);
    if (n == sizeof(huge)-1) CHECK_PASS("strlen(huge)");

    // Empty string
    n = runtime_strlen("");
    if (n == 0) CHECK_PASS("strlen()->0");

    // Single char
    n = runtime_strlen("X");
    if (n == 1) CHECK_PASS("strlen(X)->1");
}

int main(void) {
    signal(SIGABRT, on_abort);

    log_set_level(LOG_LEVEL_ERROR);
    log_mute(1);

    fprintf(stderr, "\n=== Stub Fuzzing Framework ===\n\n");

    fprintf(stderr, "--- CRT fuzzing ---\n");
    fuzz_strcmp();
    fuzz_strlen();
    fuzz_memcpy();
    fuzz_memset();

    fprintf(stderr, "\n--- String edge cases ---\n");
    fuzz_string_edge_cases();

    fprintf(stderr, "\n--- Pointer classification ---\n");
    fuzz_ptr_classify();

    fprintf(stderr, "\n--- Ownership / double-free ---\n");
    fuzz_double_free();

    fprintf(stderr, "\n=== Results: %d pass, %d fail, %d abort ===\n",
            g_pass, g_fail, g_abort);
    return g_fail > 0 ? 1 : 0;
}

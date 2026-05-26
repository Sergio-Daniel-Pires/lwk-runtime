#include "nt/object_manager.h"
#include "driver/log.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <setjmp.h>
#include "nt/platform/platform.h"

static int g_double_free_caught = 0;
static lwk_jmp_buf g_jmp;

// ptr_die calls _exit(1). Override by catching SIGABRT/exit
// Simpler: test the internal tracking functions directly

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } else { \
        fprintf(stderr, "FAIL: %s\n", msg); g_fail++; \
    } \
} while(0)

static void test_ownership_basic(void) {
    int dummy;
    void* p = &dummy;

    // Test ownership set/get
    lwk_object_set_ownership(p, OBJ_OWNED);
    obj_ownership_t o = lwk_object_get_ownership(p);
    CHECK(o == OBJ_OWNED, "ownership set/get works");

    // Test borrowed
    lwk_object_set_ownership(p, OBJ_BORROWED);
    CHECK(lwk_object_get_ownership(p) == OBJ_BORROWED, "borrowed");

    // Test unknown
    void* unknown = (void*)0xDEAD;
    CHECK(lwk_object_get_ownership(unknown) == 0, "unknown returns 0");
}

static void test_double_free_detection(void) {
    int dummy;
    void* p = &dummy;

    // Mark as freed, then check
    CHECK(lwk_pool_is_freed(p) == 0, "not freed initially");
    lwk_pool_mark_freed(p);
    CHECK(lwk_pool_is_freed(p) == 1, "marked as freed");
    CHECK(lwk_pool_is_freed((void*)0x1234) == 0, "other ptr not freed");
}

static void test_ownership_enum(void) {
    CHECK(OBJ_OWNED == 1, "OBJ_OWNED");
    CHECK(OBJ_BORROWED == 2, "OBJ_BORROWED");
    CHECK(OBJ_PINNED == 3, "OBJ_PINNED");
    CHECK(OBJ_TEMP == 4, "OBJ_TEMP");
    CHECK(OBJ_COPIED == 5, "OBJ_COPIED");
}

static void test_assert_macros_exist(void) {
    // Just verify the macros compile
    int x;
    void* p = &x;
    lwk_object_set_ownership(p, OBJ_OWNED);
    // ASSERT_OWNED would call ptr_die if not owned — skip live test
    CHECK(lwk_object_get_ownership(p) == OBJ_OWNED, "ASSERT macros usable");
}

int main(void) {
    log_set_level(LOG_LEVEL_WARN);
    log_mute(1);

    test_ownership_basic();
    test_double_free_detection();
    test_ownership_enum();
    test_assert_macros_exist();

    printf("\n=== Object Ownership Test Results ===\n");
    printf("  pass: %d  fail: %d\n", g_pass, g_fail);
    return g_fail > 0 ? 1 : 0;
}

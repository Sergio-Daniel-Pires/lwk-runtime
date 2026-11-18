#include "nt/list_entry.h"
#include "runtime/address_space.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Windows KLDR_DATA_TABLE_ENTRY prefix used by the module list: InLoadOrderLinks
 * is the first field (offset 0), DllBase at +0x30. */
#define KLDR_SIZE 0x100u
#define KLDR_DLL_BASE 0x30u

static int failures;

#define CHECK(condition, message)                                        \
    do {                                                                 \
        if (!(condition)) {                                              \
            fprintf(stderr, "FAIL: %s (line %d)\n", message, __LINE__);   \
            ++failures;                                                  \
        }                                                                \
    } while (0)

typedef struct {
    uint64_t guest;
    uint8_t* host;
} module_block;

static module_block make_module(uint64_t base, uint64_t image_base) {
    module_block block = {0};
    block.host = (uint8_t*)calloc(1, KLDR_SIZE);
    uint64_t guest = UINT64_C(0xFFFF900002000000) + base * 0x1000;
    if (!block.host ||
        lwk_address_space_register(guest, block.host, KLDR_SIZE,
                                   LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
                                   LWK_REGION_OBJECT, 0, NULL) != 0) {
        fprintf(stderr, "FAIL: module allocation\n");
        exit(2);
    }
    block.guest = guest;
    *(uint64_t*)(block.host + 0x00) = guest;
    *(uint64_t*)(block.host + 0x08) = guest;
    *(uint64_t*)(block.host + KLDR_DLL_BASE) = image_base;
    return block;
}

static uint64_t next_of(uint64_t link) {
    const uint64_t* host = (const uint64_t*)lwk_address_space_translate_read(
        link, sizeof(uint64_t));
    return host ? *host : 0;
}

static uint64_t blink_of(uint64_t link) {
    const uint64_t* host = (const uint64_t*)lwk_address_space_translate_read(
        link + 8, sizeof(uint64_t));
    return host ? *host : 0;
}

int main(void) {
    static uint8_t head_host[16];
    const uint64_t head = UINT64_C(0xFFFF900002000000);
    lwk_address_space_reset();
    CHECK(lwk_address_space_register(head, head_host, sizeof(head_host),
                                     LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
                                     LWK_REGION_OBJECT, 0, NULL) == 0,
          "head registered");

    module_block modules[3];
    const uint64_t image_bases[3] = {
        UINT64_C(0xFFFFF80010000000),   /* ntoskrnl.exe */
        UINT64_C(0xFFFFF80020000000),   /* vgk.sys */
        UINT64_C(0xFFFFF80030000000)    /* third module */
    };
    for (uint64_t i = 0; i < 3; ++i)
        modules[i] = make_module(i + 1, image_bases[i]);

    CHECK(lwk_list_init(head) == LWK_LIST_OK, "list init");
    size_t count = 99;
    CHECK(lwk_list_validate(head, 8, &count) == LWK_LIST_OK && count == 0,
          "empty list validates with zero entries");
    CHECK(next_of(head) == head && blink_of(head) == head,
          "empty list is self-referential");

    for (int i = 0; i < 3; ++i)
        CHECK(lwk_list_insert_tail(head, modules[i].guest) == LWK_LIST_OK,
              "insert tail");

    CHECK(lwk_list_validate(head, 8, &count) == LWK_LIST_OK && count == 3,
          "three entries are reachable and bidirectional");
    CHECK(next_of(head) == modules[0].guest, "head->first");
    CHECK(blink_of(head) == modules[2].guest, "head->last");
    CHECK(next_of(modules[0].guest) == modules[1].guest, "first->second");
    CHECK(blink_of(modules[1].guest) == modules[0].guest, "second->first");
    CHECK(blink_of(modules[2].guest) == modules[1].guest, "last->second");

    /* CONTAINING_RECORD / OBJECT->ENTRY round-trip. */
    uint64_t object = lwk_list_entry_to_object(modules[1].guest, 0);
    CHECK(object == modules[1].guest, "entry at offset 0 maps to the KLDR");
    CHECK(lwk_list_object_to_entry(object, 0) == modules[1].guest,
          "object->entry round-trip");

    /* Remove the middle module: both neighbours must be re-linked. */
    CHECK(lwk_list_remove(modules[1].guest) == LWK_LIST_OK, "remove middle");
    CHECK(lwk_list_validate(head, 8, &count) == LWK_LIST_OK && count == 2,
          "two entries after removal");
    CHECK(next_of(modules[0].guest) == modules[2].guest, "first->last");
    CHECK(blink_of(modules[2].guest) == modules[0].guest, "last->first");

    /* Insert at head restores the removed module in front. */
    CHECK(lwk_list_insert_head(head, modules[1].guest) == LWK_LIST_OK,
          "insert head");
    CHECK(lwk_list_validate(head, 8, &count) == LWK_LIST_OK && count == 3,
          "three entries after re-insert");
    CHECK(next_of(head) == modules[1].guest, "new head order");
    CHECK(blink_of(modules[1].guest) == head, "new head back-link");

    /* A corrupted Blink must be reported as structure inconsistency, not as a
     * translation failure and not as a successful walk. */
    *(uint64_t*)(modules[2].host + 0x08) = UINT64_C(0xDEADBEEF);
    CHECK(lwk_list_validate(head, 8, &count) == LWK_LIST_CORRUPT,
          "broken Blink is CORRUPT");
    *(uint64_t*)(modules[2].host + 0x08) = modules[1].guest;

    CHECK(lwk_list_validate(head, 1, &count) == LWK_LIST_TOO_LONG,
          "entry cap is enforced");
    CHECK(lwk_list_validate(UINT64_C(0x0000123400000000), 8, &count) ==
          LWK_LIST_UNMAPPED, "unmapped head is a translation failure");
    CHECK(lwk_list_insert_tail(head, head) == LWK_LIST_INVALID_ARGUMENT,
          "head cannot be inserted into itself");

    if (failures) {
        fprintf(stderr, "list-entry: %d failure(s)\n", failures);
        return 1;
    }
    printf("list-entry=ok modules=3 insert/remove/validate "
           "corrupt=detected statuses=ok/unmapped/corrupt/too_long\n");
    return 0;
}

#include "nt/page_table.h"
#include "nt/page_provider.h"
#include "runtime/address_space.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define PAGE_SIZE UINT64_C(0x1000)
#define CR3_VALUE UINT64_C(0x100000000)
#define SELF_MAP_INDEX 0x1EDu
#define SELF_MAP_BASE UINT64_C(0xFFFFF6FB7DBED000)
#define SELF_MAP_ENTRY UINT64_C(0xFFFFF6FB7DBEDF68)
#define ENTRY_FRAME_MASK UINT64_C(0x000FFFFFFFFFF000)

static uint8_t g_user_page[PAGE_SIZE] __attribute__((aligned(PAGE_SIZE)));
static uint8_t g_kernel_page[PAGE_SIZE] __attribute__((aligned(PAGE_SIZE)));
static uint8_t g_provider_page[PAGE_SIZE] __attribute__((aligned(PAGE_SIZE)));
static uint8_t g_readonly_page[PAGE_SIZE] __attribute__((aligned(PAGE_SIZE)));

static void reset_registries(void) {
    lwk_address_space_reset();
    lwk_page_provider_reset();
    lwk_page_table_reset();
}

static void setup_environment(void) {
    reset_registries();
    LWK_PHYSICAL_RUN run = {
        .base_pfn = UINT64_C(0x100000),
        .page_count = UINT64_C(0x100000),
        .node = 0,
        .flags = 0,
    };
    assert(lwk_page_table_configure_physical_memory(&run, 1) == 0);
    assert(lwk_page_table_set_self_map_index(SELF_MAP_INDEX) == 0);
    assert(lwk_page_table_pte_base() ==
           UINT64_C(0xFFFFF68000000000));
    assert(lwk_page_table_set_cr3(CR3_VALUE) == 0);
    assert(lwk_page_table_current_cr3() == CR3_VALUE);

    memset(g_user_page, 0x5A, sizeof(g_user_page));
    memset(g_kernel_page, 0xA5, sizeof(g_kernel_page));
    memset(g_provider_page, 0x3C, sizeof(g_provider_page));
    memset(g_readonly_page, 0x7E, sizeof(g_readonly_page));

    assert(lwk_address_space_register(
        UINT64_C(0x140001000), g_user_page, sizeof(g_user_page),
        LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE | LWK_REGION_PERM_EXEC,
        LWK_REGION_IMAGE_DATA, 1, NULL) == 0);
    assert(lwk_address_space_register(
        UINT64_C(0xFFFFF80000000000), g_kernel_page, sizeof(g_kernel_page),
        LWK_REGION_PERM_READ | LWK_REGION_PERM_EXEC,
        LWK_REGION_KERNEL_EXPORT, 2, NULL) == 0);
    assert(lwk_address_space_register(
        UINT64_C(0xFFFF900000020000), g_readonly_page,
        sizeof(g_readonly_page), LWK_REGION_PERM_READ,
        LWK_REGION_OBJECT, 3, NULL) == 0);

    LWK_PAGE_INFO provider_only = {
        .guest_page = UINT64_C(0xFFFF900000010000),
        .physical_page = UINT64_C(0xFFFF900000010000),
        .permissions = LWK_PAGE_PRESENT | LWK_PAGE_WRITE,
        .source = LWK_PAGE_MODELED,
        .host_page = g_provider_page,
    };
    assert(lwk_page_provider_register(&provider_only) == 0);
}

static void test_self_map_root(void) {
    uint64_t physical = 0;
    assert(lwk_page_table_translate_current(SELF_MAP_BASE, &physical) == 0);
    assert(physical == CR3_VALUE);

    uint64_t entry = 0;
    assert(lwk_page_table_virtual_read(
        CR3_VALUE, SELF_MAP_ENTRY, &entry, sizeof(entry)) == 0);
    assert((entry & UINT64_C(1)) != 0);
    assert((entry & UINT64_C(2)) != 0);
    assert((entry & ENTRY_FRAME_MASK) == CR3_VALUE);
    assert((entry & (UINT64_C(1) << 63)) != 0);
}

static void test_user_translation_and_pte_view(void) {
    uint64_t physical = 0;
    assert(lwk_page_table_translate_current(
        UINT64_C(0x140001234), &physical) == 0);
    assert((physical & (PAGE_SIZE - 1)) == UINT64_C(0x234));
    assert(physical >= UINT64_C(0x100000000) &&
           physical < UINT64_C(0x200000000));

    uint64_t physical_again = 0;
    assert(lwk_page_table_translate_current(
        UINT64_C(0x140001234), &physical_again) == 0);
    assert(physical_again == physical);

    uint64_t pte_address =
        lwk_page_table_pte_address(UINT64_C(0x140001000));
    uint64_t entry = 0;
    assert(lwk_page_table_virtual_read(
        CR3_VALUE, pte_address, &entry, sizeof(entry)) == 0);
    assert((entry & UINT64_C(1)) != 0);
    assert((entry & UINT64_C(2)) != 0);
    assert((entry & UINT64_C(4)) != 0);
    assert((entry & (UINT64_C(1) << 63)) == 0);
    assert((entry & ENTRY_FRAME_MASK) == (physical & ~(PAGE_SIZE - 1)));

    uint64_t virtual_back = 0;
    assert(lwk_page_table_virtual_for_physical(physical, &virtual_back) == 0);
    assert(virtual_back == UINT64_C(0x140001234));
}

static void test_kernel_and_page_provider_translation(void) {
    uint64_t kernel_physical = 0;
    assert(lwk_page_table_translate_current(
        UINT64_C(0xFFFFF80000000400), &kernel_physical) == 0);
    assert((kernel_physical & (PAGE_SIZE - 1)) == UINT64_C(0x400));

    uint64_t kernel_pte = 0;
    assert(lwk_page_table_virtual_read(
        CR3_VALUE,
        lwk_page_table_pte_address(UINT64_C(0xFFFFF80000000000)),
        &kernel_pte, sizeof(kernel_pte)) == 0);
    assert((kernel_pte & UINT64_C(1)) != 0);
    assert((kernel_pte & UINT64_C(2)) == 0);
    assert((kernel_pte & UINT64_C(4)) == 0);
    assert((kernel_pte & (UINT64_C(1) << 63)) == 0);

    uint64_t provider_physical = 0;
    assert(lwk_page_table_translate_current(
        UINT64_C(0xFFFF900000010080), &provider_physical) == 0);
    assert((provider_physical & (PAGE_SIZE - 1)) == UINT64_C(0x80));

    uint8_t bytes[4] = {1, 2, 3, 4};
    assert(lwk_page_table_virtual_write(
        CR3_VALUE, UINT64_C(0xFFFF900000010100), bytes, sizeof(bytes)) == 0);
    assert(memcmp(g_provider_page + 0x100, bytes, sizeof(bytes)) == 0);
}

static void test_virtual_read_write_and_permissions(void) {
    static const uint8_t pattern[4] = {0xDE, 0xAD, 0xBE, 0xEF};
    assert(lwk_page_table_virtual_write(
        CR3_VALUE, UINT64_C(0x140001800), pattern, sizeof(pattern)) == 0);
    assert(memcmp(g_user_page + 0x800, pattern, sizeof(pattern)) == 0);

    uint8_t read_back[4] = {0};
    assert(lwk_page_table_virtual_read(
        CR3_VALUE, UINT64_C(0x140001800), read_back, sizeof(read_back)) == 0);
    assert(memcmp(read_back, pattern, sizeof(pattern)) == 0);

    uint64_t readonly_physical = 0;
    assert(lwk_page_table_translate_current(
        UINT64_C(0xFFFF900000020000), &readonly_physical) == 0);
    uint64_t readonly_pte = 0;
    assert(lwk_page_table_virtual_read(
        CR3_VALUE,
        lwk_page_table_pte_address(UINT64_C(0xFFFF900000020000)),
        &readonly_pte, sizeof(readonly_pte)) == 0);
    assert((readonly_pte & UINT64_C(1)) != 0);
    assert((readonly_pte & UINT64_C(2)) == 0);
    assert((readonly_pte & (UINT64_C(1) << 63)) != 0);
    assert(lwk_page_table_virtual_write(
        CR3_VALUE, UINT64_C(0xFFFF900000020000), pattern,
        sizeof(pattern)) != 0);
}

static void test_page_table_writes_are_read_only_model(void) {
    uint64_t pte_address =
        lwk_page_table_pte_address(UINT64_C(0x140001000));
    uint64_t before = 0;
    uint64_t after = 0;
    uint64_t replacement = 0;
    assert(lwk_page_table_virtual_read(
        CR3_VALUE, pte_address, &before, sizeof(before)) == 0);
    assert(lwk_page_table_virtual_write(
        CR3_VALUE, pte_address, &replacement, sizeof(replacement)) == 0);
    assert(lwk_page_table_virtual_read(
        CR3_VALUE, pte_address, &after, sizeof(after)) == 0);
    assert(before == after);
}

static void test_pfn_database_entries(void) {
    const uint64_t pfn_db_base = UINT64_C(0xFFFFFA8000000000);
    uint64_t physical = 0;
    assert(lwk_page_table_translate_current(
        UINT64_C(0x140001234), &physical) == 0);
    uint64_t pfn = physical >> 12;
    const uint8_t* entry = (const uint8_t*)
        lwk_address_space_translate_read(pfn_db_base + pfn * 0x30, 0x30);
    assert(entry != NULL);
    uint64_t pte_address = 0, pte_frame = 0;
    memcpy(&pte_address, entry + 0x08, sizeof(pte_address));
    memcpy(&pte_frame, entry + 0x28, sizeof(pte_frame));
    assert(pte_address == lwk_page_table_pte_address(UINT64_C(0x140001000)));
    assert(pte_frame != 0);
    uint64_t pte_entry = 0;
    assert(lwk_page_table_virtual_read(
        CR3_VALUE, pte_address, &pte_entry, sizeof(pte_entry)) == 0);
    assert(((pte_entry & ENTRY_FRAME_MASK) >> 12) == pfn);

    uint64_t root_pfn = CR3_VALUE >> 12;
    const uint8_t* root_entry = (const uint8_t*)
        lwk_address_space_translate_read(pfn_db_base + root_pfn * 0x30, 0x30);
    assert(root_entry != NULL);
    memcpy(&pte_address, root_entry + 0x08, sizeof(pte_address));
    memcpy(&pte_frame, root_entry + 0x28, sizeof(pte_frame));
    assert(pte_address == SELF_MAP_ENTRY);
    assert(pte_frame == root_pfn);
}

static void test_unmapped_addresses(void) {
    uint64_t physical = 0;
    assert(lwk_page_table_translate_current(
        UINT64_C(0x200000000), &physical) != 0);
    assert(!lwk_page_table_is_mapped(
        CR3_VALUE, UINT64_C(0x200000000)));

    uint8_t byte = 0;
    assert(lwk_page_table_virtual_read(
        CR3_VALUE, UINT64_C(0x200000000), &byte, 1) != 0);
    assert(lwk_page_table_virtual_write(
        CR3_VALUE, UINT64_C(0x200000000), &byte, 1) != 0);

    assert(lwk_page_table_translate_current(
        UINT64_C(0x0000F6FB7DBED000), &physical) != 0);
}

static void test_cr3_change_keeps_self_map_contract(void) {
    uint64_t other_cr3 = UINT64_C(0x104000000);
    assert(lwk_page_table_set_cr3(other_cr3) == 0);
    assert(lwk_page_table_current_cr3() == other_cr3);

    uint64_t physical = 0;
    assert(lwk_page_table_translate_current(SELF_MAP_BASE, &physical) == 0);
    assert(physical == other_cr3);

    uint64_t entry = 0;
    assert(lwk_page_table_virtual_read(
        other_cr3, SELF_MAP_ENTRY, &entry, sizeof(entry)) == 0);
    assert((entry & ENTRY_FRAME_MASK) == other_cr3);

    assert(lwk_page_table_set_cr3(CR3_VALUE) == 0);
}

int main(void) {
    setup_environment();
    test_self_map_root();
    test_user_translation_and_pte_view();
    test_kernel_and_page_provider_translation();
    test_virtual_read_write_and_permissions();
    test_page_table_writes_are_read_only_model();
    test_pfn_database_entries();
    test_unmapped_addresses();
    test_cr3_change_keeps_self_map_contract();
    puts("test_page_table: PASS");
    return 0;
}

#include "driver/mdl.h"
#include "driver/log.h"
#include "nt/guest_ptr.h"
#include "nt/page_provider.h"
#include "runtime/address_space.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;

#define CHECK(condition, message)                                        \
    do {                                                                 \
        if (!(condition)) {                                              \
            fprintf(stderr, "FAIL: %s (line %d)\n", message, __LINE__);   \
            ++failures;                                                  \
        }                                                                \
    } while (0)

static void test_mdl_init_and_flags(void) {
    void* mdl = malloc(RUNTIME_MDL_SIZE);
    CHECK(mdl != NULL, "malloc MDL");
    if (!mdl) return;

    char buffer[64] = "test";
    ULONG byte_count = 42;
    mdl_runtime_init(mdl, buffer, byte_count);

    RUNTIME_MDL_VIEW* view = (RUNTIME_MDL_VIEW*)mdl;
    uintptr_t expected_start = (uintptr_t)buffer & ~(uintptr_t)0xFFF;
    ULONG expected_offset = (ULONG)((uintptr_t)buffer & 0xFFF);

    CHECK(view->MappedSystemVa == buffer, "MappedSystemVa is initial buffer");
    CHECK(view->StartVa == (void*)expected_start, "StartVa is page aligned");
    CHECK(view->ByteOffset == expected_offset, "ByteOffset is low page bits");
    CHECK(view->ByteCount == byte_count, "ByteCount preserved");
    CHECK(view->Size == (short)(0x30 + sizeof(uint64_t)), "Size includes one PFN");
    CHECK(view->MdlFlags == 0, "MdlFlags zero after init");
    CHECK(*(ULONG*)((uint8_t*)mdl + 0x30) == 1, "PFN count initialized");

    mdl_runtime_set_pages_locked(mdl);
    CHECK((view->MdlFlags & MDL_PAGES_LOCKED) != 0,
          "MDL_PAGES_LOCKED set");
    mdl_runtime_clear_pages_locked(mdl);
    CHECK((view->MdlFlags & MDL_PAGES_LOCKED) == 0,
          "MDL_PAGES_LOCKED cleared");

    void* mapped = NULL;
    CHECK(mdl_runtime_map_locked_pages(mdl, &mapped) && mapped == buffer,
          "map returns original buffer");
    CHECK((view->MdlFlags & MDL_MAPPED_TO_SYSTEM_VA) != 0,
          "MDL_MAPPED_TO_SYSTEM_VA set");
    mdl_runtime_unmap_locked_pages(mdl);
    CHECK(mdl_runtime_get_mapped_system_va(mdl) == NULL,
          "unmap clears MappedSystemVa");
    CHECK((view->MdlFlags & MDL_MAPPED_TO_SYSTEM_VA) == 0,
          "unmap clears MDL_MAPPED_TO_SYSTEM_VA");
    CHECK(mdl_runtime_map_locked_pages(mdl, &mapped) && mapped == buffer,
          "remap returns original buffer");

    free(mdl);
}

static void test_io_allocate_mdl(void) {
    void* mdl = IoAllocateMdl(NULL, 0x1000, 0, 0, NULL);
    CHECK(mdl != NULL, "IoAllocateMdl(NULL VA) returns MDL");
    if (!mdl) return;
    RUNTIME_MDL_VIEW* view = (RUNTIME_MDL_VIEW*)mdl;
    CHECK(view->ByteCount == 0x1000, "IoAllocateMdl ByteCount");
    CHECK(view->Size == (short)(0x30 + sizeof(uint64_t)), "IoAllocateMdl one page");
    CHECK(mdl_runtime_map_locked_pages(mdl, &(void*){0}) == 0,
          "map of zero-VA MDL fails");
    IoFreeMdl(mdl);

    char buffer[64];
    void* mapped = NULL;
    mdl = IoAllocateMdl(buffer, sizeof(buffer), 0, 0, NULL);
    CHECK(mdl != NULL, "IoAllocateMdl(buffer)");
    if (!mdl) return;
    mapped = MmMapLockedPagesSpecifyCache(mdl, 0, 0, NULL, 0, 0);
    CHECK(mapped == buffer, "IoAllocateMdl map returns buffer");
    MmUnmapLockedPages(mapped, mdl);
    CHECK(mdl_runtime_get_mapped_system_va(mdl) == NULL,
          "IoAllocateMdl unmap clears mapping");
    mapped = MmMapLockedPagesSpecifyCache(mdl, 0, 0, NULL, 0, 0);
    CHECK(mapped == buffer, "IoAllocateMdl remap returns buffer");
    IoFreeMdl(mdl);
}

static void test_allocated_pages_mdl(void) {
    lwk_address_space_reset();
    lwk_page_provider_reset();

    uint64_t raw = MmAllocatePagesForMdl(0, 0, 0, 0x3000);
    CHECK(raw != 0, "MmAllocatePagesForMdl returns non-NULL");
    if (!raw) return;
    void* mdl = (void*)(uintptr_t)raw;
    RUNTIME_MDL_VIEW* view = (RUNTIME_MDL_VIEW*)mdl;
    CHECK(view->ByteCount == 0x3000, "MmAllocatePagesForMdl ByteCount");
    CHECK(view->Size == (short)(0x30 + 3 * sizeof(uint64_t)),
          "MmAllocatePagesForMdl Size covers 3 pages");
    CHECK(view->StartVa != NULL &&
          (((uintptr_t)view->StartVa) & 0xFFF) == 0,
          "MmAllocatePagesForMdl StartVa page aligned");
    CHECK(view->ByteOffset == 0, "MmAllocatePagesForMdl ByteOffset zero");
    CHECK(view->MappedSystemVa == NULL,
          "pages MDL is unmapped before MmMapLockedPagesSpecifyCache");
    CHECK((view->MdlFlags & MDL_PAGES_LOCKED) != 0,
          "pages MDL has pages locked");
    CHECK(mdl_runtime_owns_pages(mdl), "pages MDL owns backing pages");

    uint64_t guest_va = (uint64_t)(uintptr_t)view->StartVa;
    const LwkGuestRegion* region = lwk_address_space_lookup_guest(guest_va);
    CHECK(region != NULL && region->size == 0x3000,
          "backing is a registered 0x3000 guest region");

    void* mapped = MmMapLockedPagesSpecifyCache(mdl, 0, 0, NULL, 0, 0);
    CHECK(mapped != NULL && mapped == view->StartVa,
          "map returns page-aligned backing guest VA");
    CHECK((view->MdlFlags & MDL_MAPPED_TO_SYSTEM_VA) != 0,
          "map sets MDL_MAPPED_TO_SYSTEM_VA");

    guest_ptr_result_t tr = runtime_guest_to_host(
        (uint64_t)(uintptr_t)mapped, 16, GUEST_ACCESS_WRITE);
    CHECK(tr.host_ptr != NULL && tr.available_bytes >= 16,
          "mapped VA translates for guest writes");
    if (tr.host_ptr) {
        memcpy(tr.host_ptr, "shared-pages", 12);
        guest_ptr_result_t rd = runtime_guest_to_host(
            (uint64_t)(uintptr_t)mapped, 12, GUEST_ACCESS_READ);
        CHECK(rd.host_ptr && memcmp(rd.host_ptr, "shared-pages", 12) == 0,
              "mapped guest memory is coherent");
    }

    MmUnmapLockedPages(mapped, mdl);
    CHECK(mdl_runtime_get_mapped_system_va(mdl) == NULL,
          "unmap clears mapped VA");
    mapped = MmMapLockedPagesSpecifyCache(mdl, 0, 0, NULL, 0, 0);
    CHECK(mapped == view->StartVa, "remap restores backing VA");

    MmFreePagesFromMdl(mdl);
    CHECK(!mdl_runtime_owns_pages(mdl), "free pages clears ownership");
    CHECK(lwk_address_space_lookup_guest(guest_va) == NULL,
          "free pages unregisters backing region");
    LWK_PAGE_INFO page;
    CHECK(lwk_page_provider_lookup(guest_va, &page) != 0,
          "free pages unregisters page-provider entries");
    CHECK(mdl_runtime_get_mapped_system_va(mdl) == NULL,
          "free pages clears mapped VA");
    IoFreeMdl(mdl);
}

static void test_large_mdl_pfn_bounds(void) {
    lwk_address_space_reset();
    lwk_page_provider_reset();

    const uint64_t size = 0x40000; /* 64 pages, larger than RUNTIME_MDL_SIZE */
    uint64_t raw = MmAllocatePagesForMdl(0, 0, 0, size);
    CHECK(raw != 0, "large MmAllocatePagesForMdl returns MDL");
    if (!raw) return;
    void* mdl = (void*)(uintptr_t)raw;
    RUNTIME_MDL_VIEW* view = (RUNTIME_MDL_VIEW*)mdl;
    size_t expected_size = 0x30 + 64 * sizeof(uint64_t);
    CHECK(view->Size == (short)expected_size,
          "large MDL Size covers 64 PFNs");
    CHECK(expected_size > RUNTIME_MDL_SIZE, "large MDL is dynamically sized");
    MmBuildMdlForNonPagedPool(mdl);
    uint64_t* pfns = (uint64_t*)((uint8_t*)mdl + 0x30);
    CHECK(pfns[0] != 0 && pfns[63] != 0, "large MDL PFNs filled in bounds");
    void* mapped = MmMapLockedPagesSpecifyCache(mdl, 0, 0, NULL, 0, 0);
    CHECK(mapped == view->StartVa, "large MDL maps backing");
    guest_ptr_result_t tr = runtime_guest_to_host(
        (uint64_t)(uintptr_t)mapped + size - 4, 4, GUEST_ACCESS_WRITE);
    CHECK(tr.host_ptr != NULL, "last page of large MDL translates");
    MmUnmapLockedPages(mapped, mdl);
    MmFreePagesFromMdl(mdl);
    IoFreeMdl(mdl);
}

int main(void) {
    log_set_level(LOG_LEVEL_WARN);
    test_mdl_init_and_flags();
    test_io_allocate_mdl();
    test_allocated_pages_mdl();
    test_large_mdl_pfn_bounds();
    if (failures) {
        fprintf(stderr, "runtime-mdl-helpers: %d failure(s)\n", failures);
        return 1;
    }
    printf("PASS\n");
    return 0;
}

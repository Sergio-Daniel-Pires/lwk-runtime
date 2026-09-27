#include "nt/page_provider.h"
#include <string.h>

#define LWK_MAX_PAGES 4096
static LWK_PAGE_INFO g_pages[LWK_MAX_PAGES];
static size_t g_page_count;

void lwk_page_provider_reset(void) {
    memset(g_pages, 0, sizeof(g_pages));
    g_page_count = 0;
}

int lwk_page_provider_register(const LWK_PAGE_INFO* page) {
    if (!page || !page->host_page || (page->guest_page % LWK_PAGE_SIZE) ||
        (page->physical_page % LWK_PAGE_SIZE) ||
        !(page->permissions & LWK_PAGE_PRESENT) || g_page_count >= LWK_MAX_PAGES)
        return -1;
    for (size_t i = 0; i < g_page_count; ++i)
        if (g_pages[i].guest_page == page->guest_page) return -1;
    g_pages[g_page_count++] = *page;
    return 0;
}

int lwk_page_provider_lookup(uint64_t guest_va, LWK_PAGE_INFO* out) {
    uint64_t page = guest_va & ~(uint64_t)(LWK_PAGE_SIZE - 1);
    for (size_t i = 0; i < g_page_count; ++i) {
        if (g_pages[i].guest_page == page) {
            if (out) *out = g_pages[i];
            return 0;
        }
    }
    return -1;
}

NTSTATUS lwk_page_provider_read(uint64_t guest_va, void* out, size_t length) {
    if (!out || !length) return STATUS_INVALID_PARAMETER;
    while (length) {
        LWK_PAGE_INFO page;
        size_t offset = (size_t)(guest_va & (LWK_PAGE_SIZE - 1));
        size_t chunk = LWK_PAGE_SIZE - offset;
        if (lwk_page_provider_lookup(guest_va, &page) != 0 ||
            !(page.permissions & LWK_PAGE_PRESENT)) return STATUS_ACCESS_VIOLATION;
        if (chunk > length) chunk = length;
        memcpy(out, (uint8_t*)page.host_page + offset, chunk);
        guest_va += chunk; out = (uint8_t*)out + chunk; length -= chunk;
    }
    return STATUS_SUCCESS;
}

NTSTATUS lwk_page_provider_write(uint64_t guest_va, const void* in, size_t length) {
    if (!in || !length) return STATUS_INVALID_PARAMETER;
    while (length) {
        LWK_PAGE_INFO page;
        size_t offset = (size_t)(guest_va & (LWK_PAGE_SIZE - 1));
        size_t chunk = LWK_PAGE_SIZE - offset;
        if (lwk_page_provider_lookup(guest_va, &page) != 0 ||
            !(page.permissions & LWK_PAGE_WRITE)) return STATUS_ACCESS_VIOLATION;
        if (chunk > length) chunk = length;
        memcpy((uint8_t*)page.host_page + offset, in, chunk);
        guest_va += chunk; in = (const uint8_t*)in + chunk; length -= chunk;
    }
    return STATUS_SUCCESS;
}

__attribute__((constructor)) static void lwk_page_provider_ctor(void) {
    lwk_page_provider_reset();
}

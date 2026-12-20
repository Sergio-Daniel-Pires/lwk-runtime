#include "nt/page_provider.h"
#include <string.h>

/* The cached ntoskrnl image alone can exceed 4,096 pages. Image-backed module
 * runtime pages must coexist with kernel objects and the target image. */
#define LWK_MAX_PAGES 131072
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

int lwk_page_provider_replace(const LWK_PAGE_INFO* page) {
    if (!page || !page->host_page || (page->guest_page % LWK_PAGE_SIZE) ||
        (page->physical_page % LWK_PAGE_SIZE) ||
        !(page->permissions & LWK_PAGE_PRESENT))
        return -1;
    for (size_t i = 0; i < g_page_count; ++i) {
        if (g_pages[i].guest_page == page->guest_page) {
            g_pages[i] = *page;
            return 0;
        }
    }
    return -1;
}

int lwk_page_provider_promote(uint64_t guest_page, uint32_t permissions,
                              LWK_PAGE_SOURCE source) {
    LWK_PAGE_INFO page;
    if ((guest_page % LWK_PAGE_SIZE) ||
        (source != LWK_PAGE_MODULE_RUNTIME) ||
        lwk_page_provider_lookup(guest_page, &page) != 0 ||
        page.source != LWK_PAGE_IMAGE)
        return -1;
    page.permissions |= LWK_PAGE_PRESENT | permissions;
    page.source = source;
    return lwk_page_provider_replace(&page);
}

void lwk_page_provider_unregister_range(uint64_t guest_base, size_t size) {
    uint64_t end = guest_base + size;
    if (end < guest_base) return;
    size_t old_count = g_page_count;
    size_t write = 0;
    for (size_t i = 0; i < old_count; ++i) {
        uint64_t page_end = g_pages[i].guest_page + LWK_PAGE_SIZE;
        if (g_pages[i].guest_page >= guest_base && page_end <= end) continue;
        g_pages[write++] = g_pages[i];
    }
    memset(&g_pages[write], 0, (old_count - write) * sizeof(g_pages[0]));
    g_page_count = write;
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

size_t lwk_page_provider_count(void) {
    return g_page_count;
}

const LWK_PAGE_INFO* lwk_page_provider_at(size_t index) {
    return index < g_page_count ? &g_pages[index] : NULL;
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

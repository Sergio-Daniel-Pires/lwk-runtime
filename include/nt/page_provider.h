#ifndef LWK_PAGE_PROVIDER_H
#define LWK_PAGE_PROVIDER_H

#include "nt/ntdef.h"
#include <stddef.h>
#include <stdint.h>

#define LWK_PAGE_SIZE 0x1000
#define LWK_PAGE_PRESENT 1u
#define LWK_PAGE_WRITE 2u
#define LWK_PAGE_USER 4u
#define LWK_PAGE_EXEC 8u

typedef enum _LWK_PAGE_SOURCE {
    LWK_PAGE_SNAPSHOT,
    LWK_PAGE_MODELED,
    LWK_PAGE_IMAGE,
    LWK_PAGE_MODULE_RUNTIME,
    LWK_PAGE_UNMAPPED
} LWK_PAGE_SOURCE;

typedef struct _LWK_PAGE_INFO {
    uint64_t guest_page;
    uint64_t physical_page;
    uint32_t permissions;
    LWK_PAGE_SOURCE source;
    void* host_page;
} LWK_PAGE_INFO;

void lwk_page_provider_reset(void);
int lwk_page_provider_register(const LWK_PAGE_INFO* page);
/* Replaces an existing page mapping at the same guest page. */
int lwk_page_provider_replace(const LWK_PAGE_INFO* page);
/* Promotes an IMAGE page to mutable module-owned runtime state. */
int lwk_page_provider_promote(uint64_t guest_page, uint32_t permissions,
                              LWK_PAGE_SOURCE source);
void lwk_page_provider_unregister_range(uint64_t guest_base, size_t size);
int lwk_page_provider_lookup(uint64_t guest_va, LWK_PAGE_INFO* out);
size_t lwk_page_provider_count(void);
const LWK_PAGE_INFO* lwk_page_provider_at(size_t index);
NTSTATUS lwk_page_provider_read(uint64_t guest_va, void* out, size_t length);
NTSTATUS lwk_page_provider_write(uint64_t guest_va, const void* in, size_t length);

#endif

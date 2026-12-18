#include "driver/mdl.h"
#include "driver/driver_entry_env.h"
#include "nt/page_provider.h"
#include "nt/page_table.h"

#include <stdlib.h>
#include <string.h>

#define MDL_OWNER_MAX 64u
#define MDL_VIEW_HEADER_SIZE 0x30u

typedef struct {
    int active;
    int pages_live;
    void* mdl;
    LWK_GUEST_OBJECT backing;
} MDL_OWNER;

static MDL_OWNER g_mdl_owners[MDL_OWNER_MAX];

static size_t mdl_page_count(ULONG byte_offset, ULONG byte_count) {
    uint64_t span = (uint64_t)byte_offset + byte_count;
    return span ? (size_t)((span + 0xFFFu) / 0x1000u) : 0;
}

static size_t mdl_allocation_size(ULONG byte_offset, ULONG byte_count) {
    size_t pages = mdl_page_count(byte_offset, byte_count);
    size_t size = MDL_VIEW_HEADER_SIZE + pages * sizeof(uint64_t);
    return size < RUNTIME_MDL_SIZE ? RUNTIME_MDL_SIZE : size;
}

static void mdl_init_common(void* Mdl, size_t capacity, void* Buffer,
                            ULONG ByteCount) {
    if (!Mdl || capacity < MDL_VIEW_HEADER_SIZE) return;

    memset(Mdl, 0, capacity);

    RUNTIME_MDL_VIEW* mdl = (RUNTIME_MDL_VIEW*)Mdl;
    uintptr_t address = (uintptr_t)Buffer;
    ULONG byte_offset = (ULONG)(address & 0xFFFu);
    size_t page_count = mdl_page_count(byte_offset, ByteCount);

    mdl->Size = (short)(MDL_VIEW_HEADER_SIZE + page_count * sizeof(uint64_t));
    mdl->MdlFlags = 0;
    mdl->MappedSystemVa = Buffer;
    mdl->StartVa = (void*)(address & ~((uintptr_t)0xFFFu));
    mdl->ByteCount = ByteCount;
    mdl->ByteOffset = byte_offset;
    if (MDL_VIEW_HEADER_SIZE + page_count * sizeof(uint64_t) <= capacity) {
        *(ULONG*)((unsigned char*)Mdl + MDL_VIEW_HEADER_SIZE) =
            (ULONG)page_count;
    }
}

void mdl_runtime_init(void* Mdl, void* Buffer, ULONG ByteCount) {
    mdl_init_common(Mdl, RUNTIME_MDL_SIZE, Buffer, ByteCount);
}

void* mdl_runtime_alloc(void* Buffer, ULONG ByteCount) {
    uintptr_t address = (uintptr_t)Buffer;
    ULONG byte_offset = (ULONG)(address & 0xFFFu);
    size_t capacity = mdl_allocation_size(byte_offset, ByteCount);
    void* Mdl = calloc(1, capacity);
    if (!Mdl) return NULL;
    mdl_init_common(Mdl, capacity, Buffer, ByteCount);
    return Mdl;
}

static MDL_OWNER* mdl_owner_find(void* Mdl, int active_only) {
    for (size_t i = 0; i < MDL_OWNER_MAX; ++i) {
        if (g_mdl_owners[i].mdl != Mdl) continue;
        if (active_only && !g_mdl_owners[i].active) continue;
        return &g_mdl_owners[i];
    }
    return NULL;
}

static void mdl_owner_release_pages(MDL_OWNER* owner) {
    if (!owner || !owner->pages_live) return;
    lwk_page_provider_unregister_range(owner->backing.guest_va,
                                       owner->backing.size);
    lwk_driver_entry_free_object(&owner->backing);
    owner->pages_live = 0;
}

void* mdl_runtime_alloc_pages(uint64_t TotalBytes) {
    if (!TotalBytes || TotalBytes > (uint64_t)UINT32_MAX) return NULL;
    if (TotalBytes > (uint64_t)SIZE_MAX - (LWK_PAGE_SIZE - 1)) return NULL;

    LWK_GUEST_OBJECT backing;
    memset(&backing, 0, sizeof(backing));
    if (lwk_guest_kernel_alloc_paged((size_t)TotalBytes, LWK_PAGE_SIZE,
                                     "MdlPages", &backing) != 0)
        return NULL;

    ULONG byte_count = (ULONG)TotalBytes;
    size_t capacity = mdl_allocation_size(0, byte_count);
    void* Mdl = calloc(1, capacity);
    if (!Mdl) {
        lwk_page_provider_unregister_range(backing.guest_va, backing.size);
        lwk_driver_entry_free_object(&backing);
        return NULL;
    }
    mdl_init_common(Mdl, capacity, (void*)(uintptr_t)backing.guest_va,
                    byte_count);
    /* MmAllocatePagesForMdl describes physical pages; they are not mapped
     * into the system VA until MmMapLockedPagesSpecifyCache is called. */
    ((RUNTIME_MDL_VIEW*)Mdl)->MappedSystemVa = NULL;
    mdl_runtime_set_pages_locked(Mdl);
    mdl_runtime_build_pfns(Mdl);

    MDL_OWNER* owner = mdl_owner_find(Mdl, 0);
    if (!owner) {
        for (size_t i = 0; i < MDL_OWNER_MAX; ++i) {
            if (!g_mdl_owners[i].active) { owner = &g_mdl_owners[i]; break; }
        }
    }
    if (!owner) {
        lwk_page_provider_unregister_range(backing.guest_va, backing.size);
        lwk_driver_entry_free_object(&backing);
        free(Mdl);
        return NULL;
    }
    memset(owner, 0, sizeof(*owner));
    owner->active = 1;
    owner->pages_live = 1;
    owner->mdl = Mdl;
    owner->backing = backing;
    return Mdl;
}

void mdl_runtime_build_pfns(void* Mdl) {
    if (!Mdl) return;
    RUNTIME_MDL_VIEW* mdl = (RUNTIME_MDL_VIEW*)Mdl;
    uint64_t start = (uint64_t)(uintptr_t)mdl->StartVa;
    uint64_t span = (uint64_t)mdl->ByteOffset + mdl->ByteCount;
    if (!span) return;
    size_t pages = (size_t)((span + 0xFFFu) >> 12);
    size_t max_pages = mdl_page_count(mdl->ByteOffset, mdl->ByteCount);
    if (mdl->Size > (short)MDL_VIEW_HEADER_SIZE) {
        size_t declared = (size_t)((uint16_t)mdl->Size -
                                   MDL_VIEW_HEADER_SIZE) / sizeof(uint64_t);
        if (declared < max_pages) max_pages = declared;
    }
    if (pages > max_pages) pages = max_pages;
    uint64_t* pfns = (uint64_t*)((uint8_t*)Mdl + MDL_VIEW_HEADER_SIZE);
    for (size_t i = 0; i < pages; ++i) {
        uint64_t pa = 0;
        (void)lwk_page_table_translate_current(start + (uint64_t)i * 0x1000u,
                                               &pa);
        pfns[i] = pa ? (pa >> 12) : ((start >> 12) + i);
    }
}

void mdl_runtime_free_pages(void* Mdl) {
    if (!Mdl) return;
    MDL_OWNER* owner = mdl_owner_find(Mdl, 1);
    if (!owner) return;
    mdl_owner_release_pages(owner);
    RUNTIME_MDL_VIEW* mdl = (RUNTIME_MDL_VIEW*)Mdl;
    mdl->MappedSystemVa = NULL;
    mdl->MdlFlags &= (short)~(MDL_MAPPED_TO_SYSTEM_VA | MDL_PAGES_LOCKED);
}

void mdl_runtime_free(void* Mdl) {
    if (!Mdl) return;
    MDL_OWNER* owner = mdl_owner_find(Mdl, 1);
    if (owner) {
        if (owner->pages_live) mdl_owner_release_pages(owner);
        owner->active = 0;
        owner->mdl = NULL;
        memset(&owner->backing, 0, sizeof(owner->backing));
    }
    free(Mdl);
}

int mdl_runtime_owns_pages(void* Mdl) {
    MDL_OWNER* owner = mdl_owner_find(Mdl, 1);
    return owner && owner->pages_live;
}

int mdl_runtime_map_locked_pages(void* Mdl, void** out_va) {
    if (!Mdl || !out_va) return 0;
    RUNTIME_MDL_VIEW* mdl = (RUNTIME_MDL_VIEW*)Mdl;
    void* mapped = mdl->MappedSystemVa;
    if (!mapped) {
        uintptr_t start = (uintptr_t)mdl->StartVa;
        if (!start) return 0;
        mapped = (void*)(start + (uintptr_t)mdl->ByteOffset);
        mdl->MappedSystemVa = mapped;
    }
    mdl->MdlFlags |= MDL_MAPPED_TO_SYSTEM_VA;
    *out_va = mapped;
    return 1;
}

void mdl_runtime_unmap_locked_pages(void* Mdl) {
    if (!Mdl) return;
    RUNTIME_MDL_VIEW* mdl = (RUNTIME_MDL_VIEW*)Mdl;
    mdl->MappedSystemVa = NULL;
    mdl->MdlFlags &= (short)~MDL_MAPPED_TO_SYSTEM_VA;
}

void* mdl_runtime_get_mapped_system_va(void* Mdl) {
    if (!Mdl) return NULL;
    return ((RUNTIME_MDL_VIEW*)Mdl)->MappedSystemVa;
}

ULONG mdl_runtime_get_byte_count(void* Mdl) {
    if (!Mdl) return 0;
    return ((RUNTIME_MDL_VIEW*)Mdl)->ByteCount;
}

void mdl_runtime_set_pages_locked(void* Mdl) {
    if (!Mdl) return;
    ((RUNTIME_MDL_VIEW*)Mdl)->MdlFlags |= MDL_PAGES_LOCKED;
}

void mdl_runtime_clear_pages_locked(void* Mdl) {
    if (!Mdl) return;
    ((RUNTIME_MDL_VIEW*)Mdl)->MdlFlags &= (short)~MDL_PAGES_LOCKED;
}

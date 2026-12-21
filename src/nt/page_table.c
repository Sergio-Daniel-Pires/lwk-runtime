#include "nt/page_table.h"
#include "nt/page_provider.h"
#include "runtime/address_space.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LWK_PT_ENTRY_PRESENT UINT64_C(0x1)
#define LWK_PT_ENTRY_WRITABLE UINT64_C(0x2)
#define LWK_PT_ENTRY_USER UINT64_C(0x4)
#define LWK_PT_ENTRY_ACCESSED UINT64_C(0x20)
#define LWK_PT_ENTRY_DIRTY UINT64_C(0x40)
#define LWK_PT_ENTRY_SOFTWARE_WRITE UINT64_C(0x800)
#define LWK_PT_ENTRY_NX (UINT64_C(1) << 63)
#define LWK_PT_FRAME_MASK UINT64_C(0x000FFFFFFFFFF000)
#define LWK_PT_TABLE_FLAGS \
    (LWK_PT_ENTRY_PRESENT | LWK_PT_ENTRY_WRITABLE | \
     LWK_PT_ENTRY_ACCESSED | LWK_PT_ENTRY_DIRTY)

typedef struct {
    uint64_t directory;
    uint64_t address;
    uint8_t level;
} lwk_pt_key_t;

typedef struct {
    lwk_pt_key_t key;
    uint64_t frame;
} lwk_pt_mapping_t;

static const LWK_PHYSICAL_RUN g_default_run = {
    .base_pfn = UINT64_C(0x100000),
    .page_count = UINT64_C(0x100000),
    .node = 0,
    .flags = 0,
};
static LWK_PHYSICAL_RUN g_runs[LWK_PHYS_MAX_RUNS];
static uint32_t g_run_count;
static uint64_t g_total_pages;
static uint32_t g_self_map_index = LWK_PAGE_TABLE_SELF_MAP_DEFAULT_INDEX;
static uint64_t g_pte_base = LWK_PAGE_TABLE_PTE_BASE_DEFAULT;
static uint64_t g_current_cr3;
static lwk_pt_mapping_t* g_mappings;
static size_t g_mapping_count;
static size_t g_mapping_capacity;
static int g_table_write_logged;
static const char* g_last_error = "";

/* Synthetic nt!_MMPFN database (base exported as MmPfnDatabase).  Each mapped
 * physical frame gets an entry with its PTE virtual address (+0x08) and
 * parent page-table frame (+0x28), matching the modeled 4-level page tables. */
#define LWK_PFN_DB_BASE UINT64_C(0xFFFFFA8000000000)
#define LWK_PFN_ENTRY_SIZE UINT64_C(0x30)
#define LWK_PFN_PTE_ADDRESS_OFFSET UINT64_C(0x08)
#define LWK_PFN_PTE_FRAME_OFFSET UINT64_C(0x28)
static uint8_t* g_pfn_db;
static size_t g_pfn_db_size;
static int g_pfn_db_registered;

static uint64_t canonical_address(uint64_t address) {
    if (address & (UINT64_C(1) << 47))
        return address | UINT64_C(0xFFFF000000000000);
    return address & UINT64_C(0x0000FFFFFFFFFFFF);
}

static uint64_t splitmix64(uint64_t value) {
    value += UINT64_C(0x9E3779B97F4A7C15);
    value = (value ^ (value >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    value = (value ^ (value >> 27)) * UINT64_C(0x94D049BB133111EB);
    return value ^ (value >> 31);
}

static uint64_t entry_span(uint8_t level) {
    return UINT64_C(1) << (12u + 9u * (level - 1u));
}

static uint32_t index_at(uint64_t address, uint8_t level) {
    return (uint32_t)((address >> (12u + 9u * (level - 1u))) & UINT64_C(0x1FF));
}

static uint64_t mapping_virtual_base_for_frame(uint64_t frame);
static lwk_pt_mapping_t* find_by_key(const lwk_pt_key_t* key);
static lwk_pt_mapping_t* find_by_frame(uint64_t frame);

static lwk_pt_mapping_t* find_parent_mapping(const lwk_pt_key_t* key) {
    if (key->level == 4) return find_by_key(key);
    if (key->level == 3) {
        lwk_pt_key_t root = {
            g_current_cr3 ? g_current_cr3 : key->directory, 0, 4
        };
        lwk_pt_mapping_t* parent = find_by_key(&root);
        if (parent) return parent;
        for (size_t i = 0; i < g_mapping_count; ++i)
            if (g_mappings[i].key.level == 4 &&
                g_mappings[i].key.address == 0)
                return &g_mappings[i];
        return NULL;
    }
    uint8_t align_level = (uint8_t)(key->level + 2);
    uint64_t align = entry_span(align_level);
    lwk_pt_key_t parent_key = *key;
    parent_key.level = (uint8_t)(key->level + 1);
    parent_key.address = key->address & ~(align - 1);
    return find_by_key(&parent_key);
}

static void pfn_db_record_mapping(size_t index, const lwk_pt_key_t* key,
                                  uint64_t frame) {
    if (!g_pfn_db || !g_pfn_db_size || !frame) return;
    if (frame > UINT64_MAX / LWK_PFN_ENTRY_SIZE) return;
    uint64_t offset = frame * LWK_PFN_ENTRY_SIZE;
    if (offset > g_pfn_db_size ||
        g_pfn_db_size - (size_t)offset < LWK_PFN_ENTRY_SIZE)
        return;
    lwk_pt_mapping_t* parent = find_parent_mapping(key);
    if (!parent) return;
    uint64_t parent_frame = parent->frame;
    uint64_t parent_base = mapping_virtual_base_for_frame(parent_frame);
    if (!parent_base) return;
    uint32_t pte_index = (key->level == 4)
        ? g_self_map_index
        : index_at(key->address, (uint8_t)(key->level + 1u));
    uint64_t pte_address = parent_base + (uint64_t)pte_index * 8u;
    uint8_t* entry = g_pfn_db + (size_t)offset;
    memcpy(entry + LWK_PFN_PTE_ADDRESS_OFFSET, &pte_address,
           sizeof(pte_address));
    memcpy(entry + LWK_PFN_PTE_FRAME_OFFSET, &parent_frame,
           sizeof(parent_frame));
    (void)index;
}

static void pfn_db_teardown(void) {
    if (g_pfn_db_registered) {
        (void)lwk_address_space_unregister(LWK_PFN_DB_BASE);
        g_pfn_db_registered = 0;
    }
    free(g_pfn_db);
    g_pfn_db = NULL;
    g_pfn_db_size = 0;
}

static int pfn_db_setup(void) {
    uint64_t max_pfn = 0;
    for (uint32_t i = 0; i < g_run_count; ++i) {
        uint64_t end = g_runs[i].base_pfn + g_runs[i].page_count;
        if (end > max_pfn) max_pfn = end;
    }
    if (!max_pfn || max_pfn > UINT64_MAX / LWK_PFN_ENTRY_SIZE) {
        g_last_error = "invalid PFN database span";
        return -1;
    }
    uint64_t bytes = max_pfn * LWK_PFN_ENTRY_SIZE;
    if (bytes > SIZE_MAX) {
        g_last_error = "PFN database span too large";
        return -1;
    }
    uint64_t rounded = (bytes + 0xFFFu) & ~UINT64_C(0xFFF);
    if (rounded > SIZE_MAX) {
        g_last_error = "PFN database span too large";
        return -1;
    }
    g_pfn_db = (uint8_t*)calloc(1, (size_t)rounded);
    if (!g_pfn_db) {
        g_last_error = "PFN database allocation failed";
        return -1;
    }
    g_pfn_db_size = (size_t)rounded;
    if (lwk_address_space_register(
            LWK_PFN_DB_BASE, g_pfn_db, g_pfn_db_size,
            LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
            LWK_REGION_OBJECT, 0, NULL) != 0) {
        free(g_pfn_db);
        g_pfn_db = NULL;
        g_pfn_db_size = 0;
        g_last_error = "PFN database address-space registration failed";
        return -1;
    }
    g_pfn_db_registered = 1;
    (void)lwk_address_space_record_producer(
        LWK_PFN_DB_BASE, g_pfn_db, g_pfn_db_size, LWK_REGION_OBJECT,
        "nt!MmPfnDatabase");
    return 0;
}

static uint64_t mapping_virtual_base_for_frame(uint64_t frame) {
    lwk_pt_mapping_t* owner = find_by_frame(frame);
    if (!owner) return 0;
    uint64_t mapped = owner->key.address;
    for (uint8_t level = 0; level < owner->key.level; ++level)
        mapped = lwk_page_table_pte_address(mapped);
    return mapped;
}

static int key_equal(const lwk_pt_key_t* a, const lwk_pt_key_t* b) {
    return a->directory == b->directory && a->address == b->address &&
           a->level == b->level;
}

static int frame_is_ram(uint64_t frame) {
    for (uint32_t i = 0; i < g_run_count; ++i) {
        if (frame >= g_runs[i].base_pfn &&
            frame - g_runs[i].base_pfn < g_runs[i].page_count)
            return 1;
    }
    return 0;
}

static uint64_t physical_page_at(uint64_t index) {
    for (uint32_t i = 0; i < g_run_count; ++i) {
        if (index < g_runs[i].page_count)
            return g_runs[i].base_pfn + index;
        index -= g_runs[i].page_count;
    }
    return 0;
}

static lwk_pt_mapping_t* find_by_key(const lwk_pt_key_t* key) {
    for (size_t i = 0; i < g_mapping_count; ++i) {
        if (key_equal(&g_mappings[i].key, key))
            return &g_mappings[i];
    }
    return NULL;
}

static lwk_pt_mapping_t* find_by_frame(uint64_t frame) {
    for (size_t i = 0; i < g_mapping_count; ++i) {
        if (g_mappings[i].frame == frame)
            return &g_mappings[i];
    }
    return NULL;
}

static lwk_pt_mapping_t* add_mapping(const lwk_pt_key_t* key, uint64_t frame) {
    if (g_mapping_count == g_mapping_capacity) {
        size_t next_capacity = g_mapping_capacity ? g_mapping_capacity * 2 : 256;
        lwk_pt_mapping_t* grown = (lwk_pt_mapping_t*)realloc(
            g_mappings, next_capacity * sizeof(*grown));
        if (!grown) {
            g_last_error = "mapping allocation failed";
            return NULL;
        }
        g_mappings = grown;
        g_mapping_capacity = next_capacity;
    }
    lwk_pt_mapping_t* slot = &g_mappings[g_mapping_count++];
    slot->key = *key;
    slot->frame = frame;
    pfn_db_record_mapping(g_mapping_count - 1, key, frame);
    return slot;
}

static uint64_t frame_for_key(const lwk_pt_key_t* key) {
    lwk_pt_mapping_t* existing = find_by_key(key);
    if (existing) return existing->frame;
    if (!g_run_count || !g_total_pages) {
        g_last_error = "no physical-memory runs configured";
        return 0;
    }

    if (key->level == 4) {
        uint64_t root_frame = key->directory >> 12;
        if (!root_frame || !frame_is_ram(root_frame)) {
            g_last_error = "page-directory frame is outside physical runs";
            return 0;
        }
        if (find_by_frame(root_frame)) {
            g_last_error = "page-directory frame is already owned";
            return 0;
        }
        if (!add_mapping(key, root_frame)) return 0;
        return root_frame;
    }

    uint64_t hash = splitmix64(key->directory ^
                               (key->address * UINT64_C(0x9E3779B97F4A7C15)) ^
                               ((uint64_t)key->level << 56));
    uint64_t origin = hash % g_total_pages;
    for (uint64_t step = 0; step < g_total_pages; ++step) {
        uint64_t frame = physical_page_at((origin + step) % g_total_pages);
        if (!frame || find_by_frame(frame))
            continue;
        if (!add_mapping(key, frame)) return 0;
        return frame;
    }
    g_last_error = "physical-memory frames exhausted";
    return 0;
}

static int ensure_root(uint64_t directory) {
    lwk_pt_key_t root = {directory, 0, 4};
    if (find_by_key(&root)) return 0;
    return frame_for_key(&root) ? 0 : -1;
}

static int range_has_mapping(uint64_t start, uint64_t span) {
    if (!span) return 0;
    uint64_t end;
    if (span - 1 > UINT64_MAX - start) end = UINT64_MAX;
    else end = start + span;

    size_t region_count = lwk_address_space_region_count();
    for (size_t i = 0; i < region_count; ++i) {
        const LwkGuestRegion* region = lwk_address_space_region_at(i);
        if (!region || !region->size) continue;
        uint64_t base = region->guest_base;
        uint64_t region_end;
        if ((uint64_t)region->size > UINT64_MAX - base)
            region_end = UINT64_MAX;
        else
            region_end = base + (uint64_t)region->size;
        if (base < end && region_end > start)
            return 1;
    }

    size_t page_count = lwk_page_provider_count();
    for (size_t i = 0; i < page_count; ++i) {
        const LWK_PAGE_INFO* info = lwk_page_provider_at(i);
        if (info && info->guest_page >= start && info->guest_page < end)
            return 1;
    }
    return 0;
}

static int lookup_page_backing(uint64_t page, uint32_t* permissions_out,
                               void** host_out) {
    const LwkGuestRegion* region = lwk_address_space_lookup_guest(page);
    if (region && (page >= region->guest_base)) {
        uint64_t offset = page - region->guest_base;
        if (offset <= region->size &&
            LWK_PAGE_TABLE_PAGE_SIZE <= (uint64_t)region->size - offset) {
            if (permissions_out) *permissions_out = region->permissions;
            if (host_out)
                *host_out = (uint8_t*)region->host_base + offset;
            return 0;
        }
    }

    LWK_PAGE_INFO info;
    if (lwk_page_provider_lookup(page, &info) == 0 &&
        (info.permissions & LWK_PAGE_PRESENT) && info.host_page) {
        uint32_t permissions = LWK_REGION_PERM_READ;
        if (info.permissions & LWK_PAGE_WRITE)
            permissions |= LWK_REGION_PERM_WRITE;
        if (info.permissions & LWK_PAGE_EXEC)
            permissions |= LWK_REGION_PERM_EXEC;
        if (permissions_out) *permissions_out = permissions;
        if (host_out) *host_out = info.host_page;
        return 0;
    }
    return -1;
}

static uint64_t page_entry(uint64_t directory, uint64_t page) {
    (void)directory;
    uint32_t permissions = 0;
    void* host = NULL;
    if (lookup_page_backing(page, &permissions, &host) != 0 || !host)
        return 0;
    if (!(permissions & (LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE |
                         LWK_REGION_PERM_EXEC)))
        return 0;

    int kernel_half = page >= LWK_PAGE_TABLE_SYSTEM_RANGE_START;
    lwk_pt_key_t key = {kernel_half ? 0 : directory, page, 0};
    uint64_t frame = frame_for_key(&key);
    if (!frame) return 0;

    uint64_t entry = (frame << 12) | LWK_PT_ENTRY_PRESENT |
                     LWK_PT_ENTRY_ACCESSED;
    if (!kernel_half) entry |= LWK_PT_ENTRY_USER;
    if (permissions & LWK_REGION_PERM_WRITE)
        entry |= LWK_PT_ENTRY_WRITABLE | LWK_PT_ENTRY_DIRTY |
                 LWK_PT_ENTRY_SOFTWARE_WRITE;
    if (!(permissions & LWK_REGION_PERM_EXEC))
        entry |= LWK_PT_ENTRY_NX;
    return entry;
}

static uint64_t table_entry(uint64_t frame, uint32_t index) {
    lwk_pt_mapping_t* owner = find_by_frame(frame);
    if (!owner || owner->key.level == 0) {
        uint64_t value = 0;
        uint64_t address = (frame << 12) | ((uint64_t)index * 8u);
        if (lwk_page_table_read_physical(address, &value, sizeof(value)) != 0)
            return 0;
        return value;
    }

    lwk_pt_key_t table = owner->key;
    if (table.level == 4 && index == g_self_map_index) {
        return (frame << 12) | LWK_PT_TABLE_FLAGS | LWK_PT_ENTRY_NX;
    }

    uint64_t start;
    if (table.level == 4)
        start = canonical_address((uint64_t)index << 39);
    else
        start = table.address + (uint64_t)index * entry_span(table.level);

    int kernel_half = start >= LWK_PAGE_TABLE_SYSTEM_RANGE_START;
    uint64_t child_directory;
    if (kernel_half) child_directory = 0;
    else child_directory = table.directory ? table.directory : g_current_cr3;

    if (table.level == 1)
        return page_entry(child_directory, start);

    if (!range_has_mapping(start, entry_span(table.level)))
        return 0;

    lwk_pt_key_t child = {child_directory, start, (uint8_t)(table.level - 1)};
    uint64_t child_frame = frame_for_key(&child);
    if (!child_frame) return 0;

    uint64_t entry = (child_frame << 12) | LWK_PT_TABLE_FLAGS;
    if (!kernel_half) entry |= LWK_PT_ENTRY_USER;
    return entry;
}

static int mapping_entry(uint64_t directory, uint64_t address,
                         uint64_t* entry_out) {
    if (canonical_address(address) != address) {
        g_last_error = "non-canonical virtual address";
        return -1;
    }
    directory &= ~UINT64_C(0xFFF);
    if (!directory) {
        g_last_error = "zero page-directory base";
        return -1;
    }
    if (ensure_root(directory) != 0) return -1;

    uint64_t frame = directory >> 12;
    uint64_t entry = 0;
    for (int level = 4; level >= 1; --level) {
        uint32_t index = index_at(address, (uint8_t)level);
        entry = table_entry(frame, index);
        if (!(entry & LWK_PT_ENTRY_PRESENT)) {
            g_last_error = "page-table entry is not present";
            return -1;
        }
        frame = (entry & LWK_PT_FRAME_MASK) >> 12;
        if (!frame) {
            g_last_error = "page-table entry has no frame";
            return -1;
        }
    }
    if (entry_out) *entry_out = entry;
    return 0;
}

int lwk_page_table_translate(uint64_t directory_base, uint64_t address,
                             uint64_t* physical_out) {
    uint64_t entry = 0;
    if (mapping_entry(directory_base, address, &entry) != 0) return -1;
    if (physical_out)
        *physical_out = (entry & LWK_PT_FRAME_MASK) |
                        (address & (LWK_PAGE_TABLE_PAGE_SIZE - 1));
    return 0;
}

int lwk_page_table_translate_current(uint64_t address, uint64_t* physical_out) {
    if (!g_current_cr3) {
        g_last_error = "no current CR3";
        return -1;
    }
    return lwk_page_table_translate(g_current_cr3, address, physical_out);
}

int lwk_page_table_is_mapped(uint64_t directory_base, uint64_t address) {
    return lwk_page_table_translate(directory_base, address, NULL) == 0;
}

int lwk_page_table_read_physical(uint64_t address, void* out, size_t length) {
    if (!out && length) {
        g_last_error = "null physical read buffer";
        return -1;
    }
    uint8_t* destination = (uint8_t*)out;
    while (length) {
        uint64_t frame = address >> 12;
        size_t offset = (size_t)(address & (LWK_PAGE_TABLE_PAGE_SIZE - 1));
        size_t chunk = (size_t)LWK_PAGE_TABLE_PAGE_SIZE - offset;
        if (chunk > length) chunk = length;
        if (!frame_is_ram(frame)) {
            g_last_error = "physical address is outside RAM";
            return -1;
        }

        lwk_pt_mapping_t* owner = find_by_frame(frame);
        if (!owner) {
            memset(destination, 0, chunk);
        } else if (owner->key.level == 0) {
            uint32_t permissions = 0;
            void* host = NULL;
            if (lookup_page_backing(owner->key.address, &permissions, &host) == 0 &&
                host) {
                memcpy(destination, (uint8_t*)host + offset, chunk);
            } else {
                memset(destination, 0, chunk);
            }
        } else {
            size_t first_index = offset / 8u;
            size_t last_index = (offset + chunk - 1u) / 8u;
            for (size_t index = first_index; index <= last_index; ++index) {
                uint64_t value = table_entry(frame, (uint32_t)index);
                size_t entry_start = index * 8u;
                for (size_t byte = 0; byte < 8u; ++byte) {
                    size_t position = entry_start + byte;
                    if (position >= offset && position < offset + chunk) {
                        destination[position - offset] =
                            (uint8_t)(value >> (byte * 8u));
                    }
                }
            }
        }
        address += chunk;
        destination += chunk;
        length -= chunk;
    }
    return 0;
}

int lwk_page_table_write_physical(uint64_t address, const void* in,
                                  size_t length) {
    if (!in && length) {
        g_last_error = "null physical write buffer";
        return -1;
    }
    const uint8_t* source = (const uint8_t*)in;
    while (length) {
        uint64_t frame = address >> 12;
        size_t offset = (size_t)(address & (LWK_PAGE_TABLE_PAGE_SIZE - 1));
        size_t chunk = (size_t)LWK_PAGE_TABLE_PAGE_SIZE - offset;
        if (chunk > length) chunk = length;
        if (!frame_is_ram(frame)) {
            g_last_error = "physical address is outside RAM";
            return -1;
        }

        lwk_pt_mapping_t* owner = find_by_frame(frame);
        if (owner && owner->key.level == 0) {
            uint32_t permissions = 0;
            void* host = NULL;
            if (lookup_page_backing(owner->key.address, &permissions, &host) != 0 ||
                !host || !(permissions & LWK_REGION_PERM_WRITE)) {
                g_last_error = "physical page is not writable";
                return -1;
            }
            memcpy((uint8_t*)host + offset, source, chunk);
        } else if (owner && owner->key.level != 0) {
            if (!g_table_write_logged) {
                g_table_write_logged = 1;
                fprintf(stderr,
                        "[PAGE_TABLE_WRITE_IGNORED] physical=0x%016" PRIX64
                        " reason=synthetic_page_table\n", address);
            }
        }
        address += chunk;
        source += chunk;
        length -= chunk;
    }
    return 0;
}

int lwk_page_table_virtual_read(uint64_t cr3, uint64_t address, void* out,
                                size_t length) {
    if (!out && length) {
        g_last_error = "null virtual read buffer";
        return -1;
    }
    uint8_t* destination = (uint8_t*)out;
    while (length) {
        uint64_t physical = 0;
        if (lwk_page_table_translate(cr3, address, &physical) != 0)
            return -1;
        size_t chunk = (size_t)LWK_PAGE_TABLE_PAGE_SIZE -
                       (size_t)(address & (LWK_PAGE_TABLE_PAGE_SIZE - 1));
        if (chunk > length) chunk = length;
        if (lwk_page_table_read_physical(physical, destination, chunk) != 0)
            return -1;
        address += chunk;
        destination += chunk;
        length -= chunk;
    }
    return 0;
}

int lwk_page_table_virtual_write(uint64_t cr3, uint64_t address,
                                 const void* in, size_t length) {
    if (!in && length) {
        g_last_error = "null virtual write buffer";
        return -1;
    }
    const uint8_t* source = (const uint8_t*)in;
    while (length) {
        uint64_t physical = 0;
        if (lwk_page_table_translate(cr3, address, &physical) != 0)
            return -1;
        size_t chunk = (size_t)LWK_PAGE_TABLE_PAGE_SIZE -
                       (size_t)(address & (LWK_PAGE_TABLE_PAGE_SIZE - 1));
        if (chunk > length) chunk = length;
        if (lwk_page_table_write_physical(physical, source, chunk) != 0)
            return -1;
        address += chunk;
        source += chunk;
        length -= chunk;
    }
    return 0;
}

int lwk_page_table_virtual_for_physical(uint64_t physical, uint64_t* out) {
    if (!out) {
        g_last_error = "null virtual output";
        return -1;
    }
    uint64_t frame = physical >> 12;
    uint64_t offset = physical & (LWK_PAGE_TABLE_PAGE_SIZE - 1);
    lwk_pt_mapping_t* owner = find_by_frame(frame);
    if (!owner) {
        g_last_error = "physical frame has no virtual owner";
        return -1;
    }
    if (owner->key.level == 0) {
        *out = owner->key.address | offset;
        return 0;
    }
    uint64_t mapped = owner->key.address;
    for (uint8_t level = 0; level < owner->key.level; ++level)
        mapped = lwk_page_table_pte_address(mapped);
    *out = (mapped & ~(LWK_PAGE_TABLE_PAGE_SIZE - 1)) | offset;
    return 0;
}

void lwk_page_table_reset(void) {
    pfn_db_teardown();
    free(g_mappings);
    g_mappings = NULL;
    g_mapping_count = 0;
    g_mapping_capacity = 0;
    g_run_count = 1;
    g_runs[0] = g_default_run;
    g_total_pages = g_default_run.page_count;
    g_self_map_index = LWK_PAGE_TABLE_SELF_MAP_DEFAULT_INDEX;
    g_pte_base = LWK_PAGE_TABLE_PTE_BASE_DEFAULT;
    g_current_cr3 = 0;
    g_table_write_logged = 0;
    g_last_error = "";
}

int lwk_page_table_configure_physical_memory(const LWK_PHYSICAL_RUN* runs,
                                             uint32_t run_count) {
    if (!runs || !run_count || run_count > LWK_PHYS_MAX_RUNS) {
        g_last_error = "invalid physical-memory runs";
        return -1;
    }
    uint64_t total = 0;
    for (uint32_t i = 0; i < run_count; ++i) {
        if (!runs[i].page_count || !runs[i].base_pfn ||
            runs[i].page_count > UINT64_MAX - total) {
            g_last_error = "invalid physical-memory run entry";
            return -1;
        }
        for (uint32_t j = 0; j < i; ++j) {
            uint64_t a0 = runs[j].base_pfn;
            uint64_t a1 = a0 + runs[j].page_count;
            uint64_t b0 = runs[i].base_pfn;
            uint64_t b1 = b0 + runs[i].page_count;
            if (a0 < b1 && b0 < a1) {
                g_last_error = "overlapping physical-memory runs";
                return -1;
            }
        }
        total += runs[i].page_count;
    }
    pfn_db_teardown();
    free(g_mappings);
    g_mappings = NULL;
    g_mapping_count = 0;
    g_mapping_capacity = 0;
    memcpy(g_runs, runs, run_count * sizeof(runs[0]));
    g_run_count = run_count;
    g_total_pages = total;
    g_current_cr3 = 0;
    g_last_error = "";
    if (pfn_db_setup() != 0)
        return -1;
    return 0;
}

int lwk_page_table_set_self_map_index(uint32_t index) {
    if (index < 0x100u || index > 0x1FFu) {
        g_last_error = "self-map index is outside the kernel half";
        return -1;
    }
    g_self_map_index = index;
    g_pte_base = canonical_address((uint64_t)index << 39);
    g_last_error = "";
    return 0;
}

uint32_t lwk_page_table_self_map_index(void) {
    return g_self_map_index;
}

uint64_t lwk_page_table_pte_base(void) {
    return g_pte_base;
}

uint64_t lwk_page_table_pte_address(uint64_t address) {
    return g_pte_base + ((address >> 9) & UINT64_C(0x7FFFFFFFF8));
}

int lwk_page_table_set_cr3(uint64_t cr3) {
    cr3 &= ~UINT64_C(0xFFF);
    if (!cr3) {
        g_last_error = "zero CR3";
        return -1;
    }
    if (ensure_root(cr3) != 0) return -1;
    g_current_cr3 = cr3;
    g_last_error = "";
    return 0;
}

uint64_t lwk_page_table_current_cr3(void) {
    return g_current_cr3;
}

const char* lwk_page_table_last_error(void) {
    return g_last_error;
}

__attribute__((constructor)) static void lwk_page_table_ctor(void) {
    lwk_page_table_reset();
}

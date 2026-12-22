#include "runtime/address_space.h"

#include <stdlib.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#define LWK_MAX_GUEST_REGIONS 4096
#define LWK_MAX_POINTER_EVENTS 4096

static LwkGuestRegion g_regions[LWK_MAX_GUEST_REGIONS];
/* The region table is small but every translate/lookup walks it linearly, and
 * the table only changes on register/unregister.  An epoch plus a tiny direct
 * keyed cache keeps repeated lookups of the same address O(1) without ever
 * serving a stale region. */
static uint64_t g_region_epoch = 1;
#define LWK_LOOKUP_CACHE 64
typedef struct {
    uint64_t epoch;
    uint64_t address;
    const LwkGuestRegion* region;
} LWK_LOOKUP_SLOT;
static LWK_LOOKUP_SLOT g_guest_lookup_cache[LWK_LOOKUP_CACHE];
static LWK_LOOKUP_SLOT g_host_lookup_cache[LWK_LOOKUP_CACHE];
static size_t g_region_count;
/* Disjoint guest ranges, indexed lazily by guest_base so streaming guest
 * accesses (large copies) do not linear-scan every allocation per fault. */
static size_t g_region_order[LWK_MAX_GUEST_REGIONS];
static int g_region_order_dirty = 1;
static uint64_t g_next_generation = 1;
static LwkAddressSpaceMetrics g_metrics;
static LwkGuestPointerEvent g_pointer_events[LWK_MAX_POINTER_EVENTS];
static size_t g_pointer_event_count;
static LwkGuestPointerLifecycle g_pointer_lifecycles[LWK_MAX_POINTER_EVENTS];
#define LWK_POINTER_EVENT_HASH 8192
static size_t g_pointer_event_hash[LWK_POINTER_EVENT_HASH]; /* index + 1 */
static int g_pointer_event_duplicate;

static int g_initialized;
static lwk_address_mode_t g_mode;

static lwk_address_mode_t parse_mode(const char* value) {
    if (!value || !value[0])
        return LWK_ADDRESS_MODE_HYBRID;
    if (strcmp(value, "native") == 0)
        return LWK_ADDRESS_MODE_NATIVE;
    if (strcmp(value, "hybrid") == 0)
        return LWK_ADDRESS_MODE_HYBRID;
    if (strcmp(value, "strict") == 0)
        return LWK_ADDRESS_MODE_STRICT;
    if (strcmp(value, "windows-profile") == 0)
        return LWK_ADDRESS_MODE_WINDOWS_PROFILE;

    /* Preserve the old opt-in import behavior without making it strict. */
    if (strcmp(value, "guest") == 0 || strcmp(value, "guest-lazy") == 0)
        return LWK_ADDRESS_MODE_HYBRID;

    return LWK_ADDRESS_MODE_NATIVE;
}

lwk_address_mode_t lwk_address_mode(void) {
    if (!g_initialized) {
        const char* mode = getenv("LWK_ADDRESS_MODE");
        if (!mode || !mode[0])
            mode = getenv("LWK_IMPORT_ADDRESS_MODE");
        g_mode = parse_mode(mode);
        g_initialized = 1;
    }
    return g_mode;
}

const char* lwk_address_mode_name(void) {
    switch (lwk_address_mode()) {
        case LWK_ADDRESS_MODE_HYBRID: return "hybrid";
        case LWK_ADDRESS_MODE_STRICT: return "strict";
        case LWK_ADDRESS_MODE_WINDOWS_PROFILE: return "windows-profile";
        case LWK_ADDRESS_MODE_NATIVE:
        default: return "native";
    }
}

int lwk_address_mode_is_hybrid(void) {
    return lwk_address_mode() == LWK_ADDRESS_MODE_HYBRID;
}

int lwk_address_mode_is_strict(void) {
    return lwk_address_mode() == LWK_ADDRESS_MODE_STRICT;
}

int lwk_address_mode_is_windows_profile(void) {
    return lwk_address_mode() == LWK_ADDRESS_MODE_WINDOWS_PROFILE;
}

static int range_contains_u64(uint64_t base, size_t size,
                              uint64_t address, size_t access_size) {
    if (!size || access_size > size) return 0;
    if (address < base) return 0;
    return address - base <= (uint64_t)(size - access_size);
}

static int range_contains_host(const void* base, size_t size,
                               const void* address, size_t access_size) {
    uintptr_t b = (uintptr_t)base;
    uintptr_t a = (uintptr_t)address;
    if (!b || !size || access_size > size || a < b) return 0;
    return a - b <= size - access_size;
}

static int ranges_overlap(uint64_t a_base, size_t a_size,
                          uint64_t b_base, size_t b_size) {
    if (a_base <= b_base)
        return b_base - a_base < (uint64_t)a_size;
    return a_base - b_base < (uint64_t)b_size;
}

void lwk_address_space_reset(void) {
    memset(g_regions, 0, sizeof(g_regions));
    memset(&g_metrics, 0, sizeof(g_metrics));
    memset(g_pointer_events, 0, sizeof(g_pointer_events));
    memset(g_pointer_lifecycles, 0, sizeof(g_pointer_lifecycles));
    memset(g_pointer_event_hash, 0, sizeof(g_pointer_event_hash));
    g_pointer_event_duplicate = 0;
    g_region_count = 0;
    g_region_order_dirty = 1;
    g_pointer_event_count = 0;
    g_next_generation = 1;
    g_region_epoch++;
}

static void ensure_region_order(void) {
    if (!g_region_order_dirty) return;
    for (size_t i = 0; i < g_region_count; ++i)
        g_region_order[i] = i;
    for (size_t i = 1; i < g_region_count; ++i) {
        size_t key = g_region_order[i];
        uint64_t key_base = g_regions[key].guest_base;
        size_t j = i;
        while (j > 0 &&
               g_regions[g_region_order[j - 1]].guest_base > key_base) {
            g_region_order[j] = g_region_order[j - 1];
            --j;
        }
        g_region_order[j] = key;
    }
    g_region_order_dirty = 0;
}

static LwkGuestRegion* find_guest_region(uint64_t guest_address,
                                         size_t access_size) {
    if (!g_region_count) return NULL;
    ensure_region_order();
    size_t lo = 0, hi = g_region_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (g_regions[g_region_order[mid]].guest_base <= guest_address)
            lo = mid + 1;
        else
            hi = mid;
    }
    if (!lo) return NULL;
    LwkGuestRegion* region = &g_regions[g_region_order[lo - 1]];
    if (!range_contains_u64(region->guest_base, region->size,
                            guest_address, access_size))
        return NULL;
    return region;
}

int lwk_address_space_register(uint64_t guest_base, void* host_base, size_t size,
                               uint32_t permissions, LwkRegionClass region_class,
                               uint64_t owner_id, uint64_t* generation_out) {
    if (!guest_base || !host_base || !size ||
        (uint64_t)size > UINT64_MAX - guest_base ||
        g_region_count >= LWK_MAX_GUEST_REGIONS)
        return -1;
    for (size_t i = 0; i < g_region_count; i++) {
        if (ranges_overlap(guest_base, size, g_regions[i].guest_base,
                           g_regions[i].size)) {
            if ((region_class == LWK_REGION_OBJECT &&
                 (g_regions[i].region_class == LWK_REGION_IMAGE_CODE ||
                  g_regions[i].region_class == LWK_REGION_IMAGE_DATA)) ||
                ((region_class == LWK_REGION_IMAGE_CODE || region_class == LWK_REGION_IMAGE_DATA) &&
                 g_regions[i].region_class == LWK_REGION_OBJECT)) {
                fprintf(stderr, "[ADDRESS_SPACE_INVARIANT_FAILURE]"
                                " kind=%d guest=0x%016" PRIX64
                                " overlaps_kind=%d overlaps_guest=0x%016" PRIX64 "\n",
                        (int)region_class, guest_base,
                        (int)g_regions[i].region_class, g_regions[i].guest_base);
            }
            return -1;
        }
    }

    LwkGuestRegion* region = &g_regions[g_region_count++];
    g_region_epoch++;
    g_region_order_dirty = 1;
    region->guest_base = guest_base;
    region->host_base = host_base;
    region->size = size;
    region->permissions = permissions;
    region->region_class = region_class;
    region->owner_id = owner_id;
    region->generation = g_next_generation++;
    if (generation_out) *generation_out = region->generation;
    g_metrics.regions_registered++;
    return 0;
}

int lwk_address_space_unregister(uint64_t guest_base) {
    for (size_t i = 0; i < g_region_count; i++) {
        if (g_regions[i].guest_base != guest_base) continue;
        g_regions[i] = g_regions[g_region_count - 1];
        memset(&g_regions[g_region_count - 1], 0, sizeof(g_regions[0]));
        g_region_count--;
        g_region_epoch++;
        g_region_order_dirty = 1;
        for (size_t j = 0; j < g_pointer_event_count; j++)
            if (g_pointer_events[j].guest_address == guest_base)
                g_pointer_events[j].active = 0;
        for (size_t j = 0; j < g_pointer_event_count; j++)
            if (g_pointer_lifecycles[j].event.guest_address == guest_base)
                g_pointer_lifecycles[j].state = LWK_POINTER_RELEASED;
        return 0;
    }
    return -1;
}

int lwk_address_space_set_permissions(uint64_t guest_base, uint32_t permissions) {
    for (size_t i = 0; i < g_region_count; ++i) {
        if (g_regions[i].guest_base == guest_base) {
            g_regions[i].permissions = permissions;
            g_region_epoch++;
            return 0;
        }
    }
    return -1;
}


int lwk_address_space_promote_image_write(uint64_t guest_address, size_t size) {
    if (!size) return -1;
    for (size_t i = 0; i < g_region_count; ++i) {
        LwkGuestRegion* region = &g_regions[i];
        if (!range_contains_u64(region->guest_base, region->size, guest_address, size))
            continue;
        if (region->region_class != LWK_REGION_IMAGE_DATA) return -1;
        region->permissions |= LWK_REGION_PERM_WRITE;
        return 0;
    }
    return -1;
}

int lwk_address_space_check_invariants(const char* phase) {
    const char* when = phase && *phase ? phase : "RUNTIME";
    for (size_t i = 0; i < g_region_count; ++i) {
        const LwkGuestRegion* region = &g_regions[i];
        uint32_t probe_permission = region->permissions &
            (LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE | LWK_REGION_PERM_EXEC);
        if (probe_permission & LWK_REGION_PERM_READ)
            probe_permission = LWK_REGION_PERM_READ;
        else if (probe_permission & LWK_REGION_PERM_WRITE)
            probe_permission = LWK_REGION_PERM_WRITE;
        else if (probe_permission & LWK_REGION_PERM_EXEC)
            probe_permission = LWK_REGION_PERM_EXEC;
        if (!region->guest_base || !region->host_base || !region->size ||
            (uint64_t)region->size > UINT64_MAX - region->guest_base ||
            !probe_permission ||
            (probe_permission == LWK_REGION_PERM_READ &&
             !lwk_address_space_translate_read(region->guest_base, 1)) ||
            (probe_permission == LWK_REGION_PERM_WRITE &&
             !lwk_address_space_translate_write(region->guest_base, 1)) ||
            (probe_permission == LWK_REGION_PERM_EXEC &&
             !lwk_address_space_translate_exec(region->guest_base, 1))) {
            fprintf(stderr, "[ADDRESS_SPACE_INVARIANT_FAILURE]"
                            " resource=registered_region"
                            " guest=0x%016" PRIX64 " kind=%d"
                            " reason=backing_missing phase=%s\n",
                    region->guest_base, (int)region->region_class, when);
            return -1;
        }
    }
    return 0;
}

size_t lwk_address_space_region_count(void) {
    return g_region_count;
}

const LwkGuestRegion* lwk_address_space_region_at(size_t index) {
    return index < g_region_count ? &g_regions[index] : NULL;
}

static LWK_LOOKUP_SLOT* lookup_slot(LWK_LOOKUP_SLOT* cache, uint64_t address) {
    uint64_t hash = (address >> 4) ^ (address >> 16) ^ (address >> 28);
    return &cache[hash % LWK_LOOKUP_CACHE];
}

const LwkGuestRegion* lwk_address_space_lookup_guest(uint64_t guest_address) {
    LWK_LOOKUP_SLOT* slot = lookup_slot(g_guest_lookup_cache, guest_address);
    if (slot->epoch == g_region_epoch && slot->address == guest_address)
        return slot->region;
    const LwkGuestRegion* found = find_guest_region(guest_address, 1);
    slot->epoch = g_region_epoch;
    slot->address = guest_address;
    slot->region = found;
    return found;
}

int lwk_address_space_is_guest_exec(uint64_t guest_address) {
    const LwkGuestRegion* region =
        lwk_address_space_lookup_guest(guest_address);
    return region && (region->permissions & LWK_REGION_PERM_EXEC) != 0;
}

const LwkGuestRegion* lwk_address_space_lookup_host(const void* host_address) {
    uint64_t address = (uint64_t)(uintptr_t)host_address;
    LWK_LOOKUP_SLOT* slot = lookup_slot(g_host_lookup_cache, address);
    if (slot->epoch == g_region_epoch && slot->address == address)
        return slot->region;
    const LwkGuestRegion* found = NULL;
    for (size_t i = 0; i < g_region_count; i++) {
        if (range_contains_host(g_regions[i].host_base, g_regions[i].size,
                                host_address, 1)) {
            found = &g_regions[i];
            break;
        }
    }
    slot->epoch = g_region_epoch;
    slot->address = address;
    slot->region = found;
    return found;
}

static void mark_pointer_first_use(const LwkGuestRegion* region,
                                   uint32_t permission) {
    if (!g_pointer_event_count) return;
    if (!g_pointer_event_duplicate) {
        uint64_t hash = (region->guest_base * UINT64_C(0x9E3779B97F4A7C15)) >>
                        51;
        for (size_t probe = 0; probe < LWK_POINTER_EVENT_HASH; ++probe) {
            size_t slot = (hash + probe) % LWK_POINTER_EVENT_HASH;
            size_t encoded = g_pointer_event_hash[slot];
            if (!encoded) return;
            size_t j = encoded - 1;
            if (g_pointer_events[j].guest_address != region->guest_base)
                continue;
            LwkGuestPointerEvent* event = &g_pointer_events[j];
            if (!event->has_first_use) {
                event->has_first_use = 1;
                event->access_kind = permission;
                g_pointer_lifecycles[j].state = LWK_POINTER_FIRST_USE;
            }
            return;
        }
        return;
    }
    for (size_t j = 0; j < g_pointer_event_count; j++) {
        LwkGuestPointerEvent* event = &g_pointer_events[j];
        if (event->guest_address == region->guest_base && !event->has_first_use) {
            event->has_first_use = 1;
            event->access_kind = permission;
            g_pointer_lifecycles[j].state = LWK_POINTER_FIRST_USE;
            break;
        }
    }
}

static void* translate(uint64_t guest_address, size_t size, uint32_t permission,
                       uint64_t* success_counter, uint64_t* fault_counter) {
    LwkGuestRegion* region = find_guest_region(guest_address, size);
    if (!region || (region->permissions & permission) != permission) {
        *fault_counter += 1;
        return NULL;
    }
    *success_counter += 1;
    mark_pointer_first_use(region, permission);
    return (uint8_t*)region->host_base + (guest_address - region->guest_base);
}

void* lwk_address_space_translate_read(uint64_t guest_address, size_t size) {
    return translate(guest_address, size, LWK_REGION_PERM_READ,
                     &g_metrics.guest_to_host_reads, &g_metrics.guest_read_faults);
}

void* lwk_address_space_translate_write(uint64_t guest_address, size_t size) {
    return translate(guest_address, size, LWK_REGION_PERM_WRITE,
                     &g_metrics.guest_to_host_writes, &g_metrics.guest_write_faults);
}

void* lwk_address_space_translate_exec(uint64_t guest_address, size_t size) {
    return translate(guest_address, size, LWK_REGION_PERM_EXEC,
                     &g_metrics.guest_to_host_execs, &g_metrics.guest_exec_faults);
}

void lwk_address_space_record_raw_fallback(int access_kind) {
    if (access_kind == LWK_REGION_PERM_WRITE)
        g_metrics.raw_fallback_writes++;
    else if (access_kind == LWK_REGION_PERM_EXEC)
        g_metrics.raw_fallback_execs++;
    else
        g_metrics.raw_fallback_reads++;
}

void lwk_address_space_record_code_dispatch(int valid) {
    if (valid) g_metrics.modeled_code_dispatches++;
    else g_metrics.invalid_guest_execs++;
}

void lwk_address_space_record_register_rewrite_fallback(void) {
    g_metrics.legacy_register_rewrite_fallbacks++;
}

void lwk_address_space_metrics(LwkAddressSpaceMetrics* out) {
    if (out) *out = g_metrics;
}

int lwk_address_space_record_producer(uint64_t guest_base, void* host_base,
                                      size_t size, LwkRegionClass region_class,
                                      const char* producer) {
    if (!guest_base || !host_base || !size ||
        g_pointer_event_count >= LWK_MAX_POINTER_EVENTS)
        return -1;
    LwkGuestPointerEvent* event = &g_pointer_events[g_pointer_event_count];
    {
        uint64_t hash = (guest_base * UINT64_C(0x9E3779B97F4A7C15)) >> 51;
        int inserted = 0;
        for (size_t probe = 0; probe < LWK_POINTER_EVENT_HASH; ++probe) {
            size_t slot = (hash + probe) % LWK_POINTER_EVENT_HASH;
            if (!g_pointer_event_hash[slot]) {
                g_pointer_event_hash[slot] = g_pointer_event_count + 1;
                inserted = 1;
                break;
            }
            size_t existing = g_pointer_event_hash[slot] - 1;
            if (g_pointer_events[existing].guest_address == guest_base) {
                /* Preserve first-matching-unmarked semantics with a linear
                 * fallback only when a producer base was reused. */
                g_pointer_event_duplicate = 1;
                break;
            }
        }
        (void)inserted;
    }
    g_pointer_event_count++;
    event->guest_address = guest_base;
    event->host_address = host_base;
    event->size = size;
    event->region_class = region_class;
    event->active = 1;
    g_pointer_lifecycles[g_pointer_event_count - 1].state = LWK_POINTER_PRODUCED;
    if (producer) {
        strncpy(event->producer, producer, sizeof(event->producer) - 1);
        event->producer[sizeof(event->producer) - 1] = '\0';
    }
    g_pointer_lifecycles[g_pointer_event_count - 1].event = *event;
    return 0;
}

size_t lwk_address_space_pointer_events(const LwkGuestPointerEvent** out) {
    if (out) *out = g_pointer_events;
    return g_pointer_event_count;
}

int lwk_address_space_record_escape(uint64_t guest_address, uint64_t rip,
                                    const char* destination) {
    for (size_t i = 0; i < g_pointer_event_count; i++) {
        LwkGuestPointerLifecycle* lifecycle = &g_pointer_lifecycles[i];
        if (!range_contains_u64(lifecycle->event.guest_address,
                                lifecycle->event.size, guest_address, 1) ||
            lifecycle->state == LWK_POINTER_RELEASED)
            continue;
        if (lifecycle->state == LWK_POINTER_PRODUCED) {
            lifecycle->state = LWK_POINTER_ESCAPED;
            lifecycle->escape_rip = rip;
            if (destination) {
                strncpy(lifecycle->escape_destination, destination,
                        sizeof(lifecycle->escape_destination) - 1);
                lifecycle->escape_destination[
                    sizeof(lifecycle->escape_destination) - 1] = '\0';
            }
        }
        return 0;
    }
    return -1;
}

size_t lwk_address_space_pointer_lifecycles(
    const LwkGuestPointerLifecycle** out) {
    if (out) *out = g_pointer_lifecycles;
    return g_pointer_event_count;
}

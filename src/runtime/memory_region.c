#include "runtime/memory_region.h"
#include "driver/log.h"
#include <string.h>
#include <stdlib.h>

#define MAX_REGIONS 64

static lwk_memory_region_t g_regions[MAX_REGIONS];
static int g_region_count = 0;
static int g_inited = 0;

void lwk_mem_region_init(void) {
    if (g_inited) return;
    memset(g_regions, 0, sizeof(g_regions));
    g_region_count = 0;
    g_inited = 1;
}

int lwk_mem_region_add(const lwk_memory_region_t* region) {
    if (!g_inited) lwk_mem_region_init();
    if (g_region_count >= MAX_REGIONS) return -1;
    g_regions[g_region_count++] = *region;
    LOG_INFO("[MEMREGION] add %s: guest=0x%lx host=%p size=0x%lx perm=%u",
             region->name ? region->name : "?",
             (unsigned long)region->guest_base,
             region->host_base,
             (unsigned long)region->size,
             (unsigned)region->perms);
    return 0;
}

void lwk_mem_region_remove(uint64_t guest_base) {
    for (int i = 0; i < g_region_count; i++) {
        if (g_regions[i].guest_base == guest_base) {
            memmove(&g_regions[i], &g_regions[i+1], (g_region_count - i - 1) * sizeof(g_regions[0]));
            g_region_count--;
            return;
        }
    }
}

void* lwk_mem_translate(uint64_t guest_addr, size_t len, int access, uint64_t* out_guest_remaining, size_t* out_host_remaining) {
    if (!g_inited) lwk_mem_region_init();
    
    for (int i = 0; i < g_region_count; i++) {
        lwk_memory_region_t* r = &g_regions[i];
        uint64_t end = r->guest_base + r->size;
        
        if (guest_addr >= r->guest_base && guest_addr < end) {
            if ((access & r->perms) != access) return NULL;
            
            uint64_t offset = guest_addr - r->guest_base;
            uint64_t avail = r->size - offset;
            
            if (out_guest_remaining) *out_guest_remaining = avail;
            if (out_host_remaining) *out_host_remaining = avail;
            
            return (void*)((uintptr_t)r->host_base + offset);
        }
    }
    
    return NULL;
}

bool lwk_mem_read(uint64_t guest_addr, void* out, size_t len) {
    while (len > 0) {
        uint64_t avail;
        void* host = lwk_mem_translate(guest_addr, len, MEM_PERM_READ, &avail, NULL);
        if (!host) return false;
        size_t chunk = avail < len ? (size_t)avail : len;
        memcpy(out, host, chunk);
        guest_addr += chunk;
        out = (void*)((uintptr_t)out + chunk);
        len -= chunk;
    }
    return true;
}

bool lwk_mem_write(uint64_t guest_addr, const void* in, size_t len) {
    while (len > 0) {
        uint64_t avail;
        void* host = lwk_mem_translate(guest_addr, len, MEM_PERM_WRITE, &avail, NULL);
        if (!host) return false;
        size_t chunk = avail < len ? (size_t)avail : len;
        memcpy(host, in, chunk);
        guest_addr += chunk;
        in = (void*)((uintptr_t)in + chunk);
        len -= chunk;
    }
    return true;
}

void* lwk_mem_ptr(uint64_t guest_addr) {
    for (int i = 0; i < g_region_count; i++) {
        lwk_memory_region_t* r = &g_regions[i];
        uint64_t end = r->guest_base + r->size;
        if (guest_addr >= r->guest_base && guest_addr < end) {
            return (void*)((uintptr_t)r->host_base + (guest_addr - r->guest_base));
        }
    }
    return NULL;
}

void lwk_mem_region_dump(void) {
    if (!g_inited) return;
    LOG_INFO("=== MEMORY REGIONS ===");
    for (int i = 0; i < g_region_count; i++) {
        lwk_memory_region_t* r = &g_regions[i];
        LOG_INFO("  [%d] %-12s guest=0x%lx host=%p size=0x%lx perm=%u",
                 i, r->name ? r->name : "?",
                 (unsigned long)r->guest_base, r->host_base,
                 (unsigned long)r->size, (unsigned)r->perms);
    }
}

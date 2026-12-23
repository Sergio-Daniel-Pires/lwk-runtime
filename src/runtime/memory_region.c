#include "runtime/memory_region.h"
#include "nt/kuser_shared_data.h"
#include "driver/log.h"
#include <string.h>
#include <stdlib.h>
#ifndef _WIN32
#include <sys/mman.h>
#include <unistd.h>
#endif
#include "nt/platform/platform.h"

#define MAX_REGIONS 128
#define DYNAMIC_REGION_SIZE 0x100000 // 1MB per dynamic region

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

const lwk_memory_region_t* lwk_mem_region_lookup(uint64_t guest_addr) {
    if (!g_inited) lwk_mem_region_init();
    for (int i = 0; i < g_region_count; i++) {
        const lwk_memory_region_t* region = &g_regions[i];
        if (!region->size || guest_addr < region->guest_base) continue;
        if (guest_addr - region->guest_base < region->size) return region;
    }
    return NULL;
}

size_t lwk_mem_region_count(void) {
    if (!g_inited) lwk_mem_region_init();
    return (size_t)g_region_count;
}

const lwk_memory_region_t* lwk_mem_region_at(size_t index) {
    if (!g_inited) lwk_mem_region_init();
    return index < (size_t)g_region_count ? &g_regions[index] : NULL;
}

void* lwk_mem_translate(uint64_t guest_addr, size_t len, int access, uint64_t* out_guest_remaining, size_t* out_host_remaining) {
    if (!g_inited) lwk_mem_region_init();
    (void)len;
    
    for (int i = 0; i < g_region_count; i++) {
        lwk_memory_region_t* r = &g_regions[i];
        uint64_t end = r->guest_base + r->size;
        
        if (guest_addr >= r->guest_base && guest_addr < end) {
            if ((r->perms & (uint32_t)access) != (uint32_t)access) return NULL;
            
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

// Dynamic kernel region: allocate on first fault
void* lwk_mem_dynamic_region_for_fault(uint64_t fault_addr, uint64_t rip) {
    if (g_region_count >= MAX_REGIONS) return NULL;
    if (fault_addr < 0xFFFF800000000000ULL) return NULL; // not a kernel VA
    
    // Round down to page
    uint64_t guest_base = fault_addr & ~0xFFFFULL; // 64KB aligned
    if (guest_base < 0xFFFF800000000000ULL) guest_base = 0xFFFF800000000000ULL + (guest_base & 0xFFFF);
    
    // Allocate host backing
    void* host_base = lwk_vm_map(NULL, DYNAMIC_REGION_SIZE,
                                  LWK_VM_PROT_RW,
                                  LWK_VM_MAP_PRIVATE | LWK_VM_MAP_ANON);
    if (!host_base) {
        LOG_ERROR("[DYNAMIC_REGION] vm_map failed for fault=0x%lx", (unsigned long)fault_addr);
        return NULL;
    }
    
    char name[64];
    const char* kind_guess = "kernel_obj";
    if (fault_addr >= 0xFFFF800001000000ULL && fault_addr < 0xFFFF800002000000ULL) kind_guess = "pool_data";
    else if (fault_addr >= 0xFFFF800000000000ULL && fault_addr < 0xFFFF800001000000ULL) kind_guess = "pool_header";
    else if (fault_addr >= 0xFFFF800200000000ULL && fault_addr < 0xFFFF800400000000ULL) kind_guess = "driver_ctx";
    else if (fault_addr >= KUSER_SHARED_DATA_ADDRESS &&
             fault_addr - KUSER_SHARED_DATA_ADDRESS < KUSER_SHARED_DATA_SIZE) kind_guess = "kuser";
    else kind_guess = "kernel_obj";
    
    snprintf(name, sizeof(name), "dyn_%s_%lx", kind_guess, (unsigned long)guest_base);
    
    lwk_memory_region_t reg = {
        .guest_base = guest_base,
        .size = DYNAMIC_REGION_SIZE,
        .host_base = host_base,
        .perms = MEM_PERM_READ | MEM_PERM_WRITE,
        .kind = MEM_POOL,
        .name = name,
    };
    
    lwk_mem_region_add(&reg);
    
    LOG_ERROR("[DYNAMIC_REGION] fault=0x%lx rip=0x%lx kind=%s region=0x%lx size=0x%x host=%p",
             (unsigned long)fault_addr, (unsigned long)rip,
             kind_guess, (unsigned long)guest_base, DYNAMIC_REGION_SIZE, host_base);
    
    // Find distance from nearest existing region
    int nearest = -1;
    uint64_t nearest_dist = ~0ULL;
    for (int i = 0; i < g_region_count - 1; i++) {
        uint64_t dist = fault_addr > g_regions[i].guest_base
            ? fault_addr - (g_regions[i].guest_base + g_regions[i].size)
            : g_regions[i].guest_base - fault_addr;
        if (dist < nearest_dist) { nearest_dist = dist; nearest = i; }
    }
    if (nearest >= 0) {
        LOG_ERROR("  nearest region: [%d] %s base=0x%lx distance=%lx",
                 nearest, g_regions[nearest].name,
                 (unsigned long)g_regions[nearest].guest_base,
                 (unsigned long)nearest_dist);
    }
    
    return host_base;
}

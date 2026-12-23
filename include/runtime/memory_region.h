#ifndef LWK_MEMORY_REGION_H
#define LWK_MEMORY_REGION_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#define MEM_PERM_READ  1
#define MEM_PERM_WRITE 2
#define MEM_PERM_EXEC  4

#ifdef MEM_IMAGE
#undef MEM_IMAGE
#endif

typedef enum {
    MEM_KUSER,
    MEM_POOL,
    MEM_IMAGE,
    MEM_HOST,
    MEM_KERNEL_OBJECT,
    MEM_UNKNOWN
} lwk_mem_kind_t;

typedef struct {
    uint64_t      guest_base;
    uint64_t      size;
    void*         host_base;
    uint32_t      perms;
    lwk_mem_kind_t kind;
    const char*   name;
} lwk_memory_region_t;

// Register/unregister regions
void lwk_mem_region_init(void);
int  lwk_mem_region_add(const lwk_memory_region_t* region);
void lwk_mem_region_remove(uint64_t guest_base);

// Central translation: guest VA → host pointer
// Returns host pointer + fills remaining length, or NULL if not mappable
void* lwk_mem_translate(uint64_t guest_addr, size_t len, int access, uint64_t* out_guest_remaining, size_t* out_host_remaining);
const lwk_memory_region_t* lwk_mem_region_lookup(uint64_t guest_addr);
size_t lwk_mem_region_count(void);
const lwk_memory_region_t* lwk_mem_region_at(size_t index);

// Safe read/write helpers
bool lwk_mem_read(uint64_t guest_addr, void* out, size_t len);
bool lwk_mem_write(uint64_t guest_addr, const void* in, size_t len);

// Quick pointer (no bounds check, for hot paths)
void* lwk_mem_ptr(uint64_t guest_addr);

// Dynamic kernel region: allocate on first fault to unknown kernel VA
void* lwk_mem_dynamic_region_for_fault(uint64_t fault_addr, uint64_t rip);

// Dump all regions
void lwk_mem_region_dump(void);

#endif

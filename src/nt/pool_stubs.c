#include "nt/pool_stubs.h"
#include "nt/runtime_event_trace.h"
#include "trace/trace_dfg.h"
#include "driver/log.h"
#include "runtime/memory_region.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <sys/mman.h>
#include <unistd.h>

int g_dfg_enabled = 0;

// Kernel pool simulation with fake 0xFFFF8000... addresses
#define KERNEL_POOL_SIZE (64 * 1024 * 1024)  // 64MB
#define KERNEL_POOL_USER_BASE 0xFFFF800001000000ULL
#define KERNEL_POOL_HEADER_SIZE 0x10000ULL
#define KERNEL_POOL_BASE (KERNEL_POOL_USER_BASE - KERNEL_POOL_HEADER_SIZE)
static void* g_kernel_pool_backing = NULL;
static uint64_t g_kernel_pool_next = KERNEL_POOL_USER_BASE;
static int g_kernel_pool_initialized = 0;
static int g_kernel_pool_inited = 0;

static void kernel_pool_init(void) {
    if (g_kernel_pool_initialized) return;
    size_t total_size = KERNEL_POOL_SIZE + KERNEL_POOL_HEADER_SIZE;
    g_kernel_pool_backing = mmap(NULL, total_size, PROT_READ|PROT_WRITE,
                                  MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    if (g_kernel_pool_backing != MAP_FAILED) {
        g_kernel_pool_initialized = 1;
        LOG_INFO("[KERNEL_POOL] backing=%p size=%zuMB user_base=0x%lx region_base=0x%lx",
                 g_kernel_pool_backing, total_size/(1024*1024),
                 (unsigned long)KERNEL_POOL_USER_BASE,
                 (unsigned long)KERNEL_POOL_BASE);
        lwk_memory_region_t reg = {
            .guest_base = KERNEL_POOL_BASE,
            .size = total_size,
            .host_base = g_kernel_pool_backing,
            .perms = MEM_PERM_READ | MEM_PERM_WRITE,
            .kind = MEM_POOL,
            .name = "kernel_pool"
        };
        lwk_mem_region_add(&reg);
    }
}

static void* kernel_pool_alloc(size_t size) {
    if (!g_kernel_pool_initialized) kernel_pool_init();
    if (!g_kernel_pool_initialized) return NULL;
    
    size = (size + 15) & ~15ULL; // align to 16
    uint64_t ret = g_kernel_pool_next;
    g_kernel_pool_next += size;
    
    if (g_kernel_pool_next - KERNEL_POOL_BASE > KERNEL_POOL_SIZE) {
        LOG_ERROR("[KERNEL_POOL] OOM");
        return NULL;
    }
    
    return (void*)(uintptr_t)ret;
}

// Convert fake kernel address to real backing address
void* kernel_pool_translate(void* addr) {
    if (!g_kernel_pool_initialized || !g_kernel_pool_backing) return addr;
    uintptr_t ua = (uintptr_t)addr;
    if (ua >= KERNEL_POOL_BASE && ua < KERNEL_POOL_BASE + KERNEL_POOL_SIZE + KERNEL_POOL_HEADER_SIZE) {
        uintptr_t offset = ua - KERNEL_POOL_BASE;
        return (void*)((uintptr_t)g_kernel_pool_backing + offset);
    }
    return addr;
}

// Translate from signal handler (in test file)
void* pool_kernel_translate(void* addr) {
    return kernel_pool_translate(addr);
}

void* g_failsink_pool_ptr = NULL;
size_t g_failsink_pool_size = 0;
uint64_t g_failsink_pool_tag = 0;
void* g_failsink_pool_caller = NULL;

__attribute__((ms_abi))
void* ExAllocatePoolWithTag(int PoolType, size_t NumberOfBytes, unsigned long Tag) {
    (void)PoolType;

    if (NumberOfBytes == 0) return NULL;

    void* p = calloc(1, NumberOfBytes);
    char txt[96];
    snprintf(txt, sizeof(txt), "ptr=%p low32=0x%08x size=%zu tag=0x%08lX",
             p, (uint32_t)(uintptr_t)p, NumberOfBytes, (unsigned long)Tag);
    runtime_trace_event("POOL_ALLOC",
        (uintptr_t)NumberOfBytes, (uintptr_t)Tag, 0, 0,
        (uintptr_t)p, 0, txt);

    if (g_dfg_enabled) {
        char label[96], details[200];
        snprintf(label, sizeof(label), "ExAllocatePoolWithTag tag=0x%08lX", (unsigned long)Tag);
        snprintf(details, sizeof(details), "bytes=%zu ptr=%p", NumberOfBytes, p);
        uint64_t n = dfg_add_node(DFG_NODE_POOL_ALLOC, 0, 0, label, (uint64_t)(uintptr_t)p, details);
        (void)n;
        dfg_track_semantic_node(n);
    }

    static int pool_bp_done = 0;
    if (!pool_bp_done) {
        void* ret = __builtin_return_address(0);
        uintptr_t addr = (uintptr_t)ret;
        if (!g_bp_installed && ret && g_bp_image_base && addr >= g_bp_image_base && addr < g_bp_image_end) {
            g_bp_return_addr = addr;
            g_bp_original_byte = *(uint8_t*)addr;
            *(uint8_t*)addr = 0xCC;
            g_bp_installed = 1;
            LOG_INFO("[BP] POOL_ALLOC BP at image+0x%lx (orig=0x%02x size=%zu tag=0x%lx)",
                     (unsigned long)(addr - g_bp_image_base), g_bp_original_byte,
                     NumberOfBytes, (unsigned long)Tag);
        }
        pool_bp_done = 1;
    }

    // Track FAILSINK pool: tag 0x656E6F4E ("None") at 104 bytes
    if (Tag == 0x656E6F4E && NumberOfBytes == 104 && !g_failsink_pool_ptr) {
        g_failsink_pool_ptr = p;
        g_failsink_pool_size = NumberOfBytes;
        g_failsink_pool_tag = Tag;
        g_failsink_pool_caller = __builtin_return_address(0);
        fprintf(stderr, "[FAILSINK_POOL_TRACK] ptr=%p size=%zu tag=0x%lx caller=%p\n",
                p, (size_t)NumberOfBytes, (unsigned long)Tag, g_failsink_pool_caller);
    }

    // KERNEL POOL MODE: return fake kernel address instead of host address
    const char* kp_env = getenv("LWK_POOL_KERNEL_ADDR");
    if (kp_env && atoi(kp_env) && p) {
        void* kaddr = kernel_pool_alloc(NumberOfBytes);
        if (kaddr) {
            memcpy(kernel_pool_translate(kaddr), p, NumberOfBytes);
            free(p);
            if (g_failsink_pool_ptr == p) g_failsink_pool_ptr = kaddr;
            LOG_INFO("[KERNEL_POOL] tag=0x%lx bytes=%zu host=%p kernel=0x%lx",
                     (unsigned long)Tag, NumberOfBytes, p, (unsigned long)(uintptr_t)kaddr);
            return kaddr;
        }
    }

    return p;
}

__attribute__((ms_abi))
void* ExAllocatePool(int PoolType, size_t NumberOfBytes) {
    return ExAllocatePoolWithTag(PoolType, NumberOfBytes, 0);
}

__attribute__((ms_abi))
void ExFreePoolWithTag(void* P, unsigned long Tag) {
    (void)Tag;

    if (!P) {
        return;
    }

    // Is this pointer inside the kernel pool backing buffer?
    // (After POOL_REDIR, the VA was translated to a host ptr inside the backing)
    if (g_kernel_pool_backing) {
        uintptr_t up = (uintptr_t)P;
        uintptr_t backing_start = (uintptr_t)g_kernel_pool_backing;
        uintptr_t backing_end = backing_start + KERNEL_POOL_SIZE + KERNEL_POOL_HEADER_SIZE;
        if (up >= backing_start && up < backing_end) {
            LOG_INFO("[KERNEL_POOL_FREE] in backing: ptr=%p offset=0x%lx tag=0x%lx",
                     P, (unsigned long)(up - backing_start), (unsigned long)Tag);
            memset(P, 0, 64);
            return;  // Don't free() into the mmap'd backing buffer
        }
    }

    // If this is a kernel pool address (not yet redirected), translate first
    void* host_p = kernel_pool_translate(P);
    if (host_p != P) {
        LOG_INFO("[KERNEL_POOL_FREE] tag=0x%lx kernel=%p -> host=%p",
                 (unsigned long)Tag, P, host_p);
        fprintf(stderr, "[FAILSINK_POOL_FREE] kernel=0x%lx -> host=%p tag=0x%lx\n",
                (unsigned long)(uintptr_t)P, host_p, (unsigned long)Tag);
        memset(host_p, 0, 64);
        return;
    }

    free(P);
}

__attribute__((ms_abi))
void ExFreePool(void* P) {
    if (!P) {
        return;
    }

    if (g_kernel_pool_backing) {
        uintptr_t up = (uintptr_t)P;
        uintptr_t backing_start = (uintptr_t)g_kernel_pool_backing;
        uintptr_t backing_end = backing_start + KERNEL_POOL_SIZE + KERNEL_POOL_HEADER_SIZE;
        if (up >= backing_start && up < backing_end) {
            LOG_INFO("[KERNEL_POOL_FREE] ExFreePool in backing: ptr=%p offset=0x%lx",
                     P, (unsigned long)(up - backing_start));
            memset(P, 0, 64);
            return;
        }
    }

    void* host_p = kernel_pool_translate(P);
    if (host_p != P) {
        LOG_INFO("[KERNEL_POOL_FREE] ExFreePool kernel=%p -> host=%p", P, host_p);
        memset(host_p, 0, 64);
        return;
    }

    free(P);
}

#include "nt/pool_stubs.h"
#include "nt/runtime_event_trace.h"
#include "nt/guest_ptr.h"
#include "trace/trace_dfg.h"
#include "driver/log.h"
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
        // Register via the centralized layer (which internally calls lwk_mem_region_add)
        guest_ptr_register_region(KERNEL_POOL_BASE, total_size,
                                  g_kernel_pool_backing, GUEST_REGION_POOL,
                                  "kernel_pool");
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

// Accessor for crash diagnostics
void* kernel_pool_backing_ptr(void) {
    return g_kernel_pool_backing;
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
    if (!p) return NULL;

    // Determine the pointer to return: kernel VA (default) or host pointer (legacy)
    const char* legacy_env = getenv("LWK_POOL_LEGACY_HOST_ADDR");
    int legacy_mode = (legacy_env && atoi(legacy_env));

    void* return_ptr = p;    // will be overwritten in kernel pool mode
    void* host_ptr   = p;    // backing for kernel pool mode

    if (!legacy_mode) {
        void* kaddr = kernel_pool_alloc(NumberOfBytes);
        if (kaddr) {
            guest_ptr_result_t gr = runtime_guest_to_host(
                (uint64_t)(uintptr_t)kaddr, NumberOfBytes, GUEST_ACCESS_WRITE);
            if (gr.host_ptr) {
                memcpy(gr.host_ptr, p, NumberOfBytes);
            }
            free(p);
            return_ptr = kaddr;
            host_ptr   = gr.host_ptr;
            if (g_failsink_pool_ptr == p) g_failsink_pool_ptr = kaddr;
            LOG_INFO("[KERNEL_POOL] tag=0x%lx bytes=%zu host=%p guest=0x%lx",
                     (unsigned long)Tag, NumberOfBytes,
                     host_ptr, (unsigned long)(uintptr_t)kaddr);
        }
    }

    // Single trace event with both guest and host pointers
    {
        char txt[128];
        snprintf(txt, sizeof(txt), "guest=0x%lx host=%p size=%zu tag=0x%08lX",
                 (unsigned long)(uintptr_t)return_ptr, host_ptr,
                 NumberOfBytes, (unsigned long)Tag);
        runtime_trace_event("POOL_ALLOC",
            (uintptr_t)NumberOfBytes, (uintptr_t)Tag, 0, 0,
            (uintptr_t)return_ptr, 0, txt);
    }

    if (g_dfg_enabled) {
        char label[96], details[256];
        snprintf(label, sizeof(label), "ExAllocatePoolWithTag tag=0x%08lX", (unsigned long)Tag);
        snprintf(details, sizeof(details), "bytes=%zu guest=0x%lx host=%p",
                 NumberOfBytes, (unsigned long)(uintptr_t)return_ptr, host_ptr);
        uint64_t n = dfg_add_node(DFG_NODE_POOL_ALLOC, 0, 0, label,
                                  (uint64_t)(uintptr_t)return_ptr, details);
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
        g_failsink_pool_ptr = return_ptr;
        g_failsink_pool_size = NumberOfBytes;
        g_failsink_pool_tag = Tag;
        g_failsink_pool_caller = __builtin_return_address(0);
        fprintf(stderr, "[FAILSINK_POOL_TRACK] ptr=%p size=%zu tag=0x%lx caller=%p\n",
                return_ptr, (size_t)NumberOfBytes, (unsigned long)Tag, g_failsink_pool_caller);
    }

    return return_ptr;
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

    uint64_t gp = (uint64_t)(uintptr_t)P;

    // Check via the new translation layer first
    {
        guest_ptr_result_t gr = runtime_guest_to_host(gp, 0, GUEST_ACCESS_FREE);
        if (gr.host_ptr && gr.exact) {
            // Guest pointer belongs to a known region (POOL, MEMREGION, etc.)
            // Don't free() — zero it instead (backing is mmap'd or managed elsewhere)
            size_t zero_len = gr.available_bytes > 0 && gr.available_bytes < 64
                              ? gr.available_bytes : 64;
            memset(gr.host_ptr, 0, zero_len);
            LOG_INFO("[pool_free] guest ptr freed via runtime_guest_to_host: "
                     "guest=0x%lx host=%p region=%s tag=0x%lx",
                     (unsigned long)gp, gr.host_ptr, gr.region_name, (unsigned long)Tag);
            return;
        }
    }

    // Legacy path: host pointer in the kernel pool backing buffer
    if (g_kernel_pool_backing) {
        uintptr_t up = (uintptr_t)P;
        uintptr_t backing_start = (uintptr_t)g_kernel_pool_backing;
        uintptr_t backing_end = backing_start + KERNEL_POOL_SIZE + KERNEL_POOL_HEADER_SIZE;
        if (up >= backing_start && up < backing_end) {
            LOG_INFO("[KERNEL_POOL_FREE] in backing: ptr=%p offset=0x%lx tag=0x%lx",
                     P, (unsigned long)(up - backing_start), (unsigned long)Tag);
            memset(P, 0, 64);
            return;
        }
    }

    // Legacy path: kernel pool guest VA via old translator
    void* host_p = kernel_pool_translate(P);
    if (host_p != P) {
        LOG_INFO("[KERNEL_POOL_FREE] tag=0x%lx kernel=%p -> host=%p",
                 (unsigned long)Tag, P, host_p);
        memset(host_p, 0, 64);
        return;
    }

    // Only free() if we can prove it's a legacy host heap pointer
    // (not a guest VA, not in stack range, not in image range)
    guest_ptr_result_t gr = runtime_guest_to_host(gp, 0, GUEST_ACCESS_FREE);
    if (gr.region == GUEST_REGION_UNKNOWN && gp >= 0x500000000000ULL) {
        // Looks like a host heap pointer — safe to free
        free(P);
        return;
    }

    // If we reach here, the pointer is suspicious — log and skip free
    LOG_ERROR("[pool_free] REFUSING to free suspicious pointer: "
              "ptr=%p region=%s guest=0x%lx tag=0x%lx",
              P, gr.region_name, (unsigned long)gp, (unsigned long)Tag);
    guest_ptr_detect_host_leak(gp, "ExFreePoolWithTag");
    // Don't free — safety first
}

__attribute__((ms_abi))
void ExFreePool(void* P) {
    if (!P) {
        return;
    }

    uint64_t gp = (uint64_t)(uintptr_t)P;

    {
        guest_ptr_result_t gr = runtime_guest_to_host(gp, 0, GUEST_ACCESS_FREE);
        if (gr.host_ptr && gr.exact) {
            size_t zero_len = gr.available_bytes > 0 && gr.available_bytes < 64
                              ? gr.available_bytes : 64;
            memset(gr.host_ptr, 0, zero_len);
            LOG_INFO("[pool_free] ExFreePool guest ptr: guest=0x%lx host=%p region=%s",
                     (unsigned long)gp, gr.host_ptr, gr.region_name);
            return;
        }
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

    guest_ptr_result_t gr = runtime_guest_to_host(gp, 0, GUEST_ACCESS_FREE);
    if (gr.region == GUEST_REGION_UNKNOWN && gp >= 0x500000000000ULL) {
        free(P);
        return;
    }

    LOG_ERROR("[pool_free] ExFreePool REFUSING to free suspicious pointer: "
              "ptr=%p region=%s", P, gr.region_name);
    guest_ptr_detect_host_leak(gp, "ExFreePool");
}

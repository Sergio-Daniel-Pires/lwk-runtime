#include "nt/pool_stubs.h"
#include "nt/runtime_event_trace.h"
#include "nt/guest_ptr.h"
#include "runtime/address_space.h"
#include "nt/trace_ring.h"
#include "nt/calling_convention_firewall.h"
#include "nt/object_manager.h"
#include "trace/trace_dfg.h"
#include "driver/log.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#ifndef _WIN32
#include <sys/mman.h>
#include <unistd.h>
#endif
#include "nt/platform/platform.h"

int g_dfg_enabled = 0;

// Kernel pool mapped at guest VA 0x700000000000 (userspace-mappable range)
// This is semantically the "kernel VA" of LWK — the driver sees these addresses.
#define KERNEL_POOL_USER_BASE   0x700000010000ULL
#define KERNEL_POOL_HEADER_SIZE 0x10000ULL
#define KERNEL_POOL_BASE        (KERNEL_POOL_USER_BASE - KERNEL_POOL_HEADER_SIZE)
#define KERNEL_POOL_SIZE        (64 * 1024 * 1024)  // 64MB

static int   g_pool_mapped   = 0;   // 1 if pool is mmap'd at its guest VA
static void* g_pool_ptr      = NULL; // points to base of pool memory (guest VA if mapped, or backing)
static uint64_t g_pool_next  = KERNEL_POOL_USER_BASE;
static int   g_pool_inited   = 0;

// Allocation metadata for diagnostics
#define POOL_MAX_ALLOCS 512
static struct {
    uint64_t guest;
    size_t   size;
    uint64_t tag;
    int      alive;
} g_pool_allocs[POOL_MAX_ALLOCS];
static int g_pool_alloc_count = 0;

static void pool_track_alloc(uint64_t guest, size_t size, uint64_t tag) {
    if (g_pool_alloc_count < POOL_MAX_ALLOCS) {
        g_pool_allocs[g_pool_alloc_count].guest = guest;
        g_pool_allocs[g_pool_alloc_count].size  = size;
        g_pool_allocs[g_pool_alloc_count].tag   = tag;
        g_pool_allocs[g_pool_alloc_count].alive = 1;
        g_pool_alloc_count++;
    }
}

static void pool_track_free(uint64_t guest) {
    for (int i = 0; i < g_pool_alloc_count; i++) {
        if (g_pool_allocs[i].guest == guest && g_pool_allocs[i].alive) {
            g_pool_allocs[i].alive = 0;
            return;
        }
    }
    // Double-free check
    for (int i = 0; i < g_pool_alloc_count; i++) {
        if (g_pool_allocs[i].guest == guest) {
            LOG_ERROR("[POOL_DOUBLE_FREE] guest=0x%lx was already freed (tag=0x%lx)",
                     (unsigned long)guest, (unsigned long)g_pool_allocs[i].tag);
            return;
        }
    }
    LOG_WARN("[POOL_FREE_UNKNOWN] guest=0x%lx not in allocation table", (unsigned long)guest);
}

static void kernel_pool_init(void) {
    if (g_pool_inited) return;
    size_t total_size = KERNEL_POOL_SIZE + KERNEL_POOL_HEADER_SIZE;

    // Native preserves identity mapping; fidelity modes must exercise the
    // guest-to-backing fault path instead of making guest VAs directly valid.
    void* mapped = NULL;
    if (lwk_address_mode() == LWK_ADDRESS_MODE_NATIVE) {
        mapped = lwk_vm_map((void*)KERNEL_POOL_BASE, total_size,
                            LWK_VM_PROT_RW,
                            LWK_VM_MAP_PRIVATE | LWK_VM_MAP_ANON | LWK_VM_MAP_FIXED_NOREPLACE);
    }
    if (mapped == (void*)KERNEL_POOL_BASE) {
        g_pool_mapped = 1;
        g_pool_ptr = mapped;
        g_pool_inited = 1;
        LOG_INFO("[KERNEL_POOL] MAPPED at guest VA base=0x%lx size=%zuMB",
                 (unsigned long)KERNEL_POOL_BASE, total_size/(1024*1024));
    } else {
        // Fallback: mmap at any address, use a separate backing
        void* backing = lwk_vm_map(NULL, total_size,
                                    LWK_VM_PROT_RW,
                                    LWK_VM_MAP_PRIVATE | LWK_VM_MAP_ANON);
        if (backing) {
            g_pool_mapped = 0;
            g_pool_ptr = backing;
            g_pool_inited = 1;
            LOG_INFO("[KERNEL_POOL] FALLBACK backing=%p size=%zuMB "
                     "(guest VAs not mapped, POOL_REDIR required)",
                     backing, total_size/(1024*1024));
            // Register the backing for translation
            guest_ptr_register_region(KERNEL_POOL_BASE, total_size,
                                      backing, GUEST_REGION_POOL, "kernel_pool");
        }
    }
}

static void* kernel_pool_alloc(size_t size) {
    if (!g_pool_inited) kernel_pool_init();
    if (!g_pool_inited) return NULL;

    size = (size + 15) & ~15ULL; // align to 16
    uint64_t ret = g_pool_next;
    g_pool_next += size;

    if (g_pool_next - KERNEL_POOL_BASE > KERNEL_POOL_SIZE) {
        LOG_ERROR("[KERNEL_POOL] OOM");
        return NULL;
    }

    // Zero-initialize the allocated region
    void* ptr;
    if (g_pool_mapped) {
        ptr = (void*)(uintptr_t)ret;
    } else {
        uintptr_t offset = ret - KERNEL_POOL_BASE;
        ptr = (void*)((uintptr_t)g_pool_ptr + offset);
    }
    memset(ptr, 0, size);

    return (void*)(uintptr_t)ret;
}

// Convert fake kernel address to real address.
// With mapped pool, guest == host (identity).
// With fallback, translate guest VA -> backing offset.
void* kernel_pool_translate(void* addr) {
    if (!g_pool_inited) return addr;
    if (g_pool_mapped) return addr; // identity
    uintptr_t ua = (uintptr_t)addr;
    if (ua >= KERNEL_POOL_BASE && ua < KERNEL_POOL_BASE + KERNEL_POOL_SIZE + KERNEL_POOL_HEADER_SIZE) {
        uintptr_t offset = ua - KERNEL_POOL_BASE;
        return (void*)((uintptr_t)g_pool_ptr + offset);
    }
    return addr;
}

// Translate from signal handler (in test file)
void* pool_kernel_translate(void* addr) {
    return kernel_pool_translate(addr);
}

// Accessors for crash diagnostics and HOST_PTR_LEAK detection
void* kernel_pool_backing_ptr(void) {
    if (!g_pool_inited) return NULL;
    return g_pool_ptr;
}

uint64_t kernel_pool_guest_base(void) {
    return KERNEL_POOL_BASE;
}

size_t kernel_pool_total_size(void) {
    return KERNEL_POOL_SIZE + KERNEL_POOL_HEADER_SIZE;
}

int kernel_pool_is_mapped(void) {
    return g_pool_mapped;
}

void* g_failsink_pool_ptr = NULL;
size_t g_failsink_pool_size = 0;
uint64_t g_failsink_pool_tag = 0;
void* g_failsink_pool_caller = NULL;

__attribute__((ms_abi))
void* ExAllocatePoolWithTag(int PoolType, size_t NumberOfBytes, unsigned long Tag) {
    (void)PoolType;
    TRACE_STUB_ENTER(STUB_EXALLOC, (uint64_t)NumberOfBytes, (uint64_t)Tag);

    if (NumberOfBytes == 0) { TRACE_STUB_EXIT(STUB_EXALLOC, 0); return NULL; }

    // Legacy mode: use host heap calloc (set LWK_POOL_LEGACY_HOST_ADDR=1)
    const char* legacy_env = getenv("LWK_POOL_LEGACY_HOST_ADDR");
    if (legacy_env && atoi(legacy_env) && !lwk_address_mode_is_strict()) {
        void* p = calloc(1, NumberOfBytes);
        if (!p) return NULL;
        char txt[96];
        snprintf(txt, sizeof(txt), "guest=HOST_HEAP host=%p size=%zu tag=0x%08lX",
                 p, NumberOfBytes, (unsigned long)Tag);
        runtime_trace_event("POOL_ALLOC",
            (uintptr_t)NumberOfBytes, (uintptr_t)Tag, 0, 0, (uintptr_t)p, 0, txt);
        TRACE_POOL_ALLOC(p, NumberOfBytes, Tag, __builtin_return_address(0));
        TRACE_STUB_EXIT(STUB_EXALLOC, (uint64_t)(uintptr_t)p);
        return p;
    }

    // Default: allocate from kernel pool (mapped or fallback)
    void* kaddr = kernel_pool_alloc(NumberOfBytes);
    if (!kaddr) { TRACE_STUB_EXIT(STUB_EXALLOC, 0); return NULL; }

    uint64_t guest = (uint64_t)(uintptr_t)kaddr;

    // Track metadata
    pool_track_alloc(guest, NumberOfBytes, (uint64_t)Tag);

    // Log: guest=VA, host=actual pointer (same if mapped, backing if fallback)
    void* host = kernel_pool_translate(kaddr);
    if (lwk_address_space_register(
            guest, host, NumberOfBytes,
            LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
            LWK_REGION_POOL, (uint64_t)Tag, NULL) != 0) {
        LOG_ERROR("[KERNEL_POOL] guest region registration failed guest=0x%lx size=%zu",
                  (unsigned long)guest, NumberOfBytes);
        return NULL;
    }
    (void)lwk_address_space_record_producer(
        guest, host, NumberOfBytes, LWK_REGION_POOL, "ExAllocatePoolWithTag");
    char txt[128];
    snprintf(txt, sizeof(txt), "guest=0x%lx host=%p size=%zu tag=0x%08lX mapped=%d",
             (unsigned long)guest, host, NumberOfBytes, (unsigned long)Tag, g_pool_mapped);
    runtime_trace_event("POOL_ALLOC",
        (uintptr_t)NumberOfBytes, (uintptr_t)Tag, 0, 0, (uintptr_t)kaddr, 0, txt);
    TRACE_POOL_ALLOC(kaddr, NumberOfBytes, Tag, __builtin_return_address(0));
    lwk_pool_mark_allocated(kaddr);

    if (g_dfg_enabled) {
        char label[96], details[256];
        snprintf(label, sizeof(label), "ExAllocatePoolWithTag tag=0x%08lX", (unsigned long)Tag);
        snprintf(details, sizeof(details), "bytes=%zu guest=0x%lx host=%p mapped=%d",
                 NumberOfBytes, (unsigned long)guest, host, g_pool_mapped);
        uint64_t n = dfg_add_node(DFG_NODE_POOL_ALLOC, 0, 0, label, (uint64_t)guest, details);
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

    LOG_INFO("[KERNEL_POOL] tag=0x%lx bytes=%zu guest=0x%lx host=%p mapped=%d",
             (unsigned long)Tag, NumberOfBytes,
             (unsigned long)guest, host, g_pool_mapped);

    // Track FAILSINK pool
    if (Tag == 0x656E6F4E && NumberOfBytes == 104 && !g_failsink_pool_ptr) {
        g_failsink_pool_ptr = kaddr;
        g_failsink_pool_size = NumberOfBytes;
        g_failsink_pool_tag = Tag;
            g_failsink_pool_caller = __builtin_return_address(0);
        if (getenv("LWK_DIAG"))
            fprintf(stderr, "[FAILSINK_POOL_TRACK] ptr=%p size=%zu tag=0x%lx caller=%p\n",
                    kaddr, (size_t)NumberOfBytes, (unsigned long)Tag, g_failsink_pool_caller);
    }

    TRACE_STUB_EXIT(STUB_EXALLOC, (uint64_t)(uintptr_t)kaddr);
    return kaddr;
}

__attribute__((ms_abi))
void* ExAllocatePool(int PoolType, size_t NumberOfBytes) {
    return ExAllocatePoolWithTag(PoolType, NumberOfBytes, 0);
}

__attribute__((ms_abi))
void ExFreePoolWithTag(void* P, unsigned long Tag) {
    (void)Tag;
    if (!P) return;
    ASSERT_ARG_GUEST(P, "ExFreePoolWithTag", "P");
    TRACE_STUB_ENTER(STUB_EXFREE, (uint64_t)(uintptr_t)P, (uint64_t)Tag);

    // Double-free detection
    if (lwk_pool_is_freed(P)) {
        ptr_die((uintptr_t)P, PTR_CLASS_POOL, "ExFreePoolWithTag[DOUBLE_FREE]",
                __FILE__, __LINE__, "ASSERT_OWNED");
    }
    lwk_pool_mark_freed(P);

    TRACE_POOL_FREE(P, __builtin_return_address(0));

    uint64_t gp = (uint64_t)(uintptr_t)P;

    // Track for double-free detection
    pool_track_free(gp);

    // Translate guest -> host (identity if mapped, backing offset if fallback)
    void* host = kernel_pool_translate(P);
    if (host) {
        memset(host, 0, 64);
    }
    (void)lwk_address_space_unregister(gp);
    TRACE_STUB_EXIT(STUB_EXFREE, 0);
}

__attribute__((ms_abi))
void ExFreePool(void* P) {
    if (!P) return;

    uint64_t gp = (uint64_t)(uintptr_t)P;
    pool_track_free(gp);

    void* host = kernel_pool_translate(P);
    if (host) {
        memset(host, 0, 64);
    }
    (void)lwk_address_space_unregister(gp);
}

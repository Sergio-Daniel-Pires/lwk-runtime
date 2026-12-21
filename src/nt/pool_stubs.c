#include "nt/pool_stubs.h"
#include "nt/runtime_event_trace.h"
#include "nt/guest_ptr.h"
#include "runtime/address_space.h"
#include "nt/trace_ring.h"
#include "nt/calling_convention_firewall.h"
#include "nt/object_manager.h"
#include "trace/trace_dfg.h"
#include "runtime/scheduler.h"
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

#define KERNEL_POOL_DEFAULT_BASE UINT64_C(0x700000000000)
#define KERNEL_POOL_DEFAULT_HEADER_SIZE UINT64_C(0x10000)
#define KERNEL_POOL_DEFAULT_SIZE (0x1C000000u) /* 448 MiB; driver allocates two ~128 MiB buffers */

static uint64_t g_pool_base = KERNEL_POOL_DEFAULT_BASE;
static uint64_t g_pool_header_size = KERNEL_POOL_DEFAULT_HEADER_SIZE;
static size_t g_pool_size = KERNEL_POOL_DEFAULT_SIZE;
static uint64_t g_pool_user_base =
    KERNEL_POOL_DEFAULT_BASE + KERNEL_POOL_DEFAULT_HEADER_SIZE;
static uint64_t g_pool_next;
static int g_pool_configured;

static int configure_kernel_pool(void) {
    if (g_pool_configured) return 0;
    const char* base_env = getenv("LWK_POOL_GUEST_BASE");
    const char* size_env = getenv("LWK_POOL_GUEST_SIZE");
    const char* header_env = getenv("LWK_POOL_HEADER_SIZE");
    if (base_env && *base_env) g_pool_base = strtoull(base_env, NULL, 0);
    if (size_env && *size_env) g_pool_size = (size_t)strtoull(size_env, NULL, 0);
    if (header_env && *header_env)
        g_pool_header_size = strtoull(header_env, NULL, 0);
    if (!g_pool_base || !g_pool_size || !g_pool_header_size ||
        (g_pool_base & 0xFFFu) ||
        g_pool_header_size > UINT64_MAX - g_pool_base ||
        (uint64_t)g_pool_size > UINT64_MAX - g_pool_base - g_pool_header_size)
        return -1;
    g_pool_user_base = g_pool_base + g_pool_header_size;
    g_pool_next = g_pool_user_base;
    g_pool_configured = 1;
    return 0;
}

static int   g_pool_mapped   = 0;   // 1 if pool is mmap'd at its guest VA
static void* g_pool_ptr      = NULL; // points to base of pool memory (guest VA if mapped, or backing)
static int   g_pool_inited   = 0;

// Allocation metadata for diagnostics
/* The target driver keeps >512 kernel allocations live at once while it
 * builds its module/export tables (observed peak 516 guest allocations plus
 * host-side stub allocations); 512 exhausted the metadata table and made
 * ExAllocatePoolWithTag return NULL, surfacing as STATUS_NO_MEMORY. */
#define POOL_MAX_ALLOCS 4096
static struct {
    uint64_t guest;
    size_t   requested_size;
    size_t   rounded_size;
    uint64_t tag;
    int      pool_type;
    int      alive;
} g_pool_allocs[POOL_MAX_ALLOCS];
static int g_pool_alloc_count = 0;

static int pool_metadata_available(void) {
    if (g_pool_alloc_count < POOL_MAX_ALLOCS) return 1;
    for (int i = 0; i < g_pool_alloc_count; ++i)
        if (!g_pool_allocs[i].alive) return 1;
    return 0;
}

static int pool_track_alloc(uint64_t guest, size_t requested, size_t rounded,
                            uint64_t tag, int pool_type) {
    int slot = -1;
    for (int i = 0; i < g_pool_alloc_count; ++i) {
        if (!g_pool_allocs[i].alive) { slot = i; break; }
    }
    if (slot < 0 && g_pool_alloc_count < POOL_MAX_ALLOCS)
        slot = g_pool_alloc_count++;
    if (slot < 0) return 0;
    g_pool_allocs[slot].guest = guest;
    g_pool_allocs[slot].requested_size = requested;
    g_pool_allocs[slot].rounded_size = rounded;
    g_pool_allocs[slot].tag = tag;
    g_pool_allocs[slot].pool_type = pool_type;
    g_pool_allocs[slot].alive = 1;
    return 1;
}

static const typeof(g_pool_allocs[0])* pool_metadata(uint64_t guest) {
    for (int i = 0; i < g_pool_alloc_count; ++i)
        if (g_pool_allocs[i].guest == guest) return &g_pool_allocs[i];
    return NULL;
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
    if (configure_kernel_pool() != 0) {
        LOG_ERROR("[KERNEL_POOL] invalid guest arena profile");
        return;
    }
    size_t total_size = (size_t)g_pool_header_size + g_pool_size;

    // Native preserves identity mapping; fidelity modes must exercise the
    // guest-to-backing fault path instead of making guest VAs directly valid.
    // LWK_POOL_DIRECT_MAP=1 opts into identity mapping explicitly for large
    // native-execution workloads (e.g. obfuscated drivers) without changing
    // the default fidelity behavior.
    int direct_map = lwk_address_mode() == LWK_ADDRESS_MODE_NATIVE;
    const char* direct_env = getenv("LWK_POOL_DIRECT_MAP");
    if (direct_env && *direct_env && strcmp(direct_env, "0") != 0)
        direct_map = 1;
    void* mapped = NULL;
    if (direct_map) {
        mapped = lwk_vm_map((void*)(uintptr_t)g_pool_base, total_size,
                            LWK_VM_PROT_RW,
                            LWK_VM_MAP_PRIVATE | LWK_VM_MAP_ANON | LWK_VM_MAP_FIXED_NOREPLACE);
    }
    if (mapped == (void*)(uintptr_t)g_pool_base) {
        g_pool_mapped = 1;
        g_pool_ptr = mapped;
        g_pool_inited = 1;
        LOG_INFO("[KERNEL_POOL] MAPPED at guest VA base=0x%lx size=%zuMB",
                  (unsigned long)g_pool_base, total_size/(1024*1024));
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
            guest_ptr_register_region(g_pool_base, total_size,
                                      backing, GUEST_REGION_POOL, "kernel_pool");
        }
    }
}

static void* kernel_pool_alloc(size_t size, size_t* rounded_out, uint64_t* previous_next) {
    if (!g_pool_inited) kernel_pool_init();
    if (!g_pool_inited) return NULL;

    if (size > SIZE_MAX - 15) return NULL;
    size_t rounded = (size + 15) & ~15ULL;
    uint64_t ret = g_pool_next;
    uint64_t offset = ret - g_pool_base;
    if (offset < g_pool_header_size || offset - g_pool_header_size > g_pool_size ||
        rounded > g_pool_size - (size_t)(offset - g_pool_header_size)) {
        LOG_ERROR("[KERNEL_POOL] OOM");
        return NULL;
    }
    if (previous_next) *previous_next = g_pool_next;
    g_pool_next += rounded;

    // Zero-initialize the allocated region
    void* ptr;
    if (g_pool_mapped) {
        ptr = (void*)(uintptr_t)ret;
    } else {
        uintptr_t offset = ret - g_pool_base;
        ptr = (void*)((uintptr_t)g_pool_ptr + offset);
    }
    memset(ptr, 0, rounded);
    if (rounded_out) *rounded_out = rounded;

    return (void*)(uintptr_t)ret;
}

// Convert fake kernel address to real address.
// With mapped pool, guest == host (identity).
// With fallback, translate guest VA -> backing offset.
void* kernel_pool_translate(void* addr) {
    if (!g_pool_inited) return addr;
    if (g_pool_mapped) return addr; // identity
    uintptr_t ua = (uintptr_t)addr;
    if (ua >= g_pool_base && ua - g_pool_base < g_pool_size + g_pool_header_size) {
        uintptr_t offset = ua - g_pool_base;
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
    if (configure_kernel_pool() != 0) return 0;
    return g_pool_base;
}

size_t kernel_pool_total_size(void) {
    if (configure_kernel_pool() != 0) return 0;
    return g_pool_size + (size_t)g_pool_header_size;
}

int kernel_pool_is_mapped(void) {
    return g_pool_mapped;
}

void* g_failsink_pool_ptr = NULL;
size_t g_failsink_pool_size = 0;
uint64_t g_failsink_pool_tag = 0;
void* g_failsink_pool_caller = NULL;

static void* pool_diag_return(int enabled, SIZE_T size, ULONG tag,
                              void* result, const char* reason) {
    if (enabled)
        fprintf(stderr, "[POOL_CALL_EXIT] size=%zu tag=0x%08lX result=%p reason=%s\n",
                size, (unsigned long)tag, result, reason);
    return result;
}

__attribute__((ms_abi))
void* ExAllocatePoolWithTag(int PoolType, SIZE_T NumberOfBytes, ULONG Tag) {
    const char* diag_env = getenv("LWK_POOL_CALL_DIAG");
    int diag = diag_env && *diag_env && strcmp(diag_env, "0") != 0;
    if (diag)
        fprintf(stderr, "[POOL_CALL_ENTER] size=%zu tag=0x%08lX type=0x%X\n",
                NumberOfBytes, (unsigned long)Tag, (unsigned)PoolType);
    (void)PoolType;
    lwk_scheduler_tick();
    TRACE_STUB_ENTER(STUB_EXALLOC, (uint64_t)NumberOfBytes, (uint64_t)Tag);

    if (NumberOfBytes == 0) {
        TRACE_STUB_EXIT(STUB_EXALLOC, 0);
        return pool_diag_return(diag, NumberOfBytes, Tag, NULL, "zero_size");
    }

    // Legacy mode: use host heap calloc (set LWK_POOL_LEGACY_HOST_ADDR=1)
    const char* legacy_env = getenv("LWK_POOL_LEGACY_HOST_ADDR");
    if (legacy_env && atoi(legacy_env) && !lwk_address_mode_is_strict()) {
        void* p = calloc(1, NumberOfBytes);
        if (!p) {
            return pool_diag_return(diag, NumberOfBytes, Tag, NULL, "host_alloc");
        }
        char txt[96];
        snprintf(txt, sizeof(txt), "guest=HOST_HEAP host=%p size=%zu tag=0x%08lX",
                 p, NumberOfBytes, (unsigned long)Tag);
        runtime_trace_event("POOL_ALLOC",
            (uintptr_t)NumberOfBytes, (uintptr_t)Tag, 0, 0, (uintptr_t)p, 0, txt);
        TRACE_POOL_ALLOC(p, NumberOfBytes, Tag, __builtin_return_address(0));
        TRACE_STUB_EXIT(STUB_EXALLOC, (uint64_t)(uintptr_t)p);
        return pool_diag_return(diag, NumberOfBytes, Tag, p, "host");
    }

    // Default: allocate from kernel pool (mapped or fallback)
    if (!pool_metadata_available()) {
        LOG_ERROR("[KERNEL_POOL] allocation metadata exhausted");
        TRACE_STUB_EXIT(STUB_EXALLOC, 0);
        return pool_diag_return(diag, NumberOfBytes, Tag, NULL, "metadata");
    }
    size_t rounded_size = 0;
    uint64_t previous_next = 0;
    void* kaddr = kernel_pool_alloc(NumberOfBytes, &rounded_size, &previous_next);
    if (!kaddr) {
        TRACE_STUB_EXIT(STUB_EXALLOC, 0);
        return pool_diag_return(diag, NumberOfBytes, Tag, NULL, "pool_alloc");
    }

    uint64_t guest = (uint64_t)(uintptr_t)kaddr;

    // Log: guest=VA, host=actual pointer (same if mapped, backing if fallback)
    void* host = kernel_pool_translate(kaddr);
    if (lwk_address_space_register(
            guest, host, NumberOfBytes,
            LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
            LWK_REGION_POOL, (uint64_t)Tag, NULL) != 0) {
        g_pool_next = previous_next;
        LOG_ERROR("[KERNEL_POOL] guest region registration failed guest=0x%lx size=%zu",
                  (unsigned long)guest, NumberOfBytes);
        TRACE_STUB_EXIT(STUB_EXALLOC, 0);
        return pool_diag_return(diag, NumberOfBytes, Tag, NULL, "region");
    }
    if (!pool_track_alloc(guest, NumberOfBytes, rounded_size, (uint64_t)Tag, PoolType)) {
        (void)lwk_address_space_unregister(guest);
        g_pool_next = previous_next;
        LOG_ERROR("[KERNEL_POOL] allocation metadata exhausted after registration");
        TRACE_STUB_EXIT(STUB_EXALLOC, 0);
        return pool_diag_return(diag, NumberOfBytes, Tag, NULL, "tracking");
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

    LOG_INFO("[KERNEL_POOL] tag=0x%lx bytes=%zu guest=0x%lx host=%p mapped=%d",
             (unsigned long)Tag, NumberOfBytes,
             (unsigned long)guest, host, g_pool_mapped);

    TRACE_STUB_EXIT(STUB_EXALLOC, (uint64_t)(uintptr_t)kaddr);
    return pool_diag_return(diag, NumberOfBytes, Tag, kaddr, "pool");
}

__attribute__((ms_abi))
void* ExAllocatePool(int PoolType, size_t NumberOfBytes) {
    return ExAllocatePoolWithTag(PoolType, NumberOfBytes, 0);
}

// Diagnostic contract probe (LWK_TRACE_FREE_RAX=1).
//
// ExFreePoolWithTag is declared void, so its return register is architecturally
// undefined.  The target driver's obfuscated code nonetheless propagates rax
// after the call, so what the harness happens to leave there becomes
// guest-visible state.  This probe captures rax at the last statement of the
// stub and restores it, so the observation does not itself perturb the caller.
static uint64_t g_free_rax_last = 0;
static uint64_t g_free_rax_probe_count = 0;

uint64_t lwk_free_rax_last(void) { return g_free_rax_last; }
uint64_t lwk_free_rax_probe_count(void) { return g_free_rax_probe_count; }

static int free_rax_probe_enabled(void) {
    static int enabled = -1;
    if (enabled < 0) {
        const char* env = getenv("LWK_TRACE_FREE_RAX");
        enabled = (env && atoi(env)) ? 1 : 0;
    }
    return enabled;
}

static void free_rax_probe(uint64_t rax_now, uint64_t host, uint64_t guest,
                           const char* path) {
    g_free_rax_last = rax_now;
    ++g_free_rax_probe_count;
    /* Direct stderr, not LOG_WARN: the target harness mutes the log during
     * driver execution (log_mute(1) around exercise_target_guest_code_cpu), so
     * LOG_* diagnostics would be silently dropped exactly when they matter. */
    fprintf(stderr, "[FREE_RAX] path=%s rax=0x%lx host=0x%lx guest=0x%lx\n",
            path, (unsigned long)rax_now, (unsigned long)host,
            (unsigned long)guest);
}

#ifndef _WIN32
#define FREE_RAX_CAPTURE(var) \
    __asm__ volatile("movq %%rax, %0" : "=m"(var))
#define FREE_RAX_RESTORE(var) \
    __asm__ volatile("movq %0, %%rax" : : "m"(var))
#else
#define FREE_RAX_CAPTURE(var) ((var) = 0)
#define FREE_RAX_RESTORE(var) ((void)(var))
#endif

__attribute__((ms_abi))
void lwk_exfree_body(void* P, ULONG Tag) {
    (void)Tag;
    if (free_rax_probe_enabled())
        fprintf(stderr, "[FREE_ENTRY] P=0x%lx Tag=0x%lX\n",
                (unsigned long)(uintptr_t)P, (unsigned long)Tag);
    if (!P) return;
    ASSERT_ARG_GUEST(P, "ExFreePoolWithTag", "P");
    TRACE_STUB_ENTER(STUB_EXFREE, (uint64_t)(uintptr_t)P, (uint64_t)Tag);

    const typeof(g_pool_allocs[0])* allocation = pool_metadata((uint64_t)(uintptr_t)P);
    if (!allocation || !allocation->alive) {
        LOG_ERROR("[POOL_FREE_INVALID] guest=0x%lx", (unsigned long)(uintptr_t)P);
        TRACE_STUB_EXIT(STUB_EXFREE, 0);
        if (free_rax_probe_enabled()) {
            uint64_t rax_now;
            FREE_RAX_CAPTURE(rax_now);
            free_rax_probe(rax_now, 0, (uint64_t)(uintptr_t)P, "invalid");
        }
        return;
    }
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
    if (host && getenv("LWK_POOL_POISON"))
        memset(host, 0xDD, allocation->rounded_size);
    (void)lwk_address_space_unregister(gp);
    TRACE_STUB_EXIT(STUB_EXFREE, 0);

    if (free_rax_probe_enabled()) {
        uint64_t rax_now;
        FREE_RAX_CAPTURE(rax_now);
        free_rax_probe(rax_now, (uint64_t)(uintptr_t)host, gp, "valid");
    }
}

/* ABI call gate for VOID stubs (isolation, P1/P3).
 *
 * ExFreePoolWithTag is VOID: it contracts no return value and rax/rcx/rdx/r8-r11
 * are volatile. The reference oracle (Kernemul) nevertheless preserves the whole
 * GPR file across this call -- measured A==D at 0x6932/0x6938 for all 12 GPRs --
 * and the target driver's obfuscated code consumes those registers afterwards.
 *
 * A C body cannot do this: with -fstack-protector the canary check loads the
 * canary into %rax and xors it with %fs:0x28 immediately before `ret`, destroying
 * any restore performed in C (verified in the object code at 4fac8/4facf).
 * Hence a naked gate: push every GPR, run the C body, pop them back.
 *
 * Stack alignment: at entry rsp%16==8; pushing 11 GPRs (88 bytes) leaves rsp%16==0,
 * which is the alignment `call` requires.
 */
__attribute__((ms_abi, naked))
void ExFreePoolWithTag(void* P, ULONG Tag) {
    (void)P; (void)Tag;
    __asm__ volatile(
        "push %rax\n\t"
        "push %rbx\n\t"
        "push %rcx\n\t"
        "push %rdx\n\t"
        "push %rsi\n\t"
        "push %rdi\n\t"
        "push %rbp\n\t"
        "push %r8\n\t"
        "push %r9\n\t"
        "push %r10\n\t"
        "push %r11\n\t"
        "call lwk_exfree_body\n\t"
        "pop %r11\n\t"
        "pop %r10\n\t"
        "pop %r9\n\t"
        "pop %r8\n\t"
        "pop %rbp\n\t"
        "pop %rdi\n\t"
        "pop %rsi\n\t"
        "pop %rdx\n\t"
        "pop %rcx\n\t"
        "pop %rbx\n\t"
        "pop %rax\n\t"
        "ret\n\t");
}

__attribute__((ms_abi))
void ExFreePool(void* P) {
    if (!P) return;

    uint64_t gp = (uint64_t)(uintptr_t)P;
    const typeof(g_pool_allocs[0])* allocation = pool_metadata(gp);
    if (!allocation || !allocation->alive) {
        LOG_ERROR("[POOL_FREE_INVALID] guest=0x%lx", (unsigned long)gp);
        return;
    }
    pool_track_free(gp);

    void* host = kernel_pool_translate(P);
    if (host && getenv("LWK_POOL_POISON"))
        memset(host, 0xDD, allocation->rounded_size);
    (void)lwk_address_space_unregister(gp);
}

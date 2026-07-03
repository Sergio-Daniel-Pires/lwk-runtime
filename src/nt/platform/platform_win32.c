#include "nt/platform/platform.h"

#ifdef _WIN32

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <setjmp.h>
#include <stdint.h>
#include <string.h>

#include "nt/runtime_trace.h"
#include "nt/trace_ring.h"
#include "nt/kuser_shared_data.h"
#include "nt/structured_log.h"

// Guest image bounds (set by the harness when available)
extern uintptr_t g_bp_image_base;
extern uintptr_t g_bp_image_end;

static volatile LONG g_veh_installed = 0;
static volatile LONG g_in_veh = 0;
static volatile LONG g_kuser_fixups = 0;

DWORD lwk_win32_protect_from_lwk(int prot) {
    int r = (prot & PROT_READ) != 0;
    int w = (prot & PROT_WRITE) != 0;
    int x = (prot & PROT_EXEC) != 0;

    if (!r && !w && !x) return PAGE_NOACCESS;
    if (x && w) return PAGE_EXECUTE_READWRITE;
    if (x && r) return PAGE_EXECUTE_READ;
    if (x) return PAGE_EXECUTE;
    if (w) return PAGE_READWRITE;
    if (r) return PAGE_READONLY;
    return PAGE_NOACCESS;
}

// PAGE_GUARD watchpoint (single active watch for now)
typedef struct {
    void* page;
    size_t page_len;
    void* watched;
    size_t watched_len;
    const char* name;
    DWORD old_protect;
    volatile LONG armed;
    volatile LONG pending_rearm;
} win32_guard_watch_t;

static win32_guard_watch_t g_guard_watch;

static size_t page_size_cached(void) {
    static size_t ps = 0;
    if (ps) return ps;
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    ps = (size_t)si.dwPageSize;
    return ps ? ps : 4096;
}

static void* page_floor(void* p) {
    size_t ps = page_size_cached();
    uintptr_t v = (uintptr_t)p;
    return (void*)(v & ~(uintptr_t)(ps - 1));
}

int lwk_win32_watch_range_guard(void* addr, size_t len, const char* name) {
    if (!addr || len == 0) return -1;

    size_t ps = page_size_cached();
    uintptr_t start = (uintptr_t)page_floor(addr);
    uintptr_t end = (uintptr_t)addr + len;
    uintptr_t end_page = (end + ps - 1) & ~(uintptr_t)(ps - 1);

    g_guard_watch.page = (void*)start;
    g_guard_watch.page_len = (size_t)(end_page - start);
    g_guard_watch.watched = addr;
    g_guard_watch.watched_len = len;
    g_guard_watch.name = name ? name : "<unnamed>";
    g_guard_watch.old_protect = 0;
    InterlockedExchange(&g_guard_watch.pending_rearm, 0);

    DWORD old = 0;
    if (!VirtualProtect(g_guard_watch.page, (SIZE_T)g_guard_watch.page_len,
                        lwk_win32_protect_from_lwk(PROT_READ | PROT_WRITE) | PAGE_GUARD, &old)) {
        InterlockedExchange(&g_guard_watch.armed, 0);
        return -1;
    }
    g_guard_watch.old_protect = old;
    InterlockedExchange(&g_guard_watch.armed, 1);

    {
        char kv[512];
        snprintf(kv, sizeof(kv), "\"name\":\"%s\",\"page\":\"0x%llx\",\"page_len\":%llu,\"addr\":\"0x%llx\",\"len\":%llu",
                 g_guard_watch.name,
                 (unsigned long long)(uintptr_t)g_guard_watch.page,
                 (unsigned long long)g_guard_watch.page_len,
                 (unsigned long long)(uintptr_t)g_guard_watch.watched,
                 (unsigned long long)g_guard_watch.watched_len);
        lwk_structured_emit("WATCH_ARM", kv);
    }

    return 0;
}

void lwk_win32_watch_clear(void) {
    if (InterlockedCompareExchange(&g_guard_watch.armed, 0, 0) == 0) return;

    DWORD old = 0;
    // Best-effort restore; if it fails, just disarm.
    (void)VirtualProtect(g_guard_watch.page, (SIZE_T)g_guard_watch.page_len,
                         g_guard_watch.old_protect ? g_guard_watch.old_protect : lwk_win32_protect_from_lwk(PROT_READ | PROT_WRITE),
                         &old);

    InterlockedExchange(&g_guard_watch.armed, 0);
    InterlockedExchange(&g_guard_watch.pending_rearm, 0);
    memset(&g_guard_watch, 0, sizeof(g_guard_watch));
}

// Single-step status provenance (TF-based watcher)
static volatile LONG g_status_watch_enabled = 0;
static uint32_t g_status_watch_value = 0;
static volatile LONG g_status_watch_hit = 0;
static uint64_t g_status_watch_last_rax = 0;
static uint32_t g_status_watch_regmask = 0; // 0 => all

static const char* g_status_watch_first_reg = NULL;
static uint32_t g_status_watch_first_old32 = 0;
static uint32_t g_status_watch_first_new32 = 0;
static uint64_t g_status_watch_first_rip = 0;
static uint64_t g_status_watch_first_bytes = 0;

// Optional: focus on a specific instruction window for deeper provenance.
static uintptr_t g_status_watch_target_off = 0; // image offset to watch (0 => disabled)
static volatile LONG g_status_watch_slot_active = 0;
static uint64_t g_status_watch_slot_addr = 0;
static uint64_t g_status_watch_slot_val = 0;
static uint64_t g_status_watch_rcx_before = 0;
static uint64_t g_status_watch_rcx_after = 0;
static uint64_t g_status_watch_r11_after_not = 0;
static uint64_t g_status_watch_prev_rip = 0;

// Once slot_addr is known, we can keep single-stepping and try to identify
// the exact instruction that wrote it (limited decoder for [rsp+disp]).
static volatile LONG g_status_watch_find_writer = 0;
static uint64_t g_status_watch_writer_seen_val = 0;
static uint64_t g_status_watch_writer_rip = 0;
static uint64_t g_status_watch_writer_bytes = 0;
static uint64_t g_status_watch_writer_rsp = 0;
static uint64_t g_status_watch_writer_val_after = 0;

typedef struct {
    uint64_t rip;
    uint32_t off;
    uint64_t rsp;
    int32_t  disp;
    uint64_t ea;
    uint64_t val_after;
} slot_store_event_t;

#define SLOT_STORE_RING_SIZE 16384
static slot_store_event_t g_slot_store_ring[SLOT_STORE_RING_SIZE];
static uint32_t g_slot_store_head = 0;

static void slot_store_ring_put(uint64_t rip, uint32_t off, uint64_t rsp, int32_t disp, uint64_t ea, uint64_t val_after) {
    uint32_t idx = g_slot_store_head++ % SLOT_STORE_RING_SIZE;
    g_slot_store_ring[idx].rip = rip;
    g_slot_store_ring[idx].off = off;
    g_slot_store_ring[idx].rsp = rsp;
    g_slot_store_ring[idx].disp = disp;
    g_slot_store_ring[idx].ea = ea;
    g_slot_store_ring[idx].val_after = val_after;
}

// Track last-seen low32 values for register provenance.
static uint32_t g_status_watch_last_r11 = 0;
static uint32_t g_status_watch_last_r10 = 0;
static uint32_t g_status_watch_last_r12 = 0;
static uint32_t g_status_watch_last_r8  = 0;
static uint32_t g_status_watch_last_r9  = 0;
static uint32_t g_status_watch_last_rcx = 0;
static uint32_t g_status_watch_last_rdx = 0;
static uint32_t g_status_watch_last_rbx = 0;
static uint32_t g_status_watch_last_rsi = 0;
static uint32_t g_status_watch_last_rdi = 0;
static uint32_t g_status_watch_last_r13 = 0;
static uint32_t g_status_watch_last_r14 = 0;
static uint32_t g_status_watch_last_r15 = 0;

// Track R8 writes so we can answer: "who fed [rsp+0xd8]?".
static uint64_t g_status_watch_last_r8_full = 0;
static uint64_t g_status_watch_r8_last_change_rip = 0;
static uint64_t g_status_watch_r8_last_change_bytes = 0;
static uint64_t g_status_watch_r8_last_old = 0;
static uint64_t g_status_watch_r8_last_new = 0;

static uint64_t g_status_watch_last_rdi_full = 0;

// Forward decls used by early diagnostic helpers.
static void veh_write(const char* s);
static void veh_writef(const char* fmt, ...);

typedef struct rdi_change_event_t {
    uint64_t rip;
    uint32_t off;
    uint64_t bytes;
    uint64_t old_v;
    uint64_t new_v;
} rdi_change_event_t;

typedef struct rdx_change_event_t {
    uint64_t rip;
    uint32_t off;
    uint64_t bytes;
    uint64_t old_v;
    uint64_t new_v;
} rdx_change_event_t;

#define RDX_CHANGE_RING_SIZE 256
static rdx_change_event_t g_rdx_change_ring[RDX_CHANGE_RING_SIZE];
static volatile LONG g_rdx_change_head = 0;
static uint64_t g_status_watch_last_rdx_full = 0;

static void rdx_change_ring_put(uint64_t rip, uint32_t off, uint64_t bytes, uint64_t old_v, uint64_t new_v) {
    LONG idx = InterlockedIncrement(&g_rdx_change_head);
    rdx_change_event_t* e = &g_rdx_change_ring[(uint32_t)idx % RDX_CHANGE_RING_SIZE];
    e->rip = rip;
    e->off = off;
    e->bytes = bytes;
    e->old_v = old_v;
    e->new_v = new_v;
}

static void rdx_change_ring_dump(int max) {
    int n = max;
    if (n <= 0) n = 32;
    if (n > RDX_CHANGE_RING_SIZE) n = RDX_CHANGE_RING_SIZE;

    LONG head = InterlockedCompareExchange(&g_rdx_change_head, 0, 0);
    for (int i = 0; i < n; i++) {
        uint32_t idx = (uint32_t)(head - i);
        const rdx_change_event_t* e = &g_rdx_change_ring[idx % RDX_CHANGE_RING_SIZE];
        if (!e->rip) continue;
        veh_writef("RDX_CHANGE[%d] off=0x%08x rip=0x%016llx bytes=0x%016llx old=0x%016llx new=0x%016llx\n",
                   i,
                   (unsigned)e->off,
                   (unsigned long long)e->rip,
                   (unsigned long long)e->bytes,
                   (unsigned long long)e->old_v,
                   (unsigned long long)e->new_v);
    }
}

#define RDI_CHANGE_RING_SIZE 256
static rdi_change_event_t g_rdi_change_ring[RDI_CHANGE_RING_SIZE];
static volatile LONG g_rdi_change_head = 0;

static void rdi_change_ring_put(uint64_t rip, uint32_t off, uint64_t bytes, uint64_t old_v, uint64_t new_v) {
    LONG idx = InterlockedIncrement(&g_rdi_change_head);
    rdi_change_event_t* e = &g_rdi_change_ring[(uint32_t)idx % RDI_CHANGE_RING_SIZE];
    e->rip = rip;
    e->off = off;
    e->bytes = bytes;
    e->old_v = old_v;
    e->new_v = new_v;
}

static void rdi_change_ring_dump(int max) {
    int n = max;
    if (n <= 0) n = 32;
    if (n > RDI_CHANGE_RING_SIZE) n = RDI_CHANGE_RING_SIZE;

    LONG head = InterlockedCompareExchange(&g_rdi_change_head, 0, 0);
    for (int i = 0; i < n; i++) {
        uint32_t idx = (uint32_t)(head - i);
        const rdi_change_event_t* e = &g_rdi_change_ring[idx % RDI_CHANGE_RING_SIZE];
        if (!e->rip) continue;
        veh_writef("RDI_CHANGE[%d] off=0x%08x rip=0x%016llx bytes=0x%016llx old=0x%016llx new=0x%016llx\n",
                   i,
                   (unsigned)e->off,
                   (unsigned long long)e->rip,
                   (unsigned long long)e->bytes,
                   (unsigned long long)e->old_v,
                   (unsigned long long)e->new_v);
    }
}

static uint64_t g_status_watch_target_hit_off = 0;

static volatile LONG g_status_watch_bypass_slot_d8 = 0;

// Gate provenance: pop/add sequence feeding RDI before masking.
static uint64_t g_gate_pop_rsp = 0;
static uint64_t g_gate_pop_val = 0;

static uint64_t g_gate_orig_rdx = 0;
static uint64_t g_gate_orig_rdx_rip = 0;

static uint64_t g_gate_x_stack_addr = 0;
static uint64_t g_gate_x_stack_val = 0;
static uint64_t g_gate_x_load_rip = 0;

typedef struct r8_change_event_t {
    uint64_t rip;
    uint32_t off;
    uint64_t bytes;
    uint64_t old_v;
    uint64_t new_v;
} r8_change_event_t;

#define R8_CHANGE_RING_SIZE 256
static r8_change_event_t g_r8_change_ring[R8_CHANGE_RING_SIZE];
static volatile LONG g_r8_change_head = 0;

static void r8_change_ring_put(uint64_t rip, uint32_t off, uint64_t bytes, uint64_t old_v, uint64_t new_v) {
    LONG idx = InterlockedIncrement(&g_r8_change_head);
    r8_change_event_t* e = &g_r8_change_ring[(uint32_t)idx % R8_CHANGE_RING_SIZE];
    e->rip = rip;
    e->off = off;
    e->bytes = bytes;
    e->old_v = old_v;
    e->new_v = new_v;
}

static void r8_change_ring_dump(int max) {
    int n = max;
    if (n <= 0) n = 32;
    if (n > R8_CHANGE_RING_SIZE) n = R8_CHANGE_RING_SIZE;

    LONG head = InterlockedCompareExchange(&g_r8_change_head, 0, 0);
    for (int i = 0; i < n; i++) {
        uint32_t idx = (uint32_t)(head - i);
        const r8_change_event_t* e = &g_r8_change_ring[idx % R8_CHANGE_RING_SIZE];
        if (!e->rip) continue;
        veh_writef("R8_CHANGE[%d] off=0x%08x rip=0x%016llx bytes=0x%016llx old=0x%016llx new=0x%016llx\n",
                   i,
                   (unsigned)e->off,
                   (unsigned long long)e->rip,
                   (unsigned long long)e->bytes,
                   (unsigned long long)e->old_v,
                   (unsigned long long)e->new_v);
    }
}

void lwk_windows_status_watch_configure(uint32_t status, int enabled) {
    g_status_watch_value = status;
    InterlockedExchange(&g_status_watch_hit, 0);
    g_status_watch_last_rax = 0;
    g_status_watch_last_r11 = 0;
    g_status_watch_last_r10 = 0;
    g_status_watch_last_r12 = 0;
    g_status_watch_last_r8  = 0;
    g_status_watch_last_r9  = 0;
    g_status_watch_last_rcx = 0;
    g_status_watch_last_rdx = 0;
    g_status_watch_last_rbx = 0;
    g_status_watch_last_rsi = 0;
    g_status_watch_last_rdi = 0;
    g_status_watch_last_r13 = 0;
    g_status_watch_last_r14 = 0;
    g_status_watch_last_r15 = 0;
    g_status_watch_first_reg = NULL;
    g_status_watch_first_old32 = 0;
    g_status_watch_first_new32 = 0;
    g_status_watch_first_rip = 0;
    g_status_watch_first_bytes = 0;
    g_status_watch_last_r8_full = 0;
    g_status_watch_r8_last_change_rip = 0;
    g_status_watch_r8_last_change_bytes = 0;
    g_status_watch_r8_last_old = 0;
    g_status_watch_r8_last_new = 0;
    g_status_watch_last_rdi_full = 0;
    g_status_watch_last_rdx_full = 0;
    // Reset the R8 change ring.
    memset(g_r8_change_ring, 0, sizeof(g_r8_change_ring));
    InterlockedExchange(&g_r8_change_head, 0);
    // Reset the RDI change ring.
    memset(g_rdi_change_ring, 0, sizeof(g_rdi_change_ring));
    InterlockedExchange(&g_rdi_change_head, 0);
    // Reset the RDX change ring.
    memset(g_rdx_change_ring, 0, sizeof(g_rdx_change_ring));
    InterlockedExchange(&g_rdx_change_head, 0);
    g_gate_pop_rsp = 0;
    g_gate_pop_val = 0;
    g_gate_orig_rdx = 0;
    g_gate_orig_rdx_rip = 0;
    g_gate_x_stack_addr = 0;
    g_gate_x_stack_val = 0;
    g_gate_x_load_rip = 0;
    InterlockedExchange(&g_status_watch_enabled, enabled ? 1 : 0);
}

void lwk_windows_status_watch_set_regmask(uint32_t reg_mask) {
    g_status_watch_regmask = reg_mask;
}

void lwk_windows_status_watch_set_target_off(uint32_t image_off) {
    g_status_watch_target_off = (uintptr_t)image_off;
    InterlockedExchange(&g_status_watch_slot_active, 0);
    InterlockedExchange(&g_status_watch_find_writer, 0);
    g_status_watch_slot_addr = 0;
    g_status_watch_prev_rip = 0;
    g_status_watch_writer_seen_val = 0;
    g_status_watch_target_hit_off = 0;
}

void lwk_windows_status_watch_set_bypass_slot_d8(int enabled) {
    InterlockedExchange(&g_status_watch_bypass_slot_d8, enabled ? 1 : 0);
}

static int streq(const char* a, const char* b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        if (*a != *b) return 0;
        a++; b++;
    }
    return *a == 0 && *b == 0;
}

// Minimal x86-64 decoder for writes to [rsp+disp].
// Returns 1 if it thinks the instruction at ip writes to slot_addr.
static int insn_writes_rsp_disp(const uint8_t* ip, uint64_t slot_addr, uint64_t rsp_at_exec, uint32_t* out_disp, int* out_width) {
    if (!ip || !out_disp || !out_width) return 0;
    *out_disp = 0;
    *out_width = 0;

    // Handle optional REX prefix.
    int idx = 0;
    uint8_t b0 = ip[idx];
    if (b0 >= 0x40 && b0 <= 0x4F) {
        idx++;
        b0 = ip[idx];
    }

    // Opcode: 0x89 (mov r/m64, r64) or 0xC7 (mov r/m64, imm32)
    uint8_t opc = b0;
    if (opc != 0x89 && opc != 0xC7) return 0;
    idx++;

    uint8_t modrm = ip[idx++];
    uint8_t mod = (modrm >> 6) & 3;
    uint8_t rm  = modrm & 7;

    // We only handle rm==4 => SIB, base==RSP (4) with no index.
    if (rm != 4) return 0;
    uint8_t sib = ip[idx++];
    uint8_t base = sib & 7;
    if (base != 4) return 0; // not RSP

    // Displacement
    int32_t disp = 0;
    if (mod == 1) {
        disp = (int8_t)ip[idx++];
    } else if (mod == 2) {
        memcpy(&disp, ip + idx, 4);
        idx += 4;
    } else {
        // mod==0, base==RSP => disp=0
        disp = 0;
    }

    uint64_t ea = rsp_at_exec + (int64_t)disp;
    if (ea != slot_addr) return 0;

    *out_disp = (uint32_t)disp;
    *out_width = 8;
    return 1;
}

static int insn_writes_rsp_anydisp(const uint8_t* ip, uint64_t rsp_at_exec, int32_t* out_disp, int* out_width) {
    if (!ip || !out_disp || !out_width) return 0;
    *out_disp = 0;
    *out_width = 0;

    int idx = 0;
    uint8_t b0 = ip[idx];
    if (b0 >= 0x40 && b0 <= 0x4F) {
        idx++;
        b0 = ip[idx];
    }
    uint8_t opc = b0;
    if (opc != 0x89 && opc != 0xC7) return 0;
    idx++;
    uint8_t modrm = ip[idx++];
    uint8_t mod = (modrm >> 6) & 3;
    uint8_t rm  = modrm & 7;
    if (rm != 4) return 0;
    uint8_t sib = ip[idx++];
    uint8_t base = sib & 7;
    if (base != 4) return 0;
    int32_t disp = 0;
    if (mod == 1) {
        disp = (int8_t)ip[idx++];
    } else if (mod == 2) {
        memcpy(&disp, ip + idx, 4);
        idx += 4;
    } else {
        disp = 0;
    }
    (void)rsp_at_exec;
    *out_disp = disp;
    *out_width = 8;
    return 1;
}

static void lwk_platform_win32_ensure_init(void) {
    // Keep this extremely small; it may run in early startup paths.
    lwk_windows_install_veh();
}

static void veh_write(const char* s) {
    if (!s) return;
    DWORD written = 0;
    size_t len = 0;
    while (s[len]) len++;
    WriteFile(GetStdHandle(STD_ERROR_HANDLE), s, (DWORD)len, &written, NULL);
}

static void veh_writef(const char* fmt, ...) {
    if (!fmt) return;
    char buf[512];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);
    buf[sizeof(buf) - 1] = 0;
    veh_write(buf);
}

static void veh_write_hex64(uint64_t v) {
    char buf[2 + 16 + 2];
    static const char* h = "0123456789abcdef";
    buf[0] = '0'; buf[1] = 'x';
    for (int i = 0; i < 16; i++) {
        buf[2 + i] = h[(v >> ((15 - i) * 4)) & 0xF];
    }
    buf[18] = '\n';
    buf[19] = 0;
    veh_write(buf);
}

static void veh_write_kv_hex64(const char* key, uint64_t v) {
    veh_write("  ");
    veh_write(key);
    veh_write("=");
    // inline hex without allocating
    char buf[2 + 16 + 1];
    static const char* h = "0123456789abcdef";
    buf[0] = '0'; buf[1] = 'x';
    for (int i = 0; i < 16; i++) buf[2 + i] = h[(v >> ((15 - i) * 4)) & 0xF];
    buf[18] = 0;
    veh_write(buf);
    veh_write("\n");
}

static void veh_write_kv_str(const char* key, const char* val) {
    veh_write("  ");
    veh_write(key);
    veh_write("=");
    veh_write(val ? val : "<null>");
    veh_write("\n");
}

static const char* veh_access_kind(uint64_t info0) {
    switch (info0) {
        case 0: return "READ";
        case 1: return "WRITE";
        case 8: return "EXEC";
        default: return "UNKNOWN";
    }
}

LONG CALLBACK lwk_windows_exception_handler(EXCEPTION_POINTERS* ep) {
    if (!ep || !ep->ExceptionRecord || !ep->ContextRecord) return EXCEPTION_CONTINUE_SEARCH;

    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code != EXCEPTION_ACCESS_VIOLATION &&
        code != EXCEPTION_GUARD_PAGE &&
        code != EXCEPTION_ILLEGAL_INSTRUCTION &&
        code != EXCEPTION_BREAKPOINT &&
        code != EXCEPTION_SINGLE_STEP) {
        return EXCEPTION_CONTINUE_SEARCH;
    }

    CONTEXT* ctx = ep->ContextRecord;

    // PAGE_GUARD rearm is independent of the status watcher.
    if (code == EXCEPTION_SINGLE_STEP &&
        InterlockedCompareExchange(&g_guard_watch.pending_rearm, 0, 0) != 0 &&
        InterlockedCompareExchange(&g_guard_watch.armed, 0, 0) != 0) {
        DWORD old = 0;
        if (VirtualProtect(g_guard_watch.page, (SIZE_T)g_guard_watch.page_len,
                           lwk_win32_protect_from_lwk(PROT_READ | PROT_WRITE) | PAGE_GUARD, &old)) {
            InterlockedExchange(&g_guard_watch.pending_rearm, 0);
            {
                char kv[256];
                snprintf(kv, sizeof(kv), "\"name\":\"%s\"", g_guard_watch.name ? g_guard_watch.name : "<unnamed>");
                lwk_structured_emit("WATCH_REARM", kv);
            }
        }

        // One-shot: disable TF after rearming.
        ctx->EFlags &= ~0x100;
        return EXCEPTION_CONTINUE_EXECUTION;
    }

    // TF-based single-step provenance: keep this before g_in_veh so it remains cheap.
    if (code == EXCEPTION_SINGLE_STEP && InterlockedCompareExchange(&g_status_watch_enabled, 0, 0) != 0) {
        uint64_t rip = (uint64_t)ctx->Rip;
        int rip_in_guest = (g_bp_image_base && g_bp_image_end && rip >= g_bp_image_base && rip < g_bp_image_end);

        if (rip_in_guest) {
            uint64_t bytes = 0;
            memcpy(&bytes, (void*)(uintptr_t)rip, sizeof(bytes));

            uint32_t off32 = (uint32_t)(rip - g_bp_image_base);

            // Experimental bypass: force the stack gate [rsp+0xd8] to 0 by zeroing R8 before
            // it is masked/stored in the target_driver sequence.
            if (InterlockedCompareExchange(&g_status_watch_bypass_slot_d8, 0, 0) != 0) {
                if (off32 == 0x304AA73u || off32 == 0x304AA77u) {
                    ctx->R8 = 0;
                }
            }

            // Decode the *previous executed* instruction (RIP points to the next instruction at
            // EXCEPTION_SINGLE_STEP). We keep a ring of stack-slot stores so we can later answer
            // "who last wrote [rsp+X] before we reached target_off?".
            uint64_t prev = g_status_watch_prev_rip;
            if (prev && prev >= g_bp_image_base && prev < g_bp_image_end) {
                uint8_t ib[16];
                memset(ib, 0, sizeof(ib));
                memcpy(ib, (void*)(uintptr_t)prev, sizeof(ib));

                // Capture the value popped into RDX at image+0x304A76E (feeds the later gate).
                {
                    uint32_t prev_off32 = (uint32_t)(prev - g_bp_image_base);
                    if (prev_off32 == 0x304A76Eu) {
                        // At this point (after pop), RSP has already been incremented by 8.
                        uint64_t popped_addr = (uint64_t)ctx->Rsp - 8u;
                        uint64_t popped_val = 0;
                        memcpy(&popped_val, (void*)(uintptr_t)popped_addr, sizeof(popped_val));
                        g_gate_pop_rsp = popped_addr;
                        g_gate_pop_val = popped_val;
                    }
                }

                // The gate routine is reached via a trampoline that ends with `jmp rdx`.
                // Capture the jump target and a small stack window at that point.
                {
                    uint32_t prev_off32 = (uint32_t)(prev - g_bp_image_base);
                    if (prev_off32 == 0x304A6F4u) {
                        veh_write("\n[GATE_TRAMPOLINE_JMP]\n");
                        veh_write_kv_hex64("rip", prev);
                        veh_write_kv_hex64("image_off", (uint64_t)prev_off32);
                        veh_write_kv_hex64("jmp_target_rdx", (uint64_t)ctx->Rdx);
                        if ((uint64_t)ctx->Rdx >= g_bp_image_base && (uint64_t)ctx->Rdx < g_bp_image_end) {
                            veh_write_kv_hex64("jmp_target_off", (uint64_t)ctx->Rdx - g_bp_image_base);
                        }
                        veh_write_kv_hex64("rsp", (uint64_t)ctx->Rsp);

                        // Dump the top of the stack (8 qwords) so we can see if a fake return/shadow exists.
                        for (uint32_t i = 0; i < 8; i++) {
                            uint64_t v = 0;
                            uint64_t addr = (uint64_t)ctx->Rsp + (uint64_t)i * 8u;
                            memcpy(&v, (void*)(uintptr_t)addr, sizeof(v));
                            char key[32];
                            snprintf(key, sizeof(key), "stk_%u", (unsigned)i);
                            veh_write_kv_hex64(key, v);
                        }
                    }
                }

                // Capture the original RDX input to the gate sequence.
                // image+0x304A74F: mov r8, rdx (we treat RDX here as the gate input X)
                {
                    uint32_t prev_off32 = (uint32_t)(prev - g_bp_image_base);
                    if (prev_off32 == 0x304A74Fu) {
                        g_gate_orig_rdx = (uint64_t)ctx->Rdx;
                        g_gate_orig_rdx_rip = prev;
                    }
                }

                // Capture where X was loaded from: image+0x304A737 is `mov rdx, [rsp+0x548]`.
                {
                    uint32_t prev_off32 = (uint32_t)(prev - g_bp_image_base);
                    if (prev_off32 == 0x304A737u) {
                        uint64_t addr = (uint64_t)ctx->Rsp + 0x548u;
                        uint64_t val = 0;
                        memcpy(&val, (void*)(uintptr_t)addr, sizeof(val));
                        g_gate_x_stack_addr = addr;
                        g_gate_x_stack_val = val;
                        g_gate_x_load_rip = prev;
                    }
                }

                // Only do this extra decode work when the deep provenance target is enabled.
                if (g_status_watch_target_off != 0) {
                    int32_t disp_s = 0;
                    int w = 0;
                    if (insn_writes_rsp_anydisp(ib, (uint64_t)ctx->Rsp, &disp_s, &w)) {
                        uint64_t ea = (uint64_t)ctx->Rsp + (int64_t)disp_s;
                        uint64_t now = 0;
                        memcpy(&now, (void*)(uintptr_t)ea, sizeof(now));
                        slot_store_ring_put(prev, (uint32_t)(prev - g_bp_image_base), (uint64_t)ctx->Rsp, disp_s, ea, now);
                    }
                }

                // If we are hunting the writer, check whether this instruction wrote the target slot.
                if (InterlockedCompareExchange(&g_status_watch_find_writer, 0, 0) != 0) {
                    uint32_t disp = 0;
                    int width = 0;
                    if (g_status_watch_slot_addr &&
                        insn_writes_rsp_disp(ib, g_status_watch_slot_addr, (uint64_t)ctx->Rsp, &disp, &width)) {
                        // Read the value currently in the slot (post-write).
                        uint64_t now = 0;
                        memcpy(&now, (void*)(uintptr_t)g_status_watch_slot_addr, sizeof(now));

                        // Only trigger when the slot value changes away from what we observed at
                        // image+0x304DD36, so we find the first "real write" after that point.
                        if (now != g_status_watch_writer_seen_val) {
                            g_status_watch_writer_rip = prev;
                            memcpy(&g_status_watch_writer_bytes, ib, sizeof(uint64_t));
                            g_status_watch_writer_rsp = (uint64_t)ctx->Rsp;
                            g_status_watch_writer_val_after = now;

                            veh_write("\n[SLOT_WRITE_HIT]\n");
                            veh_write_kv_hex64("slot_addr", g_status_watch_slot_addr);
                            veh_write_kv_hex64("slot_val_before", g_status_watch_writer_seen_val);
                            veh_write_kv_hex64("writer_rip", prev);
                            veh_write_kv_hex64("writer_off", prev - g_bp_image_base);
                            veh_write_kv_hex64("writer_bytes", g_status_watch_writer_bytes);
                            veh_write_kv_hex64("writer_rsp", g_status_watch_writer_rsp);
                            veh_write_kv_hex64("slot_val_after", g_status_watch_writer_val_after);
                            veh_write("\n[TRACE_RING]\n");
                            trace_ring_dump(256);

                            TerminateProcess(GetCurrentProcess(), (UINT)g_status_watch_value);
                        }
                    }
                }
            }

            // Deep provenance for the RCX->R11 status pipeline around:
            //   image+0x304DD2F: imul ecx, r8d, imm32
            //   image+0x304DD36: imul rcx, [rsp+0xd8]
            //   image+0x304DD3F: mov r11, rcx
            //   image+0x304DD42: not r11
            // Note: at EXCEPTION_SINGLE_STEP, RIP points to the NEXT instruction.
            if (g_status_watch_target_off == 0x304DD36u) {
                if (off32 == 0x304DD36u) {
                    g_status_watch_rcx_before = (uint64_t)ctx->Rcx;
                    g_status_watch_slot_addr = (uint64_t)ctx->Rsp + 0xD8u;
                    g_status_watch_slot_val = 0;
                    memcpy(&g_status_watch_slot_val, (void*)(uintptr_t)g_status_watch_slot_addr, sizeof(uint64_t));
                    InterlockedExchange(&g_status_watch_slot_active, 1);

                    // Start hunting the *last* write that established the slot's current value.
                    // We keep single-stepping and report the first store we see that changes the slot
                    // away from the value observed here.
                    g_status_watch_writer_seen_val = g_status_watch_slot_val;
                    InterlockedExchange(&g_status_watch_find_writer, 1);

                    // Correlate: find the most recent earlier store event that wrote this slot.
                    {
                        uint64_t best_rip = 0;
                        uint64_t best_bytes = 0;
                        uint64_t best_rsp = 0;
                        int32_t best_disp = 0;
                        uint64_t best_val = 0;

                        for (int i = 0; i < SLOT_STORE_RING_SIZE; i++) {
                            const slot_store_event_t* e = &g_slot_store_ring[(g_slot_store_head + SLOT_STORE_RING_SIZE - 1 - (uint32_t)i) % SLOT_STORE_RING_SIZE];
                            if (e->rip == 0) continue;
                            if (e->ea != g_status_watch_slot_addr) continue;
                            // Only consider events that happened before we reached 0x304DD36.
                            if (e->off >= 0x304DD36u) continue;
                            best_rip = e->rip;
                            best_rsp = e->rsp;
                            best_disp = e->disp;
                            best_val = e->val_after;
                            memcpy(&best_bytes, (void*)(uintptr_t)e->rip, sizeof(uint64_t));
                            break;
                        }

                        veh_write("\n[SLOT_PREV_WRITE]\n");
                        veh_write_kv_hex64("slot_addr", g_status_watch_slot_addr);
                        veh_write_kv_hex64("slot_val_at_304dd36", g_status_watch_slot_val);
                        if (best_rip) {
                            veh_write_kv_hex64("writer_rip", best_rip);
                            veh_write_kv_hex64("writer_off", best_rip - g_bp_image_base);
                            veh_write_kv_hex64("writer_bytes", best_bytes);
                            veh_write_kv_hex64("writer_rsp", best_rsp);
                            veh_write_kv_hex64("writer_disp", (uint64_t)(uint32_t)best_disp);
                            veh_write_kv_hex64("slot_val_after", best_val);
                        } else {
                            veh_write_kv_str("writer_rip", "<not found in ring>");
                        }
                    }
                } else if (off32 == 0x304DD3Fu && InterlockedCompareExchange(&g_status_watch_slot_active, 0, 0) != 0) {
                    // imul executed; capture result
                    g_status_watch_rcx_after = (uint64_t)ctx->Rcx;
                } else if (off32 == 0x304DD42u && InterlockedCompareExchange(&g_status_watch_slot_active, 0, 0) != 0) {
                    // mov r11,rcx executed at 0x304DD3F; NOT is about to run next.
                    // We want r11 *after* NOT, so capture at the next step (0x304DD45).
                } else if (off32 == 0x304DD45u && InterlockedCompareExchange(&g_status_watch_slot_active, 0, 0) != 0) {
                    g_status_watch_r11_after_not = (uint64_t)ctx->R11;

                    veh_write("\n[RCX_PIPELINE_304DD36]\n");
                    veh_write_kv_hex64("rip", rip);
                    veh_write_kv_hex64("image_off", (uint64_t)off32);
                    veh_write_kv_hex64("rcx_before", g_status_watch_rcx_before);
                    veh_write_kv_hex64("slot_addr", g_status_watch_slot_addr);
                    veh_write_kv_hex64("slot_val", g_status_watch_slot_val);
                    veh_write_kv_hex64("rcx_after_imul", g_status_watch_rcx_after);
                    veh_write_kv_hex64("r11_after_not", g_status_watch_r11_after_not);

                    if (g_status_watch_first_reg) {
                        veh_write_kv_str("first_reg", g_status_watch_first_reg);
                        veh_write_kv_hex64("first_rip", g_status_watch_first_rip);
                        veh_write_kv_hex64("first_off", g_status_watch_first_rip - g_bp_image_base);
                        veh_write_kv_hex64("first_old32", (uint64_t)g_status_watch_first_old32);
                        veh_write_kv_hex64("first_new32", (uint64_t)g_status_watch_first_new32);
                        veh_write_kv_hex64("first_bytes", g_status_watch_first_bytes);
                    }

                    veh_write("\n[TRACE_RING]\n");
                    trace_ring_dump(256);

                    // Keep running; writer hunt stays active.
                }
            }

            uint64_t old_rax = g_status_watch_last_rax;
            uint64_t new_rax = (uint64_t)ctx->Rax;
            g_status_watch_last_rax = new_rax;

            // Track last R8 change (full 64-bit) and attribute it to the *previously executed*
            // guest instruction (RIP in single-step points at the next instruction).
            {
                uint64_t old_r8 = g_status_watch_last_r8_full;
                uint64_t new_r8 = (uint64_t)ctx->R8;
                if (old_r8 != new_r8) {
                    uint64_t exec_rip = g_status_watch_prev_rip ? g_status_watch_prev_rip : rip;
                    uint64_t exec_bytes = 0;
                    if (exec_rip >= g_bp_image_base && exec_rip < g_bp_image_end) {
                        memcpy(&exec_bytes, (void*)(uintptr_t)exec_rip, sizeof(exec_bytes));
                    } else {
                        exec_bytes = bytes;
                    }

                    uint32_t exec_off32 = 0;
                    if (exec_rip >= g_bp_image_base && exec_rip < g_bp_image_end) {
                        exec_off32 = (uint32_t)(exec_rip - g_bp_image_base);
                    }

                    g_status_watch_r8_last_old = old_r8;
                    g_status_watch_r8_last_new = new_r8;
                    g_status_watch_r8_last_change_rip = exec_rip;
                    g_status_watch_r8_last_change_bytes = exec_bytes;
                    g_status_watch_last_r8_full = new_r8;

                    if (exec_off32) {
                        r8_change_ring_put(exec_rip, exec_off32, exec_bytes, old_r8, new_r8);
                    }
                }
            }

            // Track RDI changes (full 64-bit) for gate provenance. R8 is derived from RDI at 0x304AA2E.
            {
                uint64_t old_rdi = g_status_watch_last_rdi_full;
                uint64_t new_rdi = (uint64_t)ctx->Rdi;
                if (old_rdi != new_rdi) {
                    uint64_t exec_rip = g_status_watch_prev_rip ? g_status_watch_prev_rip : rip;
                    uint64_t exec_bytes = 0;
                    uint32_t exec_off32 = 0;
                    if (exec_rip >= g_bp_image_base && exec_rip < g_bp_image_end) {
                        memcpy(&exec_bytes, (void*)(uintptr_t)exec_rip, sizeof(exec_bytes));
                        exec_off32 = (uint32_t)(exec_rip - g_bp_image_base);
                    } else {
                        exec_bytes = bytes;
                    }
                    g_status_watch_last_rdi_full = new_rdi;
                    if (exec_off32) {
                        rdi_change_ring_put(exec_rip, exec_off32, exec_bytes, old_rdi, new_rdi);
                    }
                }
            }

            // Track RDX changes (full 64-bit); gate input X is taken from RDX at 0x304A74F.
            {
                uint64_t old_rdx = g_status_watch_last_rdx_full;
                uint64_t new_rdx = (uint64_t)ctx->Rdx;
                if (old_rdx != new_rdx) {
                    uint64_t exec_rip = g_status_watch_prev_rip ? g_status_watch_prev_rip : rip;
                    uint64_t exec_bytes = 0;
                    uint32_t exec_off32 = 0;
                    if (exec_rip >= g_bp_image_base && exec_rip < g_bp_image_end) {
                        memcpy(&exec_bytes, (void*)(uintptr_t)exec_rip, sizeof(exec_bytes));
                        exec_off32 = (uint32_t)(exec_rip - g_bp_image_base);
                    } else {
                        exec_bytes = bytes;
                    }
                    g_status_watch_last_rdx_full = new_rdx;
                    if (exec_off32) {
                        rdx_change_ring_put(exec_rip, exec_off32, exec_bytes, old_rdx, new_rdx);
                    }
                }
            }

            // Target breakpoint-style dump: the env var sets an *image offset*.
            // Note: on EXCEPTION_SINGLE_STEP, RIP points to the *next* instruction.
            // So to trigger on execution at target_off, compare against the previously executed RIP.
            if (g_status_watch_target_off != 0 && g_status_watch_target_hit_off == 0) {
                uint64_t prev = g_status_watch_prev_rip;
                if (prev && prev >= g_bp_image_base && prev < g_bp_image_end) {
                    uint32_t prev_off32 = (uint32_t)(prev - g_bp_image_base);
                    if (prev_off32 == (uint32_t)g_status_watch_target_off) {
                        g_status_watch_target_hit_off = (uint64_t)prev_off32;

                        veh_write("\n[TARGET_HIT]\n");
                        veh_write_kv_hex64("target_off", (uint64_t)prev_off32);
                        veh_write_kv_hex64("writer_rip", prev);
                        {
                            uint64_t b = 0;
                            memcpy(&b, (void*)(uintptr_t)prev, sizeof(b));
                            veh_write_kv_hex64("writer_bytes", b);
                        }
                        veh_write_kv_hex64("rip_after", rip);
                        veh_write_kv_hex64("image_off_after", (uint64_t)off32);
                        veh_write_kv_hex64("rsp", (uint64_t)ctx->Rsp);
                        veh_write_kv_hex64("rdi", (uint64_t)ctx->Rdi);
                        veh_write_kv_hex64("r8", (uint64_t)ctx->R8);
                        veh_write_kv_hex64("slot_rsp_d8", (uint64_t)ctx->Rsp + 0xD8u);

                        // If targeting the gate function entry, dump Win64 call args.
                        if ((uint32_t)prev_off32 == 0x304A724u) {
                            veh_write("\n[GATE_ENTRY_ARGS]\n");
                            veh_write_kv_hex64("rcx", (uint64_t)ctx->Rcx);
                            veh_write_kv_hex64("rdx", (uint64_t)ctx->Rdx);
                            veh_write_kv_hex64("r8",  (uint64_t)ctx->R8);
                            veh_write_kv_hex64("r9",  (uint64_t)ctx->R9);

                            // We hit after executing the first prologue instruction (push r15),
                            // so adjust back to recover the caller's RSP.
                            uint64_t caller_rsp = (uint64_t)ctx->Rsp + 8u;
                            veh_write_kv_hex64("caller_rsp", caller_rsp);

                            // Return address is at caller_rsp.
                            uint64_t retaddr = 0;
                            memcpy(&retaddr, (void*)(uintptr_t)caller_rsp, sizeof(retaddr));
                            veh_write_kv_hex64("retaddr", retaddr);
                            if (retaddr >= g_bp_image_base && retaddr < g_bp_image_end) {
                                veh_write_kv_hex64("retaddr_off", retaddr - g_bp_image_base);
                            } else {
                                // Outside guest image: dump memory region info and best-effort bytes.
                                MEMORY_BASIC_INFORMATION mbi;
                                memset(&mbi, 0, sizeof(mbi));
                                if (VirtualQuery((void*)(uintptr_t)retaddr, &mbi, sizeof(mbi)) == sizeof(mbi)) {
                                    veh_write_kv_hex64("ret_region_base", (uint64_t)(uintptr_t)mbi.BaseAddress);
                                    veh_write_kv_hex64("ret_alloc_base", (uint64_t)(uintptr_t)mbi.AllocationBase);
                                    veh_write_kv_hex64("ret_region_size", (uint64_t)mbi.RegionSize);
                                    veh_write_kv_hex64("ret_state", (uint64_t)mbi.State);
                                    veh_write_kv_hex64("ret_protect", (uint64_t)mbi.Protect);
                                    veh_write_kv_hex64("ret_type", (uint64_t)mbi.Type);

                                    uint64_t ret_bytes = 0;
                                    if (mbi.State == MEM_COMMIT && (mbi.Protect & PAGE_NOACCESS) == 0) {
                                        memcpy(&ret_bytes, (void*)(uintptr_t)retaddr, sizeof(ret_bytes));
                                    }
                                    veh_write_kv_hex64("retaddr_bytes", ret_bytes);

                                    // Try to resolve the owning module name.
                                    HMODULE hm = (HMODULE)mbi.AllocationBase;
                                    char path[MAX_PATH];
                                    DWORD n = GetModuleFileNameA(hm, path, (DWORD)sizeof(path));
                                    if (n > 0 && n < sizeof(path)) {
                                        path[n] = 0;
                                        veh_write_kv_str("ret_module", path);
                                    }
                                }
                            }

                            // Best-effort: decode direct near call rel32 (E8 xx xx xx xx).
                            {
                                uint8_t b0 = 0;
                                uint32_t rel = 0;
                                uint64_t callsite = retaddr - 5u;
                                if (callsite >= g_bp_image_base && callsite + 5u < g_bp_image_end) {
                                    memcpy(&b0, (void*)(uintptr_t)callsite, 1);
                                    if (b0 == 0xE8) {
                                        memcpy(&rel, (void*)(uintptr_t)(callsite + 1u), 4);
                                        int32_t rels = 0;
                                        memcpy(&rels, &rel, 4);
                                        uint64_t callee = callsite + 5u + (int64_t)rels;
                                        veh_write_kv_hex64("callsite", callsite);
                                        veh_write_kv_hex64("callsite_off", callsite - g_bp_image_base);
                                        veh_write_kv_hex64("callee", callee);
                                        if (callee >= g_bp_image_base && callee < g_bp_image_end) {
                                            veh_write_kv_hex64("callee_off", callee - g_bp_image_base);
                                        }
                                    }
                                }
                            }

                            // Stack args start at caller_rsp+0x28 (after return address + shadow space).
                            for (uint32_t i = 0; i < 8; i++) {
                                uint64_t a = 0;
                                uint64_t addr = caller_rsp + 0x28u + (uint64_t)i * 8u;
                                memcpy(&a, (void*)(uintptr_t)addr, sizeof(a));
                                char key[32];
                                snprintf(key, sizeof(key), "stack_arg%u", (unsigned)(5u + i));
                                veh_write_kv_hex64(key, a);
                            }
                        }

                        // If we observed the earlier pop that feeds RDI (via add const), print it.
                        if (g_gate_pop_rsp) {
                            const uint64_t add_const = 0xFED654D095406427ULL;
                            veh_write("\n[GATE_POP_RDX]\n");
                            veh_write_kv_hex64("stack_addr", g_gate_pop_rsp);
                            veh_write_kv_hex64("popped_rdx", g_gate_pop_val);
                            veh_write_kv_hex64("add_const", add_const);
                            veh_write_kv_hex64("rdi_expected", g_gate_pop_val + add_const);
                            veh_write_kv_hex64("rdi_actual", (uint64_t)ctx->Rdi);

                            // Gate value is ((rdi_low32 >> 18) & 0x41) i.e. bits 18 and 24 of low32.
                            uint32_t rdi32 = (uint32_t)ctx->Rdi;
                            uint32_t gate = (rdi32 >> 18) & 0x41u;
                            veh_write_kv_hex64("rdi_low32", (uint64_t)rdi32);
                            veh_write_kv_hex64("gate_((low32>>18)&0x41)", (uint64_t)gate);
                        }

                        // Gate summary (this is the path observed in the disassembly):
                        //   x := RDX at image+0x304A74F
                        //   sel := (x ? const2 : const1) bitwise (per-bit select)
                        //   rdi := sel + const3
                        //   gate := ((uint32_t)rdi >> 18) & 0x41  (bits 18 and 24 of rdi low32)
                        if (g_gate_orig_rdx_rip) {
                            const uint64_t const1 = 0xFE9DBD1458A533D3ULL;
                            const uint64_t const2 = 0x016242EBA75ACC2CULL;
                            const uint64_t const3 = 0xFED654D095406427ULL;
                            uint64_t x = g_gate_orig_rdx;
                            uint64_t sel = (const2 & x) | (const1 & ~x);
                            uint64_t rdi_expected = sel + const3;
                            uint32_t gate = ((uint32_t)rdi_expected >> 18) & 0x41u;

                            veh_write("\n[GATE_SUMMARY]\n");
                            veh_write_kv_hex64("x_rdx", x);
                            veh_write_kv_hex64("const1", const1);
                            veh_write_kv_hex64("const2", const2);
                            veh_write_kv_hex64("const3", const3);
                            veh_write_kv_hex64("sel", sel);
                            veh_write_kv_hex64("rdi_expected", rdi_expected);
                            veh_write_kv_hex64("rdi_actual", (uint64_t)ctx->Rdi);
                            veh_write_kv_hex64("gate", (uint64_t)gate);
                        }

                        // Explain where X came from (stack slot) and who last stored it.
                        if (g_gate_x_stack_addr) {
                            veh_write("\n[GATE_X_SOURCE]\n");
                            veh_write_kv_hex64("load_rip", g_gate_x_load_rip);
                            veh_write_kv_hex64("load_off", g_gate_x_load_rip - g_bp_image_base);
                            veh_write_kv_hex64("stack_addr", g_gate_x_stack_addr);
                            veh_write_kv_hex64("stack_val", g_gate_x_stack_val);

                            uint64_t best_rip = 0;
                            uint64_t best_bytes = 0;
                            uint64_t best_rsp = 0;
                            int32_t best_disp = 0;
                            uint64_t best_val = 0;
                            for (int i = 0; i < SLOT_STORE_RING_SIZE; i++) {
                                const slot_store_event_t* e = &g_slot_store_ring[(g_slot_store_head + SLOT_STORE_RING_SIZE - 1 - (uint32_t)i) % SLOT_STORE_RING_SIZE];
                                if (e->rip == 0) continue;
                                if (e->ea != g_gate_x_stack_addr) continue;
                                if (e->off >= (uint32_t)(g_gate_x_load_rip - g_bp_image_base)) continue;
                                best_rip = e->rip;
                                best_rsp = e->rsp;
                                best_disp = e->disp;
                                best_val = e->val_after;
                                memcpy(&best_bytes, (void*)(uintptr_t)e->rip, sizeof(uint64_t));
                                break;
                            }
                            if (best_rip) {
                                veh_write_kv_hex64("writer_rip", best_rip);
                                veh_write_kv_hex64("writer_off", best_rip - g_bp_image_base);
                                veh_write_kv_hex64("writer_bytes", best_bytes);
                                veh_write_kv_hex64("writer_rsp", best_rsp);
                                veh_write_kv_hex64("writer_disp", (uint64_t)(uint32_t)best_disp);
                                veh_write_kv_hex64("val_after", best_val);
                            } else {
                                veh_write_kv_str("writer_rip", "<not found in ring>");
                            }
                        }

                        veh_write("\n[R8_LAST_CHANGE]\n");
                        if (g_status_watch_r8_last_change_rip) {
                            veh_write_kv_hex64("rip", g_status_watch_r8_last_change_rip);
                            veh_write_kv_hex64("image_off", g_status_watch_r8_last_change_rip - g_bp_image_base);
                            veh_write_kv_hex64("bytes", g_status_watch_r8_last_change_bytes);
                            veh_write_kv_hex64("old", g_status_watch_r8_last_old);
                            veh_write_kv_hex64("new", g_status_watch_r8_last_new);
                        } else {
                            veh_write_kv_str("rip", "<none>");
                        }

                        veh_write("\n[R8_CHANGE_RING]\n");
                        r8_change_ring_dump(64);

                        veh_write("\n[RDI_CHANGE_RING]\n");
                        rdi_change_ring_dump(64);

                        veh_write("\n[RDX_CHANGE_RING]\n");
                        rdx_change_ring_dump(64);

                        veh_write("\n[TRACE_RING]\n");
                        trace_ring_dump(256);
                        TerminateProcess(GetCurrentProcess(), (UINT)g_status_watch_value);
                    }
                }
            }

            trace_ring_put_rip(
                TRACE_SINGLESTEP,
                0,
                (uint64_t)(uint32_t)(rip - g_bp_image_base),
                bytes,
                old_rax,
                new_rax,
                (uint64_t)ctx->Rsp,
                PTR_CLASS_IMAGE,
                rip);

            // Register provenance: find the FIRST register whose low32 becomes watch value.
            // Priority: R11 (it feeds the first observed RAX hit), then others.
            uint32_t w = g_status_watch_value;
            uint32_t m = g_status_watch_regmask;
            if (m == 0) m = 0xFFFFFFFFu;
            uint32_t new_r11 = (uint32_t)ctx->R11;
            uint32_t new_r10 = (uint32_t)ctx->R10;
            uint32_t new_r12 = (uint32_t)ctx->R12;
            uint32_t new_r8  = (uint32_t)ctx->R8;
            uint32_t new_r9  = (uint32_t)ctx->R9;
            uint32_t new_rcx = (uint32_t)ctx->Rcx;
            uint32_t new_rdx = (uint32_t)ctx->Rdx;
            uint32_t new_rbx = (uint32_t)ctx->Rbx;
            uint32_t new_rsi = (uint32_t)ctx->Rsi;
            uint32_t new_rdi = (uint32_t)ctx->Rdi;
            uint32_t new_r13 = (uint32_t)ctx->R13;
            uint32_t new_r14 = (uint32_t)ctx->R14;
            uint32_t new_r15 = (uint32_t)ctx->R15;

            const char* src_reg = NULL;
            uint32_t old_reg32 = 0;
            uint32_t new_reg32 = 0;

            if ((m & (1u << 9)) && new_r11 == w && g_status_watch_last_r11 != w) {
                src_reg = "r11"; old_reg32 = g_status_watch_last_r11; new_reg32 = new_r11;
            } else if ((m & (1u << 0)) && new_rax == (uint64_t)w && (uint32_t)old_rax != w) {
                src_reg = "rax"; old_reg32 = (uint32_t)old_rax; new_reg32 = (uint32_t)new_rax;
            } else if ((m & (1u << 1)) && new_rcx == w && g_status_watch_last_rcx != w) {
                src_reg = "rcx"; old_reg32 = g_status_watch_last_rcx; new_reg32 = new_rcx;
            } else if ((m & (1u << 2)) && new_rdx == w && g_status_watch_last_rdx != w) {
                src_reg = "rdx"; old_reg32 = g_status_watch_last_rdx; new_reg32 = new_rdx;
            } else if ((m & (1u << 6)) && new_r8 == w && g_status_watch_last_r8 != w) {
                src_reg = "r8";  old_reg32 = g_status_watch_last_r8;  new_reg32 = new_r8;
            } else if ((m & (1u << 7)) && new_r9 == w && g_status_watch_last_r9 != w) {
                src_reg = "r9";  old_reg32 = g_status_watch_last_r9;  new_reg32 = new_r9;
            } else if ((m & (1u << 8)) && new_r10 == w && g_status_watch_last_r10 != w) {
                src_reg = "r10"; old_reg32 = g_status_watch_last_r10; new_reg32 = new_r10;
            } else if ((m & (1u << 10)) && new_r12 == w && g_status_watch_last_r12 != w) {
                src_reg = "r12"; old_reg32 = g_status_watch_last_r12; new_reg32 = new_r12;
            } else if ((m & (1u << 3)) && new_rbx == w && g_status_watch_last_rbx != w) {
                src_reg = "rbx"; old_reg32 = g_status_watch_last_rbx; new_reg32 = new_rbx;
            } else if ((m & (1u << 4)) && new_rsi == w && g_status_watch_last_rsi != w) {
                src_reg = "rsi"; old_reg32 = g_status_watch_last_rsi; new_reg32 = new_rsi;
            } else if ((m & (1u << 5)) && new_rdi == w && g_status_watch_last_rdi != w) {
                src_reg = "rdi"; old_reg32 = g_status_watch_last_rdi; new_reg32 = new_rdi;
            } else if ((m & (1u << 11)) && new_r13 == w && g_status_watch_last_r13 != w) {
                src_reg = "r13"; old_reg32 = g_status_watch_last_r13; new_reg32 = new_r13;
            } else if ((m & (1u << 12)) && new_r14 == w && g_status_watch_last_r14 != w) {
                src_reg = "r14"; old_reg32 = g_status_watch_last_r14; new_reg32 = new_r14;
            } else if ((m & (1u << 13)) && new_r15 == w && g_status_watch_last_r15 != w) {
                src_reg = "r15"; old_reg32 = g_status_watch_last_r15; new_reg32 = new_r15;
            }

            // Update last-seen low32 values.
            g_status_watch_last_r11 = new_r11;
            g_status_watch_last_r10 = new_r10;
            g_status_watch_last_r12 = new_r12;
            g_status_watch_last_r8  = new_r8;
            g_status_watch_last_r9  = new_r9;
            g_status_watch_last_rcx = new_rcx;
            g_status_watch_last_rdx = new_rdx;
            g_status_watch_last_rbx = new_rbx;
            g_status_watch_last_rsi = new_rsi;
            g_status_watch_last_rdi = new_rdi;
            g_status_watch_last_r13 = new_r13;
            g_status_watch_last_r14 = new_r14;
            g_status_watch_last_r15 = new_r15;

            if (InterlockedCompareExchange(&g_status_watch_hit, 0, 0) == 0 && src_reg) {
                InterlockedExchange(&g_status_watch_hit, 1);

                g_status_watch_first_reg = src_reg;
                g_status_watch_first_old32 = old_reg32;
                g_status_watch_first_new32 = new_reg32;
                g_status_watch_first_rip = rip;
                g_status_watch_first_bytes = bytes;

                // If a target window is configured, defer termination until we dump that window.
                if (g_status_watch_target_off != 0) {
                    // Keep running; the RCX/R11 pipeline dumper will terminate after it collects.
                } else {
                    veh_write("\n[STATUS_WATCH_HIT]\n");
                    veh_write_kv_hex64("watch", (uint64_t)g_status_watch_value);
                    veh_write_kv_str("first_reg", src_reg);
                    veh_write_kv_hex64("old_reg32", (uint64_t)old_reg32);
                    veh_write_kv_hex64("new_reg32", (uint64_t)new_reg32);
                    veh_write_kv_hex64("rip", rip);
                    veh_write_kv_hex64("image_off", rip - g_bp_image_base);
                    veh_write_kv_hex64("old_rax", old_rax);
                    veh_write_kv_hex64("new_rax", new_rax);
                    veh_write_kv_hex64("insn_bytes", bytes);
                    veh_write_kv_hex64("rsp", (uint64_t)ctx->Rsp);
                    veh_write_kv_hex64("rbp", (uint64_t)ctx->Rbp);
                    veh_write_kv_hex64("rbx", (uint64_t)ctx->Rbx);
                    veh_write_kv_hex64("rcx", (uint64_t)ctx->Rcx);
                    veh_write_kv_hex64("rdx", (uint64_t)ctx->Rdx);
                    veh_write_kv_hex64("rsi", (uint64_t)ctx->Rsi);
                    veh_write_kv_hex64("rdi", (uint64_t)ctx->Rdi);
                    veh_write_kv_hex64("r8",  (uint64_t)ctx->R8);
                    veh_write_kv_hex64("r9",  (uint64_t)ctx->R9);
                    veh_write_kv_hex64("r10", (uint64_t)ctx->R10);
                    veh_write_kv_hex64("r11", (uint64_t)ctx->R11);
                    veh_write_kv_hex64("r12", (uint64_t)ctx->R12);
                    veh_write_kv_hex64("r13", (uint64_t)ctx->R13);
                    veh_write_kv_hex64("r14", (uint64_t)ctx->R14);
                    veh_write_kv_hex64("r15", (uint64_t)ctx->R15);
                    veh_write_kv_hex64("eflags", (uint64_t)ctx->EFlags);
                    veh_write_kv_str("last_stub", runtime_trace_last_stub());
                    veh_write_kv_str("last_failure_stub", runtime_trace_last_failure_stub());
                    veh_write_kv_hex64("last_failure_status", (uint64_t)runtime_trace_last_failure_status());

                    veh_write("\n[TRACE_RING]\n");
                    trace_ring_dump(256);

                    TerminateProcess(GetCurrentProcess(), (UINT)g_status_watch_value);
                }
            }
        }
        // Windows clears TF when delivering EXCEPTION_SINGLE_STEP; re-enable it
        // so we keep single-stepping until we hit the watch value.
        ctx->EFlags |= 0x100;

        // Track previous RIP for writer decoding.
        g_status_watch_prev_rip = rip;

        return EXCEPTION_CONTINUE_EXECUTION;
    }

    // PAGE_GUARD watchpoint (one-shot): log hit, disarm guard, enable TF to rearm next step.
    if (code == EXCEPTION_GUARD_PAGE && InterlockedCompareExchange(&g_guard_watch.armed, 0, 0) != 0) {
        uint64_t fault = (uint64_t)ep->ExceptionRecord->ExceptionInformation[1];
        uintptr_t a = (uintptr_t)g_guard_watch.watched;
        uintptr_t b = a + g_guard_watch.watched_len;
        if ((uintptr_t)fault >= a && (uintptr_t)fault < b) {
            char kv[512];
            snprintf(kv, sizeof(kv),
                     "\"name\":\"%s\",\"fault_addr\":\"0x%llx\",\"rip\":\"0x%llx\"",
                     g_guard_watch.name ? g_guard_watch.name : "<unnamed>",
                     (unsigned long long)fault,
                     (unsigned long long)(uint64_t)ctx->Rip);
            lwk_structured_emit("WATCH_HIT", kv);
        }

        // Temporarily remove guard so the faulting instruction can run.
        DWORD old = 0;
        (void)VirtualProtect(g_guard_watch.page, (SIZE_T)g_guard_watch.page_len,
                             lwk_win32_protect_from_lwk(PROT_READ | PROT_WRITE), &old);
        InterlockedExchange(&g_guard_watch.pending_rearm, 1);

        // Single-step next instruction, then rearm in the SINGLE_STEP handler.
        ctx->EFlags |= 0x100;
        return EXCEPTION_CONTINUE_EXECUTION;
    }

    // Fast-path: KUSER_SHARED_DATA read faults are expected in user-mode Windows.
    // Redirect them to the modeled shadow page BEFORE any verbose printing.
    if (code == EXCEPTION_ACCESS_VIOLATION) {
        uint64_t access = (uint64_t)ep->ExceptionRecord->ExceptionInformation[0];
        uint64_t fault  = (uint64_t)ep->ExceptionRecord->ExceptionInformation[1];

        if (access == 0 /* READ */ &&
            fault >= KUSER_SHARED_DATA_ADDRESS &&
            fault < (KUSER_SHARED_DATA_ADDRESS + KUSER_SHARED_DATA_SIZE) &&
            runtime_kuser_shared_data_is_mapped()) {
            if (InterlockedIncrement(&g_kuser_fixups) > 32) {
                veh_write("\n[WIN_CRASH] KUSER redirect loop detected; aborting\n");
                TerminateProcess(GetCurrentProcess(), 1);
            }

            uint64_t off = fault - KUSER_SHARED_DATA_ADDRESS;
            uint64_t shadow = (uint64_t)(uintptr_t)runtime_kuser_shared_data_address() + off;

            uint64_t val = 0;
            if (off + sizeof(uint64_t) <= KUSER_SHARED_DATA_SIZE) {
                memcpy(&val, (uint8_t*)runtime_kuser_shared_data_address() + off, sizeof(val));
            }

            trace_ring_put_rip(
                TRACE_KUSER_READ,
                0,
                fault, shadow, val, off,
                0,
                PTR_CLASS_KUSER,
                (uint64_t)ctx->Rip);

            if (ctx->Rcx == fault) ctx->Rcx = shadow;
            if (ctx->R12 == fault) ctx->R12 = shadow;
            if (ctx->Rax == fault) ctx->Rax = shadow;
            if (ctx->Rdx == fault) ctx->Rdx = shadow;
            if (ctx->R8  == fault) ctx->R8  = shadow;
            if (ctx->R9  == fault) ctx->R9  = shadow;

            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }

    // Avoid re-entrancy if the handler itself faults.
    if (InterlockedExchange(&g_in_veh, 1) != 0) {
        TerminateProcess(GetCurrentProcess(), 1);
    }

    uint64_t rip = (uint64_t)ctx->Rip;
    uint64_t rsp = (uint64_t)ctx->Rsp;

    veh_write("\n[WIN_CRASH]\n");
    veh_write_kv_hex64("code", (uint64_t)code);

    if (code == EXCEPTION_ACCESS_VIOLATION) {
        uint64_t access = (uint64_t)ep->ExceptionRecord->ExceptionInformation[0];
        uint64_t fault  = (uint64_t)ep->ExceptionRecord->ExceptionInformation[1];
        veh_write("  access=");
        veh_write(veh_access_kind(access));
        veh_write("\n");
        veh_write_kv_hex64("fault_addr", fault);
    }

    veh_write_kv_hex64("rip", rip);
    veh_write_kv_hex64("rsp", rsp);
    veh_write_kv_hex64("rbp", (uint64_t)ctx->Rbp);
    veh_write_kv_hex64("rax", (uint64_t)ctx->Rax);
    veh_write_kv_hex64("rbx", (uint64_t)ctx->Rbx);
    veh_write_kv_hex64("rcx", (uint64_t)ctx->Rcx);
    veh_write_kv_hex64("rdx", (uint64_t)ctx->Rdx);
    veh_write_kv_hex64("rsi", (uint64_t)ctx->Rsi);
    veh_write_kv_hex64("rdi", (uint64_t)ctx->Rdi);
    veh_write_kv_hex64("r8",  (uint64_t)ctx->R8);
    veh_write_kv_hex64("r9",  (uint64_t)ctx->R9);
    veh_write_kv_hex64("r10", (uint64_t)ctx->R10);
    veh_write_kv_hex64("r11", (uint64_t)ctx->R11);
    veh_write_kv_hex64("r12", (uint64_t)ctx->R12);
    veh_write_kv_hex64("r13", (uint64_t)ctx->R13);
    veh_write_kv_hex64("r14", (uint64_t)ctx->R14);
    veh_write_kv_hex64("r15", (uint64_t)ctx->R15);

    // Classify RIP relative to guest image when the harness provides bounds.
    if (g_bp_image_base && g_bp_image_end && rip >= g_bp_image_base && rip < g_bp_image_end) {
        veh_write_kv_str("rip_region", "guest_image");
        veh_write_kv_hex64("image_off", rip - g_bp_image_base);
    } else {
        veh_write_kv_str("rip_region", "host_or_unknown");
    }

    // Structured crash event for Linux/Windows diffs.
    {
        uint64_t fault = 0;
        uint64_t access = 0;
        if (code == EXCEPTION_ACCESS_VIOLATION) {
            access = (uint64_t)ep->ExceptionRecord->ExceptionInformation[0];
            fault  = (uint64_t)ep->ExceptionRecord->ExceptionInformation[1];
        }

        char kv[1024];
        uint64_t image_off = 0;
        int in_img = (g_bp_image_base && g_bp_image_end && rip >= g_bp_image_base && rip < g_bp_image_end);
        if (in_img) image_off = rip - g_bp_image_base;

        snprintf(kv, sizeof(kv),
                 "\"code\":\"0x%llx\",\"access\":\"0x%llx\",\"fault_addr\":\"0x%llx\",\"rip\":\"0x%llx\",\"rsp\":\"0x%llx\",\"rip_region\":\"%s\",\"image_off\":\"0x%llx\",\"last_stub\":\"%s\",\"last_failure_stub\":\"%s\",\"last_failure_status\":\"0x%llx\"",
                 (unsigned long long)code,
                 (unsigned long long)access,
                 (unsigned long long)fault,
                 (unsigned long long)rip,
                 (unsigned long long)rsp,
                 in_img ? "guest_image" : "host_or_unknown",
                 (unsigned long long)image_off,
                 runtime_trace_last_stub() ? runtime_trace_last_stub() : "",
                 runtime_trace_last_failure_stub() ? runtime_trace_last_failure_stub() : "",
                 (unsigned long long)(uint64_t)runtime_trace_last_failure_status());
        lwk_structured_emit("WIN_CRASH", kv);
    }

    // Last stub called (best-effort, should be stable storage)
    veh_write_kv_str("last_stub", runtime_trace_last_stub());
    veh_write_kv_str("last_failure_stub", runtime_trace_last_failure_stub());
    veh_write_kv_hex64("last_failure_status", (uint64_t)runtime_trace_last_failure_status());

    // Dump last 32 ring events using the existing signal-safe ring dumper.
    veh_write("\n[TRACE_RING]\n");
    trace_ring_dump(32);

    // Do not continue execution after a crash dump.
    TerminateProcess(GetCurrentProcess(), 1);
    return EXCEPTION_CONTINUE_SEARCH;
}

void lwk_windows_install_veh(void) {
    if (InterlockedCompareExchange(&g_veh_installed, 1, 0) != 0) return;
    AddVectoredExceptionHandler(1, lwk_windows_exception_handler);
}

/* ================================================================
 * Memory (stub — not functional yet)
 * ================================================================ */

void* lwk_vm_map(void* addr, size_t length, int prot, int flags) {
    lwk_platform_win32_ensure_init();
    (void)addr; (void)flags;

    // On Windows, callers pass POSIX-style PROT_* bitmask (see platform.h).
    DWORD flProtect = lwk_win32_protect_from_lwk(prot);
    void* p = VirtualAlloc(addr, length, MEM_COMMIT | MEM_RESERVE, flProtect);
    return p ? p : MAP_FAILED;
}

int lwk_vm_protect(void* addr, size_t length, int prot) {
    lwk_platform_win32_ensure_init();

    DWORD flNewProtect = lwk_win32_protect_from_lwk(prot);
    DWORD old;
    return VirtualProtect(addr, length, flNewProtect, &old) ? 0 : -1;
}

int lwk_vm_unmap(void* addr, size_t length) {
    lwk_platform_win32_ensure_init();
    (void)length;
    return VirtualFree(addr, 0, MEM_RELEASE) ? 0 : -1;
}

/* ================================================================
 * Dynamic loader
 * ================================================================ */

void* lwk_dl_open(const char* path) {
    return LoadLibraryA(path);
}

void* lwk_dl_sym(void* handle, const char* symbol) {
    HMODULE h = (handle == (void*)(uintptr_t)-1) ? GetModuleHandleA(NULL) : (HMODULE)handle;
    return (void*)GetProcAddress(h, symbol);
}

int lwk_dl_close(void* handle) {
    return FreeLibrary((HMODULE)handle) ? 0 : -1;
}

int lwk_dl_addr(const void* addr, char** out_name, void** out_base) {
    (void)addr; (void)out_name; (void)out_base;
    return -1; /* Not available on Windows without DbgHelp */
}

/* ================================================================
 * Logging / I/O
 * ================================================================ */

void lwk_log_write(const void* buf, size_t len) {
    lwk_platform_win32_ensure_init();
    DWORD written;
    WriteFile(GetStdHandle(STD_ERROR_HANDLE), buf, (DWORD)len, &written, NULL);
}

void lwk_log_write_str(const char* str) {
    lwk_log_write(str, strlen(str));
}

void lwk_log_printf(const char* fmt, ...) {
    va_list args;
    va_start(args, fmt);
    vfprintf(stderr, fmt, args);
    va_end(args);
}

void lwk_log_vprintf(const char* fmt, va_list args) {
    vfprintf(stderr, fmt, args);
}

int lwk_log_get_stderr_handle(void) {
    return (int)(intptr_t)GetStdHandle(STD_ERROR_HANDLE);
}

/* ================================================================
 * Signals (stub — SEH not implemented yet)
 * ================================================================ */

int lwk_sigaction(int sig, lwk_sigaction_t* act, lwk_sigaction_t* old) {
    (void)sig; (void)act; (void)old;
    return -1;
}

int lwk_sigemptyset(void* set) {
    (void)set;
    return 0;
}

int lwk_sigsetjmp(lwk_jmp_buf env, int savesigs) {
    (void)savesigs;
    return setjmp(*(jmp_buf*)&env);
}

void lwk_siglongjmp(lwk_jmp_buf env, int val) {
    longjmp(*(jmp_buf*)&env, val);
}

void lwk_signal_default(int sig) {
    (void)sig;
}

/* ================================================================
 * Environment
 * ================================================================ */

const char* lwk_getenv(const char* name) {
    static char buf[256];
    DWORD len = GetEnvironmentVariableA(name, buf, sizeof(buf));
    return (len > 0 && len < sizeof(buf)) ? buf : NULL;
}

/* ================================================================
 * Time
 * ================================================================ */

int lwk_clock_gettime(int clock_id, lwk_timespec_t* ts) {
    static LARGE_INTEGER freq;
    LARGE_INTEGER now;
    if (!freq.QuadPart) QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&now);
    ts->sec  = (uint64_t)(now.QuadPart / freq.QuadPart);
    ts->nsec = (uint64_t)((now.QuadPart % freq.QuadPart) * 1000000000ULL / freq.QuadPart);
    (void)clock_id;
    return 0;
}

/* ================================================================
 * Process
 * ================================================================ */

void lwk_exit(int code) {
    ExitProcess((UINT)code);
}

/* ================================================================
 * File I/O
 * ================================================================ */

void* lwk_fopen(const char* path, const char* mode) {
    return fopen(path, mode);
}

int lwk_fclose(void* file) {
    return fclose((FILE*)file);
}

size_t lwk_fread(void* buf, size_t size, size_t count, void* file) {
    return fread(buf, size, count, (FILE*)file);
}

int lwk_fseek(void* file, long offset, int whence) {
    return fseek((FILE*)file, offset, whence);
}

long lwk_ftell(void* file) {
    return ftell((FILE*)file);
}

char* lwk_fgets(char* buf, int size, void* file) {
    return fgets(buf, size, (FILE*)file);
}

/* ================================================================
 * Backtrace (stub)
 * ================================================================ */

int lwk_backtrace(void** buffer, int size) {
    (void)buffer; (void)size;
    return 0;
}

char** lwk_backtrace_symbols(void* const* buffer, int size) {
    (void)buffer; (void)size;
    return NULL;
}

/* ================================================================
 * /proc/self/maps (no equivalent on Windows)
 * ================================================================ */

void* lwk_proc_self_maps_open(void) { return NULL; }
char* lwk_proc_self_maps_readline(void* handle, char* buf, int size) {
    (void)handle; (void)buf; (void)size; return NULL;
}
void lwk_proc_self_maps_close(void* handle) { (void)handle; }

#define backtrace(buf, sz)        lwk_backtrace((void**)(buf), (sz))
#define backtrace_symbols(buf, sz) lwk_backtrace_symbols((void* const*)(buf), (sz))

#define dladdr(addr, info)        (void)(addr), (void)(info), 0

#define STDERR_FILENO 2

void _exit(int code) { lwk_exit(code); }

#endif /* _WIN32 */

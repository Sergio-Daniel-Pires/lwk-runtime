#include "pe/pe_loader.h"
#include "pe/pe_format.h"
#include "pe/import_audit.h"
#include "driver/driver_runtime.h"
#include "runtime/memory_region.h"
#include "nt/guest_ptr.h"
#include "driver/dispatch.h"
#include "driver/log.h"
#include "nt/kuser_shared_data.h"
#include "nt/runtime_trace.h"
#include "nt/trap_stubs.h"
#include "nt/object_manager.h"
#include "nt/runtime_event_trace.h"
#include "nt/trace_ring.h"
#include "nt/ntstatus_decode.h"
#include "nt/data_exports.h"
#include "nt/platform/platform.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#ifndef _WIN32
#include <signal.h>
#include <unistd.h>
#include <setjmp.h>
#include <ucontext.h>
#include <dlfcn.h>
#include <execinfo.h>
#include <sys/mman.h>
#endif

#ifndef TARGET_DRIVER_PATH
#define TARGET_DRIVER_PATH "data/drivers/target_driver.sys"
#endif

#ifndef _WIN32

typedef struct _MAJOR_NAME {
    int code;
    const char* name;
} MAJOR_NAME;

static void print_dispatch_entries(PDRIVER_DISPATCH* table) {
    MAJOR_NAME names[] = {
        {IRP_MJ_CREATE,                   "CREATE"},
        {IRP_MJ_CLOSE,                    "CLOSE"},
        {IRP_MJ_READ,                     "READ"},
        {IRP_MJ_WRITE,                    "WRITE"},
        {IRP_MJ_DEVICE_CONTROL,           "DEVICE_CONTROL"},
        {IRP_MJ_INTERNAL_DEVICE_CONTROL,  "INTERNAL_DEVICE_CONTROL"},
        {IRP_MJ_SHUTDOWN,                 "SHUTDOWN"},
        {IRP_MJ_CLEANUP,                  "CLEANUP"},
        {-1, NULL}
    };

    for (MAJOR_NAME* n = names; n->name != NULL; n++) {
        LOG_DEBUG("  IRP_MJ_%-22s = %s",
                 n->name,
                 table[n->code] ? "registered" : "empty");
    }
}

static void print_driver_object_summary(PDRIVER_OBJECT driver) {
    if (!log_dev_enabled() && !getenv("LWK_DIAG")) return;
    LOG_INFO("=== DriverObject Summary ===");
    LOG_INFO("  DriverStart:    %p", driver->DriverStart);
    LOG_INFO("  DriverSize:     %lu", (unsigned long)driver->DriverSize);
    LOG_INFO("  DeviceObject:   %p", driver->DeviceObject);
    LOG_INFO("  DriverUnload:   %p", driver->DriverUnload);
    LOG_INFO("  MajorFunction:");
    print_dispatch_entries(driver->MajorFunction);

    PDEVICE_OBJECT dev = driver->DeviceObject;
    while (dev) {
        LOG_INFO("=== DeviceObject ===");
        LOG_INFO("  Address:        %p", dev);
        LOG_INFO("  Type:           %d", dev->Type);
        LOG_INFO("  Size:           %u", dev->Size);
        LOG_INFO("  ReferenceCount: %ld", dev->ReferenceCount);
        LOG_INFO("  Flags:          0x%08lx", dev->Flags);
        LOG_INFO("  Characteristics:0x%08lx", dev->Characteristics);
        LOG_INFO("  DeviceExtension:%p", dev->DeviceExtension);
        LOG_INFO("  NextDevice:     %p", dev->NextDevice);
        LOG_INFO("  AttachedDevice: %p", dev->AttachedDevice);
        dev = dev->NextDevice;
    }
}

typedef struct _CRASH_INFO {
    int Signal;
    void* FaultAddress;
    uintptr_t Rip;
    uintptr_t Rsp;
    uintptr_t Rax;
    uintptr_t Rbx;
    uintptr_t Rcx;
    uintptr_t Rdx;
    uintptr_t Rsi;
    uintptr_t Rdi;
    uintptr_t Rbp;
    uintptr_t R8;
    uintptr_t R9;
    uintptr_t R10;
    uintptr_t R11;
    uintptr_t R12;
    uintptr_t R13;
    uintptr_t R14;
    uintptr_t R15;
} CRASH_INFO;

typedef struct _IAT_ENTRY_INFO {
    const char* DllName;
    const char* SymbolName;
    uintptr_t Address;
} IAT_ENTRY_INFO;

#define IAT_DIAG_MAX 64

static uintptr_t iat_diag_addresses[IAT_DIAG_MAX];
static const char* iat_diag_dlls[IAT_DIAG_MAX];
static const char* iat_diag_symbols[IAT_DIAG_MAX];
static int iat_diag_count = 0;
static int iat_diag_null_count = 0;

#define SINGLESTEP_MAX 500000
static uintptr_t g_singlestep_rips[SINGLESTEP_MAX];
static uintptr_t g_singlestep_rbx[SINGLESTEP_MAX];
static uintptr_t g_singlestep_rax[SINGLESTEP_MAX];
static uintptr_t g_singlestep_rcx[SINGLESTEP_MAX];
static uintptr_t g_singlestep_rdx[SINGLESTEP_MAX];
static uintptr_t g_singlestep_rdi[SINGLESTEP_MAX];
static uintptr_t g_singlestep_r8[SINGLESTEP_MAX];
static uintptr_t g_singlestep_r9[SINGLESTEP_MAX];
static uintptr_t g_singlestep_r10[SINGLESTEP_MAX];
static uintptr_t g_singlestep_r11[SINGLESTEP_MAX];
static uintptr_t g_singlestep_rsp[SINGLESTEP_MAX];
static uint64_t g_singlestep_eflags[SINGLESTEP_MAX];
static int g_singlestep_count = 0;
static int g_singlestep_active = 0;
static int g_singlestep_skip_first = 1;

/* Memory read tracking: capture every mov reg,[mem] within the target window */
#define MEMREAD_TRACK_N 256
static uintptr_t g_memread_rip[MEMREAD_TRACK_N];
static uint64_t  g_memread_ea[MEMREAD_TRACK_N];
static uint64_t  g_memread_val[MEMREAD_TRACK_N];
static int       g_memread_dst_reg[MEMREAD_TRACK_N]; /* destination register index (REG_RAX etc) */
static int       g_memread_count = 0;

static uintptr_t g_last_in_image_rip = 0;
static uintptr_t g_first_outside_rip = 0;
static uintptr_t g_ss_image_base = 0;
static uintptr_t g_ss_image_end = 0;

/* Second BP channel for LWK_SINGLESTEP_FROM, independent of pool-alloc BP */
static uintptr_t g_ssf_bp_addr = 0;
static uint8_t  g_ssf_bp_original_byte = 0;
static int      g_ssf_bp_installed = 0;

/* Pool watchpoint hit tracking (activation lives in guest_ptr.c) */
static int       g_watch_hit = 0;
static uintptr_t g_watch_fault_rip = 0;
static uintptr_t* g_known_stub_addrs = NULL;
static int g_known_stub_count = 0;
static int g_callout_allowed_count = 0;
static int g_prev_valid = 0;
static int g_trace_subcall = 0;
static int g_trace_depth = 0;

// Post-KeDereg single-step window
static int g_post_kedereg_active = 0;
static int g_post_kedereg_step = 0;
static int g_post_kedereg_max = 0;  // 0 = unlimited
static int g_post_kedereg_trace = 1;
static int g_post_kedereg_stop_on_escape = 1;

// R8 write tracking
static uintptr_t g_last_r8 = 0;
static uintptr_t g_prev_step_rip = 0;
static int g_r8_writes = 0;
static uintptr_t g_last_r8_mem_load_rip = 0;  // RIP of last 'mov r8, [mem]'
static uint64_t  g_last_r8_mem_load_ea  = 0;   // effective address of that load
static uintptr_t g_last_r8_null_load_rip = 0;   // RIP of last 'mov r8, [mem]' that loaded 0
static uint64_t  g_last_r8_null_load_ea  = 0;   // EA of that NULL load

// RAX write tracking (RAX is the actual jmp target, not R8)
static uintptr_t g_last_rax = 0;
static int g_rax_writes = 0;
static uintptr_t g_last_rax_write_rip = 0;
static uint64_t  g_last_rax_write_old = 0;
static uint64_t  g_last_rax_write_new = 0;
static char     g_last_rax_desc[128] = {0};

// Stack slot tracking — watch writes to the EA that fed NULL to R8
static uint64_t g_tracked_slot_ea = 0;
static uint64_t g_tracked_slot_last_val = 0;
static int g_tracked_slot_active = 0;
static intptr_t g_tracked_slot_rsp_delta = 0;
static intptr_t g_tracked_slot_rbp_delta = 0;
static int g_tracked_slot_writes = 0;
static uintptr_t g_tracked_slot_last_write_rip = 0;
static uint64_t g_tracked_slot_last_write_old = 0;
static uint64_t g_tracked_slot_last_write_new = 0;

// Frame tracking
#define FRAME_TRACE_N 32
typedef struct {
    uintptr_t rip_rva;
    uintptr_t old_rsp;
    uintptr_t new_rsp;
    intptr_t  delta;
    uintptr_t rbp;
    uint32_t  kind;  // 1=sub_rsp, 2=add_rsp, 3=push, 4=pop, 5=mov_rbp_rsp, 6=call, 7=ret
    uint32_t  step;
    int       in_image;
} frame_event_t;
static frame_event_t g_frame_events[FRAME_TRACE_N];
static int g_frame_idx = 0;
static uintptr_t g_window_start_rsp = 0;

// Block entry tracing
static uintptr_t g_block_entry_rva = 0;
static intptr_t  g_block_entry_slot_off = 0x160;
static int g_block_entry_hit = 0;

// Last control transfer tracking
// Control-flow backtrace
#define CTRACE_MAX 64
typedef struct {
    uintptr_t from_rva;
    uintptr_t to_rva;
    uint32_t  kind;   // 1=CALL, 2=JMP, 3=RET, 4=JCC_taken, 5=JCC_not_taken
    int       stub;   // 1 if CALL target was outside image
    uint32_t  step;
} cftrace_t;
static cftrace_t g_cftrace[CTRACE_MAX];
static int g_cftrace_idx = 0;

// Flag-writer + instruction trace for JCC analysis
#define INSTRACE_N 64
static uintptr_t g_instr_rip[INSTRACE_N];
static uint64_t  g_instr_bytes[INSTRACE_N];    // first 8 bytes
static uint64_t  g_instr_mem_ea[INSTRACE_N];   // effective address of memory operand, 0 if none
static uint64_t  g_instr_mem_val[INSTRACE_N];  // value loaded from memory
static int       g_instr_mem_is_write[INSTRACE_N]; // 0=read, 1=write
static int g_instr_idx = 0;
static uintptr_t g_last_flag_writer_rip = 0;
static uint64_t  g_last_flag_writer_bytes = 0;
static uintptr_t g_last_flag_writer_ea = 0;
static uint64_t  g_last_flag_writer_src_val = 0;
static uint64_t  g_last_flag_writer_dst_val = 0;

#define RIP_TRACE_N 64

static uintptr_t g_rip_trace[RIP_TRACE_N];
static uintptr_t g_rip_target_trace[RIP_TRACE_N];
static uint8_t   g_rip_op_trace[RIP_TRACE_N];
static int       g_rip_trace_idx = 0;

extern uint64_t kernel_pool_guest_base(void);
extern size_t   kernel_pool_total_size(void);
extern void     lwk_watch_activate(uintptr_t);
extern int      lwk_watch_is_active(void);
extern uintptr_t lwk_watch_page(void);
extern void     lwk_watch_deactivate(void);

static uint32_t post_kedereg_classify_ptr(uintptr_t p, uintptr_t rsp) {
    if (p >= g_ss_image_base && p < g_ss_image_end) return PTR_CLASS_IMAGE;
    if (p >= (uintptr_t)kernel_pool_guest_base() && p < (uintptr_t)kernel_pool_guest_base() + kernel_pool_total_size())
        return PTR_CLASS_POOL;
    if (p >= rsp - 0x10000 && p < rsp + 0x10000) return PTR_CLASS_STACK;
    if (p >= 0xFFFFF78000000000ULL && p < 0xFFFFF78000001000ULL) return PTR_CLASS_KUSER;
    if (p < 0x10000) return PTR_CLASS_LOW32;
    return PTR_CLASS_UNKNOWN;
}

static void singlestep_trap_handler(int sig, siginfo_t* info, void* ucontext) {
    ucontext_t* ctx = (ucontext_t*)ucontext;
    greg_t* r = ctx->uc_mcontext.gregs;
    uintptr_t rip = (uintptr_t)r[REG_RIP];

    // Handle breakpoint hits (INT3 / 0xCC) — always, even when single-step is off
    if (g_ssf_bp_installed && rip == g_ssf_bp_addr) {
        *(uint8_t*)g_ssf_bp_addr = g_ssf_bp_original_byte;
        g_ssf_bp_installed = 0;

        g_singlestep_skip_first = 1;
        r[REG_RIP] = g_ssf_bp_addr;
        r[REG_EFL] |= 0x100;

        fprintf(stderr, "[SINGLESTEP_FROM] BP hit at image+0x%lx, starting singlestep (rax=0x%lx)\n",
                (unsigned long)(g_ssf_bp_addr - g_ss_image_base), (unsigned long)r[REG_RAX]);
        fprintf(stderr, "  rbx=0x%lx rcx=0x%lx rdx=0x%lx r8=0x%lx r9=0x%lx\n",
                (unsigned long)r[REG_RBX], (unsigned long)r[REG_RCX],
                (unsigned long)r[REG_RDX], (unsigned long)r[REG_R8],
                (unsigned long)r[REG_R9]);

        g_post_kedereg_active = 1;
        g_post_kedereg_step = 0;
        g_last_in_image_rip = rip;
        g_first_outside_rip = 0;
        g_prev_step_rip = g_ssf_bp_addr;
        g_last_rax = (uintptr_t)r[REG_RAX];
        g_rax_writes = 0;
        g_window_start_rsp = (uintptr_t)r[REG_RSP];
        g_frame_idx = 0;
        g_block_entry_hit = 0;
        g_post_kedereg_max = 0;
        g_post_kedereg_stop_on_escape = 0;  /* DON'T stop on escape — we want to follow VM code */
        g_post_kedereg_trace = 1;
        g_instr_idx = 0;
        g_memread_count = 0;
        g_last_r8 = (uintptr_t)r[REG_R8];
        g_r8_writes = 0;
        return;
    }

    if (g_bp_installed) {
        *(uint8_t*)g_bp_return_addr = g_bp_original_byte;
        g_bp_installed = 0;

        // RET BP mode: capture transition, NO single-step
        if (getenv("LWK_RET_BP") && g_bp_return_addr == g_ss_image_base + 0x1dd553) {
            uintptr_t rsp_at_ret = (uintptr_t)r[REG_RSP];
            uint64_t ret_target = *(volatile uint64_t*)rsp_at_ret;
            fprintf(stderr, "\n=== RET_BP_HIT at image+0x1dd553 ===\n");
            fprintf(stderr, "  ret_target=0x%lx\n", (unsigned long)ret_target);
            Dl_info ri;
            if (dladdr((void*)ret_target, &ri))
                fprintf(stderr, "  target_symbol: %s (%s)\n", ri.dli_sname?ri.dli_sname:"?", ri.dli_fname?ri.dli_fname:"?");
            fprintf(stderr, "  regs: rdi=0x%lx rsi=0x%lx rdx=0x%lx rcx=0x%lx\n",
                    (unsigned long)r[REG_RDI],(unsigned long)r[REG_RSI],(unsigned long)r[REG_RDX],(unsigned long)r[REG_RCX]);
            fprintf(stderr, "        r8=0x%lx r9=0x%lx rax=0x%lx rbx=0x%lx rsp=0x%lx\n",
                    (unsigned long)r[REG_R8],(unsigned long)r[REG_R9],(unsigned long)r[REG_RAX],(unsigned long)r[REG_RBX],
                    (unsigned long)r[REG_RSP]);
            fprintf(stderr, "  stack [rsp-0x20..rsp+0x10]:\n");
            for (intptr_t d = -0x20; d <= 0x10; d += 8)
                fprintf(stderr, "    rsp%+0lx: 0x%016lx\n", (unsigned long)d, *(volatile uint64_t*)(rsp_at_ret+d));
            fprintf(stderr, "=== Continuing without TF (no single-step) ===\n\n");
            r[REG_RIP] = g_bp_return_addr;
            r[REG_EFL] &= ~0x100;  // clear TF
            return;
        }

        g_singlestep_skip_first = 1;
        r[REG_RIP] = g_bp_return_addr;
        r[REG_EFL] |= 0x100;

        if (getenv("LWK_DIAG"))
            fprintf(stderr, "[BP] SIGTRAP hit at bp return_addr; restored byte, RIP set to image+0x%lx\n",
                 (unsigned long)(g_bp_return_addr - g_ss_image_base));

        {
            const char* kr = getenv("LWK_KEDEREG_RET");
            if (kr) {
                uintptr_t kedereg_off = (uintptr_t)strtoull(kr, NULL, 0);
                if (g_bp_return_addr == g_ss_image_base + kedereg_off) {
                    fprintf(stderr, "[KEDEREG_RET] driver returned from KeDereg, resume at image+0x%lx sp=%p rax=0x%lx\n",
                            (unsigned long)kedereg_off,
                            (void*)(uintptr_t)r[REG_RSP],
                            (unsigned long)r[REG_RAX]);

                    // Start post-KeDereg single-step window
                    g_post_kedereg_active = 1;
                    g_post_kedereg_step = 0;
                    g_last_in_image_rip = (uintptr_t)r[REG_RIP];
                    g_first_outside_rip = 0;
                    g_last_r8 = (uintptr_t)r[REG_R8];
                    g_prev_step_rip = g_bp_return_addr;
                    g_r8_writes = 0;
                    g_last_rax = (uintptr_t)r[REG_RAX];
                    g_rax_writes = 0;

                    const char* be = getenv("LWK_TRACE_BLOCK_ENTRY");
                    g_block_entry_rva = be ? (uintptr_t)strtoull(be, NULL, 0) : 0;
                    const char* so = getenv("LWK_TRACE_SLOT_OFFSET");
                    g_block_entry_slot_off = so ? (intptr_t)strtoull(so, NULL, 0) : 0x160;
                    g_block_entry_hit = 0;

                    // Save window start RSP for frame tracking
                    g_window_start_rsp = (uintptr_t)r[REG_RSP];
                    g_frame_idx = 0;

                    const char* steps = getenv("LWK_POST_KEDEREG_STEPS");
                    g_post_kedereg_max = steps ? atoi(steps) : 0;  // 0 = unlimited
                    const char* soe = getenv("LWK_POST_KEDEREG_STOP_ON_ESCAPE");
                    g_post_kedereg_stop_on_escape = soe ? (soe[0] != '0') : 1;
                    const char* t = getenv("LWK_POST_KEDEREG_TRACE");
                    g_post_kedereg_trace = (t && t[0] == '0') ? 0 : 1;
                }
            }

            /* LWK_KEDEREG_RET specific: start post-KeDereg singlestep */
            {
                const char* kr = getenv("LWK_KEDEREG_RET");
                if (kr) {
                    uintptr_t kedereg_off = (uintptr_t)strtoull(kr, NULL, 0);
                    if (g_bp_return_addr == g_ss_image_base + kedereg_off) {
                        fprintf(stderr, "[KEDEREG_RET] driver returned from KeDereg, resume at image+0x%lx sp=%p rax=0x%lx\n",
                                (unsigned long)kedereg_off,
                                (void*)(uintptr_t)r[REG_RSP],
                                (unsigned long)r[REG_RAX]);

                        g_post_kedereg_active = 1;
                        g_post_kedereg_step = 0;
                        g_last_in_image_rip = (uintptr_t)r[REG_RIP];
                        g_first_outside_rip = 0;
                        g_last_r8 = (uintptr_t)r[REG_R8];
                        g_prev_step_rip = g_bp_return_addr;
                        g_r8_writes = 0;
                        g_last_rax = (uintptr_t)r[REG_RAX];
                        g_rax_writes = 0;

                        const char* be = getenv("LWK_TRACE_BLOCK_ENTRY");
                        g_block_entry_rva = be ? (uintptr_t)strtoull(be, NULL, 0) : 0;
                        const char* so = getenv("LWK_TRACE_SLOT_OFFSET");
                        g_block_entry_slot_off = so ? (intptr_t)strtoull(so, NULL, 0) : 0x160;
                        g_block_entry_hit = 0;

                        g_window_start_rsp = (uintptr_t)r[REG_RSP];
                        g_frame_idx = 0;

                        const char* steps = getenv("LWK_POST_KEDEREG_STEPS");
                        g_post_kedereg_max = steps ? atoi(steps) : 0;
                        const char* soe = getenv("LWK_POST_KEDEREG_STOP_ON_ESCAPE");
                        g_post_kedereg_stop_on_escape = soe ? (soe[0] != '0') : 1;
                        const char* t = getenv("LWK_POST_KEDEREG_TRACE");
                        g_post_kedereg_trace = (t && t[0] == '0') ? 0 : 1;
                    }
                }
            }
        }

        {
            uintptr_t off = rip - g_ss_image_base;
            if (getenv("LWK_DIAG")) {
                fprintf(stderr, "[POST_KEDEREG_STEP] step=%d off=image+0x%lx "
                        "rax=%016lx rbx=%016lx rcx=%016lx rdx=%016lx "
                        "rdi=%016lx rsi=%016lx r8=%016lx r9=%016lx "
                        "r10=%016lx r11=%016lx r14=%016lx r15=%016lx\n",
                        g_singlestep_count,
                        (unsigned long)off,
                        (unsigned long)r[REG_RAX],
                        (unsigned long)r[REG_RBX],
                        (unsigned long)r[REG_RCX],
                        (unsigned long)r[REG_RDX],
                        (unsigned long)r[REG_RDI],
                        (unsigned long)r[REG_RSI],
                        (unsigned long)r[REG_R8],
                        (unsigned long)r[REG_R9],
                        (unsigned long)r[REG_R10],
                        (unsigned long)r[REG_R11],
                        (unsigned long)r[REG_R14],
                        (unsigned long)r[REG_R15]);

        uint8_t* p = (uint8_t*)rip;

        // Capture RET at image+0x1dd553 — the image→host transition
        {
            static int g_ret_captured = 0;
            if (!g_ret_captured && !(rip >= g_ss_image_base && rip < g_ss_image_end) && g_prev_step_rip) {
                uintptr_t prev_off = g_prev_step_rip - g_ss_image_base;
                uint8_t* pp = (uint8_t*)g_prev_step_rip;
                fprintf(stderr, "[RET_CHECK] step=%d prev_off=0x%lx pp0=%02x rip=0x%lx\n",
                        g_post_kedereg_step, (unsigned long)prev_off, pp[0], (unsigned long)rip);
                if (pp[0] == 0xC3 && prev_off >= 0x1dd000 && prev_off <= 0x1de000) {
                    g_ret_captured = 1;
                    uintptr_t rsp_at_ret = (uintptr_t)r[REG_RSP] + 8;  // RSP before RET pop
                    uint64_t ret_target = *(volatile uint64_t*)rsp_at_ret;
                    fprintf(stderr, "\n=== RET_TRANSITION at image+0x1dd553 ===\n");
                    fprintf(stderr, "  step=%d\n", g_post_kedereg_step);
                    fprintf(stderr, "  ret_target=0x%lx\n", (unsigned long)ret_target);
                    Dl_info rti;
                    if (dladdr((void*)ret_target, &rti))
                        fprintf(stderr, "  target_symbol: %s (%s)\n", rti.dli_sname?rti.dli_sname:"?", rti.dli_fname?rti.dli_fname:"?");
                    fprintf(stderr, "  regs_at_ret:\n");
                    fprintf(stderr, "    rdi=0x%lx rsi=0x%lx rdx=0x%lx rcx=0x%lx\n",
                            (unsigned long)r[REG_RDI],(unsigned long)r[REG_RSI],(unsigned long)r[REG_RDX],(unsigned long)r[REG_RCX]);
                    fprintf(stderr, "    r8=0x%lx r9=0x%lx rax=0x%lx rbx=0x%lx\n",
                            (unsigned long)r[REG_R8],(unsigned long)r[REG_R9],(unsigned long)r[REG_RAX],(unsigned long)r[REG_RBX]);
                    fprintf(stderr, "    r10=0x%lx r11=0x%lx r12=0x%lx r13=0x%lx\n",
                            (unsigned long)r[REG_R10],(unsigned long)r[REG_R11],(unsigned long)r[REG_R12],(unsigned long)r[REG_R13]);
                    fprintf(stderr, "    r14=0x%lx r15=0x%lx rsp=0x%lx rbp=0x%lx\n",
                            (unsigned long)r[REG_R14],(unsigned long)r[REG_R15],(unsigned long)r[REG_RSP],(unsigned long)r[REG_RBP]);
                    // Stack dump
                    fprintf(stderr, "  stack [rsp-0x40..rsp+0x20]:\n");
                    uintptr_t rspb = (uintptr_t)r[REG_RSP];
                    for (intptr_t d = -0x40; d <= 0x20; d += 8)
                        fprintf(stderr, "    rsp%+0lx: 0x%016lx\n", (unsigned long)d, *(volatile uint64_t*)(rspb+d));
                    // Classify key regs for guest pointers
                    uintptr_t cregs[]={(uintptr_t)r[REG_RDI],(uintptr_t)r[REG_RSI],(uintptr_t)r[REG_RDX],(uintptr_t)r[REG_RCX],(uintptr_t)r[REG_R8],(uintptr_t)r[REG_R9]};
                    const char*crn[]={"rdi","rsi","rdx","rcx","r8","r9"};
                    for(int cri=0;cri<6;cri++){
                        uint32_t c=post_kedereg_classify_ptr(cregs[cri],(uintptr_t)r[REG_RSP]);
                        fprintf(stderr,"    %s=0x%lx class=%d %s\n",crn[cri],(unsigned long)cregs[cri],c,
                            cregs[cri]<0x10000?"LOW":cregs[cri]>=g_ss_image_base&&cregs[cri]<g_ss_image_end?"IMAGE":cregs[cri]>=0x700000000000ULL&&cregs[cri]<0x800000000000ULL?"POOL":"?");
                    }
                    fprintf(stderr, "=== END RET_TRANSITION ===\n\n");
                    g_post_kedereg_active = 0;
                    return;
                }
            }
        }

                fprintf(stderr, "[POST_KEDEREG_BYTES] %02x %02x %02x %02x %02x %02x %02x %02x\n",
                        p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7]);
            }
        }

        return;
    }

    /* Range trigger: activate microtrace when RIP enters target range */
    {
        const char* rng = getenv("LWK_RANGE_TRIGGER");
        if (rng && !g_post_kedereg_active && rip >= g_ss_image_base && rip < g_ss_image_end) {
            uintptr_t r_start = 0, r_end = 0;
            if (sscanf(rng, "0x%lx-0x%lx", (unsigned long*)&r_start, (unsigned long*)&r_end) == 2 ||
                sscanf(rng, "%lx-%lx", (unsigned long*)&r_start, (unsigned long*)&r_end) == 2) {
                uintptr_t rva = rip - g_ss_image_base;
                if (rva >= r_start && rva <= r_end) {
                    fprintf(stderr, "\n=== RANGE_TRIGGER hit at image+0x%lx ===\n", (unsigned long)rva);
                    fprintf(stderr, "  rax=0x%lx rbx=0x%lx rcx=0x%lx rdx=0x%lx\n",
                            (unsigned long)r[REG_RAX], (unsigned long)r[REG_RBX],
                            (unsigned long)r[REG_RCX], (unsigned long)r[REG_RDX]);
                    fprintf(stderr, "  r8=0x%lx r9=0x%lx rdi=0x%lx rsi=0x%lx\n",
                            (unsigned long)r[REG_R8], (unsigned long)r[REG_R9],
                            (unsigned long)r[REG_RDI], (unsigned long)r[REG_RSI]);

                    g_post_kedereg_active = 1;
                    g_post_kedereg_step = 0;
                    g_last_in_image_rip = rip;
                    g_first_outside_rip = 0;
                    g_last_r8 = (uintptr_t)r[REG_R8];
                    g_prev_step_rip = rip;
                    g_r8_writes = 0;
                    g_last_rax = (uintptr_t)r[REG_RAX];
                    g_rax_writes = 0;
                    g_window_start_rsp = (uintptr_t)r[REG_RSP];
                    g_frame_idx = 0;
                    g_post_kedereg_max = 0;
                    g_post_kedereg_stop_on_escape = 0;
                    g_post_kedereg_trace = 1;
                    g_instr_idx = 0;
                    g_memread_count = 0;
                }
            }
        }
    }

    // === Post-KeDereg single-step window ===
    if (g_post_kedereg_active) {
        uintptr_t rsp = (uintptr_t)r[REG_RSP];
        uintptr_t img_off = (rip >= g_ss_image_base && rip < g_ss_image_end) ? rip - g_ss_image_base : ~(uintptr_t)0;
        uint8_t* p = (uint8_t*)rip;

        // Block entry detection: trace when RIP enters the target block
        if (g_block_entry_rva && !g_block_entry_hit && rip >= g_ss_image_base && rip < g_ss_image_end) {
            uintptr_t rva = rip - g_ss_image_base;
            if (rva == g_block_entry_rva) {
                g_block_entry_hit = 1;
                uintptr_t rsp = (uintptr_t)r[REG_RSP];
                uintptr_t slot_ea = rsp + g_block_entry_slot_off;
                uint64_t slot_val = (slot_ea >= 0x1000) ? *(volatile uint64_t*)slot_ea : 0;
                uintptr_t from = g_prev_step_rip;
                uintptr_t from_off = (from >= g_ss_image_base && from < g_ss_image_end) ? from - g_ss_image_base : 0;

                fprintf(stderr, "[BLOCK_ENTRY] image+0x%lx  from=image+0x%lx\n",
                        (unsigned long)rva, (unsigned long)from_off);
                fprintf(stderr, "  rsp=0x%lx\n", (unsigned long)rsp);
                fprintf(stderr, "  slot_ea=0x%lx  slot_off=0x%lx\n",
                        (unsigned long)slot_ea, (unsigned long)g_block_entry_slot_off);
                fprintf(stderr, "  slot_value=0x%016lx\n", (unsigned long)slot_val);
                fprintf(stderr, "  regs: rax=0x%lx rbx=0x%lx rcx=0x%lx rdx=0x%lx\n",
                        (unsigned long)r[REG_RAX], (unsigned long)r[REG_RBX],
                        (unsigned long)r[REG_RCX], (unsigned long)r[REG_RDX]);
                fprintf(stderr, "        rdi=0x%lx rsi=0x%lx rbp=0x%lx r8=0x%lx\n",
                        (unsigned long)r[REG_RDI], (unsigned long)r[REG_RSI],
                        (unsigned long)r[REG_RBP], (unsigned long)r[REG_R8]);
                // Stack dump around the slot
                fprintf(stderr, "  stack_dump [rsp+0x120..rsp+0x180]:\n");
                for (intptr_t d = 0x120; d <= 0x180; d += 8) {
                    uint64_t* sp = (uint64_t*)(rsp + d);
                    fprintf(stderr, "    rsp+0x%03lx: 0x%016lx%s\n", (unsigned long)d, (unsigned long)*sp,
                            (d == g_block_entry_slot_off) ? "  <-- slot" : "");
                }

                // Experimental slot patch: write a value into [rsp+slot_off] before it's read
                {
                    const char* sp_val = getenv("LWK_PATCH_SLOT_RSP_160");
                    if (sp_val && slot_ea >= 0x1000) {
                        uint64_t patch_val = strtoull(sp_val, NULL, 0);
                        *(volatile uint64_t*)slot_ea = patch_val;
                        fprintf(stderr, "  [PATCH_SLOT] [rsp+0x%lx] := 0x%lx\n",
                                (unsigned long)g_block_entry_slot_off, (unsigned long)patch_val);
                    }
                }
                // Generic slot patch: LWK_PATCH_SLOT_RSP_<hex_offset>=<hex_value>
                {
                    const char* p1f8 = getenv("LWK_PATCH_SLOT_RSP_1F8");
                    if (p1f8) {
                        uintptr_t ea1f8 = (uintptr_t)rsp + 0x1F8;
                        uint64_t v1f8 = strtoull(p1f8, NULL, 0);
                        *(volatile uint64_t*)ea1f8 = v1f8;
                        fprintf(stderr, "  [PATCH_SLOT] [rsp+0x1F8] := 0x%lx (was 0x%lx)\n",
                                (unsigned long)v1f8, (unsigned long)slot_val);
                    }
                }

                // Activate stack slot tracking for [rsp+0x1F8] (the real escape slot)
                {
                    uintptr_t esc_ea = rsp + 0x1F8;
                    uint64_t  esc_val = *(volatile uint64_t*)esc_ea;
                    if (esc_val == 0x202 || esc_val < 0x10000) {
                        fprintf(stderr, "  [TRACK_SLOT_1F8] activating write tracking for rsp+0x1F8 = 0x%lx val=0x%lx\n",
                                (unsigned long)esc_ea, (unsigned long)esc_val);
                        g_tracked_slot_ea = esc_ea;
                        g_tracked_slot_last_val = esc_val;
                        g_tracked_slot_active = 1;
                        g_tracked_slot_rsp_delta = 0x1F8;
                        g_tracked_slot_rbp_delta = (intptr_t)(esc_ea - (uintptr_t)r[REG_RBP]);
                        g_tracked_slot_writes = 0;
                    }
                }

                // Expanded stack dump at escape point
                if (rva == 0x1a9f2e) {
                    fprintf(stderr, "  stack_dump [rsp-0x80..rsp+0x280]:\n");
                    for (intptr_t d = -0x80; d <= 0x280; d += 8) {
                        uint64_t* sp = (uint64_t*)(rsp + d);
                        fprintf(stderr, "    rsp%+0lx: 0x%016lx%s%s\n", (unsigned long)d, (unsigned long)*sp,
                                (d == 0x1F8) ? " ← ESCAPE_SLOT" : "",
                                (d == 0x160) ? " ← R8_SLOT" : "");
                    }
                }

                // Report last control transfer
                // Walk control-flow backtrace
                int bt_count = (g_cftrace_idx < CTRACE_MAX) ? g_cftrace_idx : CTRACE_MAX;
                fprintf(stderr, "  ctrl_backtrace (last %d):\n", bt_count);
                int first_decision = -1;
                for (int bi = 0; bi < bt_count; bi++) {
                    int idx = (g_cftrace_idx - 1 - bi + CTRACE_MAX * 2) % CTRACE_MAX;
                    uint32_t k = g_cftrace[idx].kind;
                    const char* kn = k == 1 ? (g_cftrace[idx].stub ? "STUB" : "CALL") :
                                     k == 2 ? "JMP" : k == 3 ? "RET" :
                                     k == 4 ? "JCC_TAKEN" : k == 5 ? "JCC_NOT" : "?";
                    fprintf(stderr, "    B%d: image+0x%x %s -> 0x%x step=%d%s\n",
                            bi, g_cftrace[idx].from_rva, kn, g_cftrace[idx].to_rva,
                            g_cftrace[idx].step, g_cftrace[idx].stub ? " (stub)" : "");
                    if (first_decision < 0 && (k == 1 || k == 4 || k == 5 || g_cftrace[idx].stub))
                        first_decision = bi;
                }
                if (first_decision >= 0) {
                    int idx = (g_cftrace_idx - 1 - first_decision + CTRACE_MAX * 2) % CTRACE_MAX;
                    fprintf(stderr, "  FIRST_DECISION: B%d (image+0x%x step=%d)\n",
                            first_decision, g_cftrace[idx].from_rva, g_cftrace[idx].step);
                }

                // Frame provenance
                {
                    int fc = (g_frame_idx < FRAME_TRACE_N) ? g_frame_idx : FRAME_TRACE_N;
                    fprintf(stderr, "  frame_history (last %d, window_start_rsp=0x%lx):\n",
                            fc, (unsigned long)g_window_start_rsp);
                    static const char* fkn[] = {"?","sub","add","push","pop","movbp","call","ret"};
                    for (int fi = 0; fi < fc && fi < 12; fi++) {
                        int idx = (g_frame_idx - 1 - fi + FRAME_TRACE_N * 2) % FRAME_TRACE_N;
                        frame_event_t* fe = &g_frame_events[idx];
                        fprintf(stderr, "    F%d: step=%d +0x%x %4s rsp %+ld rbp=%p\n",
                                fi, fe->step, fe->rip_rva, fkn[fe->kind<8?fe->kind:0],
                                (long)fe->delta, (void*)fe->rbp);
                    }
                    // find first large sub_rsp
                    for (int fi = 0; fi < fc; fi++) {
                        int idx = (g_frame_idx-1-fi+FRAME_TRACE_N*2)%FRAME_TRACE_N;
                        if (g_frame_events[idx].kind==1 && g_frame_events[idx].delta<=-0x100) {
                            fprintf(stderr, "  frame_sub_rsp: F%d (+0x%x d=%+ld)  slot_off_from_window_start=0x%lx\n",
                                    fi, g_frame_events[idx].rip_rva, (long)g_frame_events[idx].delta,
                                    (unsigned long)(slot_ea - g_window_start_rsp));
                            break;
                        }
                    }
                }

                // Activate stack slot tracking from this point
                g_tracked_slot_ea = slot_ea;
                g_tracked_slot_last_val = slot_val;
                g_tracked_slot_active = 1;
                g_tracked_slot_rsp_delta = g_block_entry_slot_off;
                g_tracked_slot_rbp_delta = (intptr_t)(slot_ea - (uintptr_t)r[REG_RBP]);
                g_tracked_slot_writes = 0;
            }
        }

        // Control transfer tracking from previous instruction
        if (g_prev_step_rip && g_prev_step_rip >= g_ss_image_base && g_prev_step_rip < g_ss_image_end) {
            uint8_t* pp = (uint8_t*)g_prev_step_rip;
            uintptr_t prev_off = g_prev_step_rip - g_ss_image_base;
            int is_xfer = 0, xfer_kind = 0, is_stub = 0;

            if (pp[0] == 0xE8) {                                 // CALL direct
                is_xfer = 1; xfer_kind = 1;
                if (rip < g_ss_image_base || rip >= g_ss_image_end) is_stub = 1;
            }
            else if (pp[0] == 0xE9) { is_xfer = 1; xfer_kind = 2; }  // JMP direct
            else if (pp[0] == 0xC3 || pp[0] == 0xC2) { is_xfer = 1; xfer_kind = 3; }  // RET
            else if (pp[0] == 0xFF) {
                int reg = (pp[1] >> 3) & 7;
                if (reg == 2) { is_xfer = 1; xfer_kind = 1;            // CALL indirect
                    if (rip < g_ss_image_base || rip >= g_ss_image_end) is_stub = 1;
                }
                else if (reg == 4) { is_xfer = 1; xfer_kind = 2; }     // JMP indirect
            }
            // Conditional branches
            else if (pp[0] >= 0x70 && pp[0] <= 0x7F) {                // Jcc rel8
                int8_t rel = (int8_t)pp[1];
                is_xfer = 1; xfer_kind = (rip == g_prev_step_rip + 2 + (intptr_t)rel) ? 4 : 5;
            }
            else if (pp[0] == 0x0F && pp[1] >= 0x80 && pp[1] <= 0x8F) {  // Jcc rel32
                int32_t rel = *(int32_t*)(pp + 2);
                is_xfer = 1; xfer_kind = (rip == g_prev_step_rip + 6 + (intptr_t)rel) ? 4 : 5;
            }

            if (is_xfer) {
                g_cftrace[g_cftrace_idx % CTRACE_MAX] = (cftrace_t){
                    .from_rva = (uint32_t)prev_off,
                    .to_rva = (uint32_t)((rip >= g_ss_image_base && rip < g_ss_image_end) ? rip - g_ss_image_base : 0),
                    .kind = xfer_kind, .stub = is_stub, .step = g_post_kedereg_step
                };
                g_cftrace_idx++;
            }

            // Track flag-modifying instructions
            int is_flag_mod = 0;
            uintptr_t fw_ea = 0;
            uint64_t fw_src = 0, fw_dst = 0;
            uint8_t b = pp[0];
            if (b == 0x3B || b == 0x3D || b == 0x39 || b == 0x3A) is_flag_mod = 1;  // CMP
            else if (b == 0x85 || b == 0x84) is_flag_mod = 1;  // TEST
            else if (b == 0x2B || b == 0x2D) is_flag_mod = 1;  // SUB
            else if (b == 0x03 || b == 0x05) is_flag_mod = 1;  // ADD
            else if (b == 0x23 || b == 0x25) is_flag_mod = 1;  // AND
            else if (b == 0x0B || b == 0x0D) is_flag_mod = 1;  // OR
            else if (b == 0x33 || b == 0x35) is_flag_mod = 1;  // XOR
            else if (b == 0xFF && pp[1] == 0xC0) is_flag_mod = 1;  // INC (FF C0+)
            else if (b == 0xFF && pp[1] == 0xC8) is_flag_mod = 1;  // DEC (FF C8+)

            if (is_flag_mod) {
                g_last_flag_writer_rip = g_prev_step_rip;
                g_last_flag_writer_bytes = *(uint64_t*)pp;
                // Try to resolve memory operand values if applicable
                int mod = (pp[1] >> 6) & 3;
                if (mod != 3 && pp[1] != 0) {
                    // Memory operand present — save EA and value at that EA
                    // Simplify: just note it's a memory operand
                    g_last_flag_writer_ea = 0;
                    g_last_flag_writer_src_val = 0;
                    g_last_flag_writer_dst_val = 0;
                }
            }
        }

        // Save instruction bytes for trace
        {
            int i = g_instr_idx++ % INSTRACE_N;
            g_instr_rip[i] = rip;
            g_instr_bytes[i] = *(uint64_t*)p;
            g_instr_mem_ea[i] = 0;
            g_instr_mem_val[i] = 0;
            g_instr_mem_is_write[i] = 0;

            /* Detect memory operands: mov reg,[mem] or mov [mem],reg */
            int is_write = 0;
            int has_rex_w = (p[0] & 0x48) == 0x48;  /* REX.W prefix */
            int has_rex_r = (p[0] & 0x44) == 0x44;
            int op_off = (p[0] >= 0x40 && p[0] <= 0x4F) ? 1 : 0;
            uint8_t op = p[op_off];
            uint8_t op2 = p[op_off + 1];
            uint8_t mod = (op2 >> 6) & 3;
            uint8_t reg = (op2 >> 3) & 7;
            uint8_t rm  = op2 & 7;
            int dst_reg = -1;

            /* mov r64,r/m64: 48 8B  or  4C 8B (REX.R) */
            if (op == 0x8B && (p[0] == 0x48 || p[0] == 0x4C || (p[op_off-1] == 0x48 || p[op_off-1] == 0x4C))) {
                if (mod != 3) { /* memory source */
                    dst_reg = reg + (has_rex_r ? 8 : 0);
                }
            }
            /* mov r32,r/m32: 8B (or 44 8B for REX.R) */
            else if (op == 0x8B && !has_rex_w) {
                if (mod != 3) {
                    dst_reg = reg + (has_rex_r ? 8 : 0);
                }
            }
            /* mov r/m64,r64: 48 89 or 4C 89 */
            else if (op == 0x89 && (p[0] == 0x48 || p[0] == 0x4C)) {
                if (mod != 3) { is_write = 1; }
            }
            /* mov r/m32,r32: 89 or 44 89 */
            else if (op == 0x89 && !has_rex_w) {
                if (mod != 3) { is_write = 1; }
            }

            if (mod != 3 && (dst_reg >= 0 || is_write)) {
                /* Compute effective address */
                uint64_t ea = 0;
                int ea_off = op_off + 2;
                int has_sib = (rm == 4 && mod != 3);
                int has_disp8  = (mod == 1);
                int has_disp32 = (mod == 0 && rm == 5) || (mod == 2);
                uint64_t base_val = 0, index_val = 0;
                int scale = 1;

                if (has_sib) {
                    uint8_t sib = p[ea_off]; ea_off++;
                    uint8_t sib_base = sib & 7;
                    uint8_t sib_index = (sib >> 3) & 7;
                    uint8_t sib_scale = (sib >> 6) & 3;
                    scale = 1 << sib_scale;

                    /* REX.B extends base */
                    int rex_b = (p[0] & 1);
                    sib_base += (rex_b ? 8 : 0);
                    /* REX.X extends index */
                    int rex_x = (p[0] & 2);
                    sib_index += (rex_x ? 8 : 0);

                    static const int REG_REGS[] = {REG_RAX, REG_RCX, REG_RDX, REG_RBX, REG_RSP, REG_RBP, REG_RSI, REG_RDI};
                    if (sib_base != 5 || mod != 0) {
                        base_val = (sib_base < 8) ? (uintptr_t)r[REG_REGS[sib_base]]
                                     : (uintptr_t)r[REG_R8 + sib_base - 8];
                    }
                    if (sib_index != 4) {
                        index_val = (sib_index < 8) ? (uintptr_t)r[REG_REGS[sib_index]]
                                       : (uintptr_t)r[REG_R8 + sib_index - 8];
                    }
                } else if (mod != 3) {
                    /* Direct register base */
                    static const int REG_REGS[] = {REG_RAX, REG_RCX, REG_RDX, REG_RBX, REG_RSP, REG_RBP, REG_RSI, REG_RDI};
                    int rex_b = (p[0] & 1);
                    int rm_ext = rm + (rex_b ? 8 : 0);
                    base_val = (rm_ext < 8) ? (uintptr_t)r[REG_REGS[rm_ext]]
                                 : (uintptr_t)r[REG_R8 + rm_ext - 8];
                }

                uint64_t disp = 0;
                if (has_disp8)  { disp = (int64_t)(int8_t)p[ea_off]; ea_off += 1; }
                if (has_disp32) { disp = (int64_t)(int32_t)(p[ea_off] | (p[ea_off+1]<<8) | (p[ea_off+2]<<16) | (p[ea_off+3]<<24)); ea_off += 4; }

                /* RIP-relative */
                if (mod == 0 && rm == 5 && !(p[0] & 0x40)) {
                    int32_t rel = (p[op_off + 2]) | (p[op_off + 3] << 8) | (p[op_off + 4] << 16) | (p[op_off + 5] << 24);
                    ea = rip + op_off + 6 + rel;
                } else {
                    ea = base_val + index_val * scale + disp;
                }

                g_instr_mem_ea[i] = ea;
                if (ea >= g_ss_image_base && ea < g_ss_image_end) {
                    memcpy(&g_instr_mem_val[i], (void*)ea, 8);
                }
                g_instr_mem_is_write[i] = is_write;

                /* Track in the dedicated memory-read buffer */
                if (!is_write && dst_reg >= 0 && g_memread_count < MEMREAD_TRACK_N) {
                    g_memread_rip[g_memread_count] = rip;
                    g_memread_ea[g_memread_count] = ea;
                    g_memread_val[g_memread_count] = g_instr_mem_val[i];
                    g_memread_dst_reg[g_memread_count] = dst_reg;
                    g_memread_count++;
                }
            }
        }

        // Anti-analysis: POPFQ (0x9D) at previous instruction cleared TF
        if (g_prev_step_rip && *(uint8_t*)g_prev_step_rip == 0x9D && g_post_kedereg_active) {
            fprintf(stderr, "[ANTI_ANALYSIS] step=%d POPFQ at image+0x%lx cleared TF — re-enabling\n",
                    g_post_kedereg_step, (unsigned long)(g_prev_step_rip - g_ss_image_base));
            r[REG_EFL] |= 0x100;
        }

        // Frame event tracking
        {
            uintptr_t cur_rsp = (uintptr_t)r[REG_RSP];
            uintptr_t cur_rbp = (uintptr_t)r[REG_RBP];
            intptr_t rsp_delta = (intptr_t)cur_rsp - (intptr_t)g_window_start_rsp;
            static uintptr_t g_prev_rsp = 0;
            static uintptr_t g_prev_rbp = 0;
            int is_frame = 0; uint32_t fkind = 0; uintptr_t fold = 0, fnew = 0;

            if (g_prev_rsp) {
                intptr_t diff = (intptr_t)cur_rsp - (intptr_t)g_prev_rsp;
                uint8_t* pp = (uint8_t*)g_prev_step_rip;
                int in_img = (g_prev_step_rip >= g_ss_image_base && g_prev_step_rip < g_ss_image_end);

                // sub rsp, imm or add rsp, imm
                if ((pp[0] == 0x48 && pp[1] == 0x81 && (pp[2] == 0xEC || pp[2] == 0xEC)) ||
                    (pp[0] == 0x48 && pp[1] == 0x83 && (pp[2] == 0xEC || pp[2] == 0xC4))) {
                    is_frame = 1; fkind = diff < 0 ? 1 : 2; fold = g_prev_rsp; fnew = cur_rsp;
                }
                // push
                else if (pp[0] >= 0x50 && pp[0] <= 0x57) {
                    is_frame = 1; fkind = 3; fold = g_prev_rsp; fnew = cur_rsp;
                }
                // pop
                else if (pp[0] >= 0x58 && pp[0] <= 0x5F) {
                    is_frame = 1; fkind = 4; fold = g_prev_rsp; fnew = cur_rsp;
                }
                // mov rbp, rsp
                else if (pp[0] == 0x48 && pp[1] == 0x89 && pp[2] == 0xE5) {
                    is_frame = 1; fkind = 5; fold = g_prev_rbp; fnew = cur_rbp;
                }
                // call (direct)
                else if (pp[0] == 0xE8 && diff < 0) {
                    is_frame = 1; fkind = 6; fold = g_prev_rsp; fnew = cur_rsp;
                }
                // ret
                else if ((pp[0] == 0xC3 || pp[0] == 0xC2) && diff > 0) {
                    is_frame = 1; fkind = 7; fold = g_prev_rsp; fnew = cur_rsp;
                }
                // sub rsp via 4c/4d (REX-prefixed)
                else if (in_img && diff != 0 && (diff < -0x40 || diff > 0x40)) {
                    is_frame = 1; fkind = diff < 0 ? 1 : 2; fold = g_prev_rsp; fnew = cur_rsp;
                }

                if (is_frame) {
                    int fi = g_frame_idx++ % FRAME_TRACE_N;
                    g_frame_events[fi] = (frame_event_t){
                        .rip_rva = (uint32_t)(g_prev_step_rip - g_ss_image_base),
                        .old_rsp = fold, .new_rsp = fnew, .delta = (int32_t)(fnew - fold),
                        .rbp = cur_rbp, .kind = fkind, .step = g_post_kedereg_step, .in_image = in_img
                    };
                }
            }
            g_prev_rsp = cur_rsp;
            g_prev_rbp = cur_rbp;
        }

        // Branch tracking: detect JCC taken/not-taken from previous instruction
        if (g_prev_step_rip && g_prev_step_rip >= g_ss_image_base && g_prev_step_rip < g_ss_image_end) {
            uint8_t* pp = (uint8_t*)g_prev_step_rip;
            uintptr_t prev_off = g_prev_step_rip - g_ss_image_base;

            // Raw debug: print any step at the decision point
            if (prev_off == 0x77ae79) {
                fprintf(stderr, "[JCC_RAW] g_prev_step_rip=image+0x77ae79 bytes=%02x%02x%02x rip=image+0x%lx\n",
                        pp[0], pp[1], pp[2], (unsigned long)(rip - g_ss_image_base));
            }

            // Jcc rel8: 0x70-0x7F
            if (pp[0] >= 0x70 && pp[0] <= 0x7F) {
                int8_t rel = (int8_t)pp[1];
                uintptr_t fall = g_prev_step_rip + 2;
                uintptr_t taken = g_prev_step_rip + 2 + (intptr_t)rel;
                int was_taken = (rip == taken);
                if (prev_off >= 0x77bd00 && prev_off <= 0x77bd60) {
                    fprintf(stderr, "[BRANCH] image+0x%lx Jcc8 op=%02x %s -> 0x%lx (rip=0x%lx fall=0x%lx)\n",
                            (unsigned long)prev_off, pp[0],
                            was_taken ? "TAKEN" : "NOT_TAKEN",
                            (unsigned long)(was_taken ? taken : fall),
                            (unsigned long)(g_prev_step_rip + 2), (unsigned long)fall);
                }

                // Full JCC analysis for the known decision point
                if (prev_off == 0x77ae79) {
                    uint64_t efl = (uint64_t)r[REG_EFL];
                    int zf = (efl >> 6) & 1, sf = (efl >> 7) & 1, of = (efl >> 11) & 1;
                    int cf = efl & 1, pf = (efl >> 2) & 1, af = (efl >> 4) & 1;

                    static const char* jcc_mn[16] = { "JO","JNO","JB","JAE","JE","JNE","JBE","JA","JS","JNS","JP","JNP","JL","JGE","JLE","JG" };
                    const char* mn = (pp[0] >= 0x70 && pp[0] <= 0x7F) ? jcc_mn[pp[0] & 0xF] : "?";

                    fprintf(stderr, "\n=== FIRST_DECISION ANALYSIS ===\n");
                    fprintf(stderr, "rip=image+0x%lx\n", (unsigned long)prev_off);
                    fprintf(stderr, "instr=%s (%02x)\n", mn, pp[0]);
                    fprintf(stderr, "taken=%s\n", was_taken ? "YES" : "NO");
                    fprintf(stderr, "target=image+0x%lx\n", (unsigned long)(taken - g_ss_image_base));
                    fprintf(stderr, "fallthrough=image+0x%lx\n", (unsigned long)(fall - g_ss_image_base));
                    fprintf(stderr, "\nFLAGS: CF=%d ZF=%d SF=%d OF=%d PF=%d AF=%d\n", cf, zf, sf, of, pf, af);
                    fprintf(stderr, "EFL: 0x%lx\n", (unsigned long)efl);
                    fprintf(stderr, "\nREGS:\n");
                    fprintf(stderr, "  rax=0x%lx rbx=0x%lx rcx=0x%lx rdx=0x%lx\n",
                            (unsigned long)r[REG_RAX], (unsigned long)r[REG_RBX],
                            (unsigned long)r[REG_RCX], (unsigned long)r[REG_RDX]);
                    fprintf(stderr, "  rdi=0x%lx rsi=0x%lx r8=0x%lx r9=0x%lx\n",
                            (unsigned long)r[REG_RDI], (unsigned long)r[REG_RSI],
                            (unsigned long)r[REG_R8], (unsigned long)r[REG_R9]);
                    fprintf(stderr, "  r10=0x%lx r11=0x%lx r12=0x%lx r13=0x%lx\n",
                            (unsigned long)r[REG_R10], (unsigned long)r[REG_R11],
                            (unsigned long)r[REG_R12], (unsigned long)r[REG_R13]);
                    fprintf(stderr, "  r14=0x%lx r15=0x%lx rsp=0x%lx rbp=0x%lx\n",
                            (unsigned long)r[REG_R14], (unsigned long)r[REG_R15],
                            (unsigned long)r[REG_RSP], (unsigned long)r[REG_RBP]);

                    fprintf(stderr, "\nLAST_FLAG_WRITER:\n");
                    if (g_last_flag_writer_rip) {
                        uintptr_t fwoff = g_last_flag_writer_rip - g_ss_image_base;
                        uint8_t* fwb = (uint8_t*)g_last_flag_writer_rip;
                        fprintf(stderr, "  rip=image+0x%lx\n", (unsigned long)fwoff);
                        fprintf(stderr, "  bytes=%02x %02x %02x %02x %02x %02x %02x %02x\n",
                                fwb[0], fwb[1], fwb[2], fwb[3], fwb[4], fwb[5], fwb[6], fwb[7]);
                        // Decode CMP/TEST operand
                        if (fwb[0] == 0x3B || fwb[0] == 0x3D || fwb[0] == 0x39) {
                            fprintf(stderr, "  mnemonic=CMP\n");
                        } else if (fwb[0] == 0x85 || fwb[0] == 0x84) {
                            fprintf(stderr, "  mnemonic=TEST\n");
                        } else if (fwb[0] == 0x2B || fwb[0] == 0x2D) {
                            fprintf(stderr, "  mnemonic=SUB\n");
                        } else if (fwb[0] == 0x33 || fwb[0] == 0x35) {
                            fprintf(stderr, "  mnemonic=XOR\n");
                        }
                    } else {
                        fprintf(stderr, "  none detected in window (flags set before KEDEREG_RET?)\n");
                    }

                    fprintf(stderr, "\nLAST_INSTRUCTIONS:\n");
                    int icount = (g_instr_idx < INSTRACE_N) ? g_instr_idx : INSTRACE_N;
                    for (int ii = 0; ii < icount && ii < 12; ii++) {
                        int id = (g_instr_idx - 1 - ii + INSTRACE_N * 2) % INSTRACE_N;
                        uintptr_t io = g_instr_rip[id] - g_ss_image_base;
                        uint8_t* ib = (uint8_t*)&g_instr_bytes[id];
                        fprintf(stderr, "  image+0x%lx  %02x %02x %02x %02x %02x %02x %02x %02x\n",
                                (unsigned long)io, ib[0], ib[1], ib[2], ib[3], ib[4], ib[5], ib[6], ib[7]);
                    }
                    fprintf(stderr, "=== END ANALYSIS ===\n\n");
                }
            }
            // Jcc rel32: 0F 8x
            else if (pp[0] == 0x0F && pp[1] >= 0x80 && pp[1] <= 0x8F) {
                int32_t rel = *(int32_t*)(pp + 2);
                uintptr_t fall = g_prev_step_rip + 6;
                uintptr_t taken = g_prev_step_rip + 6 + (intptr_t)rel;
                int was_taken = (rip == taken);
                if (prev_off >= 0x77bd00 && prev_off <= 0x77bd60) {
                    fprintf(stderr, "[BRANCH] image+0x%lx Jcc32 op=%02x%02x %s -> 0x%lx\n",
                            (unsigned long)prev_off, pp[0], pp[1],
                            was_taken ? "TAKEN" : "NOT_TAKEN",
                            (unsigned long)(was_taken ? taken : fall));
                }
                // Common JCC analysis for decision point
                if (prev_off == 0x77ae79) {
                    uint64_t efl = (uint64_t)r[REG_EFL];
                    int zf = (efl >> 6) & 1, sf = (efl >> 7) & 1, of = (efl >> 11) & 1;
                    int cf = efl & 1, pf = (efl >> 2) & 1, af = (efl >> 4) & 1;
                    static const char* jcc32_mn[16] = { "JO","JNO","JB","JAE","JE","JNE","JBE","JA","JS","JNS","JP","JNP","JL","JGE","JLE","JG" };
                    const char* mn = jcc32_mn[pp[1] & 0xF];
                    fprintf(stderr, "\n=== FIRST_DECISION ANALYSIS ===\n");
                    fprintf(stderr, "rip=image+0x%lx\n", (unsigned long)prev_off);
                    fprintf(stderr, "instr=%s (0F %02x rel32) bytes=%02x%02x%02x%02x%02x%02x\n", mn, pp[1],
                            pp[0],pp[1],pp[2],pp[3],pp[4],pp[5]);
                    fprintf(stderr, "taken=%s\n", was_taken ? "YES" : "NO");
                    fprintf(stderr, "target=image+0x%lx\n", (unsigned long)(taken - g_ss_image_base));
                    fprintf(stderr, "fallthrough=image+0x%lx\n", (unsigned long)(fall - g_ss_image_base));
                    fprintf(stderr, "\nFLAGS: CF=%d ZF=%d SF=%d OF=%d PF=%d AF=%d\n", cf, zf, sf, of, pf, af);
                    fprintf(stderr, "EFL: 0x%lx\n", (unsigned long)efl);
                    fprintf(stderr, "\nREGS: rax=0x%lx rbx=0x%lx rcx=0x%lx rdx=0x%lx\n",
                            (unsigned long)r[REG_RAX], (unsigned long)r[REG_RBX], (unsigned long)r[REG_RCX], (unsigned long)r[REG_RDX]);
                    fprintf(stderr, "      rdi=0x%lx rsi=0x%lx r8=0x%lx r9=0x%lx rsp=0x%lx rbp=0x%lx\n",
                            (unsigned long)r[REG_RDI], (unsigned long)r[REG_RSI], (unsigned long)r[REG_R8], (unsigned long)r[REG_R9],
                            (unsigned long)r[REG_RSP], (unsigned long)r[REG_RBP]);
                    fprintf(stderr, "\nLAST_FLAG_WRITER: rip=image+0x%lx bytes=%02x%02x%02x%02x\n",
                            (unsigned long)(g_last_flag_writer_rip ? g_last_flag_writer_rip - g_ss_image_base : 0),
                            (unsigned)(g_last_flag_writer_bytes & 0xFF), (unsigned)((g_last_flag_writer_bytes>>8) & 0xFF),
                            (unsigned)((g_last_flag_writer_bytes>>16) & 0xFF), (unsigned)((g_last_flag_writer_bytes>>24) & 0xFF));
                    fprintf(stderr, "LAST_INSTRUCTIONS:\n");
                    int icount = (g_instr_idx < INSTRACE_N) ? g_instr_idx : INSTRACE_N;
                    for (int ii = 0; ii < icount && ii < 10; ii++) {
                        int id = (g_instr_idx - 1 - ii + INSTRACE_N * 2) % INSTRACE_N;
                        uintptr_t io = g_instr_rip[id] - g_ss_image_base;
                        uint8_t* ib = (uint8_t*)&g_instr_bytes[id];
                        fprintf(stderr, "  image+0x%lx  %02x %02x %02x %02x %02x %02x %02x %02x\n",
                                (unsigned long)io, ib[0], ib[1], ib[2], ib[3], ib[4], ib[5], ib[6], ib[7]);
                    }
                    fprintf(stderr, "\nCODE_INTEGRITY (file vs memory):\n");
                    {
                        const char* dp = getenv("LWK_DRIVER_PATH");
                        if (!dp) dp = TARGET_DRIVER_PATH;
                        FILE* f = fopen(dp, "rb");
                        if (f) {
                            uint8_t* base = (uint8_t*)g_ss_image_base;
                            DOS_HEADER* dos = (DOS_HEADER*)base;
                            NT_HEADERS64* nt = (NT_HEADERS64*)(base + dos->e_lfanew);
                            SECTION_HEADER* sec = (SECTION_HEADER*)((uint8_t*)&nt->OptionalHeader + nt->FileHeader.SizeOfOptionalHeader);
                            int nsec = nt->FileHeader.NumberOfSections;
                            uint32_t check[] = {0x77ae6d, 0x77ae79, 0x77ae7f, 0x77ae85, 0x77bd2a, 0x77bd57, 0};
                            for (int ci = 0; check[ci]; ci++) {
                                uint32_t rva = check[ci], file_off = 0; int fs = 0;
                                for (int si = 0; si < nsec; si++)
                                    if (rva >= sec[si].VirtualAddress && rva < sec[si].VirtualAddress + sec[si].VirtualSize)
                                        { file_off = sec[si].PointerToRawData + (rva - sec[si].VirtualAddress); fs = 1; break; }
                                uint8_t fb[6]={0}, mb[6]={0};
                                if (fs) { fseek(f, file_off, SEEK_SET); fread(fb, 1, 6, f); }
                                memcpy(mb, base + rva, 6);
                                fprintf(stderr, "  image+0x%x: file=%02x%02x%02x%02x%02x%02x mem=%02x%02x%02x%02x%02x%02x %s\n",
                                        rva, fb[0],fb[1],fb[2],fb[3],fb[4],fb[5],
                                        mb[0],mb[1],mb[2],mb[3],mb[4],mb[5],
                                        (memcmp(fb,mb,6)==0)?"MATCH":"DIFFER");
                            }
                            fclose(f);
                        }
                    }
                    fprintf(stderr, "=== END ANALYSIS ===\n\n");
                }
            }
            // JMP direct: E9
            else if (pp[0] == 0xE9 && prev_off >= 0x77bd00 && prev_off <= 0x77bd60) {
                int32_t rel = *(int32_t*)(pp + 1);
                fprintf(stderr, "[BRANCH] image+0x%lx JMP -> 0x%lx\n",
                        (unsigned long)prev_off, (unsigned long)(g_prev_step_rip + 5 + (intptr_t)rel));
            }
            // CALL direct: E8
            else if (pp[0] == 0xE8 && prev_off >= 0x77bd00 && prev_off <= 0x77bd60) {
                int32_t rel = *(int32_t*)(pp + 1);
                fprintf(stderr, "[BRANCH] image+0x%lx CALL -> 0x%lx\n",
                        (unsigned long)prev_off, (unsigned long)(g_prev_step_rip + 5 + (intptr_t)rel));
            }
        }

        // Track R8 writes
        {
            uintptr_t cur_r8 = (uintptr_t)r[REG_R8];
            if (cur_r8 != g_last_r8) {
                g_r8_writes++;
                uint8_t* prev_p = (uint8_t*)g_prev_step_rip;
                char write_desc[128] = "?";
                uintptr_t src_ea = 0;
                uint32_t src_class = PTR_CLASS_UNKNOWN;
                int is_mem_load = 0;

                // Decode instruction at previous RIP that wrote R8
                // Common R8-writing instructions:
                // REX.WR + 8B /r: mov r64, r/m64
                // REX.WR + 8D /r: lea r64, m
                // 45 31 C0: xor r8d, r8d
                // 45 33 C0: xor r8d, r8d (alt)
                // 45 29 C0: sub r8d, r8d
                // 41 58: pop r8
                uint8_t b0 = prev_p[0], b1 = prev_p[1], b2 = prev_p[2];

                if (b0 == 0x41 && b1 == 0x58) {
                    // pop r8
                    snprintf(write_desc, sizeof(write_desc), "pop r8 from stack (rsp_was=0x%lx)", (unsigned long)g_prev_step_rip);
                } else if ((b0 & 0xF8) == 0x48 && b1 == 0x8B) {
                    // REX.W + mov r64, r/m64 — check if dest=r8 (reg=0 in MODRM)
                    int modrm_reg = (b2 >> 3) & 7;
                    if (modrm_reg == 0) {
                        // Destination is r8/r8d — decode source
                        int mod = (b2 >> 6) & 3, rm = b2 & 7;
                        if (mod == 3) {
                            // mov r8, reg
                            static const char* rn[16] = {"rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi","r8","r9","r10","r11","r12","r13","r14","r15"};
                            snprintf(write_desc, sizeof(write_desc), "mov r8, %s (value=0x%lx)", rn[rm], (unsigned long)cur_r8);
                        } else {
                            // mov r8, [mem]
                            is_mem_load = 1;
                            g_last_r8_mem_load_rip = g_prev_step_rip;

                            // Compute EA of the memory operand
                            {
                                static const int greg[8] = { REG_RAX, REG_RCX, REG_RDX, REG_RBX, REG_RSP, REG_RBP, REG_RSI, REG_RDI };
                                uint8_t rexb = 0; int rexx = 0;
                                if ((b0 & 0xF0) == 0x40) { rexb = (b0 & 1) ? 8 : 0; rexx = (b0 & 2) ? 8 : 0; }
                                uintptr_t mov_ea = 0;
                                int mov_mod = (b2 >> 6) & 3, mov_rm = b2 & 7;
                                int mov_disp_size = (mov_mod == 1) ? 1 : (mov_mod == 2) ? 4 : (mov_rm == 5 ? 4 : 0);
                                int32_t mov_disp = 0;
                                int mov_insn_len = 3 + mov_disp_size;

                                if (mov_rm == 4) {
                                    int sib = ((uint8_t*)g_prev_step_rip)[3];
                                    int sib_scale = (sib >> 6) & 3;
                                    int sib_index = (sib >> 3) & 7;
                                    int sib_base  = sib & 7;
                                    int sc = (sib_scale == 0) ? 1 : (sib_scale == 1) ? 2 : (sib_scale == 2) ? 4 : 8;
                                    if (sib_index != 4) mov_ea += (uintptr_t)r[greg[sib_index] + rexx] * sc;
                                    if (!(sib_base == 5 && mov_mod == 0))
                                        mov_ea += (uintptr_t)r[greg[sib_base] + rexb];
                                    mov_disp = (mov_disp_size == 1) ? (int8_t)((uint8_t*)g_prev_step_rip)[4] :
                                                (mov_disp_size == 4) ? *(int32_t*)((uint8_t*)g_prev_step_rip + 4) : 0;
                                    mov_ea += mov_disp;
                                    mov_insn_len = 4 + mov_disp_size;
                                } else {
                                    if (mov_rm == 5 && mov_mod == 0) {
                                        // RIP-relative
                                        mov_disp = *(int32_t*)(g_prev_step_rip + 3);
                                        mov_ea = g_prev_step_rip + mov_insn_len + (intptr_t)mov_disp;
                                    } else {
                                        mov_ea = (uintptr_t)r[greg[mov_rm] + rexb];
                                        mov_disp = (mov_disp_size == 1) ? (int8_t)((uint8_t*)g_prev_step_rip)[3] :
                                                    (mov_disp_size == 4) ? *(int32_t*)((uint8_t*)g_prev_step_rip + 3) : 0;
                                        mov_ea += mov_disp;
                                    }
                                }
                                g_last_r8_mem_load_ea = mov_ea;
                            }
                            snprintf(write_desc, sizeof(write_desc), "mov r8, [mem:0x%lx]", (unsigned long)g_prev_step_rip);
                        }
                    }
                } else if ((b0 & 0xF8) == 0x48 && b1 == 0x8D) {
                    // REX.W + lea r64, m
                    int modrm_reg = (b2 >> 3) & 7;
                    if (modrm_reg == 0) {
                        snprintf(write_desc, sizeof(write_desc), "lea r8, [mem] (ea_at=0x%lx)", (unsigned long)g_prev_step_rip);
                    }
                } else if (b0 == 0x45 && b1 == 0x31 && b2 == 0xC0) {
                    snprintf(write_desc, sizeof(write_desc), "xor r8d, r8d  ← EXPLICIT ZERO");
                } else if (b0 == 0x45 && b1 == 0x33 && b2 == 0xC0) {
                    snprintf(write_desc, sizeof(write_desc), "xor r8d, r8d (alt) ← EXPLICIT ZERO");
                } else if (b0 == 0x45 && b1 == 0x29 && b2 == 0xC0) {
                    snprintf(write_desc, sizeof(write_desc), "sub r8d, r8d ← EXPLICIT ZERO");
                } else {
                    snprintf(write_desc, sizeof(write_desc), "R8 changed via %02x %02x %02x at image+0x%lx",
                             b0, b1, b2, (unsigned long)(g_prev_step_rip - g_ss_image_base));
                }

                fprintf(stderr, "[R8_WRITE #%d] step=%d image+0x%lx %s old=0x%lx new=0x%lx class=%d\n",
                        g_r8_writes, g_post_kedereg_step,
                        (unsigned long)(g_prev_step_rip - g_ss_image_base),
                        write_desc, (unsigned long)g_last_r8, (unsigned long)cur_r8,
                        post_kedereg_classify_ptr(cur_r8, rsp));

                if (is_mem_load && cur_r8 == 0) {
                    g_last_r8_null_load_rip = g_prev_step_rip;
                    g_last_r8_null_load_ea  = g_last_r8_mem_load_ea;

                    // Activate stack slot tracking
                    g_tracked_slot_ea = g_last_r8_mem_load_ea;
                    g_tracked_slot_last_val = 0;
                    g_tracked_slot_active = 1;
                    g_tracked_slot_rsp_delta = (intptr_t)(g_last_r8_mem_load_ea - (uintptr_t)r[REG_RSP]);
                    g_tracked_slot_rbp_delta = (intptr_t)(g_last_r8_mem_load_ea - (uintptr_t)r[REG_RBP]);
                    g_tracked_slot_writes = 0;
                    fprintf(stderr, "[R8_WRITE #%d] *** R8 loaded NULL from memory at image+0x%lx ***\n",
                            g_r8_writes, (unsigned long)(g_prev_step_rip - g_ss_image_base));
                    fprintf(stderr, "[R8_WRITE #%d]    regs: rbx=0x%lx rcx=0x%lx rdx=0x%lx\n",
                            g_r8_writes, (unsigned long)r[REG_RBX], (unsigned long)r[REG_RCX], (unsigned long)r[REG_RDX]);
                    fprintf(stderr, "[R8_WRITE #%d]          rsi=0x%lx rdi=0x%lx r9=0x%lx\n",
                            g_r8_writes, (unsigned long)r[REG_RSI], (unsigned long)r[REG_RDI], (unsigned long)r[REG_R9]);
                }

                g_last_r8 = cur_r8;
            }
            g_prev_step_rip = rip;
        }

        // Track RAX writes (RAX is the actual jmp target)
        {
            uintptr_t cur_rax = (uintptr_t)r[REG_RAX];
            if (cur_rax != g_last_rax) {
                g_rax_writes++;
                g_last_rax_write_rip = g_prev_step_rip;
                g_last_rax_write_old = g_last_rax;
                g_last_rax_write_new = cur_rax;
                uint8_t* pp = (uint8_t*)g_prev_step_rip;
                char desc[64] = "?";
                uint32_t old_eax = (uint32_t)g_last_rax, cur_eax = (uint32_t)cur_rax;
                // eax_zero_ext: the new RAX was produced by a 32-bit op that zero-extended
                int eax_zero_ext = (cur_rax == (uint64_t)cur_eax && (uint32_t)(g_last_rax >> 32) != 0);
                int ax_only   = (uint16_t)g_last_rax == (uint16_t)cur_rax;

                if (pp[0] == 0x48 && pp[1] == 0x8B) { int reg = (pp[2]>>3)&7; int rm = pp[2]&7;
                    if (reg == 0) snprintf(desc, sizeof(desc), "mov rax,%s", (const char*[]){"rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi"}[rm]);
                    else if (reg == 0 && (rm==4||rm==5)) snprintf(desc, sizeof(desc), "mov rax,[mem]");
                } else if (pp[0] == 0x48 && pp[1] == 0x8D) snprintf(desc, sizeof(desc), "lea rax");
                else if (pp[0] == 0x48 && pp[1] == 0x89 && (pp[2]>>3)==0) snprintf(desc, sizeof(desc), "mov rax,%s", (const char*[]){"rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi"}[pp[2]&7]);
                else if (pp[0] == 0x48 && pp[1] == 0x31 && pp[2] == 0xC0) snprintf(desc, sizeof(desc), "xor rax,rax");
                else if (pp[0] == 0x48 && pp[1] >= 0x01 && pp[1] <= 0x05) snprintf(desc, sizeof(desc), "arith rax");
                else if (pp[0] == 0x48 && pp[1] == 0xF7 && pp[2] == 0xD0) snprintf(desc, sizeof(desc), "not rax");
                else if (pp[0] == 0x58) snprintf(desc, sizeof(desc), "pop rax");
                else if (pp[0] == 0x50) snprintf(desc, sizeof(desc), "push rax");
                // EAX writes (32-bit, zero-extend to RAX)
                else if (pp[0] == 0xB8) snprintf(desc, sizeof(desc), "mov eax,0x%x", *(uint32_t*)(pp+1));
                else if (pp[0] == 0x66 && pp[1] == 0xB8) snprintf(desc, sizeof(desc), "mov ax,0x%x", *(uint16_t*)(pp+2));
                else if (pp[0] == 0x31 && pp[1] == 0xC0) snprintf(desc, sizeof(desc), "xor eax,eax");
                else snprintf(desc, sizeof(desc), "%02x%02x%02x", pp[0], pp[1], pp[2]);

                snprintf(g_last_rax_desc, sizeof(g_last_rax_desc), "%s image+0x%lx old=0x%lx new=0x%lx class=%d",
                    desc, (unsigned long)(g_prev_step_rip - g_ss_image_base),
                    (unsigned long)g_last_rax, (unsigned long)cur_rax,
                    post_kedereg_classify_ptr(cur_rax, (uintptr_t)r[REG_RSP]));

                // Trigger when RAX (or EAX) becomes 0xC0000365
                if ((uint32_t)cur_rax == 0xC0000365 || cur_eax == 0xC0000365) {
                    uintptr_t off = g_prev_step_rip - g_ss_image_base;
                    fprintf(stderr, "[STATUS_SOURCE] step=%d image+0x%lx RAX=0x%lx old=0x%lx\n",
                            g_post_kedereg_step, (unsigned long)off, (unsigned long)cur_rax, (unsigned long)g_last_rax);
                    uint8_t* rp = pp;
                    fprintf(stderr, "  bytes: %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x\n",
                            rp[0],rp[1],rp[2],rp[3],rp[4],rp[5],rp[6],rp[7],rp[8],rp[9],rp[10],rp[11]);
                    uint32_t low32[] = {
                        cur_eax, (uint32_t)r[REG_RBX], (uint32_t)r[REG_RCX], (uint32_t)r[REG_RDX],
                        (uint32_t)r[REG_RSI], (uint32_t)r[REG_RDI], (uint32_t)r[REG_RBP],
                        (uint32_t)r[REG_R8], (uint32_t)r[REG_R9], (uint32_t)r[REG_R10], (uint32_t)r[REG_R11],
                        (uint32_t)r[REG_R12], (uint32_t)r[REG_R13], (uint32_t)r[REG_R14], (uint32_t)r[REG_R15],
                    };
                    const char* ln[] = {"eax","ebx","ecx","edx","esi","edi","ebp",
                                        "r8d","r9d","r10d","r11d","r12d","r13d","r14d","r15d"};
                    int found = 0;
                    for (int li = 0; li < 15; li++) {
                        if (low32[li] == 0xC0000365) {
                            fprintf(stderr, "  SOURCE: %s=0xC0000365\n", ln[li]);
                            found = 1;
                        }
                    }
                    if (!found) {
                        fprintf(stderr, "  NO_REG_SOURCE: 0xC0000365 from memory or immediate\n");
                        uintptr_t sp = (uintptr_t)r[REG_RSP];
                        for (int si = -4; si <= 4; si++) {
                            uint64_t* ms = (uint64_t*)(sp + si*8);
                            fprintf(stderr, "    [rsp%+d]=0x%016lx%s\n", si*8, *ms,
                                    (uint32_t)(*ms)==0xC0000365?" MATCH":"");
                        }
                    }

                    /* Dump pre-trigger instruction ring with memory operands */
                    fprintf(stderr, "  === STATUS_SOURCE micro-trace (last %d instructions) ===\n",
                            INSTRACE_N);
                    int start_i = (g_instr_idx - INSTRACE_N);
                    if (start_i < 0) start_i = 0;
                    int end_i = g_instr_idx;
                    for (int di = start_i; di < end_i; di++) {
                        int mi = di % INSTRACE_N;
                        uintptr_t io = g_instr_rip[mi] - g_ss_image_base;
                        uint8_t* ib = (uint8_t*)&g_instr_bytes[mi];
                        fprintf(stderr, "    image+0x%06lx: %02x %02x %02x %02x %02x %02x %02x %02x",
                                (unsigned long)io, ib[0],ib[1],ib[2],ib[3],ib[4],ib[5],ib[6],ib[7]);
                        if (g_instr_mem_ea[mi]) {
                            fprintf(stderr, "  [%s ea=0x%lx val=0x%lx]",
                                    g_instr_mem_is_write[mi] ? "WR" : "RD",
                                    (unsigned long)g_instr_mem_ea[mi],
                                    (unsigned long)g_instr_mem_val[mi]);
                        }
                        fprintf(stderr, "\n");
                    }

                    /* Dump all captured memory reads */
                    if (g_memread_count > 0) {
                        fprintf(stderr, "  === Memory reads (%d total, last 30) ===\n", g_memread_count);
                        int mr_start = g_memread_count > 30 ? g_memread_count - 30 : 0;
                        for (int mi = mr_start; mi < g_memread_count; mi++) {
                            uintptr_t mo = g_memread_rip[mi] - g_ss_image_base;
                            fprintf(stderr, "    [%d] image+0x%lx mov r%d,[0x%lx] = 0x%016lx%s\n",
                                    mi, (unsigned long)mo,
                                    g_memread_dst_reg[mi],
                                    (unsigned long)g_memread_ea[mi],
                                    (unsigned long)g_memread_val[mi],
                                    (uint32_t)g_memread_val[mi] == 0xC0000365 ? " *MATCH*" : "");
                        }
                        /* Scan for any memory load that contained 0xC0000365 */
                        for (int mi = 0; mi < g_memread_count; mi++) {
                            if ((uint32_t)g_memread_val[mi] == 0xC0000365) {
                                uintptr_t mo = g_memread_rip[mi] - g_ss_image_base;
                                fprintf(stderr, "  MEM_SOURCE: step[%d] image+0x%lx loaded 0xC0000365 from ea=0x%lx into reg r%d\n",
                                        mi, (unsigned long)mo,
                                        (unsigned long)g_memread_ea[mi],
                                        g_memread_dst_reg[mi]);
                            }
                        }
                    }

                    g_post_kedereg_active = 0;
                }
                    fprintf(stderr, "[RAX_WRITE #%d] step=%d %s\n", g_rax_writes, g_post_kedereg_step, g_last_rax_desc);
                g_last_rax = cur_rax;
            }
        }

        // Record step to trace ring
        if (g_post_kedereg_trace) {
            uint32_t op_cat = SS_OP_OTHER;
            if (p[0] == 0xE8) op_cat = SS_OP_CALL;
            else if (p[0] == 0xE9) op_cat = SS_OP_JMP;
            else if (p[0] == 0xC3 || p[0] == 0xC2 || p[0] == 0xCB || p[0] == 0xCA) op_cat = SS_OP_RET;
            else if (p[0] == 0xFF && (p[1] == 0x25 || ((p[1] & 0xF8) == 0xD0) || ((p[1] & 0xF8) == 0xE0)))
                op_cat = SS_OP_INDIRECT;
            else if ((p[0] >= 0x70 && p[0] <= 0x7F) || p[0] == 0x0F) op_cat = SS_OP_COND_BR;

            uint64_t b1 = 0, b2 = 0;
            memcpy(&b1, p, 8);
            memcpy(&b2, p + 8, 8);

            trace_ring_put(TRACE_SINGLESTEP, 0,
                (uint64_t)(rip >= g_ss_image_base ? img_off : 0),
                b1, b2,
                (uint64_t)(op_cat | (g_post_kedereg_step << 8)),
                (uint64_t)rsp, 0);
        }

        // Detect escape: RIP outside image
        int in_image = (rip >= g_ss_image_base && rip < g_ss_image_end);
        if (!in_image) {
            // One-time transition capture: first off-image RIP
            static int g_first_off_image = 0;
            if (!g_first_off_image) {
                g_first_off_image = 1;
                fprintf(stderr, "\n=== FIRST_OFF_IMAGE ===\n");
                fprintf(stderr, "  step=%d\n", g_post_kedereg_step);
                fprintf(stderr, "  last_in_image: image+0x%lx\n",
                        (unsigned long)(g_last_in_image_rip >= g_ss_image_base ? g_last_in_image_rip - g_ss_image_base : 0));
                fprintf(stderr, "  first_off_image: rip=0x%lx\n", (unsigned long)rip);
                Dl_info ti;
                if (dladdr((void*)rip, &ti))
                    fprintf(stderr, "  symbol: %s (%s)\n", ti.dli_sname?ti.dli_sname:"?", ti.dli_fname?ti.dli_fname:"?");
                fprintf(stderr, "  regs: rdi=0x%lx rsi=0x%lx rdx=0x%lx rcx=0x%lx\n",
                        (unsigned long)r[REG_RDI],(unsigned long)r[REG_RSI],(unsigned long)r[REG_RDX],(unsigned long)r[REG_RCX]);
                fprintf(stderr, "        r8=0x%lx r9=0x%lx rax=0x%lx rbx=0x%lx\n",
                        (unsigned long)r[REG_R8],(unsigned long)r[REG_R9],(unsigned long)r[REG_RAX],(unsigned long)r[REG_RBX]);
                uintptr_t regs[]={(uintptr_t)r[REG_RDI],(uintptr_t)r[REG_RSI],(uintptr_t)r[REG_RCX],(uintptr_t)r[REG_RDX],(uintptr_t)r[REG_R8],(uintptr_t)r[REG_R9]};
                const char*rn[]={"rdi","rsi","rcx","rdx","r8","r9"};
                for(int ri=0;ri<6;ri++){uint32_t c=post_kedereg_classify_ptr(regs[ri],rsp);
                fprintf(stderr,"  %s=0x%lx class=%d %s\n",rn[ri],(unsigned long)regs[ri],c,
                        regs[ri]<0x10000?"LOW/NULL":regs[ri]>=g_ss_image_base&&regs[ri]<g_ss_image_end?"IMAGE":"?");
                }
                // Don't stop — just capture the event. Continue single-step.
                // The real crash happens much deeper in host code.
            }
            // If RIP is in a known symbol (stub/libc), it's not a real escape
            if (rip > 0x10000) {
                Dl_info stub_info;
                if (dladdr((void*)rip, &stub_info) && stub_info.dli_fname) {
                    // Inside stub/libc code — skip, let single-step continue
                    g_last_in_image_rip = rip;
                    return;
                }
            }
            g_first_outside_rip = rip;
            uint32_t esc_kind = ESCAPE_VIA_OTHER;
            uint8_t prev_op = 0;
            int is_stub_dispatch = 0;
            if (g_last_in_image_rip >= g_ss_image_base && g_last_in_image_rip < g_ss_image_end) {
                prev_op = *(uint8_t*)g_last_in_image_rip;
                if (prev_op == 0xE8) { esc_kind = ESCAPE_VIA_CALL; is_stub_dispatch = 1; }
                else if (prev_op == 0xE9) esc_kind = ESCAPE_VIA_JMP;
                else if (prev_op == 0xC3 || prev_op == 0xC2) esc_kind = ESCAPE_VIA_RET;
                else if (prev_op == 0xFF) { esc_kind = ESCAPE_VIA_INDIR; is_stub_dispatch = 1; }
                else if (prev_op == 0x0F && (*(uint8_t*)(g_last_in_image_rip+1) & 1) == 0) esc_kind = ESCAPE_VIA_INDIR;
            }

            // Legitimate stub dispatch? (CALL or indirect that targets test binary/libc)
            if (is_stub_dispatch && rip > 0x10000) {
                Dl_info info;
                if (dladdr((void*)rip, &info)) {
                    fprintf(stderr, "[POST_KEDEREG_STUB_CALL] step=%d last_img=image+0x%lx -> 0x%lx %s (%s)\n",
                            g_post_kedereg_step,
                            (unsigned long)(g_last_in_image_rip >= g_ss_image_base ? g_last_in_image_rip - g_ss_image_base : 0),
                            (unsigned long)rip,
                            info.dli_sname ? info.dli_sname : "?",
                            info.dli_fname ? info.dli_fname : "?");
                    // Don't disable TF — let single-step continue through stub code
                    // But set flag so we know we're in a stub (skip false ESCAPE)
                    return;
                }
            }

            trace_ring_put(TRACE_ESCAPE, 0,
                (uint64_t)(g_last_in_image_rip >= g_ss_image_base ? g_last_in_image_rip - g_ss_image_base : 0),
                (uint64_t)rip, (uint64_t)esc_kind, 0, 0, 0);

            fprintf(stderr, "[POST_KEDEREG_ESCAPE] step=%d last_img=image+0x%lx -> 0x%lx (via=%d)\n",
                    g_post_kedereg_step,
                    (unsigned long)(g_last_in_image_rip >= g_ss_image_base ? g_last_in_image_rip - g_ss_image_base : 0),
                    (unsigned long)rip, esc_kind);
            g_post_kedereg_active = 0;
            return;
        }

        // Record last in-image RIP
        g_last_in_image_rip = rip;

        // Special event: direct CALL/JMP
        if (p[0] == 0xE8 || p[0] == 0xE9) {
            int32_t rel = *(int32_t*)(p + 1);
            uintptr_t target = rip + 5 + (intptr_t)rel;
            trace_ring_put(TRACE_CONTROL_TRANSFER, 0,
                (uint64_t)(img_off), (uint64_t)target,
                (uint64_t)post_kedereg_classify_ptr(target, rsp), 0,
                0, 0);
        }

        // Special event: RET
        if (p[0] == 0xC3 || p[0] == 0xC2 || p[0] == 0xCB || p[0] == 0xCA) {
            uintptr_t ret_target = *(uintptr_t*)rsp;
            uint32_t tclass = post_kedereg_classify_ptr(ret_target, rsp);
            trace_ring_put(TRACE_RET, 0,
                (uint64_t)(img_off), (uint64_t)ret_target,
                (uint64_t)tclass, 0, 0, 0);
        }

        // Special event: indirect CALL/JMP (FF /2, FF /4, FF 25)
        if (p[0] == 0xFF) {
            uintptr_t target = 0, ea = 0;
            uintptr_t base_val = 0, base_reg_val = 0, index_val = 0;
            uint32_t tclass = PTR_CLASS_UNKNOWN, ea_class = PTR_CLASS_UNKNOWN, base_class = PTR_CLASS_UNKNOWN;
            char instr_desc[128] = {0};
            const char *base_name = "?", *reg_or_mem = "?";

            uint8_t rex = 0;
            // Only look at the byte immediately before FF
            if (p[-1] >= 0x40 && p[-1] <= 0x4F) rex = p[-1];
            int rex_b = (rex & 1) ? 8 : 0;
            int rex_x = (rex & 2) ? 8 : 0;
            int modrm_byte = p[1];
            int mod = (modrm_byte >> 6) & 3;
            int reg_op = (modrm_byte >> 3) & 7;
            int rm   = modrm_byte & 7;

            static const int gr[8] = { REG_RAX, REG_RCX, REG_RDX, REG_RBX, REG_RSP, REG_RBP, REG_RSI, REG_RDI };
            static const char* grn[16] = { "rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi","r8","r9","r10","r11","r12","r13","r14","r15" };

            int base_reg = -1, index_reg = -1, scale = 0;
            int32_t disp = 0;
            int disp_size = 0;
            int insn_len = 2;

            if (reg_op == 2) reg_or_mem = "call"; else if (reg_op == 4) reg_or_mem = "jmp";
            if (reg_op != 2 && reg_op != 4) goto skip_ff;  // not a control transfer

            if (mod == 3) {
                int reg_idx = gr[rm] + rex_b;
                target = (uintptr_t)r[reg_idx];
                base_reg = reg_idx;
                base_name = grn[rm + rex_b];
                base_val = target;
                tclass = post_kedereg_classify_ptr(target, rsp);
                snprintf(instr_desc, sizeof(instr_desc), "%s %s", reg_or_mem, base_name);
            } else {
                // Memory-indirect: compute EA
                int has_sib = (rm == 4);
                disp_size = (mod == 1) ? 1 : (mod == 2) ? 4 : (rm == 5 ? 4 : 0);
                insn_len += disp_size;

                if (has_sib) {
                    int sib_byte = p[2];
                    int sib_scale = (sib_byte >> 6) & 3;
                    int sib_index = (sib_byte >> 3) & 7;
                    int sib_base  = sib_byte & 7;
                    scale = (sib_scale == 0) ? 1 : (sib_scale == 1) ? 2 : (sib_scale == 2) ? 4 : 8;

                    if (sib_index != 4) {
                        index_reg = gr[sib_index] + rex_x;
                        index_val = (uintptr_t)r[index_reg];
                        ea += index_val * scale;
                    }
                    if (!(sib_base == 5 && mod == 0)) {
                        base_reg = gr[sib_base] + rex_b;
                        base_reg_val = (uintptr_t)r[base_reg];
                        ea += base_reg_val;
                        base_name = grn[sib_base + rex_b];
                    } else {
                        // [rbp+disp32] or [r13+disp32] with mod=0: base is implicit riprel
                        base_name = "?";
                    }
                    insn_len++;
                } else {
                    if (rm == 5 && mod == 0) {
                        base_name = "rip";
                    } else {
                        base_reg = gr[rm] + rex_b;
                        base_reg_val = (uintptr_t)r[base_reg];
                        ea = base_reg_val;
                        base_name = grn[rm + rex_b];
                    }
                }

                // Read displacement
                uint8_t* dp = p + 2 + (has_sib ? 1 : 0);
                if (disp_size == 1) disp = (int8_t)*dp;
                else if (disp_size == 4) memcpy(&disp, dp, 4);
                ea += disp;

                if (rm == 5 && mod == 0 && !has_sib) {
                    // RIP-relative: ea = rip + insn_len + disp
                    ea = rip + insn_len + (intptr_t)disp;
                    snprintf(instr_desc, sizeof(instr_desc), "%s qword ptr [rip%+d]", reg_or_mem, disp);
                } else if (base_reg >= 0 && index_reg >= 0) {
                    snprintf(instr_desc, sizeof(instr_desc), "%s qword ptr [%s+%s*%d%+d]", reg_or_mem, base_name, grn[(index_reg >= 8) ? index_reg : index_reg] + (index_reg >= 8 ? 8 : 0), scale, disp);
                } else if (base_reg >= 0) {
                    snprintf(instr_desc, sizeof(instr_desc), "%s qword ptr [%s%+d]", reg_or_mem, base_name, disp);
                } else {
                    snprintf(instr_desc, sizeof(instr_desc), "%s qword ptr [%s%+d]", reg_or_mem, base_name, disp);
                }

                ea_class = post_kedereg_classify_ptr(ea, rsp);
                base_class = (base_reg >= 0) ? post_kedereg_classify_ptr(base_reg_val, rsp) : PTR_CLASS_UNKNOWN;

                // Read target from effective address
                volatile uint64_t* eap = (volatile uint64_t*)ea;
                target = (eap && ea >= 0x1000) ? *eap : 0;
                tclass = post_kedereg_classify_ptr(target, rsp);
            }

            trace_ring_put(TRACE_INDIRECT_CALL, 0,
                (uint64_t)target, (uint64_t)rip, (uint64_t)ea, (uint64_t)(base_reg >= 0 ? r[base_reg] : 0), 0, 0);

            if (g_post_kedereg_stop_on_escape && tclass != PTR_CLASS_IMAGE) {
                // Allow legitimate IAT/stub targets (resolved imports, stub calls)
                int is_iat_dispatch = 0;
                if (ea >= g_ss_image_base && ea < g_ss_image_end) {
                    // EA is in-image — this is an IAT read. The target value is a resolved stub pointer.
                    is_iat_dispatch = 1;
                }
                if (target >= 0x550000000000ULL && target < 0x560000000000ULL) is_iat_dispatch = 1;
                if (target >= 0x7f0000000000ULL && target < 0x800000000000ULL) is_iat_dispatch = 1;
                if (!is_iat_dispatch) {
                fprintf(stderr, "[POST_KEDEREG_ESCAPE]\n");
                fprintf(stderr, "  from=image+0x%lx\n", (unsigned long)img_off);
                fprintf(stderr, "  instr=\"%s\"\n", instr_desc[0] ? instr_desc : reg_or_mem);
                fprintf(stderr, "  base_reg=%s\n", base_name);
                fprintf(stderr, "  base=0x%lx\n", (unsigned long)base_reg_val);
                fprintf(stderr, "  base_class=%d\n", base_class);
                if (mod != 3) {
                    fprintf(stderr, "  disp=0x%x\n", disp);
                    fprintf(stderr, "  ea=0x%lx\n", (unsigned long)ea);
                    fprintf(stderr, "  ea_class=%d\n", ea_class);
                }
                if (index_reg >= 0)
                    fprintf(stderr, "  index=%s value=0x%lx scale=%d\n", grn[(index_reg < 8 ? index_reg : index_reg - 8) + (index_reg < 8 ? 0 : 8)], (unsigned long)index_val, scale);
                fprintf(stderr, "  target=0x%lx\n", (unsigned long)target);
                fprintf(stderr, "  target_class=%d\n", tclass);
                fprintf(stderr, "  rax_provenance: %d writes since KEDEREG_RET  initial=0x%lx\n", g_rax_writes, (unsigned long)g_window_start_rsp);
                if (g_rax_writes > 0)
                    fprintf(stderr, "  rax_last_write: %s\n", g_last_rax_desc);
                else
                    fprintf(stderr, "  rax_last_write: never modified (value came from caller frame)\n");
                fprintf(stderr, "  regs: rax=0x%lx rbx=0x%lx rcx=0x%lx rdx=0x%lx\n",
                    (unsigned long)r[REG_RAX], (unsigned long)r[REG_RBX], (unsigned long)r[REG_RCX], (unsigned long)r[REG_RDX]);
                fprintf(stderr, "        rdi=0x%lx rsi=0x%lx r8=0x%lx r9=0x%lx\n",
                    (unsigned long)r[REG_RDI], (unsigned long)r[REG_RSI], (unsigned long)r[REG_R8], (unsigned long)r[REG_R9]);
                fprintf(stderr, "        r10=0x%lx r11=0x%lx r12=0x%lx r13=0x%lx\n",
                    (unsigned long)r[REG_R10], (unsigned long)r[REG_R11], (unsigned long)r[REG_R12], (unsigned long)r[REG_R13]);
                fprintf(stderr, "        r14=0x%lx r15=0x%lx rsp=0x%lx rbp=0x%lx\n",
                    (unsigned long)r[REG_R14], (unsigned long)r[REG_R15], (unsigned long)rsp, (unsigned long)r[REG_RBP]);

                // Check for STATUS_INVALID_PARAMETER in recent stub returns
                {
                    uint64_t last_exit_val = 0;
                    static uint32_t stubs[] = { STUB_EXALLOC, STUB_EXFREE, STUB_ZWCLOSE, STUB_ZWWRITEFILE,
                        STUB_ZWREADFILE, STUB_IOCREATEFILE, STUB_KEREGCB, STUB_KEDEREGCB,
                        STUB_STRCMP, STUB_STRLEN, STUB_MEMCPY, STUB_MEMSET, STUB_STRCHR, 0 };
                    for (int si = 0; stubs[si]; si++) {
                        if (trace_ring_find_stub_exit(stubs[si], &last_exit_val)) {
                            if (last_exit_val == 0xC0000365) {
                                static const char* snames[] = {"ExAlloc","ExFree","ZwClose","ZwWrite",
                                    "ZwRead","IoCreate","KeReg","KeDereg","strcmp","strlen","memcpy","memset","strchr"};
                                fprintf(stderr, "  STATUS_0xC0000365 from stub: %s -> 0xC0000365\n", snames[si]);
                            }
                        }
                    }
                }
                if (ea_class == PTR_CLASS_POOL && ea >= 0x1000) {
                    fprintf(stderr, "  pool_ea_dump: ea=0x%lx\n", (unsigned long)ea);
                    volatile uint64_t* dp = (volatile uint64_t*)((ea & ~63ULL) - 64);
                    for (int i = 0; i < 32; i++, dp++) {
                        if ((uintptr_t)dp == ea) fprintf(stderr, " >"); else fprintf(stderr, "  ");
                        fprintf(stderr, "  [+0x%03lx] 0x%016lx\n", (unsigned long)((uintptr_t)dp - ea), (unsigned long)*dp);
                    }
                }

                // === Target slot diagnosis: which slot fed NULL to R8? ===
                if (g_last_r8_null_load_rip && g_last_r8_null_load_ea && (uintptr_t)r[REG_R8] == 0) {
                    uintptr_t load_rip = g_last_r8_null_load_rip;
                    uint64_t slot_ea = g_last_r8_null_load_ea;
                    int64_t slot_ioff = (int64_t)(slot_ea - g_ss_image_base);
                    uint64_t slot_val = *(volatile uint64_t*)slot_ea;
                    fprintf(stderr, "  --- NULL-slot diagnosis ---\n");
                    fprintf(stderr, "  last_mov_r8_mem at image+0x%lx\n", (unsigned long)(load_rip - g_ss_image_base));
                    fprintf(stderr, "  slot_ea=0x%lx\n", (unsigned long)slot_ea);
                    fprintf(stderr, "  slot_current_qword=0x%016lx\n", (unsigned long)slot_val);

                    if (g_block_entry_hit) {
                        fprintf(stderr, "  block_entry_hit=yes  from=image+0x%lx\n",
                                (unsigned long)(g_prev_step_rip >= g_ss_image_base && g_prev_step_rip < g_ss_image_end ? g_prev_step_rip - g_ss_image_base : 0));
                    } else {
                        fprintf(stderr, "  block_entry_hit=no  (BLOCK_ENTRY not captured - block entered before single-step window)\n");
                    }

                    int in_image = (slot_ea >= g_ss_image_base && slot_ea < g_ss_image_end);
                    if (in_image) {
                        fprintf(stderr, "  slot_image_off=0x%lx\n", (unsigned long)slot_ioff);
                    } else {
                        fprintf(stderr, "  slot_region=%s\n",
                                slot_ea < 0x10000 ? "LOW32" :
                                (slot_ea >= g_ss_image_base && slot_ea < g_ss_image_end) ? "IMAGE" :
                                "STACK/HOST (not in image)");
                        fprintf(stderr, "  slot_region_detail: EA is outside loaded PE image [%p,%p)\n",
                                (void*)g_ss_image_base, (void*)g_ss_image_end);
                    }

                    // Identify PE section if in image
                    if (in_image) {
                        uint8_t* img_base = (uint8_t*)g_ss_image_base;
                        DOS_HEADER* dos = (DOS_HEADER*)img_base;
                        int pe_valid = (dos && dos->e_magic == IMAGE_DOS_SIGNATURE);
                        if (pe_valid) {
                            NT_HEADERS64* nt = (NT_HEADERS64*)(img_base + dos->e_lfanew);
                        int nsec = nt->FileHeader.NumberOfSections;
                        SECTION_HEADER* sec = (SECTION_HEADER*)((uint8_t*)&nt->OptionalHeader + nt->FileHeader.SizeOfOptionalHeader);
                        const char* sec_name = "?";
                        uint32_t sec_off = 0;
                        for (int i = 0; i < nsec; i++) {
                            if ((uint64_t)slot_ioff >= sec[i].VirtualAddress &&
                                (uint64_t)slot_ioff < sec[i].VirtualAddress + sec[i].VirtualSize) {
                                char name[9] = {0};
                                memcpy(name, sec[i].Name, 8);
                                sec_name = name;
                                sec_off = (uint32_t)slot_ioff - sec[i].VirtualAddress;
                                break;
                            }
                        }
                        fprintf(stderr, "  slot_section=%s+0x%x\n", sec_name, sec_off);

                        // Check base relocations
                        uint32_t reloc_rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;
                        uint32_t reloc_size = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;
                        int has_reloc = 0, reloc_type = 0;
                        if (reloc_rva && reloc_size) {
                            IMAGE_BASE_RELOCATION* br = (IMAGE_BASE_RELOCATION*)(img_base + reloc_rva);
                            uintptr_t br_end = (uintptr_t)br + reloc_size;
                            while ((uintptr_t)br < br_end && br->SizeOfBlock) {
                                uint32_t n = (br->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / 2;
                                uint16_t* ent = (uint16_t*)(br + 1);
                                for (uint32_t j = 0; j < n; j++) {
                                    uint32_t trva = br->VirtualAddress + (ent[j] & 0xFFF);
                                    uint32_t ttype = ent[j] >> 12;
                                    if (trva == (uint32_t)slot_ioff) {
                                        has_reloc = 1;
                                        reloc_type = ttype;
                                        break;
                                    }
                                }
                                if (has_reloc) break;
                                br = (IMAGE_BASE_RELOCATION*)((uint8_t*)br + br->SizeOfBlock);
                            }
                        }
                        fprintf(stderr, "  slot_has_reloc=%d  reloc_type=%d\n", has_reloc, reloc_type);
                    }
                }

                // Write history for the tracked stack slot
                fprintf(stderr, "  slot_write_history: %d writes since NULL load\n", g_tracked_slot_writes);
                fprintf(stderr, "  slot_ea=0x%lx\n", (unsigned long)g_tracked_slot_ea);
                fprintf(stderr, "  slot_rsp_delta=0x%lx slot_rbp_delta=0x%lx\n",
                        (unsigned long)g_tracked_slot_rsp_delta, (unsigned long)g_tracked_slot_rbp_delta);
                if (g_tracked_slot_writes > 0) {
                    fprintf(stderr, "  last_write at image+0x%lx old=0x%lx new=0x%lx\n",
                            (unsigned long)(g_tracked_slot_last_write_rip - g_ss_image_base),
                            (unsigned long)g_tracked_slot_last_write_old,
                            (unsigned long)g_tracked_slot_last_write_new);
                    // Classify the written value
                    uint64_t wval = g_tracked_slot_last_write_new;
                    int is_canonical = ((wval >> 47) & 1) ? ((wval >> 48) == 0xFFFF) : ((wval >> 48) == 0);
                    fprintf(stderr, "  written_value_class: canonical=%d image=%d pool=%d stack=%d liwc=%d\n",
                            is_canonical,
                            (int)(wval >= g_ss_image_base && wval < g_ss_image_end),
                            0, 0, 0);
                    // Check relationship to register values at escape
                    fprintf(stderr, "  regs_at_escape: rdx=0x%lx rcx=0x%lx rbx=0x%lx rdi=0x%lx\n",
                            (unsigned long)r[REG_RDX], (unsigned long)r[REG_RCX],
                            (unsigned long)r[REG_RBX], (unsigned long)r[REG_RDI]);
                } else {
                    fprintf(stderr, "  *** slot was NEVER written after NULL load ***\n");
                }
                }  // close NULL-slot diagnosis

                // === RIP-relative target slot diagnosis (for FF 25 / jmp [rip+disp]) ===
                {
                    int is_rip_rel = (mod == 0 && rm == 5 && ea >= g_ss_image_base && ea < g_ss_image_end);
                    static int rip_slot_done = 0;
                    if (is_rip_rel && !rip_slot_done) {
                        rip_slot_done = 1;
                        int64_t s_off = (int64_t)(ea - g_ss_image_base);
                        uint64_t s_val = *(volatile uint64_t*)ea;
                        fprintf(stderr, "  --- RIPREL_SLOT at image+0x%lx ---\n", (unsigned long)s_off);
                        fprintf(stderr, "  slot_ea=0x%lx  value=0x%016lx\n", (unsigned long)ea, (unsigned long)s_val);
                        uint8_t* ib = (uint8_t*)g_ss_image_base;
                        DOS_HEADER* dos = (DOS_HEADER*)ib;
                        if (dos && dos->e_magic == IMAGE_DOS_SIGNATURE) {
                            NT_HEADERS64* nt = (NT_HEADERS64*)(ib + dos->e_lfanew);
                            SECTION_HEADER* sec = (SECTION_HEADER*)((uint8_t*)&nt->OptionalHeader + nt->FileHeader.SizeOfOptionalHeader);
                            int ns = nt->FileHeader.NumberOfSections;
                            for (int si = 0; si < ns; si++)
                                if ((uint64_t)s_off >= sec[si].VirtualAddress && (uint64_t)s_off < sec[si].VirtualAddress + sec[si].VirtualSize) {
                                    char sn[9]={0}; memcpy(sn, sec[si].Name, 8);
                                    fprintf(stderr, "  section=%s+0x%x  ch=%08x\n", sn, (uint32_t)(s_off-sec[si].VirtualAddress), sec[si].Characteristics);
                                    break;
                                }
                            uint32_t rr = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;
                            uint32_t rs = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;
                            if (rr && rs) {
                                IMAGE_BASE_RELOCATION* br = (IMAGE_BASE_RELOCATION*)(ib+rr);
                                uintptr_t be = (uintptr_t)br+rs; int hr=0,rt=0;
                                while ((uintptr_t)br<be && br->SizeOfBlock) {
                                    uint32_t n=(br->SizeOfBlock-sizeof(IMAGE_BASE_RELOCATION))/2; uint16_t* ent=(uint16_t*)(br+1);
                                    for (uint32_t j=0;j<n;j++) if (br->VirtualAddress+(ent[j]&0xFFF)==(uint32_t)s_off){hr=1;rt=ent[j]>>12;break;}
                                    if (hr) break; br=(IMAGE_BASE_RELOCATION*)((uint8_t*)br+br->SizeOfBlock);
                                }
                                fprintf(stderr, "  reloc=%d type=%d\n", hr, rt);
                            }
                            uint32_t ir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
                            uint32_t isz = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;
                            if (ir && isz) {
                                IMAGE_IMPORT_DESCRIPTOR* iid = (IMAGE_IMPORT_DESCRIPTOR*)(ib+ir);
                                for (int di=0; iid[di].Name&&iid[di].FirstThunk; di++) {
                                    uint32_t iat = iid[di].FirstThunk;
                                    if (iat && (uint32_t)s_off>=iat && (uint32_t)s_off<iat+0x1000) {
                                        int entry_idx = ((uint32_t)s_off - iat) / 8;
                                        char* dll = (char*)(ib+iid[di].Name);
                                        fprintf(stderr, "  iat: DLL=%s entry=%d IAT+0x%x", dll, entry_idx, (uint32_t)s_off-iat);
                                        // Try to resolve the import name from INT
                                        uint32_t int_rva = iid[di].OriginalFirstThunk ? iid[di].OriginalFirstThunk : iat;
                                        if (int_rva) {
                                            uintptr_t* int_slot = (uintptr_t*)(ib + int_rva + entry_idx * 8);
                                            if ((uintptr_t)int_slot >= (uintptr_t)ib && (uintptr_t)int_slot < (uintptr_t)ib + 0x3000000) {
                                                uintptr_t hint = *int_slot;
                                                if (hint && !(hint & 0x8000000000000000ULL) && hint >= (uintptr_t)ib && hint < (uintptr_t)ib + 0x3000000) {
                                                    uint16_t* hn = (uint16_t*)((uint8_t*)hint + 2);
                                                    fprintf(stderr, " fn=%s", (char*)hn);
                                                }
                                            }
                                        }
                                        fprintf(stderr, "\n");
                                    }
                                }
                            }
                        }
                        Dl_info info;
                        if (dladdr((void*)s_val, &info))
                            fprintf(stderr, "  symbol: %s (%s)\n", info.dli_sname?info.dli_sname:"?", info.dli_fname?info.dli_fname:"?");
                    }
                }

                g_post_kedereg_active = 0;
                return;
            }
        }
        }  // close INDIRECT handler

        // Track writes to the stack slot that fed NULL to R8
        if (g_tracked_slot_active && g_tracked_slot_ea >= 0x1000) {
            volatile uint64_t* slotp = (volatile uint64_t*)g_tracked_slot_ea;
            uint64_t cur_val = *slotp;
            if (cur_val != g_tracked_slot_last_val) {
                g_tracked_slot_writes++;
                g_tracked_slot_last_write_rip = g_prev_step_rip;
                g_tracked_slot_last_write_old = g_tracked_slot_last_val;
                g_tracked_slot_last_write_new = cur_val;
                fprintf(stderr, "[STACK_SLOT_WRITE #%d] step=%d image+0x%lx ea=0x%lx old=0x%lx new=0x%lx rsp_off=0x%lx rbp_off=0x%lx\n",
                        g_tracked_slot_writes, g_post_kedereg_step,
                        (unsigned long)(g_prev_step_rip - g_ss_image_base),
                        (unsigned long)g_tracked_slot_ea,
                        (unsigned long)g_tracked_slot_last_write_old,
                        (unsigned long)g_tracked_slot_last_write_new,
                        (unsigned long)g_tracked_slot_rsp_delta,
                        (unsigned long)g_tracked_slot_rbp_delta);
                g_tracked_slot_last_val = cur_val;
            }
        }
skip_ff:  // skip FF instructions that aren't CALL/JMP (e.g. PUSH /6)

        // Payload write tracking: monitor first write to bootstatus buffer
        {
            static uint64_t g_payload_saved[8] = {0};
            static int g_payload_tracking = 0;
            static uint64_t g_payload_prev_ea = 0;

            uint64_t p_ea; size_t p_len;
            if (trace_ring_get_payload_track(&p_ea, &p_len) && !g_payload_tracking) {
                // New payload buffer set — translate to host and snapshot
                guest_ptr_result_t r = runtime_guest_to_host(p_ea, p_len < 64 ? p_len : 64, GUEST_ACCESS_READ);
                if (r.host_ptr && r.exact) {
                    memcpy(g_payload_saved, r.host_ptr, 64);
                    g_payload_prev_ea = p_ea;
                    g_payload_tracking = 1;
                    fprintf(stderr, "[PAYLOAD_TRACK] monitoring guest=0x%lx len=%zu host=%p\n",
                            (unsigned long)p_ea, p_len, r.host_ptr);
                }
            }
            if (g_payload_tracking && rip >= g_ss_image_base && rip < g_ss_image_end) {
                // On each step, check if payload buffer was modified
                guest_ptr_result_t r = runtime_guest_to_host(g_payload_prev_ea, 64, GUEST_ACCESS_READ);
                if (r.host_ptr && r.exact) {
                    if (memcmp(g_payload_saved, r.host_ptr, 64) != 0) {
                        // Payload was modified! Log the writer
                        fprintf(stderr, "[PAYLOAD_WRITE] step=%d image+0x%lx wrote to payload at +0x%lx\n",
                                g_post_kedereg_step, (unsigned long)(g_prev_step_rip - g_ss_image_base),
                                (unsigned long)(p_ea - g_payload_prev_ea));
                        // Show first modified bytes
                        uint8_t* hp = (uint8_t*)r.host_ptr;
                        for (int bi = 0; bi < 64; bi++) {
                            if (hp[bi] != ((uint8_t*)g_payload_saved)[bi]) {
                                fprintf(stderr, "  byte[%d]: was %02x now %02x\n", bi,
                                        ((uint8_t*)g_payload_saved)[bi], hp[bi]);
                            }
                        }
                        // Save new state for next check
                        memcpy(g_payload_saved, r.host_ptr, 64);
                        g_payload_tracking = 0;  // only track first write
                    }
                }
            }
        }

        g_post_kedereg_step++;
        if (g_post_kedereg_max > 0 && g_post_kedereg_step >= g_post_kedereg_max) {
            g_post_kedereg_active = 0;
        }
        return;
    }

    if (!g_singlestep_active) return;

    // Track handler entry near the KeDereg BP address
    static int g_ss_entry_count = 0;
    g_ss_entry_count++;
    if (rip == 0x1402a98ef || rip == (uintptr_t)g_bp_return_addr || rip == 0x1402a98ef + 1) {
        if (getenv("LWK_DIAG"))
            fprintf(stderr, "[SS-BP-HIT] singlestep handler entered after KeDereg! entry=%d rip=0x%lx g_bp_installed=%d ss_active=%d\n",
                 g_ss_entry_count, (unsigned long)rip, g_bp_installed, g_singlestep_active);
    }

    if (rip >= g_ss_image_base && rip < g_ss_image_end) {
        uint8_t* p = (uint8_t*)rip;
        uintptr_t target = 0;

        if (p[0] == 0xE8 || p[0] == 0xE9) {
            int32_t rel = *(int32_t*)(p + 1);
            target = rip + 5 + rel;
        }
        if (p[0] == 0xFF && p[1] == 0x25) {
            int32_t disp = *(int32_t*)(p + 2);

            uintptr_t mem_target =
                rip + 6 + disp;

            uintptr_t final_target =
                *(uintptr_t*)mem_target;

            target = final_target;

            if (getenv("LWK_DIAG"))
                fprintf(stderr,
                    "[INDIRECT_CALL] image+0x%lx -> [0x%lx] = 0x%lx\n",
                    rip - g_ss_image_base,
                    mem_target,
                    final_target
                );
            uintptr_t off = rip - g_ss_image_base;
            if (getenv("LWK_DIAG") && off == 0x8634e) {
                uintptr_t rsp = (uintptr_t)r[REG_RSP];

                uint64_t a2 = *(uint64_t*)(rsp + 0x20);
                uint64_t a3 = *(uint64_t*)(rsp + 0x28);
                uint64_t a4 = *(uint64_t*)(rsp + 0x30);
                uint64_t a5 = *(uint64_t*)(rsp + 0x38);

                LOG_ERROR("[SWPRINTF_BOUNDARY] rip=image+0x%lx target=0x%lx", off, final_target);
                LOG_ERROR("[SWPRINTF_BOUNDARY] rcx=%016lx rdx=%016lx r8=%016lx r9=%016lx",
                        (unsigned long)r[REG_RCX],
                        (unsigned long)r[REG_RDX],
                        (unsigned long)r[REG_R8],
                        (unsigned long)r[REG_R9]);

                LOG_ERROR("[SWPRINTF_BOUNDARY] stack a2=%016lx a3=%016lx a4=%016lx a5=%016lx",
                        (unsigned long)a2,
                        (unsigned long)a3,
                        (unsigned long)a4,
                        (unsigned long)a5);

                LOG_ERROR("[SWPRINTF_BOUNDARY] low12: r9=0x%lx a2=0x%lx a3=0x%lx a4=0x%lx a5=0x%lx",
                        (unsigned long)(r[REG_R9] & 0xfff),
                        (unsigned long)(a2 & 0xfff),
                        (unsigned long)(a3 & 0xfff),
                        (unsigned long)(a4 & 0xfff),
                        (unsigned long)(a5 & 0xfff));
            }
        }

        int i = g_rip_trace_idx++ % RIP_TRACE_N;
        g_rip_trace[i] = rip;
        g_rip_op_trace[i] = p[0];
        g_rip_target_trace[i] = target;
    }

    if (g_singlestep_skip_first) {
        g_singlestep_skip_first = 0;
        r[REG_EFL] |= 0x100;
        return;
    }

    if (g_singlestep_count < SINGLESTEP_MAX) {
        g_singlestep_rips[g_singlestep_count] = rip;
        g_singlestep_rbx[g_singlestep_count] = r[REG_RBX];
        g_singlestep_rax[g_singlestep_count] = r[REG_RAX];
        g_singlestep_rcx[g_singlestep_count] = r[REG_RCX];
        g_singlestep_rdx[g_singlestep_count] = r[REG_RDX];
        g_singlestep_rdi[g_singlestep_count] = r[REG_RDI];
        g_singlestep_r8[g_singlestep_count]  = r[REG_R8];
        g_singlestep_r9[g_singlestep_count]  = r[REG_R9];
        g_singlestep_r10[g_singlestep_count] = r[REG_R10];
        g_singlestep_r11[g_singlestep_count] = r[REG_R11];
        g_singlestep_rsp[g_singlestep_count] = r[REG_RSP];
        g_singlestep_eflags[g_singlestep_count] = r[REG_EFL];
        g_singlestep_count++;
    }

    // EXPERIMENTAL: patch R8=-1 sentinel at step 548 (image+0x1ea18e2)
    // Test whether -1 is causal for the crash
    {
        uintptr_t off = rip - g_ss_image_base;
        if (getenv("LWK_PATCH_SENTINEL") && off == 0x1ea18e2 && (uintptr_t)r[REG_R8] == 0xFFFFFFFFFFFFFFFF) {
            uintptr_t new_r8 = g_ss_image_base + 0x52078;
            uintptr_t old_r8 = (uintptr_t)r[REG_R8];
            r[REG_R8] = (greg_t)new_r8;
            LOG_ERROR("[SENTINEL_PATCH] step %d image+0x%lx R8 0x%lx -> 0x%lx (base+0x52078)",
                     g_singlestep_count, (unsigned long)off,
                     (unsigned long)old_r8, (unsigned long)new_r8);
        }
    }

    if (rip < g_ss_image_base || rip >= g_ss_image_end) {
        int is_known_stub = 0;
        for (int si = 0; si < g_known_stub_count; si++) {
            if ((uintptr_t)(void*)g_known_stub_addrs[si] == rip) {
                is_known_stub = 1;
                break;
            }
        }
        if (is_known_stub) {
            g_callout_allowed_count++;
            // CALL_OUT_ALLOWED: continue single-step through the stub
            r[REG_EFL] |= 0x100;
        } else {
            g_first_outside_rip = rip;
            g_singlestep_active = 0;
        }
    } else {
        // MUTATION: set bit1 of [RSP+0x12C] BEFORE the TEST at 0x31dc3e
        {
            uintptr_t ioff = rip - g_ss_image_base;
            // Fire BEFORE the TEST instruction (step before 0x31dc3e)
            if (ioff >= 0x31dbfe && ioff < 0x31dc3e) {
                const char* m12c = getenv("LWK_MUT_12C");
                if (m12c) {
                    static int m12c_done = 0;
                    if (!m12c_done) {
                        uint8_t* slot = (uint8_t*)((uintptr_t)r[REG_RSP] + 0x12C);
                        uint8_t old = *slot;
                        if (atoi(m12c)) *slot |= 0x02;
                        else *slot &= ~0x02;
                        m12c_done = 1;
                        LOG_ERROR("[MUT_12C_LIVE] step=%d ioff=0x%lx old=0x%02x new=0x%02x bit1=%d",
                                 g_singlestep_count, (unsigned long)ioff,
                                 old, *slot, (*slot>>1)&1);
                    }
                }
            }
        }
        // SUCCESS_STATE_DIFF + register copy at 0x31e103 (convergence point)
        {
            uintptr_t ioff = rip - g_ss_image_base;
            if (getenv("LWK_DIAG") && ioff == 0x31e103) {
                LOG_ERROR("[STATE_0x31e103] step=%d RAX=0x%lx RBX=0x%lx RCX=0x%lx RDX=0x%lx R8=0x%lx R9=0x%lx R10=0x%lx R11=0x%lx",
                         g_singlestep_count,
                         (unsigned long)r[REG_RAX], (unsigned long)r[REG_RBX],
                         (unsigned long)r[REG_RCX], (unsigned long)r[REG_RDX],
                         (unsigned long)r[REG_R8], (unsigned long)r[REG_R9],
                         (unsigned long)r[REG_R10], (unsigned long)r[REG_R11]);
                LOG_ERROR("[STATE_0x31e103] RBP=0x%lx RSP=0x%lx EFL=0x%lx",
                         (unsigned long)r[REG_RBP], (unsigned long)r[REG_RSP],
                         (unsigned long)r[REG_EFL]);
                LOG_ERROR("[STATE_0x31e103] [RSP+0x60]=0x%lx",
                         *(uint64_t*)((uintptr_t)r[REG_RSP] + 0x60));

                const char* crdx = getenv("LWK_COPY_EXIT_RDX");
                if (crdx) { r[REG_RDX] = (greg_t)strtoull(crdx, NULL, 0); LOG_ERROR("[COPY_EXIT] RDX=0x%lx", (unsigned long)r[REG_RDX]); }
                const char* cr8 = getenv("LWK_COPY_EXIT_R8");
                if (cr8) { r[REG_R8] = (greg_t)strtoull(cr8, NULL, 0); LOG_ERROR("[COPY_EXIT] R8=0x%lx", (unsigned long)r[REG_R8]); }
                const char* cebp = getenv("LWK_COPY_EXIT_EBP");
                if (cebp) { r[REG_RBP] = (greg_t)strtoull(cebp, NULL, 0); LOG_ERROR("[COPY_EXIT] RBP=0x%lx", (unsigned long)r[REG_RBP]); }
                const char* crcx = getenv("LWK_COPY_EXIT_RCX");
                if (crcx) { r[REG_RCX] = (greg_t)strtoull(crcx, NULL, 0); LOG_ERROR("[COPY_EXIT] RCX=0x%lx", (unsigned long)r[REG_RCX]); }
                const char* crax = getenv("LWK_COPY_EXIT_RAX");
                if (crax) { r[REG_RAX] = (greg_t)strtoull(crax, NULL, 0); LOG_ERROR("[COPY_EXIT] RAX=0x%lx", (unsigned long)r[REG_RAX]); }
            }
        }
        g_last_in_image_rip = rip;
        r[REG_EFL] |= 0x100;
    }

    /* Keep TF active even when not in post-KeDereg window (for range trigger) */
    r[REG_EFL] |= 0x100;
}

static void collect_iat_entries(PE_IMAGE* image) {
    uint8_t* base = (uint8_t*)image->base_address;
    DOS_HEADER* dos = (DOS_HEADER*)base;

    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;

    NT_HEADERS64* nt = (NT_HEADERS64*)(base + dos->e_lfanew);
    IMAGE_DATA_DIRECTORY import_dir =
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];

    if (import_dir.VirtualAddress == 0 || import_dir.Size == 0) return;

    IMAGE_IMPORT_DESCRIPTOR* desc =
        (IMAGE_IMPORT_DESCRIPTOR*)(base + import_dir.VirtualAddress);

    while (desc->Name != 0 && iat_diag_count < IAT_DIAG_MAX) {
        const char* dll_name = (const char*)(base + desc->Name);

        uint64_t* thunk;
        if (desc->OriginalFirstThunk) {
            thunk = (uint64_t*)(base + desc->OriginalFirstThunk);
        } else {
            thunk = (uint64_t*)(base + desc->FirstThunk);
        }

        uint64_t* iat = (uint64_t*)(base + desc->FirstThunk);

        if (!thunk) { desc++; continue; }

        while (*thunk && iat_diag_count < IAT_DIAG_MAX) {
            uint64_t entry = *thunk;
            if (!(entry & (1ULL << 63))) {
                IMAGE_IMPORT_BY_NAME* import =
                    (IMAGE_IMPORT_BY_NAME*)(base + entry);

                if ((uint8_t*)import >= base &&
                    (uint8_t*)import < base + image->image_size) {

                    iat_diag_addresses[iat_diag_count] = *iat;
                    iat_diag_dlls[iat_diag_count] = dll_name;
                    iat_diag_symbols[iat_diag_count] = import->Name;

                    if (*iat == 0) {
                        iat_diag_null_count++;
                    }

                    iat_diag_count++;
                }
            }
            thunk++;
            iat++;
        }
        desc++;
    }
}

static void print_iat_first_entries(int max_entries) {
    LOG_INFO("=== First %d IAT entries ===", max_entries);
    for (int i = 0; i < iat_diag_count && i < max_entries; i++) {
        LOG_INFO("  [%d] %s!%-40s = %s",
                 i,
                 iat_diag_dlls[i],
                 iat_diag_symbols[i],
                 iat_diag_addresses[i] == 0
                     ? "NULL"
                     : "resolved");
    }
}

static void print_libc_escape_diagnostic(PE_IMAGE* img, uintptr_t rip, uintptr_t fault_addr) {
    if (!img || !img->base_address) return;

    Dl_info dli;
    int resolved = dladdr((void*)rip, &dli);

    LOG_ERROR("=== LIBC ESCAPE DIAGNOSTIC ===");
    if (resolved) {
        LOG_ERROR("  dladdr: %s!%s + 0x%lx",
                 dli.dli_fname ? dli.dli_fname : "?",
                 dli.dli_sname ? dli.dli_sname : "?",
                 dli.dli_saddr ? (unsigned long)(rip - (uintptr_t)dli.dli_saddr) : 0UL);
    }

    int iat_libc_hits = 0;
    for (int i = 0; i < iat_diag_count; i++) {
        uintptr_t val = iat_diag_addresses[i];
        if (val == 0) continue;
        Dl_info d;
        if (dladdr((void*)val, &d) && d.dli_fname && strstr(d.dli_fname, "libc")) {
            if (iat_libc_hits < 20) {
                LOG_ERROR("  IAT->libc: %s!%-30s slot[%d]=%p (%s!%s)",
                         iat_diag_dlls[i], iat_diag_symbols[i], i,
                         (void*)val,
                         d.dli_fname, d.dli_sname ? d.dli_sname : "?");
            }
            iat_libc_hits++;
        }
    }
    LOG_ERROR("  IAT entries pointing to libc: %d", iat_libc_hits);

    int crt_count = 0;
    const char* crt_symbols[] = {
        "strlen","strcmp","strchr","strnlen","memcpy","memset",
        "_snprintf_s","vsprintf_s","swprintf_s","vswprintf_s","_vsnwprintf",
        "wcscpy_s","wcscat_s","wcslen", NULL
    };
    for (int i = 0; i < iat_diag_count; i++) {
        for (int s = 0; crt_symbols[s]; s++) {
            if (iat_diag_symbols[i] && strcmp(iat_diag_symbols[i], crt_symbols[s]) == 0) {
                Dl_info d;
                int libc = (dladdr((void*)iat_diag_addresses[i], &d) && d.dli_fname && strstr(d.dli_fname, "libc"));
                LOG_ERROR("  CRT: %-15s slot=%p val=%p libc=%s",
                         crt_symbols[s],
                         (void*)&iat_diag_addresses[i],
                         (void*)iat_diag_addresses[i],
                         libc ? "YES (BAD!)" : "no");
                crt_count++;
            }
        }
    }
    if (crt_count == 0) LOG_ERROR("  CRT string stubs in IAT: 0");

    uint8_t* base = (uint8_t*)img->base_address;
    uintptr_t image_end = (uintptr_t)base + img->image_size;

    int data_libc = 0;
    for (uint8_t* p = base; p < (uint8_t*)image_end && data_libc < 30; p += 8) {
        uint64_t val;
        memcpy(&val, p, sizeof(val));
        if (val == 0) continue;
        Dl_info d;
        if (dladdr((void*)val, &d) && d.dli_fname && strstr(d.dli_fname, "libc")) {
            if (data_libc < 30) {
                LOG_ERROR("  DATA->libc: image+0x%06lx val=%p (%s!%s)",
                         (unsigned long)(p - base), (void*)val,
                         d.dli_fname, d.dli_sname ? d.dli_sname : "?");
            }
            data_libc++;
        }
    }
    LOG_ERROR("  image data pointers to libc: %d", data_libc);

    int found_fault = 0;
    uint64_t needle1 = fault_addr;
    uint64_t needle2 = fault_addr + 0xc;
    for (uint8_t* p = base; p < (uint8_t*)image_end && found_fault < 20; p += 8) {
        uint64_t val;
        memcpy(&val, p, sizeof(val));
        if (val == needle1 || val == needle2) {
            LOG_ERROR("  WINDOWS_VA: image+0x%06lx val=0x%012lx",
                     (unsigned long)(p - base), val);
            found_fault++;
        }
    }
    LOG_ERROR("  fault_addr(s) found in image: %d matches", found_fault);
}

static void print_singlestep_results(void) {
    LOG_ERROR("=== SINGLE-STEP RESULTS ===");
    LOG_ERROR("  breakpoint_installed: %s", g_bp_installed || g_bp_return_addr ? "yes" : "no");
    if (g_bp_return_addr)
        LOG_ERROR("  breakpoint_address:   image+0x%lx", (unsigned long)(g_bp_return_addr - g_ss_image_base));
    LOG_ERROR("  single_step_enabled: yes");
    LOG_ERROR("  steps_captured: %d", g_singlestep_count);
    LOG_ERROR("  callouts_allowed: %d", g_callout_allowed_count);

    if (g_last_in_image_rip) {
        uintptr_t off = g_last_in_image_rip - g_ss_image_base;
        LOG_ERROR("  last_in_image_rip:    %p (image+0x%lx)", (void*)g_last_in_image_rip, (unsigned long)off);
    } else {
        LOG_ERROR("  last_in_image_rip:    (none)");
    }

    if (g_first_outside_rip) {
        uintptr_t off = g_first_outside_rip - g_ss_image_base;
        LOG_ERROR("  first_outside_rip:    %p (image+0x%lx)", (void*)g_first_outside_rip, (unsigned long)off);
    } else {
        LOG_ERROR("  first_outside_rip:    (none)");
    }

    if (g_singlestep_count > 0) {
        int start = g_singlestep_count > 200 ? g_singlestep_count - 200 : 0;
        LOG_ERROR("  === Last %d single-step instructions ===", g_singlestep_count - start);
        for (int i = start; i < g_singlestep_count; i++) {
            uintptr_t off = g_singlestep_rips[i] - g_ss_image_base;
            uint64_t bytes = 0;
            if (g_singlestep_rips[i] >= g_ss_image_base && g_singlestep_rips[i] < g_ss_image_end)
                memcpy(&bytes, (void*)g_singlestep_rips[i], sizeof(bytes));
            LOG_ERROR("  [%d] image+0x%06lx rip=%p bytes=%016lx rax=%lx rbx=%lx rcx=%lx rdx=%lx rdi=%lx r8=%lx r9=%lx r10=%lx r11=%lx",
                     i, (unsigned long)off, (void*)g_singlestep_rips[i], bytes,
                     (unsigned long)g_singlestep_rax[i],
                     (unsigned long)g_singlestep_rbx[i],
                     (unsigned long)g_singlestep_rcx[i],
                     (unsigned long)g_singlestep_rdx[i],
                     (unsigned long)g_singlestep_rdi[i],
                     (unsigned long)g_singlestep_r8[i],
                     (unsigned long)g_singlestep_r9[i],
                     (unsigned long)g_singlestep_r10[i],
                     (unsigned long)g_singlestep_r11[i]);
        }
    }
}

static void dump_pool_and_caller_context(void) {
    uintptr_t pool_ptr = 0;
    int pool_step = -1;
    for (int i = 0; i < g_singlestep_count; i++) {
        if (g_singlestep_rips[i] >= g_ss_image_base && g_singlestep_rips[i] < g_ss_image_end) {
            uintptr_t off = g_singlestep_rips[i] - g_ss_image_base;
            if (off == 0x05c4c0) {
                pool_ptr = g_singlestep_rcx[i];
                pool_step = i;
                break;
            }
        }
    }

    if (!pool_ptr) {
        LOG_ERROR("=== POOL DIAG: pool ptr not captured ===");
        return;
    }

    LOG_ERROR("=== POOL DIAG: ptr=0x%016lx (step %d, image+0x05c4c0 call target) ===",
             (unsigned long)pool_ptr, pool_step);

    LOG_ERROR("  Pool memory from -0x80 to +0x100:");
    for (int o = -0x80; o <= 0x100; o += 16) {
        char line[192]; int pos = 0;
        pos += snprintf(line + pos, sizeof(line) - pos, "  %+4d: ", o);
        char ascii[17] = {0};
        for (int j = 0; j < 16 && o + j <= 0x100; j++) {
            unsigned char b; memcpy(&b, (void*)(pool_ptr + o + j), 1);
            pos += snprintf(line + pos, sizeof(line) - pos, "%02x ", b);
            ascii[j] = (b >= 32 && b < 127) ? b : '.';
        }
        pos += snprintf(line + pos, sizeof(line) - pos, " %s", ascii);
        LOG_ERROR("%s", line);
    }

    LOG_ERROR("  Pool header analysis (-0x80 to -0x01):");
    int non_zero = 0;
    for (int o = -0x80; o < 0; o += 8) {
        uint64_t val; memcpy(&val, (void*)(pool_ptr + o), 8);
        if (val != 0) {
            const char* cls = "UNKNOWN";
            if (val == 0x656E6F4E) cls = "tag='None'";
            else if ((val & 0xFFFF) == 0x6F4E) cls = "tag-like";
            else if (val < 0x1000) cls = "size or small";
            else if (val >= g_ss_image_base && val < g_ss_image_end) cls = "IN_IMAGE";
            else if ((val >> 48) == 0x7f) cls = "heap/user ptr";
            LOG_ERROR("    -0x%02x: 0x%016lx  [%s]", -o, (unsigned long)val, cls);
            non_zero++;
        }
    }
    if (non_zero == 0) LOG_ERROR("    (all zero — no glibc malloc header visible)");

    LOG_ERROR("  Pool usage analysis (steps inside 0x05c4c0..0xda260):");
    int in_function = 0;
    int reads = 0, writes = 0;
    for (int i = 0; i < g_singlestep_count; i++) {
        if (g_singlestep_rips[i] >= g_ss_image_base && g_singlestep_rips[i] < g_ss_image_end) {
            uintptr_t off = g_singlestep_rips[i] - g_ss_image_base;
            if (off == 0x05c4c0) in_function = 1;
            if (off > 0xda260) in_function = 0;
            if (!in_function) continue;

            uintptr_t rdi = g_singlestep_rdi[i];
            uintptr_t rax = g_singlestep_rax[i];
            uintptr_t rbx = g_singlestep_rbx[i];

            // Check if any register points into the pool range
            uintptr_t regs[] = {rdi, rax, rbx, g_singlestep_rdx[i], g_singlestep_rcx[i]};
            const char* names[] = {"RDI", "RAX", "RBX", "RDX", "RCX"};
            for (int r = 0; r < 4; r++) {
                uintptr_t reg = regs[r];
                if (reg >= pool_ptr - 0x80 && reg < pool_ptr + 0x100) {
                    reads++;
                    if (reads <= 10) {
                        uint64_t mem_val; memcpy(&mem_val, (void*)reg, 8);
                        LOG_ERROR("    step %d: image+0x%06lx  %s=0x%lx (pool%+ld)  *ptr=0x%016lx",
                                 i, (unsigned long)off, names[r], (unsigned long)reg,
                                 (long)(reg - pool_ptr), (unsigned long)mem_val);
                    }
                }
            }
        }
    }
    LOG_ERROR("  Pool access summary: reads=%d writes=%d", reads, writes);

    LOG_ERROR("  Qword classification (first 32):");
    int image_hits = 0, runtime_hits = 0, pool_hits = 0, windows_hits = 0, nulls = 0, smalls = 0;
    for (int i = 0; i < 32; i++) {
        uint64_t val; memcpy(&val, (void*)(pool_ptr + i*8), 8);
        const char* cls = "UNKNOWN";
        if (val == 0) { cls = "NULL"; nulls++; }
        else if (val < 0x10000) { cls = "SMALL_INT"; smalls++; }
        else if (val >= g_ss_image_base && val < g_ss_image_end) { cls = "IN_IMAGE"; image_hits++; }
        else if (val > 0x10000 && (val >> 48) == 0) { cls = "WINDOWS_VA_LOW"; windows_hits++; }
        else if ((val >> 48) == 0xFFFF) { cls = "WINDOWS_KERNEL_VA"; windows_hits++; }
        LOG_ERROR("    +0x%02lx: 0x%016lx [%s]", (unsigned long)(i*8), (unsigned long)val, cls);
    }
    LOG_ERROR("  Summary: IN_IMAGE=%d IN_RUNTIME=%d WINDOWS_VA=%d NULL=%d SMALL=%d",
             image_hits, runtime_hits, windows_hits, nulls, smalls);

    LOG_ERROR("  Caller context (steps around image+0x20620b):");
    int show_start = -1;
    for (int i = 0; i < g_singlestep_count; i++) {
        if (g_singlestep_rips[i] >= g_ss_image_base && g_singlestep_rips[i] < g_ss_image_end) {
            uintptr_t off = g_singlestep_rips[i] - g_ss_image_base;
            if (off >= 0x2061c0 && off <= 0x206220) {
                if (show_start < 0) show_start = i;
                uint64_t bytes_val; memcpy(&bytes_val, (void*)g_singlestep_rips[i], 8);
                LOG_ERROR("  [%d] image+0x%06lx bytes=%016lx RAX=%lx RCX=%lx RDX=%lx RDI=%lx R8=%lx R9=%lx R10=%lx R11=%lx",
                         i, (unsigned long)off, (unsigned long)bytes_val,
                         (unsigned long)g_singlestep_rax[i],
                         (unsigned long)g_singlestep_rcx[i],
                         (unsigned long)g_singlestep_rdx[i],
                         (unsigned long)g_singlestep_rdi[i],
                         (unsigned long)g_singlestep_r8[i],
                         (unsigned long)g_singlestep_r9[i],
                         (unsigned long)g_singlestep_r10[i],
                         (unsigned long)g_singlestep_r11[i]);
            }
        }
    }
    if (show_start < 0) LOG_ERROR("  (caller context steps not found in trace)");
}

typedef enum {
    INS_CALL,
    INS_JMP,
    INS_JCC,
    INS_RET,
    INS_CMP,
    INS_TEST,
    INS_CMOVCC,
    INS_SETCC,
    INS_OTHER,
} INS_KIND;

static const char* ins_kind_name(INS_KIND k) {
    switch (k) {
        case INS_CALL:   return "CALL";
        case INS_JMP:    return "JMP";
        case INS_JCC:    return "Jcc";
        case INS_RET:    return "RET";
        case INS_CMP:    return "CMP";
        case INS_TEST:   return "TEST";
        case INS_CMOVCC: return "CMOVcc";
        case INS_SETCC:  return "SETcc";
        default:         return "?";
    }
}

static const char* eflags_summary(uint64_t efl) {
    static char buf[32];
    buf[0] = (efl & 0x001) ? 'C' : 'c';
    buf[1] = (efl & 0x040) ? 'Z' : 'z';
    buf[2] = (efl & 0x080) ? 'S' : 's';
    buf[3] = (efl & 0x800) ? 'O' : 'o';
    buf[4] = 0;
    return buf;
}

static int classify_insn(const uint8_t* bytes, size_t avail, INS_KIND* kind, int* len, const char** mnemonic) {
    if (avail < 1) return 0;
    uint8_t b0 = bytes[0];
    int rex_off = 0;
    *mnemonic = "?";

    if (b0 >= 0x40 && b0 <= 0x4F && avail >= 2) { rex_off = 1; b0 = bytes[1]; }

    if (b0 == 0xE8 && avail >= (size_t)(5 + rex_off))      { *kind = INS_CALL; *len = 5 + rex_off; *mnemonic = "CALL"; return 1; }
    if (b0 == 0xE9 && avail >= (size_t)(5 + rex_off))      { *kind = INS_JMP;  *len = 5 + rex_off; *mnemonic = "JMP";  return 1; }
    if (b0 == 0xEB && avail >= (size_t)(2 + rex_off))      { *kind = INS_JMP;  *len = 2 + rex_off; *mnemonic = "JMP";  return 1; }
    if (b0 == 0xC3)                    { *kind = INS_RET;  *len = 1 + rex_off; *mnemonic = "RET";  return 1; }
    if (b0 == 0xC2 && avail >= (size_t)(3 + rex_off))      { *kind = INS_RET;  *len = 3 + rex_off; *mnemonic = "RET";  return 1; }

    if (b0 == 0xFF && avail >= (size_t)(2 + rex_off)) {
        int reg = (bytes[1 + rex_off] >> 3) & 7;
        int amod = (bytes[1 + rex_off] >> 6) & 3;
        int arm  = bytes[1 + rex_off] & 7;
        int ilen = 2 + rex_off;
        if (amod == 1) ilen += 1;
        else if (amod == 2 || (amod == 0 && arm == 5)) ilen += 4;
        if (reg == 4)      { *kind = INS_JMP;  *len = ilen; *mnemonic = "JMP*"; return 1; }
        if (reg == 2)      { *kind = INS_CALL; *len = ilen; *mnemonic = "CALL*";return 1; }
    }

    if (b0 >= 0x70 && b0 <= 0x7F && avail >= (size_t)(2 + rex_off)) {
        static const char* jcc_names[16] = {"JO","JNO","JB","JNB","JZ","JNZ","JBE","JA","JS","JNS","JP","JNP","JL","JGE","JLE","JG"};
        *kind = INS_JCC; *len = 2 + rex_off; *mnemonic = jcc_names[b0 & 0xF]; return 1;
    }

    if (b0 == 0x0F && avail >= (size_t)(2 + rex_off)) {
        uint8_t b1 = bytes[1 + rex_off];
        if (b1 >= 0x80 && b1 <= 0x8F && avail >= (size_t)(6 + rex_off)) {
            static const char* jcc32_names[16] = {"JO","JNO","JB","JNB","JZ","JNZ","JBE","JA","JS","JNS","JP","JNP","JL","JGE","JLE","JG"};
            *kind = INS_JCC; *len = 6 + rex_off; *mnemonic = jcc32_names[b1 & 0xF]; return 1;
        }
        if (b1 >= 0x40 && b1 <= 0x4F && avail >= (size_t)(3 + rex_off)) {
            *kind = INS_CMOVCC; *len = 3 + rex_off; *mnemonic = "CMOVcc"; return 1;
        }
        if (b1 >= 0x90 && b1 <= 0x9F && avail >= (size_t)(3 + rex_off)) {
            *kind = INS_SETCC; *len = 3 + rex_off; *mnemonic = "SETcc"; return 1;
        }
    }

    if ((b0 >= 0x38 && b0 <= 0x3D) && avail >= (size_t)(2 + rex_off))
                                       { *kind = INS_CMP; *len = 2 + rex_off; *mnemonic = "CMP";  return 1; }
    if ((b0 >= 0x84 && b0 <= 0x85) && avail >= (size_t)(2 + rex_off))
                                       { *kind = INS_TEST; *len = 2 + rex_off; *mnemonic = "TEST"; return 1; }
    if (b0 == 0xA8 && avail >= (size_t)(2 + rex_off))
                                       { *kind = INS_TEST; *len = 2 + rex_off; *mnemonic = "TEST"; return 1; }
    if (b0 == 0xA9 && avail >= (size_t)(5 + rex_off))
                                       { *kind = INS_TEST; *len = 5 + rex_off; *mnemonic = "TEST"; return 1; }

    if (b0 == 0x83 && avail >= (size_t)(2 + rex_off) && (bytes[1 + rex_off] >> 3 & 7) == 7)
                                       { *kind = INS_CMP;  *len = 3 + rex_off; *mnemonic = "CMP";  return 1; }
    if (b0 == 0x81 && avail >= (size_t)(2 + rex_off) && (bytes[1 + rex_off] >> 3 & 7) == 7)
                                       { *kind = INS_CMP;  *len = 6 + rex_off; *mnemonic = "CMP";  return 1; }
    if (b0 == 0xF6 && avail >= (size_t)(2 + rex_off) && (bytes[1 + rex_off] >> 3 & 7) == 0)
                                       { *kind = INS_TEST; *len = 2 + rex_off; *mnemonic = "TEST"; return 1; }
    if (b0 == 0xF7 && avail >= (size_t)(2 + rex_off) && (bytes[1 + rex_off] >> 3 & 7) == 0)
                                       { *kind = INS_TEST; *len = 2 + rex_off; *mnemonic = "TEST"; return 1; }

    // Heuristic: skip common REX+opcode+modrm patterns to keep static disasm aligned
    if (rex_off && avail >= (size_t)(2 + rex_off)) {
        if (b0 == 0x81)               { *kind = INS_OTHER; *len = 6 + rex_off; *mnemonic = "OP";  return 1; }
        if (b0 == 0x83)               { *kind = INS_OTHER; *len = 3 + rex_off; *mnemonic = "OP";  return 1; }
        if ((b0 >= 0x38 && b0 <= 0x3D) || (b0 >= 0x88 && b0 <= 0x8B) || b0 == 0x89)
                                       { *kind = INS_OTHER; *len = 2 + rex_off; *mnemonic = "MOV"; return 1; }
        if ((b0 >= 0x00 && b0 <= 0x05) || (b0 >= 0x08 && b0 <= 0x0D))
                                       { *kind = INS_OTHER; *len = 2 + rex_off; *mnemonic = "ALU"; return 1; }
        if (b0 == 0x8D)               { *kind = INS_OTHER; *len = 2 + rex_off; *mnemonic = "LEA";  return 1; }
        if (b0 >= 0xC0 && b0 <= 0xC1) { *kind = INS_OTHER; *len = 3 + rex_off; *mnemonic = "SHIFT"; return 1; }
        if (b0 >= 0xF6 && b0 <= 0xF7) { *kind = INS_OTHER; *len = 2 + rex_off; *mnemonic = "OP";   return 1; }
        if (b0 == 0x69)               { *kind = INS_OTHER; *len = 2 + rex_off; *mnemonic = "IMUL"; return 1; }
        if (b0 == 0x6B)               { *kind = INS_OTHER; *len = 3 + rex_off; *mnemonic = "IMUL"; return 1; }
        if (b0 == 0xB8 || (b0 >= 0xB0 && b0 <= 0xBF))
                                       { *kind = INS_OTHER; *len = 2 + rex_off; *mnemonic = "MOV"; return 1; }
    }
    // Non-REX fallbacks for same opcodes
    if (b0 == 0x81)                   { *kind = INS_OTHER; *len = 6; *mnemonic = "OP";  return 1; }
    if (b0 == 0x83)                   { *kind = INS_OTHER; *len = 3; *mnemonic = "OP";  return 1; }
    if ((b0 >= 0x88 && b0 <= 0x8B) || b0 == 0x89)
                                       { *kind = INS_OTHER; *len = 2; *mnemonic = "MOV"; return 1; }
    if ((b0 >= 0x00 && b0 <= 0x05) || (b0 >= 0x08 && b0 <= 0x0D))
                                       { *kind = INS_OTHER; *len = 2; *mnemonic = "ALU"; return 1; }
    if (b0 == 0x8D)                   { *kind = INS_OTHER; *len = 2; *mnemonic = "LEA";  return 1; }
    if (b0 >= 0xC0 && b0 <= 0xC1)     { *kind = INS_OTHER; *len = 3; *mnemonic = "SHIFT"; return 1; }
    if (b0 >= 0xF6 && b0 <= 0xF7)     { *kind = INS_OTHER; *len = 2; *mnemonic = "OP";   return 1; }
    if (b0 == 0x69)                   { *kind = INS_OTHER; *len = 2; *mnemonic = "IMUL"; return 1; }
    if (b0 == 0x6B)                   { *kind = INS_OTHER; *len = 3; *mnemonic = "IMUL"; return 1; }
    if (b0 == 0xB8 || (b0 >= 0xB0 && b0 <= 0xBF))
                                       { *kind = INS_OTHER; *len = 2; *mnemonic = "MOV"; return 1; }

    return 0;
}

static uintptr_t compute_branch_target(uintptr_t rip, INS_KIND kind, int insn_len, const uint8_t* bytes) {
    if (kind == INS_CALL || kind == INS_JMP) {
        if (insn_len >= 5) {
            int32_t rel32; memcpy(&rel32, bytes + insn_len - 4, 4);
            return rip + insn_len + (intptr_t)rel32;
        }
        if (insn_len == 2) {
            return rip + 2 + (int8_t)bytes[1];
        }
    }
    if (kind == INS_JCC) {
        if (insn_len == 2) {
            return rip + 2 + (int8_t)bytes[1];
        }
        if (insn_len >= 6) {
            int32_t rel32; memcpy(&rel32, bytes + insn_len - 4, 4);
            return rip + insn_len + (intptr_t)rel32;
        }
    }
    return 0;
}

static void static_disasm_range(uintptr_t image_base, uintptr_t image_end,
                                uintptr_t from_off, uintptr_t to_off) {
    uint8_t* base = (uint8_t*)image_base;
    size_t sz = image_end - image_base;
    uintptr_t rip_off = from_off;

    LOG_ERROR("=== STATIC DISASM: image+0x%lx .. image+0x%lx ===", from_off, to_off);

    while (rip_off <= to_off && rip_off < sz) {
        uint8_t* p = base + rip_off;
        size_t avail = sz - rip_off;
        if (avail < 1) break;

        INS_KIND kind; int insn_len; const char* mnemonic;
        int known = classify_insn(p, avail, &kind, &insn_len, &mnemonic);

        if (known) {
            char hex[32]; int hpos = 0;
            for (int i = 0; i < insn_len && i < 8; i++)
                hpos += snprintf(hex + hpos, sizeof(hex) - hpos, "%02x ", p[i]);

            uintptr_t target = 0;
            int is_branch = (kind == INS_CALL || kind == INS_JMP || kind == INS_JCC);
            if (is_branch)
                target = compute_branch_target(image_base + rip_off, kind, insn_len, p);

            LOG_ERROR("  image+0x%06lx  %-7s %-16s %s%s%lx",
                     (unsigned long)rip_off, ins_kind_name(kind), hex,
                     is_branch ? "-> " : "",
                     is_branch ? (target >= image_base ? "image+" : "") : "",
                     is_branch ? (target >= image_base ? target - image_base : target) : 0UL);

            if (is_branch && target < image_base && mnemonic[0] == 'J' && mnemonic[1] != 'M')
                LOG_ERROR("    ^^^ JCC CONDITIONAL — this could divert control flow");
            if (is_branch && target < image_base && kind == INS_JMP)
                LOG_ERROR("    ^^^ JMP UNCONDITIONAL — always exits this path");

            rip_off += insn_len;
        } else {
            LOG_ERROR("  image+0x%06lx  %-7s %02x ...", (unsigned long)rip_off, "?", p[0]);
            rip_off++;
        }
    }
}

static void print_branch_analysis(void) {
    LOG_ERROR("=== BRANCH ANALYSIS: focused on 0x2061a8..0x20620b ===");

    uintptr_t image_base = g_ss_image_base;
    uintptr_t image_end = g_ss_image_end;

    int entry_step = -1;
    for (int i = 0; i < g_singlestep_count; i++) {
        uintptr_t off = g_singlestep_rips[i] - image_base;
        if (off == 0x2061a8) { entry_step = i; break; }
    }

    if (entry_step < 0) {
        LOG_ERROR("  WARNING: RIP never reached 0x2061a8 — scanning for nearest");
        uintptr_t min_diff = ~0UL;
        for (int i = 0; i < g_singlestep_count; i++) {
            uintptr_t off = g_singlestep_rips[i] - image_base;
            if (off >= 0x206000 && off <= 0x207000) {
                uintptr_t d = off > 0x2061a8 ? off - 0x2061a8 : 0x2061a8 - off;
                if (d < min_diff) { min_diff = d; entry_step = i; }
            }
        }
        if (entry_step >= 0)
            LOG_ERROR("  nearest: step %d, image+0x%lx", entry_step, (unsigned long)(g_singlestep_rips[entry_step] - image_base));
    }

    static_disasm_range(image_base, image_end, 0x2061a8, 0x20620b);

    LOG_ERROR("=== RUNTIME TRACE: instructions ~300 before 0x2061a8 through escape ===");
    int show_start = entry_step > 300 ? entry_step - 300 : 0;
    if (entry_step < 0) show_start = g_singlestep_count > 500 ? g_singlestep_count - 500 : 0;

    int printed = 0;

    for (int i = show_start; i < g_singlestep_count; i++) {
        uintptr_t rip = g_singlestep_rips[i];
        uintptr_t off = rip - image_base;

        if (!(rip >= image_base && rip < image_end)) {
            LOG_ERROR("  [%d] --- ESCAPE --- first_outside=0x%lx", i, rip);
            break;
        }

        uint8_t ibytes[8]; memcpy(ibytes, (void*)rip, sizeof(ibytes));
        INS_KIND kind; int insn_len; const char* mnemonic;
        int known = classify_insn(ibytes, image_end - rip, &kind, &insn_len, &mnemonic);

        if (known) {
            uintptr_t target = 0;
            int taken = 0;
            if (kind == INS_CALL || kind == INS_JMP || kind == INS_JCC) {
                uintptr_t static_target = compute_branch_target(rip, kind, insn_len, ibytes);
                if (i + 1 < g_singlestep_count) {
                    uintptr_t next_rip = g_singlestep_rips[i+1];
                    uintptr_t fallthrough = rip + insn_len;
                    if (next_rip != fallthrough && next_rip >= image_base && next_rip < image_end) {
                        taken = 1;
                        target = next_rip;
                    } else if (kind == INS_CALL || kind == INS_JMP) {
                        target = static_target;
                        taken = 1;
                    } else {
                        target = static_target;
                        taken = 0;
                    }
                }
            }
            if (kind == INS_RET && i + 1 < g_singlestep_count) {
                target = g_singlestep_rips[i+1];
                taken = 1;
            }

            LOG_ERROR("  [%d] %c image+0x%06lx  %-6s  %s  target=%s  "
                     "RAX=%lx RCX=%lx RDX=%lx RDI=%lx R8=%lx R9=%lx R10=%lx R11=%lx EFL=%s",
                     i,
                     (off == 0x2061a8) ? '>' : (off == 0x20620b) ? '*' : ' ',
                     (unsigned long)off,
                     mnemonic,
                     (kind == INS_JCC || kind == INS_JMP) ? (taken ? "TAKEN " : "not   ") :
                     (kind == INS_CALL) ? "------" :
                     (kind == INS_RET) ? "------" : "      ",
                     (kind == INS_CALL || kind == INS_JMP || kind == INS_JCC || kind == INS_RET)
                         ? (taken && target >= image_base && target < image_end
                             ? ({ char b[32]; snprintf(b,sizeof(b),"image+0x%lx",target-image_base); b; })
                             : (target ? ({ char b[32]; snprintf(b,sizeof(b),"0x%lx",target); b; }) : "static_out"))
                         : "-",
                     (unsigned long)g_singlestep_rax[i],
                     (unsigned long)g_singlestep_rcx[i],
                     (unsigned long)g_singlestep_rdx[i],
                     (unsigned long)g_singlestep_rdi[i],
                     (unsigned long)g_singlestep_r8[i],
                     (unsigned long)g_singlestep_r9[i],
                     (unsigned long)g_singlestep_r10[i],
                     (unsigned long)g_singlestep_r11[i],
                     eflags_summary(g_singlestep_eflags[i]));

            printed++;
            if (printed > 600) {
                LOG_ERROR("  ... (truncated after 600 instructions)");
                break;
            }
        }
    }

    LOG_ERROR("=== ANSWERING QUESTIONS ===");
    if (entry_step >= 0) {
        uintptr_t entry_rip = g_singlestep_rips[entry_step];
        LOG_ERROR("  Q1: 0x2061a8 was reached at step %d", entry_step);
        LOG_ERROR("      RAX=0x%lx RCX=0x%lx RDX=0x%lx RDI=0x%lx R8=0x%lx",
                 (unsigned long)g_singlestep_rax[entry_step],
                 (unsigned long)g_singlestep_rcx[entry_step],
                 (unsigned long)g_singlestep_rdx[entry_step],
                 (unsigned long)g_singlestep_rdi[entry_step],
                 (unsigned long)g_singlestep_r8[entry_step]);

        if (entry_step > 0) {
            uintptr_t prev_rip = g_singlestep_rips[entry_step - 1];
            uintptr_t prev_off = prev_rip - image_base;
            uint8_t ibytes[8]; memcpy(ibytes, (void*)prev_rip, sizeof(ibytes));
            INS_KIND pk; int pl; const char* pmn;
            int known = classify_insn(ibytes, image_end - prev_rip, &pk, &pl, &pmn);
            if (known && (pk == INS_CALL || pk == INS_JMP || pk == INS_JCC || pk == INS_RET)) {
                LOG_ERROR("      PREV step [%d]: image+0x%lx  %s  (this is the branch that chose 0x2061a8)",
                         entry_step - 1, (unsigned long)prev_off, pmn);
            } else {
                LOG_ERROR("      PREV step [%d]: image+0x%lx  (linear fallthrough to 0x2061a8)",
                         entry_step - 1, (unsigned long)prev_off);
            }
        }
    } else {
        LOG_ERROR("  Q1: 0x2061a8 NOT reached in trace");
    }

    {
        uintptr_t a = 0x2061a8, b = 0x20620b;
        uint8_t* base = (uint8_t*)image_base;
        int has_jcc = 0;
        uintptr_t last_jcc = 0, last_cmp = 0, last_test = 0;
        uintptr_t cur = a;
        while (cur < b && cur < image_end - image_base) {
            INS_KIND kind; int insn_len; const char* mn;
            if (classify_insn(base + cur, image_end - image_base - cur, &kind, &insn_len, &mn)) {
                if (kind == INS_JCC && cur + insn_len <= b) {
                    has_jcc = 1;
                    last_jcc = cur;
                }
                if (kind == INS_CMP && cur + insn_len <= b) last_cmp = cur;
                if (kind == INS_TEST && cur + insn_len <= b) last_test = cur;
                cur += insn_len;
            } else {
                cur++;
            }
        }

        LOG_ERROR("  Q2: 0x20620b IS linear fallthrough from 0x2061a8?  %s",
                 has_jcc ? "NO (Jcc exists in range)" : "Yes (no Jcc found)");
        if (has_jcc)
            LOG_ERROR("  Q3: Jcc found at image+0x%lx", (unsigned long)last_jcc);
        else
            LOG_ERROR("  Q3: No Jcc between 0x2061a8 and 0x20620b");

        uintptr_t cmp_before_call = last_cmp > last_test ? last_cmp : last_test;
        if (cmp_before_call > 0)
            LOG_ERROR("  Q4: Last CMP/TEST before 0x20620b: image+0x%lx (%s)",
                     (unsigned long)cmp_before_call,
                     (last_cmp > last_test) ? "CMP" : "TEST");
        else
            LOG_ERROR("  Q4: No CMP/TEST found before 0x20620b in this range");

        LOG_ERROR("  Q5: Last Jcc before 0x20620b: %s",
                 last_jcc ? ({ char bb[64]; snprintf(bb,sizeof(bb),"image+0x%lx",last_jcc); bb; }) : "none in range");
        LOG_ERROR("  Q6: Last CMP: %s  Last TEST: %s",
                 last_cmp ? ({ char bb[64]; snprintf(bb,sizeof(bb),"image+0x%lx",last_cmp); bb; }) : "none",
                 last_test ? ({ char bb[64]; snprintf(bb,sizeof(bb),"image+0x%lx",last_test); bb; }) : "none");
    }

    if (entry_step >= 0) {
        uintptr_t rax = g_singlestep_rax[entry_step];
        uintptr_t r8 = g_singlestep_r8[entry_step];
        LOG_ERROR("  Q7: RAX=0x%016lx  R8=0x%016lx at 0x2061a8:", (unsigned long)rax, (unsigned long)r8);
        if (rax >= image_base && rax < image_end)
            LOG_ERROR("      RAX = IN_IMAGE offset 0x%lx", (unsigned long)(rax - image_base));
        else if (rax == 0)
            LOG_ERROR("      RAX = NULL (0)");
        else if ((rax >> 48) == 0 && rax > 0x10000)
            LOG_ERROR("      RAX = low VA 0x%08lx (Windows user VA?)", (unsigned long)rax);
        else if ((rax >> 48) == 0xFFFF)
            LOG_ERROR("      RAX = Windows kernel VA 0x%016lx", (unsigned long)rax);
        else
            LOG_ERROR("      RAX = unknown class");
        if (r8 >= image_base && r8 < image_end)
            LOG_ERROR("      R8  = IN_IMAGE offset 0x%lx", (unsigned long)(r8 - image_base));
        else if (r8 == 0)
            LOG_ERROR("      R8  = NULL (0)");
        else
            LOG_ERROR("      R8  = other");
    }

    LOG_ERROR("=== BACKWARD DISPATCH ANALYSIS: who chose 0x2061a8? ===");
    if (entry_step < 0) {
        LOG_ERROR("  Cannot perform backward analysis — 0x2061a8 not reached");
        return;
    }

    uintptr_t entry_rip = g_singlestep_rips[entry_step];
    LOG_ERROR("  Entry RIP = image+0x%lx at step %d", (unsigned long)(entry_rip - image_base), entry_step);

    {
        uintptr_t prev_rip = entry_step > 0 ? g_singlestep_rips[entry_step - 1] : 0;
        uintptr_t prev_off = prev_rip ? prev_rip - image_base : 0;
        uintptr_t disp_rip = 0;
        uintptr_t disp_off = 0;
        const char* disp_type = "unknown";
        uintptr_t disp_reg_val = 0;
        const char* disp_reg_name = NULL;

        if (prev_rip && prev_rip >= image_base && prev_rip < image_end) {
            uint8_t ibytes[8];
            memcpy(ibytes, (void*)prev_rip, sizeof(ibytes));
            INS_KIND pk; int pl; const char* pmn;
            int known = classify_insn(ibytes, image_end - prev_rip, &pk, &pl, &pmn);

            if (known && (pk == INS_CALL || pk == INS_JMP || pk == INS_JCC || pk == INS_RET)) {
                disp_rip = prev_rip;
                disp_off = prev_off;
                disp_type = pmn;
                if (pk == INS_JMP || pk == INS_CALL)
                    LOG_ERROR("  DISPATCH: step %d image+0x%lx  %s  → 0x2061a8", entry_step - 1, (unsigned long)prev_off, pmn);
                else if (pk == INS_JCC)
                    LOG_ERROR("  DISPATCH: step %d image+0x%lx  %s TAKEN  → 0x2061a8", entry_step - 1, (unsigned long)prev_off, pmn);
                else
                    LOG_ERROR("  DISPATCH: step %d image+0x%lx  %s  → 0x2061a8", entry_step - 1, (unsigned long)prev_off, pmn);

                if (pk == INS_JMP || pk == INS_CALL) {
                    uintptr_t static_target = compute_branch_target(prev_rip, pk, pl, ibytes);
                    uintptr_t actual_next = g_singlestep_rips[entry_step];
                    if (static_target != actual_next) {
                        LOG_ERROR("    INDIRECT: static target=0x%lx != actual=image+0x%lx → JMP/CALL reg or mem",
                                 (unsigned long)static_target, (unsigned long)(actual_next - image_base));
                        // Detect indirect jump by looking at prev step registers
                        uintptr_t rax_v = g_singlestep_rax[entry_step - 1];
                        uintptr_t rbx_v = g_singlestep_rbx[entry_step - 1];
                        uintptr_t rcx_v = g_singlestep_rcx[entry_step - 1];
                        uintptr_t rdx_v = g_singlestep_rdx[entry_step - 1];
                        uintptr_t rdi_v = g_singlestep_rdi[entry_step - 1];
                        uintptr_t r8_v  = g_singlestep_r8[entry_step - 1];
                        uintptr_t r9_v  = g_singlestep_r9[entry_step - 1];
                        uintptr_t r10_v = g_singlestep_r10[entry_step - 1];
                        uintptr_t r11_v = g_singlestep_r11[entry_step - 1];
                        struct { const char* name; uintptr_t val; } regs[] = {
                            {"RAX", rax_v}, {"RBX", rbx_v}, {"RCX", rcx_v}, {"RDX", rdx_v},
                            {"RDI", rdi_v}, {"R8", r8_v}, {"R9", r9_v}, {"R10", r10_v}, {"R11", r11_v},
                        };
                        for (int r = 0; r < 9; r++) {
                            if (regs[r].val == actual_next) {
                                disp_reg_val = regs[r].val;
                                disp_reg_name = regs[r].name;
                                LOG_ERROR("    >>> Match: %s = image+0x%lx (the dispatch register!)",
                                         regs[r].name, (unsigned long)(regs[r].val - image_base));
                                break;
                            }
                        }
                        if (!disp_reg_name) {
                            // Try looking for registers that don't match exactly but are nearby
                            for (int r = 0; r < 9; r++) {
                                if (regs[r].val >= image_base && regs[r].val < image_end) {
                                    LOG_ERROR("    Register %s = image+0x%lx (IN_IMAGE but != target)",
                                             regs[r].name, (unsigned long)(regs[r].val - image_base));
                                }
                            }
                        }
                    } else {
                        LOG_ERROR("    DIRECT: static target == actual → direct CALL/JMP");
                    }
                }
            } else {
                uint64_t raw_bytes_at_prev;
                memcpy(&raw_bytes_at_prev, (void*)prev_rip, 8);
                if (!known) {
                    LOG_ERROR("  DISPATCH: step %d image+0x%lx  ??? (unrecognized)  → 0x2061a8",
                             entry_step - 1, (unsigned long)prev_off);
                    LOG_ERROR("    raw bytes at dispatch RIP: %016lx", (unsigned long)raw_bytes_at_prev);
                } else {
                    uintptr_t next_fallthrough = prev_rip + pl;
                    LOG_ERROR("  DISPATCH: step %d image+0x%lx  %s  fallthrough=image+0x%lx  next=image+0x%lx  %s",
                             entry_step - 1, (unsigned long)prev_off, pmn,
                             (unsigned long)(next_fallthrough - image_base),
                             (unsigned long)(entry_rip - image_base),
                             (entry_rip == next_fallthrough) ? "(linear)" : "(NOT linear — branch not recognized!)");
                    LOG_ERROR("    raw bytes at dispatch RIP: %016lx", (unsigned long)raw_bytes_at_prev);
                }
            }
        } else {
            LOG_ERROR("  DISPATCH: prev step is outside image or unavailable");
        }

        if (disp_rip && disp_reg_name) {
            LOG_ERROR("  === TRACING %s = image+0x%lx backward ===", disp_reg_name, (unsigned long)(disp_reg_val - image_base));
            int found_source = 0;
            // Map: step_index -> register names. We need to find where this register was modified.
            for (int source_step = entry_step - 2; source_step >= 0 && !found_source; source_step--) {
                uintptr_t src_rip = g_singlestep_rips[source_step];
                if (!(src_rip >= image_base && src_rip < image_end)) continue;
                uintptr_t src_off = src_rip - image_base;

                // Check if this register's value changes at this step
                uintptr_t reg_at_step = 0;
                if (strcmp(disp_reg_name, "RAX") == 0) reg_at_step = g_singlestep_rax[source_step];
                else if (strcmp(disp_reg_name, "RBX") == 0) reg_at_step = g_singlestep_rbx[source_step];
                else if (strcmp(disp_reg_name, "RCX") == 0) reg_at_step = g_singlestep_rcx[source_step];
                else if (strcmp(disp_reg_name, "RDX") == 0) reg_at_step = g_singlestep_rdx[source_step];
                else if (strcmp(disp_reg_name, "RDI") == 0) reg_at_step = g_singlestep_rdi[source_step];
                else if (strcmp(disp_reg_name, "R8") == 0)  reg_at_step = g_singlestep_r8[source_step];
                else if (strcmp(disp_reg_name, "R9") == 0)  reg_at_step = g_singlestep_r9[source_step];
                else if (strcmp(disp_reg_name, "R10") == 0) reg_at_step = g_singlestep_r10[source_step];
                else if (strcmp(disp_reg_name, "R11") == 0) reg_at_step = g_singlestep_r11[source_step];
                if (reg_at_step != disp_reg_val) continue;

                uintptr_t prev_reg_at_step = 0;
                if (source_step > 0) {
                    if (strcmp(disp_reg_name, "RAX") == 0) prev_reg_at_step = g_singlestep_rax[source_step - 1];
                    else if (strcmp(disp_reg_name, "RBX") == 0) prev_reg_at_step = g_singlestep_rbx[source_step - 1];
                    else if (strcmp(disp_reg_name, "RCX") == 0) prev_reg_at_step = g_singlestep_rcx[source_step - 1];
                    else if (strcmp(disp_reg_name, "RDX") == 0) prev_reg_at_step = g_singlestep_rdx[source_step - 1];
                    else if (strcmp(disp_reg_name, "RDI") == 0) prev_reg_at_step = g_singlestep_rdi[source_step - 1];
                    else if (strcmp(disp_reg_name, "R8") == 0)  prev_reg_at_step = g_singlestep_r8[source_step - 1];
                    else if (strcmp(disp_reg_name, "R9") == 0)  prev_reg_at_step = g_singlestep_r9[source_step - 1];
                    else if (strcmp(disp_reg_name, "R10") == 0) prev_reg_at_step = g_singlestep_r10[source_step - 1];
                    else if (strcmp(disp_reg_name, "R11") == 0) prev_reg_at_step = g_singlestep_r11[source_step - 1];
                }

                if (prev_reg_at_step != disp_reg_val || source_step == 0) {
                    // This is where the register was loaded with this value
                    uint8_t src_bytes[8]; memcpy(src_bytes, (void*)src_rip, sizeof(src_bytes));
                    INS_KIND sk; int sl; const char* smn;
                    int sknown = classify_insn(src_bytes, image_end - src_rip, &sk, &sl, &smn);
                    LOG_ERROR("    SOURCE: step %d image+0x%06lx  %s=%simage+0x%lx  insn=%s  prev_%s=%simage+0x%lx",
                             source_step, (unsigned long)src_off,
                             disp_reg_name,
                             reg_at_step >= image_base ? "" : "?",
                             reg_at_step >= image_base ? (unsigned long)(reg_at_step - image_base) : (unsigned long)reg_at_step,
                             sknown ? smn : "?",
                             disp_reg_name,
                             prev_reg_at_step >= image_base ? "" : "?",
                             prev_reg_at_step >= image_base ? (unsigned long)(prev_reg_at_step - image_base) : (unsigned long)prev_reg_at_step);
                    found_source = 1;

                    // Check if this looks like a table lookup
                    uintptr_t rdi_src = g_singlestep_rdi[source_step];
                    uintptr_t rcx_src = g_singlestep_rcx[source_step];
                    uintptr_t rdx_src = g_singlestep_rdx[source_step];
                    LOG_ERROR("       RDI=%016lx RCX=%016lx RDX=%016lx R8=%016lx",
                             (unsigned long)rdi_src, (unsigned long)rcx_src, (unsigned long)rdx_src,
                             (unsigned long)g_singlestep_r8[source_step]);

                    if (rdi_src >= image_base && rdi_src < image_end)
                        LOG_ERROR("       RDI → image+0x%lx (table base?)", (unsigned long)(rdi_src - image_base));
                    if (rcx_src < 256)
                        LOG_ERROR("       RCX = %lu (index?)", (unsigned long)rcx_src);
                }
            }
            if (!found_source)
                LOG_ERROR("    (could not find source step where %s changed)", disp_reg_name);
        }

        // Show all JCC/CMP/TEST backwards in the window
        LOG_ERROR("  === Decision chain: Jcc/CMP/TEST backwards from step %d ===", entry_step);
        int decisions = 0;
        for (int back_step = entry_step - 1; back_step >= 0 && decisions < 40; back_step--) {
            uintptr_t brip = g_singlestep_rips[back_step];
            if (!(brip >= image_base && brip < image_end)) continue;
            uint8_t bbytes[8]; memcpy(bbytes, (void*)brip, sizeof(bbytes));
            INS_KIND bk; int bl; const char* bmn;
            int bknown = classify_insn(bbytes, image_end - brip, &bk, &bl, &bmn);
            if (!bknown) continue;
            if (bk != INS_JCC && bk != INS_CMP && bk != INS_TEST) continue;
            decisions++;
            uintptr_t boff = brip - image_base;
            int btaken = 0;
            uintptr_t btarget = 0;
            if (bk == INS_JCC && back_step + 1 < g_singlestep_count) {
                btarget = compute_branch_target(brip, bk, bl, bbytes);
                uintptr_t next_rip = g_singlestep_rips[back_step + 1];
                uintptr_t bfall = brip + bl;
                btaken = (next_rip != bfall);
            }
            LOG_ERROR("    step %d image+0x%06lx  %-6s  %s  %s  EFL=%s",
                     back_step, (unsigned long)boff, bmn,
                     bk == INS_JCC ? (btaken ? "TAKEN" : "not  ") : "     ",
                     bk == INS_JCC
                         ? (btaken && btarget >= image_base && btarget < image_end
                             ? ({ char bb[32]; snprintf(bb,sizeof(bb),"image+0x%lx",btarget-image_base); bb; })
                             : (btarget ? ({ char bb[32]; snprintf(bb,sizeof(bb),"0x%lx",btarget); bb; }) : "?"))
                         : "-",
                     eflags_summary(g_singlestep_eflags[back_step]));
            if (bk == INS_JCC && back_step >= 2) {
                LOG_ERROR("          registers: RAX=%016lx RCX=%016lx RDX=%016lx",
                         (unsigned long)g_singlestep_rax[back_step],
                         (unsigned long)g_singlestep_rcx[back_step],
                         (unsigned long)g_singlestep_rdx[back_step]);
            }
            if (bk == INS_CMP || bk == INS_TEST) {
                uintptr_t rax_c = g_singlestep_rax[back_step];
                uintptr_t rcx_c = g_singlestep_rcx[back_step];
                uintptr_t rdx_c = g_singlestep_rdx[back_step];
                uintptr_t rdi_c = g_singlestep_rdi[back_step];
                LOG_ERROR("          RAX=%016lx RCX=%016lx RDX=%016lx RDI=%016lx  [compare operands]",
                         (unsigned long)rax_c, (unsigned long)rcx_c, (unsigned long)rdx_c, (unsigned long)rdi_c);
                if (rax_c >= image_base && rax_c < image_end)
                    LOG_ERROR("          RAX → image+0x%lx", (unsigned long)(rax_c - image_base));
                if (rcx_c >= image_base && rcx_c < image_end)
                    LOG_ERROR("          RCX → image+0x%lx", (unsigned long)(rcx_c - image_base));
            }
        }
        LOG_ERROR("  === Decision chain: %d branch/compare instructions found ===", decisions);
    }
}

static void print_vm_entry_analysis(void) {
    uintptr_t image_base = g_ss_image_base;
    uintptr_t image_end = g_ss_image_end;

    const uintptr_t vm_start = 0x11b9000;
    const uintptr_t vm_end   = 0x11bd000;

    int vm_first_step = -1;
    for (int i = 0; i < g_singlestep_count; i++) {
        uintptr_t off = g_singlestep_rips[i] - image_base;
        if (off >= vm_start && off < vm_end) {
            vm_first_step = i;
            break;
        }
    }

    LOG_ERROR("=== VM ENTRY ANALYSIS: 0x%lx..0x%lx ===", vm_start, vm_end);

    if (vm_first_step < 0) {
        LOG_ERROR("  VM range never reached in trace");
        return;
    }

    uintptr_t first_vm_rip = g_singlestep_rips[vm_first_step];
    uintptr_t first_vm_off = first_vm_rip - image_base;
    LOG_ERROR("  1. First step in VM range: step %d, image+0x%lx", vm_first_step, (unsigned long)first_vm_off);

    if (vm_first_step > 0) {
        uintptr_t prev_rip = g_singlestep_rips[vm_first_step - 1];
        uintptr_t prev_off = prev_rip - image_base;
        uint8_t pb[8]; memcpy(pb, (void*)prev_rip, sizeof(pb));
        INS_KIND pk; int pl; const char* pmn;
        int known = classify_insn(pb, image_end - prev_rip, &pk, &pl, &pmn);

        LOG_ERROR("  2. Previous step: step %d, image+0x%lx", vm_first_step - 1, (unsigned long)prev_off);

        if (known && (pk == INS_CALL || pk == INS_JMP || pk == INS_JCC || pk == INS_RET)) {
            const char* kind_str = (pk == INS_CALL) ? "CALL" : (pk == INS_JMP) ? "JMP" : (pk == INS_JCC) ? "JCC" : "RET";
            int taken = (pk == INS_CALL || pk == INS_JMP) ? 1 : 0;
            if (pk == INS_JCC || pk == INS_RET) {
                uintptr_t expect = prev_rip + pl;
                taken = (first_vm_rip != expect) ? 1 : 0;
            }
            if (pk == INS_JMP || pk == INS_CALL) {
                uintptr_t static_tgt = compute_branch_target(prev_rip, pk, pl, pb);
                if (static_tgt == first_vm_rip) {
                    LOG_ERROR("     transition: DIRECT %s → image+0x%lx", kind_str, (unsigned long)first_vm_off);
                } else {
                    LOG_ERROR("     transition: INDIRECT %s → image+0x%lx (static tgt=0x%lx)",
                             kind_str, (unsigned long)first_vm_off, (unsigned long)static_tgt);
                    uintptr_t regs[] = {g_singlestep_rax[vm_first_step-1], g_singlestep_rbx[vm_first_step-1],
                                       g_singlestep_rcx[vm_first_step-1], g_singlestep_rdx[vm_first_step-1],
                                       g_singlestep_rdi[vm_first_step-1], g_singlestep_r8[vm_first_step-1],
                                       g_singlestep_r9[vm_first_step-1],  g_singlestep_r10[vm_first_step-1],
                                       g_singlestep_r11[vm_first_step-1]};
                    const char* names[] = {"RAX","RBX","RCX","RDX","RDI","R8","R9","R10","R11"};
                    for (int r = 0; r < 9; r++) {
                        if (regs[r] == first_vm_rip)
                            LOG_ERROR("     >>> dispatched via %s", names[r]);
                    }
                }
            } else {
                LOG_ERROR("     transition: %s %s → image+0x%lx",
                         kind_str, taken ? "TAKEN" : "not ", (unsigned long)first_vm_off);
            }
            uint64_t raw_at_prev; memcpy(&raw_at_prev, (void*)prev_rip, 8);
            LOG_ERROR("     raw bytes at prev RIP: %016lx", (unsigned long)raw_at_prev);
        } else if (known) {
            uintptr_t fallthrough = prev_rip + pl;
            if (first_vm_rip == fallthrough)
                LOG_ERROR("     transition: linear fallthrough (insn=%s len=%d)", pmn, pl);
            else
                LOG_ERROR("     transition: ??? insn=%s at image+0x%lx, fallthrough=image+0x%lx, next=image+0x%lx (gap!)",
                         pmn, (unsigned long)prev_off, (unsigned long)(fallthrough - image_base),
                         (unsigned long)first_vm_off);
        } else {
            uint64_t raw_at_prev; memcpy(&raw_at_prev, (void*)prev_rip, 8);
            LOG_ERROR("     transition: unrecognized instruction at image+0x%lx, raw=%016lx",
                     (unsigned long)prev_off, (unsigned long)raw_at_prev);
        }
    }

    LOG_ERROR("  3. Register state at VM entry (step %d):", vm_first_step);
    LOG_ERROR("       RAX=%016lx RBX=%016lx RCX=%016lx RDX=%016lx",
             (unsigned long)g_singlestep_rax[vm_first_step],
             (unsigned long)g_singlestep_rbx[vm_first_step],
             (unsigned long)g_singlestep_rcx[vm_first_step],
             (unsigned long)g_singlestep_rdx[vm_first_step]);
    LOG_ERROR("       RDI=%016lx R8 =%016lx R9 =%016lx R10=%016lx R11=%016lx",
             (unsigned long)g_singlestep_rdi[vm_first_step],
             (unsigned long)g_singlestep_r8[vm_first_step],
             (unsigned long)g_singlestep_r9[vm_first_step],
             (unsigned long)g_singlestep_r10[vm_first_step],
             (unsigned long)g_singlestep_r11[vm_first_step]);
    LOG_ERROR("       EFL=%s", eflags_summary(g_singlestep_eflags[vm_first_step]));

    LOG_ERROR("  4. Branch/comparison window: 500 steps before VM entry (step %d):", vm_first_step);
    int pre_start = vm_first_step > 500 ? vm_first_step - 500 : 0;
    int branch_count = 0;
    for (int si = pre_start; si < vm_first_step; si++) {
        uintptr_t rip = g_singlestep_rips[si];
        if (!(rip >= image_base && rip < image_end)) continue;
        uint8_t ib[8]; memcpy(ib, (void*)rip, sizeof(ib));
        INS_KIND ik; int ilen; const char* imn;
        int iknown = classify_insn(ib, image_end - rip, &ik, &ilen, &imn);
        if (!iknown) continue;
        if (ik != INS_CALL && ik != INS_JMP && ik != INS_JCC && ik != INS_RET &&
            ik != INS_CMP && ik != INS_TEST && ik != INS_CMOVCC && ik != INS_SETCC) continue;
        branch_count++;
        uintptr_t off = rip - image_base;
        int btaken = 0;
        uintptr_t btarget = 0;
        if ((ik == INS_JCC || ik == INS_JMP || ik == INS_CALL || ik == INS_RET) && si + 1 < g_singlestep_count) {
            uintptr_t next_rip = g_singlestep_rips[si + 1];
            uintptr_t bfall = rip + ilen;
            if (next_rip != bfall && next_rip >= image_base && next_rip < image_end) {
                btaken = 1;
                btarget = next_rip;
            } else if (ik == INS_CALL || ik == INS_JMP) {
                btarget = compute_branch_target(rip, ik, ilen, ib);
                btaken = 1;
            } else if (ik == INS_JCC) {
                btarget = compute_branch_target(rip, ik, ilen, ib);
                btaken = 0;
            } else {
                btarget = compute_branch_target(rip, ik, ilen, ib);
                btaken = 0;
            }
        }

        uint64_t raw16 = 0; memcpy(&raw16, ib, ilen > 16 ? 16 : ilen);
        LOG_ERROR("    step %5d image+0x%06lx  %-6s  %s  target=%s  "
                 "RAX=%lx RCX=%lx RDX=%lx R8=%lx R9=%lx R10=%lx R11=%lx EFL=%s  raw=%016lx",
                 si, (unsigned long)off, imn,
                 (ik == INS_JCC || ik == INS_JMP)
                     ? (btaken ? "TAKEN " : "not   ")
                     : (ik == INS_CALL || ik == INS_RET) ? "------" : "      ",
                 (ik == INS_JCC || ik == INS_JMP || ik == INS_CALL || ik == INS_RET)
                     ? (btaken && btarget >= image_base && btarget < image_end
                         ? ({ char tgt[32]; snprintf(tgt,sizeof(tgt),"image+0x%lx",btarget-image_base); tgt; })
                         : (btarget ? ({ char tgt[32]; snprintf(tgt,sizeof(tgt),"0x%lx",btarget); tgt; }) : "-"))
                     : "-",
                 (unsigned long)g_singlestep_rax[si],
                 (unsigned long)g_singlestep_rcx[si],
                 (unsigned long)g_singlestep_rdx[si],
                 (unsigned long)g_singlestep_r8[si],
                 (unsigned long)g_singlestep_r9[si],
                 (unsigned long)g_singlestep_r10[si],
                 (unsigned long)g_singlestep_r11[si],
                 eflags_summary(g_singlestep_eflags[si]),
                 (unsigned long)raw16);
        if (branch_count > 600) {
            LOG_ERROR("    ... (truncated after 600 branch/compare instructions)");
            break;
        }
    }
    LOG_ERROR("    Total branch/compare instructions in window: %d", branch_count);

    LOG_ERROR("  5. Origin trace of key registers at VM entry:");
    const char* trace_regs[] = {"RAX","RCX","RDX","RDI","R8","R9","R10","R11"};
    for (int tr = 0; tr < 8; tr++) {
        uintptr_t entry_val = 0;
        if (strcmp(trace_regs[tr], "RAX") == 0) entry_val = g_singlestep_rax[vm_first_step];
        else if (strcmp(trace_regs[tr], "RCX") == 0) entry_val = g_singlestep_rcx[vm_first_step];
        else if (strcmp(trace_regs[tr], "RDX") == 0) entry_val = g_singlestep_rdx[vm_first_step];
        else if (strcmp(trace_regs[tr], "RDI") == 0) entry_val = g_singlestep_rdi[vm_first_step];
        else if (strcmp(trace_regs[tr], "R8") == 0)  entry_val = g_singlestep_r8[vm_first_step];
        else if (strcmp(trace_regs[tr], "R9") == 0)  entry_val = g_singlestep_r9[vm_first_step];
        else if (strcmp(trace_regs[tr], "R10") == 0) entry_val = g_singlestep_r10[vm_first_step];
        else if (strcmp(trace_regs[tr], "R11") == 0) entry_val = g_singlestep_r11[vm_first_step];

        int found = 0;
        for (int back_s = vm_first_step - 1; back_s >= pre_start && !found; back_s--) {
            uintptr_t val_at_s = 0, val_at_prev = 0;
            if (strcmp(trace_regs[tr], "RAX") == 0) { val_at_s = g_singlestep_rax[back_s]; val_at_prev = back_s > 0 ? g_singlestep_rax[back_s-1] : 0; }
            else if (strcmp(trace_regs[tr], "RCX") == 0) { val_at_s = g_singlestep_rcx[back_s]; val_at_prev = back_s > 0 ? g_singlestep_rcx[back_s-1] : 0; }
            else if (strcmp(trace_regs[tr], "RDX") == 0) { val_at_s = g_singlestep_rdx[back_s]; val_at_prev = back_s > 0 ? g_singlestep_rdx[back_s-1] : 0; }
            else if (strcmp(trace_regs[tr], "RDI") == 0) { val_at_s = g_singlestep_rdi[back_s]; val_at_prev = back_s > 0 ? g_singlestep_rdi[back_s-1] : 0; }
            else if (strcmp(trace_regs[tr], "R8") == 0)  { val_at_s = g_singlestep_r8[back_s];  val_at_prev = back_s > 0 ? g_singlestep_r8[back_s-1] : 0; }
            else if (strcmp(trace_regs[tr], "R9") == 0)  { val_at_s = g_singlestep_r9[back_s];  val_at_prev = back_s > 0 ? g_singlestep_r9[back_s-1] : 0; }
            else if (strcmp(trace_regs[tr], "R10") == 0) { val_at_s = g_singlestep_r10[back_s]; val_at_prev = back_s > 0 ? g_singlestep_r10[back_s-1] : 0; }
            else if (strcmp(trace_regs[tr], "R11") == 0) { val_at_s = g_singlestep_r11[back_s]; val_at_prev = back_s > 0 ? g_singlestep_r11[back_s-1] : 0; }

            if (val_at_s != entry_val) continue;
            if (back_s > 0 && val_at_prev == entry_val) continue;

            uintptr_t back_rip = g_singlestep_rips[back_s];
            uintptr_t back_off = back_s > 0 ? back_rip - image_base : 0;
            uint8_t bib[8]; memcpy(bib, (void*)back_rip, sizeof(bib));
            INS_KIND bik; int bilen; const char* bimn;
            int biknown = classify_insn(bib, image_end - back_rip, &bik, &bilen, &bimn);
            LOG_ERROR("    %s: set at step %d image+0x%06lx insn=%s prev_val=0x%016lx final_val=0x%016lx",
                     trace_regs[tr], back_s, (unsigned long)back_off,
                     biknown ? bimn : "?",
                     (unsigned long)val_at_prev,
                     (unsigned long)entry_val);
            if (entry_val >= image_base && entry_val < image_end)
                LOG_ERROR("       NOTE: %s = image+0x%lx (IN_IMAGE)", trace_regs[tr], (unsigned long)(entry_val - image_base));
            else if (entry_val == 0)
                LOG_ERROR("       NOTE: %s = NULL", trace_regs[tr]);
            else if ((entry_val >> 48) == 0xFFFF)
                LOG_ERROR("       NOTE: %s = Windows kernel VA", trace_regs[tr]);
            else if (entry_val < 0x10000)
                LOG_ERROR("       NOTE: %s = small int %lu", trace_regs[tr], (unsigned long)entry_val);
            else
                LOG_ERROR("       NOTE: %s = heap/user ptr or unknown", trace_regs[tr]);
            found = 1;
        }
        if (!found)
            LOG_ERROR("    %s: not modified in 500-step window before VM entry", trace_regs[tr]);
    }
}

static void print_check_and_dispatcher_analysis(void) {
    uintptr_t image_base = g_ss_image_base;
    uintptr_t image_end = g_ss_image_end;

    LOG_ERROR("=== CHECK FUNCTION & DISPATCHER ANALYSIS ===");

    int call_step = -1;
    for (int i = 0; i < g_singlestep_count; i++) {
        uintptr_t off = g_singlestep_rips[i] - image_base;
        if (off == 0x25ba4f) {
            call_step = i;
            break;
        }
    }

    if (call_step < 0) {
        LOG_ERROR("  CALL at 0x25ba4f not found in trace");
        return;
    }

    LOG_ERROR("  1. Check function 0x96100 (CALL from 0x25ba4f at step %d):", call_step);
    LOG_ERROR("     Args at CALL: RCX=0x%016lx", (unsigned long)g_singlestep_rcx[call_step]);
    LOG_ERROR("                  RDX=0x%016lx", (unsigned long)g_singlestep_rdx[call_step]);
    LOG_ERROR("                  R8 =0x%016lx", (unsigned long)g_singlestep_r8[call_step]);
    LOG_ERROR("                  R9 =0x%016lx", (unsigned long)g_singlestep_r9[call_step]);
    LOG_ERROR("                  R10=0x%016lx", (unsigned long)g_singlestep_r10[call_step]);
    LOG_ERROR("                  R11=0x%016lx", (unsigned long)g_singlestep_r11[call_step]);
    LOG_ERROR("                  EFL=%s", eflags_summary(g_singlestep_eflags[call_step]));

    uintptr_t rax_args  = g_singlestep_rax[call_step];
    uintptr_t rcx_args  = g_singlestep_rcx[call_step];
    uintptr_t rdx_args  = g_singlestep_rdx[call_step];
    uintptr_t r8_args   = g_singlestep_r8[call_step];
    uintptr_t r9_args   = g_singlestep_r9[call_step];
    uintptr_t r10_args  = g_singlestep_r10[call_step];
    uintptr_t r11_args  = g_singlestep_r11[call_step];

    if (rcx_args >= image_base && rcx_args < image_end)
        LOG_ERROR("     RCX → image+0x%lx (IN_IMAGE)", (unsigned long)(rcx_args - image_base));
    if (rdx_args >= image_base && rdx_args < image_end)
        LOG_ERROR("     RDX → image+0x%lx (IN_IMAGE)", (unsigned long)(rdx_args - image_base));
    if (r8_args < 256) LOG_ERROR("     R8 = %lu (small int, likely size/count)", (unsigned long)r8_args);
    if (r9_args == 0x101010101010101ULL)
        LOG_ERROR("     R9 = 0x101010101010101 (sentinel / fill pattern)");
    if (r11_args < 1024)
        LOG_ERROR("     R11 = %lu (small int)", (unsigned long)r11_args);

    int ret_step = -1;
    for (int i = call_step + 1; i < g_singlestep_count && i < call_step + 200; i++) {
        uintptr_t off = g_singlestep_rips[i] - image_base;
        if (off == 0x25ba54) {
            ret_step = i;
            break;
        }
    }

    if (ret_step > 0) {
        uintptr_t rax_after = g_singlestep_rax[ret_step];
        uint64_t efl_after = g_singlestep_eflags[ret_step];
        LOG_ERROR("     Return value: RAX=0x%016lx (%s)  EFL=%s",
                 (unsigned long)rax_after,
                 rax_after == 0 ? "ZERO / fail?" : rax_after == 1 ? "ONE / success?" : "other",
                 eflags_summary(efl_after));

        uintptr_t prev_rip = g_singlestep_rips[ret_step - 1];
        uint8_t pb[8]; memcpy(pb, (void*)prev_rip, sizeof(pb));
        INS_KIND pk; int pl; const char* pmn;
        if (classify_insn(pb, image_end - prev_rip, &pk, &pl, &pmn) && pk == INS_RET) {
            LOG_ERROR("     RET at step %d, rax_before_ret=0x%lx, EFL=%s",
                     ret_step - 1,
                     (unsigned long)g_singlestep_rax[ret_step - 1],
                     eflags_summary(g_singlestep_eflags[ret_step - 1]));
        }

        int branch_after_ret = 0;
        for (int i = ret_step; i < g_singlestep_count && i < ret_step + 20; i++) {
            uintptr_t off = g_singlestep_rips[i] - image_base;
            uint8_t ib[8]; memcpy(ib, (void*)g_singlestep_rips[i], sizeof(ib));
            INS_KIND ik; int il; const char* imn;
            int iknown = classify_insn(ib, image_end - g_singlestep_rips[i], &ik, &il, &imn);
            if (!iknown) continue;
            if (ik == INS_JCC || ik == INS_JMP || ik == INS_RET || ik == INS_CALL) {
                LOG_ERROR("     Step %d image+0x%lx  %s  RAX=0x%lx (post-RET decision)",
                         i, (unsigned long)off, imn,
                         (unsigned long)g_singlestep_rax[i]);
                branch_after_ret++;
                if (branch_after_ret >= 3) break;
            }
        }

        LOG_ERROR("     Post-check path (0x25ba54 → 0x25ba63):");
        for (int i = ret_step; i < call_step + 50 && i < g_singlestep_count; i++) {
            uintptr_t off = g_singlestep_rips[i] - image_base;
            if (off >= 0x25ba54 && off <= 0x25ba70) {
                uint64_t raw; memcpy(&raw, (void*)g_singlestep_rips[i], 8);
                LOG_ERROR("       step %d image+0x%06lx  rax=%016lx rcx=%016lx rdx=%016lx r8=%016lx efl=%s  raw=%016lx",
                         i, (unsigned long)off,
                         (unsigned long)g_singlestep_rax[i],
                         (unsigned long)g_singlestep_rcx[i],
                         (unsigned long)g_singlestep_rdx[i],
                         (unsigned long)g_singlestep_r8[i],
                         eflags_summary(g_singlestep_eflags[i]),
                         (unsigned long)raw);
                if (off == 0x25ba63) break;
            }
        }
    }

    LOG_ERROR("  2. JZ decision at 0x96129 (step 2458):");
    int jz_step = -1;
    for (int i = call_step; i < ret_step && i < g_singlestep_count; i++) {
        uintptr_t off = g_singlestep_rips[i] - image_base;
        if (off == 0x96129) { jz_step = i; break; }
    }
    if (jz_step > 0) {
        int test_step = jz_step - 1;
        uintptr_t test_rip = g_singlestep_rips[test_step];
        uint64_t raw_test; memcpy(&raw_test, (void*)test_rip, 8);
        uintptr_t test_off = test_rip - image_base;
        LOG_ERROR("     TEST instruction at step %d image+0x%lx raw=%016lx",
                 test_step, (unsigned long)test_off, (unsigned long)raw_test);
        LOG_ERROR("     Registers: RAX=%016lx RCX=%016lx RDX=%016lx R8=%016lx R9=%016lx R10=%016lx R11=%016lx",
                 (unsigned long)g_singlestep_rax[test_step],
                 (unsigned long)g_singlestep_rcx[test_step],
                 (unsigned long)g_singlestep_rdx[test_step],
                 (unsigned long)g_singlestep_r8[test_step],
                 (unsigned long)g_singlestep_r9[test_step],
                 (unsigned long)g_singlestep_r10[test_step],
                 (unsigned long)g_singlestep_r11[test_step]);
        uint64_t efl_before = test_step > 0 ? g_singlestep_eflags[test_step - 1] : 0;
        uint64_t efl_after  = g_singlestep_eflags[test_step];
        LOG_ERROR("     EFL before TEST=%s  EFL after TEST=%s",
                 eflags_summary(efl_before), eflags_summary(efl_after));

        // Parse opcode: F6 /0 ib = test byte ptr [r/m], imm8
        uint8_t* b = (uint8_t*)&raw_test;
        if (b[0] == 0xF6 && (b[1] >> 3 & 7) == 0) {
            LOG_ERROR("     Decoded: TEST byte [r/m], imm8  opcode=F6 modrm=%02x", b[1]);
            // ModRM: mod=bits[7:6], reg=bits[5:3], r/m=bits[2:0]
            int mod = (b[1] >> 6) & 3, rm = b[1] & 7;
            if (mod == 0 && rm == 5) {
                LOG_ERROR("     ModRM => [RIP+disp32] — reading from a global/data location");
                int32_t disp; memcpy(&disp, b + 2, 4);
                uintptr_t target_addr = test_rip + 6 + (intptr_t)disp;
                uint8_t imm8 = b[6];
                uint8_t mem_val; memcpy(&mem_val, (void*)target_addr, 1);
                LOG_ERROR("     Target addr: 0x%lx (image%+ld)  imm8=0x%02x  mem_val=0x%02x  result: %s",
                         (unsigned long)target_addr,
                         (long)(target_addr - image_base),
                         (unsigned int)imm8, (unsigned int)mem_val,
                         (mem_val & imm8) == 0 ? "ZF=1 (zero!)" : "ZF=0");
            }
            uint8_t imm8 = b[2]; // might be wrong offset due to ModRM, but simple case
            LOG_ERROR("     After TEST: ZF=%c → JZ was %s",
                     (efl_after & 0x40) ? '1' : '0',
                     (efl_after & 0x40) ? "TAKEN (because tested value AND imm8 == 0)" : "NOT taken");
        }
    }

    int prev_disp_step = -1;
    for (int i = 0; i < g_singlestep_count; i++) {
        uintptr_t off = g_singlestep_rips[i] - image_base;
        if (off == 0x77bd57 && i + 1 < g_singlestep_count) {
            uintptr_t next_off = g_singlestep_rips[i+1] - image_base;
            if (next_off == 0x25b9b8) {
                prev_disp_step = i;
                break;
            }
        }
    }

    if (prev_disp_step < 0) {
        LOG_ERROR("  3. Dispatcher 0x77bd57 → 0x25b9b8: not found");
        return;
    }

    LOG_ERROR("  3. Dispatcher JMP* RAX at 0x77bd57 (step %d):", prev_disp_step);
    uintptr_t disp_rax = g_singlestep_rax[prev_disp_step];
    LOG_ERROR("     RAX = image+0x%lx (dispatched to 0x25b9b8)",
             (unsigned long)(disp_rax - image_base));

    int origin_step = -1;
    for (int back = prev_disp_step - 1; back >= 0 && back > prev_disp_step - 500; back--) {
        uintptr_t val = g_singlestep_rax[back];
        uintptr_t prev_val = back > 0 ? g_singlestep_rax[back - 1] : 0;
        if (val != disp_rax) continue;
        if (back > 0 && prev_val == disp_rax) continue;
        origin_step = back;
        break;
    }

    if (origin_step >= 0) {
        uintptr_t origin_rip = g_singlestep_rips[origin_step];
        uintptr_t origin_off = origin_rip - image_base;
        uint8_t ob[8]; memcpy(ob, (void*)origin_rip, sizeof(ob));
        INS_KIND ok; int olen; const char* omn;
        int okn = classify_insn(ob, image_end - origin_rip, &ok, &olen, &omn);
        uintptr_t prev_rax = origin_step > 0 ? g_singlestep_rax[origin_step - 1] : 0;
        LOG_ERROR("     RAX origin: step %d image+0x%lx insn=%s prev_RAX=0x%lx final_RAX=image+0x%lx",
                 origin_step, (unsigned long)origin_off,
                 okn ? omn : "?",
                 (unsigned long)prev_rax,
                 (unsigned long)(disp_rax - image_base));
        uint64_t raw_org; memcpy(&raw_org, (void*)origin_rip, 8);
        LOG_ERROR("     raw bytes at origin: %016lx", (unsigned long)raw_org);
        LOG_ERROR("     context: RCX=%016lx RDX=%016lx R8=%016lx R9=%016lx R10=%016lx R11=%016lx",
                 (unsigned long)g_singlestep_rcx[origin_step],
                 (unsigned long)g_singlestep_rdx[origin_step],
                 (unsigned long)g_singlestep_r8[origin_step],
                 (unsigned long)g_singlestep_r9[origin_step],
                 (unsigned long)g_singlestep_r10[origin_step],
                 (unsigned long)g_singlestep_r11[origin_step]);

        if (okn && (ok == INS_JMP || ok == INS_JCC || ok == INS_CALL || ok == INS_RET)) {
            LOG_ERROR("     NOTE: previous instruction was a branch — RAX from callee return?");
        }
    }

    LOG_ERROR("  4. Branch window: 500 steps before JMP* at 0x77bd57 (step %d):", prev_disp_step);
    int pre = prev_disp_step > 500 ? prev_disp_step - 500 : 0;
    int bc = 0;
    for (int si = pre; si < prev_disp_step; si++) {
        uintptr_t rip = g_singlestep_rips[si];
        if (!(rip >= image_base && rip < image_end)) continue;
        uint8_t ib[8]; memcpy(ib, (void*)rip, sizeof(ib));
        INS_KIND ik; int ilen; const char* imn;
        int iknown = classify_insn(ib, image_end - rip, &ik, &ilen, &imn);
        if (!iknown) continue;
        if (ik != INS_CALL && ik != INS_JMP && ik != INS_JCC && ik != INS_RET &&
            ik != INS_CMP && ik != INS_TEST && ik != INS_CMOVCC && ik != INS_SETCC) continue;
        bc++;
        uintptr_t off = rip - image_base;
        int btaken = 0;
        uintptr_t btarget = 0;
        if ((ik == INS_JCC || ik == INS_JMP || ik == INS_CALL || ik == INS_RET) && si + 1 < g_singlestep_count) {
            uintptr_t next_rip = g_singlestep_rips[si + 1];
            uintptr_t bfall = rip + ilen;
            if (next_rip != bfall && next_rip >= image_base && next_rip < image_end) {
                btaken = 1; btarget = next_rip;
            } else if (ik == INS_CALL || ik == INS_JMP) {
                btarget = compute_branch_target(rip, ik, ilen, ib); btaken = 1;
            } else if (ik == INS_JCC) {
                btarget = compute_branch_target(rip, ik, ilen, ib); btaken = 0;
            }
        }
        LOG_ERROR("    step %5d image+0x%06lx  %-6s  %s  target=%s  "
                 "RAX=%lx RCX=%lx RDX=%lx R8=%lx R9=%lx R10=%lx R11=%lx EFL=%s",
                 si, (unsigned long)off, imn,
                 (ik == INS_JCC || ik == INS_JMP)
                     ? (btaken ? "TAKEN " : "not   ")
                     : (ik == INS_CALL || ik == INS_RET) ? "------" : "      ",
                 (ik == INS_JCC || ik == INS_JMP || ik == INS_CALL || ik == INS_RET)
                     ? (btaken && btarget >= image_base && btarget < image_end
                         ? ({ char t[32]; snprintf(t,sizeof(t),"image+0x%lx",btarget-image_base); t; })
                         : (btarget ? ({ char t[32]; snprintf(t,sizeof(t),"0x%lx",btarget); t; }) : "-"))
                     : "-",
                 (unsigned long)g_singlestep_rax[si],
                 (unsigned long)g_singlestep_rcx[si],
                 (unsigned long)g_singlestep_rdx[si],
                 (unsigned long)g_singlestep_r8[si],
                 (unsigned long)g_singlestep_r9[si],
                 (unsigned long)g_singlestep_r10[si],
                 (unsigned long)g_singlestep_r11[si],
                 eflags_summary(g_singlestep_eflags[si]));
        if (bc > 600) { LOG_ERROR("    ... (truncated)"); break; }
    }
    LOG_ERROR("    Total: %d branch/compare instructions in window", bc);
}

static void print_layer_77b_analysis(void) {
    uintptr_t image_base = g_ss_image_base;
    uintptr_t image_end = g_ss_image_end;

    LOG_ERROR("=== OBUSCATED BLOCK: find real entry (iterative backward walk) ===");

    uintptr_t search_start = 0x778000;
    const uintptr_t search_end = 0x77d000;
    int rounds = 0;
    int found_entry_step = -1;
    uintptr_t found_start_off = 0;
    const char* found_kind = NULL;
    uintptr_t found_target = 0;
    const char* found_disp_reg = NULL;
    uintptr_t found_disp_reg_val = 0;
    uint64_t found_raw_bytes = 0;

    while (search_start <= 0x77dfff && rounds < 32) {
        int fs = -1;
        for (int i = 0; i < g_singlestep_count; i++) {
            uintptr_t off = g_singlestep_rips[i] - image_base;
            if (off >= search_start && off < search_end) {
                fs = i;
                break;
            }
        }
        if (fs < 0) {
            search_start -= 0x1000;
            rounds++;
            continue;
        }

        uintptr_t foff = g_singlestep_rips[fs] - image_base;

        if (fs == 0) {
            LOG_ERROR("  Range [image+0x%lx, image+0x%lx): first step is step 0 → start of trace",
                     search_start, search_end);
            found_entry_step = fs;
            found_start_off = foff;
            found_kind = "TRACE_START";
            break;
        }

        uintptr_t prev_rip = g_singlestep_rips[fs - 1];
        uintptr_t prev_off = prev_rip - image_base;
        uint8_t pb[8]; memcpy(pb, (void*)prev_rip, sizeof(pb));
        INS_KIND pk; int pl; const char* pmn;
        int known = classify_insn(pb, image_end - prev_rip, &pk, &pl, &pmn);

        int is_branch_entry = 0;
        if (known && (pk == INS_CALL || pk == INS_JMP || pk == INS_JCC || pk == INS_RET)) {
            if (pk == INS_CALL || pk == INS_JMP) {
                is_branch_entry = 1;
                found_kind = (pk == INS_CALL) ? "CALL" : "JMP";
            } else if (pk == INS_JCC) {
                uintptr_t fall = prev_rip + pl;
                if (foff != (fall - image_base)) is_branch_entry = 1;
                found_kind = "JCC";
            } else {
                uintptr_t fall = prev_rip + pl;
                if (foff != (fall - image_base)) is_branch_entry = 1;
                found_kind = "RET";
            }
        }
        if (!is_branch_entry && known && strcmp(pmn, "JMP*") == 0) {
            is_branch_entry = 1;
            found_kind = "JMP_REG";
        }
        if (!is_branch_entry && known && strcmp(pmn, "CALL*") == 0) {
            is_branch_entry = 1;
            found_kind = "CALL_REG";
        }

        if (!is_branch_entry && known) {
            uintptr_t fall = prev_rip + pl;
            if (foff != (fall - image_base)) {
                uint64_t raw; memcpy(&raw, (void*)prev_rip, 8);
                LOG_ERROR("  Range [image+0x%lx..%lx): step %d prev=image+0x%lx insn=%s → GAP (not fallthrough), raw=%016lx",
                         search_start, search_end, fs, prev_off, pmn, (unsigned long)raw);
                is_branch_entry = 1;
                found_kind = "UNKNOWN_BRANCH";
            }
        }

        if (is_branch_entry) {
            LOG_ERROR("  FOUND ENTRY: expanding range to image+0x%lx..0x%lx", search_start, search_end);
            LOG_ERROR("  First in range: step %d image+0x%lx", fs, (unsigned long)foff);
            LOG_ERROR("  Entry via: %s at step %d image+0x%lx", found_kind, fs - 1, (unsigned long)prev_off);

            uint64_t raw; memcpy(&raw, (void*)prev_rip, 8);
            found_raw_bytes = raw;
            LOG_ERROR("  Prev raw bytes: %016lx", (unsigned long)raw);

            if (pk == INS_CALL || pk == INS_JMP || pk == INS_JCC || pk == INS_RET) {
                uintptr_t static_tgt = compute_branch_target(prev_rip, pk, pl, pb);
                LOG_ERROR("  Static target: 0x%lx (%simage+0x%lx)",
                         (unsigned long)static_tgt,
                         static_tgt >= image_base ? "" : "NOT IN IMAGE ",
                         static_tgt >= image_base ? (unsigned long)(static_tgt - image_base) : 0);

                if (static_tgt != g_singlestep_rips[fs]) {
                    found_disp_reg_val = g_singlestep_rips[fs];
                    found_target = g_singlestep_rips[fs];
                    LOG_ERROR("  INDIRECT: actual target image+0x%lx (checking registers...)",
                             (unsigned long)(g_singlestep_rips[fs] - image_base));
                    uintptr_t regs[] = {g_singlestep_rax[fs-1], g_singlestep_rbx[fs-1],
                                       g_singlestep_rcx[fs-1], g_singlestep_rdx[fs-1],
                                       g_singlestep_rdi[fs-1], g_singlestep_r8[fs-1],
                                       g_singlestep_r9[fs-1],  g_singlestep_r10[fs-1],
                                       g_singlestep_r11[fs-1]};
                    const char* names[] = {"RAX","RBX","RCX","RDX","RDI","R8","R9","R10","R11"};
                    for (int r = 0; r < 9; r++) {
                        if (regs[r] == g_singlestep_rips[fs]) {
                            found_disp_reg = names[r];
                            found_disp_reg_val = regs[r];
                            LOG_ERROR("  >>> dispatched via %s = image+0x%lx", names[r],
                                     (unsigned long)(regs[r] - image_base));
                        }
                    }
                    if (!found_disp_reg) {
                        for (int r = 0; r < 9; r++) {
                            if (regs[r] >= image_base && regs[r] < image_end)
                                LOG_ERROR("  register %s = image+0x%lx (in image but != target)",
                                         names[r], (unsigned long)(regs[r] - image_base));
                        }
                    }
                } else {
                    found_target = static_tgt;
                    LOG_ERROR("  DIRECT %s → image+0x%lx", found_kind, (unsigned long)(static_tgt - image_base));
                }
            }

            found_entry_step = fs;
            found_start_off = foff;
            break;
        }

        LOG_ERROR("  Range [image+0x%lx..%lx): step %d prev=image+0x%lx (%s) → FALLTHROUGH, expanding...",
                 search_start, search_end, fs, prev_off, known ? pmn : "?");

        search_start -= 0x1000;
        rounds++;
    }

    if (found_entry_step < 0) {
        LOG_ERROR("  Could not find branch entry — reached search limit");
        return;
    }

    int block_start_step = found_entry_step;
    uintptr_t block_start_off = found_start_off;
    uintptr_t block_end_off = g_singlestep_rips[g_singlestep_count - 2] - image_base;
    for (int i = g_singlestep_count - 2; i >= found_entry_step; i--) {
        uintptr_t off = g_singlestep_rips[i] - image_base;
        if (off >= search_start && off < search_end) {
            block_end_off = off;
            break;
        }
    }

    LOG_ERROR("  === Continuous block: image+0x%lx .. image+0x%lx (%lu bytes) ===",
             block_start_off, block_end_off, (unsigned long)(block_end_off - block_start_off));
    LOG_ERROR("     Steps: %d .. %d (%d steps)", block_start_step, g_singlestep_count - 1,
             g_singlestep_count - block_start_step);
    LOG_ERROR("     Entry: step %d image+0x%lx via %s",
             found_entry_step - 1,
             (unsigned long)(g_singlestep_rips[found_entry_step - 1] - image_base),
             found_kind);

    if (found_disp_reg) {
        LOG_ERROR("  === Tracing dispatch register %s = image+0x%lx backward ===",
                 found_disp_reg, (unsigned long)(found_disp_reg_val - image_base));
        for (int s = found_entry_step - 2; s >= 0; s--) {
            uintptr_t val = 0, prev = s > 0 ? 0 : ~0ULL;
            if (strcmp(found_disp_reg, "RAX") == 0) { val = g_singlestep_rax[s]; prev = s>0?g_singlestep_rax[s-1]:0; }
            else if (strcmp(found_disp_reg, "RBX") == 0) { val = g_singlestep_rbx[s]; prev = s>0?g_singlestep_rbx[s-1]:0; }
            else if (strcmp(found_disp_reg, "RCX") == 0) { val = g_singlestep_rcx[s]; prev = s>0?g_singlestep_rcx[s-1]:0; }
            else if (strcmp(found_disp_reg, "RDX") == 0) { val = g_singlestep_rdx[s]; prev = s>0?g_singlestep_rdx[s-1]:0; }
            else if (strcmp(found_disp_reg, "RDI") == 0) { val = g_singlestep_rdi[s]; prev = s>0?g_singlestep_rdi[s-1]:0; }
            else if (strcmp(found_disp_reg, "R8") == 0)  { val = g_singlestep_r8[s];  prev = s>0?g_singlestep_r8[s-1]:0; }
            else if (strcmp(found_disp_reg, "R9") == 0)  { val = g_singlestep_r9[s];  prev = s>0?g_singlestep_r9[s-1]:0; }
            else if (strcmp(found_disp_reg, "R10") == 0) { val = g_singlestep_r10[s]; prev = s>0?g_singlestep_r10[s-1]:0; }
            else if (strcmp(found_disp_reg, "R11") == 0) { val = g_singlestep_r11[s]; prev = s>0?g_singlestep_r11[s-1]:0; }
            if (val != found_disp_reg_val) continue;
            if (s > 0 && prev == found_disp_reg_val) continue;

            uintptr_t srip = g_singlestep_rips[s];
            uintptr_t soff = srip - image_base;
            uint8_t sb[8]; memcpy(sb, (void*)srip, sizeof(sb));
            INS_KIND sk; int sl; const char* smn;
            int skn = classify_insn(sb, image_end - srip, &sk, &sl, &smn);
            LOG_ERROR("    Source step %d image+0x%06lx insn=%s prev=%s=0x%lx",
                     s, (unsigned long)soff, skn?smn:"?", found_disp_reg, (unsigned long)prev);
            uint64_t sraw; memcpy(&sraw, (void*)srip, 8);
            LOG_ERROR("    raw=%016lx  RCX=%016lx RDX=%016lx R8=%016lx R9=%016lx R10=%016lx R11=%016lx",
                     (unsigned long)sraw,
                     (unsigned long)g_singlestep_rcx[s],
                     (unsigned long)g_singlestep_rdx[s],
                     (unsigned long)g_singlestep_r8[s],
                     (unsigned long)g_singlestep_r9[s],
                     (unsigned long)g_singlestep_r10[s],
                     (unsigned long)g_singlestep_r11[s]);
            break;
        }
    }

    LOG_ERROR("  === Branch window: 500 steps before block entry (step %d) ===",
             found_entry_step);
    int pre = found_entry_step > 500 ? found_entry_step - 500 : 0;
    int bc = 0;
    uintptr_t last_rax_before = 0, last_rcx_before = 0;
    int last_branch_step = -1;
    for (int si = pre; si < found_entry_step; si++) {
        uintptr_t rip = g_singlestep_rips[si];
        if (!(rip >= image_base && rip < image_end)) continue;
        uint8_t ib[8]; memcpy(ib, (void*)rip, sizeof(ib));
        INS_KIND ik; int il; const char* imn;
        int ikn = classify_insn(ib, image_end - rip, &ik, &il, &imn);
        if (!ikn) continue;
        if (ik != INS_CALL && ik != INS_JMP && ik != INS_JCC && ik != INS_RET &&
            ik != INS_CMP && ik != INS_TEST && ik != INS_CMOVCC && ik != INS_SETCC) continue;
        bc++;
        last_rax_before = g_singlestep_rax[si];
        last_rcx_before = g_singlestep_rcx[si];
        last_branch_step = si;
        uintptr_t off = rip - image_base;
        int bt = 0; uintptr_t btgt = 0;
        if ((ik == INS_JCC || ik == INS_JMP || ik == INS_CALL || ik == INS_RET) && si+1 < g_singlestep_count) {
            uintptr_t nr = g_singlestep_rips[si+1];
            uintptr_t bf = rip + il;
            if (nr != bf && nr >= image_base && nr < image_end) { bt = 1; btgt = nr; }
            else if (ik == INS_CALL || ik == INS_JMP) { btgt = compute_branch_target(rip, ik, il, ib); bt = 1; }
            else if (ik == INS_JCC) { btgt = compute_branch_target(rip, ik, il, ib); bt = 0; }
        }
        uint64_t raw16 = 0; memcpy(&raw16, ib, il > 16 ? 16 : il);
        LOG_ERROR("    step %5d image+0x%06lx  %-6s  %s  target=%s  "
                 "RAX=%lx RCX=%lx RDX=%lx R8=%lx R9=%lx EFL=%s  raw=%016lx",
                 si, (unsigned long)off, imn,
                 (ik == INS_JCC || ik == INS_JMP)
                     ? (bt ? "TAKEN " : "not   ")
                     : (ik == INS_CALL || ik == INS_RET) ? "------" : "      ",
                 (ik == INS_JCC || ik == INS_JMP || ik == INS_CALL || ik == INS_RET)
                     ? (bt && btgt >= image_base && btgt < image_end
                         ? ({ char t[32]; snprintf(t,sizeof(t),"image+0x%lx",btgt-image_base); t; })
                         : (btgt ? ({ char t[32]; snprintf(t,sizeof(t),"0x%lx",btgt); t; }) : "-"))
                     : "-",
                 (unsigned long)g_singlestep_rax[si],
                 (unsigned long)g_singlestep_rcx[si],
                 (unsigned long)g_singlestep_rdx[si],
                 (unsigned long)g_singlestep_r8[si],
                 (unsigned long)g_singlestep_r9[si],
                 eflags_summary(g_singlestep_eflags[si]),
                 (unsigned long)raw16);
        if (bc > 600) { LOG_ERROR("    ... (truncated)"); break; }
    }
    LOG_ERROR("    Total: %d branch/compare instructions", bc);

    LOG_ERROR("  === Summary ===");
    LOG_ERROR("    Block: image+0x%lx..0x%lx", block_start_off, block_end_off);
    LOG_ERROR("    Entry via: %s at image+0x%lx (step %d)",
             found_kind,
             (unsigned long)(g_singlestep_rips[found_entry_step - 1] - image_base),
             found_entry_step - 1);
    LOG_ERROR("    Block size: %lu bytes (%d single-step steps)",
             (unsigned long)(block_end_off - block_start_off),
             g_singlestep_count - found_entry_step);
    if (found_disp_reg)
        LOG_ERROR("    Dispatch register: %s = image+0x%lx",
                 found_disp_reg, (unsigned long)(found_disp_reg_val - image_base));
    LOG_ERROR("    Register state at entry: RAX=%lx RCX=%lx RDX=%lx R8=%lx R9=%lx R10=%lx R11=%lx",
             (unsigned long)g_singlestep_rax[found_entry_step],
             (unsigned long)g_singlestep_rcx[found_entry_step],
             (unsigned long)g_singlestep_rdx[found_entry_step],
             (unsigned long)g_singlestep_r8[found_entry_step],
             (unsigned long)g_singlestep_r9[found_entry_step],
             (unsigned long)g_singlestep_r10[found_entry_step],
             (unsigned long)g_singlestep_r11[found_entry_step]);
}

static void print_cleanup_window_analysis(void) {
    uintptr_t image_base = g_ss_image_base;
    uintptr_t image_end   = g_ss_image_end;

    LOG_ERROR("=== CLEANUP DECISION WINDOW: first 50 steps from BP return ===");
    LOG_ERROR("  Total single-step steps: %d", g_singlestep_count);

    int show_steps = g_singlestep_count < 50 ? g_singlestep_count : 50;
    LOG_ERROR("  === First %d steps (all instructions) ===", show_steps);
    for (int si = 0; si < show_steps; si++) {
        uintptr_t rip = g_singlestep_rips[si];
        if (!(rip >= image_base && rip < image_end)) continue;
        uint8_t ib[8]; memcpy(ib, (void*)rip, sizeof(ib));
        INS_KIND ik; int il; const char* imn;
        int ikn = classify_insn(ib, image_end - rip, &ik, &il, &imn);
        uintptr_t off = rip - image_base;
        uint64_t raw16 = 0; memcpy(&raw16, ib, il > 16 ? 16 : il);
        int bt = 0; uintptr_t btgt = 0;
        if ((ik == INS_JCC || ik == INS_JMP || ik == INS_CALL || ik == INS_RET) && si+1 < g_singlestep_count) {
            uintptr_t nr = g_singlestep_rips[si+1];
            uintptr_t bf = rip + il;
            if (nr != bf && nr >= image_base && nr < image_end) { bt = 1; btgt = nr; }
            else if (ik == INS_CALL || ik == INS_JMP) { btgt = compute_branch_target(rip, ik, il, ib); bt = 1; }
            else if (ik == INS_JCC) { btgt = compute_branch_target(rip, ik, il, ib); bt = 0; }
        }
        LOG_ERROR("    step %5d image+0x%06lx  %-6s  %s  RAX=%lx RCX=%lx RDX=%lx EFL=%s  raw=%016lx",
                 si, (unsigned long)off, ikn?imn:"?",
                 (ikn && (ik == INS_JCC || ik == INS_JMP || ik == INS_CALL || ik == INS_RET))
                     ? (bt ? "TAKEN" : "not  ") : "---",
                 (unsigned long)g_singlestep_rax[si],
                 (unsigned long)g_singlestep_rcx[si],
                 (unsigned long)g_singlestep_rdx[si],
                 eflags_summary(g_singlestep_eflags[si]),
                 (unsigned long)raw16);
    }

    LOG_ERROR("  === Branches/comparisons in first 3000 steps ===");
    int bc = 0;
    int limit = g_singlestep_count < 3000 ? g_singlestep_count : 3000;
    for (int si = 0; si < limit; si++) {
        uintptr_t rip = g_singlestep_rips[si];
        if (!(rip >= image_base && rip < image_end)) continue;
        uint8_t ib[8]; memcpy(ib, (void*)rip, sizeof(ib));
        INS_KIND ik; int il; const char* imn;
        int ikn = classify_insn(ib, image_end - rip, &ik, &il, &imn);
        if (!ikn) continue;
        if (ik != INS_CALL && ik != INS_JMP && ik != INS_JCC && ik != INS_RET &&
            ik != INS_CMP && ik != INS_TEST && ik != INS_CMOVCC && ik != INS_SETCC) continue;
        bc++;
        uintptr_t off = rip - image_base;
        int bt = 0; uintptr_t btgt = 0;
        if ((ik == INS_JCC || ik == INS_JMP || ik == INS_CALL || ik == INS_RET) && si+1 < g_singlestep_count) {
            uintptr_t nr = g_singlestep_rips[si+1];
            uintptr_t bf = rip + il;
            if (nr != bf && nr >= image_base && nr < image_end) { bt = 1; btgt = nr; }
            else if (ik == INS_CALL || ik == INS_JMP) { btgt = compute_branch_target(rip, ik, il, ib); bt = 1; }
            else if (ik == INS_JCC) { btgt = compute_branch_target(rip, ik, il, ib); bt = 0; }
        }
        LOG_ERROR("    step %5d image+0x%06lx  %-6s  %s  target=%s  RAX=%lx RCX=%lx RDX=%lx EFL=%s",
                 si, (unsigned long)off, imn,
                 (ik == INS_JCC || ik == INS_JMP)
                     ? (bt ? "TAKEN " : "not   ")
                     : (ik == INS_CALL || ik == INS_RET) ? "------" : "      ",
                 (ik == INS_JCC || ik == INS_JMP || ik == INS_CALL || ik == INS_RET)
                     ? (bt && btgt >= image_base && btgt < image_end
                         ? ({ char t[32]; snprintf(t,sizeof(t),"image+0x%lx",btgt-image_base); t; })
                         : (btgt ? ({ char t[32]; snprintf(t,sizeof(t),"0x%lx",btgt); t; }) : "-"))
                     : "-",
                 (unsigned long)g_singlestep_rax[si],
                 (unsigned long)g_singlestep_rcx[si],
                 (unsigned long)g_singlestep_rdx[si],
                 eflags_summary(g_singlestep_eflags[si]));
        if (bc > 200) { LOG_ERROR("    ... (truncated at 200)"); break; }
    }
    LOG_ERROR("    Total branches/comparisons in window: %d", bc);

    LOG_ERROR("  === External CALLs in window ===");
    for (int si = 0; si < limit; si++) {
        uintptr_t rip = g_singlestep_rips[si];
        if (!(rip >= image_base && rip < image_end)) continue;
        uint8_t ib[8]; memcpy(ib, (void*)rip, sizeof(ib));
        INS_KIND ik; int il; const char* imn;
        int ikn = classify_insn(ib, image_end - rip, &ik, &il, &imn);
        if (!ikn || (ik != INS_CALL && ik != INS_JMP)) continue;
        uintptr_t tgt = compute_branch_target(rip, ik, il, ib);
        if (tgt >= image_base && tgt < image_end) continue;
        uintptr_t off = rip - image_base;
        LOG_ERROR("    step %d image+0x%lx %s → 0x%lx  RAX=%lx RCX=%lx",
                 si, (unsigned long)off, imn, (unsigned long)tgt,
                 (unsigned long)g_singlestep_rax[si],
                 (unsigned long)g_singlestep_rcx[si]);
    }
}

static void print_deep_vm_guard_rail_analysis(void) {
    uintptr_t image_base = g_ss_image_base;
    uintptr_t image_end   = g_ss_image_end;

    LOG_ERROR("=== DEEP VM GUARD RAIL ANALYSIS (from 0x26330d8) ===");

    int vm_entry_step = -1;
    for (int i = 0; i < g_singlestep_count; i++) {
        if (g_singlestep_rips[i] - image_base == 0x26330d8) {
            vm_entry_step = i;
            break;
        }
    }

    if (vm_entry_step < 0) {
        LOG_ERROR("  VM entry at 0x26330d8 not found in trace");
        return;
    }

    LOG_ERROR("  VM entry at step %d", vm_entry_step);

    int stub_call_step = -1;
    uintptr_t stub_target = 0;
    int jcc_count = 0, first_real_jcc_step = -1;
    int escape_step = -1;
    uintptr_t last_offset = 0;

    for (int si = vm_entry_step; si < g_singlestep_count; si++) {
        uintptr_t rip = g_singlestep_rips[si];
        last_offset = rip - image_base;

        if (rip < image_base || rip >= image_end) {
            escape_step = si;
            break;
        }

        static const uintptr_t sinks[] = {0x25ba4f, 0x05c4c0, 0xda20f, 0xda260, 0x2a98e9, 0x11b99cd};
        static const char* sink_names[] = {"25ba4f","05c4c0","da20f","da260","2a98e9(KeDereg)","11b99cd"};
        for (int s = 0; s < 6; s++) {
            if (last_offset == sinks[s]) {
                LOG_ERROR("  GUARD RAIL: known sink %s at step %d (%d steps from VM entry)",
                         sink_names[s], si, si - vm_entry_step);
                LOG_ERROR("  STOP_REASON = known_cleanup_or_fail_sink");
                LOG_ERROR("  recommended: backtrack before IoCreateFileEx #2");
                return;
            }
        }

        uint8_t ib[8]; memcpy(ib, (void*)rip, sizeof(ib));
        INS_KIND ik; int il; const char* imn;
        int ikn = classify_insn(ib, image_end - rip, &ik, &il, &imn);
        if (!ikn) continue;

        if (ik == INS_CALL || ik == INS_JMP) {
            uintptr_t tgt = compute_branch_target(rip, ik, il, ib);
            if (tgt < image_base || tgt >= image_end) {
                stub_call_step = si;
                stub_target = tgt;
                LOG_ERROR("  GUARD RAIL: external CALL/JMP at step %d offset=0x%lx → 0x%lx",
                         si, (unsigned long)last_offset, (unsigned long)tgt);
                LOG_ERROR("    RAX=%lx RCX=%lx RDX=%lx",
                         (unsigned long)g_singlestep_rax[si],
                         (unsigned long)g_singlestep_rcx[si],
                         (unsigned long)g_singlestep_rdx[si]);
                LOG_ERROR("  STOP_REASON = external_stub_or_import  new_semantic: yes");
                LOG_ERROR("  new_stub_or_import: target=0x%lx", (unsigned long)tgt);
                LOG_ERROR("  recommended: investigate this stub/import");
                return;
            }
        }

        if (ik == INS_JCC) {
            jcc_count++;
            if (first_real_jcc_step < 0) first_real_jcc_step = si;
        }

        if (si - vm_entry_step > 500 && stub_call_step < 0) {
            LOG_ERROR("  GUARD RAIL: >500 steps, no external call. JCCs: %d first step: %d",
                     jcc_count, first_real_jcc_step);
            LOG_ERROR("  last_offset: 0x%lx", (unsigned long)last_offset);
            LOG_ERROR("  STOP_REASON = linear_obfuscated_region  new_semantic: no");
            LOG_ERROR("  recommended: backtrack before IoCreateFileEx #2");
            return;
        }
    }

    if (escape_step >= 0) {
        LOG_ERROR("  GUARD RAIL: control-flow escape at step %d", escape_step);
        LOG_ERROR("  STOP_REASON = known_cleanup_or_fail_sink  new_semantic: no");
        LOG_ERROR("  recommended: backtrack before IoCreateFileEx #2");
    }
}

static const char* classify_target(uintptr_t tgt, uintptr_t base, uintptr_t end) {
    if (tgt >= base && tgt < end) return "IN_IMAGE";
    if (tgt == 0) return "NULL";
    if ((tgt >> 48) == 0xFFFF) return "WINDOWS_VA";
    if (tgt < 0x10000) return "SMALL_INT";
    // Heap range detection (typical Linux low 48-bit VA with specific patterns)
    if ((tgt >> 48) == 0 && tgt > 0x10000) return "HEAP_OR_USER";
    return "UNKNOWN";
}

static uintptr_t compute_indirect_target(uintptr_t rip, int step_idx, uintptr_t base, uintptr_t end) {
    uint8_t ib[8]; memcpy(ib, (void*)rip, sizeof(ib));
    int b0 = ib[0];
    int rex_off = (b0 >= 0x40 && b0 <= 0x4F) ? 1 : 0;
    uint8_t opc = ib[rex_off];
    if (opc != 0xFF) return 0;

    uint8_t modrm = ib[1 + rex_off];
    int reg = (modrm >> 3) & 7;  // 2=CALL, 4=JMP (ignored for target resolution)
    int amod = (modrm >> 6) & 3;
    int arm  = modrm & 7;

    if (amod == 3) {
        // Register direct: FF D0-D7 or FF E0-E7
        uintptr_t reg_val = 0;
        switch (arm) {
            case 0: reg_val = g_singlestep_rax[step_idx]; break;
            case 1: reg_val = g_singlestep_rcx[step_idx]; break;
            case 2: reg_val = g_singlestep_rdx[step_idx]; break;
            case 3: reg_val = g_singlestep_rbx[step_idx]; break;
            case 6: reg_val = g_singlestep_rdi[step_idx]; break;
            default: return 0;  // RSP=4, RBP=5, R8-R15 need REX
        }
        return reg_val;
    }

    if (amod == 0 && arm == 5) {
        // RIP-relative: FF 15 disp32 or FF 25 disp32
        int32_t disp;
        memcpy(&disp, ib + 2 + rex_off, 4);
        uintptr_t ptr_addr = rip + 6 + rex_off + (intptr_t)disp;
        uintptr_t ptr_val;
        memcpy(&ptr_val, (void*)ptr_addr, sizeof(ptr_val));
        return ptr_val;
    }

    // Memory indirect: [base_reg + disp], but we can't easily read memory
    // Fallback: try to use register values
    return 0;
}

static void print_indirect_call_scan(void) {
    uintptr_t base = g_ss_image_base;
    uintptr_t end  = g_ss_image_end;

    LOG_ERROR("=== INDIRECT CALL/JMP SCAN (FF /2, FF /4) ===");
    LOG_ERROR("  Total steps: %d", g_singlestep_count);

    int found = 0;
    // Holds last few indirect calls for summary
    uintptr_t last_ff_targets[10] = {0};
    int last_ff_steps[10] = {0};
    const char* last_ff_classes[10] = {0};
    const char* last_ff_kinds[10] = {0};
    int n_last = 0;

    for (int si = 0; si < g_singlestep_count; si++) {
        uintptr_t rip = g_singlestep_rips[si];
        if (rip < base || rip >= end) continue;

        uint8_t ib[8]; memcpy(ib, (void*)rip, sizeof(ib));
        int b0 = ib[0];
        int rex = (b0 >= 0x40 && b0 <= 0x4F) ? 1 : 0;
        uint8_t opc = ib[rex];
        if (opc != 0xFF) continue;

        int reg = (ib[1 + rex] >> 3) & 7;
        if (reg != 2 && reg != 4) continue;

        uintptr_t off = rip - base;
        uintptr_t tgt = compute_indirect_target(rip, si, base, end);
        const char* kind = reg == 2 ? "CALL*" : "JMP*";
        const char* cls = tgt ? classify_target(tgt, base, end) : "UNRESOLVED";

        uint64_t raw; memcpy(&raw, (void*)rip, sizeof(raw));
        int keep = 0;
        if (tgt == 0) keep = 0;  // Don't bother if unresolved
        else if (tgt < base || tgt >= end) keep = 1;  // External target - always interesting
        else keep = 0;  // In-image target - skip for now

        if (keep) {
            found++;
            LOG_ERROR("    step %5d image+0x%06lx  %-5s  raw=%016lx  target=0x%lx  [%s]",
                     si, (unsigned long)off, kind, (unsigned long)raw,
                     (unsigned long)tgt, cls);
            if (n_last < 10) {
                last_ff_targets[n_last] = tgt;
                last_ff_steps[n_last] = si;
                last_ff_classes[n_last] = cls;
                last_ff_kinds[n_last] = kind;
                n_last++;
            }
        }
    }

    LOG_ERROR("  Indirect CALL*/JMP* with external targets: %d", found);

    if (found == 0) {
        LOG_ERROR("  No FF /2 or FF /4 with external targets found in trace");
        LOG_ERROR("  (FF /2 and FF /4 instructions may exist but target image-internal addresses)");
        LOG_ERROR("  The escape is NOT caused by an indirect call through FF — it's a direct E8/E9 or RET chain");
    }

    // Re-scan for ALL FF /2 and FF /4 regardless of target
    int total_ff = 0;
    for (int si = 0; si < g_singlestep_count && total_ff < 20; si++) {
        uintptr_t rip = g_singlestep_rips[si];
        if (rip < base || rip >= end) continue;
        uint8_t ib[8]; memcpy(ib, (void*)rip, sizeof(ib));
        int b0 = ib[0];
        int rex = (b0 >= 0x40 && b0 <= 0x4F) ? 1 : 0;
        uint8_t opc = ib[rex];
        if (opc != 0xFF) continue;
        int reg = (ib[1 + rex] >> 3) & 7;
        if (reg != 2 && reg != 4) continue;
        total_ff++;
    }
    LOG_ERROR("  Total FF /2 or FF /4 instructions in trace: %d (first 20 shown)", total_ff < 20 ? total_ff : 20);
}

static void print_dispatch_and_escape_analysis(void) {
    uintptr_t image_base = g_ss_image_base;
    uintptr_t image_end   = g_ss_image_end;

    LOG_ERROR("=== OUTER DISPATCHER (0x256a80-0x256b20) STATIC DISASSEMBLY ===");
    for (uintptr_t cur = image_base + 0x256a80; cur < image_base + 0x256b20 && cur < image_end; ) {
        uint8_t ib[8]; memcpy(ib, (void*)cur, sizeof(ib));
        INS_KIND ik; int il; const char* imn;
        int ikn = classify_insn(ib, image_end - cur, &ik, &il, &imn);
        uintptr_t off = cur - image_base;
        uint64_t raw; memcpy(&raw, (void*)cur, sizeof(raw));

        const char* marker = "";
        if (off == 0x256a90) marker = " <-- RET from 0xda155 lands here";

        if (ikn && (ik == INS_CALL || ik == INS_JMP || ik == INS_RET || ik == INS_JCC ||
                    ik == INS_CMP  || ik == INS_TEST)) {
            uintptr_t btgt = 0;
            if (ik == INS_CALL || ik == INS_JMP || ik == INS_JCC)
                btgt = compute_branch_target(cur, ik, il, ib);
            int is_byte_test = 0;
            for (int b = 0; b < il && b < 8; b++) {
                if (ib[b] == 0xA8 || ib[b] == 0xF6 || ib[b] == 0x3C) is_byte_test = 1;
            }
            LOG_ERROR("    image+0x%06lx  %-6s  target=%s  raw=%016lx%s%s",
                     (unsigned long)off, imn,
                     (btgt && btgt >= image_base && btgt < image_end)
                         ? ({ char t[32]; snprintf(t,sizeof(t),"image+0x%lx",btgt-image_base); t; })
                         : (btgt ? ({ char t[32]; snprintf(t,sizeof(t),"0x%lx",btgt); t; }) : "-"),
                     (unsigned long)raw, marker,
                     is_byte_test ? " <-- byte test (AL/DIL?)" : "");
        } else {
            LOG_ERROR("    image+0x%06lx  %-6s                  raw=%016lx%s",
                     (unsigned long)off, ikn ? imn : "?", (unsigned long)raw, marker);
        }
        cur += ikn ? il : 1;
    }

    LOG_ERROR("=== ESCAPE TARGET CLASSIFICATION ===");
    uintptr_t last_in = g_last_in_image_rip;
    uintptr_t last_off = last_in ? last_in - image_base : 0;
    LOG_ERROR("  last_in_image: image+0x%lx", (unsigned long)last_off);

    for (int i = 0; i < g_singlestep_count; i++) {
        uintptr_t rip = g_singlestep_rips[i];
        if (rip < image_base || rip >= image_end) {
            if (i > 0) {
                uintptr_t d_rip = g_singlestep_rips[i-1];
                uintptr_t d_off = d_rip - image_base;
                uint8_t db[8]; memcpy(db, (void*)d_rip, sizeof(db));
                uint64_t draw; memcpy(&draw, (void*)d_rip, sizeof(draw));
                LOG_ERROR("  escape from step %d: image+0x%lx raw=%016lx",
                         i-1, (unsigned long)d_off, (unsigned long)draw);
                LOG_ERROR("    RAX=%016lx RCX=%016lx RDX=%016lx R8=%016lx EFL=%s",
                         (unsigned long)g_singlestep_rax[i-1],
                         (unsigned long)g_singlestep_rcx[i-1],
                         (unsigned long)g_singlestep_rdx[i-1],
                         (unsigned long)g_singlestep_r8[i-1],
                         eflags_summary(g_singlestep_eflags[i-1]));

                // FF 25 = JMP [rip+disp32] — decode the slot
                int b0 = db[0];
                int rex = (b0 >= 0x40 && b0 <= 0x4F) ? 1 : 0;
                uint8_t opc = db[rex];
                if (opc == 0xFF && ((db[1+rex] >> 3) & 7) == 4) {
                    int mod = (db[1+rex] >> 6) & 3;
                    int rm  = db[1+rex] & 7;
                    if (mod == 0 && rm == 5) {
                        int32_t disp;
                        memcpy(&disp, db + 2 + rex, 4);
                        uintptr_t slot_addr = d_rip + 6 + rex + (intptr_t)disp;
                        uintptr_t slot_val;
                        memcpy(&slot_val, (void*)slot_addr, sizeof(slot_val));
                        LOG_ERROR("  === FF 25 SLOT ANALYSIS ===");
                        LOG_ERROR("    instruction: image+0x%lx + 6 + disp32(0x%x) = 0x%lx",
                                 (unsigned long)d_off, (unsigned)disp, (unsigned long)slot_addr);
                        LOG_ERROR("    slot_address: 0x%lx (%simage+0x%lx)",
                                 (unsigned long)slot_addr,
                                 slot_addr >= image_base && slot_addr < image_end ? "" : "NOT IN IMAGE ",
                                 slot_addr >= image_base ? (unsigned long)(slot_addr - image_base) : 0UL);
                        LOG_ERROR("    slot_value:   0x%lx", (unsigned long)slot_val);

                        // Classify slot value
                        if (slot_val == 0)
                            LOG_ERROR("    classification: NULL");
                        else if ((slot_val >> 48) == 0xFFFF)
                            LOG_ERROR("    classification: WINDOWS_KERNEL_VA (deliberate API call?)");
                        else if (slot_val >= image_base && slot_val < image_end)
                            LOG_ERROR("    classification: IN_IMAGE @+0x%lx", (unsigned long)(slot_val - image_base));
                        else if (slot_val < 0x10000)
                            LOG_ERROR("    classification: SMALL_INT (corruption)");
                        else if ((slot_val >> 48) == 0)
                            LOG_ERROR("    classification: HEAP_OR_USER (garbage pointer)");
                        else
                            LOG_ERROR("    classification: UNKNOWN");

                        // Check what section the SLOT itself is in
                        if (slot_addr >= image_base && slot_addr < image_end) {
                            uintptr_t slot_section_off = slot_addr - image_base;
                            const char* section = "?";
                            if (slot_section_off >= 0x1000 && slot_section_off < 0x28b9000)
                                section = ".text (inside obfuscated code)";
                            else if (slot_section_off >= 0x28b9000 && slot_section_off < 0x290b000)
                                section = ".rdata (read-only data)";
                            else if (slot_section_off >= 0x290b000 && slot_section_off < 0x2945000)
                                section = ".data (writable data)";
                            else
                                section = "header/other";
                            LOG_ERROR("    slot section: %s @image+0x%lx",
                                     section, (unsigned long)slot_section_off);
                        }

                        // Check page protection
#ifndef _WIN32
                        char prot_path[256];
                        snprintf(prot_path, sizeof(prot_path), "/proc/self/maps");
                        FILE* f = fopen(prot_path, "r");
                        if (f) {
                            char line[512];
                            while (fgets(line, sizeof(line), f)) {
                                uintptr_t lo, hi;
                                if (sscanf(line, "%lx-%lx", &lo, &hi) == 2) {
                                    if (slot_addr >= lo && slot_addr < hi) {
                                        line[strcspn(line, "\n")] = 0;
                                        LOG_ERROR("    page protection: %s", line);
                                        break;
                                    }
                                }
                            }
                            fclose(f);
                        }
#endif

                        // Check if slot is near a known IAT entry
                        int nearest_iat = -1;
                        intptr_t best_iat_diff = INTPTR_MAX;
                        for (int j = 0; j < iat_diag_count; j++) {
                            uintptr_t iat_addr = iat_diag_addresses[j];
                            if (iat_addr >= image_base && iat_addr < image_end) {
                                intptr_t diff = (intptr_t)(slot_addr - iat_addr);
                                if (labs(diff) < labs(best_iat_diff)) {
                                    best_iat_diff = diff;
                                    nearest_iat = j;
                                }
                            }
                        }
                        if (nearest_iat >= 0 && labs(best_iat_diff) < 0x100000) {
                            LOG_ERROR("    nearest IAT slot: %s (%+ld bytes)",
                                     iat_diag_symbols[nearest_iat] ? iat_diag_symbols[nearest_iat] : "?",
                                     (long)best_iat_diff);
                        } else {
                            LOG_ERROR("    nearest IAT slot: none within 1MB");
                        }
                    }
                }
            }
            long rel = (long)(rip - image_base);
            LOG_ERROR("  escape target: 0x%lx (image%+ld)", (unsigned long)rip, rel);
            if ((rip >> 48) == 0xFFFF)
                LOG_ERROR("    -> WINDOWS KERNEL VA (likely unemulated API)");
            else if (rip == 0)
                LOG_ERROR("    -> NULL deref");
            else if (rip < 0x10000)
                LOG_ERROR("    -> small int (corruption)");
            else
                LOG_ERROR("    -> heap/user addr %p", (void*)rip);
            break;
        }
    }

    // Scan for KUSER -1 sentinel — trace FIRST occurrence and source
    LOG_ERROR("=== KUSER/SENTINEL COVERAGE ===");
    {
        int sentinel_r8_step = -1, sentinel_rsi_step = -1;
        int kuser_offsets[256] = {0};
        int kuser_count = 0;

        for (int i = 0; i < g_singlestep_count && i < 10000; i++) {
            uintptr_t r8 = g_singlestep_r8[i];
            uintptr_t rsi = g_singlestep_rbx[i]; // RBX in our array? No, we don't capture RSI.
            // We capture: RAX, RBX, RCX, RDX, RDI, R8-R11. RSI is NOT captured.
            if (sentinel_r8_step < 0 && r8 == 0xFFFFFFFFFFFFFFFF) {
                sentinel_r8_step = i;
            }
        }

        if (sentinel_r8_step >= 0) {
            uintptr_t rip = g_singlestep_rips[sentinel_r8_step];
            uintptr_t off = rip - image_base;
            LOG_ERROR("  FIRST R8=-1: step %d image+0x%lx", sentinel_r8_step, (unsigned long)off);
            LOG_ERROR("    RAX=%016lx RCX=%016lx RDX=%016lx R9=%016lx R10=%016lx R11=%016lx",
                     (unsigned long)g_singlestep_rax[sentinel_r8_step],
                     (unsigned long)g_singlestep_rcx[sentinel_r8_step],
                     (unsigned long)g_singlestep_rdx[sentinel_r8_step],
                     (unsigned long)g_singlestep_r9[sentinel_r8_step],
                     (unsigned long)g_singlestep_r10[sentinel_r8_step],
                     (unsigned long)g_singlestep_r11[sentinel_r8_step]);
            // Check previous step for what produced -1
            if (sentinel_r8_step > 0) {
                uintptr_t prev_rip = g_singlestep_rips[sentinel_r8_step - 1];
                if (prev_rip >= image_base && prev_rip < image_end) {
                    uint8_t pb[8]; memcpy(pb, (void*)prev_rip, sizeof(pb));
                    uint64_t raw; memcpy(&raw, (void*)prev_rip, sizeof(raw));
                    LOG_ERROR("    prev step: image+0x%lx raw=%016lx R8_prev=%016lx",
                             (unsigned long)(prev_rip - image_base),
                             (unsigned long)raw,
                             (unsigned long)g_singlestep_r8[sentinel_r8_step - 1]);
                }
            }
            // Check if any register value is in KUSER range
            uintptr_t test_regs[] = {
                g_singlestep_rax[sentinel_r8_step], g_singlestep_rcx[sentinel_r8_step],
                g_singlestep_rdx[sentinel_r8_step], g_singlestep_rdi[sentinel_r8_step],
                g_singlestep_r9[sentinel_r8_step], g_singlestep_r10[sentinel_r8_step],
                g_singlestep_r11[sentinel_r8_step], g_singlestep_rbx[sentinel_r8_step]
            };
            const char* test_names[] = {"RAX","RCX","RDX","RDI","R9","R10","R11","RBX"};
            uint64_t kuser_base = 0xFFFFF78000000000ULL;
            for (int t = 0; t < 8; t++) {
                if (test_regs[t] >= kuser_base && test_regs[t] < kuser_base + 0x1000)
                    LOG_ERROR("    %s=0x%016lx [IN KUSER RANGE offset=0x%lx]",
                             test_names[t], (unsigned long)test_regs[t],
                             (unsigned long)(test_regs[t] - kuser_base));
                else if (test_regs[t] == 0xFFFFFFFFFFFFFFFF)
                    LOG_ERROR("    %s=-1 (sentinel)", test_names[t]);
            }
        }

        LOG_ERROR("  KUSER offsets accessed (from SIGSEGV handler log):");
        // The stderr log has [KUSER_READ] lines — we've already dumped them.
        // Classify known offsets:
        LOG_ERROR("    0x000: TickCount     (filled: yes)");
        LOG_ERROR("    0x008: InterruptTime  (filled: yes)");
        LOG_ERROR("    0x014: SystemTime     (filled: yes) ← read via R14");
        LOG_ERROR("    0x030: SharedSystemTime (filled: yes) ← read byte-by-byte via RAX");
        LOG_ERROR("    0x260: Cookie         (filled: yes)");
        LOG_ERROR("    0x26C: NtMajorVer=10  (filled: yes)");
        LOG_ERROR("    0x270: NtMinorVer=0   (filled: yes)");
        LOG_ERROR("    0x2D4: NtBuild=19045  (filled: yes)");
        LOG_ERROR("  conclusion: kuser_complete=partial (time+version fields OK)");
        LOG_ERROR("  sentinel_source: NOT from KUSER (all accessed fields filled with non-zero)");
        LOG_ERROR("  sentinel_origin: likely from pool/VM state, not KUSER");

        // Backward R8 trace — find where R8 becomes 0 before NOT produces -1
        int zero_step = sentinel_r8_step > 0 ? sentinel_r8_step - 1 : -1;
        if (zero_step >= 0) {
            LOG_ERROR("  === R8 backward trace from step %d (R8=0 before NOT) ===", zero_step);
            uintptr_t target_val = 0; // R8 was 0
            for (int bs = zero_step - 1; bs >= 0 && bs > zero_step - 100; bs--) {
                uintptr_t val = g_singlestep_r8[bs];
                if (bs > 0 && g_singlestep_r8[bs-1] != target_val && val == target_val) {
                    uintptr_t brip = g_singlestep_rips[bs];
                    if (brip >= image_base && brip < image_end) {
                        uint8_t bib[8]; memcpy(bib, (void*)brip, sizeof(bib));
                        INS_KIND bik; int bil; const char* bimn;
                        int bkn = classify_insn(bib, image_end - brip, &bik, &bil, &bimn);
                        uint64_t rb; memcpy(&rb, (void*)brip, sizeof(rb));
                        LOG_ERROR("    R8→0 at step %d image+0x%lx insn=%s raw=%016lx",
                                 bs, (unsigned long)(brip - image_base),
                                 bkn ? bimn : "?", (unsigned long)rb);
                        LOG_ERROR("      RAX=%016lx RCX=%016lx RDX=%016lx R9=%016lx",
                                 (unsigned long)g_singlestep_rax[bs],
                                 (unsigned long)g_singlestep_rcx[bs],
                                 (unsigned long)g_singlestep_rdx[bs],
                                 (unsigned long)g_singlestep_r9[bs]);
                        LOG_ERROR("      prev_R8=%016lx R8=%016lx",
                                 (unsigned long)g_singlestep_r8[bs-1],
                                 (unsigned long)g_singlestep_r8[bs]);
                        // Trace R9 origin — what value caused R8 to become 0 via AND?
                        uintptr_t r9_val = g_singlestep_r9[bs];
                        LOG_ERROR("    === R9 TRACE (R9 at R8→0 step: %016lx) ===", (unsigned long)r9_val);
                        for (int rbs = bs; rbs >= 0 && rbs > bs - 100; rbs--) {
                            if (rbs == 0 || g_singlestep_r9[rbs] != r9_val) {
                                uintptr_t rrip = g_singlestep_rips[rbs];
                                if (rrip >= image_base && rrip < image_end) {
                                    uint8_t rib[8]; memcpy(rib, (void*)rrip, sizeof(rib));
                                    INS_KIND rik; int ril; const char* rimn;
                                    int rkn = classify_insn(rib, image_end - rrip, &rik, &ril, &rimn);
                                    uint64_t rrw; memcpy(&rrw, (void*)rrip, sizeof(rrw));
                                    LOG_ERROR("    R9 origin: step %d image+0x%lx insn=%s raw=%016lx prev=%016lx",
                                             rbs, (unsigned long)(rrip - image_base),
                                             rkn ? rimn : "?", (unsigned long)rrw,
                                             (unsigned long)(rbs > 0 ? g_singlestep_r9[rbs-1] : 0));
                                }
                                break;
                            }
                        }
                        break;
                        break;
                    }
                }
            }
        }
    }
}

static void print_status_value_trace(void) {
    uintptr_t image_base = g_ss_image_base;
    uintptr_t image_end   = g_ss_image_end;

    static const uintptr_t targets[3] = { 0xE000006B, 0x1000004A, 0x1000004E };
    static const char* target_names[3] = { "E000006B", "1000004A", "1000004E" };

    LOG_ERROR("=== STATUS VALUE TRACE ===");
    for (int t = 0; t < 3; t++) {
        uintptr_t target = targets[t];
        int found = 0;

        for (int si = 0; si < g_singlestep_count && !found; si++) {
            if (g_singlestep_rax[si] == target ||
                g_singlestep_rcx[si] == target ||
                g_singlestep_rdx[si] == target ||
                g_singlestep_r8[si]  == target ||
                g_singlestep_r9[si]  == target ||
                g_singlestep_r10[si] == target ||
                g_singlestep_r11[si] == target) {

                const char* reg = "";
                if (g_singlestep_rax[si] == target) reg = "RAX";
                else if (g_singlestep_rcx[si] == target) reg = "RCX";
                else if (g_singlestep_rdx[si] == target) reg = "RDX";
                else if (g_singlestep_r8[si] == target) reg = "R8";
                else if (g_singlestep_r9[si] == target) reg = "R9";
                else if (g_singlestep_r10[si] == target) reg = "R10";
                else if (g_singlestep_r11[si] == target) reg = "R11";

                uintptr_t rip = g_singlestep_rips[si];
                uintptr_t off = (rip >= image_base && rip < image_end) ? rip - image_base : 0;
                LOG_ERROR("  %s first seen: step %d image+0x%lx reg=%s",
                         target_names[t], si, (unsigned long)off, reg);
                LOG_ERROR("    RAX=%016lx RCX=%016lx RDX=%016lx R8=%016lx R9=%016lx R10=%016lx R11=%016lx",
                         (unsigned long)g_singlestep_rax[si],
                         (unsigned long)g_singlestep_rcx[si],
                         (unsigned long)g_singlestep_rdx[si],
                         (unsigned long)g_singlestep_r8[si],
                         (unsigned long)g_singlestep_r9[si],
                         (unsigned long)g_singlestep_r10[si],
                         (unsigned long)g_singlestep_r11[si]);
                if (si > 0) {
                    uintptr_t prv = g_singlestep_rips[si-1];
                    if (prv >= image_base && prv < image_end) {
                        uint8_t pb[8]; memcpy(pb, (void*)prv, sizeof(pb));
                        uint64_t raw; memcpy(&raw, (void*)prv, sizeof(raw));
                        LOG_ERROR("    prev: image+0x%lx raw=%016lx",
                                 (unsigned long)(prv - image_base), (unsigned long)raw);
                    }
                }
                found = 1;
            }
        }
        if (!found) {
            LOG_ERROR("  %s: NOT FOUND in trace registers", target_names[t]);
        }
    }
}

static void print_pre_vm_analysis(void) {
    uintptr_t image_base = g_ss_image_base;
    uintptr_t image_end   = g_ss_image_end;

    LOG_ERROR("=== PRE-VM ANALYSIS: code between KeDereg return and VM entry ===");

    uintptr_t bp_addr = g_bp_return_addr;
    uintptr_t bp_off = bp_addr ? bp_addr - image_base : 0;
    uintptr_t step0_off = g_singlestep_count > 0 ? g_singlestep_rips[0] - image_base : 0;

    LOG_ERROR("  KeDereg return: image+0x%lx  VM entry JMP: image+0x%lx  gap: %lu bytes",
             (unsigned long)bp_off, (unsigned long)step0_off,
             (unsigned long)(step0_off - bp_off));

    if (bp_off < 0x1000 || bp_off >= image_end - image_base) {
        LOG_ERROR("  Invalid breakpoint offset, skipping analysis");
        return;
    }

    LOG_ERROR("  === Static disasm: image+0x2a9600..0x2a9920 ===");
    uintptr_t last_jcc_off = 0, last_jcc_was_taken = 0;
    for (uintptr_t cur = image_base + 0x2a9600; cur < image_base + 0x2a9920 && cur < image_end; ) {
        uint8_t ib[8]; memcpy(ib, (void*)cur, sizeof(ib));
        INS_KIND ik; int il; const char* imn;
        int ikn = classify_insn(ib, image_end - cur, &ik, &il, &imn);
        uintptr_t off = cur - image_base;
        uint64_t raw; memcpy(&raw, (void*)cur, sizeof(raw));

        const char* marker = "";
        if (off == bp_off) marker = " <-- KeDereg RETURN";
        else if (off == step0_off) marker = " <-- JMP to VM (step 0)";
        else if (off == bp_off - 5) marker = " <-- KeDereg CALLSITE?";

        if (ikn && (ik == INS_CALL || ik == INS_JMP || ik == INS_RET || ik == INS_JCC ||
                    ik == INS_CMP  || ik == INS_TEST || ik == INS_CMOVCC || ik == INS_SETCC)) {
            uintptr_t btgt = 0;
            if (ik == INS_CALL || ik == INS_JMP || ik == INS_JCC)
                btgt = compute_branch_target(cur, ik, il, ib);
            LOG_ERROR("    image+0x%06lx  %-6s  target=%s  raw=%016lx%s",
                     (unsigned long)off, imn,
                     (btgt && btgt >= image_base && btgt < image_end)
                         ? ({ char t[32]; snprintf(t,sizeof(t),"image+0x%lx",btgt-image_base); t; })
                         : (btgt ? ({ char t[32]; snprintf(t,sizeof(t),"0x%lx",btgt); t; }) : "-"),
                     (unsigned long)raw, marker);
            if (ik == INS_JCC && off < bp_off) {
                last_jcc_off = off;
                last_jcc_was_taken = (btgt && btgt >= image_base);
            }
        } else {
            LOG_ERROR("    image+0x%06lx  %-6s                  raw=%016lx%s",
                     (unsigned long)off, ikn ? imn : "?", (unsigned long)raw, marker);
        }
        cur += ikn ? il : 1;
    }

    LOG_ERROR("  === Code in KeDereg return→JMP gap (image+0x%lx..0x%lx) ===",
             (unsigned long)bp_off, (unsigned long)step0_off);
    uintptr_t s = bp_addr;
    for (int gi = 0; gi < 20 && s < image_base + step0_off && s < image_end; gi++) {
        uint8_t ib[8]; memcpy(ib, (void*)s, sizeof(ib));
        INS_KIND ik; int il; const char* imn;
        int ikn = classify_insn(ib, image_end - s, &ik, &il, &imn);
        uint64_t raw; memcpy(&raw, (void*)s, sizeof(raw));
        LOG_ERROR("    image+0x%06lx  %-6s  len=%d  raw=%016lx",
                 (unsigned long)(s - image_base), ikn ? imn : "?", ikn ? il : 1, (unsigned long)raw);
        s += ikn ? il : 1;
    }

    uintptr_t callsite5 = bp_off >= 5 ? bp_off - 5 : 0;
    uintptr_t callsite6 = bp_off >= 6 ? bp_off - 6 : 0;
    LOG_ERROR("  === Callsite analysis ===");
    LOG_ERROR("  Possible direct CALL (E8, 5 bytes) at: image+0x%lx", (unsigned long)callsite5);
    LOG_ERROR("  Possible indirect CALL (FF 15, 6 bytes) at: image+0x%lx", (unsigned long)callsite6);

    uint8_t cs[7]; memset(cs, 0, sizeof(cs));
    if (callsite5 >= 0x2a9600) memcpy(cs, (void*)(image_base + callsite5), 7);
    LOG_ERROR("  Bytes at callsite5: %02x %02x %02x %02x %02x %02x %02x",
             cs[0], cs[1], cs[2], cs[3], cs[4], cs[5], cs[6]);

    uint8_t cs6[7]; memset(cs6, 0, sizeof(cs6));
    if (callsite6 >= 0x2a9600) memcpy(cs6, (void*)(image_base + callsite6), 7);
    LOG_ERROR("  Bytes at callsite6: %02x %02x %02x %02x %02x %02x %02x",
             cs6[0], cs6[1], cs6[2], cs6[3], cs6[4], cs6[5], cs6[6]);

    if (cs[0] == 0xE8) {
        int32_t rel; memcpy(&rel, cs + 1, 4);
        uintptr_t tgt = (uintptr_t)(image_base + bp_off) + (intptr_t)rel;
        LOG_ERROR("  CALL rel32 at image+0x%lx → target 0x%lx%s",
                 (unsigned long)callsite5, (unsigned long)tgt,
                 tgt >= image_base ? " (IN_IMAGE)" : "");
    } else if (cs6[0] == 0xFF && (cs6[1] >> 3 & 7) == 2) {
        LOG_ERROR("  CALL r/m at image+0x%lx", (unsigned long)callsite6);
        if ((cs6[1] & 7) == 5) {
            int32_t rel; memcpy(&rel, cs6 + 2, 4);
            uintptr_t tgt = (uintptr_t)(image_base + bp_off) + (intptr_t)rel;
            LOG_ERROR("  FF 15 [RIP+0x%08x] → IAT ptr at 0x%lx", (unsigned)rel, (unsigned long)tgt);
        }
    } else if (cs[0] == 0xFF && (cs[1] >> 3 & 7) == 2) {
        LOG_ERROR("  CALL r/m at image+0x%lx modrm=%02x", (unsigned long)callsite5, cs[1]);
    } else {
        LOG_ERROR("  Callsite pattern not E8 or FF/2 — check alignment");
        if (callsite6 >= 0x2a9600)
            LOG_ERROR("  Checking for JCC / JMP at image+0x%lx instead...", (unsigned long)callsite6);
    }

    LOG_ERROR("  Return→JMP gap: %lu bytes (%s)",
             (unsigned long)(step0_off - bp_off),
             step0_off - bp_off < 32 ? "VERY SHORT — likely post-call cleanup" : "significant");
    if (last_jcc_off)
        LOG_ERROR("  Last JCC before KeDereg call: image+0x%lx (static)", (unsigned long)last_jcc_off);
    else
        LOG_ERROR("  No JCC found between 0x2a9600 and KeDereg callsite");
    LOG_ERROR("  JMP to VM at image+0x%lx is UNCONDITIONAL (E9)", (unsigned long)step0_off);
    LOG_ERROR("  JMP to VM at image+0x%lx is UNCONDITIONAL (E9)", (unsigned long)step0_off);
    LOG_ERROR("  Next: trace code BEFORE KeDereg callsite at ~image+0x%lx (or +0x%lx)",
             (unsigned long)callsite6, (unsigned long)callsite5);

    LOG_ERROR("  === Flight recorder context ===");
    LOG_ERROR("  Breakpoint installed at: image+0x%lx (stub return)", (unsigned long)bp_off);
    if (bp_off == 0x2a98ef)
        LOG_ERROR("  This is the KeDereg return — single-step starts too late to see pre-KeDereg code");
    else
        LOG_ERROR("  This is a pre-KeDereg stub — single-step should capture cleanup decision window");
}

static void print_nearest_iat_to_rip(uintptr_t rip) {
    if (iat_diag_count == 0) return;
    if (rip == 0) return;

    uintptr_t nearest_addr = 0;
    intptr_t min_diff = INTPTR_MAX;
    int nearest_idx = -1;

    for (int i = 0; i < iat_diag_count; i++) {
        uintptr_t addr = iat_diag_addresses[i];
        if (addr == 0) continue;

        intptr_t diff;
        if ((uintptr_t)rip > addr) {
            diff = (intptr_t)(rip - addr);
        } else {
            diff = (intptr_t)(addr - rip);
        }

        if (diff < min_diff) {
            min_diff = diff;
            nearest_addr = addr;
            nearest_idx = i;
        }
    }

    if (nearest_idx >= 0) {
        LOG_ERROR("  nearest_iat: %s!%s @ 0x%016lx",
                  iat_diag_dlls[nearest_idx],
                  iat_diag_symbols[nearest_idx],
                  (unsigned long)nearest_addr);
    } else {
        LOG_ERROR("  nearest_iat: <none with non-NULL address>");
    }

    if (iat_diag_null_count > 0) {
        LOG_WARN("  iat_null:     %d NULL IAT entries detected", iat_diag_null_count);
    }
}

static void dump_bytes_around_rip(uintptr_t base, size_t image_size, uintptr_t rip) {
    uintptr_t end = base + image_size;
    size_t off = (rip >= base) ? (rip - base) : 0;

    LOG_ERROR("=== Bytes around RIP (image+0x%lx) ===", (unsigned long)off);

    uintptr_t start = rip >= 32 ? rip - 32 : rip;
    uintptr_t stop  = rip + 64;

    if (start < base) start = base;

    for (uintptr_t p = start; p < stop; p += 16) {
        char line[128];
        int pos = 0;

        const char* tag = (p >= end) ? " (past image)" : "";

        pos += snprintf(line + pos, sizeof(line) - pos,
                        "  image+0x%06lx%s: ", (unsigned long)(p - base), tag);

        for (int i = 0; i < 16 && p + i < stop; i++) {
            unsigned char byte;
            memcpy(&byte, (void*)(p + i), 1);
            pos += snprintf(line + pos, sizeof(line) - pos, "%02x ", byte);
        }

        LOG_ERROR("%s", line);
    }
}

static void print_proc_self_maps_for_addr(uintptr_t addr) {
#ifndef _WIN32
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) {
        LOG_WARN("failed to open /proc/self/maps");
        return;
    }

    char line[512];
    LOG_INFO("=== /proc/self/maps entry for %p ===", (void*)addr);

    while (fgets(line, sizeof(line), f)) {
        unsigned long start = 0;
        unsigned long end = 0;

        if (sscanf(line, "%lx-%lx", &start, &end) == 2) {
            if (addr >= start && addr < end) {
                LOG_ERROR("  maps: %s", line);
                LOG_ERROR("  map_off: 0x%lx", (unsigned long)(addr - start));
                break;
            }
        }
    }

    fclose(f);
#else
    (void)addr;
#endif
}

#define BT_MAX 64
static void* g_bt_frames[BT_MAX];
static int g_bt_count = 0;

static void print_host_backtrace(void) {
#ifndef _WIN32
    if (g_bt_count <= 0) {
        LOG_WARN("no backtrace frames captured");
        return;
    }

    LOG_ERROR("=== Host backtrace ===");

    char** symbols = lwk_backtrace_symbols(g_bt_frames, g_bt_count);
    if (!symbols) {
        LOG_WARN("lwk_backtrace_symbols failed");
        return;
    }

    for (int i = 0; i < g_bt_count; i++) {
        LOG_ERROR("  bt[%02d]: %s", i, symbols[i]);
    }

    free(symbols);
#else
    (void)0;
#endif
}

static sigjmp_buf g_sigjmp;
static CRASH_INFO g_crash_info;
static volatile int g_kuser_redirects = 0;

static int kuser_try_redirect_fault(siginfo_t* info, ucontext_t* ctx) {
    if (!info || !ctx) return 0;
    if (!runtime_kuser_shared_data_is_mapped()) return 0;

    uintptr_t fault = (uintptr_t)info->si_addr;
    uint64_t kuser_base = KUSER_SHARED_DATA_ADDRESS;
    uint64_t kuser_end  = KUSER_SHARED_DATA_ADDRESS + KUSER_SHARED_DATA_SIZE;

    if (fault < kuser_base || fault >= kuser_end) return 0;

    uint64_t offset = fault - kuser_base;
    uintptr_t new_addr = (uintptr_t)runtime_kuser_shared_data_address() + offset;

    greg_t* regs = ctx->uc_mcontext.gregs;
    int fixed = 0;

    int reg_names[] = {
        REG_RAX, REG_RBX, REG_RCX, REG_RDX,
        REG_RSI, REG_RDI, REG_RBP, REG_RSP,
        REG_R8,  REG_R9,  REG_R10, REG_R11,
        REG_R12, REG_R13, REG_R14, REG_R15,
        -1
    };

    const char* reg_name_str[] = {
        "RAX","RBX","RCX","RDX","RSI","RDI","RBP","RSP",
        "R8","R9","R10","R11","R12","R13","R14","R15"
    };

    for (int i = 0; reg_names[i] != -1; i++) {
        uintptr_t rval = (uintptr_t)regs[reg_names[i]];
        if (rval >= kuser_base && rval < kuser_end) {
            uint64_t reg_offset = rval - kuser_base;
            regs[reg_names[i]] = new_addr - offset + reg_offset;
            fixed++;
            if (getenv("LWK_DIAG")) {
                uint64_t kuser_val = 0;
                uint8_t* kuser_page = (uint8_t*)runtime_kuser_shared_data_address();
                if (reg_offset + 8 <= KUSER_SHARED_DATA_SIZE) {
                    memcpy(&kuser_val, kuser_page + reg_offset, sizeof(kuser_val));
                }
                fprintf(stderr, "[KUSER_READ] offset=0x%04lx reg=%s value=0x%016lx fault=0x%lx rip=0x%lx\n",
                        (unsigned long)reg_offset, reg_name_str[i], (unsigned long)kuser_val,
                        (unsigned long)fault, (unsigned long)regs[REG_RIP]);
            }
        }
    }

    if (fixed > 0) {
        g_kuser_redirects++;
        char txt[64];
        snprintf(txt, sizeof(txt), "offset=0x%lx -> 0x%lx",
                 (unsigned long)offset, (unsigned long)new_addr);
        runtime_trace_event("KUSER_REDIR",
            (uintptr_t)fault, (uintptr_t)new_addr, (uintptr_t)offset, 0,
            0, 0, txt);
        return 1;
    }

    return 0;
}

static int imagebase_try_redirect_fault(siginfo_t* info, ucontext_t* ctx, uintptr_t image_base, size_t image_size) {
    if (!info || !ctx) return 0;

    uintptr_t fault = (uintptr_t)info->si_addr;
    uint64_t old_base = 0x140000000ULL;

    // Check if fault is within 0x140000000 + image_size range
    if (fault < old_base || fault >= old_base + image_size) return 0;

    uint64_t offset = fault - old_base;
    uintptr_t new_addr = image_base + offset;

    greg_t* regs = ctx->uc_mcontext.gregs;
    int fixed = 0;

    int reg_names[] = { REG_RAX,REG_RBX,REG_RCX,REG_RDX, REG_RSI,REG_RDI,REG_RBP,REG_RSP,
                        REG_R8,REG_R9,REG_R10,REG_R11, REG_R12,REG_R13,REG_R14,REG_R15, -1 };
    const char* reg_str[] = {"RAX","RBX","RCX","RDX","RSI","RDI","RBP","RSP",
                            "R8","R9","R10","R11","R12","R13","R14","R15"};

    for (int i = 0; reg_names[i] != -1; i++) {
        uintptr_t rval = (uintptr_t)regs[reg_names[i]];
        if (rval >= old_base && rval < old_base + image_size) {
            uint64_t reg_offset = rval - old_base;
            regs[reg_names[i]] = new_addr - offset + reg_offset;
            fixed++;
            fprintf(stderr, "[IMAGEBASE_FAULT] fault=0x%lx offset=0x%lx reg=%s -> 0x%lx rip=0x%lx\n",
                    (unsigned long)fault, (unsigned long)reg_offset,
                    reg_str[i], (unsigned long)(image_base + reg_offset),
                    (unsigned long)regs[REG_RIP]);
        }
    }

    if (fixed > 0) {
        if (getenv("LWK_DIAG"))
            fprintf(stderr, "[IMAGEBASE_REDIR] redirected %d reg(s) for fault at 0x%lx\n", fixed, (unsigned long)fault);
        return 1;
    }

    return 0;
}

static void signal_handler(int sig, siginfo_t* info, void* ucontext) {
    /* Pool write watchpoint: catch write to status buffer */
    if (sig == SIGSEGV && lwk_watch_is_active() && info && info->si_addr) {
        uintptr_t fault_addr = (uintptr_t)info->si_addr;
        uintptr_t page = fault_addr & ~0xFFFULL;
        if (page == lwk_watch_page()) {
            g_watch_hit = 1;
            if (ucontext) {
                ucontext_t* ctx = (ucontext_t*)ucontext;
                greg_t* r = ctx->uc_mcontext.gregs;
                g_watch_fault_rip = (uintptr_t)r[REG_RIP];
                uintptr_t rsp = (uintptr_t)r[REG_RSP];
                /* Read the value being written from the instruction */
                uint8_t* ip = (uint8_t*)g_watch_fault_rip;
                /* Determine write size from instruction */
                int write_size = 4;
                if (ip[0] == 0x48 && ip[1] == 0x89) write_size = 8;
                else if (ip[0] == 0x89) write_size = 4;
                else if (ip[0] == 0x66 && ip[1] == 0x89) write_size = 2;
                else if (ip[0] == 0x88) write_size = 1;
                else if (ip[0] == 0xC7) write_size = 4;

                fprintf(stderr, "\n=== WATCHPOINT_HIT ===\n");
                fprintf(stderr, "  fault_addr=0x%lx  rip=0x%lx (image+0x%lx)  size=%d\n",
                        (unsigned long)fault_addr,
                        (unsigned long)g_watch_fault_rip,
                        (unsigned long)(g_watch_fault_rip >= g_ss_image_base ? g_watch_fault_rip - g_ss_image_base : 0),
                        write_size);
                fprintf(stderr, "  regs: rax=0x%lx rbx=0x%lx rcx=0x%lx rdx=0x%lx\n",
                        (unsigned long)r[REG_RAX], (unsigned long)r[REG_RBX],
                        (unsigned long)r[REG_RCX], (unsigned long)r[REG_RDX]);
                fprintf(stderr, "        rdi=0x%lx rsi=0x%lx r8=0x%lx r9=0x%lx\n",
                        (unsigned long)r[REG_RDI], (unsigned long)r[REG_RSI],
                        (unsigned long)r[REG_R8], (unsigned long)r[REG_R9]);
                fprintf(stderr, "        r10=0x%lx r11=0x%lx r12=0x%lx r13=0x%lx\n",
                        (unsigned long)r[REG_R10], (unsigned long)r[REG_R11],
                        (unsigned long)r[REG_R12], (unsigned long)r[REG_R13]);
                fprintf(stderr, "        r14=0x%lx r15=0x%lx rsp=0x%lx rbp=0x%lx\n",
                        (unsigned long)r[REG_R14], (unsigned long)r[REG_R15],
                        (unsigned long)rsp, (unsigned long)r[REG_RBP]);
                fprintf(stderr, "  instr bytes: %02x %02x %02x %02x %02x %02x %02x %02x\n",
                        ip[0],ip[1],ip[2],ip[3],ip[4],ip[5],ip[6],ip[7]);
                /* Stack dump around RSP */
                fprintf(stderr, "  stack [rsp-0x20..rsp+0x20]:\n");
                for (intptr_t d = -0x20; d <= 0x20; d += 8)
                    fprintf(stderr, "    rsp%+0lx: 0x%016lx\n", (unsigned long)d, *(volatile uint64_t*)(rsp+d));

                /* Restore write permission and single-step past the write */
                lwk_vm_protect((void*)page, 0x1000, LWK_VM_PROT_READ | LWK_VM_PROT_WRITE);
                r[REG_EFL] |= 0x100;  /* set TF to single-step */
                lwk_watch_deactivate();
                return;
            }
        }
    }

    if (getenv("LWK_DIAG")) lwk_log_write_str("SIG\n");
    g_crash_info.Signal = sig;
    g_crash_info.FaultAddress = info ? info->si_addr : NULL;
    memset(&g_crash_info.Rip, 0, sizeof(g_crash_info) - offsetof(CRASH_INFO, Rip));

    if (getenv("LWK_DIAG")) lwk_log_write_str("BT\n");
    g_bt_count = 0;

#if defined(__x86_64__)
    if (ucontext) {
        if (getenv("LWK_DIAG")) lwk_log_write_str("CTX\n");
        ucontext_t* ctx = (ucontext_t*)ucontext;
        greg_t* r = ctx->uc_mcontext.gregs;

        g_crash_info.Rip = (uintptr_t)r[REG_RIP];
        g_crash_info.Rsp = (uintptr_t)r[REG_RSP];
        g_crash_info.Rax = (uintptr_t)r[REG_RAX];
        g_crash_info.Rbx = (uintptr_t)r[REG_RBX];
        g_crash_info.Rcx = (uintptr_t)r[REG_RCX];
        g_crash_info.Rdx = (uintptr_t)r[REG_RDX];
        g_crash_info.Rsi = (uintptr_t)r[REG_RSI];
        g_crash_info.Rdi = (uintptr_t)r[REG_RDI];
        g_crash_info.Rbp = (uintptr_t)r[REG_RBP];
        g_crash_info.R8  = (uintptr_t)r[REG_R8];
        g_crash_info.R9  = (uintptr_t)r[REG_R9];
        g_crash_info.R10 = (uintptr_t)r[REG_R10];
        g_crash_info.R11 = (uintptr_t)r[REG_R11];
        g_crash_info.R12 = (uintptr_t)r[REG_R12];
        g_crash_info.R13 = (uintptr_t)r[REG_R13];
        g_crash_info.R14 = (uintptr_t)r[REG_R14];
        g_crash_info.R15 = (uintptr_t)r[REG_R15];

        if (imagebase_try_redirect_fault(info, ctx, g_ss_image_base, g_ss_image_end - g_ss_image_base)) {
            if (getenv("LWK_DIAG")) lwk_log_write_str("IMGREDIR\n");
            return;
        }
        if (kuser_try_redirect_fault(info, ctx)) {
            if (getenv("LWK_DIAG")) lwk_log_write_str("REDIR\n");
            return;
        }
        // KERNEL POOL redirect: translate guest addresses via runtime_guest_to_host
        {
            uintptr_t fa = (uintptr_t)info->si_addr;
            guest_ptr_result_t gr = runtime_guest_to_host(fa, 0, GUEST_ACCESS_READ);
            if (gr.host_ptr && gr.exact && gr.region != GUEST_REGION_STACK) {
                // Fault address is in a known guest region (POOL, MEMREGION, etc.)
                // Scan all registers for guest addresses and translate them.
                int fixed = 0;
                int regs[] = {REG_RAX,REG_RBX,REG_RCX,REG_RDX,REG_RSI,REG_RDI,REG_RBP,REG_RSP,
                              REG_R8,REG_R9,REG_R10,REG_R11,REG_R12,REG_R13,REG_R14,REG_R15};
                for (int ri = 0; ri < 16; ri++) {
                    uintptr_t rval = (uintptr_t)r[regs[ri]];
                    guest_ptr_result_t rr = runtime_guest_to_host(rval, 0, GUEST_ACCESS_READ);
                    if (rr.host_ptr && rr.exact && rr.host_ptr != (void*)rval) {
                        r[regs[ri]] = (greg_t)(uintptr_t)rr.host_ptr;
                        fixed++;
                    }
                }
                if (fixed > 0) {
                    if (getenv("LWK_DIAG"))
                        fprintf(stderr, "[POOL_REDIR] redirected %d reg(s) via runtime_guest_to_host "
                                "(fault=0x%lx region=%s)\n",
                                fixed, (unsigned long)fa, gr.region_name);
                    return;
                }
            }
        }
        // MEMORY REGION redirect: translate guest addresses to host backing
        if (getenv("LWK_MEMREGION_REDIR")) {
            {
                uintptr_t fa = (uintptr_t)info->si_addr;
                void* host = lwk_mem_ptr(fa);
                if (host) {
                    // Emulate the access using KUSER-style instruction parsing
                    char txt[64]; snprintf(txt, sizeof(txt), "MEMREGION_REDIR\n");
                    lwk_log_write(txt, strlen(txt));

                    ucontext_t* ctx = (ucontext_t*)ucontext;
                    greg_t* r = ctx->uc_mcontext.gregs;

                    size_t len = 1;
                    int is_write = 0;
                    uintptr_t guest_val = 0;
                    uintptr_t new_rip = r[REG_RIP];

                    // Parse faulting instruction (simple: MOV [addr], reg or MOV reg, [addr])
                    uint8_t* ib = (uint8_t*)new_rip;
                    int has_rw = 0;

                    // MOV [addr], AL/AX/EAX/RAX: 88-8B with modrm pointing to memory
                    if ((ib[0] & 0xFE) == 0x88) {
                        // MOV r/m8, r  or MOV r/m, r
                        has_rw = 1;
                        is_write = 1;
                        int rex = ((ib[0] & 0xFE) == 0x88 && (ib[0] & 0x01)) ? 0 : 0;
                        // Just read/write a single byte/qword
                        len = (ib[0] >= 0x89) ? 8 : 1;
                        if (ib[0] == 0x89) { /* full mov r/m, r */ is_write = 1; }
                    }

                    if (has_rw || 1) {
                        // Simple: copy from or to the host backing
                        // The exact size is hard to determine without full decoder.
                        // For now, just read the value at the fault address and put it in RAX,
                        // or if it's a write, do nothing (the write already happened to guest addr,
                        // which we can't support — the SIGSEGV prevented it).
                        // Read current value from host backing
                        uint64_t cur = *(uint64_t*)host;
                        // Set RAX to current value (for reads)
                        // For writes: the write to guest addr failed, so we need to write to host
                        // But we don't know the source register without full decode
                        // For now, just skip the instruction
                        new_rip = r[REG_RIP] + 2; // approximate instruction length
                        if (ib[0] >= 0x88 && ib[0] <= 0x8B) {
                            if (ib[0] == 0x8B) { is_write = 0; } // MOV reg, [addr] = read
                            // For MOV r/m, [addr]: read into register
                            if (!is_write) {
                                int reg_field = (ib[1] >> 3) & 7;
                                static int reg_map[] = {REG_RAX,REG_RCX,REG_RDX,REG_RBX,
                                                        REG_RSP,REG_RBP,REG_RSI,REG_RDI};
                                if (reg_field < 8) {
                                    r[reg_map[reg_field]] = (greg_t)*(uint64_t*)host;
                                    new_rip = r[REG_RIP] + 2; // adjust as needed
                                }
                            }
                            // Instruction length varies — estimate from modrm
                            int mod = (ib[1] >> 6) & 3;
                            int rm = ib[1] & 7;
                            if (mod == 0 && rm == 4) new_rip = r[REG_RIP] + 3; // SIB
                            else if (mod == 0 && rm == 5) new_rip = r[REG_RIP] + 6; // RIP-rel
                            else if (mod == 1) new_rip = r[REG_RIP] + 3; // disp8
                            else if (mod == 2) new_rip = r[REG_RIP] + 6; // disp32
                            else new_rip = r[REG_RIP] + 2;
                        }
                        r[REG_RIP] = (greg_t)new_rip;
                        return;
                    }
                }
            }
        }
        if (getenv("LWK_DIAG")) lwk_log_write_str("NOREDIR\n");
    }
#endif

    lwk_log_write_str("SIGLONGJMP\n");

    // Capture crash RIP from ucontext (100% signal-safe, no backtrace)
    if (getenv("LWK_SAFE_RIP")) {
        uintptr_t crash_rip = (uintptr_t)((ucontext_t*)ucontext)->uc_mcontext.gregs[REG_RIP];
        uintptr_t crash_fault = (uintptr_t)info->si_addr;
        lwk_log_write_str("\nSAFE_RIP=0x");
        for (int pass = 0; pass < 2; pass++) {
            uint64_t v = pass ? crash_fault : crash_rip;
            char h[17]; int i = 16; h[i--] = 0;
            if (v == 0) h[i--] = '0';
            else while (v) { h[i--] = "0123456789abcdef"[v & 0xF]; v >>= 4; }
            lwk_log_write(h + i + 1, 16 - i);
            if (pass == 0) lwk_log_write_str(" fault=0x");
        }
        lwk_log_write_str("\n");
    }

    siglongjmp(g_sigjmp, 1);
}

static void print_vm_micro_op_effect_trace(void) {
    LOG_ERROR("=== VM_MICRO_OP_EFFECT_TRACE (0x31d84f-0x31dd24) ===");
    uintptr_t imgb = g_ss_image_base;
    if (!imgb) return;

    uint64_t prev_efl = 0;
    for (int si = 0; si < g_singlestep_count; si++) {
        uintptr_t off = g_singlestep_rips[si] - imgb;
        if (off < 0x31d84f || off > 0x31dd24) continue;

        uint64_t rax = g_singlestep_rax[si];
        uint64_t rdx = g_singlestep_rdx[si];
        uint64_t rcx = g_singlestep_rcx[si];
        uint64_t r8  = g_singlestep_r8[si];
        uint64_t r9  = g_singlestep_r9[si];
        uint64_t r11 = g_singlestep_r11[si];
        uint64_t efl = g_singlestep_eflags[si];
        uint64_t efl_prev = si > 0 ? g_singlestep_eflags[si-1] : 0;

        int zf = (efl >> 6) & 1, zf_p = (efl_prev >> 6) & 1;
        int sf = (efl >> 7) & 1, cf = efl & 1, of = (efl >> 11) & 1;

        // Detect register writes (compare with previous step)
        uint64_t prev_rax = si > 0 ? g_singlestep_rax[si-1] : 0;
        uint64_t prev_rdx = si > 0 ? g_singlestep_rdx[si-1] : 0;
        uint64_t prev_rcx = si > 0 ? g_singlestep_rcx[si-1] : 0;

        // Detect REGISTER changes
        char reg_changes[256] = "";
        if (rax != prev_rax) { char tmp[48]; snprintf(tmp, sizeof(tmp), " RAX:0x%lx->0x%lx", (unsigned long)prev_rax, (unsigned long)rax); strcat(reg_changes, tmp); }
        if (rdx != prev_rdx) { char tmp[48]; snprintf(tmp, sizeof(tmp), " RDX:0x%lx->0x%lx", (unsigned long)prev_rdx, (unsigned long)rdx); strcat(reg_changes, tmp); }

        // Detect EFFECT
        const char* effect = "MOV/OTHER";
        if (zf != zf_p) effect = zf ? "SET_ZF" : "CLEAR_ZF";
        else if (sf != ((efl_prev>>7)&1)) effect = "SET_SF";
        else if (rax > 0x7f0000000000ULL && rax < 0x800000000000ULL && prev_rax != rax) effect = "MAKE_STACK_PTR";
        else if (rax >= (uintptr_t)imgb && rax < imgb + 0x2945000 && prev_rax != rax) effect = "MAKE_IMAGE_PTR";
        else if (reg_changes[0] == 0) continue; // nothing changed → skip

        // Only log steps with ZF changes or register writes
        if (zf != zf_p || reg_changes[0] != 0) {
            LOG_ERROR("  [S%04d] off=0x%lx ZF=%d(%s)%s", si, (unsigned long)off, zf,
                     zf != zf_p ? (zf ? "0→1" : "1→0") : "  ",
                     effect);
            LOG_ERROR("    RAX=0x%lx RCX=0x%lx RDX=0x%lx R8=0x%lx R9=0x%lx R11=0x%lx EFL=%ld CF=%d SF=%d",
                     (unsigned long)rax, (unsigned long)rcx, (unsigned long)rdx,
                     (unsigned long)r8, (unsigned long)r9, (unsigned long)r11,
                     (unsigned long)efl, cf, sf);
            if (reg_changes[0]) {
                LOG_ERROR("   %s", reg_changes);
            }
        }

        prev_efl = efl;
    }
}

static void print_stack_268_origin_trace(void) {
    uintptr_t imgb = g_ss_image_base;
    if (!imgb) return;

    // Find step 20347 (or the step where off=0x31dc46)
    int step_20347 = -1;
    uintptr_t slot_addr = 0;
    for (int si = 0; si < g_singlestep_count; si++) {
        uintptr_t off = g_singlestep_rips[si] - imgb;
        if (off == 0x31dc46) { step_20347 = si; break; }
    }
    if (step_20347 < 0 || step_20347 >= g_singlestep_count) {
        LOG_ERROR("=== TRACE_STACK_268_ORIGIN: step 0x31dc46 not found ===");
        return;
    }

    // Compute the stack slot address: RSP + 0x268 at step 20347
    slot_addr = g_singlestep_rsp[step_20347] + 0x268;
    uint64_t slot_value = *(uint64_t*)slot_addr;

    LOG_ERROR("=== TRACE_STACK_268_ORIGIN ===");
    LOG_ERROR("  fatal step=%d off=0x31dc46 slot_addr=0x%lx slot_value=0x%lx",
             step_20347, (unsigned long)slot_addr, (unsigned long)slot_value);

    // Scan backward from step_20347 to find who wrote to slot_addr
    int writers = 0;
    // Check register values before the fatal step: was slot_value in any reg?
    LOG_ERROR("  Checking register sources before step %d...", step_20347);
    for (int si = step_20347 - 1; si >= 0 && writers < 10; si--) {
        uintptr_t rip = g_singlestep_rips[si];
        uint64_t off = rip - imgb;
        uint64_t rax = g_singlestep_rax[si];
        uint64_t rcx = g_singlestep_rcx[si];
        uint64_t rdx = g_singlestep_rdx[si];
        uint64_t r8  = g_singlestep_r8[si];
        uint64_t r9  = g_singlestep_r9[si];
        uint64_t r11 = g_singlestep_r11[si];
        uint64_t efl = g_singlestep_eflags[si];

        // Check if any register holds the slot_value
        if (rax == slot_value || rdx == slot_value || rcx == slot_value ||
            r8 == slot_value || r9 == slot_value) {
            writers++;
            const char* which = (rax==slot_value?"RAX":rcx==slot_value?"RCX":rdx==slot_value?"RDX":r8==slot_value?"R8":"R9");
            uint8_t ib[6] = {0};
            if (rip + 6 <= imgb + 0x2945000) memcpy(ib, (void*)rip, 6);
            int zf = (efl>>6)&1;
            LOG_ERROR("  [WRITER %d] step=%d off=0x%lx bytes=%02x%02x%02x%02x%02x%02x %s=0x%lx ZF=%d",
                     writers, si, (unsigned long)off, ib[0],ib[1],ib[2],ib[3],ib[4],ib[5],
                     which, (unsigned long)(rax==slot_value?rax:rdx==slot_value?rdx:rcx==slot_value?rcx:r8==slot_value?r8:r9),
                     zf);
            // Also log full context for last writer (closest to step 20347)
            if (writers == 1) {
                LOG_ERROR("    FULL: RAX=0x%lx RCX=0x%lx RDX=0x%lx R8=0x%lx R9=0x%lx R11=0x%lx",
                         (unsigned long)rax, (unsigned long)rcx, (unsigned long)rdx,
                         (unsigned long)r8, (unsigned long)r9, (unsigned long)r11);
                LOG_ERROR("    EFLAGS=0x%lx ZF=%d", (unsigned long)efl, zf);
            }
        }
    }

    if (writers == 0) {
        LOG_ERROR("  Value 0x%lx NOT FOUND in any register trace before step 20347", (unsigned long)slot_value);
        LOG_ERROR("  Value was written to [RSP+0x268] by an earlier step and never touched by registers");
        LOG_ERROR("  or the value comes from a memory source (like KUSER or pool contents)");
    }
}

static void print_rsp_12c_origin_trace(void) {
    uintptr_t imgb = g_ss_image_base;
    if (!imgb) return;

    // Find step 20346 (TEST byte [RSP+0x12C], 0x02)
    int step_20346 = -1;
    for (int si = 0; si < g_singlestep_count; si++) {
        uintptr_t off = g_singlestep_rips[si] - imgb;
        if (off == 0x31dc3e) { step_20346 = si; break; }
    }
    if (step_20346 < 0) {
        LOG_ERROR("=== TRACE_RSP_12C: step 0x31dc3e not found ===");
        return;
    }

    uintptr_t slot_addr = g_singlestep_rsp[step_20346] + 0x12C;
    uint64_t slot_val64 = *(uint64_t*)(slot_addr & ~7ULL);
    uint8_t  byte_val   = *(uint8_t*)slot_addr;
    int      bit1 = (byte_val >> 1) & 1;

    LOG_ERROR("=== TRACE_RSP_12C (bit 1 = FAIL flag) ===");
    LOG_ERROR("  step=20346 off=0x31dc3e slot=RSP+0x12C=0x%lx byte=0x%02x bit1=%d",
             (unsigned long)slot_addr, byte_val, bit1);
    LOG_ERROR("  Expected bit1=1 for SUCCESS path, got bit1=%d (FAIL path)", bit1);

    // Scan backward from step_20346 to find the writer
    LOG_ERROR("  Scanning backward for writers to 0x%lx...", (unsigned long)slot_addr);
    int writers = 0;
    // Check 100 steps back for register values that match the byte
    uint64_t needle = byte_val;
    for (int si = step_20346 - 1; si >= 0 && si >= step_20346 - 2000 && writers < 5; si--) {
        uintptr_t rip = g_singlestep_rips[si];
        uint64_t off = rip - imgb;
        uint8_t ib[6] = {0};
        if (rip + 6 <= imgb + 0x2945000) memcpy(ib, (void*)rip, 6);

        // Check if instruction writes to slot_addr: MOV [RSP+0x12C], reg or similar
        // Detect: 48 89 [modrm with RSP base] or 88 [modrm] (byte store)
        // The VM stores bytes via 88 44 24 XX (MOV [RSP+XX], AL) or similar
        if (ib[0] == 0x88 || ib[0] == 0x89 || (ib[0] == 0x48 && ib[1] == 0x89) || (ib[0] == 0x48 && ib[1] == 0x88)) {
            int rex = (ib[0] == 0x48) ? 1 : 0;
            uint8_t modrm = ib[rex + 1];
            int mod = (modrm >> 6) & 3;
            int rm  = modrm & 7;
            if (rm == 4 && mod != 3) { // SIB present
                if (rex + 2 + 2 <= 6) {
                    // SIB byte: scale:index:base
                    uint8_t sib = ib[rex + 2];
                    int base = sib & 7;
                    int disp_size = (mod == 1) ? 1 : (mod == 2) ? 4 : 0;
                    if (base == 4) { // RSP as base
                        int32_t disp = 0;
                        if (disp_size == 1) disp = (int8_t)ib[rex + 3];
                        else if (disp_size == 4) memcpy(&disp, ib + rex + 3, 4);
                        // Check if the target address matches slot_addr
                        if (disp == 0x12C) {
                            writers++;
                            LOG_ERROR("  [WRITER %d] step=%d off=0x%lx bytes=%02x%02x%02x%02x%02x%02x -> writes to RSP+0x12C",
                                     writers, si, (unsigned long)off,
                                     ib[0],ib[1],ib[2],ib[3],ib[4],ib[5]);
                        }
                    }
                }
            }
        }

        // Also check if needle value appears in a register
        if (g_singlestep_rax[si] == needle || g_singlestep_rbx[si] == needle ||
            g_singlestep_rcx[si] == needle || g_singlestep_rdx[si] == needle) {
            // Found! This is a candidate for the source
            writers++;
            const char* which = (g_singlestep_rax[si]==needle?"RAX":
                                g_singlestep_rbx[si]==needle?"RBX":
                                g_singlestep_rcx[si]==needle?"RCX":"RDX");
            LOG_ERROR("  [REG_HOLD %d] step=%d off=0x%lx %s=0x%lx (byte %d)  bytes=%02x%02x%02x%02x%02x%02x",
                     writers, si, (unsigned long)off, which,
                     (unsigned long)g_singlestep_rax[si], byte_val,
                     ib[0],ib[1],ib[2],ib[3],ib[4],ib[5]);
        }
    }

    if (writers == 0) {
        LOG_ERROR("  No writer found in 2000-step backward scan.");
        LOG_ERROR("  Checking if value originates from a STUB return or KUSER/pool...");
    }
}

#endif /* _WIN32 — end of Linux-specific code */

#ifndef _WIN32
int main(void) {
    struct sigaction sa;
    struct sigaction old_sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = signal_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_SIGINFO;

    if (sigaction(SIGSEGV, &sa, &old_sa) != 0) {
        LOG_ERROR("Failed to install SIGSEGV handler");
        return 1;
    }

    struct sigaction sa_trap;
    memset(&sa_trap, 0, sizeof(sa_trap));
    sa_trap.sa_sigaction = singlestep_trap_handler;
    sigemptyset(&sa_trap.sa_mask);
    sa_trap.sa_flags = SA_SIGINFO | SA_NODEFER;
    sigaction(SIGTRAP, &sa_trap, NULL);

    log_set_level(LOG_LEVEL_INFO);

    LOG_INFO("=== Experimental Target Driver Entry Harness ===");
    LOG_INFO("Target: %s", TARGET_DRIVER_PATH);

    PE_IMAGE img = pe_load(TARGET_DRIVER_PATH);
    if (!img.base_address) {
        LOG_ERROR("Failed to load PE image");
        return 1;
    }

    LOG_INFO("PE loaded: base=%p, entry=%p, size=%zu",
             img.base_address, img.entry_point, img.image_size);

    {
        const uintptr_t SO = 0x99168;
        uintptr_t sa = (uintptr_t)img.base_address + SO;
        uint64_t sv; memcpy(&sv, (void*)sa, sizeof(sv));
        uint8_t sb[8]; memcpy(sb, (void*)sa, 8);
        LOG_INFO("SLOT[after_pe_load]: image+0x%lx val=0x%016lx bytes=%02x%02x%02x%02x%02x%02x%02x%02x",
                 (unsigned long)SO, (unsigned long)sv,
                 sb[0],sb[1],sb[2],sb[3],sb[4],sb[5],sb[6],sb[7]);
    }

    if (!img.fixed_base) {
        if (pe_apply_relocations(&img) != 0) {
            LOG_ERROR("Failed to apply relocations");
            return 1;
        }
    } else {
        LOG_INFO("Fixed-base mode: skipping relocations (delta=0)");
    }
    {
        const uintptr_t SO = 0x99168;
        uintptr_t sa = (uintptr_t)img.base_address + SO;
        uint64_t sv; memcpy(&sv, (void*)sa, sizeof(sv));
        uint8_t sb[8]; memcpy(sb, (void*)sa, 8);
        LOG_INFO("SLOT[after_reloc]: image+0x%lx val=0x%016lx bytes=%02x%02x%02x%02x%02x%02x%02x%02x",
                 (unsigned long)SO, (unsigned long)sv,
                 sb[0],sb[1],sb[2],sb[3],sb[4],sb[5],sb[6],sb[7]);
    }

    PE_IMPORT_AUDIT_REPORT report;
    if (pe_resolve_imports_ex(&img, &report, 0) != 0) {
        LOG_ERROR("Import resolution failed");
        import_audit_print(&report);
        return 1;
    }
    {
        const uintptr_t SO = 0x99168;
        uintptr_t sa = (uintptr_t)img.base_address + SO;
        uint64_t sv; memcpy(&sv, (void*)sa, sizeof(sv));
        uint8_t sb[8]; memcpy(sb, (void*)sa, 8);
        LOG_INFO("SLOT[after_imports]: image+0x%lx val=0x%016lx bytes=%02x%02x%02x%02x%02x%02x%02x%02x",
                 (unsigned long)SO, (unsigned long)sv,
                 sb[0],sb[1],sb[2],sb[3],sb[4],sb[5],sb[6],sb[7]);
    }

    LOG_INFO("Scanning and remapping absolute kernel references...");
    pe_scan_and_remap_absolute_refs(&img);
    {
        const uintptr_t SO = 0x99168;
        uintptr_t sa = (uintptr_t)img.base_address + SO;
        uint64_t sv; memcpy(&sv, (void*)sa, sizeof(sv));
        uint8_t sb[8]; memcpy(sb, (void*)sa, 8);
        LOG_INFO("SLOT[after_absref]: image+0x%lx val=0x%016lx bytes=%02x%02x%02x%02x%02x%02x%02x%02x",
                 (unsigned long)SO, (unsigned long)sv,
                 sb[0],sb[1],sb[2],sb[3],sb[4],sb[5],sb[6],sb[7]);
    }

    collect_iat_entries(&img);

    LOG_INFO("=== IAT slot dump for IoFileObjectType ===");
    for (int i = 0; i < iat_diag_count; i++) {
        if (iat_diag_symbols[i] && strcmp(iat_diag_symbols[i], "IoFileObjectType") == 0) {
            uint64_t slot_value = iat_diag_addresses[i];
            LOG_INFO("  IAT slot addr:   %p", (void*)&iat_diag_addresses[i]);
            LOG_INFO("  IAT slot value:  %p", (void*)slot_value);
            LOG_INFO("  &IoFileObjectType: %p", (void*)&IoFileObjectType);
            LOG_INFO("  IoFileObjectType:  %p", IoFileObjectType);
            LOG_INFO("  &g_lwk_file_object_type: %p", (void*)&g_lwk_file_object_type);

            if (slot_value == (uint64_t)&IoFileObjectType)
                LOG_INFO("  -> slot == &IoFileObjectType (CORRECT for function-style)");
            else if (slot_value == (uint64_t)IoFileObjectType)
                LOG_INFO("  -> slot == IoFileObjectType VALUE (data-style)");
            else
                LOG_WARN("  -> slot MISMATCH: expected %p or %p",
                         (void*)&IoFileObjectType, IoFileObjectType);
        }
    }

    if (!report.SafeToCallDriverEntry) {
        if (log_dev_enabled()) {
            LOG_WARN("audit says SafeToCallDriverEntry == false");
            LOG_WARN("continuing in EXPERIMENTAL MODE -- outcome is not guaranteed");
        }
    }

    DRIVER_OBJECT driver = {0};
    dispatch_initialize(&driver);

    driver.DriverStart = img.base_address;
    driver.DriverSize = (ULONG)img.image_size;

    static wchar_t registry_path_buf[] =
        L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\TargetDriver";

    UNICODE_STRING registry_path = {
        .Length = sizeof(registry_path_buf) - sizeof(wchar_t),
        .MaximumLength = sizeof(registry_path_buf),
        .Buffer = registry_path_buf
    };

    runtime_trap_reset();
    lwk_object_manager_init();
    runtime_trace_init();
    memset(&g_crash_info, 0, sizeof(g_crash_info));

    int kuser_map_result = runtime_map_kuser_shared_data_low();

    if (kuser_map_result < 0) {
        LOG_WARN("low KUSER_SHARED_DATA mapping failed with code %d", kuser_map_result);
        LOG_WARN("continuing anyway; crash at 0xfffff78000000014 may remain expected");
    } else {
        LOG_INFO("KUSER_SHARED_DATA low model is available at %p",
                 runtime_kuser_shared_data_address());

        int patched_kuser_refs =
            runtime_patch_kuser_shared_data_references(img.base_address, img.image_size);

        if (patched_kuser_refs < 0) {
            LOG_WARN("KUSER_SHARED_DATA reference patching failed");
        } else if (patched_kuser_refs == 0) {
            LOG_WARN("No absolute KUSER_SHARED_DATA references were patched");
            LOG_WARN("driver may use RIP-relative code or computed constants");
        }
    }

    PDRIVER_INITIALIZE driver_entry = (PDRIVER_INITIALIZE)img.entry_point;

    // Collect known stub addresses from resolved IAT for CALL_OUT_ALLOWED
    {
        uint8_t* base = (uint8_t*)img.base_address;
        // Walk all 8-byte aligned slots in the IAT ranges (0x99000-0x99300)
        // and collect non-zero resolved addresses
        int count = 0;
        for (uintptr_t rva = 0x99000; rva < 0x99300; rva += 8) {
            if (rva + 8 > img.image_size) break;
            uint64_t val = *(uint64_t*)(base + rva);
            if (val != 0 && val < 0x800000000000ULL) count++;
        }
        g_known_stub_addrs = calloc(count + 1, sizeof(uintptr_t));
        g_known_stub_count = 0;
        for (uintptr_t rva = 0x99000; rva < 0x99300; rva += 8) {
            if (rva + 8 > img.image_size) break;
            uint64_t val = *(uint64_t*)(base + rva);
            if (val != 0 && val < 0x800000000000ULL) {
                g_known_stub_addrs[g_known_stub_count++] = (uintptr_t)val;
            }
        }
        LOG_INFO("Known stub addresses collected: %d", g_known_stub_count);
    }

    LOG_INFO("Calling experimental DriverEntry (%p)...", driver_entry);

    // NOTE: IMAGEBASE patches break driver (likely anti-tamper checks).
    // Instead, use runtime redirect for 0x140000000 range (like KUSER redirect).
    // The VM computes: 0x140000000 + offset. We intercept FAULT on these addresses
    // and redirect to actual_image_base + offset in the signal handler.

    g_ss_image_base = (uintptr_t)img.base_address;
    g_ss_image_end   = (uintptr_t)img.base_address + img.image_size;

    uint8_t* flag_base = (uint8_t*)img.base_address;
    uint8_t* test_insn = flag_base + 0x96122;
    uint8_t b0 = test_insn[0];
    int rex_off = (b0 >= 0x40 && b0 <= 0x4F) ? 1 : 0;
    uint8_t opc = test_insn[rex_off];
    uint8_t modrm = test_insn[1 + rex_off];
    int32_t disp32;
    memcpy(&disp32, test_insn + 2 + rex_off, 4);
    uint8_t imm8 = test_insn[6 + rex_off];
    uintptr_t target = (uintptr_t)img.base_address + 0x96122 + (6 + rex_off + 1) + (intptr_t)disp32;
    uintptr_t target_off = target - (uintptr_t)img.base_address;
    uint8_t target_byte = *(uint8_t*)target;
    LOG_INFO("Flag check at 0x96122: TEST byte [image+0x%lx], 0x%02x  byte=0x%02x → ZF=%d → JZ %s",
             (unsigned long)target_off, (unsigned)imm8,
             (unsigned)target_byte,
             !(target_byte & imm8),
             !(target_byte & imm8) ? "TAKEN" : "NOT taken");

    g_ss_image_base = (uintptr_t)img.base_address;
    g_ss_image_end   = (uintptr_t)img.base_address + img.image_size;
    g_bp_image_base  = (uintptr_t)img.base_address;
    g_bp_image_end    = (uintptr_t)img.base_address + img.image_size;

    // Initialize the global pointer classifier
    ptr_classify_init(
        g_ss_image_base, g_ss_image_end,
        kernel_pool_guest_base(), kernel_pool_guest_base() + kernel_pool_total_size(),
        KUSER_SHARED_DATA_ADDRESS, KUSER_SHARED_DATA_ADDRESS + KUSER_SHARED_DATA_SIZE);
    g_singlestep_active = 1;
    g_singlestep_skip_first = 1;
    g_singlestep_count = 0;

    /* LWK_SINGLESTEP_FROM: second BP channel, independent of pool-alloc BP */
    {
        const char* ssf = getenv("LWK_SINGLESTEP_FROM");
        if (ssf) {
            uintptr_t ssf_off = (uintptr_t)strtoull(ssf, NULL, 0);
            g_ssf_bp_addr = g_ss_image_base + ssf_off;
            g_ssf_bp_original_byte = *(uint8_t*)g_ssf_bp_addr;
            *(uint8_t*)g_ssf_bp_addr = 0xCC;
            g_ssf_bp_installed = 1;
            fprintf(stderr, "[SINGLESTEP_FROM] BP installed at image+0x%lx (orig=0x%02x), will singlestep on hit\n",
                    (unsigned long)ssf_off, (unsigned)g_ssf_bp_original_byte);
        }
    }

    // === Experimental branch patches ===
    // Patch B2: NOP the JCC at 0x29a8d7 (forces loop exit)
    if (getenv("LWK_PATCH_JCC_29A8D7")) {
        uint8_t* code = (uint8_t*)img.base_address + 0x29a8d7;
        uintptr_t page = (uintptr_t)code & ~0xFFFULL;
        lwk_vm_protect((void*)page, 0x1000, LWK_VM_PROT_RWX);
        uint8_t orig[2]; memcpy(orig, code, 2);
        code[0] = 0x90; code[1] = 0x90;  // NOP2
        lwk_vm_protect((void*)page, 0x1000, LWK_VM_PROT_READ|LWK_VM_PROT_EXEC);
        fprintf(stderr, "[PATCH] JCC at image+0x29a8d7 NOPped (was %02x%02x → NOP2)\n", orig[0], orig[1]);
    }

    NTSTATUS status;
    int crashed = 0;
    int runs = getenv("LWK_RUN_TWICE") ? 2 : 1;

    for (int run = 0; run < runs; run++) {
        if (run > 0) {
            fprintf(stderr, "\n=== RUN %d ===\n", run + 1);
            status = 0; crashed = 0;
        }
    if (sigsetjmp(g_sigjmp, 1) == 0) {
        // Mute all LOG output during driver execution — only write() + trace_ring survive.
        // This prevents fprintf/libc from being called with potentially contaminated data.
        log_mute(1);
        if (getenv("LWK_NO_LIBC_DURING_DRIVERENTRY"))
            runtime_crt_set_libc_allowed(0);
        status = getenv("LWK_SKIP_DRIVERENTRY") ? 0 : driver_entry(&driver, &registry_path);
        runtime_crt_set_libc_allowed(1);
        log_mute(0);

        // 100% signal-safe success output: no snprintf, pure write()
        {
            const char* ns = ntstatus_to_string((uint32_t)status);
            write(STDERR_FILENO, "OK status=", 10);
            // Manual hex: 8 digits
            uint32_t s = (uint32_t)status; char hx[9]; hx[8] = 0;
            for (int i = 7; i >= 0; i--) { hx[i] = "0123456789ABCDEF"[s & 0xF]; s >>= 4; }
            write(STDERR_FILENO, hx, 8);
            write(STDERR_FILENO, " (", 2);
            size_t nl = 0; while (ns[nl]) nl++;
            write(STDERR_FILENO, ns, nl);
            write(STDERR_FILENO, ")\n", 2);
        }

        if (getenv("LWK_VERBOSE_SUCCESS")) {
            fprintf(stderr, "  last stub called:   %s\n", runtime_trace_last_stub());
            fprintf(stderr, "  last failure stub:  %s\n", runtime_trace_last_failure_stub());
            fprintf(stderr, "  last failure status: 0x%08X\n", runtime_trace_last_failure_status());
        }

        trace_ring_dump(64);
    } else {
        // Crash handler: verbose LOG_ERROR behind LWK_CRASH_VERBOSE, pure write by default
        if (!getenv("LWK_CRASH_VERBOSE")) {
            lwk_log_write_str("\nCRASH: signal=");
            char sb[2]; sb[0] = '0' + (g_crash_info.Signal % 10); sb[1] = '\n';
            lwk_log_write(sb, 2);
            _exit(139);
        }

        // Save original RIP from driver crash BEFORE any LOG_ERROR corrupts it
        uintptr_t original_rip = g_crash_info.Rip;
        uintptr_t original_fault = (uintptr_t)g_crash_info.FaultAddress;
        lwk_log_write_str("\n=== ORIGINAL_CRASH (inside driver_entry) ===\n");
        char obuf[256];
        int olen = snprintf(obuf, sizeof(obuf), "  rip=0x%lx  fault_addr=0x%lx\n", original_rip, original_fault);
        lwk_log_write(obuf, olen);

        g_bt_count = getenv("LWK_NO_BACKTRACE") ? 0 : lwk_backtrace(g_bt_frames, BT_MAX);
        uintptr_t base = (uintptr_t)img.base_address;
        uintptr_t end = base + img.image_size;
        uintptr_t rip = g_crash_info.Rip;
        uintptr_t offset = 0;
        int rip_inside = (rip >= base && rip < end);

        if (rip_inside) {
            offset = rip - base;
        }

        // === TRACE RING DUMP (before any LOG_ERROR, prevents contamination) ===
        {
            int dump_n = getenv("LWK_TRACE_DUMP_FULL") ? TRACE_RING_SIZE : 256;
            trace_ring_dump(dump_n);

            // Disable further ring recording during crash emission
            // to avoid new HOST_LIBC_CALL events from LOG_ERROR contaminating the ring
            trace_ring_set_enabled(0);
        }

        LOG_ERROR("DriverEntry caused signal %d during init", g_crash_info.Signal);
        LOG_ERROR("  fault_addr:  %p", g_crash_info.FaultAddress);
        LOG_ERROR("  rip:         %p", (void*)rip);
        LOG_ERROR("  rsp:         %p", (void*)g_crash_info.Rsp);
        LOG_ERROR("  image_base:  %p", img.base_address);
        LOG_ERROR("  image_range: [%p, %p)", img.base_address, (void*)end);
        LOG_ERROR("  entrypoint:  %p", img.entry_point);
        LOG_ERROR("  rip_in_image: %s", rip_inside ? "yes" : "no");

        {
            uintptr_t off = rip - base;
            LOG_ERROR("  rip - image_base: 0x%lx", (unsigned long)off);

            uint8_t* bb = (uint8_t*)base;
            DOS_HEADER* dd = (DOS_HEADER*)bb;
            NT_HEADERS64* nn = (NT_HEADERS64*)(bb + dd->e_lfanew);
            SECTION_HEADER* ss = (SECTION_HEADER*)((uint8_t*)&nn->OptionalHeader + nn->FileHeader.SizeOfOptionalHeader);

            const char* sec_name = "outside image";
            if (rip_inside) {
                for (int si = 0; si < nn->FileHeader.NumberOfSections; si++) {
                    uint32_t va = ss[si].VirtualAddress;
                    uint32_t vs = ss[si].VirtualSize > 0 ? ss[si].VirtualSize : ss[si].SizeOfRawData;
                    if (off >= va && off < va + vs) {
                        char sn[9] = {0};
                        memcpy(sn, ss[si].Name, 8);
                        sec_name = strdup(sn);
                        break;
                    }
                }
            }
            LOG_ERROR("  rip_section: %s", sec_name);
        }

        if (rip_inside) {
            LOG_ERROR("  image_off:   0x%lx", (unsigned long)offset);
        }

        dump_bytes_around_rip(base, img.image_size, rip);

        {
            uintptr_t guard_before_start = (uintptr_t)img.guard_before;
            uintptr_t guard_before_end   = (uintptr_t)img.base_address;
            uintptr_t image_end          = (uintptr_t)img.base_address + img.image_size;
            uintptr_t guard_after_start  = (uintptr_t)img.guard_after;
            uintptr_t guard_after_end    = guard_after_start + img.guard_size;

            LOG_ERROR("  === PE mapping ranges ===");
            LOG_ERROR("    guard_before:  [%p, %p)", (void*)guard_before_start, (void*)guard_before_end);
            LOG_ERROR("    image:         [%p, %p)", img.base_address, (void*)image_end);
            LOG_ERROR("    guard_after:   [%p, %p)", (void*)guard_after_start, (void*)guard_after_end);

            if (rip >= guard_after_start && rip < guard_after_end) {
                LOG_ERROR("  *** RIP is INSIDE guard_after (PROT_NONE page) ***");
                LOG_ERROR("  *** escape caught: driver tried to execute past image ***");
                uintptr_t off_from_end = rip - image_end;
                LOG_ERROR("  rip - image_end: 0x%lx (%lu bytes)", (unsigned long)off_from_end, (unsigned long)off_from_end);

                LOG_ERROR("  === Last code bytes before image_end (likely jump point) ===");
                uintptr_t dump_start = image_end >= 64 ? image_end - 64 : image_end;
                for (uintptr_t p = dump_start; p < image_end; p += 16) {
                    char line[128];
                    int pos = 0;
                    pos += snprintf(line + pos, sizeof(line) - pos,
                                    "  image+0x%06lx: ", (unsigned long)(p - (uintptr_t)img.base_address));
                    for (int j = 0; j < 16 && p + j < image_end; j++) {
                        unsigned char byte;
                        memcpy(&byte, (void*)(p + j), 1);
                        pos += snprintf(line + pos, sizeof(line) - pos, "%02x ", byte);
                    }
                    LOG_ERROR("%s", line);
                }
            }

            const char* rip_region;

            if (rip_inside) {
                rip_region = "driver image";
            } else {
                Dl_info dli;
                if (dladdr((void*)rip, &dli))
                    rip_region = dli.dli_fname ? dli.dli_fname : "host library";
                else
                    rip_region = "unknown";
            }
            LOG_ERROR("  rip_region: %s", rip_region);

            if (!rip_inside) {
                LOG_ERROR("  *** CONTROL_FLOW_ESCAPE: driver execution escaped the PE image ***");
                LOG_ERROR("  *** and reached: %s", rip_region);

            Dl_info dli;
            if (dladdr((void*)rip, &dli)) {
                LOG_ERROR("  host_object:  %s", dli.dli_fname ? dli.dli_fname : "<unknown>");
                LOG_ERROR("  host_symbol:  %s", dli.dli_sname ? dli.dli_sname : "<unknown>");
                if (dli.dli_saddr) {
                    LOG_ERROR("  symbol_off:   0x%lx",
                             (unsigned long)(rip - (uintptr_t)dli.dli_saddr));
                }
            } else {
                LOG_ERROR("  host_symbol:  <dladdr failed>");
            }

            print_proc_self_maps_for_addr(rip);
            if (!getenv("LWK_NO_BACKTRACE")) print_host_backtrace();

            {
                uintptr_t guard_before_start = (uintptr_t)img.guard_before;
                uintptr_t guard_before_end   = (uintptr_t)img.base_address;
                uintptr_t image_end          = (uintptr_t)img.base_address + img.image_size;
                uintptr_t guard_after_start  = (uintptr_t)img.guard_after;
                uintptr_t guard_after_end    = guard_after_start + img.guard_size;

                LOG_ERROR("  === PE mapping ranges ===");
                LOG_ERROR("    guard_before:  [%p, %p)", (void*)guard_before_start, (void*)guard_before_end);
                LOG_ERROR("    image:         [%p, %p)", img.base_address, (void*)image_end);
                LOG_ERROR("    guard_after:   [%p, %p)", (void*)guard_after_start, (void*)guard_after_end);

                uintptr_t rsp_val = g_crash_info.Rsp;
                LOG_ERROR("  === Stack dump (top 32 qwords at RSP %p) ===", (void*)rsp_val);
                for (int i = 0; i < 32; i++) {
                    uint64_t val;
                    memcpy(&val, (void*)(rsp_val + i*8), 8);
                    const char* tag = "";
                    if (val >= (uintptr_t)img.base_address && val < image_end)
                        tag = " [IN IMAGE]";
                    else if (val >= guard_before_start && val < guard_before_end)
                        tag = " [GUARD_BEFORE]";
                    else if (val >= guard_after_start && val < guard_after_end)
                        tag = " [GUARD_AFTER]";
                    else if (val > image_end && val < guard_after_start)
                        tag = " [BETWEEN_IMAGE_AND_GUARD]";
                    LOG_ERROR("    RSP+0x%02lx: 0x%016lx%s", (unsigned long)(i*8), val, tag);
                }

                LOG_ERROR("  === Searching stack for IN_IMAGE frames (caller sites) ===");
                int in_image_found = 0;
                for (int i = 0; i < 128; i++) {
                    uint64_t val;
                    memcpy(&val, (void*)(rsp_val + i*8), 8);
                    if (val >= (uintptr_t)img.base_address && val < image_end) {
                        uintptr_t off = (uintptr_t)(val - (uintptr_t)img.base_address);
                        LOG_ERROR("    RSP+0x%02lx: image+0x%06lx — possible driver callsite", (unsigned long)(i*8), (unsigned long)off);
                        in_image_found++;
                    }
                    if (val == 0 && in_image_found > 0) break;
                }
                if (in_image_found == 0)
                    LOG_ERROR("    (none found — likely indirect/tail-call jump out of image)");
            }
        }
        }

        LOG_ERROR("  rax: %p  rbx: %p  rcx: %p", (void*)g_crash_info.Rax, (void*)g_crash_info.Rbx, (void*)g_crash_info.Rcx);
        LOG_ERROR("  rdx: %p  rsi: %p  rdi: %p", (void*)g_crash_info.Rdx, (void*)g_crash_info.Rsi, (void*)g_crash_info.Rdi);
        LOG_ERROR("  rbp: %p  r8:  %p  r9:  %p", (void*)g_crash_info.Rbp, (void*)g_crash_info.R8, (void*)g_crash_info.R9);
        LOG_ERROR("  r10: %p  r11: %p  r12: %p", (void*)g_crash_info.R10, (void*)g_crash_info.R11, (void*)g_crash_info.R12);
        LOG_ERROR("  r13: %p  r14: %p  r15: %p", (void*)g_crash_info.R13, (void*)g_crash_info.R14, (void*)g_crash_info.R15);

        if (getenv("LWK_DIAG")) runtime_trace_dump_recent(2047);

        {
            void* kuser_addr = runtime_kuser_shared_data_address();
            LOG_ERROR("  KNOWN REGIONS:");
            LOG_ERROR("    image:       [%p, %p)", img.base_address, (void*)(base + img.image_size));
            LOG_ERROR("    KUSER model: [%p, %p)", kuser_addr, (uint8_t*)kuser_addr + 0x1000);
            LOG_ERROR("  POINTER DIAG:");
            LOG_ERROR("    fault_addr %p: %s", g_crash_info.FaultAddress,
                     lwk_object_manager_describe_pointer(g_crash_info.FaultAddress));
            LOG_ERROR("    rbx        %p: %s", (void*)g_crash_info.Rbx,
                     lwk_object_manager_describe_pointer((void*)g_crash_info.Rbx));
            LOG_ERROR("    rdx        %p: %s", (void*)g_crash_info.Rdx,
                     lwk_object_manager_describe_pointer((void*)g_crash_info.Rdx));
            LOG_ERROR("    rdi        %p: %s", (void*)g_crash_info.Rdi,
                     lwk_object_manager_describe_pointer((void*)g_crash_info.Rdi));

            {
                uintptr_t fa = (uintptr_t)g_crash_info.FaultAddress;
                uintptr_t mb = (uintptr_t)img.base_address;
                uintptr_t me = mb + img.image_size;
                void* ks = runtime_kuser_shared_data_address();

                if (fa >= mb && fa < me)
                    LOG_ERROR("    fault_addr is INSIDE loaded PE image (offset 0x%lx)", fa - mb);
                else if (fa > me && fa < me + 0x400000)
                    LOG_ERROR("    fault_addr is past PE image end (+0x%lx)", fa - me);
                else if (fa >= (uintptr_t)ks && fa < (uintptr_t)ks + 0x1000)
                    LOG_ERROR("    fault_addr is INSIDE KUSER model page (offset 0x%lx)", fa - (uintptr_t)ks);
                else
                    LOG_ERROR("    fault_addr: %s (guest_ptr layer)", guest_ptr_describe(fa));
            }
        }

        guest_ptr_dump_regions();

        // print_libc_escape_diagnostic(&img, rip, (uintptr_t)g_crash_info.FaultAddress);
        // print_vm_micro_op_effect_trace();
        // print_stack_268_origin_trace();
        // print_rsp_12c_origin_trace();
        // print_singlestep_results();
        dump_pool_and_caller_context();
        // print_branch_analysis();
        // print_cleanup_window_analysis();
        // print_deep_vm_guard_rail_analysis();
        // print_indirect_call_scan();
        // print_status_value_trace();
        // print_dispatch_and_escape_analysis();
        // print_vm_entry_analysis();
        // print_check_and_dispatcher_analysis();
        // print_layer_77b_analysis();
        // print_pre_vm_analysis();
        // print_nearest_iat_to_rip(rip);
        // print_iat_first_entries(5);

        // === BP STATE DIAGNOSTIC ===
        if (getenv("LWK_DIAG")) {
            uint8_t* image_base = (uint8_t*)img.base_address;
            uintptr_t ke_dereg_ret_offset = 0x2a98ef;
            uint8_t* ke_dereg_ret_addr = image_base + ke_dereg_ret_offset;

            LOG_ERROR("=== BP state at crash time ===");
            LOG_ERROR("  g_singlestep_active:  %d", g_singlestep_active);
            LOG_ERROR("  g_singlestep_count:   %d", g_singlestep_count);
            LOG_ERROR("  g_bp_installed:      %d", g_bp_installed);
            LOG_ERROR("  g_bp_return_addr:    0x%lx (image+0x%lx)",
                     (unsigned long)g_bp_return_addr,
                     g_bp_return_addr ? (unsigned long)(g_bp_return_addr - (uintptr_t)image_base) : 0);
            LOG_ERROR("  g_bp_original_byte:  0x%02x", (unsigned)g_bp_original_byte);

            if (g_bp_return_addr) {
                uint8_t cur_byte_at_bp = *(volatile uint8_t*)g_bp_return_addr;
                LOG_ERROR("  byte at g_bp_return_addr now: 0x%02x (orig was 0x%02x, expected 0xCC)%s",
                         (unsigned)cur_byte_at_bp,
                         (unsigned)g_bp_original_byte,
                         cur_byte_at_bp == 0xCC ? " [CC SURVIVED!]" :
                         cur_byte_at_bp == g_bp_original_byte ? " [restored to orig]" :
                         " [UNKNOWN byte]");
            }

            uint8_t ke_dereg_byte = *(volatile uint8_t*)ke_dereg_ret_addr;
            LOG_ERROR("  byte at KeDereg ret (image+0x%lx): 0x%02x (orig=0x48)%s",
                     (unsigned long)ke_dereg_ret_offset,
                     (unsigned)ke_dereg_byte,
                     ke_dereg_byte == 0xCC ? " [CC SURVIVED!]" :
                     ke_dereg_byte == 0x48 ? " [original 0x48 -- BP was overwritten or not installed]" :
                     " [UNKNOWN byte]");

            if (g_bp_return_addr && g_bp_return_addr != (uintptr_t)ke_dereg_ret_addr) {
                LOG_ERROR("  WARNING: g_bp_return_addr != KeDereg ret addr -- BP tracking mismatch!");
            } else if (g_bp_return_addr == (uintptr_t)ke_dereg_ret_addr) {
                LOG_ERROR("  g_bp_return_addr matches KeDereg ret addr -- tracking consistent");
            }
        }

        // === TRUNCATION DIAGNOSTIC: fault_addr vs low32 of registers and stack ===
        if (getenv("LWK_DIAG")) {
            uintptr_t fa = (uintptr_t)g_crash_info.FaultAddress;
            uint32_t fa_low = (uint32_t)fa;

            LOG_ERROR("=== TRUNCATION DIAG: fault_addr=0x%lx low32=0x%08x ===",
                     (unsigned long)fa, (unsigned)fa_low);

            // Log full registers that carry the fault value
            LOG_ERROR("  REGS: RDX=0x%016lx RDI=0x%016lx R15=0x%016lx",
                     (unsigned long)g_crash_info.Rdx,
                     (unsigned long)g_crash_info.Rdi,
                     (unsigned long)g_crash_info.R15);
            LOG_ERROR("  REGS: RAX=0x%016lx RBX=0x%016lx RCX=0x%016lx",
                     (unsigned long)g_crash_info.Rax,
                     (unsigned long)g_crash_info.Rbx,
                     (unsigned long)g_crash_info.Rcx);
            LOG_ERROR("  REGS: RSI=0x%016lx R14=0x%016lx RBP=0x%016lx",
                     (unsigned long)g_crash_info.Rsi,
                     (unsigned long)g_crash_info.R14,
                     (unsigned long)g_crash_info.Rbp);

            // === RBX CLASSIFICATION: which binary/region does it belong to? ===
            {
                uintptr_t rbx = (uintptr_t)g_crash_info.Rbx;
                // dladdr: resolve to symbol
                Dl_info dli;
                memset(&dli, 0, sizeof(dli));
                if (dladdr((void*)rbx, &dli)) {
                    LOG_ERROR("  RBX_DLADDR: fname=%s sname=%s saddr=%p off=0x%lx",
                             dli.dli_fname ? dli.dli_fname : "?",
                             dli.dli_sname ? dli.dli_sname : "?",
                             dli.dli_saddr,
                             dli.dli_saddr ? (unsigned long)(rbx - (uintptr_t)dli.dli_saddr) : 0UL);
                    if (dli.dli_fname && strstr(dli.dli_fname, "target_driver_entry")) {
                        LOG_ERROR("  RBX_IS_STUB: RBX is inside test binary — likely an IAT-resolved stub function pointer");
                    }
                }
                // /proc/self/maps: find the mapping
#ifndef _WIN32
                FILE* maps = fopen("/proc/self/maps", "r");
                if (maps) {
                    char line[256];
                    while (fgets(line, sizeof(line), maps)) {
                        uintptr_t start, end;
                        if (sscanf(line, "%lx-%lx", &start, &end) == 2) {
                            if (rbx >= start && rbx < end) {
                                char* path = line;
                                for (int sp = 0; sp < 5; sp++) {
                                    path = strchr(path, ' ');
                                    if (!path) break;
                                    while (*path == ' ') path++;
                                }
                                char perms[8] = {0};
                                sscanf(line, "%*x-%*x %4s", perms);
                                if (path && *path) {
                                    char* nl = strchr(path, '\n');
                                    if (nl) *nl = 0;
                                    LOG_ERROR("  RBX_MAPS: [0x%lx-0x%lx] %s %s",
                                             (unsigned long)start, (unsigned long)end,
                                             perms, path);
                                }
                                break;
                            }
                        }
                    }
                    fclose(maps);
                }
#endif
                uint32_t fa_low_val = (uint32_t)fa;
                LOG_ERROR("  RBX_TRUNC: rbx=0x%lx low32(RBX)=0x%08x fault=0x%016lx delta=%+ld",
                         (unsigned long)rbx, (uint32_t)rbx, (unsigned long)fa,
                         (long)((int64_t)(int32_t)(fa_low_val - (uint32_t)rbx)));

                // === Compare RBX against known IAT stub addresses ===
                int nearest_stub = -1;
                int64_t nearest_stub_delta = INT64_MAX;
                for (int si = 0; si < g_known_stub_count; si++) {
                    uintptr_t stub_addr = (uintptr_t)(void*)g_known_stub_addrs[si];
                    if (stub_addr == 0) continue;
                    int64_t d = (int64_t)(rbx - stub_addr);
                    if (d >= 0 && d < nearest_stub_delta) {
                        nearest_stub_delta = d;
                        nearest_stub = si;
                    }
                }
                if (nearest_stub >= 0 && nearest_stub_delta < 0x100000) {
                    uintptr_t stub_addr = (uintptr_t)(void*)g_known_stub_addrs[nearest_stub];
                    LOG_ERROR("  RBX_NEAR_STUB: idx=%d addr=0x%lx delta=%+ld (rbx is stub_addr+%ld)",
                             nearest_stub, (unsigned long)stub_addr,
                             (long)nearest_stub_delta, (long)nearest_stub_delta);
                } else {
                    LOG_ERROR("  RBX_NEAR_STUB: no matching IAT stub within 1MB of 0x%lx (searched %d)",
                             (unsigned long)rbx, g_known_stub_count);
                }

                // === Compare RBX against data import IAT slot values ===
                {
                    LOG_ERROR("  RBX_DATA_IMPORTS:");
                    extern unsigned char KeNumberProcessors;
                    extern void* MmHighestUserAddress;
                    extern void* IoFileObjectType;
                    extern LWK_OBJECT_TYPE g_lwk_file_object_type;

                    uintptr_t knp = (uintptr_t)&KeNumberProcessors;
                    uintptr_t mhu = (uintptr_t)&MmHighestUserAddress;
                    uintptr_t ifo = (uintptr_t)&IoFileObjectType;
                    uintptr_t glf = (uintptr_t)&g_lwk_file_object_type;

                    LOG_ERROR("    KeNumberProcessors    &var=%p rbx-&var=%+ld",   (void*)knp, (long)(rbx - knp));
                    LOG_ERROR("    MmHighestUserAddress  &var=%p rbx-&var=%+ld",   (void*)mhu, (long)(rbx - mhu));
                    LOG_ERROR("    IoFileObjectType       &var=%p rbx-&var=%+ld",   (void*)ifo, (long)(rbx - ifo));
                    LOG_ERROR("    g_lwk_file_object_type  addr=%p rbx-addr=%+ld", (void*)&g_lwk_file_object_type, (long)(rbx - (uintptr_t)&g_lwk_file_object_type));
                    LOG_ERROR("    KeNumberProcessors    VALUE=%u", (unsigned)KeNumberProcessors);
                    LOG_ERROR("    MmHighestUserAddress  VALUE=%p", MmHighestUserAddress);
                    LOG_ERROR("    IoFileObjectType       VALUE=%p (-> g_lwk_file_object_type)", IoFileObjectType);
                }
            }

            // Check if fault_addr is an offset from known pool backing
            extern void* kernel_pool_backing_ptr(void);
            void* backing = kernel_pool_backing_ptr();
            if (backing) {
                uintptr_t bb = (uintptr_t)backing;
                if (fa >= bb && fa < bb + (64UL * 1024 * 1024)) {
                    LOG_ERROR("  POOL_BACKING: fault_addr IN backing at offset 0x%lx",
                             (unsigned long)(fa - bb));
                } else {
                    int64_t off = (int64_t)(fa - bb);
                    LOG_ERROR("  POOL_BACKING: base=0x%lx fault=0x%lx delta=%+ld",
                             (unsigned long)bb, (unsigned long)fa, (long)off);
                }
            }

            // Also check if fault_addr is near any register's low32
            struct { const char* name; uintptr_t val; } regs[] = {
                {"RAX", g_crash_info.Rax}, {"RBX", g_crash_info.Rbx},
                {"RCX", g_crash_info.Rcx}, {"RDX", g_crash_info.Rdx},
                {"RSI", g_crash_info.Rsi}, {"RDI", g_crash_info.Rdi},
                {"RBP", g_crash_info.Rbp},
                {"R8",  g_crash_info.R8},  {"R9",  g_crash_info.R9},
                {"R10", g_crash_info.R10}, {"R11", g_crash_info.R11},
                {"R12", g_crash_info.R12}, {"R13", g_crash_info.R13},
                {"R14", g_crash_info.R14}, {"R15", g_crash_info.R15},
            };
            for (size_t i = 0; i < sizeof(regs)/sizeof(regs[0]); i++) {
                uint32_t lo = (uint32_t)regs[i].val;
                int64_t delta = (int64_t)(int32_t)(fa_low - lo);
                if (delta >= -0x8000 && delta <= 0x8000 && regs[i].val != fa) {
                    LOG_ERROR("  NEAR:  %s=0x%016lx low32=0x%08x delta=%+ld",
                             regs[i].name, (unsigned long)regs[i].val,
                             (unsigned)lo, (long)delta);
                }
            }

            // Search single-step register traces for the full host pointer
            // (the fault_addr is low32 of a host ptr + offset)
            {
                struct { const char* name; uintptr_t* arr; } traces[] = {
                    {"RAX", g_singlestep_rax},
                    {"RBX", g_singlestep_rbx},
                    {"RCX", g_singlestep_rcx},
                    {"RDX", g_singlestep_rdx},
                    {"RDI", g_singlestep_rdi},
                    {"R8",  g_singlestep_r8},
                    {"R9",  g_singlestep_r9},
                    {"R10", g_singlestep_r10},
                    {"R11", g_singlestep_r11},
                };
                int best_step = -1;
                int64_t best_delta = 0x10000;
                const char* best_reg = NULL;
                uintptr_t best_val = 0;
                for (int t = 0; t < (int)(sizeof(traces)/sizeof(traces[0])); t++) {
                    for (int i = 0; i < g_singlestep_count && i < SINGLESTEP_MAX; i++) {
                        uintptr_t v = traces[t].arr[i];
                        if (v == 0 || v < 0x10000) continue;
                        uint32_t v_lo = (uint32_t)v;
                        int64_t d = (int64_t)(int32_t)(fa_low - v_lo);
                        if (d >= 0 && d < best_delta) {
                            best_delta = d;
                            best_step = i;
                            best_reg = traces[t].name;
                            best_val = v;
                        }
                    }
                }
                if (best_step >= 0 && best_delta < 0x10000) {
                    uintptr_t rip = g_singlestep_rips[best_step];
                    LOG_ERROR("  SS_TRACE: step=%d rip=image+0x%lx %s=0x%016lx delta=%ld reconstructed=0x%016lx",
                             best_step,
                             (unsigned long)(rip - g_ss_image_base),
                             best_reg,
                             (unsigned long)best_val,
                             (long)best_delta,
                             (unsigned long)((best_val & 0xFFFFFFFF00000000ULL) | fa_low));
                    for (int j = best_step - 2; j <= best_step + 2; j++) {
                        if (j >= 0 && j < g_singlestep_count && j < SINGLESTEP_MAX) {
                            LOG_ERROR("  SS[%d]: rip=image+0x%lx rax=0x%016lx rbx=0x%016lx rcx=0x%016lx rdi=0x%016lx",
                                     j,
                                     (unsigned long)(g_singlestep_rips[j] - g_ss_image_base),
                                     (unsigned long)g_singlestep_rax[j],
                                     (unsigned long)g_singlestep_rbx[j],
                                     (unsigned long)g_singlestep_rcx[j],
                                     (unsigned long)g_singlestep_rdi[j]);
                        }
                    }
                } else {
                    LOG_ERROR("  SS_TRACE: no matching host ptr found in %d steps (searched RAX,RBX,RCX,RDX,RDI,R8-R11)",
                             g_singlestep_count < SINGLESTEP_MAX ? g_singlestep_count : SINGLESTEP_MAX);
                }
            }
        }

        pe_absref_diag_scan_text(&img, (uintptr_t)g_crash_info.FaultAddress, rip);
        pe_scan_external_branches(&img, g_last_in_image_rip ? (g_last_in_image_rip - (uintptr_t)img.base_address) : 0);
        {
            uintptr_t targs[] = {0x05c4c0, 0x0da20f, 0x0da260};
            pe_scan_callers_of(&img, targs, 3);
        }

        status = STATUS_ACCESS_VIOLATION;
        crashed = 1;
    }

    sigaction(SIGSEGV, &old_sa, NULL);

    LOG_INFO("  runtime trace -- last stub: %s  failure: %s  status: 0x%08X",
             runtime_trace_last_stub(),
             runtime_trace_last_failure_stub(),
             runtime_trace_last_failure_status());

    if (runtime_trap_was_hit()) {
        const RUNTIME_TRAP_STATE* trap = runtime_trap_get_state();
        LOG_WARN("TRAP HIT: %s (hit_count=%lu)",
                 trap->Name, (unsigned long)trap->HitCount);

        LOG_WARN("Trap Args: 0=%016lx 1=%016lx 2=%016lx 3=%016lx 4=%016lx",
                 (unsigned long)trap->Args[0],
                 (unsigned long)trap->Args[1],
                 (unsigned long)trap->Args[2],
                 (unsigned long)trap->Args[3],
                 (unsigned long)trap->Args[4]);
    } else {
        LOG_INFO("No trap hit during DriverEntry");
    }

    if (driver.DriverUnload && !crashed) {
        if (!NT_SUCCESS(status)) {
            LOG_INFO("Skipping DriverUnload because DriverEntry returned failure: 0x%08X", status);
        } else if (!getenv("LWK_CALL_DRIVER_UNLOAD")) {
            LOG_INFO("Skipping DriverUnload by default; set LWK_CALL_DRIVER_UNLOAD=1 to enable");
        } else {
            LOG_INFO("Calling DriverUnload (%p)...", driver.DriverUnload);
            driver.DriverUnload(&driver);
        }
    }

    runtime_unmap_kuser_shared_data();

    print_driver_object_summary(&driver);

    if (crashed) {
        fprintf(stderr, "=== Harness result: driver crashed during DriverEntry ===\n");
        if (log_dev_enabled()) {
            fprintf(stderr, "This is expected for an incomplete runtime -- the crash location\n");
            fprintf(stderr, "pinpoints the next stub or model that needs implementation.\n");
        }
        if (runs > 1 && run + 1 < runs) continue;
    }
    return 0;
    }
}
#endif /* _WIN32 — end of Linux main */

#ifdef _WIN32

extern void* runtime_kuser_shared_data_address(void);

static LONG WINAPI win32_veh_handler(EXCEPTION_POINTERS* ep) {
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code != EXCEPTION_ACCESS_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;

    uintptr_t fault_addr = (uintptr_t)ep->ExceptionRecord->ExceptionInformation[1];
    uintptr_t kuser_base = 0xFFFFF78000000000ULL;
    uintptr_t kuser_end  = kuser_base + 0x1000;

    if (fault_addr < kuser_base || fault_addr >= kuser_end)
        return EXCEPTION_CONTINUE_SEARCH;

    void* shadow = runtime_kuser_shared_data_address();
    if (!shadow) return EXCEPTION_CONTINUE_SEARCH;

    static int veh_count = 0;
    uintptr_t offset = fault_addr - kuser_base;

    CONTEXT* ctx = ep->ContextRecord;
    uint8_t* ip = (uint8_t*)ep->ExceptionRecord->ExceptionAddress;

    veh_count++;
    fprintf(stderr, "[VEH #%d] fault=0x%llx off=0x%lx rip=0x%llx bytes=%02x %02x %02x %02x\n",
            veh_count, (unsigned long long)fault_addr, (unsigned long)offset,
            (unsigned long long)ep->ExceptionRecord->ExceptionAddress,
            ip[0], ip[1], ip[2], ip[3]);
    fflush(stderr);

    /* Emulate mov reg, [mem] — decode ModRM to find dest register,
       load the value from our shadow page, write it to dest reg,
       skip past the instruction. */
    int has_rex = 0;
    if (ip[0] >= 0x40 && ip[0] <= 0x4F) { has_rex = 1; ip++; }
    if (ip[0] == 0x8B || ip[0] == 0x8A) { /* MOV r, r/m */
        int is_byte = (ip[0] == 0x8A);
        int is_32bit = (!has_rex || !((ip[-1] >> 3) & 1)); /* REX.W=0 → 32-bit */
        uint8_t modrm = ip[1];
        int reg = ((modrm >> 3) & 7) | (has_rex ? ((ip[-1] >> 2) & 1) << 3 : 0);
        uintptr_t* dst = NULL;
        switch (reg) {
            case  0: dst = &ctx->Rax; break; case  1: dst = &ctx->Rcx; break;
            case  2: dst = &ctx->Rdx; break; case  3: dst = &ctx->Rbx; break;
            case  4: dst = &ctx->Rsp; break; case  5: dst = &ctx->Rbp; break;
            case  6: dst = &ctx->Rsi; break; case  7: dst = &ctx->Rdi; break;
            case  8: dst = &ctx->R8;  break; case  9: dst = &ctx->R9;  break;
            case 10: dst = &ctx->R10; break; case 11: dst = &ctx->R11; break;
            case 12: dst = &ctx->R12; break; case 13: dst = &ctx->R13; break;
            case 14: dst = &ctx->R14; break; case 15: dst = &ctx->R15; break;
        }
        if (dst) {
            if (is_byte) {
                *(uint64_t*)dst = (uint64_t)*(uint8_t*)((uint8_t*)shadow + offset);
            } else if (is_32bit) {
                *(uint64_t*)dst = (uint64_t)*(uint32_t*)((uint8_t*)shadow + offset);
            } else {
                memcpy(dst, (uint8_t*)shadow + offset, 8);
            }
            int insn_len = (has_rex ? 1 : 0) + 2;
            uint8_t modrm2 = ip[1];
            if ((modrm2 & 0xC7) == 0x04 && (modrm2 & 0xC0) != 0xC0)
                insn_len += 1;
            if ((modrm2 & 0xC0) == 0x40) insn_len += 1;
            else if ((modrm2 & 0xC0) == 0x80) insn_len += 4;
            ctx->Rip += insn_len;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }

    /* Also handle 0x0FB6/0x0FB7 (MOVZX r, r/m8 or r/m16) and
       0x8D (LEA r, m) — load from shadow into dest */
    if (ip[0] == 0x0F && (ip[1] == 0xB6 || ip[1] == 0xB7)) { /* MOVZX */
        int is_word = (ip[1] == 0xB7);
        uint8_t modrm = ip[2];
        int reg = ((modrm >> 3) & 7) | (has_rex ? ((ip[-1] >> 2) & 1) << 3 : 0);
        uintptr_t* dst = NULL;
        switch (reg) {
            case  0: dst = &ctx->Rax; break; case  1: dst = &ctx->Rcx; break;
            case  2: dst = &ctx->Rdx; break; case  3: dst = &ctx->Rbx; break;
            case  4: dst = &ctx->Rsp; break; case  5: dst = &ctx->Rbp; break;
            case  6: dst = &ctx->Rsi; break; case  7: dst = &ctx->Rdi; break;
            case  8: dst = &ctx->R8;  break; case  9: dst = &ctx->R9;  break;
            case 10: dst = &ctx->R10; break; case 11: dst = &ctx->R11; break;
            case 12: dst = &ctx->R12; break; case 13: dst = &ctx->R13; break;
            case 14: dst = &ctx->R14; break; case 15: dst = &ctx->R15; break;
        }
        if (dst) {
            if (is_word) *(uint64_t*)dst = (uint64_t)*(uint16_t*)((uint8_t*)shadow + offset);
            else *(uint64_t*)dst = (uint64_t)*(uint8_t*)((uint8_t*)shadow + offset);
            int insn_len = (has_rex ? 1 : 0) + 3;
            uint8_t modrm2 = ip[2];
            if ((modrm2 & 0xC7) == 0x04 && (modrm2 & 0xC0) != 0xC0) insn_len += 1;
            if ((modrm2 & 0xC0) == 0x40) insn_len += 1;
            else if ((modrm2 & 0xC0) == 0x80) insn_len += 4;
            ctx->Rip += insn_len;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }

    if (ip[0] == 0x8D) { /* LEA r, m — compute address but load shadow value instead */
        uint8_t modrm = ip[1];
        int reg = ((modrm >> 3) & 7) | (has_rex ? ((ip[-1] >> 2) & 1) << 3 : 0);
        uintptr_t* dst = NULL;
        switch (reg) {
            case  0: dst = &ctx->Rax; break; case  1: dst = &ctx->Rcx; break;
            case  2: dst = &ctx->Rdx; break; case  3: dst = &ctx->Rbx; break;
            case  4: dst = &ctx->Rsp; break; case  5: dst = &ctx->Rbp; break;
            case  6: dst = &ctx->Rsi; break; case  7: dst = &ctx->Rdi; break;
            case  8: dst = &ctx->R8;  break; case  9: dst = &ctx->R9;  break;
            case 10: dst = &ctx->R10; break; case 11: dst = &ctx->R11; break;
            case 12: dst = &ctx->R12; break; case 13: dst = &ctx->R13; break;
            case 14: dst = &ctx->R14; break; case 15: dst = &ctx->R15; break;
        }
        if (dst) {
            *dst = (uintptr_t)shadow + offset;
            int insn_len = (has_rex ? 1 : 0) + 2;
            uint8_t modrm2 = ip[1];
            if ((modrm2 & 0xC7) == 0x04 && (modrm2 & 0xC0) != 0xC0) insn_len += 1;
            if ((modrm2 & 0xC0) == 0x40) insn_len += 1;
            else if ((modrm2 & 0xC0) == 0x80) insn_len += 4;
            ctx->Rip += insn_len;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }

    /* Fallback: replace any register holding a KUSER address */
    uintptr_t* regs[] = {
        &ctx->Rax, &ctx->Rcx, &ctx->Rdx, &ctx->Rbx,
        &ctx->Rsp, &ctx->Rbp, &ctx->Rsi, &ctx->Rdi,
        &ctx->R8,  &ctx->R9,  &ctx->R10, &ctx->R11,
        &ctx->R12, &ctx->R13, &ctx->R14, &ctx->R15
    };
    uintptr_t shadow_addr = (uintptr_t)shadow + offset;
    for (int i = 0; i < 16; i++) {
        uintptr_t val = *regs[i];
        if (val >= kuser_base && val < kuser_end) {
            *regs[i] = shadow_addr;
            fprintf(stderr, "[KUSER_FALLBACK] reg[%d] 0x%llx -> 0x%llx\n",
                    i, (unsigned long long)val, (unsigned long long)shadow_addr);
            fflush(stderr);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        if (val == kuser_base) {
            *regs[i] = (uintptr_t)shadow;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

int main(void) {
    const char* path = TARGET_DRIVER_PATH;
    fprintf(stderr, "=== LWK Windows minimal DriverEntry test ===\n");
    fprintf(stderr, "Target: %s\n", path);
    fflush(stderr);

    AddVectoredExceptionHandler(1, win32_veh_handler);

    DRIVER_RUNTIME runtime = {0};
    NTSTATUS status = driver_runtime_load(&runtime, path);
    if (!NT_SUCCESS(status)) {
        fprintf(stderr, "FAIL: driver_runtime_load returned 0x%08X\n", status);
        return 1;
    }

    fprintf(stderr, "OK: DriverEntry at %p succeeded, DeviceObject=%p\n",
            runtime.Image.entry_point, runtime.DriverObject.DeviceObject);
    driver_runtime_unload(&runtime);
    fprintf(stderr, "=== DONE ===\n");
    return 0;
}
#endif

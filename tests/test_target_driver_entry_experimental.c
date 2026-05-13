#define _GNU_SOURCE
#include "pe/pe_loader.h"
#include "pe/pe_format.h"
#include "pe/import_audit.h"
#include "driver/driver_runtime.h"
#include "driver/dispatch.h"
#include "driver/log.h"
#include "nt/kuser_shared_data.h"
#include "nt/runtime_trace.h"
#include "nt/trap_stubs.h"
#include "nt/object_manager.h"
#include "nt/runtime_event_trace.h"
#include "nt/data_exports.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <setjmp.h>
#include <ucontext.h>
#include <inttypes.h>
#include <dlfcn.h>
#include <execinfo.h>

#ifndef TARGET_DRIVER_PATH
#define TARGET_DRIVER_PATH "data/drivers/target_driver.sys"
#endif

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
        LOG_INFO("  IRP_MJ_%-22s = %s",
                 n->name,
                 table[n->code] ? "registered" : "empty");
    }
}

static void print_driver_object_summary(PDRIVER_OBJECT driver) {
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

#define SINGLESTEP_MAX 25000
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
static int g_singlestep_count = 0;
static int g_singlestep_active = 0;
static int g_singlestep_skip_first = 1;
static uintptr_t g_last_in_image_rip = 0;
static uintptr_t g_first_outside_rip = 0;
static uintptr_t g_ss_image_base = 0;
static uintptr_t g_ss_image_end = 0;

static void singlestep_trap_handler(int sig, siginfo_t* info, void* ucontext) {
    if (!g_singlestep_active) return;

    ucontext_t* ctx = (ucontext_t*)ucontext;
    greg_t* r = ctx->uc_mcontext.gregs;
    uintptr_t rip = (uintptr_t)r[REG_RIP];

    if (g_bp_installed) {
        *(uint8_t*)g_bp_return_addr = g_bp_original_byte;
        g_bp_installed = 0;
        g_singlestep_skip_first = 1;
        r[REG_RIP] = g_bp_return_addr;
        r[REG_EFL] |= 0x100;
        LOG_ERROR("[BP] SIGTRAP hit at bp return_addr; restored byte, RIP set to image+0x%lx",
                 (unsigned long)(g_bp_return_addr - g_ss_image_base));
        return;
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
        g_singlestep_count++;
    }

    if (rip < g_ss_image_base || rip >= g_ss_image_end) {
        g_first_outside_rip = rip;
        g_singlestep_active = 0;
    } else {
        g_last_in_image_rip = rip;
        r[REG_EFL] |= 0x100;
    }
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
}

#define BT_MAX 64
static void* g_bt_frames[BT_MAX];
static int g_bt_count = 0;

static void print_host_backtrace(void) {
    if (g_bt_count <= 0) {
        LOG_WARN("no backtrace frames captured");
        return;
    }

    LOG_ERROR("=== Host backtrace ===");

    char** symbols = backtrace_symbols(g_bt_frames, g_bt_count);
    if (!symbols) {
        LOG_WARN("backtrace_symbols failed");
        return;
    }

    for (int i = 0; i < g_bt_count; i++) {
        LOG_ERROR("  bt[%02d]: %s", i, symbols[i]);
    }

    free(symbols);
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

    for (int i = 0; reg_names[i] != -1; i++) {
        uintptr_t rval = (uintptr_t)regs[reg_names[i]];
        if (rval >= kuser_base && rval < kuser_end) {
            uint64_t reg_offset = rval - kuser_base;
            regs[reg_names[i]] = new_addr - offset + reg_offset;
            fixed++;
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
        LOG_INFO("KUSER fault redirect: fault=0x%lx offset=0x%lx -> 0x%lx (fixed %d reg(s))",
                 (unsigned long)fault, (unsigned long)offset,
                 (unsigned long)new_addr, fixed);
        return 1;
    }

    return 0;
}

static void signal_handler(int sig, siginfo_t* info, void* ucontext) {
    write(STDERR_FILENO, "SIG\n", 4);
    g_crash_info.Signal = sig;
    g_crash_info.FaultAddress = info ? info->si_addr : NULL;
    memset(&g_crash_info.Rip, 0, sizeof(g_crash_info) - offsetof(CRASH_INFO, Rip));

    write(STDERR_FILENO, "BT\n", 3);
    g_bt_count = 0;

#if defined(__x86_64__)
    if (ucontext) {
        write(STDERR_FILENO, "CTX\n", 4);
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

        if (kuser_try_redirect_fault(info, ctx)) {
            write(STDERR_FILENO, "REDIR\n", 6);
            return;
        }
        write(STDERR_FILENO, "NOREDIR\n", 8);
    }
#endif

    write(STDERR_FILENO, "SIGLONGJMP\n", 11);
    siglongjmp(g_sigjmp, 1);
}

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

    if (pe_apply_relocations(&img) != 0) {
        LOG_ERROR("Failed to apply relocations");
        return 1;
    }

    PE_IMPORT_AUDIT_REPORT report;
    if (pe_resolve_imports_ex(&img, &report, 0) != 0) {
        LOG_ERROR("Import resolution failed");
        import_audit_print(&report);
        return 1;
    }

    import_audit_print(&report);

    LOG_INFO("Scanning and remapping absolute kernel references...");
    pe_scan_and_remap_absolute_refs(&img);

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
        LOG_WARN("audit says SafeToCallDriverEntry == false");
        LOG_WARN("continuing in EXPERIMENTAL MODE -- outcome is not guaranteed");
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

    LOG_INFO("Calling experimental DriverEntry (%p)...", driver_entry);

    g_ss_image_base = (uintptr_t)img.base_address;
    g_ss_image_end   = (uintptr_t)img.base_address + img.image_size;
    g_bp_image_base  = (uintptr_t)img.base_address;
    g_bp_image_end    = (uintptr_t)img.base_address + img.image_size;
    g_singlestep_active = 1;
    g_singlestep_skip_first = 1;
    g_singlestep_count = 0;

    NTSTATUS status;
    int crashed = 0;
    if (sigsetjmp(g_sigjmp, 1) == 0) {
        status = driver_entry(&driver, &registry_path);
        LOG_INFO("DriverEntry returned: 0x%08X (%s)",
                 status, ntstatus_to_string(status));
        LOG_INFO("  last stub called:   %s", runtime_trace_last_stub());
        LOG_INFO("  last failure stub:  %s", runtime_trace_last_failure_stub());
        LOG_INFO("  last failure status: 0x%08X", runtime_trace_last_failure_status());
    } else {
        g_bt_count = backtrace(g_bt_frames, BT_MAX);
        uintptr_t base = (uintptr_t)img.base_address;
        uintptr_t end = base + img.image_size;
        uintptr_t rip = g_crash_info.Rip;
        uintptr_t offset = 0;
        int rip_inside = (rip >= base && rip < end);

        if (rip_inside) {
            offset = rip - base;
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
            print_host_backtrace();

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

        runtime_trace_dump_recent(100);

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
                else if ((fa & 0xFFFF000000000000) == 0 && fa > 0x10000)
                    LOG_ERROR("    fault_addr looks like unrelocated kernel/user addr (Windows VA 0x%08lx?)",
                             (unsigned long)(fa & 0xFFFFFFFF));
            }
        }

        print_libc_escape_diagnostic(&img, rip, (uintptr_t)g_crash_info.FaultAddress);
        print_singlestep_results();
        dump_pool_and_caller_context();
        print_nearest_iat_to_rip(rip);
        print_iat_first_entries(5);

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
        LOG_WARN("=== Harness result: driver crashed during DriverEntry ===");
        LOG_INFO("This is expected for an incomplete runtime -- the crash location");
        LOG_INFO("pinpoints the next stub or model that needs implementation.");
        return 0;
    }

    if (NT_SUCCESS(status)) {
        LOG_INFO("=== Harness PASS ===");
        LOG_INFO("DriverEntry completed successfully without crashing the host process");
    } else {
        LOG_INFO("=== Harness result: DriverEntry completed but returned failure ===");
        LOG_INFO("DriverEntry returned: 0x%08X (%s)", status, ntstatus_to_string(status));
        LOG_INFO("This is expected -- stubs returning controlled failures cause this.");
        LOG_INFO("The driver ran without crashing, which is the current goal.");
    }

    return 0;
}

#include "nt/platform/platform.h"

#ifdef _WIN32

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <setjmp.h>
#include "driver/driver_entry_env.h"
#include "nt/kuser_shared_data.h"
#include <string.h>

/* ================================================================
 * Memory (stub — not functional yet)
 * ================================================================ */

void* lwk_vm_map(void* addr, size_t length, int prot, int flags) {
    DWORD flProtect = PAGE_READWRITE;
    if      (prot == LWK_VM_PROT_NONE)  flProtect = PAGE_NOACCESS;
    else if (prot == LWK_VM_PROT_READ)  flProtect = PAGE_READONLY;
    else if (prot == LWK_VM_PROT_RW)    flProtect = PAGE_READWRITE;
    else if (prot == LWK_VM_PROT_RWX)   flProtect = PAGE_EXECUTE_READWRITE;
    else if (prot == (LWK_VM_PROT_READ|LWK_VM_PROT_EXEC)) flProtect = PAGE_EXECUTE_READ;
    DWORD allocType = MEM_COMMIT | MEM_RESERVE;
    if (flags & LWK_VM_MAP_FIXED)         allocType |= 0; /* MEM_COMMIT | MEM_RESERVE with addr != NULL implies fixed */
    if (flags & LWK_VM_MAP_FIXED_NOREPLACE) allocType |= 0; /* same as fixed on Windows */
    return VirtualAlloc(addr, length, allocType, flProtect);
}

int lwk_vm_protect(void* addr, size_t length, int prot) {
    DWORD flNewProtect = PAGE_READWRITE;
    if      (prot == LWK_VM_PROT_NONE)  flNewProtect = PAGE_NOACCESS;
    else if (prot == LWK_VM_PROT_READ)  flNewProtect = PAGE_READONLY;
    else if (prot == LWK_VM_PROT_RW)    flNewProtect = PAGE_READWRITE;
    else if (prot == LWK_VM_PROT_RWX)   flNewProtect = PAGE_EXECUTE_READWRITE;
    else if (prot == (LWK_VM_PROT_READ|LWK_VM_PROT_EXEC)) flNewProtect = PAGE_EXECUTE_READ;
    DWORD old;
    return VirtualProtect(addr, length, flNewProtect, &old) ? 0 : -1;
}

int lwk_vm_unmap(void* addr, size_t length) {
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

/* Windows-specific crash capture and status watch (stubs) */
static LONG WINAPI state_watch_veh(EXCEPTION_POINTERS* ep); /* forward */

static LONG WINAPI lwk_crash_veh(EXCEPTION_POINTERS* ep) {
    return state_watch_veh(ep);
}

/* Restored from the previous harness: VEH that emulates canonical KUSER
 * accesses (KUSER_SHARED_DATA_ADDRESS..+KUSER_SHARED_DATA_SIZE) against the modeled shadow page.
 * Emulation keys on the fault address, so computed addressing such as
 * "mov r8,[rax+rcx]" (no register holding the canonical base) also works. */
static LONG WINAPI lwk_kuser_veh_handler(EXCEPTION_POINTERS* ep) {
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code != EXCEPTION_ACCESS_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;

    ULONG_PTR fault_addr = (ULONG_PTR)ep->ExceptionRecord->ExceptionInformation[1];
    ULONG_PTR kuser_base = (ULONG_PTR)KUSER_SHARED_DATA_ADDRESS;
    ULONG_PTR kuser_end  = kuser_base + KUSER_SHARED_DATA_SIZE;

    if (fault_addr < kuser_base || fault_addr >= kuser_end)
        return EXCEPTION_CONTINUE_SEARCH;

    void* shadow = runtime_kuser_shared_data_address();
    if (!shadow) return EXCEPTION_CONTINUE_SEARCH;

    static int veh_count = 0;
    ULONG_PTR offset = fault_addr - kuser_base;
    CONTEXT* ctx = ep->ContextRecord;
    uint8_t* ip = (uint8_t*)ep->ExceptionRecord->ExceptionAddress;

    (void)veh_count; (void)offset; /* used in debug builds */

    int has_rex = 0;
    if (ip[0] >= 0x40 && ip[0] <= 0x4F) { has_rex = 1; ip++; }
    uint8_t rex = has_rex ? ip[-1] : 0;
    int rex_w = (rex >> 3) & 1;
    int rex_r = (rex >> 2) & 1;

    uintptr_t* const dest_map[16] = {
        &ctx->Rax, &ctx->Rcx, &ctx->Rdx, &ctx->Rbx,
        &ctx->Rsp, &ctx->Rbp, &ctx->Rsi, &ctx->Rdi,
        &ctx->R8,  &ctx->R9,  &ctx->R10, &ctx->R11,
        &ctx->R12, &ctx->R13, &ctx->R14, &ctx->R15
    };

    if (ip[0] == 0x8B || ip[0] == 0x8A) { /* MOV r, r/m */
        int is_byte = (ip[0] == 0x8A);
        int is_32bit = (!has_rex || !rex_w);
        uint8_t modrm = ip[1];
        int reg = ((modrm >> 3) & 7) | (rex_r << 3);
        uintptr_t* dst = (reg < 16) ? dest_map[reg] : NULL;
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
            if ((modrm2 & 0xC7) == 0x04 && (modrm2 & 0xC0) != 0xC0) insn_len += 1; /* SIB */
            if ((modrm2 & 0xC0) == 0x40) insn_len += 1;                            /* disp8 */
            else if ((modrm2 & 0xC0) == 0x80) insn_len += 4;                       /* disp32 */
            ctx->Rip += insn_len;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }

    if (ip[0] == 0x0F && (ip[1] == 0xB6 || ip[1] == 0xB7)) { /* MOVZX r, r/m8|r/m16 */
        int is_word = (ip[1] == 0xB7);
        uint8_t modrm = ip[2];
        int reg = ((modrm >> 3) & 7) | (rex_r << 3);
        uintptr_t* dst = (reg < 16) ? dest_map[reg] : NULL;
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

    if (ip[0] == 0x8D) { /* LEA r, m — resolve to the shadow address instead */
        uint8_t modrm = ip[1];
        int reg = ((modrm >> 3) & 7) | (rex_r << 3);
        uintptr_t* dst = (reg < 16) ? dest_map[reg] : NULL;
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

    /* Fallback: rewrite any register holding a canonical KUSER address */
    uintptr_t shadow_addr = (uintptr_t)shadow + offset;
    for (int i = 0; i < 16; i++) {
        uintptr_t val = *dest_map[i];
        if (val >= kuser_base && val < kuser_end) {
            *dest_map[i] = shadow_addr;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        if (val == kuser_base) {
            *dest_map[i] = (uintptr_t)shadow;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

void lwk_windows_install_kuser_veh(void) {
    AddVectoredExceptionHandler(1, lwk_kuser_veh_handler);
}

void lwk_windows_install_veh(void) {
    static int installed = 0;
    if (!installed) {
        AddVectoredExceptionHandler(1, lwk_crash_veh);
        installed = 1;
    }
}

void lwk_windows_status_watch_configure(uint32_t status, int enable) {
    (void)status; (void)enable;
}

void lwk_windows_status_watch_set_regmask(uint32_t mask) {
    (void)mask;
}

void lwk_windows_status_watch_set_target_off(uint32_t off) {
    (void)off;
}

void lwk_windows_status_watch_set_bypass_slot_d8(int enabled) {
    (void)enabled;
}

/* ================================================================
 * State-table access watch (single-step + VEH)
 *
 * Liga TF no thread do DriverEntry. A cada EXCEPTION_SINGLE_STEP, o
 * handler decodifica a instrução atual e, se ela acessar a tabela
 * state persistente (offsets >= 0x5C8 do frame da VM, i.e. acima do
 * sub rsp,0x588), loga o endereço absoluto, o valor e se é leitura
 * ou escrita. Isso revela a proveniência de cada slot: PEB, env var,
 * KUSER, tick count, boot time, pool, etc.
 *
 * Regras de acesso à tabela state:
 *   - via frame pointer: r15 = S0 (lea r15,[rsp+0x5C8])
 *       [r15 + disp]  -> tabela state em S0+disp
 *   - via rsp do frame: frame_rsp = S0 - 0x5C8
 *       [rsp + disp] com disp >= 0x5C8  -> tabela state em S0 + (disp-0x5C8)
 * ================================================================ */

#define STATE_WATCH_MAX_LOGS 200000

typedef struct {
    int            armed;
    uintptr_t      image_base;   /* base do driver */
    uintptr_t      image_end;
    uintptr_t      s0;           /* S0 descoberto na entrada do big block */
    int            s0_known;
    int            log_count;
} state_watch_t;

static state_watch_t g_state_watch;
static volatile LONG g_ss_in_handler = 0;  /* reentrância guard */

void lwk_state_watch_set_image(uintptr_t base, uintptr_t end) {
    g_state_watch.image_base = base;
    g_state_watch.image_end = end;
}

static void state_watch_log(uintptr_t rip, uint64_t ea, uint64_t val,
                            int is_write, uint64_t rsp, uint64_t rbp,
                            const CONTEXT* ctx) {
    if (g_state_watch.log_count >= STATE_WATCH_MAX_LOGS) return;
    g_state_watch.log_count++;

    const char* dir = is_write ? "WRITE" : "READ ";
    /* offset relativo: se ea está acima de rsp+0x5C8 (tabela state), calcula state+Y */
    uint64_t off = 0;
    uint64_t base = rsp + 0x5C8;
    if (ea >= base)
        off = ea - base;
    else if (g_state_watch.s0_known && ea >= g_state_watch.s0)
        off = ea - g_state_watch.s0;
    fprintf(stderr,
        "[STATE %6d] %s ea=0x%llx state+0x%llx val=0x%016llx "
        "rip=0x%llx rsp=0x%llx rbp=0x%llx "
        "rax=0x%llx rcx=0x%llx rdx=0x%llx r8=0x%llx r9=0x%llx r11=0x%llx\n",
        g_state_watch.log_count, dir,
        (unsigned long long)ea, (unsigned long long)off, (unsigned long long)val,
        (unsigned long long)rip, (unsigned long long)rsp, (unsigned long long)rbp,
        (unsigned long long)ctx->Rax, (unsigned long long)ctx->Rcx,
        (unsigned long long)ctx->Rdx, (unsigned long long)ctx->R8,
        (unsigned long long)ctx->R9, (unsigned long long)ctx->R11);
    fflush(stderr);
}

/* Detecta acesso a [rsp+disp] / [r15+disp] com disp grande (>= 0x5C8) ou
 * [r15+reg] (r15 = S0). Retorna EA e direção. */
static int decode_stack_access(const uint8_t* ip, const CONTEXT* ctx,
                               uint64_t* ea_out, int* is_write_out) {
    const uint8_t* p = ip;
    uint64_t base = 0;
    int has_rex_w = 0, has_rex_b = 0, has_rex_x = 0, has_rex_r = 0;

    /* leitura segura de 1 byte: verifica se a página é acessível */
    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQuery((void*)ip, &mbi, sizeof(mbi)) == 0) return 0;
    if (mbi.Protect == 0 || (mbi.Protect & 0xFF) == PAGE_NOACCESS) return 0;
    size_t avail = (size_t)((uintptr_t)ip & 0xFFF);
    avail = 0x1000 - avail;  /* bytes até o fim da página */

    while (p[0] >= 0x40 && p[0] <= 0x4F) {
        if (p[0] & 0x08) has_rex_w = 1;
        if (p[0] & 0x01) has_rex_b = 1;
        if (p[0] & 0x02) has_rex_x = 1;
        if (p[0] & 0x04) has_rex_r = 1;
        p++;
    }
    if ((size_t)(p - ip) >= avail) return 0;
    uint8_t op = p[0];
    int is_write = 0;
    int is_mem = 0;
    uint8_t modrm = 0;
    int modrm_len = 0;

    /* MOV r/m,r : 88 89 ; MOV r,r/m : 8A 8B ; LEA : 8D */
    if (op == 0x89 || op == 0x88) { is_write = 1; modrm = p[1]; modrm_len = 2; }
    else if (op == 0x8B || op == 0x8A) { is_write = 0; modrm = p[1]; modrm_len = 2; }
    else if (op == 0x8D) { is_write = 0; modrm = p[1]; modrm_len = 2; }
    else if (op == 0xC7) { is_write = 1; modrm = p[1]; modrm_len = 2; } /* mov [mem], imm */
    else if (op == 0x0F && (p[1] == 0xB6 || p[1] == 0xB7)) { /* movzx */
        is_write = 0; modrm = p[2]; modrm_len = 3;
    }
    else if (op == 0x0F && (p[1] == 0xBE || p[1] == 0xBF)) { /* movsx */
        is_write = 0; modrm = p[2]; modrm_len = 3;
    }
    else if (op == 0x63) { /* movsxd 48 63 */
        uint8_t* pp = (uint8_t*)ip;
        if (pp[0] == 0x48 && pp[1] == 0x63) { is_write = 0; modrm = pp[2]; modrm_len = 3; }
        else return 0;
    }
    else return 0;

    if ((size_t)modrm_len >= avail) return 0;
    uint8_t m = modrm;
    if (((m >> 6) & 3) == 3) return 0; /* register, no mem */

    /* base = RM (ou SIB) */
    int rm = m & 7;
    int has_sib = (rm == 4);
    int disp = 0;
    int disp_len = 0;
    int use_r15 = 0, use_rsp = 0, use_rbp = 0;

    if (has_sib) {
        if ((size_t)modrm_len >= avail) return 0;
        uint8_t sib = p[modrm_len];
        uint8_t sib_base = sib & 7;
        uint8_t sib_index = (sib >> 3) & 7;
        if (sib_base != 5) {
            int b = sib_base + (has_rex_b ? 8 : 0);
            if (b == 15) use_r15 = 1;
            else if (b == 4) use_rsp = 1;
            else if (b == 5) use_rbp = 1;
            else return 0;
        } else {
            return 0;
        }
        (void)sib_index;
        disp_len = (m & 0xC0) == 0x40 ? 1 : ((m & 0xC0) == 0x80 ? 4 : 0);
    } else {
        int b = rm + (has_rex_b ? 8 : 0);
        if (b == 15) use_r15 = 1;
        else if (b == 4) use_rsp = 1;
        else if (b == 5) use_rbp = 1;
        else return 0;
        disp_len = (m & 0xC0) == 0x40 ? 1 : ((m & 0xC0) == 0x80 ? 4 : 0);
    }

    int doff = modrm_len + (has_sib ? 1 : 0);
    if (disp_len == 1) {
        if ((size_t)doff >= avail) return 0;
        disp = (int8_t)p[doff];
    } else if (disp_len == 4) {
        if ((size_t)(doff + 4) > avail) return 0;
        disp = (int32_t)(p[doff] | (p[doff+1] << 8) | (p[doff+2] << 16) | (p[doff+3] << 24));
    }

    if (use_rsp) {
        if (disp < 0x5C8) return 0;  /* scratch/local, não tabela state */
        base = ctx->Rsp + (uint64_t)disp;
        is_mem = 1;
    } else if (use_r15) {
        base = ctx->R15 + (uint64_t)(int32_t)disp;
        is_mem = 1;
    } else if (use_rbp) {
        base = ctx->Rbp + (uint64_t)(int32_t)disp;
        is_mem = 1;
    }

    if (is_mem) {
        *ea_out = base;
        *is_write_out = is_write;
        return 1;
    }
    return 0;
}

static LONG WINAPI state_watch_veh(EXCEPTION_POINTERS* ep) {
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    CONTEXT* ctx = ep->ContextRecord;
    uintptr_t rip = (uintptr_t)ep->ExceptionRecord->ExceptionAddress;

    if (code == EXCEPTION_SINGLE_STEP) {
        if (g_state_watch.armed) {
            /* guard de reentrância: se já estamos dentro do handler (fprintf
               gera single-step), só re-armenta TF e sai — sem reprocessar. */
            if (InterlockedExchange(&g_ss_in_handler, 1)) {
                ctx->EFlags |= 0x100;
                return EXCEPTION_CONTINUE_EXECUTION;
            }
            /* dentro da imagem do driver? */
            int in_img = (g_state_watch.image_base && rip >= g_state_watch.image_base &&
                          rip < g_state_watch.image_end);
            if (in_img) {
                /* descobrir S0 na entrada do big block (142D30FDF) */
                if (!g_state_watch.s0_known && rip == 0x142D30FDFULL) {
                    g_state_watch.s0 = ctx->Rsp;
                    g_state_watch.s0_known = 1;
                    fprintf(stderr, "[STATE] S0 = 0x%llx (big block entry, rip=0x%llx)\n",
                            (unsigned long long)ctx->Rsp, (unsigned long long)rip);
                    fflush(stderr);
                }
                /* detectar acesso à tabela state */
                uint64_t ea = 0;
                int is_write = 0;
                if (decode_stack_access((const uint8_t*)rip, ctx, &ea, &is_write)) {
                    /* leitura segura: verifica se a página é acessível */
                    uint64_t val = 0;
                    MEMORY_BASIC_INFORMATION vm;
                    if (VirtualQuery((void*)ea, &vm, sizeof(vm)) != 0 &&
                        vm.Protect != 0 && (vm.Protect & 0xFF) != PAGE_NOACCESS &&
                        ea >= 0x700000000000ULL && ea < 0x800000000000ULL) {
                        memcpy(&val, (void*)ea, sizeof(val));
                    }
                    state_watch_log(rip, ea, val, is_write, ctx->Rsp, ctx->Rbp, ctx);
                }
            }
            ctx->EFlags |= 0x100;  /* re-armar TF */
            InterlockedExchange(&g_ss_in_handler, 0);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        return EXCEPTION_CONTINUE_SEARCH;
    }

    if (code == EXCEPTION_BREAKPOINT) {
        if (g_state_watch.armed && rip == 0x142D30FDFULL) {
            ctx->EFlags |= 0x100;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        return EXCEPTION_CONTINUE_SEARCH;
    }

    if (code == EXCEPTION_ACCESS_VIOLATION) {
        if (g_state_watch.armed) {
            uintptr_t fa = (uintptr_t)ep->ExceptionRecord->ExceptionInformation[1];
            fprintf(stderr, "[STATE CRASH] AV at rip=0x%llx fault=0x%llx in_handler=%d armed=%d\n",
                    (unsigned long long)rip, (unsigned long long)fa,
                    (int)g_ss_in_handler, (int)g_state_watch.armed);
            fflush(stderr);
        }
        return EXCEPTION_CONTINUE_SEARCH;
    }

    return EXCEPTION_CONTINUE_SEARCH;
}

void lwk_state_watch_arm(uintptr_t base, size_t size, const char* label) {
    (void)base; (void)size; (void)label;
    g_state_watch.log_count = 0;
    g_state_watch.s0 = 0;
    g_state_watch.s0_known = 0;
    g_state_watch.armed = 1;
    fprintf(stderr, "[STATE_WATCH] armed (TF-based, big block 142D30FDF..1432897B8)\n");
}

void lwk_state_watch_disarm(void) {
    if (!g_state_watch.armed) return;
    g_state_watch.armed = 0;
    fprintf(stderr, "[STATE_WATCH] disarmed (logs=%d)\n", g_state_watch.log_count);
}

int lwk_state_watch_is_armed(void) {
    return g_state_watch.armed;
}

/* ================================================================
 * DriverEntry call with controlled entry registers.
 *
 * No kernel real, IopLoadDriver faz:
 *   DriverInit(DriverObject, &RegistryPath)   -> rcx, rdx
 * e r8/r9/rax/r11 ficam com o que sobrou do I/O manager.
 *
 * O harness pode controlar esses valores via esta funcao para
 * reproduzir fielmente o estado de entrada do DriverEntry.
 * ================================================================ */

uint64_t lwk_driver_entry_call(void* entry, void* arg1, void* arg2,
                               uint64_t r8, uint64_t r9, uint64_t rax, uint64_t r11) {
    /* Monta um trampolim em memória executável que seta os registradores
       e chama o entry. Evita limitações do GCC inline asm. */
    uint8_t stub[96];
    size_t o = 0;

    /* mov r8, imm64: 49 B8 imm64 */
    stub[o++] = 0x49; stub[o++] = 0xB8;
    memcpy(stub + o, &r8, 8); o += 8;
    /* mov r9, imm64: 49 B9 imm64 */
    stub[o++] = 0x49; stub[o++] = 0xB9;
    memcpy(stub + o, &r9, 8); o += 8;
    /* mov rax, imm64: 48 B8 imm64 */
    stub[o++] = 0x48; stub[o++] = 0xB8;
    memcpy(stub + o, &rax, 8); o += 8;
    /* mov r11, imm64: 49 BB imm64 */
    stub[o++] = 0x49; stub[o++] = 0xBB;
    memcpy(stub + o, &r11, 8); o += 8;
    /* mov rcx, imm64: 48 B9 imm64 */
    stub[o++] = 0x48; stub[o++] = 0xB9;
    memcpy(stub + o, &arg1, 8); o += 8;
    /* mov rdx, imm64: 48 BA imm64 */
    stub[o++] = 0x48; stub[o++] = 0xBA;
    memcpy(stub + o, &arg2, 8); o += 8;
    /* mov r10, imm64: 49 BA imm64 */
    stub[o++] = 0x49; stub[o++] = 0xBA;
    memcpy(stub + o, &entry, 8); o += 8;
    /* sub rsp, 0x20 (shadow space): 48 83 EC 20 */
    stub[o++] = 0x48; stub[o++] = 0x83; stub[o++] = 0xEC; stub[o++] = 0x20;
    /* call r10: 41 FF D2 */
    stub[o++] = 0x41; stub[o++] = 0xFF; stub[o++] = 0xD2;
    /* add rsp, 0x20: 48 83 C4 20 */
    stub[o++] = 0x48; stub[o++] = 0x83; stub[o++] = 0xC4; stub[o++] = 0x20;
    /* ret: C3 */
    stub[o++] = 0xC3;

    void* exec = VirtualAlloc(NULL, o, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!exec) return (uint64_t)-1;
    memcpy(exec, stub, o);
    FlushInstructionCache(GetCurrentProcess(), exec, o);

    typedef uint64_t(__stdcall *fn_t)(void);
    fn_t fn = (fn_t)exec;
    uint64_t result = fn();
    VirtualFree(exec, 0, MEM_RELEASE);
    return result;
}

uint64_t lwk_driver_entry_call_context(void* entry, void* arg1, void* arg2,
                                       const LWK_DRIVER_ENTRY_CPU_CONTEXT* context) {
    uint8_t stub[96];
    size_t o = 0;
    uint64_t values[4] = {0};
    uint32_t masks[4] = {1u << 6, 1u << 7, 1u << 0, 1u << 9};
    if (!context) return (uint64_t)-1;
    values[0] = context->gpr[8];
    values[1] = context->gpr[9];
    values[2] = context->gpr[0];
    values[3] = context->gpr[11];
    for (size_t i = 0; i < 4; ++i) {
        if (!(context->valid_gpr_mask & masks[i])) continue;
        stub[o++] = (i == 2) ? 0x48 : 0x49;
        stub[o++] = (uint8_t)(0xB8 + (i == 2 ? 0 : (i == 0 ? 0 : i == 1 ? 1 : 3)));
        memcpy(stub + o, &values[i], 8); o += 8;
    }
    stub[o++] = 0x48; stub[o++] = 0xB9;
    memcpy(stub + o, &arg1, 8); o += 8;
    stub[o++] = 0x48; stub[o++] = 0xBA;
    memcpy(stub + o, &arg2, 8); o += 8;
    stub[o++] = 0x49; stub[o++] = 0xBA;
    memcpy(stub + o, &entry, 8); o += 8;
    stub[o++] = 0x48; stub[o++] = 0x83; stub[o++] = 0xEC; stub[o++] = 0x20;
    stub[o++] = 0x41; stub[o++] = 0xFF; stub[o++] = 0xD2;
    stub[o++] = 0x48; stub[o++] = 0x83; stub[o++] = 0xC4; stub[o++] = 0x20;
    stub[o++] = 0xC3;
    void* exec = VirtualAlloc(NULL, o, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!exec) return (uint64_t)-1;
    memcpy(exec, stub, o);
    FlushInstructionCache(GetCurrentProcess(), exec, o);
    typedef uint64_t(__stdcall *fn_t)(void);
    uint64_t result = ((fn_t)exec)();
    VirtualFree(exec, 0, MEM_RELEASE);
    return result;
}

#endif /* _WIN32 */

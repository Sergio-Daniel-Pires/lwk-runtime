#include "nt/platform/platform.h"

#ifdef _WIN32

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <setjmp.h>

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
void lwk_windows_install_veh(void) {
    /* TODO: install Vectored Exception Handler for crash capture */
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

#endif /* _WIN32 */

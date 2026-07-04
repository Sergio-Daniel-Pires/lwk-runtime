#include "nt/platform/platform.h"

#ifndef _WIN32

#include <sys/mman.h>
#include <dlfcn.h>
#include <unistd.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <execinfo.h>
#include <errno.h>

/* ================================================================
 * Memory
 * ================================================================ */

void* lwk_vm_map(void* addr, size_t length, int prot, int flags) {
    int mprot = 0;
    if (prot & LWK_VM_PROT_READ)  mprot |= PROT_READ;
    if (prot & LWK_VM_PROT_WRITE) mprot |= PROT_WRITE;
    if (prot & LWK_VM_PROT_EXEC)  mprot |= PROT_EXEC;

    int mflags = MAP_PRIVATE;
    if (flags & LWK_VM_MAP_ANON)          mflags |= MAP_ANONYMOUS;
    if (flags & LWK_VM_MAP_FIXED)         mflags |= MAP_FIXED;
    if (flags & LWK_VM_MAP_FIXED_NOREPLACE) mflags |= MAP_FIXED_NOREPLACE;
    if (flags & LWK_VM_MAP_32BIT)         mflags |= MAP_32BIT;

    void* result = mmap(addr, length, mprot, mflags, -1, 0);
    return (result == MAP_FAILED) ? NULL : result;
}

int lwk_vm_protect(void* addr, size_t length, int prot) {
    int mprot = 0;
    if (prot & LWK_VM_PROT_READ)  mprot |= PROT_READ;
    if (prot & LWK_VM_PROT_WRITE) mprot |= PROT_WRITE;
    if (prot & LWK_VM_PROT_EXEC)  mprot |= PROT_EXEC;
    return mprotect(addr, length, mprot);
}

int lwk_vm_unmap(void* addr, size_t length) {
    return munmap(addr, length);
}

/* ================================================================
 * Dynamic loader
 * ================================================================ */

void* lwk_dl_open(const char* path) {
    return dlopen(path, RTLD_NOW);
}

void* lwk_dl_sym(void* handle, const char* symbol) {
    return dlsym(handle, symbol);
}

int lwk_dl_close(void* handle) {
    return dlclose(handle);
}

int lwk_dl_addr(const void* addr, char** out_name, void** out_base) {
    Dl_info info;
    if (!dladdr(addr, &info)) return -1;
    if (out_name) *out_name = (char*)info.dli_sname;
    if (out_base) *out_base = info.dli_fbase;
    return 0;
}

/* ================================================================
 * Logging / I/O
 * ================================================================ */

void lwk_log_write(const void* buf, size_t len) {
    (void)!write(STDERR_FILENO, buf, len);
}

void lwk_log_write_str(const char* str) {
    (void)!write(STDERR_FILENO, str, strlen(str));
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
    return STDERR_FILENO;
}

/* ================================================================
 * Signals
 * ================================================================ */

int lwk_sigaction(int sig, lwk_sigaction_t* act, lwk_sigaction_t* old) {
    return sigaction(sig, act, old);
}

int lwk_sigemptyset(void* set) {
    return sigemptyset((sigset_t*)set);
}

int lwk_sigsetjmp(lwk_jmp_buf env, int savesigs) {
    return sigsetjmp(env, savesigs);
}

void lwk_siglongjmp(lwk_jmp_buf env, int val) {
    siglongjmp(env, val);
}

void lwk_signal_default(int sig) {
    signal(sig, SIG_DFL);
}

/* ================================================================
 * Environment
 * ================================================================ */

const char* lwk_getenv(const char* name) {
    return getenv(name);
}

/* ================================================================
 * Time
 * ================================================================ */

int lwk_clock_gettime(int clock_id, lwk_timespec_t* ts) {
    struct timespec ts_linux;
    int id = (clock_id == LWK_CLOCK_REALTIME) ? CLOCK_REALTIME : CLOCK_MONOTONIC;
    int ret = clock_gettime(id, &ts_linux);
    ts->sec  = (uint64_t)ts_linux.tv_sec;
    ts->nsec = (uint64_t)ts_linux.tv_nsec;
    return ret;
}

/* ================================================================
 * Process
 * ================================================================ */

void lwk_exit(int code) {
    _exit(code);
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
 * Backtrace
 * ================================================================ */

int lwk_backtrace(void** buffer, int size) {
    return backtrace(buffer, size);
}

char** lwk_backtrace_symbols(void* const* buffer, int size) {
    return backtrace_symbols(buffer, size);
}

/* ================================================================
 * /proc/self/maps
 * ================================================================ */

void* lwk_proc_self_maps_open(void) {
    return fopen("/proc/self/maps", "r");
}

char* lwk_proc_self_maps_readline(void* handle, char* buf, int size) {
    return fgets(buf, size, (FILE*)handle);
}

void lwk_proc_self_maps_close(void* handle) {
    fclose((FILE*)handle);
}

#endif /* !_WIN32 */

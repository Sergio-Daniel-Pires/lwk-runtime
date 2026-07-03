#ifndef NT_PLATFORM_H
#define NT_PLATFORM_H

/*
 * Platform Abstraction Layer
 *
 * All POSIX/Win32 dependencies go through this header.
 * Backend selection: #ifdef _WIN32 => Win32, else => POSIX.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdarg.h>

#ifdef _WIN32
/* Minimal forward-declares for the platform abstraction.
   Do NOT include <windows.h> here — PE types conflict with ntdef.h */
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
typedef void* HANDLE;
typedef unsigned long DWORD;
typedef unsigned int UINT;

#define STDERR_FILENO 2

/* Memory protection constants (from winnt.h, hardcoded to avoid windows.h) */
#define PAGE_NOACCESS          0x01
#define PAGE_READONLY          0x02
#define PAGE_READWRITE         0x04
#define PAGE_EXECUTE           0x10
#define PAGE_EXECUTE_READ      0x20
#define PAGE_EXECUTE_READWRITE 0x40

/* POSIX-style PROT_* bitmask (translated by lwk_vm_* on Windows) */
#define PROT_NONE  0x0
#define PROT_READ  0x1
#define PROT_WRITE 0x2
#define PROT_EXEC  0x4
#define MAP_PRIVATE  0x02
#define MAP_ANONYMOUS 0x20
#define MAP_FIXED     0x10
#define MAP_FIXED_NOREPLACE 0x100000
#define MAP_FAILED    ((void*)-1)
#define MAP_32BIT     0x40

/* Compatibility macros: map POSIX mmap/munmap/mprotect to platform abstraction */
#define mmap(addr, length, prot, flags, fd, offset) lwk_vm_map((addr), (length), (prot), (flags))
#define munmap(addr, length) lwk_vm_unmap((addr), (length))
#define mprotect(addr, length, prot) lwk_vm_protect((addr), (length), (prot))

/* clock_gettime aliases */
#ifdef _WIN32
/* MinGW-w64 already defines struct timespec in <sys/types.h> and <time.h> */
#else
struct timespec { long tv_sec; long tv_nsec; };
#endif
#define CLOCK_REALTIME  0
#define CLOCK_MONOTONIC 1
#define clock_gettime(id, ts) lwk_clock_gettime((id), (lwk_timespec_t*)(ts))
#else
#include <sys/types.h>
#include <signal.h>
#include <setjmp.h>
#include <ucontext.h>
typedef int HANDLE;  /* placeholder */
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* ================================================================
 * Memory
 * ================================================================ */
#ifndef _WIN32
#define LWK_VM_PROT_NONE  PROT_NONE
#define LWK_VM_PROT_READ  PROT_READ
#define LWK_VM_PROT_WRITE PROT_WRITE
#define LWK_VM_PROT_EXEC  PROT_EXEC
#define LWK_VM_PROT_RW    (PROT_READ | PROT_WRITE)
#define LWK_VM_PROT_RWX   (PROT_READ | PROT_WRITE | PROT_EXEC)

#define LWK_VM_MAP_PRIVATE  0x01
#define LWK_VM_MAP_ANON     0x02
#define LWK_VM_MAP_FIXED    0x04

void* lwk_vm_map(void* addr, size_t length, int prot, int flags);
int   lwk_vm_protect(void* addr, size_t length, int prot);
int   lwk_vm_unmap(void* addr, size_t length);
#else
#define LWK_VM_PROT_NONE  PAGE_NOACCESS
#define LWK_VM_PROT_READ  PAGE_READONLY
#define LWK_VM_PROT_WRITE PAGE_READWRITE
#define LWK_VM_PROT_EXEC  PAGE_EXECUTE
#define LWK_VM_PROT_RW    PAGE_READWRITE
#define LWK_VM_PROT_RWX   PAGE_EXECUTE_READWRITE

#define LWK_VM_MAP_PRIVATE  0x01
#define LWK_VM_MAP_ANON     0x02
#define LWK_VM_MAP_FIXED    0x04

void* lwk_vm_map(void* addr, size_t length, int prot, int flags);
int   lwk_vm_protect(void* addr, size_t length, int prot);
int   lwk_vm_unmap(void* addr, size_t length);
#endif

/* ================================================================
 * Dynamic loader
 * ================================================================ */
void* lwk_dl_open(const char* path);
void* lwk_dl_sym(void* handle, const char* symbol);
int   lwk_dl_close(void* handle);
int   lwk_dl_addr(const void* addr, char** out_name, void** out_base);

/* ================================================================
 * Logging / I/O
 * ================================================================ */
void lwk_log_write(const void* buf, size_t len);
void lwk_log_write_str(const char* str);
void lwk_log_printf(const char* fmt, ...) __attribute__((format(printf, 1, 2)));
void lwk_log_vprintf(const char* fmt, va_list args);
int  lwk_log_get_stderr_handle(void); /* returns platform fd/handle for raw writes */

/* ================================================================
 * Windows crash capture (VEH)
 * ================================================================ */
#ifdef _WIN32
void lwk_windows_install_veh(void);

// Translate POSIX-style PROT_* bitmask to Win32 PAGE_*.
// Only used internally by the Win32 backend.
DWORD lwk_win32_protect_from_lwk(int prot);

/* PAGE_GUARD watchpoints (Win32-only) */
int  lwk_win32_watch_range_guard(void* addr, size_t len, const char* name);
void lwk_win32_watch_clear(void);

// Optional: enable a TF-based single-step watcher that stops when guest RAX/EAX
// first becomes the configured status value.
void lwk_windows_status_watch_configure(uint32_t status, int enabled);

// Optional: restrict which registers can trigger the watch.
// reg_mask bits: 0=RAX,1=RCX,2=RDX,3=RBX,4=RSI,5=RDI,6=R8,7=R9,8=R10,9=R11,10=R12,11=R13,12=R14,13=R15.
// 0 => default (all).
void lwk_windows_status_watch_set_regmask(uint32_t reg_mask);

// Optional: set an image offset for extra RCX/R11/stack provenance.
// 0 disables.
void lwk_windows_status_watch_set_target_off(uint32_t image_off);

// Optional: for experiments, bypass the [rsp+0xd8] gate used by target_driver.
// When enabled, the VEH will force R8=0 at the relevant point so the stack slot becomes 0.
void lwk_windows_status_watch_set_bypass_slot_d8(int enabled);
#endif

/* ================================================================
 * Signals
 * ================================================================ */
#ifndef _WIN32
typedef struct sigaction   lwk_sigaction_t;
typedef siginfo_t          lwk_siginfo_t;
typedef ucontext_t         lwk_ucontext_t;
typedef greg_t             lwk_greg_t;
typedef sigjmp_buf         lwk_jmp_buf;

#define LWK_SIG_SEGV  SIGSEGV
#define LWK_SIG_TRAP  SIGTRAP
#define LWK_SIG_ABRT  SIGABRT
#define LWK_SIG_HUP   SIGHUP

#define LWK_SA_SIGINFO  SA_SIGINFO
#define LWK_SA_NODEFER  SA_NODEFER

#define LWK_REG_RIP  REG_RIP
#define LWK_REG_RSP  REG_RSP
#define LWK_REG_RAX  REG_RAX
#define LWK_REG_RBX  REG_RBX
#define LWK_REG_RCX  REG_RCX
#define LWK_REG_RDX  REG_RDX
#define LWK_REG_RSI  REG_RSI
#define LWK_REG_RDI  REG_RDI
#define LWK_REG_RBP  REG_RBP
#define LWK_REG_R8   REG_R8
#define LWK_REG_R9   REG_R9
#define LWK_REG_R10  REG_R10
#define LWK_REG_R11  REG_R11
#define LWK_REG_R12  REG_R12
#define LWK_REG_R13  REG_R13
#define LWK_REG_R14  REG_R14
#define LWK_REG_R15  REG_R15
#define LWK_REG_EFL  REG_EFL

#else
/* Windows: stub types for cross-compile (never executed) */
typedef struct { int dummy; }    lwk_sigaction_t;
typedef struct { void* si_addr; } lwk_siginfo_t;
typedef struct { uintptr_t gregs[24]; } lwk_ucontext_t;
typedef uintptr_t lwk_greg_t;
typedef struct { uintptr_t buf[16]; } lwk_jmp_buf;

#define LWK_SIG_SEGV  11
#define LWK_SIG_TRAP   5
#define LWK_SIG_ABRT   6
#define LWK_SIG_HUP    1

#define LWK_SA_SIGINFO  0
#define LWK_SA_NODEFER  0

#define LWK_REG_RIP  16
#define LWK_REG_RSP   4
#define LWK_REG_RAX   0
#define LWK_REG_RBX   3
#define LWK_REG_RCX   2
#define LWK_REG_RDX   1
#define LWK_REG_RSI   6
#define LWK_REG_RDI   5
#define LWK_REG_RBP   7
#define LWK_REG_R8    8
#define LWK_REG_R9    9
#define LWK_REG_R10  10
#define LWK_REG_R11  11
#define LWK_REG_R12  12
#define LWK_REG_R13  13
#define LWK_REG_R14  14
#define LWK_REG_R15  15
#define LWK_REG_EFL  17
#endif

int  lwk_sigaction(int sig, lwk_sigaction_t* act, lwk_sigaction_t* old);
int  lwk_sigemptyset(void* set);
int  lwk_sigsetjmp(lwk_jmp_buf env, int savesigs);
void lwk_siglongjmp(lwk_jmp_buf env, int val);
void lwk_signal_default(int sig);  /* reset to SIG_DFL */

/* ================================================================
 * Environment
 * ================================================================ */
const char* lwk_getenv(const char* name);

/* ================================================================
 * Time
 * ================================================================ */
typedef struct { uint64_t sec; uint64_t nsec; } lwk_timespec_t;

#define LWK_CLOCK_REALTIME  0
#define LWK_CLOCK_MONOTONIC 1

int lwk_clock_gettime(int clock_id, lwk_timespec_t* ts);

/* ================================================================
 * Process
 * ================================================================ */
void lwk_exit(int code) __attribute__((noreturn));

/* File I/O (stdio-based, common) */
void* lwk_fopen(const char* path, const char* mode);
int   lwk_fclose(void* file);
size_t lwk_fread(void* buf, size_t size, size_t count, void* file);
int   lwk_fseek(void* file, long offset, int whence);
long  lwk_ftell(void* file);
char* lwk_fgets(char* buf, int size, void* file);

#define LWK_SEEK_SET  0
#define LWK_SEEK_CUR  1
#define LWK_SEEK_END  2

/* Backtrace */
int    lwk_backtrace(void** buffer, int size);
char** lwk_backtrace_symbols(void* const* buffer, int size);

/* /proc/self/maps abstraction (Linux-only for now) */
void* lwk_proc_self_maps_open(void);
char* lwk_proc_self_maps_readline(void* handle, char* buf, int size);
void  lwk_proc_self_maps_close(void* handle);

#ifdef __cplusplus
}
#endif

#endif /* NT_PLATFORM_H */

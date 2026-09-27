#include "nt/trap_stubs.h"
#include "nt/ntdef.h"
#include "driver/log.h"
#include <string.h>
#include <unistd.h>

static RUNTIME_TRAP_STATE g_runtime_trap_state;

static void runtime_record_trap(
    const char* Name,
    uint64_t Arg0,
    uint64_t Arg1,
    uint64_t Arg2,
    uint64_t Arg3,
    uint64_t Arg4
) {
    g_runtime_trap_state.Hit = 1;
    g_runtime_trap_state.Name = Name;
    g_runtime_trap_state.Args[0] = Arg0;
    g_runtime_trap_state.Args[1] = Arg1;
    g_runtime_trap_state.Args[2] = Arg2;
    g_runtime_trap_state.Args[3] = Arg3;
    g_runtime_trap_state.Args[4] = Arg4;
    g_runtime_trap_state.HitCount++;

    LOG_WARN("[TRAP] %s hit (count=%lu)", Name, (unsigned long)g_runtime_trap_state.HitCount);
}

void runtime_trap_reset(void) {
    memset(&g_runtime_trap_state, 0, sizeof(g_runtime_trap_state));
}

int runtime_trap_was_hit(void) {
    return g_runtime_trap_state.Hit;
}

const RUNTIME_TRAP_STATE* runtime_trap_get_state(void) {
    return &g_runtime_trap_state;
}

void runtime_probe_fault(uint64_t address, uint64_t length,
                         uint64_t alignment, uint64_t reason) {
    runtime_record_trap("PROBE_FAULT", address, length, alignment, reason, 0);
}

void runtime_pointer_translation_fault(uint64_t address, uint64_t length,
                                       uint64_t access, uint64_t reason) {
    runtime_record_trap("POINTER_TRANSLATION_FAILURE", address, length,
                        access, reason, 0);
}

__attribute__((ms_abi))
void KeBugCheckEx(
    ULONG BugCheckCode,
    uint64_t BugCheckParameter1,
    uint64_t BugCheckParameter2,
    uint64_t BugCheckParameter3,
    uint64_t BugCheckParameter4
) {
    runtime_record_trap(
        "KeBugCheckEx",
        BugCheckCode,
        BugCheckParameter1,
        BugCheckParameter2,
        BugCheckParameter3,
        BugCheckParameter4
    );
}

__attribute__((ms_abi))
NTSTATUS ZwTerminateProcess(
    void* ProcessHandle,
    NTSTATUS ExitStatus
) {
    runtime_record_trap(
        "ZwTerminateProcess",
        (uint64_t)ProcessHandle,
        (uint64_t)ExitStatus,
        0, 0, 0
    );

    return STATUS_ACCESS_DENIED;
}

__attribute__((ms_abi))
void runtime_unresolved_import_trap(void) {
    LOG_ERROR("[UNRESOLVED_IMPORT_CALLED] A driver called an unresolved import"
              " (IAT entry was never resolved to a stub or real function).");
    LOG_ERROR("Stack RIP at entry should point to the calling driver code.");
    _exit(42);
}

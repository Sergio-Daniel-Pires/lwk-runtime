#ifndef NT_TRAP_STUBS_H
#define NT_TRAP_STUBS_H

#include <stdint.h>
#include "nt/ntdef.h"

typedef struct _RUNTIME_TRAP_STATE {
    int Hit;
    const char* Name;
    uint64_t Args[5];
    uint64_t HitCount;
} RUNTIME_TRAP_STATE;

void runtime_trap_reset(void);
int runtime_trap_was_hit(void);
const RUNTIME_TRAP_STATE* runtime_trap_get_state(void);
void runtime_probe_fault(uint64_t address, uint64_t length,
                         uint64_t alignment, uint64_t reason);
void runtime_pointer_translation_fault(uint64_t address, uint64_t length,
                                       uint64_t access, uint64_t reason);

__attribute__((ms_abi)) void KeBugCheckEx(ULONG BugCheckCode, uint64_t BugCheckParameter1,
                                          uint64_t BugCheckParameter2, uint64_t BugCheckParameter3,
                                          uint64_t BugCheckParameter4);
__attribute__((ms_abi)) NTSTATUS ZwTerminateProcess(void* ProcessHandle, NTSTATUS ExitStatus);

__attribute__((ms_abi)) void runtime_unresolved_import_trap(void);

#endif

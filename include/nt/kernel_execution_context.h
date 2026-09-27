#ifndef LWK_KERNEL_EXECUTION_CONTEXT_H
#define LWK_KERNEL_EXECUTION_CONTEXT_H

#include "nt/kernel_profile.h"
#include "nt/ntdef.h"
#include "driver/driver_entry_env.h"
#include <stdint.h>

/* Modeled offsets are deliberately independent of any KACE/KD dump. */
#define LWK_CONTEXT_KPCR_PRCB_OFFSET       0x18u
#define LWK_CONTEXT_KPRCB_CURRENT_THREAD_OFFSET 0x8u
#define LWK_CONTEXT_KTHREAD_PROCESS_OFFSET 0x220u
#define LWK_CONTEXT_EPROCESS_DIRECTORY_TABLE_BASE_OFFSET 0x28u
#define LWK_CONTEXT_ETHREAD_KTHREAD_OFFSET 0x0u

typedef struct _LWK_KERNEL_EXECUTION_CONTEXT {
    LWK_LOAD_MODE mode;
    LWK_ORACLE_SOURCE source;
    uint64_t process_id;
    uint64_t thread_id;
    uint32_t processor_id;
    uint32_t vcpu_id;
    int system_thread;
    int materialized;
    int active;
    int physical_gs_active;
    uint64_t kpcr_guest_va;
    uint64_t kprcb_guest_va;
    uint64_t kthread_guest_va;
    uint64_t ethread_guest_va;
    uint64_t eprocess_guest_va;
    uint64_t cr3;
    uint64_t gsbase;
    uint64_t rsp;
    uint64_t stack_low;
    uint64_t stack_high;
    uint64_t return_pc_guest_va;
    uint8_t previous_mode;
    uint8_t previous_mode_valid;
    uint8_t irql;
    uint8_t reserved;
    LWK_GUEST_OBJECT kpcr_object;
    LWK_GUEST_OBJECT kprcb_object;
    LWK_GUEST_OBJECT kthread_object;
    LWK_GUEST_OBJECT ethread_object;
    LWK_GUEST_OBJECT eprocess_object;
    LWK_GUEST_OBJECT stack_object;
} LWK_KERNEL_EXECUTION_CONTEXT;

int lwk_kernel_execution_context_build(
    const LWK_KERNEL_PROFILE* profile,
    LWK_KERNEL_EXECUTION_CONTEXT* context);
NTSTATUS lwk_kernel_execution_context_materialize(
    LWK_KERNEL_EXECUTION_CONTEXT* context);
NTSTATUS lwk_kernel_execution_context_validate(
    const LWK_KERNEL_EXECUTION_CONTEXT* context);
NTSTATUS lwk_kernel_execution_context_activate(
    LWK_KERNEL_EXECUTION_CONTEXT* context);

#endif

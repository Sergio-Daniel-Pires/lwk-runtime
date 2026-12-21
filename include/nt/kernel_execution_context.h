#ifndef LWK_KERNEL_EXECUTION_CONTEXT_H
#define LWK_KERNEL_EXECUTION_CONTEXT_H

#include "nt/kernel_profile.h"
#include "nt/ntdef.h"
#include "nt/processor_control_region.h"
#include "driver/driver_entry_env.h"
#include <stdint.h>

/* Modeled offsets are deliberately independent of any KACE/KD dump. */
#define LWK_CONTEXT_KPRCB_CURRENT_THREAD_OFFSET 0x8u
#define LWK_CONTEXT_KTHREAD_PROCESS_OFFSET 0x220u
#define LWK_CONTEXT_KTHREAD_APC_STATE_OFFSET 0x98u
#define LWK_CONTEXT_KTHREAD_APC_STATE_PROCESS_OFFSET (LWK_CONTEXT_KTHREAD_APC_STATE_OFFSET + 0x20u)
#define LWK_CONTEXT_EPROCESS_DIRECTORY_TABLE_BASE_OFFSET 0x28u
#define LWK_CONTEXT_EPROCESS_UNIQUE_PROCESS_ID_OFFSET 0x1d0u
#define LWK_CONTEXT_EPROCESS_SECTION_BASE_ADDRESS_OFFSET 0x2b0u
#define LWK_CONTEXT_EPROCESS_SESSION_OFFSET 0x2e8u
#define LWK_CONTEXT_EPROCESS_IMAGE_FILE_NAME_OFFSET 0x338u
#define LWK_CONTEXT_EPROCESS_ACTIVE_THREADS_OFFSET 0x380u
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
    int external_processor;   /* KPCR/KPRCB owned by the caller (harness) */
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
    LWK_PROCESSOR_STATE processor;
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

/* Materialise the thread graph into a KPCR/KPRCB the caller already owns.
 * This reuses the same KTHREAD/ETHREAD/EPROCESS constructor and writes
 * KPRCB.CurrentThread at `kprcb_guest_va + 0x08`; it never allocates a second
 * processor region.  Use it when the runtime has an established GS/KPCR
 * contract (for example the DriverEntry harness). */
NTSTATUS lwk_kernel_execution_context_attach(
    LWK_KERNEL_EXECUTION_CONTEXT* context, uint64_t kpcr_guest_va,
    uint64_t kprcb_guest_va, uint64_t gs_base);

#endif

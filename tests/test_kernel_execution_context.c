#include "nt/kernel_execution_context.h"
#include "nt/guest_module_registry.h"
#include "nt/page_provider.h"
#include "nt/process_registry.h"
#include "nt/sync_stubs.h"
#include "nt/thread_environment.h"
#include "runtime/address_space.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static void run_case(LWK_LOAD_MODE mode, LWK_ORACLE_SOURCE source) {
    LWK_KERNEL_PROFILE profile;
    LWK_KERNEL_EXECUTION_CONTEXT context;
    uint64_t value;

    lwk_address_space_reset();
    lwk_page_provider_reset();
    lwk_guest_module_registry_reset();
    lwk_process_registry_reset();
    assert(lwk_guest_module_register("ntoskrnl.exe",
        UINT64_C(0xFFFF800000000000), UINT64_C(0x2000000)) == 0);
    lwk_kernel_profile_reset();
    assert(lwk_kernel_profile_set_load_context(mode, source, "test-context") == 0);
    assert(lwk_kernel_profile_set_msr(0xC0000101, 0) == 0);
    lwk_kernel_profile_get(&profile);
    profile.cpu.cr[2] = UINT64_C(0x12345000);
    assert(lwk_kernel_profile_set(&profile) == 0);
    lwk_kernel_profile_get(&profile);
    assert(lwk_kernel_execution_context_build(&profile, &context) == 0);
    assert(context.mode == mode && context.source == source);
    assert(lwk_kernel_execution_context_materialize(&context) == STATUS_SUCCESS);
    assert(lwk_kernel_execution_context_validate(&context) == STATUS_SUCCESS);
    assert(context.kpcr_guest_va == context.processor.region.kpcr_guest);
    assert(context.kprcb_guest_va == context.processor.region.kprcb_guest);
    assert(context.kthread_guest_va == context.kthread_object.guest_va);
    assert(context.eprocess_guest_va == context.eprocess_object.guest_va);
    assert(context.gsbase == context.kpcr_guest_va);
    assert(lwk_page_provider_read(context.kthread_guest_va +
        LWK_CONTEXT_KTHREAD_PROCESS_OFFSET, &value, sizeof(value)) == STATUS_SUCCESS);
    assert(value == context.eprocess_guest_va);
    assert(lwk_page_provider_read(context.eprocess_guest_va +
        LWK_CONTEXT_EPROCESS_DIRECTORY_TABLE_BASE_OFFSET, &value,
        sizeof(value)) == STATUS_SUCCESS && value == context.cr3);
    assert(lwk_page_provider_read(context.ethread_guest_va +
        LWK_CONTEXT_ETHREAD_KTHREAD_OFFSET, &value, sizeof(value)) == STATUS_SUCCESS);
    assert(value == context.kthread_guest_va);
    assert(context.rsp >= context.stack_low && context.rsp < context.stack_high);
    assert(lwk_page_provider_read(context.rsp, &value, sizeof(value)) == STATUS_SUCCESS);
    assert(value == context.return_pc_guest_va);
    assert(lwk_kernel_execution_context_activate(&context) == STATUS_SUCCESS);
    assert(lwk_current_gs_field(0x18) == context.kpcr_guest_va);
    assert(lwk_current_gs_field(0x20) == context.kprcb_guest_va);
    assert(lwk_current_gs_field(0x28) == context.processor.region.lock_array_guest);
    assert(lwk_current_gs_field(0x188) == context.kthread_guest_va);
    assert(lwk_current_thread_context()->guest_process_va == context.eprocess_guest_va);
    assert(lwk_current_thread_context()->irql == PASSIVE_LEVEL);
    assert(lwk_current_thread_context()->previous_mode_valid);
    assert(lwk_current_thread_context()->previous_mode == KernelMode);
    assert(lwk_process_registry_thread_count() == 1);
    LWK_THREAD_RECORD record;
    assert(lwk_process_registry_get_thread(context.thread_id, &record) == 0);
    assert(record.guest_kthread == context.kthread_guest_va &&
           record.guest_ethread == context.ethread_guest_va &&
           record.pid == context.process_id);
}

int main(void) {
    run_case(LWK_LOAD_MODE_BOOT, LWK_ORACLE_BOOT);
    run_case(LWK_LOAD_MODE_NTLOADDRIVER, LWK_ORACLE_NTLOADDRIVER);
    puts("PASS");
    return 0;
}

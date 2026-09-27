#include "nt/kernel_execution_context.h"
#include "nt/guest_module_registry.h"
#include "nt/page_provider.h"
#include "nt/process_registry.h"
#include "nt/sync_stubs.h"
#include "nt/thread_environment.h"
#include "runtime/address_space.h"
#include <stdlib.h>
#include <string.h>

#define LWK_CONTEXT_STACK_SIZE 0x4000u
#define LWK_CONTEXT_OBJECT_SIZE 0x1000u
#define LWK_CONTEXT_DEFAULT_CR3 UINT64_C(0x1000)

static void lwk_context_thread_start(void* unused) { (void)unused; }

static int lwk_context_alloc_range(LWK_GUEST_OBJECT* object, size_t size, const char* name) {
    if (lwk_guest_kernel_alloc(size, LWK_PAGE_SIZE, name, object) != 0)
        return -1;
    for (size_t offset = 0; offset < size; offset += LWK_PAGE_SIZE) {
        LWK_PAGE_INFO page = { object->guest_va + offset,
            (object->guest_va + offset) / LWK_PAGE_SIZE * LWK_PAGE_SIZE,
            LWK_PAGE_PRESENT | LWK_PAGE_WRITE, LWK_PAGE_MODELED,
            (uint8_t*)object->host_ptr + offset };
        if (lwk_page_provider_register(&page) != 0) return -1;
    }
    return 0;
}

static int lwk_context_alloc(LWK_GUEST_OBJECT* object, const char* name) {
    return lwk_context_alloc_range(object, LWK_CONTEXT_OBJECT_SIZE, name);
}

static void lwk_context_write64(const LWK_GUEST_OBJECT* object, size_t offset, uint64_t value) {
    if (offset + sizeof(value) <= object->size)
        memcpy((uint8_t*)object->host_ptr + offset, &value, sizeof(value));
}

int lwk_kernel_execution_context_build(const LWK_KERNEL_PROFILE* profile,
                                       LWK_KERNEL_EXECUTION_CONTEXT* context) {
    if (!profile || !context || profile->version != LWK_KERNEL_PROFILE_VERSION)
        return -1;
    memset(context, 0, sizeof(*context));
    context->mode = profile->load_mode;
    context->source = profile->default_oracle == LWK_ORACLE_UNKNOWN
        ? LWK_ORACLE_MODELED : profile->default_oracle;
    context->process_id = 4;
    context->thread_id = 0x1000;
    context->processor_id = 0;
    context->vcpu_id = 0;
    context->system_thread = 1;
    context->previous_mode = KernelMode;
    context->previous_mode_valid = 1;
    context->irql = PASSIVE_LEVEL;
    context->cr3 = profile->cpu.cr[2] ? profile->cpu.cr[2] : LWK_CONTEXT_DEFAULT_CR3;
    context->kpcr_guest_va = profile->objects.kpcr;
    context->kprcb_guest_va = profile->objects.kprcb;
    context->kthread_guest_va = profile->objects.kthread;
    context->ethread_guest_va = profile->objects.ethread;
    context->eprocess_guest_va = profile->objects.eprocess;
    if (!context->kpcr_guest_va) context->kpcr_guest_va = UINT64_C(0xFFFF900000200000);
    if (!context->kprcb_guest_va) context->kprcb_guest_va = context->kpcr_guest_va + 0x1000;
    if (!context->kthread_guest_va) context->kthread_guest_va = context->kprcb_guest_va + 0x1000;
    if (!context->ethread_guest_va) context->ethread_guest_va = context->kthread_guest_va + 0x1000;
    if (!context->eprocess_guest_va) context->eprocess_guest_va = context->ethread_guest_va + 0x1000;
    context->stack_low = UINT64_C(0xFFFF900000210000);
    context->stack_high = context->stack_low + LWK_CONTEXT_STACK_SIZE;
    context->rsp = context->stack_high - 0x80;
    context->return_pc_guest_va = profile->cpu.rip;
    LWK_MODULE kernel;
    if (lwk_guest_module_find("ntoskrnl.exe", &kernel) != 0) {
        if (lwk_guest_module_register("ntoskrnl.exe",
                UINT64_C(0xFFFF800000000000), UINT64_C(0x2000000)) != 0 ||
            lwk_guest_module_find("ntoskrnl.exe", &kernel) != 0)
            return -1;
    }
    if (!context->return_pc_guest_va ||
        context->return_pc_guest_va < kernel.guest_base ||
        context->return_pc_guest_va >= kernel.guest_base + kernel.guest_size)
        context->return_pc_guest_va = kernel.entry_guest_va
            ? kernel.entry_guest_va : kernel.guest_base + 0x1000;
    context->gsbase = profile->cpu.gs_base ? profile->cpu.gs_base : context->kpcr_guest_va;
    return 0;
}

NTSTATUS lwk_kernel_execution_context_materialize(LWK_KERNEL_EXECUTION_CONTEXT* c) {
    if (!c) return STATUS_INVALID_PARAMETER;
    if (c->materialized) return lwk_kernel_execution_context_validate(c);
    if (!c->return_pc_guest_va || !c->cr3 || c->rsp < c->stack_low || c->rsp >= c->stack_high)
        return STATUS_INVALID_PARAMETER;
    if (lwk_context_alloc(&c->kpcr_object, "KernelExecutionContext.KPCR") != 0 ||
        lwk_context_alloc(&c->kprcb_object, "KernelExecutionContext.KPRCB") != 0 ||
        lwk_context_alloc(&c->kthread_object, "KernelExecutionContext.KTHREAD") != 0 ||
        lwk_context_alloc(&c->ethread_object, "KernelExecutionContext.ETHREAD") != 0 ||
        lwk_context_alloc(&c->eprocess_object, "KernelExecutionContext.EPROCESS") != 0 ||
        lwk_context_alloc_range(&c->stack_object, LWK_CONTEXT_STACK_SIZE,
                         "KernelExecutionContext.Stack") != 0)
        return STATUS_INSUFFICIENT_RESOURCES;
    c->kpcr_guest_va = c->kpcr_object.guest_va;
    c->kprcb_guest_va = c->kprcb_object.guest_va;
    c->kthread_guest_va = c->kthread_object.guest_va;
    c->ethread_guest_va = c->ethread_object.guest_va;
    c->eprocess_guest_va = c->eprocess_object.guest_va;
    c->gsbase = c->kpcr_guest_va;
    c->stack_low = c->stack_object.guest_va;
    c->stack_high = c->stack_low + c->stack_object.size;
    c->rsp = c->stack_high - 0x80;
    lwk_context_write64(&c->kpcr_object, LWK_CONTEXT_KPCR_PRCB_OFFSET, c->kprcb_guest_va);
    lwk_context_write64(&c->kprcb_object, LWK_CONTEXT_KPRCB_CURRENT_THREAD_OFFSET, c->kthread_guest_va);
    lwk_context_write64(&c->kthread_object, LWK_CONTEXT_KTHREAD_PROCESS_OFFSET, c->eprocess_guest_va);
    lwk_context_write64(&c->ethread_object, LWK_CONTEXT_ETHREAD_KTHREAD_OFFSET, c->kthread_guest_va);
    lwk_context_write64(&c->eprocess_object,
                 LWK_CONTEXT_EPROCESS_DIRECTORY_TABLE_BASE_OFFSET, c->cr3);
    memcpy((uint8_t*)c->stack_object.host_ptr + (c->rsp - c->stack_low),
           &c->return_pc_guest_va, sizeof(uint64_t));
    c->materialized = 1;
    return lwk_kernel_execution_context_validate(c);
}

NTSTATUS lwk_kernel_execution_context_validate(const LWK_KERNEL_EXECUTION_CONTEXT* c) {
    if (!c || !c->materialized || c->mode > LWK_LOAD_MODE_REPLAY || !c->cr3 ||
        c->gsbase != c->kpcr_guest_va || c->rsp < c->stack_low || c->rsp >= c->stack_high ||
        !c->return_pc_guest_va || c->previous_mode != KernelMode ||
        !c->previous_mode_valid || c->irql != PASSIVE_LEVEL ||
        lwk_guest_module_find_base(c->return_pc_guest_va) == 0)
        return STATUS_UNSUCCESSFUL;
    return STATUS_SUCCESS;
}

NTSTATUS lwk_kernel_execution_context_activate(LWK_KERNEL_EXECUTION_CONTEXT* c) {
    if (!c) return STATUS_INVALID_PARAMETER;
    NTSTATUS status = lwk_kernel_execution_context_validate(c);
    if (!NT_SUCCESS(status)) return status;
    LWK_KERNEL_OBJECT_GRAPH graph = { c->kpcr_guest_va, c->kprcb_guest_va,
        c->kthread_guest_va, c->ethread_guest_va, c->eprocess_guest_va,
        c->kthread_guest_va, c->eprocess_guest_va };
    lwk_kernel_profile_set_object_graph(&graph);
    LWK_THREAD_CONTEXT thread = {0};
    thread.irql = c->irql; thread.previous_mode_valid = c->previous_mode_valid;
    thread.previous_mode = (KPROCESSOR_MODE)c->previous_mode; thread.system_thread = c->system_thread;
    thread.guest_kthread_va = c->kthread_guest_va; thread.guest_process_va = c->eprocess_guest_va;
    thread.gs18 = c->kpcr_guest_va; thread.gs188 = c->kthread_guest_va;
    lwk_bind_thread_context(&thread);
    lwk_process_registry_add_thread(&(LWK_THREAD_RECORD){
        c->ethread_guest_va, c->kthread_guest_va, c->thread_id, c->process_id,
         lwk_context_thread_start, NULL, LWK_THREAD_CREATED });
    c->active = 1;
    c->physical_gs_active = 0; /* Host GS cannot portably be changed by the runtime. */
    return STATUS_SUCCESS;
}

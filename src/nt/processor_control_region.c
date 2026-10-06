#include "nt/processor_control_region.h"

#include "nt/page_provider.h"
#include "nt/module_runtime.h"
#include <stddef.h>
#include <string.h>

static size_t processor_arena_size(const LWK_AMD64_PROCESSOR_LAYOUT* layout) {
    size_t end = (size_t)layout->kpcr_prcb_embedded + layout->kprcb_lock_queue +
        (size_t)layout->lock_queue_count * layout->lock_queue_entry_size;
    return (end + LWK_PAGE_SIZE - 1) & ~(size_t)(LWK_PAGE_SIZE - 1);
}

static NTSTATUS write64(uint64_t guest, uint64_t value) {
    return lwk_page_provider_write(guest, &value, sizeof(value));
}

int lwk_processor_state_create(LWK_PROCESSOR_STATE* state) {
    if (!state) return -1;
    memset(state, 0, sizeof(*state));
    state->layout = lwk_amd64_processor_layout();
    if (lwk_guest_kernel_alloc_paged(processor_arena_size(state->layout),
                                     LWK_PAGE_SIZE, "Processor.KPCR", &state->region.arena) != 0)
        return -1;
    state->region.kpcr_guest = state->region.arena.guest_va;
    state->region.kprcb_guest = state->region.kpcr_guest + state->layout->kpcr_prcb_embedded;
    state->region.lock_array_guest = state->region.kprcb_guest + state->layout->kprcb_lock_queue;
    NTSTATUS runtime_status = lwk_module_runtime_bind_profile(&state->lock_runtime);
    if (runtime_status == STATUS_SUCCESS)
        state->lock_runtime_valid = 1;
    else if (runtime_status != STATUS_NOT_SUPPORTED)
        return -1;
    for (unsigned i = 0; i < state->layout->lock_queue_count; ++i) {
        if (state->lock_runtime_valid && i == LWK_LOCK_QUEUE_NONPAGED_POOL)
            continue;
        if (lwk_guest_kernel_alloc_paged(LWK_PAGE_SIZE, LWK_PAGE_SIZE,
                                         "Processor.LockQueue.Target", &state->lock_objects[i]) != 0)
            return -1;
    }
    return 0;
}

NTSTATUS lwk_processor_state_materialize(LWK_PROCESSOR_STATE* state) {
    if (!state || !state->layout || !state->region.arena.host_ptr) return STATUS_INVALID_PARAMETER;
    const LWK_AMD64_PROCESSOR_LAYOUT* l = state->layout;
    if (!NT_SUCCESS(write64(state->region.kpcr_guest + l->kpcr_self, state->region.kpcr_guest)) ||
        !NT_SUCCESS(write64(state->region.kpcr_guest + l->kpcr_current_prcb, state->region.kprcb_guest)) ||
        !NT_SUCCESS(write64(state->region.kpcr_guest + l->kpcr_lock_array, state->region.lock_array_guest)))
        return STATUS_ACCESS_VIOLATION;
    for (unsigned i = 0; i < l->lock_queue_count; ++i) {
        uint64_t lock = state->lock_runtime_valid && i == LWK_LOCK_QUEUE_NONPAGED_POOL
            ? state->lock_runtime.field_guest_va : state->lock_objects[i].guest_va;
        LWK_KSPIN_LOCK_QUEUE64 entry = { 0, lock };
        NTSTATUS status = lwk_page_provider_write(state->region.lock_array_guest +
            (uint64_t)i * l->lock_queue_entry_size, &entry, sizeof(entry));
        if (!NT_SUCCESS(status)) return status;
    }
    return lwk_processor_state_bind_current_thread(state, state->current_thread_guest);
}

NTSTATUS lwk_processor_state_bind_current_thread(LWK_PROCESSOR_STATE* state,
                                                  uint64_t kthread_guest) {
    if (!state || !state->layout) return STATUS_INVALID_PARAMETER;
    state->current_thread_guest = kthread_guest;
    return write64(state->region.kprcb_guest + state->layout->kprcb_current_thread,
                   kthread_guest);
}

NTSTATUS lwk_processor_state_validate(const LWK_PROCESSOR_STATE* state) {
    uint64_t value;
    if (!state || !state->layout || !state->region.arena.host_ptr) return STATUS_INVALID_PARAMETER;
    if (!NT_SUCCESS(lwk_page_provider_read(state->region.kpcr_guest + state->layout->kpcr_self,
                                            &value, sizeof(value))) || value != state->region.kpcr_guest ||
        !NT_SUCCESS(lwk_page_provider_read(state->region.kpcr_guest + state->layout->kpcr_current_prcb,
                                            &value, sizeof(value))) || value != state->region.kprcb_guest ||
        !NT_SUCCESS(lwk_page_provider_read(state->region.kpcr_guest + state->layout->kpcr_lock_array,
                                            &value, sizeof(value))) || value != state->region.lock_array_guest)
        return STATUS_UNSUCCESSFUL;
    for (unsigned i = 0; i < state->layout->lock_queue_count; ++i) {
        if (!NT_SUCCESS(lwk_page_provider_read(state->region.lock_array_guest +
                (uint64_t)i * state->layout->lock_queue_entry_size +
                state->layout->lock_queue_lock_offset, &value, sizeof(value))) ||
            value != (state->lock_runtime_valid && i == LWK_LOCK_QUEUE_NONPAGED_POOL
                ? state->lock_runtime.field_guest_va : state->lock_objects[i].guest_va) ||
            lwk_page_provider_lookup(value, NULL) != 0)
            return STATUS_UNSUCCESSFUL;
    }
    if (state->lock_runtime_valid)
        return lwk_module_runtime_validate(&state->lock_runtime);
    return STATUS_SUCCESS;
}

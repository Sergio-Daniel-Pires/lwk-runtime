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

#ifndef _WIN32
#include "runtime/lwk_runtime_internal.h"
#include "runtime/predicate_capture.h"
#include "runtime/runtime_state.h"

void* g_gs_prcb = NULL;

void* g_gs_object28_page = NULL;

void* g_gs_objectb_page = NULL;

void* g_gs_nonpaged_lock_page = NULL;

void* g_nt_mock_backing = NULL;

uint64_t g_gs_kpcr_guest = LWK_DEFAULT_KPCR_GUEST_BASE;

uint64_t g_gs_prcb_offset;

uint64_t g_gs_lock_queue_offset;

uint64_t g_gs_lock_array_guest = 0;

uint64_t g_gs_nonpaged_lock_guest = 0;

size_t g_gs_map_size = 0;

uint64_t g_nt_kernel_guest_base = LWK_DEFAULT_NT_GUEST_BASE;


void apply_gs_mutation(void) {
    const char* value = getenv("LWK_MUT_GS_030");
    if (value && *value && g_gs_kpcr) {
        uintptr_t replacement = (uintptr_t)strtoull(value, NULL, 0);
        if (replacement == 1) replacement = (uintptr_t)g_gs_page;
        ((uint64_t*)g_gs_kpcr)[0x30 / 8] = replacement;
        fprintf(stderr, "[GS_MUTATION] offset=0x30 value=0x%016" PRIXPTR "\n",
                replacement);
    }
    value = getenv("LWK_MUT_GS_018");
    if (value && *value && g_gs_kpcr) {
        uintptr_t replacement = (uintptr_t)strtoull(value, NULL, 0);
        if (replacement == 1) replacement = g_gs_kpcr;
        ((uint64_t*)g_gs_kpcr)[0x18 / 8] = replacement;
        fprintf(stderr, "[GS_MUTATION] offset=0x18 value=0x%016" PRIXPTR "\n",
                replacement);
    }
    value = getenv("LWK_MUT_GS_028");
    if (value && *value && g_gs_kpcr) {
        uintptr_t replacement = (uintptr_t)strtoull(value, NULL, 0);
        if (replacement == 1) replacement = (uintptr_t)g_gs_page;
        ((uint64_t*)g_gs_kpcr)[0x28 / 8] = replacement;
        fprintf(stderr, "[GS_MUTATION] offset=0x28 value=0x%016" PRIXPTR "\n",
                replacement);
    }
}


static uint64_t gs_backing_qword(uintptr_t offset) {
    uint64_t value = 0;
    if (!g_gs_kpcr || offset + sizeof(value) > g_gs_map_size)
        return 0;
    memcpy(&value, (const uint8_t*)g_gs_kpcr + offset, sizeof(value));
    return value;
}


void log_gs_backing_snapshot(const char* phase) {
    if (!g_gs_kpcr) return;
    fprintf(stderr,
            "[GS_BACKING_%s] base=0x%016" PRIXPTR
            " +18=0x%016" PRIX64 " +20=0x%016" PRIX64
            " +28=0x%016" PRIX64 " +30=0x%016" PRIX64 "\n",
            phase, g_gs_kpcr,
            gs_backing_qword(0x18), gs_backing_qword(0x20),
            gs_backing_qword(0x28), gs_backing_qword(0x30));
}


void register_gs_guest_alias(void) {
    const char* value = getenv("LWK_GS_GUEST_BASE");
    if (!g_gs_kpcr) return;
    uint64_t guest_base = value && *value
        ? strtoull(value, NULL, 0) : g_gs_kpcr_guest;
    if (!guest_base || (guest_base & 0xFFFu)) {
        fprintf(stderr, "warning: ignoring invalid LWK_GS_GUEST_BASE=%s\n",
                value);
        return;
    }
    guest_ptr_register_region(guest_base, g_gs_map_size, (void*)g_gs_kpcr,
                              GUEST_REGION_MEMREGION, "GS_KPCR");
    fprintf(stderr, "[GS_GUEST_ALIAS] guest_base=0x%016" PRIX64
                    " host_base=0x%016" PRIXPTR " size=0x1000\n",
            guest_base, g_gs_kpcr);
}


void materialize_gs_lock_queue(void) {
    const char* value = getenv("LWK_GS_OBJECT28_GUEST_BASE");
    if (!g_gs_kpcr) return;
    uint64_t guest_base = g_gs_kpcr_guest + g_gs_prcb_offset + g_gs_lock_queue_offset;
    if (value && *value)
        guest_base = strtoull(value, NULL, 0);
    if (!guest_base) {
        fprintf(stderr,
                "warning: ignoring invalid LWK_GS_OBJECT28_GUEST_BASE=%s\n",
                value);
        return;
    }
    size_t object_offset = (size_t)(guest_base - g_gs_kpcr_guest);
    if (object_offset + 0x68 + sizeof(uint64_t) > g_gs_map_size) {
        fprintf(stderr, "warning: LockArray view is outside KIPCR arena\n");
        return;
    }
    uint64_t field = g_gs_nonpaged_lock_guest;
    if (!field) {
        fprintf(stderr, "warning: nonpaged lock object is unavailable\n");
        return;
    }
    memcpy((uint8_t*)g_gs_kpcr + object_offset + 0x68, &field, sizeof(field));
    g_gs_lock_array_guest = guest_base;
    g_gs_nonpaged_lock_guest = field;
    ((uint64_t*)g_gs_kpcr)[0x28 / 8] = guest_base;
    fprintf(stderr, "[GS_KPCR_LOCK_ARRAY] offset=0x28 guest=0x%016" PRIX64
                    " prcb_offset=0x%" PRIX64 " queue_offset=0x%" PRIX64
                    " slot=6 lock=0x%016" PRIX64 "\n",
            guest_base, g_gs_prcb_offset, g_gs_lock_queue_offset, field);
}


void materialize_gs_nonpaged_lock_object(void) {
    if (g_gs_nonpaged_lock_guest) {
        fprintf(stderr, "[LOCK_QUEUE_TARGET] queue=6 guest=0x%016" PRIX64
                        " source=PRECONFIGURED\n",
                g_gs_nonpaged_lock_guest);
        return;
    }
    /* Contract (docs/d449_investigation.md, GS-derived PcValue): the GS field
     * consumed as PcValue must belong to a registered guest module so that
     * RtlPcToFileHeader resolves through the normal module registry. Bind it
     * through the module-runtime profile (module + RVA); that path promotes
     * the image-data page to writable and validates the registry. It must not
     * create an independent OBJECT page (invalid contract). */
    LWK_MODULE_RUNTIME lock_runtime;
    if (lwk_module_runtime_bind_profile(&lock_runtime) == STATUS_SUCCESS) {
        g_gs_nonpaged_lock_guest = lock_runtime.field_guest_va;
        fprintf(stderr, "[LOCK_QUEUE_TARGET] queue=6 guest=0x%016" PRIX64
                        " pc_value=0x%016" PRIX64 " source=MODULE_RUNTIME\n",
                lock_runtime.field_guest_va, lock_runtime.pc_value);
        return;
    }
    const char* lock_guest_env = getenv("LWK_GS_LOCK_GUEST");
    const uint64_t guest = lock_guest_env && *lock_guest_env
        ? strtoull(lock_guest_env, NULL, 0)
        : UINT64_C(0xFFFF900000300000);
    g_gs_nonpaged_lock_page = mmap(NULL, 0x1000, PROT_READ | PROT_WRITE,
                                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g_gs_nonpaged_lock_page == MAP_FAILED) {
        g_gs_nonpaged_lock_page = NULL;
        fprintf(stderr, "warning: nonpaged lock backing map failed (%s)\n", strerror(errno));
        return;
    }
    memset(g_gs_nonpaged_lock_page, 0, 0x1000);
    guest_ptr_register_region(guest, 0x1000, g_gs_nonpaged_lock_page,
                              GUEST_REGION_MEMREGION, "LockQueueNonPagedPoolLock");
    if (lwk_address_space_register(guest, g_gs_nonpaged_lock_page, 0x1000,
                                   LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
                                   LWK_REGION_OBJECT, 0, NULL) != 0) {
        munmap(g_gs_nonpaged_lock_page, 0x1000);
        g_gs_nonpaged_lock_page = NULL;
        fprintf(stderr, "warning: nonpaged lock guest registration failed\n");
        return;
    }
    g_gs_nonpaged_lock_guest = guest;
    fprintf(stderr, "[LOCK_QUEUE_TARGET] queue=6 guest=0x%016" PRIX64
                    " host=%p source=MODELED\n", guest, g_gs_nonpaged_lock_page);
}


void register_gs_objectb_alias(void) {
    const char* value = getenv("LWK_GS_OBJECTB_GUEST_BASE");
    if (!value || !*value || !g_gs_kpcr) return;
    uint64_t guest_base = strtoull(value, NULL, 0);
    if (!guest_base) return;
    uint64_t guest_page = guest_base & ~UINT64_C(0xFFF);
    g_gs_objectb_page = mmap(NULL, 0x1000, PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g_gs_objectb_page == MAP_FAILED) {
        fprintf(stderr, "warning: GS OBJECT_B backing map failed (%s)\n",
                strerror(errno));
        g_gs_objectb_page = NULL;
        return;
    }
    memset(g_gs_objectb_page, 0, 0x1000);
    guest_ptr_register_region(guest_page, 0x1000, g_gs_objectb_page,
                              GUEST_REGION_MEMREGION, "GS_OBJECTB");
    fprintf(stderr, "[GS_OBJECTB_ALIAS] object=0x%016" PRIX64
                    " page=0x%016" PRIX64 " host_page=0x%016" PRIXPTR
                    " size=0x1000\n",
            guest_base, guest_page, (uintptr_t)g_gs_objectb_page);
}

#endif /* !_WIN32 */

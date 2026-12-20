#include "nt/kernel_runtime.h"
#include "nt/guest_module_registry.h"
#include "nt/page_provider.h"
#include "runtime/address_space.h"
#include "driver/log.h"
#include <string.h>

static int lwk_runtime_image_write(uint64_t guest_va, const void* data, size_t size) {
    void* slot = lwk_address_space_translate_write(guest_va, size);
    if (!slot) return -1;
    memcpy(slot, data, size);
    return 0;
}

static int lwk_runtime_image_write_u32(uint64_t guest_va, uint32_t value) {
    return lwk_runtime_image_write(guest_va, &value, sizeof(value));
}

static int lwk_runtime_image_write_u64(uint64_t guest_va, uint64_t value) {
    return lwk_runtime_image_write(guest_va, &value, sizeof(value));
}

static int lwk_runtime_init_list_head(uint64_t guest_va) {
    uint64_t links[2] = { guest_va, guest_va };
    return lwk_runtime_image_write(guest_va, links, sizeof(links));
}

/* ntoskrnl's boot initialisers never run, so ObCreateObjectType never
 * publishes pointers in the exported object-type globals.  A driver that
 * resolves PsProcessType and reads its fields (Vanguard reads
 * TotalNumberOfObjects at +0x2C) would then dereference NULL.  Build a
 * minimal _OBJECT_TYPE per kind and publish it in the image global. */
static int lwk_runtime_init_object_type(const PE_IMAGE* image,
                                        LWK_GUEST_OBJECT* storage,
                                        const char* global_name,
                                        const char* type_name) {
    uint64_t global_va = 0;
    PE_EXPORT_KIND kind = PE_EXPORT_NAMED;
    if (pe_find_export(image, global_name, &global_va, &kind) != 0) {
        LOG_INFO("[NT_DATA_GLOBAL] name=%s missing_from_exports", global_name);
        return -1;
    }
    if (lwk_guest_kernel_alloc_paged(LWK_PAGE_SIZE, LWK_PAGE_SIZE,
                                     "NT.OBJECT_TYPE", storage) != 0)
        return -1;
    uint8_t* host = (uint8_t*)storage->host_ptr;
    const uint64_t object_va = storage->guest_va;
    /* TypeList at 0x00 */
    uint64_t self_links[2] = { object_va, object_va };
    memcpy(host + 0x00, self_links, sizeof(self_links));
    /* UNICODE_STRING Name at 0x10, buffer at +0x100. */
    size_t name_length = strlen(type_name);
    uint16_t* name_buffer = (uint16_t*)(host + 0x100);
    for (size_t i = 0; i < name_length; ++i)
        name_buffer[i] = (uint16_t)(uint8_t)type_name[i];
    name_buffer[name_length] = 0;
    uint16_t length = (uint16_t)(name_length * 2u);
    uint16_t maximum = (uint16_t)(length + 2u);
    uint64_t buffer_va = object_va + 0x100;
    memcpy(host + 0x10, &length, sizeof(length));
    memcpy(host + 0x12, &maximum, sizeof(maximum));
    memcpy(host + 0x18, &buffer_va, sizeof(buffer_va));
    /* CallbackList at 0xC8 */
    uint64_t callback_links[2] = { object_va + 0xC8, object_va + 0xC8 };
    memcpy(host + 0xC8, callback_links, sizeof(callback_links));
    /* Index at 0x28 and TotalNumberOfObjects/Handles at 0x2C/0x30 stay zero
     * as in Kernemul, which owns object bookkeeping separately. */
    if (lwk_runtime_image_write(global_va, &object_va, sizeof(object_va)) != 0) {
        LOG_INFO("[NT_DATA_GLOBAL] name=%s guest=0x%016llx write_unmapped",
                 global_name, (unsigned long long)global_va);
        return -1;
    }
    LOG_INFO("[NT_DATA_GLOBAL] name=%s guest=0x%016llx object_type=0x%016llx type=%s",
             global_name, (unsigned long long)global_va,
             (unsigned long long)object_va, type_name);
    return 0;
}

NTSTATUS lwk_kernel_runtime_bootstrap(LWK_KERNEL_RUNTIME* runtime,
                                       const char* nt_path,
                                       uint64_t guest_base,
                                       const LWK_KERNEL_PROFILE* profile,
                                       const LWK_KERNEL_SYMBOL_TABLE* symbols) {
    if (!runtime || !nt_path || !guest_base || !profile || !symbols ||
        !symbols->mm_physical_memory_block_valid ||
        !symbols->mm_physical_memory_block_rva)
        return STATUS_INVALID_PARAMETER;
    memset(runtime, 0, sizeof(*runtime));
    runtime->profile = *profile;
    runtime->symbols = *symbols;
    if (lwk_kernel_profile_set(profile) != 0 ||
        lwk_kernel_profile_set_mm_physical_memory_block_rva(
            symbols->mm_physical_memory_block_rva) != 0)
        return STATUS_INVALID_PARAMETER;
    runtime->image = pe_load_at_guest_base(nt_path, guest_base);
    if (!runtime->image.base_address) return STATUS_UNSUCCESSFUL;
    if (!runtime->image.fixed_base && pe_apply_relocations(&runtime->image) != 0)
        return STATUS_UNSUCCESSFUL;
    if (lwk_guest_module_register_image("ntoskrnl.exe", &runtime->image) != 0)
        return STATUS_INSUFFICIENT_RESOURCES;
    /* The PE image's own boot-time initialisers never ran.  A few exported
     * data globals must state the modeled kernel-debugger truth explicitly:
     * KdDebuggerNotPresent is a BOOLEAN where TRUE means "no debugger", so a
     * zero from the image tells drivers a kernel debugger is attached.  Seed
     * the trio that describe the debugger state (Kernemul writes the same). */
    {
        static const struct {
            const char* name;
            uint8_t value;
        } debugger_globals[] = {
            { "KdDebuggerNotPresent", 1 },
            { "KdDebuggerEnabled", 0 },
            { "KdEnteredDebugger", 0 },
        };
        for (size_t i = 0; i < sizeof(debugger_globals) / sizeof(debugger_globals[0]); ++i) {
            uint64_t guest_va = 0;
            PE_EXPORT_KIND kind = PE_EXPORT_NAMED;
            if (pe_find_export(&runtime->image, debugger_globals[i].name,
                               &guest_va, &kind) != 0) {
                LOG_INFO("[NT_DATA_GLOBAL] name=%s missing_from_exports",
                         debugger_globals[i].name);
                continue;
            }
            void* slot = lwk_address_space_translate_write(guest_va, 1);
            if (!slot) {
                LOG_INFO("[NT_DATA_GLOBAL] name=%s guest=0x%016llx write_unmapped",
                         debugger_globals[i].name,
                         (unsigned long long)guest_va);
                continue;
            }
            memcpy(slot, &debugger_globals[i].value, 1);
            LOG_INFO("[NT_DATA_GLOBAL] name=%s guest=0x%016llx value=0x%02x",
                     debugger_globals[i].name, (unsigned long long)guest_va,
                     (unsigned)debugger_globals[i].value);
        }
    }
    /* Object manager type globals are exported by the image but null until
     * ObCreateObjectType runs.  Publish minimal _OBJECT_TYPE records for the
     * types a driver can resolve from the export table. */
    {
        static const struct {
            const char* global;
            const char* type_name;
        } object_types[] = {
            { "PsProcessType", "Process" },
            { "PsThreadType", "Thread" },
            { "IoFileObjectType", "File" },
            { "MmSectionObjectType", "Section" },
            { "ExEventObjectType", "Event" },
        };
        runtime->object_type_count = 0;
        for (size_t i = 0; i < sizeof(object_types) / sizeof(object_types[0]); ++i) {
            if (lwk_runtime_init_object_type(
                    &runtime->image,
                    &runtime->object_types[runtime->object_type_count],
                    object_types[i].global, object_types[i].type_name) == 0)
                runtime->object_type_count++;
        }
    }
    /* Non-exported ntoskrnl data globals used by KeCapturePersistentThreadState
     * and by drivers that walk active processes/PTE self-map.  Several 28000
     * revisions share SizeOfImage=0x1459000 but have different private RVAs,
     * so select the layout by a revision-specific exported RVA. */
    if (runtime->image.image_size == 0x1459000u) {
        const uint64_t base = runtime->image.guest_base;
        uint64_t ntbuild_va = 0;
        PE_EXPORT_KIND ntbuild_kind = PE_EXPORT_NAMED;
        int rev_f231 = 0;
        if (pe_find_export(&runtime->image, "NtBuildNumber", &ntbuild_va,
                           &ntbuild_kind) == 0 &&
            ntbuild_va >= base && ntbuild_va - base == UINT64_C(0xE0A840))
            rev_f231 = 1;
        /* Layouts from the matching public PDBs:
         *   71be168d... : Kernemul pinned image (original layout)
         *   f231c783... : Windows 10.0.28000.3779 cache image (used by harness) */
        const uint64_t kdbg = base + UINT64_C(0xE01070);
        const uint64_t kdbg_head = base +
            (rev_f231 ? UINT64_C(0xF5A940) : UINT64_C(0xF5A850));
        const uint64_t active_head = base +
            (rev_f231 ? UINT64_C(0xF0B520) : UINT64_C(0xF0B2D0));
        const uint64_t psntos_base = base + UINT64_C(0xFC1C40);
        const uint64_t time_increment = base +
            (rev_f231 ? UINT64_C(0xFC1C8C) : UINT64_C(0xFC1C88));
        const uint64_t exp_tick_multiplier = base +
            (rev_f231 ? UINT64_C(0xF03A20) : UINT64_C(0xF03824));
        const uint64_t pi_ddb_cache = base +
            (rev_f231 ? UINT64_C(0xFD90B8) : UINT64_C(0xFD9088));
        const uint64_t pi_ddb_lock = base +
            (rev_f231 ? UINT64_C(0xF85480) : UINT64_C(0xF85380));
        const uint64_t callback_head = base +
            (rev_f231 ? UINT64_C(0xEFC730) : UINT64_C(0xEFC610));
        const uint64_t exp_callback_head = base +
            (rev_f231 ? UINT64_C(0xEFF870) : UINT64_C(0xEFF730));
        const uint64_t pfn_db = base + UINT64_C(0xFC1D88);
        const uint64_t pte_base = base + UINT64_C(0xFC04B0);
        const uint64_t kdbg_size = rev_f231 ? UINT64_C(0x3A8) : UINT64_C(0x3A0);
        uint64_t qword = 0;
        void* slot;
        /* Non-exported boot-time globals. */
        (void)lwk_runtime_image_write_u64(psntos_base, base); /* PsNtosImageBase */
        (void)lwk_runtime_image_write_u32(time_increment, 156250u); /* KeTimeIncrement */
        (void)lwk_runtime_image_write_u32(exp_tick_multiplier, 0x0FA00000u); /* ExpTickCountMultiplier */
        if (rev_f231) {
            /* KeQueryTimeIncrement/KeInitializeClock consume these too. */
            (void)lwk_runtime_image_write_u32(base + UINT64_C(0xFC1BA0), 156250u); /* KeMaximumIncrement */
            (void)lwk_runtime_image_write_u32(base + UINT64_C(0xFC1D0C), 156250u); /* KeNonHrTimeIncrement */
            (void)lwk_runtime_image_write_u32(base + UINT64_C(0xFC1CB0), 156250u); /* KePseudoHrTimeIncrement */
        }
        (void)lwk_runtime_init_list_head(pi_ddb_cache); /* PiDDBCacheList */
        (void)lwk_runtime_init_list_head(callback_head); /* CallbackListHead */
        (void)lwk_runtime_init_list_head(exp_callback_head); /* ExpCallbackListHead */
        /* PiDDBLock: zeroed ERESOURCE with a self-linked SystemResourcesList. */
        if ((slot = lwk_address_space_translate_write(pi_ddb_lock, 0x68)) != NULL) {
            memset(slot, 0, 0x68);
            qword = pi_ddb_lock;
            memcpy(slot, &qword, 8);
            memcpy((uint8_t*)slot + 8, &qword, 8);
        }
        if ((slot = lwk_address_space_translate_write(kdbg, 8)) != NULL) {
            qword = kdbg_head;
            memcpy(slot, &qword, 8);
        }
        if ((slot = lwk_address_space_translate_write(kdbg + 8, 8)) != NULL) {
            qword = kdbg_head;
            memcpy(slot, &qword, 8);
        }
        if ((slot = lwk_address_space_translate_write(kdbg_head, 8)) != NULL) {
            qword = kdbg;
            memcpy(slot, &qword, 8);
        }
        if ((slot = lwk_address_space_translate_write(kdbg_head + 8, 8)) != NULL) {
            qword = kdbg;
            memcpy(slot, &qword, 8);
        }
        uint32_t u32 = 0x4742444Bu;
        if ((slot = lwk_address_space_translate_write(kdbg + 0x10, 4)) != NULL)
            memcpy(slot, &u32, 4);
        u32 = (uint32_t)kdbg_size;
        if ((slot = lwk_address_space_translate_write(kdbg + 0x14, 4)) != NULL)
            memcpy(slot, &u32, 4);
        qword = base;
        if ((slot = lwk_address_space_translate_write(kdbg + 0x18, 8)) != NULL)
            memcpy(slot, &qword, 8);
        if (rev_f231) {
            /* KdInitSystem stores the result of MmGetPagedPoolCommitPointer(). */
            qword = base + UINT64_C(0xE36950);
            if ((slot = lwk_address_space_translate_write(kdbg + 0x170, 8)) != NULL)
                memcpy(slot, &qword, 8);
            /* KDBG.KdpLoaderDebuggerBlock points at the loader-debugger block. */
            qword = base + UINT64_C(0xF5A950);
            if ((slot = lwk_address_space_translate_write(kdbg + 0x2D8, 8)) != NULL)
                memcpy(slot, &qword, 8);
        }
        qword = UINT64_C(0xFFFFF68000000000);
        if ((slot = lwk_address_space_translate_write(kdbg + 0x360, 8)) != NULL)
            memcpy(slot, &qword, 8);
        if ((slot = lwk_address_space_translate_write(active_head, 8)) != NULL) {
            qword = active_head;
            memcpy(slot, &qword, 8);
        }
        if ((slot = lwk_address_space_translate_write(active_head + 8, 8)) != NULL) {
            qword = active_head;
            memcpy(slot, &qword, 8);
        }
        qword = UINT64_C(0xFFFFFA8000000000);
        if ((slot = lwk_address_space_translate_write(pfn_db, 8)) != NULL)
            memcpy(slot, &qword, 8);
        qword = UINT64_C(0xFFFFF68000000000);
        if ((slot = lwk_address_space_translate_write(pte_base, 8)) != NULL)
            memcpy(slot, &qword, 8);
        LOG_INFO("[NT_DATA_GLOBAL] layout=%s KdDebuggerDataBlock=0x%016llx"
                 " PsActiveProcessHead=0x%016llx MmPfnDatabase=0x%016llx",
                 rev_f231 ? "f231-28000.3779" : "71be-28000",
                 (unsigned long long)kdbg,
                 (unsigned long long)active_head,
                 (unsigned long long)UINT64_C(0xFE0000000000));
    }
    lwk_kernel_profile_get(&runtime->profile);
    if (lwk_kernel_boot_state_build(&runtime->profile,
                                    &runtime->boot_state) != 0 ||
        !NT_SUCCESS(lwk_kernel_boot_state_materialize(
            &runtime->boot_state, runtime->image.guest_base)))
        return STATUS_UNSUCCESSFUL;
    runtime->bootstrapped = 1;
    LOG_INFO("[KERNEL_BOOT_PHYSICAL_MEMORY] kernel_base=0x%016llx "
             "symbol_rva=0x%llx symbol_va=0x%016llx descriptor_va=0x%016llx "
             "runs=%u pages=%llu validated=YES",
             (unsigned long long)runtime->image.guest_base,
             (unsigned long long)runtime->symbols.mm_physical_memory_block_rva,
             (unsigned long long)runtime->boot_state.mm_physical_memory_block_symbol_guest,
             (unsigned long long)runtime->boot_state.physical_memory_descriptor_guest,
             runtime->boot_state.physical_memory.run_count,
             (unsigned long long)runtime->boot_state.physical_memory.total_pages);
    return lwk_kernel_runtime_validate(runtime);
}

NTSTATUS lwk_kernel_runtime_validate(const LWK_KERNEL_RUNTIME* runtime) {
    if (!runtime || !runtime->bootstrapped ||
        !runtime->image.guest_base ||
        !NT_SUCCESS(lwk_kernel_boot_state_validate(&runtime->boot_state)))
        return STATUS_UNSUCCESSFUL;
    uint64_t pointer = 0;
    void* slot = lwk_address_space_translate_read(
        runtime->boot_state.mm_physical_memory_block_symbol_guest,
        sizeof(pointer));
    if (!slot) return STATUS_ACCESS_VIOLATION;
    memcpy(&pointer, slot, sizeof(pointer));
    if (pointer != runtime->boot_state.physical_memory_descriptor_guest)
        return STATUS_UNSUCCESSFUL;
    return STATUS_SUCCESS;
}

void lwk_kernel_runtime_destroy(LWK_KERNEL_RUNTIME* runtime) {
    if (!runtime) return;
    for (size_t i = 0; i < runtime->object_type_count; ++i) {
        lwk_page_provider_unregister_range(
            runtime->object_types[i].guest_va, runtime->object_types[i].size);
        lwk_driver_entry_free_object(&runtime->object_types[i]);
    }
    lwk_kernel_boot_state_destroy(&runtime->boot_state);
    memset(runtime, 0, sizeof(*runtime));
}

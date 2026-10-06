#include "nt/kernel_profile.h"
#include "nt/amd64_processor_layout.h"
#include "nt/thread_environment.h"
#include <string.h>

static LWK_KERNEL_PROFILE g_profile;

static int valid_load_mode(LWK_LOAD_MODE mode) {
    return mode >= LWK_LOAD_MODE_ANALYSIS && mode <= LWK_LOAD_MODE_REPLAY;
}

static int valid_oracle_source(LWK_ORACLE_SOURCE source) {
    return source >= LWK_ORACLE_STRUCTURAL && source <= LWK_ORACLE_UNKNOWN;
}

static int valid_module_runtime(const LWK_MODULE_RUNTIME_BINDING* binding) {
    if (!binding->valid) return binding->module_name[0] == 0;
    return binding->module_name[0] && binding->writable_size &&
        binding->initial_source >= LWK_MODULE_RUNTIME_INITIAL_NONE &&
        binding->initial_source <= LWK_MODULE_RUNTIME_INITIAL_PROFILE_BYTES &&
        binding->initial_size <= LWK_MODULE_RUNTIME_INITIAL_MAX &&
        (binding->initial_source != LWK_MODULE_RUNTIME_INITIAL_PROFILE_BYTES ||
         binding->initial_size <= binding->writable_size);
}

void lwk_kernel_profile_reset(void) {
    memset(&g_profile, 0, sizeof(g_profile));
    g_profile.version = LWK_KERNEL_PROFILE_VERSION;
    g_profile.load_mode = LWK_LOAD_MODE_ANALYSIS;
    g_profile.default_oracle = LWK_ORACLE_UNKNOWN;
    g_profile.driver_object_flags_source = LWK_ORACLE_UNKNOWN;
    g_profile.entry_tf_source = LWK_ORACLE_UNKNOWN;
    g_profile.cpu.rflags = UINT64_C(0x202);
    g_profile.cpu.rflags_valid = 1;
    g_profile.cpu.cpl = 0;
    g_profile.highest_user_address = LWK_AMD64_DEFAULT_HIGHEST_USER_ADDRESS;
    g_profile.highest_user_address_valid = 1;
}

void lwk_kernel_profile_get(LWK_KERNEL_PROFILE* out) {
    if (out) *out = g_profile;
}

int lwk_kernel_profile_set(const LWK_KERNEL_PROFILE* profile) {
    if (!profile || profile->version != LWK_KERNEL_PROFILE_VERSION ||
        !valid_load_mode(profile->load_mode) ||
        !valid_oracle_source(profile->default_oracle) ||
        !valid_oracle_source(profile->driver_object_flags_source) ||
        !valid_oracle_source(profile->entry_tf_source) ||
        profile->msr_count > LWK_PROFILE_MAX_MSR ||
        (profile->highest_user_address_valid &&
         (!profile->highest_user_address ||
          profile->highest_user_address > LWK_AMD64_DEFAULT_HIGHEST_USER_ADDRESS)) ||
        profile->entry_stack_size > sizeof(profile->entry_stack) ||
         profile->physical_run_count > LWK_PHYS_MAX_RUNS ||
         !valid_module_runtime(&profile->module_runtime) ||
        (profile->physical_memory_valid && !profile->physical_run_count))
        return -1;
    if (profile->physical_memory_valid) {
        LWK_PHYSICAL_MEMORY memory;
        lwk_physical_memory_reset(&memory);
        for (uint32_t i = 0; i < profile->physical_run_count; ++i) {
            if (lwk_physical_memory_add_run(&memory,
                                            profile->physical_runs[i].base_pfn,
                                            profile->physical_runs[i].page_count,
                                            profile->physical_runs[i].node,
                                            profile->physical_runs[i].flags) != 0)
                return -1;
        }
    }
    g_profile = *profile;
    g_profile.windows_build[sizeof(g_profile.windows_build) - 1] = 0;
    g_profile.target_hash[sizeof(g_profile.target_hash) - 1] = 0;
    g_profile.profile_name[sizeof(g_profile.profile_name) - 1] = 0;
    return 0;
}

int lwk_kernel_profile_set_module_runtime(const LWK_MODULE_RUNTIME_BINDING* binding) {
    if (!binding || !valid_module_runtime(binding)) return -1;
    g_profile.module_runtime = *binding;
    g_profile.module_runtime.module_name[sizeof(g_profile.module_runtime.module_name) - 1] = 0;
    return 0;
}

int lwk_kernel_profile_set_load_context(LWK_LOAD_MODE mode,
                                        LWK_ORACLE_SOURCE source,
                                        const char* profile_name) {
    if (!valid_load_mode(mode) || !valid_oracle_source(source)) return -1;
    g_profile.load_mode = mode;
    g_profile.default_oracle = source;
    if (profile_name) {
        strncpy(g_profile.profile_name, profile_name,
                sizeof(g_profile.profile_name) - 1);
        g_profile.profile_name[sizeof(g_profile.profile_name) - 1] = 0;
    } else {
        g_profile.profile_name[0] = 0;
    }
    return 0;
}

int lwk_kernel_profile_set_image_contract(uint64_t entry_rva,
                                          uint64_t image_size) {
    if (!image_size || entry_rva >= image_size) return -1;
    g_profile.image_entry_rva = entry_rva;
    g_profile.image_size = image_size;
    return 0;
}

int lwk_kernel_profile_set_driver_flags(uint32_t flags,
                                        LWK_ORACLE_SOURCE source) {
    if (!valid_oracle_source(source)) return -1;
    g_profile.driver_object_flags = flags;
    g_profile.driver_object_flags_valid = 1;
    g_profile.driver_object_flags_source = source;
    return 0;
}

int lwk_kernel_profile_set_entry_tf(uint8_t tf,
                                    LWK_ORACLE_SOURCE source) {
    if (tf > 1 || !valid_oracle_source(source)) return -1;
    g_profile.entry_tf = tf;
    g_profile.entry_tf_valid = 1;
    g_profile.entry_tf_source = source;
    return 0;
}

int lwk_kernel_profile_set_physical_memory(const LWK_PHYSICAL_RUN* runs,
                                           uint32_t count) {
    if (!runs || !count || count > LWK_PHYS_MAX_RUNS) return -1;
    LWK_PHYSICAL_MEMORY memory;
    lwk_physical_memory_reset(&memory);
    for (uint32_t i = 0; i < count; ++i) {
        if (lwk_physical_memory_add_run(&memory, runs[i].base_pfn,
                                        runs[i].page_count, runs[i].node,
                                        runs[i].flags) != 0)
            return -1;
    }
    g_profile.physical_memory_valid = 1;
    g_profile.physical_run_count = count;
    memcpy(g_profile.physical_runs, runs, count * sizeof(*runs));
    return 0;
}

int lwk_kernel_profile_set_mm_physical_memory_block_rva(uint64_t rva) {
    if (!rva) return -1;
    g_profile.mm_physical_memory_block_rva = rva;
    g_profile.mm_physical_memory_block_rva_valid = 1;
    return 0;
}

int lwk_kernel_profile_set_highest_user_address(uint64_t address) {
    /* AMD64 Windows user addresses are canonical low-half VAs. */
    if (!address || address > LWK_AMD64_DEFAULT_HIGHEST_USER_ADDRESS) return -1;
    g_profile.highest_user_address = address;
    g_profile.highest_user_address_valid = 1;
    return 0;
}

int lwk_kernel_profile_set_msr(uint32_t number, uint64_t value) {
    for (size_t i = 0; i < g_profile.msr_count; ++i) {
        if (g_profile.msrs[i].number == number) {
            g_profile.msrs[i].value = value;
            g_profile.msrs[i].valid = 1;
            return 0;
        }
    }
    if (g_profile.msr_count >= LWK_PROFILE_MAX_MSR) return -1;
    g_profile.msrs[g_profile.msr_count++] = (LWK_MSR_VALUE){number, 1, value};
    return 0;
}

NTSTATUS lwk_kernel_profile_read_msr(uint32_t number, uint64_t* value) {
    if (!value) return STATUS_INVALID_PARAMETER;
    for (size_t i = 0; i < g_profile.msr_count; ++i) {
        if (g_profile.msrs[i].number == number && g_profile.msrs[i].valid) {
            *value = g_profile.msrs[i].value;
            return STATUS_SUCCESS;
        }
    }
    *value = 0;
    return STATUS_NOT_SUPPORTED;
}

int lwk_kernel_profile_set_object_graph(const LWK_KERNEL_OBJECT_GRAPH* graph) {
    if (!graph) return -1;
    g_profile.objects = *graph;
    if (!g_profile.objects.current_thread) g_profile.objects.current_thread = graph->kthread;
    if (!g_profile.objects.current_process) g_profile.objects.current_process = graph->eprocess;
    return 0;
}

int lwk_kernel_profile_apply_thread_graph(void) {
    LWK_THREAD_CONTEXT context;
    memset(&context, 0, sizeof(context));
    context.irql = 0;
    context.previous_mode = KernelMode;
    context.previous_mode_valid = 0;
    context.system_thread = 1;
    context.guest_kthread_va = g_profile.objects.current_thread;
    context.guest_process_va = g_profile.objects.current_process;
    context.gs_base = g_profile.objects.kpcr;
    lwk_bind_thread_context(&context);
    return 0;
}

__attribute__((constructor)) static void lwk_kernel_profile_ctor(void) {
    lwk_kernel_profile_reset();
}

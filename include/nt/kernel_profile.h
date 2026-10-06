#ifndef LWK_KERNEL_PROFILE_H
#define LWK_KERNEL_PROFILE_H

#include "nt/ntdef.h"
#include "runtime/physical_memory.h"
#include <stddef.h>
#include <stdint.h>

#define LWK_KERNEL_PROFILE_VERSION 1
#define LWK_PROFILE_MAX_MSR 32
#define LWK_MODULE_RUNTIME_INITIAL_MAX 64

typedef enum _LWK_MODULE_RUNTIME_INITIAL_SOURCE {
    LWK_MODULE_RUNTIME_INITIAL_NONE = 0,
    LWK_MODULE_RUNTIME_INITIAL_ZERO,
    LWK_MODULE_RUNTIME_INITIAL_PROFILE_BYTES,
} LWK_MODULE_RUNTIME_INITIAL_SOURCE;

typedef struct _LWK_MODULE_RUNTIME_BINDING {
    uint8_t valid;
    char module_name[64];
    uint64_t field_rva;
    uint64_t pc_value_delta;
    uint32_t writable_size;
    LWK_MODULE_RUNTIME_INITIAL_SOURCE initial_source;
    uint32_t initial_size;
    uint8_t initial_bytes[LWK_MODULE_RUNTIME_INITIAL_MAX];
} LWK_MODULE_RUNTIME_BINDING;

typedef enum _LWK_ORACLE_SOURCE {
    LWK_ORACLE_STRUCTURAL = 0,
    LWK_ORACLE_PE_DERIVED,
    LWK_ORACLE_NTLOADDRIVER,
    LWK_ORACLE_BOOT,
    LWK_ORACLE_MODELED,
    LWK_ORACLE_UNKNOWN,
} LWK_ORACLE_SOURCE;

typedef enum _LWK_LOAD_MODE {
    LWK_LOAD_MODE_ANALYSIS = 0,
    LWK_LOAD_MODE_NTLOADDRIVER,
    LWK_LOAD_MODE_BOOT,
    LWK_LOAD_MODE_REPLAY,
} LWK_LOAD_MODE;

typedef struct _LWK_CPU_CONTEXT {
    uint64_t gpr[16];
    uint64_t rip;
    uint64_t rsp;
    uint64_t rflags;
    uint64_t cr[5]; /* CR0, CR2, CR3, CR4, CR8 */
    uint64_t dr[8];
    uint64_t gs_base;
    uint64_t fs_base;
    uint8_t cpl;
    uint8_t rflags_valid;
    uint8_t control_valid;
    uint8_t debug_valid;
} LWK_CPU_CONTEXT;

typedef struct _LWK_MSR_VALUE {
    uint32_t number;
    uint32_t valid;
    uint64_t value;
} LWK_MSR_VALUE;

typedef struct _LWK_KERNEL_OBJECT_GRAPH {
    uint64_t kpcr;
    uint64_t kprcb;
    uint64_t kthread;
    uint64_t ethread;
    uint64_t eprocess;
    uint64_t current_thread;
    uint64_t current_process;
} LWK_KERNEL_OBJECT_GRAPH;

typedef struct _LWK_KERNEL_PROFILE {
    uint32_t version;
    LWK_LOAD_MODE load_mode;
    LWK_ORACLE_SOURCE default_oracle;
    char profile_name[64];
    char windows_build[64];
    char target_hash[65];
    LWK_CPU_CONTEXT cpu;
    LWK_MSR_VALUE msrs[LWK_PROFILE_MAX_MSR];
    size_t msr_count;
    LWK_KERNEL_OBJECT_GRAPH objects;
    uint8_t entry_stack[0x400];
    uint8_t entry_stack_valid[0x400];
    size_t entry_stack_size;
    uint64_t image_entry_rva;
    uint64_t image_size;
    uint32_t driver_object_flags;
    uint8_t driver_object_flags_valid;
    LWK_ORACLE_SOURCE driver_object_flags_source;
    uint8_t entry_tf;
    uint8_t entry_tf_valid;
    LWK_ORACLE_SOURCE entry_tf_source;
    uint8_t physical_memory_valid;
    uint32_t physical_run_count;
    LWK_PHYSICAL_RUN physical_runs[LWK_PHYS_MAX_RUNS];
    uint64_t mm_physical_memory_block_rva;
    uint8_t mm_physical_memory_block_rva_valid;
    uint64_t highest_user_address;
    uint8_t highest_user_address_valid;
    LWK_MODULE_RUNTIME_BINDING module_runtime;
} LWK_KERNEL_PROFILE;

void lwk_kernel_profile_reset(void);
void lwk_kernel_profile_get(LWK_KERNEL_PROFILE* out);
int lwk_kernel_profile_set(const LWK_KERNEL_PROFILE* profile);
int lwk_kernel_profile_set_msr(uint32_t number, uint64_t value);
NTSTATUS lwk_kernel_profile_read_msr(uint32_t number, uint64_t* value);
int lwk_kernel_profile_set_object_graph(const LWK_KERNEL_OBJECT_GRAPH* graph);
int lwk_kernel_profile_apply_thread_graph(void);
int lwk_kernel_profile_set_load_context(LWK_LOAD_MODE mode,
                                        LWK_ORACLE_SOURCE source,
                                        const char* profile_name);
int lwk_kernel_profile_set_image_contract(uint64_t entry_rva,
                                          uint64_t image_size);
int lwk_kernel_profile_set_driver_flags(uint32_t flags,
                                        LWK_ORACLE_SOURCE source);
int lwk_kernel_profile_set_entry_tf(uint8_t tf,
                                     LWK_ORACLE_SOURCE source);
int lwk_kernel_profile_set_physical_memory(const LWK_PHYSICAL_RUN* runs,
                                           uint32_t count);
int lwk_kernel_profile_set_mm_physical_memory_block_rva(uint64_t rva);
int lwk_kernel_profile_set_highest_user_address(uint64_t address);
int lwk_kernel_profile_set_module_runtime(const LWK_MODULE_RUNTIME_BINDING* binding);

#endif

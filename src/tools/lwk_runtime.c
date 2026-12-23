
#include "pe/pe_loader.h"
#include "pe/pe_format.h"
#include "pe/import_audit.h"
#include "pe/import_address_space.h"
#include "pe/import_registry.h"
#include "nt/guest_module_registry.h"
#include "nt/stub_override.h"
#include "driver/driver_runtime.h"
#include "driver/dispatch.h"
#include "driver/device.h"
#include "driver/irp.h"
#include "driver/log.h"
#include "trace/lwk_chunk.h"
#include "runtime/memory_region.h"
#include "runtime/host_stacks.h"
#include "runtime/guest_resources.h"
#include "runtime/native_stack.h"
#include "runtime/execution_domain.h"
#include "runtime/native_frames.h"
#include "runtime/tsc_control.h"
#include "nt/guest_ptr.h"
#include "nt/guest_memory_operand.h"
#include "nt/privileged_register.h"
#include "nt/sync_stubs.h"
#include "nt/timer_stubs.h"
#include "nt/file_stubs.h"
#include "nt/fs_core.h"
#include "nt/kuser_shared_data.h"
#include "nt/trap_stubs.h"
#include "nt/object_manager.h"
#include "nt/pool_stubs.h"
#include "nt/runtime_trace.h"
#include "nt/runtime_event_trace.h"
#include "nt/trace_ring.h"
#include "runtime/address_space.h"
#include "runtime/scheduler.h"
#include "nt/ntstatus_decode.h"
#include "nt/nt_image_fetch.h"
#include "nt/utf16.h"
#include "nt/guest_exception.h"
#include "nt/cpu_environment.h"
#include "nt/process_registry.h"
#include "nt/page_provider.h"
#include "nt/amd64_unwind.h"
#include "nt/exception_dispatch.h"
#include "nt/c_specific_handler.h"
#include "nt/kernel_profile.h"
#include "nt/kernel_execution_context.h"
#include "nt/page_table.h"
#include "nt/thread_environment.h"
#include "nt/list_entry.h"
#include "nt/guest_copy.h"
#include "nt/module_runtime.h"
#include "nt/guest_address_profile.h"
#include "nt/amd64_processor_layout.h"

#include "nt/kernel_callbacks.h"
#include "nt/system_stubs.h"
#include "lwk_ipc_proto.h"

#include <inttypes.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#endif

#ifndef _WIN32
#include <signal.h>
#include <setjmp.h>
#include <time.h>
#include <ucontext.h>
#include "runtime/debug_flags.h"
#include <unistd.h>

extern void* RtlPcToFileHeader(void* PcValue, void** BaseOfImage);
extern uint32_t DbgPrompt(const char* Prompt, void* Response, uint32_t Length);
#include <errno.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <fcntl.h>
#include <linux/perf_event.h>
#include <linux/hw_breakpoint.h>
#include <asm/prctl.h>
#ifndef TRAP_PERF
#define TRAP_PERF 6
#endif
#ifndef PERF_ATTR_SIGTRAP_BIT
#define PERF_ATTR_SIGTRAP_BIT 1u
#endif
#ifndef MAP_STACK
#define MAP_STACK 0
#endif

static int diagnostic_trace_enabled(void) {
    static int enabled = -1;
    if (enabled < 0) enabled = getenv("LWK_VERBOSE_DIAGNOSTICS") != NULL;
    return enabled;
}

/* Serve real Windows system files from the reference host fs_x86_64 tree.
 * The driver opens these paths during its module-integrity scan; on Windows
 * they always exist, so the guest FS must not report NOT_FOUND for them.
 * The image backend does not own its backing bytes; the allocation lives for
 * the rest of the harness process. */
static uint8_t* lwk_read_host_file_bytes(const char* path, size_t* size_out) {
    if (!path || !*path || !size_out) return NULL;
    FILE* file = fopen(path, "rb");
    if (!file) return NULL;
    if (fseek(file, 0, SEEK_END) != 0) { fclose(file); return NULL; }
    long length = ftell(file);
    if (length <= 0) { fclose(file); return NULL; }
    if (fseek(file, 0, SEEK_SET) != 0) { fclose(file); return NULL; }
    uint8_t* data = (uint8_t*)malloc((size_t)length);
    if (!data) { fclose(file); return NULL; }
    if (fread(data, 1, (size_t)length, file) != (size_t)length) {
        free(data);
        fclose(file);
        return NULL;
    }
    fclose(file);
    *size_out = (size_t)length;
    return data;
}

static void lwk_register_host_system_image(const char* guest_path,
                                           const char* const* candidates,
                                           size_t candidate_count) {
    if (!guest_path || !candidates) return;
    const char* chosen = NULL;
    for (size_t i = 0; i < candidate_count; ++i) {
        const char* path = candidates[i];
        if (path && *path && access(path, R_OK) == 0) {
            chosen = path;
            break;
        }
    }
    if (!chosen) {
        fprintf(stderr, "[SYSTEM_FILE_IMAGE] path=%s source=missing\n",
                guest_path);
        return;
    }
    size_t size = 0;
    uint8_t* data = lwk_read_host_file_bytes(chosen, &size);
    if (!data) {
        fprintf(stderr, "[SYSTEM_FILE_IMAGE] path=%s source=%s read=failed\n",
                guest_path, chosen);
        return;
    }
    int status = lwk_file_stub_register_image(guest_path, data, size);
    fprintf(stderr, "[SYSTEM_FILE_IMAGE] path=%s source=%s size=0x%zX status=%d\n",
            guest_path, chosen, size, status);
    if (status != 0) free(data);
}

static const char* lwk_engine_root_dir(void) {
    static char root[PATH_MAX];
    static int initialized;
    if (!initialized) {
        initialized = 1;
#ifndef _WIN32
        char exe[PATH_MAX];
        ssize_t n = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
        if (n > 0) {
            exe[n] = 0;
            char* slash = strrchr(exe, '/');
            if (slash) {
                *slash = 0; /* .../libexec */
                slash = strrchr(exe, '/');
                if (slash) *slash = 0; /* engine root */
                snprintf(root, sizeof(root), "%s", exe);
            }
        }
#endif
    }
    return root[0] ? root : NULL;
}

#define LWK_SUPPORT_NAME_VARIANTS 8
static int lwk_support_name_variants(const char* rel,
                                     char names[LWK_SUPPORT_NAME_VARIANTS][PATH_MAX]) {
    if (!rel || !*rel) return 0;
    int count = 0;
    const char* base = strrchr(rel, '/');
    base = base ? base + 1 : rel;
    const char* seeds[2] = { base, rel };
    for (size_t s = 0; s < 2; ++s) {
        const char* seed = seeds[s];
        if (!seed || !*seed) continue;
        char forms[2][PATH_MAX];
        snprintf(forms[0], sizeof(forms[0]), "%s", seed);
        snprintf(forms[1], sizeof(forms[1]), "%s", seed);
        for (char* p = forms[1]; *p; ++p)
            if (*p >= 'A' && *p <= 'Z') *p = (char)(*p - 'A' + 'a');
        for (size_t f = 0; f < 2; ++f) {
            const char* form = forms[f];
            int duplicate = 0;
            for (int old = 0; old < count; ++old)
                if (strcmp(names[old], form) == 0) duplicate = 1;
            if (!duplicate && count < LWK_SUPPORT_NAME_VARIANTS)
                snprintf(names[count++], PATH_MAX, "%s", form);
            size_t len = strlen(form);
            if (len > 4 && (strcmp(form + len - 4, ".sys") == 0)) {
                char alias[PATH_MAX];
                snprintf(alias, sizeof(alias), "%.*s.dll", (int)(len - 4), form);
                duplicate = 0;
                for (int old = 0; old < count; ++old)
                    if (strcmp(names[old], alias) == 0) duplicate = 1;
                if (!duplicate && count < LWK_SUPPORT_NAME_VARIANTS)
                    snprintf(names[count++], PATH_MAX, "%s", alias);
            }
        }
    }
    return count;
}

/* Resolve a support image from an engine-local location (Wine's open-source
 * builtin PE files and/or a user-supplied system32 directory), without
 * requiring the build-host kernemul tree.  rel may contain a subdirectory
 * (e.g. drivers/cng.sys); Wine builtins are flat under
 * lib/wine/x86_64-windows so basename is tried there too. */
static int lwk_engine_support_path(const char* rel, char* out, size_t out_size) {
    if (!rel || !*rel || !out || out_size < 2) return 0;
    out[0] = 0;
    char names[LWK_SUPPORT_NAME_VARIANTS][PATH_MAX];
    int name_count = lwk_support_name_variants(rel, names);
    if (name_count <= 0) return 0;
    char candidate[PATH_MAX];
    const char* env_dirs[2] = { getenv("LWK_SYSTEM32_DIR"),
                                getenv("LWK_FS_SYSTEM32_DIR") };
    for (size_t i = 0; i < 2; ++i) {
        if (!env_dirs[i] || !*env_dirs[i]) continue;
        for (int k = 0; k < name_count; ++k) {
            int n = snprintf(candidate, sizeof(candidate), "%s/%s",
                             env_dirs[i], names[k]);
            if (n > 0 && (size_t)n < sizeof(candidate) &&
                access(candidate, R_OK) == 0) {
                snprintf(out, out_size, "%s", candidate);
                return 1;
            }
        }
    }
    const char* root = lwk_engine_root_dir();
    if (!root) return 0;
    const char* engine_dirs[3] = { "share/lwk/system32",
                                   "lib/wine/x86_64-windows",
                                   "lib/lwk/wine/x86_64-windows" };
    for (size_t d = 0; d < 3; ++d) {
        for (int k = 0; k < name_count; ++k) {
            int n = snprintf(candidate, sizeof(candidate), "%s/%s/%s",
                             root, engine_dirs[d], names[k]);
            if (n > 0 && (size_t)n < sizeof(candidate) &&
                access(candidate, R_OK) == 0) {
                snprintf(out, out_size, "%s", candidate);
                return 1;
            }
        }
    }
    return 0;
}

static int fault_entry_log_enabled(void) {
    static int enabled = -1;
    if (enabled < 0) {
        const char* verbose = getenv("LWK_VERBOSE_DIAGNOSTICS");
        const char* explicit_log = getenv("LWK_FAULT_ENTRY_LOG");
        enabled = (verbose && *verbose && strcmp(verbose, "0") != 0) ||
                  (explicit_log && *explicit_log &&
                   strcmp(explicit_log, "0") != 0);
    }
    return enabled;
}
#ifndef ARCH_SET_GS
#define ARCH_SET_GS 0x1001
#endif
#endif

#ifndef TARGET_DRIVER_PATH
#define TARGET_DRIVER_PATH "data/drivers/target_driver_newest.sys"
#endif

static const char* harness_target_driver_path(void) {
    static const char* cached = NULL;
    if (!cached) {
        const char* env = getenv("LWK_TARGET_DRIVER_PATH");
        cached = (env && *env) ? env : TARGET_DRIVER_PATH;
    }
    return cached;
}

#ifdef _WIN32

/* Restored from the previous harness: VEH that emulates canonical KUSER
 * accesses (KUSER_SHARED_DATA_ADDRESS..+KUSER_SHARED_DATA_SIZE) against the modeled shadow page.
 * Emulation keys on the fault address, so computed addressing such as
 * "mov r8,[rax+rcx]" (no register holding the canonical base) also works. */
static LONG WINAPI win32_veh_handler(EXCEPTION_POINTERS* ep) {
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code != EXCEPTION_ACCESS_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;

    ULONG_PTR fault_addr = (ULONG_PTR)ep->ExceptionRecord->ExceptionInformation[1];
    ULONG_PTR kuser_base = (ULONG_PTR)KUSER_SHARED_DATA_ADDRESS;
    ULONG_PTR kuser_end  = kuser_base + KUSER_SHARED_DATA_SIZE;

    if (fault_addr < kuser_base || fault_addr >= kuser_end)
        return EXCEPTION_CONTINUE_SEARCH;

    void* shadow = runtime_kuser_shared_data_address();
    if (!shadow) return EXCEPTION_CONTINUE_SEARCH;

    static int veh_count = 0;
    ULONG_PTR offset = fault_addr - kuser_base;
    CONTEXT* ctx = ep->ContextRecord;
    uint8_t* ip = (uint8_t*)ep->ExceptionRecord->ExceptionAddress;

    (void)veh_count; (void)offset; /* used in debug builds */

    int has_rex = 0;
    if (ip[0] >= 0x40 && ip[0] <= 0x4F) { has_rex = 1; ip++; }
    uint8_t rex = has_rex ? ip[-1] : 0;
    int rex_w = (rex >> 3) & 1;
    int rex_r = (rex >> 2) & 1;

    uintptr_t* const dest_map[16] = {
        &ctx->Rax, &ctx->Rcx, &ctx->Rdx, &ctx->Rbx,
        &ctx->Rsp, &ctx->Rbp, &ctx->Rsi, &ctx->Rdi,
        &ctx->R8,  &ctx->R9,  &ctx->R10, &ctx->R11,
        &ctx->R12, &ctx->R13, &ctx->R14, &ctx->R15
    };

    if (ip[0] == 0x8B || ip[0] == 0x8A) { /* MOV r, r/m */
        int is_byte = (ip[0] == 0x8A);
        int is_32bit = (!has_rex || !rex_w);
        uint8_t modrm = ip[1];
        int reg = ((modrm >> 3) & 7) | (rex_r << 3);
        uintptr_t* dst = (reg < 16) ? dest_map[reg] : NULL;
        if (dst) {
            if (is_byte) {
                *(uint64_t*)dst = (uint64_t)*(uint8_t*)((uint8_t*)shadow + offset);
            } else if (is_32bit) {
                *(uint64_t*)dst = (uint64_t)*(uint32_t*)((uint8_t*)shadow + offset);
            } else {
                memcpy(dst, (uint8_t*)shadow + offset, 8);
            }
            int insn_len = (has_rex ? 1 : 0) + 2;
            uint8_t modrm2 = ip[1];
            if ((modrm2 & 0xC7) == 0x04 && (modrm2 & 0xC0) != 0xC0) insn_len += 1; /* SIB */
            if ((modrm2 & 0xC0) == 0x40) insn_len += 1;                            /* disp8 */
            else if ((modrm2 & 0xC0) == 0x80) insn_len += 4;                       /* disp32 */
            ctx->Rip += insn_len;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }

    if (ip[0] == 0x0F && (ip[1] == 0xB6 || ip[1] == 0xB7)) { /* MOVZX r, r/m8|r/m16 */
        int is_word = (ip[1] == 0xB7);
        uint8_t modrm = ip[2];
        int reg = ((modrm >> 3) & 7) | (rex_r << 3);
        uintptr_t* dst = (reg < 16) ? dest_map[reg] : NULL;
        if (dst) {
            if (is_word) *(uint64_t*)dst = (uint64_t)*(uint16_t*)((uint8_t*)shadow + offset);
            else *(uint64_t*)dst = (uint64_t)*(uint8_t*)((uint8_t*)shadow + offset);
            int insn_len = (has_rex ? 1 : 0) + 3;
            uint8_t modrm2 = ip[2];
            if ((modrm2 & 0xC7) == 0x04 && (modrm2 & 0xC0) != 0xC0) insn_len += 1;
            if ((modrm2 & 0xC0) == 0x40) insn_len += 1;
            else if ((modrm2 & 0xC0) == 0x80) insn_len += 4;
            ctx->Rip += insn_len;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }

    if (ip[0] == 0x8D) { /* LEA r, m — resolve to the shadow address instead */
        uint8_t modrm = ip[1];
        int reg = ((modrm >> 3) & 7) | (rex_r << 3);
        uintptr_t* dst = (reg < 16) ? dest_map[reg] : NULL;
        if (dst) {
            *dst = (uintptr_t)shadow + offset;
            int insn_len = (has_rex ? 1 : 0) + 2;
            uint8_t modrm2 = ip[1];
            if ((modrm2 & 0xC7) == 0x04 && (modrm2 & 0xC0) != 0xC0) insn_len += 1;
            if ((modrm2 & 0xC0) == 0x40) insn_len += 1;
            else if ((modrm2 & 0xC0) == 0x80) insn_len += 4;
            ctx->Rip += insn_len;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }

    /* Fallback: rewrite any register holding a canonical KUSER address */
    uintptr_t shadow_addr = (uintptr_t)shadow + offset;
    for (int i = 0; i < 16; i++) {
        uintptr_t val = *dest_map[i];
        if (val >= kuser_base && val < kuser_end) {
            *dest_map[i] = shadow_addr;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        if (val == kuser_base) {
            *dest_map[i] = (uintptr_t)shadow;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

int main(void) {
    fprintf(stderr, "=== LWK Windows minimal DriverEntry test (VEH KUSER emulation) ===\n");
    fflush(stderr);

    AddVectoredExceptionHandler(1, win32_veh_handler);

    DRIVER_RUNTIME runtime = {0};
    NTSTATUS status = driver_runtime_load(&runtime, harness_target_driver_path());
    if (!NT_SUCCESS(status)) {
        fprintf(stderr, "driver_runtime_load failed: 0x%08X\n", status);
        return 1;
    }

    fprintf(stderr, "DriverEntry succeeded: status=0x%08X DeviceObject=%p\n",
            status, runtime.DriverObject.DeviceObject);
    driver_runtime_unload(&runtime);
    return 0;
}

#else /* !_WIN32 */

/* ------------------------------------------------------------------------- */
/* Investigation target                                                      */
/* ------------------------------------------------------------------------- */

/* Build-specific target RVAs live in one selectable profile. The defaults are
 * the reference vgk build; LWK_TARGET_PROFILE_PATH may override every field. */
#define LWK_TARGET_PROFILE_MAX_GAPS 16
typedef struct {
    uint64_t rip_rva;
    uint64_t writer_value;
    uint64_t observed_value;
    uint64_t required_mask;
} LWK_TARGET_GAP_PROFILE;

static uint64_t g_image_preferred_base = 0;

typedef struct {
    uint64_t trace_start_rva;
    uint64_t candidate_read_rva;
    uint64_t cmov_gate_rva;
    uint64_t route_r15_bt_rva;
    uint64_t selector_store_rva;
    uint64_t dispatcher_rva;
    uint64_t sgm_entry_rva;
    uint64_t sgm1_jmp_rva;
    uint64_t sgm2_jmp_rva;
    uint64_t continuation_context_rva;
    uint64_t continuation_base_rva;
    uint64_t continuation_read_rva;
    uint64_t continuation_writer_rva;
    uint64_t pool_decode_rva;
    uint64_t state_selector_offset;
    uint64_t state_base_offset;
    size_t gap_count;
    LWK_TARGET_GAP_PROFILE gaps[LWK_TARGET_PROFILE_MAX_GAPS];
} LWK_TARGET_PROFILE;

static LWK_TARGET_PROFILE g_target_profile = {
    .trace_start_rva = UINT64_C(0x02E7D29D),
    .candidate_read_rva = UINT64_C(0x02E7E50A),
    .cmov_gate_rva = UINT64_C(0x02E7D64D),
    .route_r15_bt_rva = UINT64_C(0x02E7D5F9),
    .selector_store_rva = UINT64_C(0x02E7D651),
    .dispatcher_rva = UINT64_C(0x02E81693),
    .sgm_entry_rva = UINT64_C(0x02E7CE6F),
    .sgm1_jmp_rva = UINT64_C(0x02D444D0),
    .sgm2_jmp_rva = UINT64_C(0x02D2B075),
    .continuation_context_rva = UINT64_C(0x02C29000),
    .continuation_base_rva = UINT64_C(0x02C29010),
    .continuation_read_rva = UINT64_C(0x02CBE173),
    .continuation_writer_rva = UINT64_C(0x02CCC351),
    .pool_decode_rva = UINT64_C(0x02D229AC),
    .state_selector_offset = UINT64_C(0x140),
    .state_base_offset = UINT64_C(0x688),
    .gap_count = 11,
    .gaps = {
        {UINT64_C(0x031E3384), UINT64_C(0x18), UINT64_C(0x246), UINT64_MAX},
        {UINT64_C(0x031A1740), UINT64_C(0x142C8A000), UINT64_C(0x246), UINT64_MAX},
        {UINT64_C(0x030A8F56), UINT64_C(0x873FFE0F70), UINT64_C(0x206), UINT64_MAX},
        {UINT64_C(0x02FB1F3F), UINT64_C(0x142CBE0C0), UINT64_C(0x246), UINT64_MAX},
        {UINT64_C(0x031E85E4), UINT64_C(0), UINT64_C(0x202), UINT64_MAX},
        {UINT64_C(0x02D4D2B2), UINT64_C(0), UINT64_C(0x246), UINT64_MAX},
        {UINT64_C(0x03227D7A), UINT64_C(0x873FFE0F70), UINT64_C(0x246), UINT64_MAX},
        {UINT64_C(0x02CCED1A), UINT64_C(0xFFFFFFFFFFFFFFE7), UINT64_C(0x246), UINT64_MAX},
        {UINT64_C(0x02FDE4CA), UINT64_C(1), UINT64_C(0x246), UINT64_MAX},
        {UINT64_C(0x02CF3749), UINT64_C(0), UINT64_C(0x246), UINT64_MAX},
        {UINT64_C(0x0319B244), UINT64_C(0x199530349B0), UINT64_C(0x246), UINT64_MAX},
    }
};

#define TRACE_START_RVA (g_target_profile.trace_start_rva)
#define CANDIDATE_READ_RVA (g_target_profile.candidate_read_rva)
#define TARGET_VA(field) (g_image_base + (uintptr_t)g_target_profile.field)
#define LEGACY_IMAGE_BASE (g_image_preferred_base)

#define EXPECTED_STATUS_LOW32  UINT32_C(0xD4494E49)

/* The PE occasionally computes addresses from this legacy base.  We do not
 * rewrite image bytes; on a fault, only the register holding that address is
 * redirected to the loaded image at the same offset. */
#define SIGNAL_STACK_SIZE      (1u << 20)
#define DRIVER_STACK_SIZE      (8u << 20)

#define MEM_WRITE_RING_SIZE    16384u
#define REG_EVENT_RING_SIZE    32768u
#define BRANCH_RING_SIZE       8192u
#define ZF_WRITE_RING_SIZE     32768u
#define GS_ACCESS_RING_SIZE    4096u
#define BYTE_SNAPSHOT          15u
#define STATE_SELECTOR_OFFSET (g_target_profile.state_selector_offset)
#define STATE_BASE_OFFSET (g_target_profile.state_base_offset)

static int set_target_profile_value(const char* key, uint64_t value) {
#define PROFILE_FIELD(name) if (strcmp(key, #name) == 0) { g_target_profile.name = value; return 1; }
    PROFILE_FIELD(trace_start_rva)
    PROFILE_FIELD(candidate_read_rva)
    PROFILE_FIELD(cmov_gate_rva)
    PROFILE_FIELD(route_r15_bt_rva)
    PROFILE_FIELD(selector_store_rva)
    PROFILE_FIELD(dispatcher_rva)
    PROFILE_FIELD(sgm_entry_rva)
    PROFILE_FIELD(sgm1_jmp_rva)
    PROFILE_FIELD(sgm2_jmp_rva)
    PROFILE_FIELD(continuation_context_rva)
    PROFILE_FIELD(continuation_base_rva)
    PROFILE_FIELD(continuation_read_rva)
    PROFILE_FIELD(continuation_writer_rva)
    PROFILE_FIELD(pool_decode_rva)
    PROFILE_FIELD(state_selector_offset)
    PROFILE_FIELD(state_base_offset)
#undef PROFILE_FIELD
    if (strcmp(key, "gap_count") == 0) {
        if (value > LWK_TARGET_PROFILE_MAX_GAPS) return -1;
        g_target_profile.gap_count = (size_t)value;
        return 1;
    }
    unsigned index = 0;
    char field[32] = {0};
    if (sscanf(key, "gap.%u.%31s", &index, field) == 2) {
        if (index >= LWK_TARGET_PROFILE_MAX_GAPS) return -1;
        LWK_TARGET_GAP_PROFILE* gap = &g_target_profile.gaps[index];
        if (strcmp(field, "rip_rva") == 0) gap->rip_rva = value;
        else if (strcmp(field, "writer_value") == 0) gap->writer_value = value;
        else if (strcmp(field, "observed_value") == 0) gap->observed_value = value;
        else if (strcmp(field, "required_mask") == 0) gap->required_mask = value;
        else return -1;
        if (g_target_profile.gap_count <= index)
            g_target_profile.gap_count = (size_t)index + 1;
        return 1;
    }
    return -1;
}

static char* trim_profile_text(char* text) {
    while (*text == ' ' || *text == '\t' || *text == '\r' || *text == '\n') ++text;
    size_t length = strlen(text);
    while (length && (text[length - 1] == ' ' || text[length - 1] == '\t' ||
                      text[length - 1] == '\r' || text[length - 1] == '\n'))
        text[--length] = 0;
    return text;
}

static int load_target_profile(const PE_IMAGE* image) {
    const char* path = getenv("LWK_TARGET_PROFILE_PATH");
    if (!image || !image->image_size) return -1;
    g_image_preferred_base = image->preferred_base;
    if (!path || !*path) {
        fprintf(stderr, "[TARGET_PROFILE] source=embedded-reference"
                        " preferred_base=0x%016" PRIX64 " gaps=%zu\n",
                g_image_preferred_base, g_target_profile.gap_count);
    } else {
        FILE* file = fopen(path, "r");
        if (!file) {
            fprintf(stderr, "[TARGET_PROFILE] open failed path=%s error=%s\n",
                    path, strerror(errno));
            return -1;
        }
        char line[256];
        unsigned line_number = 0;
        int failed = 0;
        while (fgets(line, sizeof(line), file)) {
            ++line_number;
            char* item = trim_profile_text(line);
            if (!*item || *item == '#') continue;
            char* equals = strchr(item, '=');
            if (!equals) { failed = 1; break; }
            *equals++ = 0;
            char* key = trim_profile_text(item);
            char* value_text = trim_profile_text(equals);
            char* end = NULL;
            errno = 0;
            uint64_t value = strtoull(value_text, &end, 0);
            if (errno || end == value_text || *trim_profile_text(end) ||
                set_target_profile_value(key, value) < 0) {
                fprintf(stderr, "[TARGET_PROFILE] invalid line=%u key=%s\n",
                        line_number, key);
                failed = 1;
                break;
            }
        }
        fclose(file);
        if (failed) return -1;
        fprintf(stderr, "[TARGET_PROFILE] source=%s preferred_base=0x%016" PRIX64
                        " gaps=%zu\n", path, g_image_preferred_base,
                g_target_profile.gap_count);
    }

    const uint64_t required[] = {
        g_target_profile.trace_start_rva,
        g_target_profile.candidate_read_rva,
        g_target_profile.cmov_gate_rva,
        g_target_profile.route_r15_bt_rva,
        g_target_profile.selector_store_rva,
        g_target_profile.dispatcher_rva,
        g_target_profile.sgm_entry_rva,
        g_target_profile.sgm1_jmp_rva,
        g_target_profile.sgm2_jmp_rva,
        g_target_profile.continuation_context_rva,
        g_target_profile.continuation_base_rva,
        g_target_profile.continuation_read_rva,
        g_target_profile.continuation_writer_rva,
    };
    for (size_t i = 0; i < sizeof(required) / sizeof(required[0]); ++i)
        if (required[i] >= image->image_size) {
            fprintf(stderr, "[TARGET_PROFILE] RVA outside target image rva=0x%" PRIX64
                            " image_size=0x%zX\n", required[i], image->image_size);
            return -1;
        }
    for (size_t i = 0; i < g_target_profile.gap_count; ++i)
        if (g_target_profile.gaps[i].rip_rva >= image->image_size) {
            fprintf(stderr, "[TARGET_PROFILE] gap RVA outside image index=%zu\n", i);
            return -1;
        }
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Opt-in per-step cost attribution                                          */
/* ------------------------------------------------------------------------- */

/* LWK_PROFILE_STEPS=1 accumulates TSC cycles around the handler's per-step
 * blocks and prints a single [STEP_PROFILE] summary at exit.  With the
 * variable unset every instrumented site costs one static int test and no
 * clock read.  `rktrace_emit.chunk` is a subset of `rktrace_emit`; all other
 * buckets plus `handler_rest` partition `handler_total`. */
typedef enum {
    STEP_PROFILE_HANDLER_ENTRY = 0,
    STEP_PROFILE_TRAP_AUDIT_INIT,
    STEP_PROFILE_DISPATCH,
    STEP_PROFILE_CLASSIFY,
    STEP_PROFILE_TRAP_BOOKKEEPING,
    STEP_PROFILE_RKTRACE_EMIT,
    STEP_PROFILE_LOCAL_CHAIN,
    STEP_PROFILE_GUEST_DB,
    STEP_PROFILE_FIXED_RIP_DIAG,
    STEP_PROFILE_SNAPSHOT_MUTATE,
    STEP_PROFILE_LEAK_AUDIT,
    STEP_PROFILE_AUDIT_SUITE,
    STEP_PROFILE_STEP_BOOKKEEPING,
    STEP_PROFILE_HANDLER_REST,
    STEP_PROFILE_HANDLER_TOTAL,
    STEP_PROFILE_RKTRACE_CHUNK_PART,
    STEP_PROFILE_MATERIALIZE_PART,
    STEP_PROFILE_ENTRY_AUX,
    STEP_PROFILE_PROVENANCE,
    STEP_PROFILE_COUNT
} STEP_PROFILE_SLOT;

static const char* const g_step_profile_names[STEP_PROFILE_COUNT] = {
    "handler_entry", "trap_audit_init", "dispatch", "classify",
    "trap_bookkeeping", "rktrace_emit", "local_chain", "guest_db",
    "fixed_rip_diag", "snapshot_mutate", "leak_audit", "audit_suite",
    "step_bookkeeping", "handler_rest", "handler_total",
    "rktrace_emit.chunk", "leak_audit.materialize", "entry_aux",
    "capture_provenance"
};

typedef struct _STEP_PROFILE_SCOPE {
    uint64_t start;
    uint64_t mark;
} STEP_PROFILE_SCOPE;

static int g_step_profile_enabled = 0;
static uint64_t g_step_profile_cycles[STEP_PROFILE_COUNT];
static uint64_t g_step_profile_calls[STEP_PROFILE_COUNT];
static uint64_t g_step_profile_samples = 0;
static uint64_t g_step_profile_steps = 0;

static void step_profile_init(void) {
    g_step_profile_enabled = getenv("LWK_PROFILE_STEPS") != NULL;
}

static inline uint64_t step_profile_rdtsc(void) {
    uint32_t low = 0;
    uint32_t high = 0;
    __asm__ __volatile__("rdtsc" : "=a"(low), "=d"(high));
    return ((uint64_t)high << 32) | low;
}

/* Runs on every trap_handler exit, including the early-return paths. */
static void step_profile_scope_end(STEP_PROFILE_SCOPE* scope) {
    if (!g_step_profile_enabled) return;
    uint64_t now = step_profile_rdtsc();
    g_step_profile_cycles[STEP_PROFILE_HANDLER_REST] += now - scope->mark;
    g_step_profile_cycles[STEP_PROFILE_HANDLER_TOTAL] += now - scope->start;
    ++g_step_profile_samples;
}

/* Charge the segment that just finished to `slot` and open a new segment. */
#define STEP_PROFILE_MARK(slot)                                                \
    do {                                                                       \
        if (g_step_profile_enabled) {                                          \
            uint64_t now_ = step_profile_rdtsc();                              \
            g_step_profile_cycles[(slot)] += now_ - step_profile.mark;         \
            ++g_step_profile_calls[(slot)];                                    \
            step_profile.mark = now_;                                          \
        }                                                                      \
    } while (0)

/* Independent (possibly nested) measurement of one statement sequence. */
#define STEP_PROFILE_BEGIN() (g_step_profile_enabled ? step_profile_rdtsc() : 0)
#define STEP_PROFILE_END(slot, begin)                                          \
    do {                                                                       \
        if (g_step_profile_enabled) {                                          \
            g_step_profile_cycles[(slot)] += step_profile_rdtsc() - (begin);   \
            ++g_step_profile_calls[(slot)];                                    \
        }                                                                      \
    } while (0)

static void step_profile_report(void) {
    if (!g_step_profile_enabled) return;
    uint64_t samples = g_step_profile_samples;
    uint64_t total = g_step_profile_cycles[STEP_PROFILE_HANDLER_TOTAL];
    if (!samples || !total) return;
    fprintf(stderr, "\n[STEP_PROFILE] samples=%" PRIu64 " handler_steps=%" PRIu64
                    " handler_cycles=%" PRIu64 " handler_cycles_per_step=%.1f"
                    " note=rdtsc_pairs_included\n",
            samples, g_step_profile_steps, total,
            (double)total / (double)samples);
    for (int i = 0; i < STEP_PROFILE_COUNT; ++i) {
        if (i == STEP_PROFILE_HANDLER_TOTAL) continue;
        uint64_t cycles = g_step_profile_cycles[i];
        fprintf(stderr, "[STEP_PROFILE] name=%-20s cycles=%" PRIu64
                        " share=%6.2f%% calls=%" PRIu64
                        " cycles_per_step=%.2f\n",
                g_step_profile_names[i], cycles,
                100.0 * (double)cycles / (double)total,
                g_step_profile_calls[i], (double)cycles / (double)samples);
    }
}

/* ------------------------------------------------------------------------- */
/* Register snapshots                                                        */
/* ------------------------------------------------------------------------- */

typedef struct _GPR_SNAPSHOT {
    uint64_t gpr[16]; /* x86 register encoding order: AX,CX,DX,BX,SP,BP,SI,DI,R8..R15 */
    uint64_t rip;
    uint64_t rflags;
} GPR_SNAPSHOT;

static const char* const g_reg_names[16] = {
    "RAX", "RCX", "RDX", "RBX", "RSP", "RBP", "RSI", "RDI",
    "R8",  "R9",  "R10", "R11", "R12", "R13", "R14", "R15"
};

static const int g_ucontext_regs[16] = {
    REG_RAX, REG_RCX, REG_RDX, REG_RBX,
    REG_RSP, REG_RBP, REG_RSI, REG_RDI,
    REG_R8,  REG_R9,  REG_R10, REG_R11,
    REG_R12, REG_R13, REG_R14, REG_R15
};

static void snapshot_regs(const greg_t* regs, GPR_SNAPSHOT* out) {
    for (unsigned i = 0; i < 16; ++i) {
        out->gpr[i] = (uint64_t)(uintptr_t)regs[g_ucontext_regs[i]];
    }
    out->rip = (uint64_t)(uintptr_t)regs[REG_RIP];
    out->rflags = (uint64_t)(uintptr_t)regs[REG_EFL];
}

static uint64_t reg_value_width(const GPR_SNAPSHOT* regs,
                                unsigned reg,
                                unsigned width,
                                int rex_present) {
    if (reg >= 16) return 0;

    uint64_t value = regs->gpr[reg];
    switch (width) {
        case 1:
            /* Without a REX prefix, encodings 4..7 are AH/CH/DH/BH. */
            if (!rex_present && reg >= 4 && reg <= 7) {
                return (regs->gpr[reg - 4] >> 8) & UINT64_C(0xFF);
            }
            return value & UINT64_C(0xFF);
        case 2: return value & UINT64_C(0xFFFF);
        case 4: return value & UINT64_C(0xFFFFFFFF);
        default: return value;
    }
}

/* ------------------------------------------------------------------------- */
/* Trace events                                                              */
/* ------------------------------------------------------------------------- */

typedef enum _VALUE_SOURCE_KIND {
    VALUE_SOURCE_UNKNOWN = 0,
    VALUE_SOURCE_REGISTER,
    VALUE_SOURCE_IMMEDIATE,
    VALUE_SOURCE_MEMORY,
    VALUE_SOURCE_LEA,
    VALUE_SOURCE_ARITHMETIC
} VALUE_SOURCE_KIND;

typedef struct _MEM_WRITE_EVENT {
    uint64_t sequence;
    uintptr_t rip;
    uintptr_t ea;
    uint64_t old_value;
    uint64_t value;
    uint8_t width;
    int8_t source_reg;
    uint8_t source_kind;
    uint8_t bytes[BYTE_SNAPSHOT];
    GPR_SNAPSHOT pre;
} MEM_WRITE_EVENT;

typedef struct _REG_EVENT {
    uint64_t sequence;
    uintptr_t rip;
    uint64_t old_value;
    uint64_t new_value;
    int8_t reg;
    int8_t source_reg;
    uint8_t source_kind;
    uintptr_t source_ea;
    uint64_t source_value;
    uint8_t bytes[BYTE_SNAPSHOT];
} REG_EVENT;

typedef enum _BRANCH_KIND {
    BRANCH_DIRECT_CALL = 1,
    BRANCH_DIRECT_JMP,
    BRANCH_INDIRECT_CALL,
    BRANCH_INDIRECT_JMP,
    BRANCH_CONDITIONAL_TAKEN,
    BRANCH_CONDITIONAL_NOT_TAKEN,
    BRANCH_RETURN
} BRANCH_KIND;

typedef struct _BRANCH_EVENT {
    uint64_t sequence;
    uintptr_t from;
    uintptr_t to;
    uint64_t rflags;
    uint8_t kind;
    uint8_t bytes[BYTE_SNAPSHOT];
} BRANCH_EVENT;

typedef struct _ZF_WRITE_EVENT {
    uint64_t sequence;
    uint64_t step;
    uintptr_t rip;
    uint64_t rflags_before;
    uint64_t rflags_after;
    uint64_t operand1;
    uint64_t operand2;
    uint64_t result;
    uint8_t zf_before;
    uint8_t zf_after;
    uint8_t bytes[BYTE_SNAPSHOT];
} ZF_WRITE_EVENT;

typedef struct _CMOV_GATE_OCCURRENCE {
    uint64_t step;
    GPR_SNAPSHOT before;
    GPR_SNAPSHOT after;
    ZF_WRITE_EVENT zf_writer;
    int zf_writer_valid;
    uint64_t selected;
    uint64_t slot_638;
    uint64_t dispatcher_target;
    int slot_valid;
    int dispatcher_valid;
} CMOV_GATE_OCCURRENCE;

typedef struct _GS_ACCESS_EVENT {
    uint64_t step;
    uintptr_t rip;
    uintptr_t root_gs;
    uintptr_t base_pointer;
    uintptr_t ea;
    uint64_t gs_offset;
    int64_t struct_offset;
    uint64_t value;
    uint8_t width;
    uint8_t access;
    uint8_t derived;
} GS_ACCESS_EVENT;

typedef struct _PENDING_WRITE {
    int valid;
    MEM_WRITE_EVENT event;
} PENDING_WRITE;

typedef struct _BREAKPOINT {
    uintptr_t address;
    uint8_t original;
    int installed;
} BREAKPOINT;

typedef struct _CANDIDATE_RESULT {
    int captured;
    uintptr_t read_rip;
    uintptr_t ea;
    uint64_t value;
    GPR_SNAPSHOT regs;
    int writer_found;
    MEM_WRITE_EVENT writer;
} CANDIDATE_RESULT;

typedef struct _STATE_SNAPSHOT {
    uint64_t step;
    uintptr_t state_base;
    uint8_t bytes[0x200];
} STATE_SNAPSHOT;

typedef struct _ENV_MILESTONES {
    int gs18;
    uint64_t gs18_value;
    int gs18_gate;
    int gs18_branch_seen;
    int gs18_branch_taken;
    int gs28;
    uint64_t gs28_value;
    int lockarray6;
    uint64_t lockarray6_value;
    uint64_t rtlpc_calls;
    uint64_t rtlpc_pc;
    uint64_t rtlpc_result;
    int rtlpc_returned;
    int nt_mz;
    int nt_e_lfanew;
    int nt_pe;
    uint32_t nt_e_lfanew_value;
    uint32_t nt_pe_value;
    uint16_t nt_optional_magic;
    int nt_state_write_1;
    int nt_state_write_2;
    uint64_t nt_state_value_1;
    uint64_t nt_state_value_2;
} ENV_MILESTONES;

static ENV_MILESTONES g_env_milestones;

void lwk_test_rtlpc_milestone(uint64_t pc, uint64_t result) {
    g_env_milestones.rtlpc_calls++;
    g_env_milestones.rtlpc_pc = pc;
    if (result != 0) {
        g_env_milestones.rtlpc_result = result;
        g_env_milestones.rtlpc_returned = 1;
    }
}

static MEM_WRITE_EVENT g_mem_writes[MEM_WRITE_RING_SIZE];
static REG_EVENT g_reg_events[REG_EVENT_RING_SIZE];
static BRANCH_EVENT g_branches[BRANCH_RING_SIZE];
static ZF_WRITE_EVENT g_zf_writes[ZF_WRITE_RING_SIZE];
static CMOV_GATE_OCCURRENCE g_gate_occurrences[8];
static GS_ACCESS_EVENT g_gs_accesses[GS_ACCESS_RING_SIZE];
static uint64_t g_gs_access_count = 0;
static uintptr_t g_gs_kpcr = 0;
static uintptr_t g_gs_workspace = 0;
static uintptr_t g_gs_derived_roots[32];
static unsigned g_gs_derived_root_count = 0;

static uint64_t g_mem_write_count = 0;
static uint64_t g_continuation_base_writes = 0;
static uint64_t g_continuation_base_reads = 0;
static uint64_t g_continuation_base_last_write = 0;
static uint64_t g_continuation_base_last_read = 0;
static uint64_t g_continuation_target_last = 0;
static uintptr_t g_continuation_writer_last_rip = 0;
static uint64_t g_reg_event_count = 0;
static uint64_t g_branch_count = 0;
static uint64_t g_return_addr_pushed = 0;
static uint64_t g_return_addr_read = 0;
static uint64_t g_return_addr_data_reads = 0;
static uint64_t g_return_addr_data_guest = 0;
static uint64_t g_return_addr_data_host = 0;
static unsigned g_return_addr_data_log_count = 0;
static uint64_t g_executed_host_image_rips = 0;
static uint64_t g_executed_guest_image_rips = 0;
static uint64_t g_host_image_pointer_leaks = 0;
static uint64_t g_host_object_pointer_leaks = 0;
static uint64_t g_host_buffer_pointer_leaks = 0;
static uint64_t g_host_backing_leaks_total = 0;
static uint64_t g_target_host_backing_leaks = 0;
static unsigned g_host_backing_leak_log_count = 0;
static unsigned g_host_image_pointer_leak_log_count = 0;
static uint64_t g_sse_memory_emulations = 0;
static uint64_t g_single_step_memory_reads = 0;
static uint64_t g_single_step_memory_writes = 0;
static uint64_t g_single_step_external_reads = 0;
static uint64_t g_single_step_external_writes = 0;
static unsigned g_single_step_external_log_count = 0;
static int g_slot_160_mutation_enabled = 0;
static uint64_t g_slot_160_mutation_value = 0;
static void apply_slot_160_mutation(uintptr_t slot_160_ea, const char* phase);
static int g_bcd_source_mutation_enabled = 0;
static uint64_t g_bcd_source_mutation_value = 0;
static unsigned g_bcd_source_mutation_hits = 0;
static uint64_t g_unsupported_faults_seen = 0;
static uint64_t g_unsupported_faults_fail_closed = 0;
static int g_strict_negative_test_pass = 0;
static uint64_t g_guest_read_faults = 0;
static uint64_t g_guest_write_faults = 0;
static uint64_t g_guest_exec_faults = 0;
static uint64_t g_guest_unknown_faults = 0;
static uintptr_t g_host_image_base = 0;
static uintptr_t g_driver_object_host = 0;
static uint64_t g_post_driver_vgc_process = 0;
static uintptr_t g_registry_path_host = 0;
static uintptr_t g_registry_buffer_host = 0;
static uintptr_t g_driver_object_guest = 0;
static uintptr_t g_registry_path_guest = 0;
static uintptr_t g_registry_buffer_guest = 0;
static int g_driver_object_observed = 0;
static int g_registry_path_observed = 0;
static int g_registry_buffer_observed = 0;
static uintptr_t g_driver_object_first_rip = 0;
static uintptr_t g_registry_path_first_rip = 0;
static uintptr_t g_registry_buffer_first_rip = 0;
static uint64_t g_driver_object_accesses = 0;
static uint64_t g_registry_path_accesses = 0;
static uintptr_t g_driver_object_first_access_rip = 0;
static uintptr_t g_registry_path_first_access_rip = 0;
static void* g_entry_argument_host_map = NULL;
static LWK_GUEST_OBJECT g_entry_argument_object = {0};
static uint64_t g_zf_write_count = 0;
static unsigned g_gate_count = 0;
static uint64_t g_sequence = 0;
static uint64_t g_p33_step = 0;
static int g_trace_count_only = 0;
static int g_env_watch_r15 = 0;
static int g_env_signal_stack_trace = 0;
static int g_env_stack_write_target_only = 0;
static int g_env_trace_ignore_transparent = 0;
static int g_env_leak_trace = 0;
static int g_env_local_sink_trace = 0;
static int g_env_route_trace = 0;
static int g_env_force_reducer_inputs = 0;
static int g_trap_audit_enabled = 0;
static int g_hot_env_initialized = 0;

static void cache_hot_env_flags(void) {
    if (g_hot_env_initialized) return;
    g_hot_env_initialized = 1;
    g_env_watch_r15 = getenv("LWK_WATCH_R15") != NULL;
    g_env_signal_stack_trace = getenv("LWK_SIGNAL_STACK_TRACE") != NULL;
    g_env_stack_write_target_only =
        getenv("LWK_STACK_WRITE_TARGET_ONLY") != NULL;
    g_env_trace_ignore_transparent =
        getenv("LWK_TRACE_IGNORE_TRANSPARENT") != NULL;
    g_env_leak_trace = getenv("LWK_LEAK_TRACE") != NULL;
    g_env_local_sink_trace = getenv("LWK_LOCAL_SINK_TRACE") != NULL;
    g_env_route_trace = getenv("LWK_ROUTE_TRACE") != NULL;
    g_env_force_reducer_inputs = getenv("LWK_FORCE_REDUCER_INPUTS") != NULL;
    const char* audit = getenv("LWK_TRAP_AUDIT");
    g_trap_audit_enabled = audit && *audit && strcmp(audit, "0") != 0;
}
static uint64_t g_trace_count_progress_every = 0;
static uint64_t g_trace_count_progress_next = 0;
static LWK_DEBUG_FLAGS_STATE g_debug_flags;
static int g_debug_flags_initialized = 0;
static uint64_t g_debug_flags_audit_rip = 0;
static unsigned g_guest_tf_audit_count = 0;
static volatile sig_atomic_t g_guest_db_pending = 0;
static uint64_t g_guest_db_count = 0;
static uint64_t g_guest_db_delivered_count = 0;
static uintptr_t g_pending_popfq_rsp = 0;
static unsigned g_pending_popfq_width = 0;
static int g_pending_popfq_guest_tf_before = 0;
static int g_guest_tf_before_instruction = 0;
static int g_guest_tf_before_valid = 0;
static uintptr_t g_flags_slot = 0;
static uintptr_t g_flags_writer_rip = 0;
static uint64_t g_flags_writer_logical = 0;
static uint64_t g_flags_writer_physical = 0;
static uint64_t g_flags_writer_value = 0;
static int g_flags_slot_valid = 0;
static uint64_t g_frame14_round_count = 0;
static int g_frame14_head_a_seen = 0;
static int g_frame14_head_b_seen = 0;
static int g_frame14_backedge_seen = 0;
static GPR_SNAPSHOT g_frame14_last;
static uint64_t g_frame14_last_step = 0;
static int g_frame14_last_valid = 0;
static uint64_t g_frame14_start_step = 0;
static uint64_t g_frame14_start_r9 = 0;
static uint64_t g_frame14_start_cursor = 0;
static FILE* g_jump_log = NULL;
static int g_invert_zf_at_gate = 0;
static int g_mut_route_r15_bit54 = 0;
static unsigned g_mut_route_r15_applied = 0;
/* Generic RVA-scoped register override for causality tests:
 *   LWK_MUT_REG_AT="<rva-hex>:<REG>:<value-hex>[:<occurrence>]"
 * Applies on the Nth execution of that RVA (default 1), before the step is
 * snapshotted, so both the guest and the trace see the overridden value.
 * Inactive unless the variable is set.
 *
 * Two delivery paths share one occurrence counter (g_mut_reg_at_seen):
 *   - single-step path: the trap handler observes rip == target when TF is on
 *     (global single-step, or an allow-pair region covering the target);
 *   - native path: an execute HWBP (perf_event HW_BREAKPOINT_X) fires at the
 *     target even with TF off, as in LWK_NO_SINGLE_STEP=1 runs.
 * Exactly one path is armed per run, so a dynamic execution is counted once. */
static int g_mut_reg_at_enabled = 0;
static uint64_t g_mut_reg_at_rva = 0;
static int g_mut_reg_at_reg = -1;
static uint64_t g_mut_reg_at_value = 0;
static unsigned g_mut_reg_at_target = 1;
static unsigned g_mut_reg_at_seen = 0;
static unsigned g_mut_reg_at_applied = 0;
/* Native execute HWBP used when the target RVA is not single-stepped. */
#define MUT_REG_AT_SIGNAL (SIGRTMIN + 13)
static int g_mut_reg_at_hwbp_fd = -1;
static uintptr_t g_mut_reg_at_hwbp_addr = 0;
static int g_mut_reg_at_hwbp_armed = 0;
static int g_mut_reg_at_hwbp_action_installed = 0;
static uint64_t g_mut_cookie_jcc_offset = 0;
static unsigned g_mut_cookie_jcc_applied = 0;
static CMOV_GATE_OCCURRENCE* g_pending_gate = NULL;

static PENDING_WRITE g_pending_write = {0};
static int install_breakpoint(BREAKPOINT* bp, uintptr_t address);
static BREAKPOINT g_start_bp = {0};
static BREAKPOINT g_candidate_bp = {0};
static BREAKPOINT g_sgm1_bp = {0};
static BREAKPOINT g_sink_bp = {0};
static BREAKPOINT g_single_step_after_bp = {0};
static int g_single_step_after_active = 0;
/* Diagnostic: arm a software breakpoint only after a specific
 * ExFreePoolWithTag returns (avoids invoking startup code-identity checks). */
static uintptr_t g_late_bp_after_free_rip = 0;
static uint64_t g_late_bp_after_free_rcx = 0;
static int g_late_bp_after_free_armed = 0;
/* Temporary targeted loop trace: arm a breakpoint at the ring-3 return from
 * MmGetPhysicalAddress for slot 493, then single-step-log RVAs/registers. */
static int g_loop_trace_enabled = 0;
static int g_loop_trace_active = 0;
static int g_loop_trace_done = 0;
static const char* g_loop_trace_path = NULL;
static uint64_t g_loop_trace_limit = 200000;
static uint64_t g_loop_trace_steps = 0;
static uintptr_t g_loop_trace_prev_rip = 0;
static int g_loop_trace_compact = 0;
static int g_loop_trace_has_prev = 0;
static GPR_SNAPSHOT g_loop_trace_prev_state;
static int g_loop_trace_value_watch_enabled = 0;
static uint64_t g_loop_trace_value_watch = 0;
static unsigned g_loop_trace_value_watch_hits = 0;
static void loop_trace_stop(greg_t* raw, const char* reason);
static BREAKPOINT g_host_swap_bp[4] = {0};
static const char* g_host_swap_bp_names[4] = {
    "B1_SWAP_ENTRY", "B2_PRE_RSP", "B3_MOV_RSP", "B4_POST_RSP"
};
static int g_host_swap_step_active = 0;
static unsigned g_host_swap_step_bp = 0;
static CANDIDATE_RESULT g_candidate = {0};
static uint64_t g_candidate_values[2] = {0};
static unsigned g_candidate_value_count = 0;
static unsigned g_frame_edge_648_occurrence = 0;
static int g_frame_edge_648_seen = 0;
static int g_frame_geometry_reacquired = 0;
static uint64_t g_final_cell_last_value = 0;
static int g_final_cell_value_valid = 0;
static uintptr_t g_tracked_cell_ea = 0;
static uint64_t g_tracked_cell_initial = 0;
static int g_cell_trace_armed = 0;
static void stack_write_trace_enable(void);
static uint64_t load_memory_value(uintptr_t ea, unsigned width);
static int g_second_state_writer_found = 0;
static MEM_WRITE_EVENT g_second_state_writer = {0};
static int g_predicate_writer_found = 0;
static MEM_WRITE_EVENT g_predicate_writer = {0};
static unsigned g_predicate_writer_count = 0;
static MEM_WRITE_EVENT g_predicate_last_writer = {0};
static MEM_WRITE_EVENT g_predicate_writers[64] = {0};
typedef struct _RAX_TRACE_EVENT {
    uintptr_t rip;
    uint64_t rax;
} RAX_TRACE_EVENT;
static RAX_TRACE_EVENT g_rax_trace[64];
static unsigned g_rax_trace_count = 0;
static STATE_SNAPSHOT g_state_snapshots[2];
static unsigned g_state_snapshot_count = 0;

typedef struct _WATCHPOINT_HIT {
    uint64_t step;
    uintptr_t rip;
    uintptr_t ea;
    uint64_t value;
} WATCHPOINT_HIT;

static int g_state_watch_fd = -1;
static uintptr_t g_state_watch_ea = 0;
static WATCHPOINT_HIT g_state_watch_hits[16];
static unsigned g_state_watch_hit_count = 0;
static uint64_t g_state_watch_host_hits = 0;

/* One-shot write watchpoint used to catch the first writer that puts a
 * TF-bearing value into a specific guest stack slot (absolute EA). */
static int g_tf_slot_watch_fd = -1;
static uintptr_t g_tf_slot_watch_ea = 0;
static uint64_t g_tf_slot_watch_arm_step = 0;
static int g_tf_slot_watch_armed = 0;
static int g_tf_slot_watch_done = 0;
static uint64_t g_tf_slot_watch_host_hits = 0;

/* Generic hardware WRITE watchpoint (perf_event HW_BREAKPOINT_W) that fires
 * even while the target executes natively, i.e. outside tracer single-step.
 * Unlike the TF-slot watcher above it has NO TF gate: it reports every store
 * to the watched absolute guest address.  Used to walk the producer of a
 * value backward through guest stack slots.
 *
 * Env:
 *   LWK_HWWRITE_EA=<addr>        target absolute EA (required to arm)
 *   LWK_HWWRITE_STEP=<n>         arm only once g_p33_step >= n (traced run)
 *   LWK_HWWRITE_DUMP_ALL=1       keep the watch armed and log every hit
 *                                (default: one-shot, disarms after 1st hit)
 *
 * The signal is delivered asynchronously and therefore ALSO fires in native
 * (non-single-stepped) regions where the software stack_store_probe is blind.
 * The handler only reads guest state; it never mutates architectural state. */
#define HWWRITE_SIGNAL (SIGRTMIN + 5)
#define HWWRITE_MAX_LINES 4096
/* LWK_HWWRITE_MAX overrides the log cap so a whole hot-slot write trace can be
 * captured (the default stops the watch after 4096 lines). */
static uint64_t g_hwwrite_max_lines = HWWRITE_MAX_LINES;
static int g_hwwrite_fd = -1;
static uintptr_t g_hwwrite_ea = 0;
static uintptr_t g_hwwrite_host_ptr = 0;
static uint64_t g_hwwrite_arm_step = 0;
static int g_hwwrite_armed = 0;   /* 0 no, 1 armed, -1 pending arm */
static int g_hwwrite_done = 0;
static int g_hwwrite_dump_all = 0;
static uint64_t g_hwwrite_hits = 0;
static uint64_t g_hwwrite_host_hits = 0;
/* How many hits the store decoder could attribute (vs. the memory-read
 * fallback).  Tells "value never stored" apart from "decoder missed the
 * store form" when the value filter logs nothing. */
static uint64_t g_hwwrite_decoded = 0;
static uint64_t g_hwwrite_logged = 0;
static int g_hwwrite_filter_enable = 0;
static uint64_t g_hwwrite_filter_value = 0;
/* Relative watch (design §6/§16 patch 06): instead of a literal EA, derive it
 * at runtime as rsp + offset when the target RIP is reached. */
static uint64_t g_hwwrite_slot_offset = 0;
static int g_hwwrite_slot_off_enable = 0;
static uintptr_t g_hwwrite_at_rip = 0;

/* Stub stack writes (env LWK_STUB_STACK_TRACE=1).  A guest-API import binding
 * executes host code, so anything it stores into the guest stack is invisible
 * to the instruction decoder, to the single-step stack probe and to the
 * `rep movs/stos` counters.  Capture a window of the guest stack at dispatch
 * (guest_va, rsp, 512 bytes) and diff it at the first step-trap after the
 * stub returns: every changed qword is printed as [STUB_STACK_DIFF]. */
#define STUB_STACK_WINDOW 512
#define STUB_STACK_MAX_WORDS 64
static int g_stub_stack_trace = 0;
static uint64_t g_stub_stack_va = 0;
static uintptr_t g_stub_stack_rsp = 0;
static uint8_t g_stub_stack_snapshot[STUB_STACK_WINDOW];
static int g_stub_stack_pending = 0;
static uint64_t g_stub_stack_stubs = 0;
static uint64_t g_stub_stack_diff_stubs = 0;

/* Focused companion watch (env LWK_STACK_WATCH_EA=<ea>): report the step and
 * the instruction after which a single guest qword changes value.  The write
 * watch (LWK_HWWRITE_EA) only sees user-mode stores; this state watch also
 * covers a value that appears without any store the CPU breakpoint can see. */
#define STACK_WATCH_MAX_LINES 16
static uintptr_t g_stack_watch_ea = 0;
static uint64_t g_stack_watch_prev = 0;
static int g_stack_watch_armed = 0;
static uint64_t g_stack_watch_reports = 0;
/* LWK_STACK_WATCH_FROM=<step>: only report changes at or after this step, so a
 * watch can target a deep writer instead of exhausting its line budget in the
 * first thousand instructions. */
static uint64_t g_stack_watch_from = 0;

/* BreakpointManager (design §7 patch 04): the 4 x86 debug slots are a shared
 * resource across exec and write breakpoints.  Accounting is advisory for the
 * existing breakpoints and enforced for the semi-automatic allow path. */
#define BP_SLOT_TOTAL 4
#define BP_SLOT_MAX_OWNERS 16
typedef struct _BP_SLOT_OWNER {
    const char* owner;
    int kind; /* 0 = exec, 1 = write */
    int in_use;
} BP_SLOT_OWNER;
static BP_SLOT_OWNER g_bp_slots[BP_SLOT_MAX_OWNERS];
static int g_bp_slot_used = 0;

static int bp_slot_acquire(const char* owner, int kind) {
    for (int i = 0; i < BP_SLOT_MAX_OWNERS; ++i)
        if (g_bp_slots[i].in_use && strcmp(g_bp_slots[i].owner, owner) == 0)
            return 0; /* idempotent */
    if (g_bp_slot_used >= BP_SLOT_TOTAL) {
        fprintf(stderr, "[BP_SLOTS] DENY owner=%s kind=%d used=%d free=0\n",
                owner, kind, g_bp_slot_used);
        return -1;
    }
    for (int i = 0; i < BP_SLOT_MAX_OWNERS; ++i)
        if (!g_bp_slots[i].in_use) {
            g_bp_slots[i].owner = owner;
            g_bp_slots[i].kind = kind;
            g_bp_slots[i].in_use = 1;
            break;
        }
    ++g_bp_slot_used;
    fprintf(stderr, "[BP_SLOTS] acquire owner=%s kind=%d used=%d free=%d\n",
            owner, kind, g_bp_slot_used, BP_SLOT_TOTAL - g_bp_slot_used);
    return 0;
}

static void bp_slot_release(const char* owner) {
    for (int i = 0; i < BP_SLOT_MAX_OWNERS; ++i)
        if (g_bp_slots[i].in_use && strcmp(g_bp_slots[i].owner, owner) == 0) {
            g_bp_slots[i].in_use = 0;
            if (g_bp_slot_used > 0) --g_bp_slot_used;
            fprintf(stderr, "[BP_SLOTS] release owner=%s used=%d free=%d\n",
                    owner, g_bp_slot_used, BP_SLOT_TOTAL - g_bp_slot_used);
            return;
        }
}

static int bp_slot_free(void) { return BP_SLOT_TOTAL - g_bp_slot_used; }
/* Perf sampling ring must be drained or the kernel throttles the event after
 * the buffer fills (which silently stops the notifications). */
static void* g_hwwrite_mmap = MAP_FAILED;
static size_t g_hwwrite_mmap_len = 0;
static int install_hwwrite_watchpoint(uintptr_t ea);
static void release_cpuid_hwbp(void);

typedef struct _FRAME_RETURN_BREAKPOINT {
    int fd;
    unsigned frame_id;
    uintptr_t address;
    unsigned hits;
} FRAME_RETURN_BREAKPOINT;

typedef struct _CMOV_SINK_PROBE {
    int fd;
    uintptr_t address;
    volatile sig_atomic_t hits;
    volatile sig_atomic_t captured;
    volatile uintptr_t rip;
    volatile uint64_t rflags;
    volatile uint64_t rcx;
    volatile uint64_t r13;
    volatile uint64_t rsp;
    volatile uint64_t rsp70;
} CMOV_SINK_PROBE;

typedef struct _LWK_TRACE_IGNORE_REGION {
    uintptr_t start_rip;
    uintptr_t end_rip;
    int entry_dr;
    int exit_dr;
    int active;
    uint64_t enter_count;
    uint64_t exit_count;
} LWK_TRACE_IGNORE_REGION;

typedef enum _TRACE_IGNORE_STATE {
    TRACE_IGNORE_IDLE = 0,
    TRACE_IGNORE_IN_REGION,
    TRACE_IGNORE_REARM_PENDING
} TRACE_IGNORE_STATE;

typedef enum _TRACE_IGNORE_WRITE_REASON {
    IGNORE_WRITE_NONE = 0,
    IGNORE_WRITE_HEAD_A_ENTER,
    IGNORE_WRITE_SIGRT_EXIT,
    IGNORE_WRITE_FAILSAFE,
    IGNORE_WRITE_TEARDOWN
} TRACE_IGNORE_WRITE_REASON;

typedef enum _TRACE_IGNORE_DEBUG_STAGE {
    IGNDBG_NONE = 0,
    IGNDBG_ENTRY_PRE,
    IGNDBG_ENTRY_POST,
    IGNDBG_SIGRT_PRE,
    IGNDBG_SIGRT_POST_RAW,
    IGNDBG_SIGRT_POST_DEBUG,
    IGNDBG_TRAP_RAW,
    IGNDBG_TRAP_CLASSIFIED,
    IGNDBG_TRAP_POST_OBSERVE_FLAGS,
    IGNDBG_TRAP_POST_NOTE_TRAP,
    IGNDBG_TRAP_BEFORE_GUEST_DB,
    IGNDBG_TRAP_BEFORE_EMIT,
    IGNDBG_TRAP_RESUME
} TRACE_IGNORE_DEBUG_STAGE;

typedef struct _TRACE_IGNORE_ASYNC_STATE {
    volatile sig_atomic_t state;
    volatile sig_atomic_t epoch;
    volatile sig_atomic_t entry_hits;
    volatile sig_atomic_t exit_hits;
    volatile sig_atomic_t signal_hits;
    volatile sig_atomic_t signal_valid;
    volatile sig_atomic_t rearm_pending;
    volatile sig_atomic_t unexpected_signal;
    volatile sig_atomic_t write_seq;
    volatile sig_atomic_t last_writer_reason;
    volatile uintptr_t last_writer_rip;
    volatile sig_atomic_t trace_active_before;
} TRACE_IGNORE_ASYNC_STATE;

typedef struct _TRACE_IGNORE_DEBUG_RECORD {
    uint32_t seq;
    uint32_t stage;
    int signal_number;
    int si_code;
    int signal_fd;
    uintptr_t rip;
    uintptr_t rsp;
    uintptr_t live_handler_rsp;
    uint64_t raw_rflags;
    uint64_t logical_rflags;
    int raw_tf;
    int raw_rf;
    int region_state;
    int trace_active;
    int guest_tf_before;
    int tracer_tf;
    int guest_trap;
    uint32_t epoch;
    int last_writer_reason;
    uintptr_t last_writer_rip;
} TRACE_IGNORE_DEBUG_RECORD;

#define TRACE_IGNORE_DEBUG_MAX 32
#define X86_EFLAGS_RF (UINT64_C(1) << 16)
#define X86_EFLAGS_VM (UINT64_C(1) << 17)

static volatile TRACE_IGNORE_ASYNC_STATE g_trace_ignore_async;
static TRACE_IGNORE_DEBUG_RECORD g_ignore_dbg[TRACE_IGNORE_DEBUG_MAX];
static volatile sig_atomic_t g_ignore_dbg_count;
static volatile sig_atomic_t g_trace_ignore_debug_capture;

static volatile LWK_TRACE_IGNORE_REGION g_trace_ignore_region = {
    0, 0, 0, 1, 0, 0, 0
};
static CMOV_SINK_PROBE g_cmov_sink_probes[4];
static unsigned g_cmov_sink_probe_count = 0;
static unsigned g_cmov_sink_probe_next = 0;
static int g_trace_ignore_fd = -1;
static int g_trace_ignore_active_pair = -1;
static pid_t g_trace_ignore_setup_tid = -1;
static struct perf_event_attr g_trace_ignore_attr;
static int g_trace_ignore_signal = 0;
static volatile sig_atomic_t g_trace_ignore_signal_hits = 0;
static volatile sig_atomic_t g_trace_ignore_signal_valid = 0;
static volatile sig_atomic_t g_trace_ignore_signal_active = 0;
static volatile uintptr_t g_trace_ignore_signal_rip = 0;
static volatile int g_trace_ignore_signal_fd = -1;
static volatile sig_atomic_t g_trace_ignore_exit_guest_tf = 0;
static volatile sig_atomic_t g_trace_ignore_in_region_trap_trace = 0;
static volatile sig_atomic_t g_trace_ignore_in_region_guest_db = 0;
static volatile sig_atomic_t g_trace_ignore_rearm_trap = 0;
static volatile sig_atomic_t g_trace_ignore_rearm_same_rip = 0;
static unsigned g_local_sink_c0_occurrences = 0;
static unsigned g_cpuid_log_count = 0;

/*
 * Multi step-in/step-out pairs.  Each pair is start_rip -> end_rip: when the
 * tracer retires start_rip it arms the execute HWBP at end_rip and suspends
 * single-step until that HWBP fires.  Pairs come from
 * LWK_TRACE_IGNORE_PAIRS="0xSTART:0xEND,0xSTART2:0xEND2"; the legacy single
 * LWK_TRACE_IGNORE_START_RIP/EXIT_RIP is accepted as one pair.  The trace
 * ignore machinery is only active when at least one pair is configured.
 */
#define TRACE_IGNORE_MAX_PAIRS 32
typedef struct _TRACE_IGNORE_PAIR {
    uintptr_t start_rip;
    uintptr_t end_rip;
    int fd; /* execute HWBP at end_rip, armed on the start hit */
} TRACE_IGNORE_PAIR;
static TRACE_IGNORE_PAIR g_trace_ignore_pairs[TRACE_IGNORE_MAX_PAIRS];
static unsigned g_trace_ignore_pair_count = 0;
static volatile sig_atomic_t g_trace_ignore_configured = 0;

/*
 * Multi allow-pairs (TF-in by region), the inverse of LWK_TRACE_IGNORE_PAIRS.
 * LWK_TRACE_ALLOW_PAIRS="0xSTART:0xEXIT[,...]": the default becomes no-step
 * (native, fast); when a region start executes the tracer enables single-step
 * until the matching exit, then returns to native.  Entry is inclusive and the
 * exit instruction is excluded (design §4/§11).  Only active when at least one
 * pair is configured, so the default run is unaffected.
 */
#define TRACE_ALLOW_MAX_REGIONS 4
typedef struct _TRACE_ALLOW_REGION {
    uintptr_t start_rip;
    uintptr_t exit_rip;
    int fd; /* execute HWBP at start_rip, armed while native */
} TRACE_ALLOW_REGION;
static TRACE_ALLOW_REGION g_trace_allow_regions[TRACE_ALLOW_MAX_REGIONS];
static unsigned g_trace_allow_count = 0;
static volatile sig_atomic_t g_trace_allow_configured = 0;
static volatile int g_trace_allow_active = -1;
static volatile sig_atomic_t g_trace_allow_entered = 0;
static volatile sig_atomic_t g_trace_allow_exited = 0;
static volatile sig_atomic_t g_trace_allow_saved_trace_active = 0;
static volatile sig_atomic_t g_trace_allow_suppress_emit = 0;
static volatile sig_atomic_t g_trace_allow_abort = 0;
static uint64_t g_trace_allow_max = 100000;
static uint64_t g_trace_allow_region_steps = 0;
/* Optional step-over (LWK_TRACE_ALLOW_STEP_OVER=1): inside an allow region run
 * callees natively and single-step only the region's own instructions.  While a
 * callee runs, one extra execute HWBP is held on its dynamic return address. */
#define TRACE_ALLOW_RETURN_SIGNAL (SIGRTMIN + 12)
static int g_trace_allow_step_over = 0;
static int g_trace_allow_return_fd = -1;
static uintptr_t g_trace_allow_return_addr = 0;
static volatile sig_atomic_t g_trace_allow_stepping_over = 0;
static int g_trace_allow_return_action_installed = 0;

static FRAME_RETURN_BREAKPOINT g_frame_return_bps[5] = {
    {-1, 5, 0, 0}, {-1, 4, 0, 0}, {-1, 3, 0, 0},
    {-1, 2, 0, 0}, {-1, 1, 0, 0}
};
static unsigned g_frame_return_bp_count = 0;

static volatile sig_atomic_t g_trace_active = 0;
static volatile sig_atomic_t g_trace_done = 0;
static volatile sig_atomic_t g_trace_lost = 0;
static volatile sig_atomic_t g_single_step_disabled = 0;
static uintptr_t g_emulated_resume_rip = 0;
static uintptr_t g_prev_rip = 0;
static GPR_SNAPSHOT g_prev_regs = {0};

static void guest_tf_transition_audit(const char* reason,
                                      uint64_t old_guest, uint64_t new_guest,
                                      uint64_t physical, uint64_t tracer_mask) {
    ++g_guest_tf_audit_count;
    fprintf(stderr,
            "[GUEST_TF_0_TO_1] n=%u reason=%s rip=0x%016" PRIX64
            " old=0x%016" PRIX64 " new=0x%016" PRIX64
            " physical=0x%016" PRIX64 " tracer_mask=0x%016" PRIX64
            " prev_rip=0x%016" PRIXPTR " step=%" PRIu64 "\n",
            g_guest_tf_audit_count, reason, g_debug_flags_audit_rip,
            old_guest, new_guest, physical, tracer_mask,
            g_prev_rip, g_p33_step);
}
static uintptr_t g_image_base = 0;
static uintptr_t g_image_end = 0;
static unsigned g_db_oracle_count = 0;
static void clear_trace_flag(void);
static void trace_ignore_abort_fast_path(uintptr_t rip);
static int configure_trace_allow_pairs(void);
static int install_trace_allow_regions(void);
static void disarm_trace_allow_regions(void);
static int trace_allow_exit_check(uintptr_t rip);

static uint64_t guest_visible_rflags(const GPR_SNAPSHOT* current) {
    if (g_debug_flags_initialized)
        return lwk_debug_flags_guest_visible(&g_debug_flags);
    return current ? current->rflags & ~LWK_X86_EFLAGS_TF : 0;
}

static int db_oracle_enabled(void) {
    /* Read on every retired instruction; latch once. */
    static int enabled = -1;
    if (enabled < 0) enabled = getenv("LWK_DB_ORACLE_TRACE") != NULL;
    return enabled;
}

static void db_oracle_log(const char* phase, int signal_number,
                          const siginfo_t* info, const greg_t* raw,
                          int guest_tf_before, int tracer_tf, int guest_trap) {
    uintptr_t oracle_rip = raw ? (uintptr_t)raw[REG_RIP] : 0;
    int target_rip = g_image_base &&
        (((oracle_rip >= g_image_base + UINT64_C(0x2D1C9D0)) &&
          (oracle_rip <= g_image_base + UINT64_C(0x2D1CA00))) ||
         ((oracle_rip >= g_image_base + UINT64_C(0x2D57FC8)) &&
          (oracle_rip <= g_image_base + UINT64_C(0x2D58030))));
    if (!db_oracle_enabled() || !raw || !target_rip || g_db_oracle_count >= 64)
        return;
    uint64_t guest_flags = g_debug_flags_initialized
        ? lwk_debug_flags_guest_visible(&g_debug_flags)
        : ((uint64_t)raw[REG_EFL] & ~LWK_X86_EFLAGS_TF);
    fprintf(stderr,
            "[DB_ORACLE] n=%u phase=%s signal=%d si_code=%d"
            " rip=0x%016" PRIX64 " rsp=0x%016" PRIX64
            " physical_flags=0x%016" PRIX64
            " guest_flags=0x%016" PRIX64
            " tf_owner=%s trace_active=%d debug_init=%d"
            " forced_mask=0x%016" PRIX64 " guest_tf_before=%d"
            " guest_db_pending=%d tracer_tf=%d guest_trap=%d"
            " dr6=0x%016" PRIX64 " step=%" PRIu64 "\n",
            g_db_oracle_count, phase, signal_number, info ? info->si_code : 0,
            (uint64_t)raw[REG_RIP], (uint64_t)raw[REG_RSP],
            (uint64_t)raw[REG_EFL], guest_flags,
            ((uint64_t)raw[REG_EFL] & LWK_X86_EFLAGS_TF) != 0
                ? (guest_flags & LWK_X86_EFLAGS_TF) != 0 ? "BOTH" : "TRACER"
                : (guest_flags & LWK_X86_EFLAGS_TF) != 0 ? "GUEST" : "NONE",
            g_trace_active, g_debug_flags_initialized,
            g_debug_flags_initialized ? g_debug_flags.tracer_forced_mask : 0,
            guest_tf_before, g_guest_db_pending, tracer_tf, guest_trap,
            g_debug_flags_initialized ? g_debug_flags.guest_dr6 : 0,
            g_p33_step);
    ++g_db_oracle_count;
}

static inline void trace_ignore_set_state(
    TRACE_IGNORE_STATE state, TRACE_IGNORE_WRITE_REASON reason,
    uintptr_t rip) {
    g_trace_ignore_async.last_writer_reason = reason;
    g_trace_ignore_async.last_writer_rip = rip;
    ++g_trace_ignore_async.write_seq;
    g_trace_ignore_async.state = state;
}

static inline uintptr_t trace_ignore_live_rsp(void) {
    uintptr_t rsp;
    __asm__ volatile("mov %%rsp, %0" : "=r"(rsp));
    return rsp;
}

static const char* trace_ignore_debug_stage_name(unsigned stage) {
    static const char* names[] = {
        "NONE", "ENTRY_PRE", "ENTRY_POST", "SIGRT_PRE",
        "SIGRT_POST_RAW", "SIGRT_POST_DEBUG", "TRAP_RAW",
        "TRAP_CLASSIFIED", "TRAP_POST_OBSERVE_FLAGS",
        "TRAP_POST_NOTE_TRAP", "TRAP_BEFORE_GUEST_DB",
        "TRAP_BEFORE_EMIT", "TRAP_RESUME"
    };
    return stage < sizeof(names) / sizeof(names[0]) ? names[stage] : "UNKNOWN";
}

static inline void trace_ignore_debug_snapshot(
    TRACE_IGNORE_DEBUG_STAGE stage, int signal_number, const siginfo_t* info,
    const greg_t* raw, int guest_tf_before, int tracer_tf, int guest_trap) {
    if ((!g_trace_ignore_debug_capture && stage != IGNDBG_ENTRY_PRE) ||
        g_trace_ignore_async.epoch > 1 ||
        g_ignore_dbg_count >= TRACE_IGNORE_DEBUG_MAX || !raw)
        return;
    TRACE_IGNORE_DEBUG_RECORD* record =
        &g_ignore_dbg[g_ignore_dbg_count];
    record->seq = (uint32_t)g_ignore_dbg_count;
    record->stage = stage;
    record->signal_number = signal_number;
    record->si_code = info ? info->si_code : 0;
    record->signal_fd = info ? info->si_fd : -1;
    record->rip = (uintptr_t)raw[REG_RIP];
    record->rsp = (uintptr_t)raw[REG_RSP];
    record->live_handler_rsp = trace_ignore_live_rsp();
    record->raw_rflags = (uint64_t)raw[REG_EFL];
    record->logical_rflags = g_debug_flags_initialized
        ? lwk_debug_flags_guest_visible(&g_debug_flags)
        : record->raw_rflags;
    record->raw_tf = (record->raw_rflags & LWK_X86_EFLAGS_TF) != 0;
    record->raw_rf = (record->raw_rflags & X86_EFLAGS_RF) != 0;
    record->region_state = g_trace_ignore_async.state;
    record->trace_active = g_trace_active;
    record->guest_tf_before = guest_tf_before;
    record->tracer_tf = tracer_tf;
    record->guest_trap = guest_trap;
    record->epoch = (uint32_t)g_trace_ignore_async.epoch;
    record->last_writer_reason = g_trace_ignore_async.last_writer_reason;
    record->last_writer_rip = g_trace_ignore_async.last_writer_rip;
    ++g_ignore_dbg_count;
}

/* Record that the tracer owns the physical single-step TF at this moment.
 * Calling the sites that set TF directly keeps the model consistent so a later
 * observe() cannot promote the tracer bit into guest_rflags. */
static void tracer_claim_tf(void) {
    if (!g_debug_flags_initialized) return;
    if (g_debug_flags.guest_rflags & LWK_X86_EFLAGS_TF) return;
    g_debug_flags.tracer_forced_mask |= LWK_X86_EFLAGS_TF;
    g_debug_flags.physical_rflags |= LWK_X86_EFLAGS_TF;
}

static void tracer_resume_flags(greg_t* raw) {
    if (!raw) return;
    if (g_single_step_disabled) {
        raw[REG_EFL] &= ~((greg_t)LWK_X86_EFLAGS_TF);
        return;
    }
    uint64_t value = (uint64_t)raw[REG_EFL];
    uint64_t resume = g_debug_flags_initialized
        ? lwk_debug_flags_resume(&g_debug_flags)
        : value | LWK_X86_EFLAGS_TF;
    raw[REG_EFL] = (greg_t)((value & ~LWK_X86_EFLAGS_TF) |
                            (resume & LWK_X86_EFLAGS_TF));
    /* Any TF the tracer arms for single-step is tracer-owned unless the guest
     * already recorded ownership; keep the model in sync so observe() cannot
     * promote the tracer bit into guest_rflags. */
    if ((raw[REG_EFL] & (greg_t)LWK_X86_EFLAGS_TF) &&
        g_debug_flags_initialized &&
        !(g_debug_flags.guest_rflags & LWK_X86_EFLAGS_TF))
        g_debug_flags.tracer_forced_mask |= LWK_X86_EFLAGS_TF;
}

static void print_sink_snapshot(const greg_t* raw, uintptr_t rip) {
    if (!raw) return;
    uint64_t slot_rsp_70 = 0;
    memcpy(&slot_rsp_70, (const void*)((uintptr_t)raw[REG_RSP] + 0x70),
           sizeof(slot_rsp_70));
    fprintf(stderr, "[SINK_SNAPSHOT] rip=0x%016" PRIXPTR
                    " rflags=0x%016" PRIX64 " rsp=0x%016" PRIX64
                    " zf=%u slot_rsp_70=0x%016" PRIX64,
            rip, (uint64_t)raw[REG_EFL], (uint64_t)raw[REG_RSP],
            (unsigned)(((uint64_t)raw[REG_EFL] >> 6) & 1u), slot_rsp_70);
    for (unsigned i = 0; i < 16; ++i)
        fprintf(stderr, " %s=0x%016" PRIX64, g_reg_names[i],
                (uint64_t)raw[g_ucontext_regs[i]]);
    fprintf(stderr, " stack=");
    uintptr_t rsp = (uintptr_t)raw[REG_RSP];
    for (unsigned i = 0; i < 12; ++i) {
        uint64_t value = 0;
        memcpy(&value, (const void*)(rsp - 0x40 + i * 8), sizeof(value));
        fprintf(stderr, "%s%016" PRIX64, i ? ":" : "", value);
    }
    fputc('\n', stderr);
}

static void print_continuation_writer_enter(const GPR_SNAPSHOT* regs) {
    if (!regs) return;
    fprintf(stderr, "[CONT_WRITER_ENTER] rip=0x%016" PRIXPTR
                    " rflags=0x%016" PRIX64,
            regs->rip, regs->rflags);
    for (unsigned i = 0; i < 16; ++i)
        fprintf(stderr, " %s=0x%016" PRIX64, g_reg_names[i], regs->gpr[i]);
    fputc('\n', stderr);
}

/* Ownership policy for the non-virtualized POPFQ/IRETQ fallback paths.
 *
 * On by default: a TF the guest did not already own is the tracer's single-step
 * bit, and letting it into guest-visible state is always a modeling error (the
 * target's packer stores such a flags image in its VM state).  Set
 * LWK_POPFQ_OWNERSHIP=0 only for an explicit A/B against the old behaviour. */
static int popfq_ownership_enabled(void) {
    const char* v = getenv("LWK_POPFQ_OWNERSHIP");
    return !(v && strcmp(v, "0") == 0);
}

/* Invariant guard: the tracer's TF never reaches guest-visible memory.
 *
 * Every PUSHFQ is supposed to be virtualized before it executes (trap resume,
 * emulated-fault resume, guest #DB resume).  This is the backstop for a resume
 * path that is missed: if the instruction that just retired was a native
 * PUSHFQ and it ran while the tracer owned TF, the image it wrote to [RSP]
 * carries instrumentation.  Strip that single bit in place, which turns it
 * into exactly the guest-visible image.  A missed path then costs nothing
 * instead of leaking a flags image into the packer's spilled VM state (seen
 * 22M instructions later as a 0x100-only value divergence from Kernemul). */
static uint64_t g_pushfq_tf_scrubs;
static void scrub_tracer_tf_from_native_pushfq(greg_t* raw) {
    if (!raw || !g_debug_flags_initialized || !g_prev_rip) return;
    if (!(g_debug_flags.tracer_forced_mask & LWK_X86_EFLAGS_TF)) return;
    if (g_debug_flags.guest_rflags & LWK_X86_EFLAGS_TF) return;
    int in_image = g_image_base &&
        g_prev_rip >= g_image_base && g_prev_rip + 2 <= g_image_end;
    int in_host_image = g_host_image_base &&
        g_prev_rip >= g_host_image_base &&
        g_prev_rip + 2 <= g_host_image_base + (g_image_end - g_image_base);
    if (!in_image && !in_host_image) return;
    const uint8_t* op = (const uint8_t*)(uintptr_t)g_prev_rip;
    unsigned width;
    if (op[0] == 0x9C) width = 8;
    else if (op[0] == 0x66 && op[1] == 0x9C) width = 2;
    else return;
    uintptr_t slot = (uintptr_t)raw[REG_RSP];
    uint64_t image = 0;
    memcpy(&image, (const void*)slot, width);
    if (width == 2) image = (uint64_t)(uint16_t)image;
    if (!(image & LWK_X86_EFLAGS_TF)) return;
    uint64_t corrected = image & ~LWK_X86_EFLAGS_TF;
    uint16_t short_image = (uint16_t)corrected;
    if (width == 2) memcpy((void*)slot, &short_image, sizeof(short_image));
    else memcpy((void*)slot, &corrected, sizeof(corrected));
    ++g_pushfq_tf_scrubs;
    if (g_pushfq_tf_scrubs <= 8)
        fprintf(stderr,
                "[PUSHFQ_TF_SCRUB] count=%llu rip=0x%016" PRIXPTR
                " rsp=0x%016" PRIXPTR " width=%u old=0x%016" PRIX64
                " new=0x%016" PRIX64 "\n",
                (unsigned long long)g_pushfq_tf_scrubs, g_prev_rip,
                slot, width, image, corrected);
}

static void observe_guest_debug_flags(greg_t* raw, const GPR_SNAPSHOT* current) {
    if (!raw || !current || !g_debug_flags_initialized) return;
    scrub_tracer_tf_from_native_pushfq(raw);
    if (g_pending_popfq_width) {
        uint64_t restored = 0;
        memcpy(&restored, (const void*)g_pending_popfq_rsp, g_pending_popfq_width);
        int origin_value_match = g_flags_slot_valid &&
            g_flags_slot == g_pending_popfq_rsp &&
            (g_pending_popfq_width == 2
                ? (g_flags_writer_value & UINT64_C(0xFFFF)) == (restored & UINT64_C(0xFFFF))
                : g_flags_writer_value == restored);
        if (origin_value_match) {
            fprintf(stderr, "[FLAGS_SLOT_ORIGIN] slot=0x%016" PRIXPTR
                            " writer_rip=0x%016" PRIXPTR
                            " writer_kind=PUSHFQ logical_flags_at_writer=0x%016" PRIX64
                            " physical_flags_at_writer=0x%016" PRIX64
                            " materialized_value=0x%016" PRIX64
                            " consumed_value=0x%016" PRIX64
                            " tracer_tf_injected=%d\n",
                    g_flags_slot, g_flags_writer_rip, g_flags_writer_logical,
                    g_flags_writer_physical, g_flags_writer_value,
                    restored,
                    ((g_flags_writer_physical ^ g_flags_writer_value) &
                     LWK_X86_EFLAGS_TF) != 0);
        } else {
            fprintf(stderr, "[FLAGS_SLOT_ORIGIN] slot=0x%016" PRIXPTR
                            " writer_rip=unknown writer_kind=UNKNOWN"
                            " materialized_value=0x%016" PRIX64
                            " origin_match=no\n",
                    g_pending_popfq_rsp, restored);
            if (getenv("LWK_SLOT_RING_SCAN") &&
                (restored & LWK_X86_EFLAGS_TF)) {
                const char* want_env = getenv("LWK_SLOT_WANT");
                uintptr_t want = want_env && *want_env
                    ? (uintptr_t)strtoull(want_env, NULL, 0)
                    : g_pending_popfq_rsp + 0x1a8;
                uint64_t total = g_mem_write_count;
                unsigned shown = 0;
                for (uint64_t back = 0; back < total && shown < 8; ++back) {
                    uint64_t abs = total - 1 - back;
                    const MEM_WRITE_EVENT* ev =
                        &g_mem_writes[abs % MEM_WRITE_RING_SIZE];
                    if (ev->ea == want ||
                        ((ev->value & LWK_X86_EFLAGS_TF) &&
                         ev->ea >= UINT64_C(0x600000000000) &&
                         ev->ea < UINT64_C(0x600000080000))) {
                        fprintf(stderr,
                                "[SLOT_RING] want=0x%016" PRIXPTR
                                " seq=%" PRIu64 " rip=0x%016" PRIXPTR
                                " ea=0x%016" PRIXPTR " old=0x%016" PRIX64
                                " new=0x%016" PRIX64 " width=%u src_reg=%d\n",
                                want, ev->sequence, ev->rip, ev->ea,
                                ev->old_value, ev->value, ev->width,
                                (int)ev->source_reg);
                        ++shown;
                    }
                }
                if (!shown)
                    fprintf(stderr, "[SLOT_RING] want=0x%016" PRIXPTR
                                    " no matching write captured\n", want);
            }
            if (getenv("LWK_TF_SLOT_SCAN") &&
                (restored & LWK_X86_EFLAGS_TF)) {
                for (unsigned off = 0; off < 0x800; off += 8) {
                    uint64_t v = load_memory_value(g_pending_popfq_rsp + off, 8);
                    if ((v & LWK_X86_EFLAGS_TF) && (v & ~LWK_X86_EFLAGS_TF) ==
                        (restored & ~LWK_X86_EFLAGS_TF))
                        fprintf(stderr,
                                "[TF_SLOT_SCAN] base=0x%016" PRIXPTR
                                " off=0x%03X ea=0x%016" PRIXPTR
                                " value=0x%016" PRIX64 "\n",
                                g_pending_popfq_rsp, off,
                                g_pending_popfq_rsp + off, v);
                }
            }
        }
        /* Fallback when POPFQ was not virtualized (LWK_POPFQ_VIRTUALIZE=0 or an
         * unrecognized encoding).  Apply the same ownership rule as
         * virtualize_popfq: a TF that the guest did not own and that the tracer
         * was forcing is the tracer's single-step bit, not guest state. */
        uint64_t applied = popfq_ownership_enabled()
            ? lwk_debug_flags_apply_guest_flags(&g_debug_flags, restored)
            : (lwk_debug_flags_guest_restore(&g_debug_flags, restored), restored);
        if ((restored ^ applied) & LWK_X86_EFLAGS_TF)
            fprintf(stderr, "[POPFQ_FALLBACK_TF_STRIP] rip=0x%016" PRIX64
                            " rsp=0x%016" PRIXPTR " flags=0x%016" PRIX64
                            " applied=0x%016" PRIX64 "\n",
                    g_debug_flags_audit_rip, g_pending_popfq_rsp, restored, applied);
        restored = applied;
        if ((restored & LWK_X86_EFLAGS_TF) != 0)
            fprintf(stderr, "[GUEST_FLAGS_RESTORE] source=POPFQ rsp=0x%016" PRIXPTR
                            " flags=0x%016" PRIX64 "\n", g_pending_popfq_rsp, restored);
        g_pending_popfq_width = 0;
        g_pending_popfq_rsp = 0;
    }
    /* IRETQ is observed before execution; its frame stores RFLAGS at +16.
     * A traced guest can also transfer control to a synthetic import stub VA
     * that is intentionally unmapped in the host; only decode instructions
     * backed by the guest image so the trap handler never dereferences such a
     * binding identity directly. */
    const uint8_t* instruction = NULL;
    if (g_image_base && current->rip >= g_image_base &&
        current->rip < g_image_end)
        instruction = (const uint8_t*)(uintptr_t)current->rip;
    else if (g_host_image_base && current->rip >= g_host_image_base &&
             current->rip < g_host_image_base +
                              (g_image_end - g_image_base))
        instruction = lwk_address_space_translate_read(current->rip, 2);
    if (instruction && instruction[0] == 0xCF) {
        uint64_t restored = 0;
        memcpy(&restored, (const void*)(uintptr_t)((uintptr_t)raw[REG_RSP] + 16), sizeof(restored));
        /* Same ownership rule as POPFQ: do not let the frame promote a
         * tracer-owned TF into guest_rflags. */
        uint64_t applied = popfq_ownership_enabled()
            ? lwk_debug_flags_apply_guest_flags(&g_debug_flags, restored)
            : (lwk_debug_flags_iret_restore(&g_debug_flags, restored), restored);
        if ((restored ^ applied) & LWK_X86_EFLAGS_TF)
            fprintf(stderr, "[IRETQ_TF_STRIP] rip=0x%016" PRIX64
                            " rsp=0x%016" PRIX64 " frame_flags=0x%016" PRIX64
                            " applied=0x%016" PRIX64 "\n",
                    current->rip, (uint64_t)raw[REG_RSP], restored, applied);
        tracer_resume_flags(raw);
        return;
    }
    /* The current trap is before this instruction executes. Remember the
     * exact POPFQ stack address and consume it at the following trap. */
    unsigned pop_width = !instruction ? 0 :
                         instruction[0] == 0x66 && instruction[1] == 0x9D ? 2 :
                         instruction[0] == 0x9D ? 8 : 0;
    if (pop_width) {
        uint64_t stack_flags = 0;
        memcpy(&stack_flags, (const void*)(uintptr_t)raw[REG_RSP], pop_width);
        g_pending_popfq_rsp = (uintptr_t)raw[REG_RSP];
        g_pending_popfq_width = pop_width;
        g_pending_popfq_guest_tf_before =
            (guest_visible_rflags(current) & LWK_X86_EFLAGS_TF) != 0;
        fprintf(stderr, "[TF_POPFQ_PRE] rip=0x%016" PRIX64
                        " logical_before=0x%016" PRIX64
                        " rsp=0x%016" PRIXPTR " stack_flags=0x%016" PRIX64
                        " guest_tf_before=%d stack_tf=%d "
                        "physical_tf=%d\n",
                current->rip, guest_visible_rflags(current),
                g_pending_popfq_rsp, stack_flags,
                g_pending_popfq_guest_tf_before, (stack_flags & LWK_X86_EFLAGS_TF) != 0,
                (current->rflags & LWK_X86_EFLAGS_TF) != 0);
        return;
    }
    lwk_debug_flags_observe(&g_debug_flags, current->rflags);
}

/* Opt-in Runtime Kernel Trace V1. Records are written with write(2) from the
 * trap path, so tracing does not depend on stdio or heap allocation. */
#define RKTRACE_MAGIC "RKTR"
#define RKTRACE_ARCH_X64 0x8664u
#define RKTRACE_PRE_STATE 1u
#define RKTRACE_STEP_TF 1u
static int g_rktrace_fd = -1;
static uint64_t g_rktrace_sequence = 0;

/* LWK_RKTRACE_RAW_BIN: a bare uint64 RVA stream (8 bytes per traced driver
 * instruction) for whole-run sequence comparisons.  It replaces the RKTRACE V2
 * record stream when set: the compare only needs the RVA order, and the file is
 * ~5x smaller and cheap to append (one buffered write per 131k steps). */
static int g_rktrace_raw_fd = -1;
#define RKTRACE_RAW_BUF_QWORDS 131072
static uint64_t g_rktrace_raw_buf[RKTRACE_RAW_BUF_QWORDS];
static size_t g_rktrace_raw_len = 0;
static uint64_t g_rktrace_raw_steps = 0;
static int g_rktrace_v2 = 1;
static uint8_t g_rktrace_block[256 * 1024];
static size_t g_rktrace_block_used = 0;
static uint32_t g_rktrace_block_records = 0;
static uint64_t g_rktrace_block_first_sequence = 0;
static GPR_SNAPSHOT g_rktrace_previous;
static int g_rktrace_previous_valid = 0;

typedef struct __attribute__((packed)) _RKTRACE_HEADER_V1 {
    char magic[4];
    uint16_t version;
    uint16_t arch;
    uint32_t header_size;
    uint64_t preferred_image_base;
    uint64_t runtime_image_base;
    uint64_t image_size;
    uint8_t image_sha256[32];
    uint32_t record_semantics;
    uint32_t flags;
} RKTRACE_HEADER_V1;

typedef struct __attribute__((packed)) _RKTRACE_RECORD_V1 {
    uint64_t seq;
    uint32_t tid;
    uint32_t flags;
    uint64_t rip;
    uint64_t gpr[16];
    uint64_t logical_rflags;
    uint64_t raw_rflags;
    uint8_t opcode_len;
    uint8_t opcode[15];
    uint8_t step_kind;
    uint8_t reserved[3];
} RKTRACE_RECORD_V1;

_Static_assert(sizeof(RKTRACE_HEADER_V1) == 76, "RKTR header layout changed");
_Static_assert(sizeof(RKTRACE_RECORD_V1) == 188, "RKTR record layout changed");

typedef struct __attribute__((packed)) _RKTRACE_HEADER_V2 {
    char magic[4]; uint16_t version; uint16_t arch; uint32_t header_size;
    uint64_t preferred_image_base; uint64_t runtime_image_base;
    uint64_t image_size; uint8_t image_sha256[32]; uint32_t record_semantics;
    uint32_t full_interval; uint32_t flags; uint32_t reserved;
} RKTRACE_HEADER_V2;

_Static_assert(sizeof(RKTRACE_HEADER_V2) == 84, "RKTR V2 header layout changed");

static int rktrace_write_all(const void* data, size_t size);
static void rktrace_close(void);
static void rktrace_observe_frame14(const GPR_SNAPSHOT* regs);

static int virtualize_pushfq(greg_t* raw, const GPR_SNAPSHOT* current) {
    if (current && g_image_base &&
        current->rip == g_image_base + (uintptr_t)UINT64_C(0x2CD1A6F)) {
        const uint8_t* o = (const uint8_t*)(uintptr_t)current->rip;
        fprintf(stderr, "[PUSHFQ_CALL] rip=0x%016" PRIX64
                " raw=%p init=%d hide=%s op=0x%02x%02x\n",
                (uint64_t)current->rip, (void*)raw,
                g_debug_flags_initialized,
                getenv("LWK_TRACE_HIDE_TF_PUSHFQ")
                    ? getenv("LWK_TRACE_HIDE_TF_PUSHFQ") : "(null)",
                o[0], o[1]);
    }
    if (!raw || !current || !g_debug_flags_initialized) return 0;
    /* Latched: this path runs on every single-step resume. */
    static int hide_tf_disabled = -1;
    if (hide_tf_disabled < 0) {
        const char* hide_tf = getenv("LWK_TRACE_HIDE_TF_PUSHFQ");
        hide_tf_disabled = hide_tf && strcmp(hide_tf, "0") == 0;
    }
    if (hide_tf_disabled) return 0;
    const uint8_t* op = NULL;
    if (g_image_base && current->rip >= g_image_base &&
        current->rip < g_image_end)
        op = (const uint8_t*)(uintptr_t)current->rip;
    else if (g_host_image_base && current->rip >= g_host_image_base &&
             current->rip < g_host_image_base +
                              (g_image_end - g_image_base))
        op = lwk_address_space_translate_read(current->rip, 2);
    if (!op) return 0;
    unsigned width = 0;
    if (op[0] == 0x9C) width = 8;
    else if (op[0] == 0x66 && op[1] == 0x9C) width = 2;
    else return 0;

    uintptr_t new_rsp = (uintptr_t)raw[REG_RSP] - width;
    uint64_t flags = lwk_debug_flags_guest_visible(&g_debug_flags);
    /* PUSHFQ's architectural image never exposes RF or VM.  Keep the
     * tracer-owned TF out by sourcing the image from guest_visible_rflags. */
    flags &= ~(X86_EFLAGS_RF | X86_EFLAGS_VM);
    if (getenv("LWK_PUSHFQ_EMU_TRACE")) {
        uint64_t phys = (uint64_t)current->rflags;
        uint64_t mask = g_debug_flags.tracer_forced_mask;
        fprintf(stderr,
                "[PUSHFQ_EMU] rip=0x%016" PRIX64 " phys=0x%016" PRIX64
                " guest=0x%016" PRIX64 " tracer_mask=0x%016" PRIX64
                " native_equiv=0x%016" PRIX64 " guest_matches_native=%d\n",
                (uint64_t)current->rip, phys, flags, mask,
                phys & ~mask, (int)(flags == (phys & ~mask)));
    }
    g_flags_slot = new_rsp;
    g_flags_writer_rip = current->rip;
    g_flags_writer_logical = flags;
    g_flags_writer_physical = current->rflags;
    g_flags_writer_value = flags;
    g_flags_slot_valid = 1;
    if (width == 2) {
        uint16_t short_flags = (uint16_t)flags;
        memcpy((void*)new_rsp, &short_flags, sizeof(short_flags));
    } else {
        memcpy((void*)new_rsp, &flags, sizeof(flags));
    }
    raw[REG_RSP] = (greg_t)new_rsp;
    uint64_t from_rip = (uint64_t)current->rip;
    uint64_t to_rip = from_rip + (width == 2 ? 2 : 1);
    raw[REG_RIP] = (greg_t)to_rip;
    if (!g_trace_count_only)
        fprintf(stderr, "[VIRTUALIZE] kind=PUSHFQ from=0x%016" PRIX64
                        " to=0x%016" PRIX64 " actual=1 width=%u"
                        " rsp=0x%016" PRIXPTR " materialized=0x%016" PRIX64 "\n",
                from_rip, to_rip, width, new_rsp, flags);
    return 1;
}

/* POPF/POPFQ applies a guest stack value to RFLAGS.  Without virtualization the
 * real instruction runs and can promote the tracer's single-step TF into
 * guest_rflags (the driver's anti-trace).  Virtualize it the same way as
 * PUSHFQ: apply the value ourselves, but strip a TF that belongs to the tracer
 * (guest did not own it and the tracer mask did) so the tracer keeps single-
 * stepping the region.  See docs/popfq_tf_virtualization.md. */
static int virtualize_popfq(greg_t* raw, const GPR_SNAPSHOT* current) {
    if (!raw || !current || !g_debug_flags_initialized) return 0;
    /* Opt-in: LWK_POPFQ_VIRTUALIZE=1 enables the POPFQ virtualization.  It is
     * off by default because stripping the guest-visible TF changes the
     * driver's anti-trace control flow (see docs/popfq_tf_virtualization.md). */
    const char* enable = getenv("LWK_POPFQ_VIRTUALIZE");
    if (!enable || strcmp(enable, "1") != 0) return 0;
    const uint8_t* op = NULL;
    if (g_image_base && current->rip >= g_image_base &&
        current->rip < g_image_end)
        op = (const uint8_t*)(uintptr_t)current->rip;
    else if (g_host_image_base && current->rip >= g_host_image_base &&
             current->rip < g_host_image_base +
                              (g_image_end - g_image_base))
        op = lwk_address_space_translate_read(current->rip, 2);
    if (!op) return 0;
    unsigned width = 0;
    if (op[0] == 0x9D) width = 8;
    else if (op[0] == 0x66 && op[1] == 0x9D) width = 2;
    else return 0;

    uintptr_t rsp = (uintptr_t)raw[REG_RSP];
    uint64_t popped = 0;
    memcpy(&popped, (const void*)rsp, width);
    if (width == 2) popped = (uint64_t)(uint16_t)popped;

    uint64_t old_guest = lwk_debug_flags_guest_visible(&g_debug_flags);
    uint64_t tracer_mask = g_debug_flags.tracer_forced_mask;
    uint64_t applied = lwk_debug_flags_apply_guest_flags(&g_debug_flags, popped);
    raw[REG_RSP] = (greg_t)(rsp + width);
    uint64_t from_rip = (uint64_t)current->rip;
    uint64_t to_rip = from_rip + (width == 2 ? 2 : 1);
    raw[REG_RIP] = (greg_t)to_rip;
    /* The observe path may already have queued this POPFQ.  Consume it here so
     * the following trap does not apply the same value a second time. */
    g_pending_popfq_width = 0;
    g_pending_popfq_rsp = 0;
    if (!g_trace_count_only)
        fprintf(stderr, "[VIRTUALIZE] kind=POPFQ from=0x%016" PRIX64
                        " to=0x%016" PRIX64 " actual=1 width=%u"
                        " rsp=0x%016" PRIXPTR
                        " popped=0x%016" PRIX64 " applied=0x%016" PRIX64
                        " old_guest=0x%016" PRIX64 " tracer_mask=0x%016" PRIX64
                        " stripped_tf=%d\n",
                from_rip, to_rip, width, rsp, popped, applied,
                old_guest, tracer_mask,
                (int)((popped ^ applied) & LWK_X86_EFLAGS_TF));
    return 1;
}

static int virtualize_flags_instruction(greg_t* raw, const GPR_SNAPSHOT* current) {
    if (virtualize_pushfq(raw, current)) return 1;
    return virtualize_popfq(raw, current);
}
static void rktrace_put16(uint8_t* p, uint16_t value) { memcpy(p, &value, 2); }
static void rktrace_put32(uint8_t* p, uint32_t value) { memcpy(p, &value, 4); }
static void rktrace_put64(uint8_t* p, uint64_t value) { memcpy(p, &value, 8); }

static int rktrace_v2_flush_block(void) {
    if (!g_rktrace_block_records) return 0;
    uint8_t header[16];
    rktrace_put32(header, (uint32_t)(sizeof(header) + g_rktrace_block_used));
    rktrace_put32(header + 4, g_rktrace_block_records);
    rktrace_put64(header + 8, g_rktrace_block_first_sequence);
    if (rktrace_write_all(header, sizeof(header)) != 0 ||
        rktrace_write_all(g_rktrace_block, g_rktrace_block_used) != 0)
        return -1;
    g_rktrace_block_used = 0;
    g_rktrace_block_records = 0;
    return 0;
}

static int rktrace_v2_emit(const GPR_SNAPSHOT* regs) {
    uint8_t payload[512];
    uint16_t changed = 0;
    uint16_t metadata = 0;
    size_t pos = 12;
    int full = !g_rktrace_previous_valid || g_rktrace_block_records >= 1024;
    if (full) {
        if (rktrace_v2_flush_block() != 0) return -1;
        g_rktrace_block_first_sequence = g_rktrace_sequence;
        changed = 0xFFFF;
        metadata = 0x3F;
    } else {
        for (unsigned i = 0; i < 16; ++i)
            if (regs->gpr[i] != g_rktrace_previous.gpr[i]) changed |= (uint16_t)(1u << i);
        if (regs->rflags != g_rktrace_previous.rflags) metadata |= 3;
    }
    rktrace_put16(payload, changed);
    rktrace_put16(payload + 2, metadata);
    rktrace_put64(payload + 4, regs->rip);
    payload[pos++] = BYTE_SNAPSHOT;
    memcpy(payload + pos, (const void*)(uintptr_t)regs->rip, BYTE_SNAPSHOT);
    pos += BYTE_SNAPSHOT;
    for (unsigned i = 0; i < 16; ++i)
        if (changed & (1u << i)) { rktrace_put64(payload + pos, regs->gpr[i]); pos += 8; }
    if (metadata & 1) { rktrace_put64(payload + pos, guest_visible_rflags(regs)); pos += 8; }
    if (metadata & 2) { rktrace_put64(payload + pos, regs->rflags); pos += 8; }
    if (metadata & 4) { rktrace_put32(payload + pos, (uint32_t)getpid()); pos += 4; }
    if (metadata & 8) { rktrace_put32(payload + pos, 0); pos += 4; }
    if (metadata & 16) payload[pos++] = RKTRACE_STEP_TF;
    if (metadata & 32) { rktrace_put32(payload + pos, 0); pos += 4; }
    size_t record_size = 4 + pos;
    if (record_size > 0xFFFF || g_rktrace_block_used + record_size > sizeof(g_rktrace_block)) return -1;
    g_rktrace_block[g_rktrace_block_used++] = full ? 1 : 2;
    g_rktrace_block[g_rktrace_block_used++] = 0;
    rktrace_put16(g_rktrace_block + g_rktrace_block_used, (uint16_t)record_size);
    g_rktrace_block_used += 2;
    memcpy(g_rktrace_block + g_rktrace_block_used, payload, pos);
    g_rktrace_block_used += pos;
    ++g_rktrace_block_records;
    g_rktrace_previous = *regs;
    g_rktrace_previous_valid = 1;
    ++g_rktrace_sequence;
    return 0;
}

static int rktrace_write_all(const void* data, size_t size) {
    const uint8_t* bytes = (const uint8_t*)data;
    while (size != 0) {
        ssize_t written = write(g_rktrace_fd, bytes, size);
        if (written <= 0) return -1;
        bytes += written;
        size -= (size_t)written;
    }
    return 0;
}

static void rktrace_observe_frame14(const GPR_SNAPSHOT* regs) {
    if (!regs || regs->rip < g_image_base || regs->rip >= g_image_end) return;
    uintptr_t rva = regs->rip - g_image_base;
    if (rva == UINT64_C(0x2D4AFF7)) {
        g_frame14_head_b_seen = 1;
    } else if (rva == UINT64_C(0x2CC30B8)) {
        g_frame14_backedge_seen = 1;
    } else if (rva == UINT64_C(0x2D4AFA9)) {
        fprintf(stderr, "[HEAD_A_ADDR_CHECK] logical=0x%016" PRIXPTR
                        " physical=0x%016" PRIXPTR " bp_addr=0x%016" PRIXPTR
                        " tid=%d\n", regs->rip, regs->rip,
                g_trace_ignore_region.start_rip,
                (int)syscall(SYS_gettid));
        uint64_t cursor = g_frame14_last_valid ? g_frame14_last.gpr[7] : regs->gpr[7];
        uint64_t word = UINT64_C(0xFFFFFFFFFFFFFFFF);
        if (cursor >= g_image_base && cursor + 2 <= g_image_end)
            word = load_memory_value((uintptr_t)cursor, 2);
        if (g_frame14_head_a_seen) {
            if (g_frame14_head_b_seen && g_frame14_backedge_seen) {
                ++g_frame14_round_count;
                fprintf(stderr, "[FRAME14_ROUND] round=%" PRIu64
                                " start_step=%" PRIu64 " end_step=%" PRIu64
                                " r9_in=0x%016" PRIX64
                                " r9_out=0x%016" PRIX64
                                " cursor_in=0x%016" PRIX64
                                " cursor_out=0x%016" PRIX64
                                " word=0x%04" PRIX64 " terminal=%s\n",
                        g_frame14_round_count, g_frame14_start_step, g_frame14_last_step,
                        g_frame14_start_r9, g_frame14_last.gpr[9],
                        g_frame14_start_cursor, cursor, word,
                        word == UINT64_C(0xE20) ? "E20" :
                        word == UINT64_C(0xDC0) ? "DC0" : "OTHER");
            } else {
                fprintf(stderr, "[FRAME14_LOOP_EXIT_CANDIDATE] step=%" PRIu64
                                " head_b=%d backedge=%d rva=0x%lX\n",
                        g_p33_step, g_frame14_head_b_seen,
                        g_frame14_backedge_seen, (unsigned long)rva);
            }
        }
        fprintf(stderr, "[FRAME14_HEAD_A] step=%" PRIu64
                        " r9=0x%016" PRIX64 " cursor=0x%016" PRIX64
                        " word=0x%04" PRIX64 "\n",
                g_p33_step, regs->gpr[9], regs->gpr[7], word);
        g_frame14_head_a_seen = 1;
        g_frame14_start_step = g_p33_step;
        g_frame14_start_r9 = regs->gpr[9];
        g_frame14_start_cursor = regs->gpr[7];
        g_frame14_head_b_seen = 0;
        g_frame14_backedge_seen = 0;
    }
    g_frame14_last = *regs;
    g_frame14_last_step = g_p33_step;
    g_frame14_last_valid = 1;
}

static void rktrace_raw_flush(void) {
    if (g_rktrace_raw_fd < 0 || !g_rktrace_raw_len) return;
    size_t bytes = g_rktrace_raw_len * sizeof(uint64_t);
    const char* cursor = (const char*)g_rktrace_raw_buf;
    while (bytes) {
        ssize_t written = write(g_rktrace_raw_fd, cursor, bytes);
        if (written <= 0) break;
        cursor += written;
        bytes -= (size_t)written;
    }
    g_rktrace_raw_len = 0;
}

/* LWK_STEPDUMP_FROM/TO=<step>: print every step in the window with its opcode
 * bytes and all GPRs.  A deep divergence needs the exact instruction that moved
 * the wrong value into a register, and a window of a few hundred steps is
 * cheap while a full trace at that depth is not. */
/* LWK_PUSHFQ_LEAK_LOG=1: report every PUSHFQ that *executed* (the tracer
 * virtualizes them by skipping the instruction, so an executed 0x9C is a leak
 * of the physical RFLAGS, TF included, into guest-visible memory). */
static int g_pushfq_leak_log = 0;
static uint64_t g_pushfq_leak_count = 0;

static uint64_t g_stepdump_from = UINT64_MAX;
static uint64_t g_stepdump_to = 0;

static void stepdump_emit(const GPR_SNAPSHOT* regs) {
    if (!regs || !g_image_base) return;
    if (g_p33_step < g_stepdump_from || g_p33_step > g_stepdump_to) return;
    uint8_t opcode[12];
    memcpy(opcode, (const void*)(uintptr_t)regs->rip, sizeof(opcode));
    fprintf(stderr,
            "[STEPDUMP] step=%" PRIu64 " rva=0x%08" PRIX64 " op=",
            g_p33_step, (uint64_t)(regs->rip - g_image_base));
    for (unsigned i = 0; i < sizeof(opcode); ++i) fprintf(stderr, "%02X", opcode[i]);
    fprintf(stderr,
            " rflags=0x%016" PRIX64 " rax=0x%016" PRIX64 " rcx=0x%016" PRIX64
            " rdx=0x%016" PRIX64 " rbx=0x%016" PRIX64 " rsp=0x%016" PRIX64
            " rbp=0x%016" PRIX64 " rsi=0x%016" PRIX64 " rdi=0x%016" PRIX64
            " r8=0x%016" PRIX64 " r9=0x%016" PRIX64 " r10=0x%016" PRIX64
            " r11=0x%016" PRIX64 " r12=0x%016" PRIX64 " r13=0x%016" PRIX64
            " r14=0x%016" PRIX64 " r15=0x%016" PRIX64 "\n",
            regs->rflags, regs->gpr[0], regs->gpr[1], regs->gpr[2], regs->gpr[3],
            regs->gpr[4], regs->gpr[5], regs->gpr[6], regs->gpr[7],
            regs->gpr[8], regs->gpr[9], regs->gpr[10], regs->gpr[11],
            regs->gpr[12], regs->gpr[13], regs->gpr[14], regs->gpr[15]);
}

static void rktrace_emit_pre(const GPR_SNAPSHOT* regs) {
    if (g_pushfq_leak_log && g_prev_regs.rip && g_prev_rip) {
        const uint8_t* prev = (const uint8_t*)(uintptr_t)g_prev_regs.rip;
        if (prev[0] == 0x9C && g_pushfq_leak_count < 64) {
            ++g_pushfq_leak_count;
            fprintf(stderr,
                    "[PUSHFQ_LEAK] step=%" PRIu64 " rip=0x%016" PRIX64
                    " physical=0x%016" PRIX64 " guest=0x%016" PRIX64
                    " tracer_mask=0x%016" PRIX64 "\n",
                    g_p33_step, (uint64_t)g_prev_regs.rip,
                    (uint64_t)g_prev_regs.rflags,
                    g_debug_flags_initialized
                        ? lwk_debug_flags_guest_visible(&g_debug_flags) : 0,
                    g_debug_flags_initialized
                        ? g_debug_flags.tracer_forced_mask : 0);
        }
    }
    if (regs && g_image_base &&
        regs->rip >= g_image_base && regs->rip < g_image_end) {
        uint64_t prof_chunk = STEP_PROFILE_BEGIN();
        if (g_stepdump_to) stepdump_emit(regs);
        if (lwk_chunk_active()) {
            uint8_t opcode[15];
            memcpy(opcode, (const void*)(uintptr_t)regs->rip, sizeof(opcode));
            lwk_chunk_set_write_rip((uint64_t)regs->rip);
            lwk_chunk_observe(regs->rip, regs->rflags,
                              (const uint64_t*)regs->gpr, opcode, g_image_base);
        }
        STEP_PROFILE_END(STEP_PROFILE_RKTRACE_CHUNK_PART, prof_chunk);
    }
    if (g_rktrace_raw_fd >= 0 && regs &&
        regs->rip >= g_image_base && regs->rip < g_image_end) {
        g_rktrace_raw_buf[g_rktrace_raw_len++] =
            (uint64_t)(regs->rip - g_image_base);
        ++g_rktrace_raw_steps;
        if (g_rktrace_raw_len == RKTRACE_RAW_BUF_QWORDS)
            rktrace_raw_flush();
        return;
    }
    if (g_trace_count_only || g_rktrace_fd < 0 || !regs ||
        regs->rip < g_image_base || regs->rip >= g_image_end)
        return;
    rktrace_observe_frame14(regs);
    if (g_rktrace_v2) {
        if (rktrace_v2_emit(regs) != 0) {
            g_trace_lost = 1;
            rktrace_close();
        }
        return;
    }
    RKTRACE_RECORD_V1 record;
    memset(&record, 0, sizeof(record));
    record.seq = g_rktrace_sequence++;
    record.tid = (uint32_t)getpid();
    record.rip = regs->rip;
    memcpy(record.gpr, regs->gpr, sizeof(record.gpr));
    record.raw_rflags = regs->rflags;
    record.logical_rflags = guest_visible_rflags(regs);
    record.opcode_len = BYTE_SNAPSHOT;
    memcpy(record.opcode, (const void*)(uintptr_t)regs->rip,
           sizeof(record.opcode));
    record.step_kind = RKTRACE_STEP_TF;
    (void)rktrace_write_all(&record, sizeof(record));
}

static void rktrace_close(void) {
    if (g_trace_ignore_pair_count > 0 || g_trace_ignore_fd >= 0) {
        for (unsigned i = 0; i < g_trace_ignore_pair_count; ++i) {
            int fd = g_trace_ignore_pairs[i].fd;
            if (fd < 0) continue;
            uint64_t count = 0;
            ssize_t bytes = read(fd, &count, sizeof(count));
            fprintf(stderr, "[TRACE_IGNORE_HWBP_COUNT] pair=%u fd=%d count=%" PRIu64
                            " read=%zd signal_hits=%d valid=%d active_at_signal=%d signal_fd=%d"
                            " signal_rip=0x%016" PRIXPTR "\n", i, fd,
                    count, bytes, g_trace_ignore_signal_hits,
                    g_trace_ignore_signal_valid, g_trace_ignore_signal_active,
                    g_trace_ignore_signal_fd,
                     (uintptr_t)g_trace_ignore_signal_rip);
            (void)ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
            close(fd);
            g_trace_ignore_pairs[i].fd = -1;
        }
        g_trace_ignore_fd = -1;
        fprintf(stderr, "[TRACE_IGNORE_COUNTERS] in_region_trap_trace=%d"
                        " in_region_guest_db=%d rearm_trap=%d"
                        " rearm_same_rip=%d\n",
                g_trace_ignore_in_region_trap_trace,
                g_trace_ignore_in_region_guest_db,
                g_trace_ignore_rearm_trap,
                g_trace_ignore_rearm_same_rip);
        for (sig_atomic_t i = 0; i < g_ignore_dbg_count; ++i) {
            const TRACE_IGNORE_DEBUG_RECORD* record = &g_ignore_dbg[i];
            fprintf(stderr, "[TRACE_IGNORE_DEBUG] seq=%u stage=%s signal=%d"
                            " si_code=%d fd=%d rip=0x%016" PRIXPTR
                            " rsp=0x%016" PRIXPTR " live_rsp=0x%016" PRIXPTR
                            " raw_flags=0x%016" PRIX64
                            " logical_flags=0x%016" PRIX64
                            " raw_tf=%d raw_rf=%d state=%d trace_active=%d"
                            " guest_tf=%d tracer_tf=%d guest_trap=%d epoch=%u"
                            " writer=%d writer_rip=0x%016" PRIXPTR "\n",
                    record->seq, trace_ignore_debug_stage_name(record->stage),
                    record->signal_number, record->si_code, record->signal_fd,
                    record->rip, record->rsp, record->live_handler_rsp,
                    record->raw_rflags, record->logical_rflags, record->raw_tf,
                    record->raw_rf, record->region_state, record->trace_active,
                    record->guest_tf_before, record->tracer_tf,
                    record->guest_trap, record->epoch,
                    record->last_writer_reason, record->last_writer_rip);
        }
    }
    if (g_rktrace_fd >= 0) {
        if (g_rktrace_v2) (void)rktrace_v2_flush_block();
        close(g_rktrace_fd);
        g_rktrace_fd = -1;
    }
    if (g_rktrace_raw_fd >= 0) {
        rktrace_raw_flush();
        close(g_rktrace_raw_fd);
        g_rktrace_raw_fd = -1;
        fprintf(stderr, "[RKTRACE_RAW] steps=%" PRIu64 "\n", g_rktrace_raw_steps);
    }
}

static void trace_ignore_abort_fast_path(uintptr_t rip) {
    if (g_trace_ignore_fd >= 0)
        (void)ioctl(g_trace_ignore_fd, PERF_EVENT_IOC_DISABLE, 0);
    g_trace_ignore_region.active = 0;
    g_trace_ignore_async.rearm_pending = 0;
    g_trace_ignore_async.signal_valid = 0;
    trace_ignore_set_state(TRACE_IGNORE_IDLE, IGNORE_WRITE_FAILSAFE, rip);
    g_trace_ignore_debug_capture = 1;
}

static int rktrace_fill_sha256(uint8_t digest[32]) {
    char command[512];
    char hex[65] = {0};
    snprintf(command, sizeof(command), "sha256sum -- %s",
             harness_target_driver_path());
    FILE* pipe = popen(command, "r");
    if (!pipe || fscanf(pipe, "%64[0-9A-Fa-f]", hex) != 1) {
        if (pipe) pclose(pipe);
        return -1;
    }
    int status = pclose(pipe);
    if (status != 0) return -1;
    for (unsigned i = 0; i < 32; ++i) {
        unsigned value;
        if (sscanf(hex + i * 2, "%2x", &value) != 1) return -1;
        digest[i] = (uint8_t)value;
    }
    return 0;
}

static void rktrace_open(const PE_IMAGE* image) {
    if (g_trace_count_only) {
        fprintf(stderr, "[TRACE_COUNT_ONLY] RKTRACE output disabled\n");
        return;
    }
    const char* raw_path = getenv("LWK_RKTRACE_RAW_BIN");
    if (raw_path && *raw_path && image) {
        g_rktrace_raw_fd =
            open(raw_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (g_rktrace_raw_fd < 0) {
            fprintf(stderr, "warning: cannot open raw RVA stream %s: %s\n",
                    raw_path, strerror(errno));
        } else {
            fprintf(stderr, "[RKTRACE_RAW] base=0x%lX path=%s (8 bytes/step)\n",
                    (unsigned long)(uintptr_t)image->executable_base, raw_path);
        }
    }
    const char* path = getenv("LWK_RKTRACE");
    if (!path || !*path || !image) return;
    g_rktrace_fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (g_rktrace_fd < 0) {
        fprintf(stderr, "warning: cannot open RKTRACE %s: %s\n",
                path, strerror(errno));
        return;
    }
    const char* format = getenv("RKTRACE_FORMAT");
    g_rktrace_v2 = !format || strcmp(format, "v1") != 0;
    if (g_rktrace_v2) {
        RKTRACE_HEADER_V2 header;
        memset(&header, 0, sizeof(header));
        memcpy(header.magic, RKTRACE_MAGIC, sizeof(header.magic));
        header.version = 2;
        header.arch = RKTRACE_ARCH_X64;
        header.header_size = sizeof(header);
        header.preferred_image_base = image->preferred_base;
        header.runtime_image_base = (uint64_t)(uintptr_t)image->executable_base;
        header.image_size = image->image_size;
        header.record_semantics = RKTRACE_PRE_STATE;
        header.full_interval = 1024;
        if (rktrace_fill_sha256(header.image_sha256) == 0) header.flags |= 1u;
        if (rktrace_write_all(&header, sizeof(header)) != 0) { rktrace_close(); return; }
        fprintf(stderr, "[RKTRACE] path=%s version=2 header=%zu interval=1024\n",
                path, sizeof(header));
        return;
    }
    RKTRACE_HEADER_V1 header;
    memset(&header, 0, sizeof(header));
    memcpy(header.magic, RKTRACE_MAGIC, sizeof(header.magic));
    header.version = 1;
    header.arch = RKTRACE_ARCH_X64;
    header.header_size = sizeof(header);
    header.preferred_image_base = image->preferred_base;
    header.runtime_image_base = (uint64_t)(uintptr_t)image->executable_base;
    header.image_size = image->image_size;
    header.record_semantics = RKTRACE_PRE_STATE;
    if (rktrace_fill_sha256(header.image_sha256) == 0)
        header.flags |= 1u; /* image_sha256_present */
    if (rktrace_write_all(&header, sizeof(header)) != 0) {
        rktrace_close();
        return;
    }
    fprintf(stderr, "[RKTRACE] path=%s header=%zu record=%zu\n",
            path, sizeof(header), sizeof(RKTRACE_RECORD_V1));
}

static PE_IMPORT_AUDIT_REPORT g_identity_report;
static uint64_t g_rtl_pc_iat_rva;

typedef struct _IAT_ACCESS_COUNTER {
    unsigned call_count;
    unsigned jmp_count;
    unsigned mov_count;
    unsigned compare_count;
    unsigned other_count;
    unsigned total_count;
} IAT_ACCESS_COUNTER;

static IAT_ACCESS_COUNTER g_iat_access[IMPORT_AUDIT_MAX_IDENTITIES];

static const IMPORT_POINTER_IDENTITY* find_import_pointer_identity(uint64_t value) {
    for (int i = 0; i < g_identity_report.PointerIdentityCount; i++) {
        const IMPORT_POINTER_IDENTITY* item = &g_identity_report.PointerIdentities[i];
        if ((uintptr_t)value == item->HostTarget)
            return item;
    }
    return NULL;
}

static int find_import_iat_rva(const char* dll_name, const char* symbol_name,
                               uint64_t* rva_out) {
    if (!dll_name || !symbol_name || !rva_out) return 0;
    for (int i = 0; i < g_identity_report.PointerIdentityCount; ++i) {
        const IMPORT_POINTER_IDENTITY* item = &g_identity_report.PointerIdentities[i];
        if (strcmp(item->DllName, dll_name) == 0 &&
            strcmp(item->SymbolName, symbol_name) == 0 && !item->IsDelayImport) {
            *rva_out = item->IatRva;
            return 1;
        }
    }
    return 0;
}

static int find_iat_slot(uintptr_t ea) {
    for (int i = 0; i < g_identity_report.PointerIdentityCount; i++) {
        uintptr_t slot = g_image_base + g_identity_report.PointerIdentities[i].IatRva;
        if (ea >= slot && ea < slot + sizeof(uint64_t)) return i;
    }
    return -1;
}
static uintptr_t g_trace_start_address = 0;
static uint64_t g_trace_max_steps = 0;
static uintptr_t g_trace_stop_rip = 0;
static uint64_t g_trace_event_count = 0;
static volatile sig_atomic_t g_trace_events_stopped = 0;
static int g_trace_raw = 0;
/* LWK_RDTSC_PIN=<value>: rewrite EDX:EAX after every traced `0F 31` so the
 * guest sees a fixed timestamp counter.  Off by default.  Kernel image loaders
 * and packers use RDTSC as key entropy; pinning both runtimes to the same value
 * keeps LWK traces reproducible and comparable with Kernemul's
 * KERNEMUL_RDTSC_VALUE.  Only traced instructions are pinned: an RDTSC inside
 * a TF-off ignore region still reads the host counter. */
static int g_rdtsc_pin_enabled = 0;
static uint64_t g_rdtsc_pin_value = 0;
static uint64_t g_rdtsc_pin_hits = 0;

static void trace_count_progress_maybe(uintptr_t rip) {
    uint64_t every = g_trace_count_progress_every;
    if (!g_trace_count_only || every == 0 ||
        g_p33_step < g_trace_count_progress_next)
        return;
    while (g_trace_count_progress_next <= g_p33_step &&
           UINT64_MAX - g_trace_count_progress_next >= every)
        g_trace_count_progress_next += every;
    fprintf(stderr,
            "[TRACE_COUNT_PROGRESS] steps=%" PRIu64 " rip=0x%016" PRIXPTR "\n",
            g_p33_step, rip);
}

static int g_force_zero_predicates = 0;
static int g_force_one_predicates = 0;
static unsigned g_forced_zero_predicate_count = 0;
static int g_mut_sgm_r8_enabled = 0;
static int g_mut_sgm_rax_enabled = 0;
static uint64_t g_mut_sgm_r8 = 0;
static uint64_t g_mut_sgm_rax = 0;
static unsigned g_mut_sgm_occurrence = 0;
static unsigned g_mut_sgm_target_occurrence = 1;
static unsigned g_mut_sgm_applied = 0;
static int g_mut_sgm1_r8_enabled = 0;
static int g_mut_sgm1_rax_enabled = 0;
static int g_mut_sgm2_r8_enabled = 0;
static int g_mut_sgm2_rax_enabled = 0;
static uint64_t g_mut_sgm1_r8 = 0;
static uint64_t g_mut_sgm1_rax = 0;
static uint64_t g_mut_sgm2_r8 = 0;
static uint64_t g_mut_sgm2_rax = 0;
/* Keep enough samples for a complete short native run, not just the first
 * 512 instructions used by the original diagnostic. */
static GPR_SNAPSHOT g_raw_steps[400000];
static unsigned g_raw_step_count = 0;
static GPR_SNAPSHOT g_raw_predicates[64];
static unsigned g_raw_predicate_count = 0;
static GPR_SNAPSHOT g_raw_after_predicates[1024];
static unsigned g_raw_after_predicate_count = 0;
static uint8_t g_raw_predicate_slots[64][7];
static uint8_t g_raw_after_predicate_slots[1024][7];
static void* g_gs_page = NULL;
static void* g_gs_prcb = NULL;
static void* g_gs_object28_page = NULL;
static void* g_gs_objectb_page = NULL;
static void* g_gs_nonpaged_lock_page = NULL;
static void* g_nt_mock_backing = NULL;
static uint64_t g_gs_kpcr_guest = LWK_DEFAULT_KPCR_GUEST_BASE;
static uint64_t g_gs_prcb_offset;
static uint64_t g_gs_lock_queue_offset;
static uint64_t g_gs_lock_array_guest = 0;
static uint64_t g_last_binding_guest_va;
static int g_last_binding_rax_reported;
static uint64_t g_gs_nonpaged_lock_guest = 0;
static size_t g_gs_map_size = 0;
static uint64_t g_nt_kernel_guest_base = LWK_DEFAULT_NT_GUEST_BASE;
static uint64_t g_nt_kernel_guest_size = LWK_SYNTHETIC_NT_IMAGE_SIZE;
static uint64_t g_nt_gs_lock_field_rva = LWK_DEFAULT_NT_GS_LOCK_FIELD_RVA;
static uint32_t g_nt_e_lfanew_offset = LWK_SYNTHETIC_NT_E_LFANEW;
static uint64_t g_nt_image_logged_rvas[20];
static unsigned g_nt_image_logged_count;
static uint64_t g_mm_physical_memory_block_slot;
static int g_mm_physical_memory_first_use;

static int initialize_guest_address_profile(void) {
    const LWK_AMD64_PROCESSOR_LAYOUT* processor_layout =
        lwk_amd64_processor_layout();
    if (!processor_layout) return -1;
    g_gs_prcb_offset = processor_layout->kpcr_prcb_embedded;
    g_gs_lock_queue_offset = processor_layout->kprcb_lock_queue;
    const char* nt_base = getenv("LWK_NT_GUEST_BASE");
    const char* kpcr_base = getenv("LWK_KPCR_GUEST_BASE");
    const char* gs_field_rva = getenv("LWK_NT_GS_FIELD_RVA");
    if (nt_base && *nt_base) g_nt_kernel_guest_base = strtoull(nt_base, NULL, 0);
    if (kpcr_base && *kpcr_base) g_gs_kpcr_guest = strtoull(kpcr_base, NULL, 0);
    if (gs_field_rva && *gs_field_rva)
        g_nt_gs_lock_field_rva = strtoull(gs_field_rva, NULL, 0);
    if (!g_nt_kernel_guest_base || !g_gs_kpcr_guest ||
        (g_nt_kernel_guest_base >> 48) != UINT64_C(0xFFFF) ||
        (g_gs_kpcr_guest >> 48) != UINT64_C(0xFFFF) ||
        !g_nt_gs_lock_field_rva) {
        fprintf(stderr, "[GUEST_ADDRESS_PROFILE] invalid NT/KPCR/GS profile\n");
        return -1;
    }
    fprintf(stderr, "[GUEST_ADDRESS_PROFILE] nt=0x%016" PRIX64
                    " kpcr=0x%016" PRIX64 " gs_field_rva=0x%08" PRIX64 "\n",
            g_nt_kernel_guest_base, g_gs_kpcr_guest, g_nt_gs_lock_field_rva);
    return 0;
}

static void record_nt_environment_access(uint64_t ea, unsigned width,
                                         int is_read, int is_store,
                                         uint64_t value) {
    if (is_read && !g_mm_physical_memory_first_use &&
        ea == g_mm_physical_memory_block_slot && width >= sizeof(uint64_t)) {
        const LWK_PHYSICAL_MEMORY_DESCRIPTOR_WIRE* descriptor =
            (const LWK_PHYSICAL_MEMORY_DESCRIPTOR_WIRE*)
                lwk_address_space_translate_read(value,
                    sizeof(LWK_PHYSICAL_MEMORY_DESCRIPTOR_WIRE));
        g_mm_physical_memory_first_use = 1;
        fprintf(stderr, "[PHYSICAL_MEMORY_FIRST_USE] slot_va=0x%016" PRIX64
                        " descriptor=0x%016" PRIX64 " number_of_runs=%u"
                        " number_of_pages=%" PRIu64 " run0.base_page=0x%" PRIX64
                        " run0.page_count=0x%" PRIX64 "\n",
                ea, value, descriptor ? descriptor->NumberOfRuns : 0,
                descriptor ? descriptor->NumberOfPages : 0,
                descriptor && descriptor->NumberOfRuns ? descriptor->Run[0].BasePage : 0,
                descriptor && descriptor->NumberOfRuns ? descriptor->Run[0].PageCount : 0);
    }
    if (is_read && ea == g_nt_kernel_guest_base && width >= 2 &&
        (value & UINT64_C(0xFFFF)) == UINT64_C(0x5A4D))
        g_env_milestones.nt_mz = 1;
    if (is_read && ea == g_nt_kernel_guest_base + 0x3C && width >= 4) {
        g_env_milestones.nt_e_lfanew_value = (uint32_t)value;
        g_nt_e_lfanew_offset = (uint32_t)value;
        g_env_milestones.nt_e_lfanew = 1;
    }
    if (is_read && ea == g_nt_kernel_guest_base + g_nt_e_lfanew_offset && width >= 4) {
        g_env_milestones.nt_pe_value = (uint32_t)value;
        if ((uint32_t)value == UINT32_C(0x00004550))
            g_env_milestones.nt_pe = 1;
    }
    if (is_read && ea == g_nt_kernel_guest_base + g_nt_e_lfanew_offset + 0x18 && width >= 2)
        g_env_milestones.nt_optional_magic = (uint16_t)value;
    if (is_store && ea == g_gs_nonpaged_lock_guest + 8 && width >= 4 &&
        (uint32_t)value == UINT32_C(0xE0000135)) {
        g_env_milestones.nt_state_write_1 = 1;
        g_env_milestones.nt_state_value_1 = value;
    }
    if (is_store && ea == g_gs_nonpaged_lock_guest + 0xC && width >= 4 &&
        (uint32_t)value == UINT32_C(0x696E6930)) {
        g_env_milestones.nt_state_write_2 = 1;
        g_env_milestones.nt_state_value_2 = value;
    }
}

void lwk_test_guest_memory_milestone(uint64_t guest_address, size_t size,
                                     int access, const void* host_ptr) {
    int is_store = access == GUEST_ACCESS_WRITE;
    int is_read = !is_store;
    uint64_t lock_base =
        g_nt_kernel_guest_base + g_nt_gs_lock_field_rva;
    if (guest_address >= lock_base && guest_address < lock_base + 0x80) {
        static unsigned range_host_reports;
        if (range_host_reports < 256) {
            ++range_host_reports;
            uint64_t value = 0;
            if (host_ptr && size <= sizeof(value))
                memcpy(&value, host_ptr, size);
            fprintf(stderr,
                    "[LOCK_RANGE_HOST] #%u api_guest=0x%016" PRIX64
                    " ea=0x%016" PRIX64 " off=0x%02" PRIX64
                    " size=%zu access=%s current=0x%016" PRIX64 "\n",
                    range_host_reports, g_last_binding_guest_va,
                    guest_address, guest_address - lock_base, size,
                    is_store ? "WRITE" : "READ", value);
        }
    }
    if (guest_address >= g_nt_kernel_guest_base &&
        guest_address - g_nt_kernel_guest_base < g_nt_kernel_guest_size &&
        size <= sizeof(uint64_t)) {
        uint64_t value = 0;
        memcpy(&value, host_ptr, size);
        record_nt_environment_access(guest_address, (unsigned)size,
                                     is_read, is_store, value);
    }
}

static int register_mock_nt_kernel(void) {
    const char* enabled = getenv("LWK_MOCK_NTOSKRNL");
    if (!enabled || !*enabled) return 0;
    const size_t image_size = (size_t)g_nt_kernel_guest_size;
    /* The modeled GS lock field lives at the observed ntoskrnl RVA; the
     * synthetic module must logically cover it even though only image_size
     * bytes are backed, otherwise the module-provenance probe fails. */
    size_t module_size = image_size;
    {
        uint64_t gs_field_end = g_nt_gs_lock_field_rva + 0x1000;
        if (module_size < gs_field_end) module_size = (size_t)gs_field_end;
    }
    g_nt_mock_backing = mmap(NULL, image_size, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g_nt_mock_backing == MAP_FAILED) {
        g_nt_mock_backing = NULL;
        fprintf(stderr, "[NT_KERNEL_MOCK] backing map failed (%s)\n",
                strerror(errno));
        return -1;
    }
    memset(g_nt_mock_backing, 0, image_size);
    DOS_HEADER* dos = (DOS_HEADER*)g_nt_mock_backing;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = LWK_SYNTHETIC_NT_E_LFANEW;
    g_nt_e_lfanew_offset = dos->e_lfanew;
    NT_HEADERS64* nt = (NT_HEADERS64*)((uint8_t*)g_nt_mock_backing +
                                       LWK_SYNTHETIC_NT_E_LFANEW);
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.Machine = 0x8664;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(OPTIONAL_HEADER64);
    nt->OptionalHeader.Magic = 0x20B;
    nt->OptionalHeader.ImageBase = g_nt_kernel_guest_base;
    nt->OptionalHeader.SectionAlignment = 0x1000;
    nt->OptionalHeader.FileAlignment = 0x200;
    nt->OptionalHeader.NumberOfRvaAndSizes = 16;
    nt->OptionalHeader.DataDirectory[0].VirtualAddress = 0x134000;
    nt->OptionalHeader.SizeOfImage = (uint32_t)module_size;
    nt->OptionalHeader.SizeOfHeaders = 0x400;
    nt->OptionalHeader.Subsystem = 1;
    /* The first consumers of the observed export directory read these two
     * RVAs before walking the function/name tables. NumberOfNames is read
     * later at ExportDirectory+0x18 and is copied from the Windows trace. */
    uint8_t* export_directory = (uint8_t*)g_nt_mock_backing + 0x134000;
    *(uint32_t*)(export_directory + 0x18) = 0xBFE;
    *(uint32_t*)(export_directory + 0x1C) = 0x134028;
    *(uint32_t*)(export_directory + 0x20) = 0x13707C;
    uint64_t generation = 0;
    /* The import namespace occupies the first 0x80000 bytes after the
     * synthetic base; leave those individual code-map entries authoritative. */
    int header_rc = lwk_address_space_register(
        g_nt_kernel_guest_base, g_nt_mock_backing, 0x100,
        LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
        LWK_REGION_IMAGE_DATA, 0, &generation);
    /* Keep the NT headers normally addressable. Import stubs occupy isolated
     * one-byte slots at +0x100, +0x200, ...; this gap contains e_lfanew. */
    int nt_headers_rc = lwk_address_space_register(
        g_nt_kernel_guest_base + 0x101,
        (uint8_t*)g_nt_mock_backing + 0x101, 0xFF,
        LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
        LWK_REGION_IMAGE_DATA, 0, &generation);
    int body_rc = lwk_address_space_register(
        g_nt_kernel_guest_base + 0x80000,
        (uint8_t*)g_nt_mock_backing + 0x80000, image_size - 0x80000,
        LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
        LWK_REGION_IMAGE_DATA, 0, &generation);
    if (header_rc != 0 || nt_headers_rc != 0 || body_rc != 0) {
        munmap(g_nt_mock_backing, image_size);
        g_nt_mock_backing = NULL;
        fprintf(stderr, "[NT_KERNEL_MOCK] guest registration failed"
                        " header=%d nt_headers=%d body=%d\n",
                header_rc, nt_headers_rc, body_rc);
        return -1;
    }
    g_nt_kernel_guest_size = image_size;
    (void)lwk_guest_module_register("ntoskrnl.exe", g_nt_kernel_guest_base,
                                    module_size);
    fprintf(stderr, "[NT_KERNEL_MOCK] guest=0x%016" PRIX64
                    " host=%p SizeOfImage=0x%zX SizeOfHeaders=0x400\n",
            g_nt_kernel_guest_base, g_nt_mock_backing, module_size);
    return 1;
}

/* The observed run has no .riot0 stores. Keep the missing loader/environment
 * input explicit and opt-in rather than silently manufacturing it. */
static void apply_continuation_base_model(void) {
    const char* value = getenv("LWK_MUT_CONT_BASE");
    if (!value || !*value) return;

    uint64_t base = strtoull(value, NULL, 0);
    uintptr_t address = TARGET_VA(continuation_base_rva);
    memcpy((void*)address, &base, sizeof(base));
    fprintf(stderr, "[CONT_BASE_MODEL] context=0x%016" PRIXPTR
                    " base=0x%016" PRIX64 " source=LWK_MUT_CONT_BASE\n",
            TARGET_VA(continuation_context_rva), base);
}

typedef struct _KUSER_STEP_POINT {
    uintptr_t offset;
    const char* name;
    unsigned hits;
    uint64_t last_ea;
    uint64_t last_rax;
    uint64_t last_r10;
    uint64_t last_r14;
} KUSER_STEP_POINT;

static KUSER_STEP_POINT g_kuser_step_points[] = {
    {0x2F7D0A4, "mov r8,[rax+rcx]", 0, 0, 0, 0, 0},
    {0x2F7D7F7, "mov r9d,[r8]",     0, 0, 0, 0, 0},
};

static const uintptr_t g_predicate_slot_offsets[7] = {
    0x30, 0x18, 0x10, 0x1C8, 0xA0, 0x170, 0xC8
};

static void capture_raw_predicate_slots(const GPR_SNAPSHOT* regs,
                                        uint8_t slots[7]) {
    uintptr_t rsp = (uintptr_t)regs->gpr[4];
    for (unsigned i = 0; i < 7; ++i)
        slots[i] = *(volatile uint8_t*)(rsp + g_predicate_slot_offsets[i]);
}

static void capture_kuser_step(const GPR_SNAPSHOT* regs) {
    uintptr_t offset = regs->rip - g_image_base;
    for (unsigned i = 0; i < sizeof(g_kuser_step_points) / sizeof(g_kuser_step_points[0]); ++i) {
        KUSER_STEP_POINT* point = &g_kuser_step_points[i];
        if (offset != point->offset) continue;

        uint64_t ea = 0;
        if (i == 0) ea = regs->gpr[0] + regs->gpr[1];
        else ea = regs->gpr[8];
        point->hits++;
        point->last_ea = ea;
        point->last_rax = regs->gpr[0];
        point->last_r10 = regs->gpr[10];
        point->last_r14 = regs->gpr[14];
        fprintf(stderr,
                "[KUSER_STEP] rip=image+0x%lX ins=%s hit=%u guest_ea=0x%016" PRIX64
                " RAX=0x%016" PRIX64 " R10=0x%016" PRIX64
                " R14=0x%016" PRIX64 "\n",
                (unsigned long)point->offset, point->name, point->hits,
                point->last_ea, point->last_rax, point->last_r10, point->last_r14);
    }
}

static void apply_kuser_mutations(void) {
    uint8_t* page = (uint8_t*)runtime_kuser_shared_data_address();
    if (!page) return;
    const char* value = getenv("LWK_MUT_KUSER_320");
    if (value && *value) {
        uint64_t v = strtoull(value, NULL, 0);
        memcpy(page + 0x320, &v, sizeof(v));
        fprintf(stderr, "[KUSER_MUTATION] offset=0x320 value=0x%016" PRIX64 "\n", v);
    }
    value = getenv("LWK_MUT_KUSER_004");
    if (value && *value) {
        uint32_t v = (uint32_t)strtoul(value, NULL, 0);
        memcpy(page + 0x004, &v, sizeof(v));
        fprintf(stderr, "[KUSER_MUTATION] offset=0x004 value=0x%08" PRIX32 "\n", v);
    }
}

static void apply_gs_mutation(void) {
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

static void log_gs_backing_snapshot(const char* phase) {
    if (!g_gs_kpcr) return;
    fprintf(stderr,
            "[GS_BACKING_%s] base=0x%016" PRIXPTR
            " +18=0x%016" PRIX64 " +20=0x%016" PRIX64
            " +28=0x%016" PRIX64 " +30=0x%016" PRIX64 "\n",
            phase, g_gs_kpcr,
            gs_backing_qword(0x18), gs_backing_qword(0x20),
            gs_backing_qword(0x28), gs_backing_qword(0x30));
}

static void register_gs_guest_alias(void) {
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

static void materialize_gs_lock_queue(void) {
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

static void materialize_gs_nonpaged_lock_object(void) {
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

static void register_gs_objectb_alias(void) {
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

static void audit_guest_host_leaks(void) {
    unsigned leaks = 0;
    struct modeled_region {
        const char* name;
        const uint8_t* base;
        size_t size;
    } modeled[] = {
        {"GS_KPCR", (const uint8_t*)g_gs_kpcr, 0x1000},
        {"GS_OBJECT_A", (const uint8_t*)g_gs_object28_page, 0x1000},
        {"GS_OBJECT_B", (const uint8_t*)g_gs_objectb_page, 0x1000},
    };
    for (size_t i = 0; i < sizeof(modeled) / sizeof(modeled[0]); ++i) {
        if (!modeled[i].base) continue;
        for (size_t offset = 0; offset + sizeof(uint64_t) <= modeled[i].size;
             offset += sizeof(uint64_t)) {
            uint64_t value = 0;
            memcpy(&value, modeled[i].base + offset, sizeof(value));
            int is_host = 0;
            const char* backing_name = NULL;
            const struct {
                const void* base;
                size_t size;
                const char* name;
            } backings[] = {
                {g_gs_page, g_gs_map_size, "GS_HOST_BACKING"},
                {g_gs_prcb, 0x1000, "GS_PRCB_HOST_BACKING"},
                {g_gs_object28_page, 0x1000, "OBJECT_A_HOST_BACKING"},
                {g_gs_objectb_page, 0x1000, "OBJECT_B_HOST_BACKING"},
            };
            for (size_t j = 0; j < sizeof(backings) / sizeof(backings[0]); ++j) {
                uintptr_t begin = (uintptr_t)backings[j].base;
                uintptr_t end = begin + backings[j].size;
                if (begin && value >= begin && value < end) {
                    is_host = 1;
                    backing_name = backings[j].name;
                    break;
                }
            }
            if (is_host) {
                ++leaks;
                fprintf(stderr, "[HOST_LEAK] region=%s offset=0x%zX"
                                " value=0x%016" PRIX64 " backing=%s\n",
                        modeled[i].name, offset, value, backing_name);
            }
        }
    }
    fprintf(stderr, "[HOST_LEAK_AUDIT] modeled_regions=%zu leaks=%u\n",
            sizeof(modeled) / sizeof(modeled[0]), leaks);
}

static void exercise_target_guest_code_map(void) {
    if (!lwk_import_guest_lazy_enabled() || g_identity_report.PointerIdentityCount == 0)
        return;

    uintptr_t guest_target = g_identity_report.PointerIdentities[0].VisibleValue;
    void* host_target = lwk_import_host_target(guest_target);
    void* invalid_target = lwk_import_host_target(
        (uintptr_t)(g_nt_kernel_guest_base + UINT64_C(0x0007FF00)));
    fprintf(stderr,
            "[TARGET_GUEST_CODE] guest_va=0x%016" PRIXPTR
            " host_target=%p invalid_target=%p\n",
            guest_target, host_target, invalid_target);
    for (int i = 0; i < g_identity_report.PointerIdentityCount; ++i) {
        const IMPORT_POINTER_IDENTITY* item = &g_identity_report.PointerIdentities[i];
        if (strcmp(item->SymbolName, "RtlPcToFileHeader") != 0) continue;
        void* target = lwk_import_host_target(item->VisibleValue);
        fprintf(stderr,
                "[TARGET_GUEST_CODE_B00] guest_va=0x%016" PRIXPTR
                " binding_host=%p identity_host=0x%016" PRIXPTR
                " kind=%d\n", item->VisibleValue, target, item->HostTarget,
                (int)lwk_import_code_kind(item->VisibleValue));
        break;
    }
}

static void print_import_seed_snapshot(const PE_IMAGE* image) {
    if (!image) return;
    const char* tsv_path = getenv("LWK_IMPORT_SEEDS_TSV");
    FILE* tsv = tsv_path && tsv_path[0] ? fopen(tsv_path, "w") : NULL;
    fprintf(stderr, "=== IMPORT SEEDS AT DRIVERENTRY ===\n");
    fprintf(stderr, "id\tkind\tmodule\tsymbol\tslot_guest\tslot_rva\t"
                    "target_guest\thost_target\n");
    if (tsv) fprintf(tsv, "id\tkind\tmodule\tsymbol\tslot_guest\tslot_rva\t"
                         "target_guest\thost_target\n");
    for (int i = 0; i < g_identity_report.PointerIdentityCount; ++i) {
        const IMPORT_POINTER_IDENTITY* item = &g_identity_report.PointerIdentities[i];
        uint64_t slot_guest = image->guest_base + item->IatRva;
        const char* id = "STATIC_IAT";
        fprintf(stderr, "IMP-%03d\t%s\t%s\t%s\t0x%016" PRIX64
                        "\t0x%08lX\t0x%016" PRIXPTR "\t0x%016" PRIXPTR "\n",
                i + 1, id, item->DllName, item->SymbolName, slot_guest,
                (unsigned long)item->IatRva, item->VisibleValue,
                item->HostTarget);
        if (tsv) fprintf(tsv, "IMP-%03d\t%s\t%s\t%s\t0x%016" PRIX64
                         "\t0x%08lX\t0x%016" PRIXPTR "\t0x%016" PRIXPTR "\n",
                         i + 1, id, item->DllName, item->SymbolName, slot_guest,
                         (unsigned long)item->IatRva, item->VisibleValue,
                         item->HostTarget);
    }
    if (tsv) fclose(tsv);
}

static void exercise_target_guest_code_cpu(void) {
    if (!lwk_import_guest_lazy_enabled()) return;

    for (int i = 0; i < g_identity_report.PointerIdentityCount; ++i) {
        const IMPORT_POINTER_IDENTITY* item = &g_identity_report.PointerIdentities[i];
        if (strcmp(item->SymbolName, "strcmp") != 0) continue;

        typedef int (*guest_strcmp_fn)(const char*, const char*);
        guest_strcmp_fn guest_strcmp = (guest_strcmp_fn)item->VisibleValue;
        fprintf(stderr, "[TARGET_GUEST_CODE_CPU_BEGIN] guest_va=0x%016" PRIXPTR
                        " mapped_host=%p\n", item->VisibleValue,
                lwk_import_host_target(item->VisibleValue));
        int result = guest_strcmp("lwk-guest-code", "lwk-guest-code");
        fprintf(stderr,
                "[TARGET_GUEST_CODE_CPU] guest_va=0x%016" PRIXPTR
                " result=%d\n", item->VisibleValue, result);
        return;
    }

    fprintf(stderr, "[TARGET_GUEST_CODE_CPU] strcmp import not found\n");
}

static void exercise_target_guest_image_cpu(const PE_IMAGE* image) {
    if (!lwk_import_guest_lazy_enabled() || !image) return;

    /* This RIP is a known RET in the v1.18 DriverEntry image map.  The image
     * differs between driver builds, so verify the mapped first byte before
     * calling the probe target as a function; otherwise another target build
     * (e.g. v1.19 has 0x89 at this RVA) faults in the harness before
     * DriverEntry runs. */
    uintptr_t guest_ret = image->guest_base + UINT64_C(0x2CBE181);
    typedef void (*guest_ret_fn)(void);
    void* mapped_ret = lwk_address_space_translate_exec(guest_ret, 1);
    if (mapped_ret) lwk_address_space_record_code_dispatch(1);
    fprintf(stderr, "[TARGET_GUEST_IMAGE_MAP] guest_va=0x%016" PRIXPTR
                    " host_target=%p\n", guest_ret, mapped_ret);
    if (!mapped_ret) {
        fprintf(stderr,
                "[TARGET_GUEST_IMAGE_CPU_SKIP] guest_va=0x%016" PRIXPTR
                " reason=unmapped\n", guest_ret);
        return;
    }
    const uint8_t first_byte = *(const uint8_t*)mapped_ret;
    if (first_byte != 0xC3) {
        fprintf(stderr,
                "[TARGET_GUEST_IMAGE_CPU_SKIP] guest_va=0x%016" PRIXPTR
                " host_target=%p first_byte=0x%02X expected_ret=0xC3\n",
                guest_ret, mapped_ret, (unsigned)first_byte);
        return;
    }
    fprintf(stderr, "[TARGET_GUEST_IMAGE_CPU_BEGIN] guest_va=0x%016" PRIXPTR "\n",
            guest_ret);
    ((guest_ret_fn)guest_ret)();
    fprintf(stderr, "[TARGET_GUEST_IMAGE_CPU] guest_va=0x%016" PRIXPTR
                    " returned=1\n", guest_ret);
}

static void exercise_divergent_rip_relative_identity(void) {
#ifndef _WIN32
    if (!lwk_import_guest_lazy_enabled()) return;

    const uint64_t guest_base = UINT64_C(0x150000000);
    uint8_t* host = mmap(NULL, 0x1000, PROT_READ | PROT_WRITE | PROT_EXEC,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (host == MAP_FAILED) return;

    /* lea rax,[rip+1]; ret: native execution returns host+8. */
    const uint8_t code[] = {0x48, 0x8D, 0x05, 0x01, 0x00, 0x00, 0x00, 0xC3};
    memcpy(host, code, sizeof(code));
    if (lwk_address_space_register(guest_base, host, sizeof(code),
                                   LWK_REGION_PERM_READ | LWK_REGION_PERM_EXEC,
                                   LWK_REGION_IMAGE_CODE, 0, NULL) != 0) {
        munmap(host, 0x1000);
        return;
    }

    typedef uintptr_t (*rip_fn)(void);
    uintptr_t result = ((rip_fn)(uintptr_t)guest_base)();
    fprintf(stderr, "[TARGET_RIP_RELATIVE] guest_base=0x%016" PRIX64
                    " host_base=%p expected_guest=0x%016" PRIX64
                    " result_host=0x%016" PRIXPTR " leaked=%d\n",
            guest_base, (void*)host, guest_base + 8, result,
            result != guest_base + 8);
    lwk_address_space_unregister(guest_base);
    munmap(host, 0x1000);
#endif
}

static void exercise_shared_image_alias_identity(void) {
#ifndef _WIN32
    if (!lwk_import_guest_lazy_enabled()) return;

    const uint64_t guest_base = UINT64_C(0x160000000);
    const size_t page_size = 0x1000;
    int fd = (int)syscall(SYS_memfd_create, "lwk-image-alias", 1u);
    if (fd < 0 || ftruncate(fd, (off_t)page_size) != 0) {
        if (fd >= 0) close(fd);
        return;
    }
    uint8_t* host = mmap(NULL, page_size, PROT_READ | PROT_WRITE | PROT_EXEC,
                         MAP_SHARED, fd, 0);
    uint8_t* guest = mmap((void*)(uintptr_t)guest_base, page_size,
                          PROT_READ | PROT_WRITE | PROT_EXEC,
                          MAP_SHARED | MAP_FIXED_NOREPLACE, fd, 0);
    if (host == MAP_FAILED || guest == MAP_FAILED) {
        if (host != MAP_FAILED) munmap(host, page_size);
        if (guest != MAP_FAILED) munmap(guest, page_size);
        close(fd);
        return;
    }

    /* LEA/RIP, CALL/POP, and CALL -> [RSP] -> RET in one shared image. */
    const uint8_t lea_code[] = {0x48, 0x8D, 0x05, 0x01, 0x00, 0x00, 0x00, 0xC3};
    const uint8_t pop_code[] = {0xE8, 0x00, 0x00, 0x00, 0x00, 0x58, 0xC3};
    const uint8_t stack_code[] = {
        0xE8, 0x06, 0x00, 0x00, 0x00, 0xC3,
        0x90, 0x90, 0x90, 0x90, 0x90,
        0x48, 0x8B, 0x04, 0x24, 0xC3
    };
    memcpy(host + 0x00, lea_code, sizeof(lea_code));
    memcpy(host + 0x20, pop_code, sizeof(pop_code));
    memcpy(host + 0x40, stack_code, sizeof(stack_code));
    if (lwk_address_space_register(guest_base, host, page_size,
                                   LWK_REGION_PERM_READ | LWK_REGION_PERM_EXEC,
                                   LWK_REGION_IMAGE_CODE, 0, NULL) == 0) {
        typedef uintptr_t (*alias_fn)(void);
        uintptr_t lea = ((alias_fn)(uintptr_t)(guest_base + 0x00))();
        uintptr_t pop = ((alias_fn)(uintptr_t)(guest_base + 0x20))();
        uintptr_t stack = ((alias_fn)(uintptr_t)(guest_base + 0x40))();
        fprintf(stderr, "[TARGET_IMAGE_ALIAS] guest=0x%016" PRIX64
                        " host=%p lea=0x%016" PRIXPTR
                        " pop=0x%016" PRIXPTR
                        " stack=0x%016" PRIXPTR
                        " pass=%d\n", guest_base, (void*)host, lea, pop,
                stack, lea == guest_base + 8 && pop == guest_base + 0x25 &&
                stack == guest_base + 0x45);
        lwk_address_space_unregister(guest_base);
    }
    munmap(guest, page_size);
    munmap(host, page_size);
    close(fd);
#endif
}

static int setup_guest_entry_arguments(DRIVER_OBJECT* host_driver,
                                       UNICODE_STRING* host_registry,
                                       const WCHAR* host_buffer,
                                       DRIVER_OBJECT** entry_driver,
                                       UNICODE_STRING** entry_registry) {
#ifndef _WIN32
    if (!lwk_address_mode_is_hybrid() && !lwk_address_mode_is_strict()) return 0;

    const size_t page = 0x1000;
    const size_t map_size = page * 3;
    memset(&g_entry_argument_object, 0, sizeof(g_entry_argument_object));
    if (lwk_guest_kernel_alloc(map_size, page, "DriverEntry.Arguments",
                               &g_entry_argument_object) != 0) {
        return -1;
    }
    uint64_t guest_base = g_entry_argument_object.guest_va;
    void* host = g_entry_argument_object.host_ptr;

    DRIVER_OBJECT* guest_driver = (DRIVER_OBJECT*)host;
    UNICODE_STRING* guest_registry = (UNICODE_STRING*)((uint8_t*)host + page);
    uint16_t* guest_buffer = (uint16_t*)((uint8_t*)host + page * 2);
    memcpy(guest_driver, host_driver, sizeof(*host_driver));
    memcpy(guest_buffer, host_buffer, page);
    *guest_registry = *host_registry;
    guest_registry->Buffer = (WCHAR*)(uintptr_t)(guest_base + page * 2);

    /* DriverStart is a guest-visible IMAGE identity, not the host alias. */
    guest_driver->DriverStart = (void*)(uintptr_t)g_image_base;

    g_entry_argument_host_map = host;
    g_driver_object_host = (uintptr_t)host;
    g_registry_path_host = (uintptr_t)host + page;
    g_registry_buffer_host = (uintptr_t)host + page * 2;
    g_driver_object_guest = guest_base;
    g_registry_path_guest = guest_base + page;
    g_registry_buffer_guest = guest_base + page * 2;
    *entry_driver = (DRIVER_OBJECT*)(uintptr_t)guest_base;
    *entry_registry = (UNICODE_STRING*)(uintptr_t)(guest_base + page);
    return 1;
#else
    (void)host_driver; (void)host_registry; (void)host_buffer;
    (void)entry_driver; (void)entry_registry;
    return 0;
#endif
}

static void teardown_guest_entry_arguments(DRIVER_OBJECT* host_driver) {
#ifndef _WIN32
    if (!g_entry_argument_host_map) return;
    memcpy(host_driver, g_entry_argument_host_map, sizeof(*host_driver));
    lwk_driver_entry_free_object(&g_entry_argument_object);
    g_entry_argument_host_map = NULL;
#else
    (void)host_driver;
#endif
}

/* LWK_ENV_SNAPSHOT: diagnostic JSON of the object graph handed to DriverEntry.
 * It is written before the first driver instruction and never mutates guest
 * state.  The auditor (lwk-tools/env_contract_audit.py) consumes this file. */
static int env_bytes_zeroed(const void* p, size_t n) {
    if (!p) return 1;
    const uint8_t* b = (const uint8_t*)p;
    for (size_t i = 0; i < n; ++i) if (b[i]) return 0;
    return 1;
}

static void env_json_wtext(FILE* f, const WCHAR* s, size_t chars) {
    fputc('"', f);
    for (size_t i = 0; i < chars && s; ++i) {
        uint32_t c = s[i];
        if (c == '\\' || c == '"') { fputc('\\', f); fputc((int)c, f); }
        else if (c >= 0x20 && c < 0x7F) fputc((int)c, f);
        else fprintf(f, "\\u%04x", c);
    }
    fputc('"', f);
}

static void env_json_text_from_guest(FILE* f, const UNICODE_STRING* us) {
    if (!us || !us->Buffer || !us->Length) { fputs("\"\"", f); return; }
    const WCHAR* host = (const WCHAR*)lwk_address_space_translate_read(
        (uint64_t)(uintptr_t)us->Buffer, us->Length);
    env_json_wtext(f, host, us->Length / sizeof(WCHAR));
}

/* The GS/KPCR alias is published through the guest_ptr registry (legacy
 * GUEST_REGION_MEMREGION), while most objects live in the address space.
 * runtime_guest_to_host is the common lookup. */
static uint64_t env_guest_u64(uint64_t guest, uint64_t fallback) {
    guest_ptr_result_t r = runtime_guest_to_host(guest, sizeof(uint64_t),
                                                 GUEST_ACCESS_READ);
    return r.host_ptr ? *(const uint64_t*)r.host_ptr : fallback;
}

static uint32_t env_guest_u32(uint64_t guest, uint32_t fallback) {
    guest_ptr_result_t r = runtime_guest_to_host(guest, sizeof(uint32_t),
                                                 GUEST_ACCESS_READ);
    return r.host_ptr ? *(const uint32_t*)r.host_ptr : fallback;
}

static uint16_t env_guest_u16(uint64_t guest, uint16_t fallback) {
    guest_ptr_result_t r = runtime_guest_to_host(guest, sizeof(uint16_t),
                                                 GUEST_ACCESS_READ);
    return r.host_ptr ? *(const uint16_t*)r.host_ptr : fallback;
}

static void env_json_guest_ustring(FILE* f, uint64_t descriptor) {
    const uint8_t* host =
        (const uint8_t*)lwk_address_space_translate_read(descriptor, 16);
    if (!host) { fputc('"', f); fputc('"', f); return; }
    uint16_t length = *(const uint16_t*)host;
    uint64_t buffer = *(const uint64_t*)(host + 8);
    if (!buffer || !length) { fputs("\"\"", f); return; }
    const WCHAR* text =
        (const WCHAR*)lwk_address_space_translate_read(buffer, length);
    env_json_wtext(f, text, length / sizeof(WCHAR));
}

static void env_snapshot_write(const char* path, const DRIVER_OBJECT* d,
                               const LWK_DRIVER_ENTRY_OBJECTS* o,
                               const LWK_LOADED_MODULE_LIST* modules,
                               const LWK_KERNEL_EXECUTION_CONTEXT* context,
                               uint64_t driver_guest, uint64_t image_base,
                               uint64_t image_size) {
    FILE* f = fopen(path, "w");
    if (!f) { fprintf(stderr, "warning: LWK_ENV_SNAPSHOT open failed\n"); return; }
    const uint8_t* kldr = (const uint8_t*)o->driver_section.host_ptr;
    const uint8_t* ext = (const uint8_t*)o->driver_extension.host_ptr;
    uint64_t section_guest = o->driver_section.guest_va;
    uint64_t extension_guest = o->driver_extension.guest_va;
    fprintf(f, "{\n\"side\":\"lwk\",\n");
    fprintf(f, "\"image\":{\"base\":\"0x%016" PRIX64 "\",\"size\":\"0x%016" PRIX64 "\"},\n",
            image_base, image_size);
    fprintf(f, "\"regions\":[\n");
    fprintf(f, " {\"name\":\"DRIVER_OBJECT\",\"kind\":\"object\",\"base\":\"0x%016" PRIX64 "\",\"size\":336,\"zeroed\":false},\n", driver_guest);
    fprintf(f, " {\"name\":\"DriverSection\",\"kind\":\"object\",\"base\":\"0x%016" PRIX64 "\",\"size\":256,\"zeroed\":%s},\n",
            section_guest, env_bytes_zeroed(kldr, 0x100) ? "true" : "false");
    fprintf(f, " {\"name\":\"DRIVER_EXTENSION\",\"kind\":\"object\",\"base\":\"0x%016" PRIX64 "\",\"size\":40,\"zeroed\":%s},\n",
            extension_guest, env_bytes_zeroed(ext, 0x28) ? "true" : "false");
    fprintf(f, " {\"name\":\"IMAGE\",\"kind\":\"image\",\"base\":\"0x%016" PRIX64 "\",\"size\":\"0x%016" PRIX64 "\"}", image_base, image_size);
    if (modules && modules->head.guest_va)
        fprintf(f, ",\n {\"name\":\"PS_LOADED_MODULE_LIST\",\"kind\":\"object\",\"base\":\"0x%016" PRIX64 "\",\"size\":16,\"zeroed\":false}", modules->head.guest_va);
    if (context && context->materialized) {
        fprintf(f, ",\n {\"name\":\"KPCR\",\"kind\":\"object\",\"base\":\"0x%016" PRIX64 "\",\"size\":4096,\"zeroed\":false}", context->kpcr_guest_va);
        fprintf(f, ",\n {\"name\":\"KPRCB\",\"kind\":\"object\",\"base\":\"0x%016" PRIX64 "\",\"size\":1792,\"zeroed\":false}", context->kprcb_guest_va);
        fprintf(f, ",\n {\"name\":\"KTHREAD\",\"kind\":\"object\",\"base\":\"0x%016" PRIX64 "\",\"size\":1072,\"zeroed\":false}", context->kthread_guest_va);
        fprintf(f, ",\n {\"name\":\"ETHREAD\",\"kind\":\"object\",\"base\":\"0x%016" PRIX64 "\",\"size\":2200,\"zeroed\":false}", context->ethread_guest_va);
        fprintf(f, ",\n {\"name\":\"EPROCESS\",\"kind\":\"object\",\"base\":\"0x%016" PRIX64 "\",\"size\":2048,\"zeroed\":false}", context->eprocess_guest_va);
    }
    fprintf(f, "\n],\n\"objects\":{\n");
    fprintf(f, " \"DRIVER_OBJECT\":{\"base\":\"0x%016" PRIX64 "\",\"fields\":{\n", driver_guest);
    fprintf(f, "  \"Type\":%d,\"Size\":%u,\"Flags\":%u,\n", d->Type, d->Size, d->Flags);
    fprintf(f, "  \"DeviceObject\":\"0x%016" PRIXPTR "\",\"DriverStart\":\"0x%016" PRIXPTR "\",\"DriverSize\":%u,\n",
            (uintptr_t)d->DeviceObject, (uintptr_t)d->DriverStart, d->DriverSize);
    fprintf(f, "  \"DriverSection\":\"0x%016" PRIXPTR "\",\"DriverExtension\":\"0x%016" PRIXPTR "\",\n",
            (uintptr_t)d->DriverSection, (uintptr_t)d->DriverExtension);
    fprintf(f, "  \"DriverName\":"); env_json_text_from_guest(f, &d->DriverName); fputs(",\n", f);
    fprintf(f, "  \"HardwareDatabase\":\"0x%016" PRIXPTR "\",\"DriverInit\":\"0x%016" PRIXPTR "\",\n",
            (uintptr_t)d->HardwareDatabase, (uintptr_t)d->DriverInit);
    fprintf(f, "  \"DriverStartIo\":\"0x%016" PRIXPTR "\",\"DriverUnload\":\"0x%016" PRIXPTR "\",\n",
            (uintptr_t)d->DriverStartIo, (uintptr_t)d->DriverUnload);
    fprintf(f, "  \"MajorFunction\":[");
    for (int i = 0; i < IRP_MJ_FUNCTION_COUNT; ++i)
        fprintf(f, "%s\"0x%016" PRIXPTR "\"", i ? "," : "", (uintptr_t)d->MajorFunction[i]);
    fprintf(f, "]\n }},\n");
    fprintf(f, " \"DRIVER_EXTENSION\":{\"base\":\"0x%016" PRIX64 "\",\"fields\":{\n", extension_guest);
    fprintf(f, "  \"DriverObject\":\"0x%016" PRIX64 "\",\"AddDevice\":\"0x%016" PRIX64 "\",\"Count\":%u,\n",
            ext ? *(const uint64_t*)(ext + 0x00) : 0,
            ext ? *(const uint64_t*)(ext + 0x08) : 0,
            ext ? *(const uint32_t*)(ext + 0x10) : 0);
    fprintf(f, "  \"ServiceKeyName\":\"\"\n }},\n");
    fprintf(f, " \"KLDR_DATA_TABLE_ENTRY\":{\"base\":\"0x%016" PRIX64 "\",\"fields\":{\n", section_guest);
    fprintf(f, "  \"ExceptionTable\":\"0x%016" PRIX64 "\",\"ExceptionTableSize\":%u,\"GpValue\":\"0x%016" PRIX64 "\",\"NonPagedDebugInfo\":\"0x%016" PRIX64 "\",\n",
            kldr ? *(const uint64_t*)(kldr + 0x10) : 0,
            kldr ? *(const uint32_t*)(kldr + 0x18) : 0,
            kldr ? *(const uint64_t*)(kldr + 0x20) : 0,
            kldr ? *(const uint64_t*)(kldr + 0x28) : 0);
    fprintf(f, "  \"DllBase\":\"0x%016" PRIX64 "\",\"EntryPoint\":\"0x%016" PRIX64 "\",\"SizeOfImage\":%u,\n",
            kldr ? *(const uint64_t*)(kldr + 0x30) : 0,
            kldr ? *(const uint64_t*)(kldr + 0x38) : 0,
            kldr ? *(const uint32_t*)(kldr + 0x40) : 0);
    fprintf(f, "  \"FullDllName\":{\"Length\":%u,\"MaximumLength\":%u,\"text\":",
            kldr ? *(const uint16_t*)(kldr + 0x48) : 0,
            kldr ? *(const uint16_t*)(kldr + 0x4A) : 0);
    env_json_wtext(f, o->section_full_name.host_ptr,
                   kldr ? (*(const uint16_t*)(kldr + 0x48) / sizeof(WCHAR)) : 0);
    fprintf(f, "},\n  \"BaseDllName\":{\"Length\":%u,\"MaximumLength\":%u,\"text\":",
            kldr ? *(const uint16_t*)(kldr + 0x58) : 0,
            kldr ? *(const uint16_t*)(kldr + 0x5A) : 0);
    env_json_wtext(f, o->section_base_name.host_ptr,
                   kldr ? (*(const uint16_t*)(kldr + 0x58) / sizeof(WCHAR)) : 0);
    fprintf(f, "},\n  \"Flags\":%u,\"LoadCount\":%u\n }}", 
            kldr ? *(const uint32_t*)(kldr + 0x68) : 0,
            kldr ? *(const uint16_t*)(kldr + 0x6C) : 0);

    /* KUSER_SHARED_DATA: the harness shadow at the canonical address. */
    {
        uint64_t base = KUSER_SHARED_DATA_ADDRESS;
        fprintf(f, ",\n \"KUSER_SHARED_DATA\":{\"base\":\"0x%016" PRIX64 "\",\"fields\":{\n", base);
        fprintf(f, "  \"NtSystemRoot\":");
        {
            const WCHAR* root = (const WCHAR*)lwk_address_space_translate_read(
                base + 0x30, 520);
            size_t root_chars = 0;
            while (root && root_chars < 260 && root[root_chars])
                ++root_chars;
            env_json_wtext(f, root, root_chars);
        }
        fprintf(f, ",\n  \"NtBuildNumber\":%u,\"NtMajorVersion\":%u,\"NtMinorVersion\":%u,\n",
                env_guest_u32(base + 0x260, 0), env_guest_u32(base + 0x26C, 0),
                env_guest_u32(base + 0x270, 0));
        fprintf(f, "  \"KdDebuggerEnabled\":%u,\"ActiveProcessorCount\":%u,\"ActiveGroupCount\":%u,\n",
                env_guest_u16(base + 0x2D4, 0) & 0xFF,
                env_guest_u32(base + 0x3C0, 0), env_guest_u16(base + 0x3C4, 0) & 0xFF);
        fprintf(f, "  \"Cookie\":%u,\"QpcFrequency\":%lld,\n",
                env_guest_u32(base + 0x330, 0),
                (long long)env_guest_u64(base + 0x300, 0));
        fprintf(f, "  \"ProcessorFeatures\":\"");
        {
            const uint8_t* pf = (const uint8_t*)lwk_address_space_translate_read(
                base + 0x274, 64);
            for (unsigned i = 0; pf && i < 64; ++i) fprintf(f, "%02x", pf[i]);
        }
        fprintf(f, "\",\n  \"TickCount\":{\"LowPart\":%u,\"High1Time\":%d,\"High2Time\":%d}\n }}",
                env_guest_u32(base + 0x320, 0),
                (int32_t)env_guest_u32(base + 0x324, 0),
                (int32_t)env_guest_u32(base + 0x328, 0));
    }

    if (context && context->materialized) {
        uint64_t kpcr = context->kpcr_guest_va;
        uint64_t kprcb = context->kprcb_guest_va;
        fprintf(f, ",\n \"KPCR\":{\"base\":\"0x%016" PRIX64 "\",\"fields\":{\n", kpcr);
        fprintf(f, "  \"Self\":\"0x%016" PRIX64 "\",\"CurrentPrcb\":\"0x%016" PRIX64 "\",\"Used_Self\":\"0x%016" PRIX64 "\",\n",
                env_guest_u64(kpcr + 0x18, 0), env_guest_u64(kpcr + 0x20, 0),
                env_guest_u64(kpcr + 0x30, 0));
        fprintf(f, "  \"Irql\":%u,\"MajorVersion\":%u,\"MinorVersion\":%u\n }}",
                env_guest_u16(kpcr + 0x50, 0) & 0xFF,
                env_guest_u16(kpcr + 0x60, 0), env_guest_u16(kpcr + 0x62, 0));
        fprintf(f, ",\n \"KPRCB\":{\"base\":\"0x%016" PRIX64 "\",\"fields\":{\n", kprcb);
        fprintf(f, "  \"CurrentThread\":\"0x%016" PRIX64 "\",\"Number\":%u\n }}",
                env_guest_u64(kprcb + 0x08, 0), env_guest_u32(kprcb + 0x24, 0));
        uint64_t kthread = context->kthread_guest_va;
        fprintf(f, ",\n \"KTHREAD\":{\"base\":\"0x%016" PRIX64 "\",\"fields\":{\n", kthread);
        fprintf(f, "  \"InitialStack\":\"0x%016" PRIX64 "\",\"StackLimit\":\"0x%016" PRIX64 "\","
                   "\"StackBase\":\"0x%016" PRIX64 "\",\"KernelStack\":\"0x%016" PRIX64 "\"\n }}",
                env_guest_u64(kthread + 0x28, 0), env_guest_u64(kthread + 0x30, 0),
                env_guest_u64(kthread + 0x38, 0), env_guest_u64(kthread + 0x58, 0));
        uint64_t ethread = context->ethread_guest_va;
        fprintf(f, ",\n \"ETHREAD\":{\"base\":\"0x%016" PRIX64 "\",\"fields\":{\n", ethread);
        fprintf(f, "  \"Cid\":{\"UniqueProcess\":\"0x%016" PRIX64 "\",\"UniqueThread\":\"0x%016" PRIX64 "\"},\n",
                env_guest_u64(ethread + 0x478, 0), env_guest_u64(ethread + 0x480, 0));
        fprintf(f, "  \"ThreadListEntry\":{\"Flink\":\"0x%016" PRIX64 "\",\"Blink\":\"0x%016" PRIX64 "\"}\n }}",
                env_guest_u64(ethread + 0x4E8, 0), env_guest_u64(ethread + 0x4F0, 0));
        uint64_t eprocess = context->eprocess_guest_va;
        fprintf(f, ",\n \"EPROCESS\":{\"base\":\"0x%016" PRIX64 "\",\"fields\":{\n", eprocess);
        fprintf(f, "  \"DirectoryTableBase\":\"0x%016" PRIX64 "\"\n }}",
                env_guest_u64(eprocess + 0x28, 0));
    }

    if (modules && modules->head.guest_va) {
        uint64_t head = modules->head.guest_va;
        size_t count = 0;
        lwk_driver_entry_validate_module_list(modules, &count);
        fprintf(f, ",\n \"PS_LOADED_MODULE_LIST\":{\"base\":\"0x%016" PRIX64 "\",\"fields\":{\n", head);
        fprintf(f, "  \"Flink\":\"0x%016" PRIX64 "\",\"Blink\":\"0x%016" PRIX64 "\",\"Count\":%zu,\n",
                env_guest_u64(head + 0x00, 0), env_guest_u64(head + 0x08, 0), count);
        fprintf(f, "  \"Modules\":[");
        uint64_t current = env_guest_u64(head + 0x00, 0);
        for (size_t i = 0; i < count && current && current != head; ++i) {
            fprintf(f, "%s{\"DllBase\":\"0x%016" PRIX64 "\",\"BaseDllName\":",
                    i ? "," : "", env_guest_u64(current + 0x30, 0));
            env_json_guest_ustring(f, current + 0x58);
            fprintf(f, ",\"FullDllName\":");
            env_json_guest_ustring(f, current + 0x48);
            fprintf(f, "}");
            current = env_guest_u64(current + 0x00, 0);
        }
        fprintf(f, "]\n }}");
    }
    fprintf(f, "\n}}\n");
    fclose(f);
    fprintf(stderr, "[ENV_SNAPSHOT] wrote %s\n", path);
}

/* ------------------------------------------------------------------------- */
/* Small x86-64 decoder                                                       */
/* ------------------------------------------------------------------------- */

typedef struct _PREFIX_INFO {
    size_t length;
    uint8_t rex;
    int operand_16;
    int gs_segment;
} PREFIX_INFO;

typedef struct _MEM_DECODE {
    int valid;
    uintptr_t ea;
    size_t end_offset;
    uint8_t modrm;
    unsigned reg_field;
    int8_t base_reg;
    int8_t index_reg;
} MEM_DECODE;

static void intervene_gap_load(const GPR_SNAPSHOT* regs);
static void intervene_state_bit62(const GPR_SNAPSHOT* regs);
static void intervene_reducer_inputs(const GPR_SNAPSHOT* regs);

static int trace_rip_is_plausible(uintptr_t rip) {
    if (rip < UINT64_C(0x100000000)) return 0;
    if (g_image_base && rip >= g_image_base && rip + BYTE_SNAPSHOT <= g_image_end)
        return 1;
    if (g_host_image_base &&
        rip >= g_host_image_base &&
        rip + BYTE_SNAPSHOT <= g_host_image_base + (g_image_end - g_image_base))
        return 1;
    /* Runtime text is high in the process address space.  Low values are
     * never valid executable addresses on the supported Linux harness. */
    return 1;
}

typedef struct _REG_WRITE_DECODE {
    int valid;
    unsigned destination;
    int source_reg;
    VALUE_SOURCE_KIND source_kind;
    uintptr_t source_ea;
    uint64_t source_value;
} REG_WRITE_DECODE;

/* Scope for the retired-instruction decode: set for the duration of the
 * per-step audit block, NULL everywhere else. */
static const uint8_t* g_step_instruction_bytes = NULL;
static uintptr_t g_step_instruction_rip = 0;

static void copy_instruction_bytes(uintptr_t rip, uint8_t out[BYTE_SNAPSHOT]) {
    /* The per-step audit helpers all decode the same retired instruction.  The
     * caller may publish that decode once for the duration of one step; the
     * scope is explicit (see the retired-instruction audit block) and no code
     * path inside it rewrites image bytes. */
    if (g_step_instruction_bytes && rip == g_step_instruction_rip) {
        memcpy(out, g_step_instruction_bytes, BYTE_SNAPSHOT);
        return;
    }
    if (!trace_rip_is_plausible(rip)) {
        fprintf(stderr, "[INVALID_TRACE_RIP] rip=0x%016" PRIXPTR
                        " prev_rip=0x%016" PRIXPTR
                        " caller=%p\n", rip, g_prev_rip,
                __builtin_return_address(0));
        memset(out, 0, BYTE_SNAPSHOT);
        return;
    }
    /* Synthetic import VAs are executable identities, not host-readable
     * addresses.  Keep the guest RIP in the trace, but decode bytes from its
     * execute-map target when instrumentation needs to inspect the opcode.
     * A binding VA that the guest executes may live in an execute identity
     * outside the execute map (e.g. an NT kernel PE binding); fall back to the
     * read map so the window is snapshotted from the backing instead of
     * faulting once per byte on a raw guest dereference. */
    void* mapped = lwk_address_space_translate_exec(rip, 1);
    if (!mapped) mapped = lwk_address_space_translate_read(rip, BYTE_SNAPSHOT);
    if (!mapped && lwk_address_space_lookup_guest(rip)) {
        memset(out, 0, BYTE_SNAPSHOT);
        return;
    }
    const volatile uint8_t* p = mapped ? (const volatile uint8_t*)mapped
                                       : (const volatile uint8_t*)rip;
    for (unsigned i = 0; i < BYTE_SNAPSHOT; ++i) out[i] = p[i];
}

static PREFIX_INFO parse_prefixes(const uint8_t* p) {
    PREFIX_INFO info = {0};

    for (;;) {
        uint8_t b = p[info.length];
        if (b == 0x66) {
            info.operand_16 = 1;
            ++info.length;
            continue;
        }
        if (b == 0xF2 || b == 0xF3 || b == 0x2E || b == 0x36 ||
            b == 0x3E || b == 0x26 || b == 0x64 || b == 0x65 || b == 0x67) {
            if (b == 0x65) info.gs_segment = 1;
            ++info.length;
            continue;
        }
        if (b >= 0x40 && b <= 0x4F) {
            info.rex = b;
            ++info.length;
            continue;
        }
        break;
    }

    return info;
}

static int32_t load_i32(const uint8_t* p) {
    int32_t value;
    memcpy(&value, p, sizeof(value));
    return value;
}

static uint32_t load_u32(const uint8_t* p) {
    uint32_t value;
    memcpy(&value, p, sizeof(value));
    return value;
}

static MEM_DECODE decode_memory_operand(uintptr_t rip,
                                        const uint8_t* bytes,
                                        PREFIX_INFO prefix,
                                        size_t opcode_length,
                                        size_t immediate_length,
                                        const GPR_SNAPSHOT* regs) {
    MEM_DECODE out = {0};
    size_t pos = prefix.length + opcode_length;
    uint8_t modrm = bytes[pos++];
    unsigned mod = (modrm >> 6) & 3u;
    unsigned rm_raw = modrm & 7u;
    unsigned reg_raw = (modrm >> 3) & 7u;

    out.modrm = modrm;
    out.reg_field = reg_raw + ((prefix.rex & 0x04u) ? 8u : 0u);
    out.base_reg = -1;
    out.index_reg = -1;

    if (mod == 3u) return out;

    uint64_t base = 0;
    uint64_t index = 0;
    int have_base = 0;
    int rip_relative = 0;
    int64_t displacement = 0;

    if (rm_raw == 4u) {
        uint8_t sib = bytes[pos++];
        unsigned scale = 1u << ((sib >> 6) & 3u);
        unsigned index_raw = (sib >> 3) & 7u;
        unsigned base_raw = sib & 7u;

        if (!(index_raw == 4u && !(prefix.rex & 0x02u))) {
            unsigned index_reg = index_raw + ((prefix.rex & 0x02u) ? 8u : 0u);
            out.index_reg = (int8_t)index_reg;
            index = regs->gpr[index_reg] * scale;
        }

        if (!(mod == 0u && base_raw == 5u)) {
            unsigned base_reg = base_raw + ((prefix.rex & 0x01u) ? 8u : 0u);
            out.base_reg = (int8_t)base_reg;
            base = regs->gpr[base_reg];
            have_base = 1;
        }
    } else if (mod == 0u && rm_raw == 5u) {
        rip_relative = 1;
    } else {
        unsigned base_reg = rm_raw + ((prefix.rex & 0x01u) ? 8u : 0u);
        out.base_reg = (int8_t)base_reg;
        base = regs->gpr[base_reg];
        have_base = 1;
    }

    if (mod == 1u) {
        displacement = (int8_t)bytes[pos++];
    } else if (mod == 2u || (mod == 0u && rm_raw == 5u) ||
               (mod == 0u && rm_raw == 4u && ((bytes[prefix.length + opcode_length + 1] & 7u) == 5u))) {
        displacement = load_i32(bytes + pos);
        pos += 4;
    }

    size_t full_length = pos + immediate_length;
    if (rip_relative) {
        base = rip + full_length;
        have_base = 1;
    }

    if (prefix.gs_segment) {
        base += g_gs_kpcr;
        have_base = 1;
    }

    out.valid = have_base || index != 0 || displacement != 0;
    out.ea = (uintptr_t)(base + index + (uint64_t)displacement);
    out.end_offset = pos;
    return out;
}

static unsigned operand_width(PREFIX_INFO prefix, unsigned default_width) {
    if (prefix.operand_16) return 2;
    if (prefix.rex & 0x08u) return 8;
    return default_width;
}

static int decode_memory_store(uintptr_t rip,
                               const GPR_SNAPSHOT* regs,
                               MEM_WRITE_EVENT* event) {
    uint8_t bytes[BYTE_SNAPSHOT];
    copy_instruction_bytes(rip, bytes);
    PREFIX_INFO prefix = parse_prefixes(bytes);
    size_t op = prefix.length;
    uint8_t opcode = bytes[op];

    unsigned width = 0;
    size_t immediate_length = 0;
    VALUE_SOURCE_KIND source_kind = VALUE_SOURCE_UNKNOWN;
    int source_reg = -1;
    uint64_t value = 0;

    if (opcode == 0x88) {
        width = 1;
        source_kind = VALUE_SOURCE_REGISTER;
    } else if (opcode == 0x89) {
        width = operand_width(prefix, 4);
        source_kind = VALUE_SOURCE_REGISTER;
    } else if (opcode == 0xC6) {
        width = 1;
        immediate_length = 1;
        source_kind = VALUE_SOURCE_IMMEDIATE;
    } else if (opcode == 0xC7) {
        width = operand_width(prefix, 4);
        immediate_length = prefix.operand_16 ? 2 : 4;
        source_kind = VALUE_SOURCE_IMMEDIATE;
    } else {
        return 0;
    }

    MEM_DECODE mem = decode_memory_operand(rip, bytes, prefix, 1, immediate_length, regs);
    if (!mem.valid || ((mem.modrm >> 6) & 3u) == 3u) return 0;

    if (opcode == 0xC6 || opcode == 0xC7) {
        if (((mem.modrm >> 3) & 7u) != 0u) return 0;
        const uint8_t* imm = bytes + mem.end_offset;
        if (immediate_length == 1) value = imm[0];
        else if (immediate_length == 2) {
            uint16_t v;
            memcpy(&v, imm, sizeof(v));
            value = v;
        } else {
            uint32_t v = load_u32(imm);
            value = (width == 8) ? (uint64_t)(int64_t)(int32_t)v : v;
        }
    } else {
        source_reg = (int)mem.reg_field;
        value = reg_value_width(regs, mem.reg_field, width, prefix.rex != 0);
    }

    memset(event, 0, sizeof(*event));
    event->rip = rip;
    event->ea = mem.ea;
    event->value = value;
    event->width = (uint8_t)width;
    event->source_reg = (int8_t)source_reg;
    event->source_kind = (uint8_t)source_kind;
    event->pre = *regs;
    memcpy(event->bytes, bytes, BYTE_SNAPSHOT);
    return 1;
}

static void audit_single_step_memory_operand(const GPR_SNAPSHOT* regs) {
    if (!regs || regs->rip < g_image_base || regs->rip >= g_image_end) return;

    uint8_t bytes[BYTE_SNAPSHOT];
    copy_instruction_bytes(regs->rip, bytes);
    PREFIX_INFO prefix = parse_prefixes(bytes);
    size_t p = prefix.length;
    uint8_t opcode = bytes[p];
    size_t opcode_length = opcode == 0x0F ? 2 : 1;
    int is_read = 0;
    int is_write = 0;

    if (opcode == 0x0F) {
        uint8_t op2 = bytes[p + 1];
        is_read = op2 == 0x10 || op2 == 0x28 || op2 == 0x2B ||
                  op2 == 0x6E || op2 == 0x7E || op2 == 0xB6 ||
                  op2 == 0xB7 || op2 == 0xBE || op2 == 0xBF;
        is_write = op2 == 0x11 || op2 == 0x29 || op2 == 0x7F;
    } else if (opcode == 0x8D) {
        return;
    } else if (opcode == 0x8A || opcode == 0x8B || opcode == 0x38 ||
               opcode == 0x39 || opcode == 0x3A || opcode == 0x3B ||
               opcode == 0x84 || opcode == 0x85 || opcode == 0xFF) {
        is_read = 1;
    } else if (opcode == 0x88 || opcode == 0x89 || opcode == 0xC6 ||
               opcode == 0xC7) {
        is_write = 1;
    } else if (opcode <= 0x3B && (opcode & 7u) <= 3u) {
        is_read = 1;
        is_write = (opcode & 2u) == 0;
    } else if (opcode >= 0x80 && opcode <= 0x83) {
        is_read = 1;
        is_write = ((bytes[p + 1] >> 3) & 7u) != 7u;
    } else {
        return;
    }
    if (!is_read && !is_write) return;

    MEM_DECODE mem = decode_memory_operand(regs->rip, bytes, prefix,
                                           opcode_length, 0, regs);
    if (!mem.valid || ((mem.modrm >> 6) & 3u) == 3u) return;

    uintptr_t continuation_begin =
        TARGET_VA(continuation_context_rva);
    if (mem.ea >= continuation_begin && mem.ea < continuation_begin + 0x80) {
        fprintf(stderr, "[CONT_CONTEXT_ACCESS] rip=0x%016" PRIXPTR
                        " ea=0x%016" PRIXPTR " read=%d write=%d"
                        " value=0x%016" PRIX64 "\n",
                regs->rip, mem.ea, is_read, is_write,
                load_memory_value(mem.ea, 8));
    }

    const LwkGuestRegion* region = lwk_address_space_lookup_guest(mem.ea);
    uintptr_t rsp = (uintptr_t)regs->gpr[4];
    int stack = mem.ea >= rsp - 0x100000 && mem.ea < rsp + 0x100000;
    int gs_segment = 0;
    for (size_t i = 0; i < prefix.length; ++i)
        if (bytes[i] == 0x65) gs_segment = 1;
    int gs_page = g_gs_page &&
                  mem.ea >= (uintptr_t)g_gs_page &&
                  mem.ea < (uintptr_t)g_gs_page + g_gs_map_size;
    int external = !region && !stack && !gs_segment && !gs_page;
    if (is_read) ++g_single_step_memory_reads;
    if (is_write) ++g_single_step_memory_writes;
    if (!external) return;
    if (is_read) ++g_single_step_external_reads;
    if (is_write) ++g_single_step_external_writes;
    if (g_single_step_external_log_count < 24) {
        fprintf(stderr, "[SINGLE_STEP_EXTERNAL_MEMORY] rip=0x%016" PRIXPTR
                        " read=%d write=%d ea=0x%016" PRIXPTR "\n",
                regs->rip, is_read, is_write, mem.ea);
        ++g_single_step_external_log_count;
    }
}

static int d49_rip_log_enabled(void) {
    /* Consulted once per retired instruction; latch the env result. */
    static int enabled = -1;
    if (enabled < 0) {
        const char* value = getenv("LWK_D49_RIP_LOG");
        enabled = value && value[0] && strcmp(value, "0") != 0;
    }
    return enabled;
}

static uint64_t g_stack_write_sequence;
static int stack_snapshot_value(unsigned phase, uintptr_t ea, uint64_t* value);
static int d49_root_rip(uintptr_t rip, uintptr_t* offset_out) {
    static const uintptr_t offsets[] = {
        UINT64_C(0x02F7A28D),
        UINT64_C(0x03285061), UINT64_C(0x03285371),
        UINT64_C(0x03284AEC), UINT64_C(0x03284C0F),
        UINT64_C(0x032850E2), UINT64_C(0x03285268),
        UINT64_C(0x03284B5C), UINT64_C(0x032853D0),
        UINT64_C(0x03284F4E), UINT64_C(0x03284F3E),
        UINT64_C(0x03285ECC),
        UINT64_C(0x02D43477), UINT64_C(0x02D43475),
        UINT64_C(0x02D43473), UINT64_C(0x02D43471),
        UINT64_C(0x02D4347B), UINT64_C(0x02D4347A),
        UINT64_C(0x02D43479), UINT64_C(0x02CD1D42),
    };
    if (!g_image_base || rip < g_image_base) return 0;
    uintptr_t offset = rip - g_image_base;
    for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); ++i) {
        if (offset == offsets[i]) {
            if (offset_out) *offset_out = offset;
            return (int)i + 1;
        }
    }
    return 0;
}

static void log_d49_root_rip(const GPR_SNAPSHOT* regs) {
    if (!regs || !d49_rip_log_enabled()) return;
    uintptr_t offset = 0;
    int root = d49_root_rip((uintptr_t)regs->rip, &offset);
    if (!root) return;

    fprintf(stderr, "[D49_ROOT] root=%d rip=0x%016" PRIX64
                    " rva=0x%08" PRIXPTR
                    " consumer_seq=%" PRIu64
                    " rax=0x%016" PRIX64 " r12=0x%016" PRIX64
                    " r13=0x%016" PRIX64 " r14=0x%016" PRIX64
                    " r15=0x%016" PRIX64 " rbp=0x%016" PRIX64
                    " rdi=0x%016" PRIX64 " rsi=0x%016" PRIX64
                    " rsp=0x%016" PRIX64 "\n",
            root, regs->rip, offset, g_stack_write_sequence,
            regs->gpr[0], regs->gpr[12],
            regs->gpr[13], regs->gpr[14], regs->gpr[15], regs->gpr[5],
            regs->gpr[7], regs->gpr[6], regs->gpr[4]);

    if (root <= 12) {
        uint8_t bytes[BYTE_SNAPSHOT];
        copy_instruction_bytes((uintptr_t)regs->rip, bytes);
        PREFIX_INFO prefix = parse_prefixes(bytes);
        MEM_DECODE mem = decode_memory_operand((uintptr_t)regs->rip, bytes,
                                               prefix, 1, 0, regs);
        if (mem.valid) {
            MEM_WRITE_EVENT store;
            int is_store = decode_memory_store((uintptr_t)regs->rip, regs, &store);
            fprintf(stderr, "[D49_ROOT_ACCESS] root=%d access=%s\n",
                    root, is_store ? "STORE" : "READ_OR_RMW_UNKNOWN");
            uint64_t value = 0;
            memcpy(&value, (const void*)mem.ea, sizeof(value));
            fprintf(stderr, "[D49_ROOT_MEMORY] root=%d ea=0x%016" PRIXPTR
                            " value=0x%016" PRIX64
                            " consumer_seq=%" PRIu64 "\n",
                    root, mem.ea, value, g_stack_write_sequence);
            fprintf(stderr, "[D49_ROOT_ORIGIN] root=%d", root);
            for (unsigned phase = 0; phase < 4; ++phase) {
                uint64_t snapshot_value = 0;
                if (stack_snapshot_value(phase, mem.ea, &snapshot_value))
                    fprintf(stderr, " S%u=0x%016" PRIX64, phase,
                            snapshot_value);
                else
                    fprintf(stderr, " S%u=NA", phase);
            }
            fprintf(stderr, "\n");
        }
    }
}

static unsigned gs_audit_width(const uint8_t* bytes, PREFIX_INFO prefix,
                               uint8_t opcode) {
    if (opcode == 0x8A || opcode == 0x88) return 1;
    if (opcode == 0x0F && (bytes[prefix.length + 1] == 0xB6 ||
                           bytes[prefix.length + 1] == 0xBE)) return 1;
    if (opcode == 0x0F && (bytes[prefix.length + 1] == 0xB7 ||
                           bytes[prefix.length + 1] == 0xBF)) return 2;
    return operand_width(prefix, 4);
}

static void record_gs_access(const GPR_SNAPSHOT* regs) {
    if (!regs || !g_gs_kpcr || regs->rip < g_image_base || regs->rip >= g_image_end)
        return;

    uint8_t bytes[BYTE_SNAPSHOT];
    copy_instruction_bytes(regs->rip, bytes);
    PREFIX_INFO prefix = parse_prefixes(bytes);
    uint8_t opcode = bytes[prefix.length];
    int is_read = opcode == 0x8A || opcode == 0x8B || opcode == 0x0F ||
                  opcode == 0x38 || opcode == 0x39 || opcode == 0x3A ||
                  opcode == 0x3B || opcode == 0x80 || opcode == 0x81 ||
                  opcode == 0x82 || opcode == 0x83 || opcode == 0x84 ||
                  opcode == 0x85;
    int is_write = opcode == 0x88 || opcode == 0x89 || opcode == 0xC6 ||
                   opcode == 0xC7;
    if (opcode <= 0x3B && (opcode & 7u) <= 3u) is_read = 1;
    if (!prefix.gs_segment || (!is_read && !is_write)) return;

    MEM_DECODE mem = decode_memory_operand(regs->rip, bytes, prefix,
                                           opcode == 0x0F ? 2 : 1, 0, regs);
    if (!mem.valid) return;
    unsigned width = gs_audit_width(bytes, prefix, opcode);
    uint64_t value = 0;
    if (mem.ea >= (uintptr_t)g_gs_page && mem.ea + width <=
        (uintptr_t)g_gs_page + 0x2000)
        memcpy(&value, (const void*)mem.ea, width);

    GS_ACCESS_EVENT event = {0};
    event.step = g_p33_step;
    event.rip = regs->rip;
    event.root_gs = g_gs_kpcr;
    event.ea = mem.ea;
    event.gs_offset = mem.ea - g_gs_kpcr;
    event.struct_offset = (int64_t)event.gs_offset;
    event.value = value;
    event.width = (uint8_t)width;
    event.access = (uint8_t)((is_read ? 1 : 0) | (is_write ? 2 : 0));

    if (is_read && event.gs_offset == 0x18 && width >= sizeof(uint64_t)) {
        g_env_milestones.gs18 = 1;
        g_env_milestones.gs18_value = value;
    }
    if (is_read && event.gs_offset == 0x28 && width >= sizeof(uint64_t)) {
        g_env_milestones.gs28 = 1;
        g_env_milestones.gs28_value = value;
    }

    if (is_read && width >= sizeof(uintptr_t) && value != 0 &&
        g_gs_derived_root_count < sizeof(g_gs_derived_roots) /
                                  sizeof(g_gs_derived_roots[0]))
        g_gs_derived_roots[g_gs_derived_root_count++] = (uintptr_t)value;

    if (g_gs_access_count < GS_ACCESS_RING_SIZE)
        g_gs_accesses[g_gs_access_count++] = event;
    fprintf(stderr, "[GS_ACCESS] step=%" PRIu64 " rip=0x%016" PRIXPTR
                    " base=0x%016" PRIXPTR " offset=0x%03" PRIX64
                    " ea=0x%016" PRIXPTR " access=%s width=%u"
                    " backing=0x%016" PRIX64 " consumed=0x%016" PRIX64
                    " derived=0\n",
            event.step, event.rip, g_gs_kpcr, event.gs_offset, event.ea,
            is_write ? (is_read ? "RW" : "W") : "R", width, value, value);
}

static void record_gs_derived_access(const GPR_SNAPSHOT* regs,
                                     const GPR_SNAPSHOT* after) {
    if (!regs || !g_gs_kpcr || regs->rip < g_image_base || regs->rip >= g_image_end)
        return;
    uint8_t bytes[BYTE_SNAPSHOT];
    copy_instruction_bytes(regs->rip, bytes);
    PREFIX_INFO prefix = parse_prefixes(bytes);
    if (prefix.gs_segment) return;
    uint8_t opcode = bytes[prefix.length];
    int is_read = opcode == 0x8A || opcode == 0x8B || opcode == 0x0F ||
                  opcode == 0x38 || opcode == 0x39 || opcode == 0x3A ||
                  opcode == 0x3B || opcode == 0x80 || opcode == 0x81 ||
                  opcode == 0x82 || opcode == 0x83 || opcode == 0x84 ||
                  opcode == 0x85;
    int is_write = opcode == 0x88 || opcode == 0x89 || opcode == 0xC6 ||
                   opcode == 0xC7;
    if (opcode <= 0x3B && (opcode & 7u) <= 3u) is_read = 1;
    if (!is_read && !is_write) return;
    MEM_DECODE mem = decode_memory_operand(regs->rip, bytes, prefix,
                                           opcode == 0x0F ? 2 : 1, 0, regs);
    if (!mem.valid) return;
    uintptr_t root = 0;
    for (unsigned i = 0; i < g_gs_derived_root_count; ++i) {
        uintptr_t candidate = g_gs_derived_roots[i];
        if (mem.ea >= candidate && mem.ea - candidate < 0x4000) {
            root = candidate;
            break;
        }
    }
    if (!root) return;

    unsigned width = gs_audit_width(bytes, prefix, opcode);
    uint64_t value = 0;
    if (mem.ea >= root && mem.ea + width < root + 0x4000)
        memcpy(&value, (const void*)mem.ea, width);
    GS_ACCESS_EVENT event = {0};
    event.step = g_p33_step;
    event.rip = regs->rip;
    event.root_gs = g_gs_kpcr;
    event.base_pointer = root;
    event.ea = mem.ea;
    event.struct_offset = (int64_t)(mem.ea - root);
    event.value = value;
    event.width = (uint8_t)width;
    event.access = (uint8_t)((is_read ? 1 : 0) | (is_write ? 2 : 0));
    event.derived = 1;
    uint64_t effective_guest = (uint64_t)root + (uint64_t)event.struct_offset;
    if (is_read && width >= sizeof(uint64_t) &&
        ((root == (uintptr_t)g_gs_lock_array_guest && event.struct_offset == 0x68) ||
         effective_guest == g_gs_lock_array_guest + 0x68)) {
        g_env_milestones.lockarray6 = 1;
        g_env_milestones.lockarray6_value = value;
    }
    if (is_read && width >= sizeof(uintptr_t) && value != 0 &&
        g_gs_derived_root_count < sizeof(g_gs_derived_roots) /
                                  sizeof(g_gs_derived_roots[0]))
        g_gs_derived_roots[g_gs_derived_root_count++] = (uintptr_t)value;
    if (g_gs_access_count < GS_ACCESS_RING_SIZE)
        g_gs_accesses[g_gs_access_count++] = event;
    fprintf(stderr, "[GS_DERIVED_ACCESS] step=%" PRIu64
                    " root=0x%016" PRIXPTR " offset=0x%03" PRIX64
                    " rip=0x%016" PRIXPTR " base_reg=%d"
                    " base_value=0x%016" PRIX64
                    " access=%s width=%u value=0x%016" PRIX64
                    " pre_rax=0x%016" PRIX64 " post_rax=0x%016" PRIX64 "\n",
            event.step, root, (uint64_t)event.struct_offset, event.rip,
            mem.base_reg,
            mem.base_reg >= 0 ? regs->gpr[mem.base_reg] : 0,
            is_write ? (is_read ? "RW" : "W") : "R", width, value,
            regs->gpr[0], after ? after->gpr[0] : regs->gpr[0]);
}

static int decode_mov_memory_read(uintptr_t rip,
                                  const GPR_SNAPSHOT* regs,
                                  uintptr_t* ea_out,
                                  unsigned* destination_out,
                                  unsigned* width_out) {
    uint8_t bytes[BYTE_SNAPSHOT];
    copy_instruction_bytes(rip, bytes);
    PREFIX_INFO prefix = parse_prefixes(bytes);
    size_t op = prefix.length;

    if (bytes[op] != 0x8B && bytes[op] != 0x8A) return 0;
    unsigned width = (bytes[op] == 0x8A) ? 1u : operand_width(prefix, 4);
    MEM_DECODE mem = decode_memory_operand(rip, bytes, prefix, 1, 0, regs);
    if (!mem.valid || ((mem.modrm >> 6) & 3u) == 3u) return 0;

    *ea_out = mem.ea;
    *destination_out = mem.reg_field;
    *width_out = width;
    return 1;
}

static void audit_iat_access(uintptr_t rip, const GPR_SNAPSHOT* regs) {
    if (!g_image_base || rip < g_image_base || rip >= g_image_end || !regs)
        return;

    uint8_t bytes[BYTE_SNAPSHOT];
    copy_instruction_bytes(rip, bytes);
    PREFIX_INFO prefix = parse_prefixes(bytes);
    size_t op = prefix.length;
    uint8_t opcode = bytes[op];
    size_t immediate_length = 0;
    int has_memory_operand = 0;
    int kind = 0; /* 1 call, 2 jmp, 3 mov, 4 compare/test, 5 other */

    if (opcode == 0xFF) {
        unsigned extension = (bytes[op + 1] >> 3) & 7u;
        if (extension == 2u) kind = 1;
        else if (extension == 4u) kind = 2;
        else kind = 5;
        has_memory_operand = 1;
    } else if (opcode == 0x8B || opcode == 0x8A) {
        kind = 3; has_memory_operand = 1;
    } else if (opcode == 0x89 || opcode == 0x88 || opcode == 0xC6 || opcode == 0xC7) {
        kind = 5; has_memory_operand = 1;
        immediate_length = (opcode == 0xC6) ? 1 :
                           (opcode == 0xC7 ? (prefix.operand_16 ? 2 : 4) : 0);
    } else if (opcode == 0x39 || opcode == 0x3B || opcode == 0x38 || opcode == 0x3A ||
               opcode == 0x84 || opcode == 0x85) {
        kind = 4; has_memory_operand = 1;
    } else if (opcode == 0x80 || opcode == 0x81 || opcode == 0x83) {
        kind = 5; has_memory_operand = 1;
        immediate_length = opcode == 0x80 ? 1 : (opcode == 0x83 ? 1 : 4);
    }
    if (!has_memory_operand) return;

    MEM_DECODE mem = decode_memory_operand(rip, bytes, prefix, 1,
                                           immediate_length, regs);
    if (!mem.valid || ((mem.modrm >> 6) & 3u) == 3u) return;
    int slot = find_iat_slot(mem.ea);
    if (slot < 0) return;

    IAT_ACCESS_COUNTER* counter = &g_iat_access[slot];
    counter->total_count++;
    if (kind == 1) counter->call_count++;
    else if (kind == 2) counter->jmp_count++;
    else if (kind == 3) counter->mov_count++;
    else if (kind == 4) counter->compare_count++;
    else counter->other_count++;
}

static REG_WRITE_DECODE decode_register_writer(uintptr_t rip,
                                                const GPR_SNAPSHOT* pre,
                                                unsigned changed_reg) {
    REG_WRITE_DECODE out = {0};
    uint8_t bytes[BYTE_SNAPSHOT];
    copy_instruction_bytes(rip, bytes);
    PREFIX_INFO prefix = parse_prefixes(bytes);
    size_t op = prefix.length;
    uint8_t opcode = bytes[op];

    if (opcode == 0x8B || opcode == 0x8A || opcode == 0x8D) {
        unsigned width = (opcode == 0x8A) ? 1u : operand_width(prefix, 4);
        MEM_DECODE mem = decode_memory_operand(rip, bytes, prefix, 1, 0, pre);
        unsigned destination = mem.reg_field;
        if (destination != changed_reg) return out;

        out.valid = 1;
        out.destination = destination;
        if (((mem.modrm >> 6) & 3u) == 3u) {
            unsigned source = (mem.modrm & 7u) + ((prefix.rex & 0x01u) ? 8u : 0u);
            out.source_reg = (int)source;
            out.source_kind = VALUE_SOURCE_REGISTER;
            out.source_value = reg_value_width(pre, source, width, prefix.rex != 0);
        } else if (opcode == 0x8D) {
            out.source_reg = -1;
            out.source_kind = VALUE_SOURCE_LEA;
            out.source_ea = mem.ea;
            out.source_value = mem.ea;
        } else {
            out.source_reg = -1;
            out.source_kind = VALUE_SOURCE_MEMORY;
            out.source_ea = mem.ea;
        }
        return out;
    }

    if (opcode >= 0xB8 && opcode <= 0xBF) {
        unsigned destination = (opcode - 0xB8u) + ((prefix.rex & 0x01u) ? 8u : 0u);
        if (destination != changed_reg) return out;
        unsigned width = operand_width(prefix, 4);
        uint64_t immediate = 0;
        if (width == 8) memcpy(&immediate, bytes + op + 1, 8);
        else if (width == 2) {
            uint16_t v;
            memcpy(&v, bytes + op + 1, 2);
            immediate = v;
        } else immediate = load_u32(bytes + op + 1);

        out.valid = 1;
        out.destination = destination;
        out.source_reg = -1;
        out.source_kind = VALUE_SOURCE_IMMEDIATE;
        out.source_value = immediate;
        return out;
    }

    /* MOV r/m,reg with mod=3 means register destination. */
    if (opcode == 0x89 || opcode == 0x88) {
        size_t pos = op + 1;
        uint8_t modrm = bytes[pos];
        if (((modrm >> 6) & 3u) != 3u) return out;
        unsigned destination = (modrm & 7u) + ((prefix.rex & 0x01u) ? 8u : 0u);
        unsigned source = ((modrm >> 3) & 7u) + ((prefix.rex & 0x04u) ? 8u : 0u);
        if (destination != changed_reg) return out;

        out.valid = 1;
        out.destination = destination;
        out.source_reg = (int)source;
        out.source_kind = VALUE_SOURCE_REGISTER;
        out.source_value = pre->gpr[source];
        return out;
    }

    out.valid = 1;
    out.destination = changed_reg;
    out.source_reg = -1;
    out.source_kind = VALUE_SOURCE_ARITHMETIC;
    return out;
}

/* ------------------------------------------------------------------------- */
/* Ring management                                                           */
/* ------------------------------------------------------------------------- */

static void append_mem_write(MEM_WRITE_EVENT event) {
    event.sequence = ++g_sequence;
    g_mem_writes[g_mem_write_count % MEM_WRITE_RING_SIZE] = event;
    ++g_mem_write_count;

    if (getenv("LWK_TF_STACK_WRITE") &&
        (event.value & LWK_X86_EFLAGS_TF) &&
        event.ea >= UINT64_C(0x600000000000) &&
        event.ea < UINT64_C(0x600000080000)) {
        uint64_t src_value = event.source_reg >= 0
            ? reg_value_width(&event.pre, (unsigned)event.source_reg,
                              event.width, 1)
            : 0;
        fprintf(stderr,
                "[TF_STACK_WRITE] seq=%" PRIu64 " rip=0x%016" PRIXPTR
                " ea=0x%016" PRIXPTR " old=0x%016" PRIX64
                " new=0x%016" PRIX64 " width=%u src_reg=%s"
                " src_value=0x%016" PRIX64 " rsp=0x%016" PRIX64
                " step=%" PRIu64 "\n",
                event.sequence, event.rip, event.ea, event.old_value,
                event.value, event.width,
                event.source_reg >= 0 ? g_reg_names[event.source_reg] : "?",
                src_value, (uint64_t)event.pre.gpr[4], g_p33_step);
    }

    uintptr_t continuation_begin =
        TARGET_VA(continuation_context_rva);
    if (event.ea >= continuation_begin && event.ea < continuation_begin + 0x80) {
        uint64_t source_value = event.value;
        if (event.source_reg >= 0)
            source_value = reg_value_width(&event.pre,
                                           (unsigned)event.source_reg,
                                           event.width, 1);
        fprintf(stderr, "%s rip=0x%016" PRIXPTR
                        " ea=0x%016" PRIXPTR
                        " old=0x%016" PRIX64
                        " new=0x%016" PRIX64
                        " src_reg=%s src_value=0x%016" PRIX64
                        " source_kind=%u\n",
                event.ea == TARGET_VA(continuation_base_rva)
                    ? "[CONT_BASE_WRITE]" : "[CONT_CONTEXT_WRITE]",
                event.rip, event.ea, event.old_value, event.value,
                 event.source_reg >= 0 && event.source_reg < 16
                     ? g_reg_names[event.source_reg] : "immediate",
                 source_value, event.source_kind);
        if (event.ea == g_image_base +
                        g_target_profile.continuation_base_rva) {
            ++g_continuation_base_writes;
            g_continuation_base_last_write = event.value;
            g_continuation_writer_last_rip = event.rip;
            fprintf(stderr, "[CONT_BASE_ANY_WRITE] writer_rip=0x%016" PRIXPTR
                            " ea=0x%016" PRIXPTR
                            " old=0x%016" PRIX64
                            " new=0x%016" PRIX64 "\n",
                    event.rip, event.ea, event.old_value, event.value);
            if (event.rip == g_image_base +
                             g_target_profile.continuation_writer_rva) {
                fprintf(stderr, "[CONT_WRITER_STORE] rip=0x%016" PRIXPTR
                                " ea=0x%016" PRIXPTR
                                " old=0x%016" PRIX64
                                " new=0x%016" PRIX64 "\n",
                        event.rip, event.ea, event.old_value, event.value);
            }
        }
    }

    /* Capture the concrete producer of the boolean scratch slot once. */
    if (event.rip >= g_image_base && event.rip < g_image_end &&
        event.pre.gpr[4] + UINT64_C(0x30) == event.ea) {
        if (!g_predicate_writer_found) {
            g_predicate_writer = event;
            g_predicate_writer_found = 1;
        }
        g_predicate_last_writer = event;
        if (g_predicate_writer_count < sizeof(g_predicate_writers) / sizeof(g_predicate_writers[0]))
            g_predicate_writers[g_predicate_writer_count] = event;
        ++g_predicate_writer_count;
    }
}

static void append_reg_event(REG_EVENT event) {
    event.sequence = ++g_sequence;
    g_reg_events[g_reg_event_count % REG_EVENT_RING_SIZE] = event;
    ++g_reg_event_count;
}

static void append_branch(BRANCH_EVENT event) {
    event.sequence = ++g_sequence;
    g_branches[g_branch_count % BRANCH_RING_SIZE] = event;
    ++g_branch_count;
}

static void append_zf_write(ZF_WRITE_EVENT event) {
    event.sequence = ++g_sequence;
    event.step = g_p33_step;
    g_zf_writes[g_zf_write_count % ZF_WRITE_RING_SIZE] = event;
    ++g_zf_write_count;
}

static int opcode_writes_zf(const uint8_t* bytes) {
    PREFIX_INFO prefix = parse_prefixes(bytes);
    size_t op = prefix.length;
    uint8_t opcode = bytes[op];

    if (opcode == 0x84 || opcode == 0x85 || opcode == 0xA8 || opcode == 0xA9)
        return 1; /* TEST */
    if (opcode <= 0x3D &&
        ((opcode & 7u) <= 5u) && (opcode & 0xC0u) != 0xC0u)
        return 1; /* ADD/OR/AND/SUB/XOR/CMP r/m forms */
    if (opcode == 0xFE || opcode == 0xFF) {
        unsigned ext = (bytes[op + 1] >> 3) & 7u;
        return ext == 0u || ext == 1u; /* INC/DEC */
    }
    if (opcode == 0xF6 || opcode == 0xF7) {
        unsigned ext = (bytes[op + 1] >> 3) & 7u;
        return ext == 3u; /* NEG */
    }
    if (opcode == 0x80 || opcode == 0x81 || opcode == 0x82 || opcode == 0x83) {
        unsigned ext = (bytes[op + 1] >> 3) & 7u;
        return ext <= 7u && ext != 2u; /* arithmetic group, excluding ADC */
    }
    if (opcode == 0xC0 || opcode == 0xC1 ||
        (opcode >= 0xD0 && opcode <= 0xD3)) {
        unsigned ext = (bytes[op + 1] >> 3) & 7u;
        return ext == 0u || ext == 1u || ext == 4u || ext == 5u || ext == 7u;
    }
    return opcode == 0x9D; /* POPFQ */
}

static void decode_zf_operands(uintptr_t rip,
                               const GPR_SNAPSHOT* pre,
                               uint64_t* operand1,
                               uint64_t* operand2,
                               uint64_t* result) {
    uint8_t bytes[BYTE_SNAPSHOT];
    copy_instruction_bytes(rip, bytes);
    PREFIX_INFO prefix = parse_prefixes(bytes);
    size_t op = prefix.length;
    uint8_t opcode = bytes[op];

    *operand1 = 0;
    *operand2 = 0;
    *result = 0;

    /* The gate is TEST DL, BL. Keep this decoder exact and lossless. */
    if ((opcode == 0x84 || opcode == 0x85) &&
        ((bytes[op + 1] >> 6) & 3u) == 3u) {
        uint8_t modrm = bytes[op + 1];
        unsigned reg = ((modrm >> 3) & 7u) |
                       ((prefix.rex & 4u) ? 8u : 0u);
        unsigned rm = (modrm & 7u) | ((prefix.rex & 1u) ? 8u : 0u);
        unsigned width = opcode == 0x84 ? 1u : (prefix.operand_16 ? 2u : 4u);
        *operand1 = reg_value_width(pre, rm, width, prefix.rex != 0);
        *operand2 = reg_value_width(pre, reg, width, prefix.rex != 0);
        *result = *operand1 & *operand2;
        return;
    }

    /* For other flag writers the snapshots still provide the exact ZF; the
     * operands remain zero rather than being reported as guessed values. */
}

static void record_zf_writer(uintptr_t rip,
                             const GPR_SNAPSHOT* pre,
                             const GPR_SNAPSHOT* post) {
    uint8_t bytes[BYTE_SNAPSHOT];
    copy_instruction_bytes(rip, bytes);
    if (!opcode_writes_zf(bytes)) return;

    ZF_WRITE_EVENT event;
    memset(&event, 0, sizeof(event));
    event.rip = rip;
    event.rflags_before = pre->rflags;
    event.rflags_after = post->rflags;
    event.zf_before = (uint8_t)((pre->rflags >> 6) & 1u);
    event.zf_after = (uint8_t)((post->rflags >> 6) & 1u);
    decode_zf_operands(rip, pre, &event.operand1, &event.operand2, &event.result);
    memcpy(event.bytes, bytes, BYTE_SNAPSHOT);
    append_zf_write(event);
}

static const ZF_WRITE_EVENT* last_zf_writer(void) {
    if (!g_zf_write_count) return NULL;
    return &g_zf_writes[(g_zf_write_count - 1) % ZF_WRITE_RING_SIZE];
}

static void capture_gate_before(const GPR_SNAPSHOT* current) {
    if (g_gate_count >= sizeof(g_gate_occurrences) / sizeof(g_gate_occurrences[0])) {
        g_pending_gate = NULL;
        return;
    }

    CMOV_GATE_OCCURRENCE* occurrence = &g_gate_occurrences[g_gate_count++];
    memset(occurrence, 0, sizeof(*occurrence));
    occurrence->step = g_p33_step;
    occurrence->before = *current;
    occurrence->zf_writer = last_zf_writer() ? *last_zf_writer() : (ZF_WRITE_EVENT){0};
    occurrence->zf_writer_valid = last_zf_writer() != NULL;
    occurrence->selected = ((current->rflags & UINT64_C(0x40)) == 0)
                         ? current->gpr[0] : current->gpr[1];
    uint64_t state_140 = 0;
    memcpy(&state_140,
           (const void*)(current->gpr[4] + STATE_BASE_OFFSET + STATE_SELECTOR_OFFSET),
           sizeof(state_140));
    fprintf(stderr, "[LOCAL_GATE] step=%" PRIu64
                    " state_140=0x%016" PRIX64 " bit62=%u"
                    " r15_bit54=%u dl=%u bl=%u zf=%u"
                    " rax=0x%016" PRIX64 " rdx=0x%016" PRIX64
                    " r14=0x%016" PRIX64 " selected=0x%016" PRIX64 "\n",
            occurrence->step,
            state_140, (unsigned)((state_140 >> 62) & 1u),
            (unsigned)((current->gpr[15] >> 54) & 1u),
            (unsigned)(current->gpr[2] & 0xFFu),
            (unsigned)(current->gpr[3] & 0xFFu),
            (unsigned)((current->rflags >> 6) & 1u),
            current->gpr[0], current->gpr[2], current->gpr[14],
            occurrence->selected);
    g_pending_gate = occurrence;
}

static void capture_gate_slot(const GPR_SNAPSHOT* current) {
    if (!g_pending_gate) return;
    g_pending_gate->after = *current;
    g_pending_gate->slot_638 = g_pending_gate->after.gpr[1];
    g_pending_gate->slot_valid = 1;
}

static void capture_gate_dispatcher(const GPR_SNAPSHOT* current) {
    if (!g_pending_gate) return;
    g_pending_gate->dispatcher_target = current->gpr[9];
    g_pending_gate->dispatcher_valid = 1;
    g_pending_gate = NULL;
}

static int intervals_overlap(uintptr_t a, size_t a_size,
                             uintptr_t b, size_t b_size) {
    uintptr_t a_end = a + a_size;
    uintptr_t b_end = b + b_size;
    return a < b_end && b < a_end;
}

static int find_last_writer(uintptr_t ea, size_t width, MEM_WRITE_EVENT* out) {
    uint64_t available = g_mem_write_count < MEM_WRITE_RING_SIZE
                       ? g_mem_write_count : MEM_WRITE_RING_SIZE;

    for (uint64_t back = 0; back < available; ++back) {
        uint64_t absolute_index = g_mem_write_count - 1 - back;
        const MEM_WRITE_EVENT* event =
            &g_mem_writes[absolute_index % MEM_WRITE_RING_SIZE];
        if (intervals_overlap(event->ea, event->width, ea, width)) {
            *out = *event;
            return 1;
        }
    }
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Control-flow recording                                                    */
/* ------------------------------------------------------------------------- */

static void record_register_changes(uintptr_t writer_rip,
                                    const GPR_SNAPSHOT* pre,
                                    const GPR_SNAPSHOT* post) {
    uint8_t bytes[BYTE_SNAPSHOT];
    copy_instruction_bytes(writer_rip, bytes);

    for (unsigned reg = 0; reg < 16; ++reg) {
        if (pre->gpr[reg] == post->gpr[reg]) continue;

        REG_WRITE_DECODE decoded = decode_register_writer(writer_rip, pre, reg);
        REG_EVENT event;
        memset(&event, 0, sizeof(event));
        event.rip = writer_rip;
        event.reg = (int8_t)reg;
        event.old_value = pre->gpr[reg];
        event.new_value = post->gpr[reg];
        event.source_reg = decoded.valid ? (int8_t)decoded.source_reg : -1;
        event.source_kind = decoded.valid ? (uint8_t)decoded.source_kind
                                          : (uint8_t)VALUE_SOURCE_UNKNOWN;
        event.source_ea = decoded.source_ea;
        event.source_value = decoded.source_value;
        memcpy(event.bytes, bytes, BYTE_SNAPSHOT);
        append_reg_event(event);
    }
}

static void record_control_transfer(uintptr_t from,
                                    uintptr_t to,
                                    const GPR_SNAPSHOT* pre) {
    uint8_t bytes[BYTE_SNAPSHOT];
    copy_instruction_bytes(from, bytes);
    PREFIX_INFO prefix = parse_prefixes(bytes);
    size_t op = prefix.length;
    uint8_t opcode = bytes[op];
    BRANCH_EVENT event;
    memset(&event, 0, sizeof(event));
    event.from = from;
    event.to = to;
    event.rflags = pre->rflags;
    memcpy(event.bytes, bytes, BYTE_SNAPSHOT);

    if (opcode == 0xE8) {
        event.kind = BRANCH_DIRECT_CALL;
    } else if (opcode == 0xE9 || opcode == 0xEB) {
        event.kind = BRANCH_DIRECT_JMP;
    } else if (opcode == 0xC3 || opcode == 0xC2 || opcode == 0xCB || opcode == 0xCA) {
        event.kind = BRANCH_RETURN;
    } else if (opcode >= 0x70 && opcode <= 0x7F) {
        uintptr_t fallthrough = from + prefix.length + 2;
        event.kind = (to == fallthrough)
                   ? BRANCH_CONDITIONAL_NOT_TAKEN
                   : BRANCH_CONDITIONAL_TAKEN;
    } else if (opcode == 0x0F && bytes[op + 1] >= 0x80 && bytes[op + 1] <= 0x8F) {
        uintptr_t fallthrough = from + prefix.length + 6;
        event.kind = (to == fallthrough)
                   ? BRANCH_CONDITIONAL_NOT_TAKEN
                   : BRANCH_CONDITIONAL_TAKEN;
    } else if (opcode == 0xFF) {
        uint8_t modrm = bytes[op + 1];
        unsigned extension = (modrm >> 3) & 7u;
        if (extension == 2u) event.kind = BRANCH_INDIRECT_CALL;
        else if (extension == 4u) event.kind = BRANCH_INDIRECT_JMP;
        else return;
    } else {
        return;
    }

    if (from == g_image_base + (uintptr_t)0x2D4D2BF &&
        (event.kind == BRANCH_CONDITIONAL_TAKEN ||
         event.kind == BRANCH_CONDITIONAL_NOT_TAKEN)) {
        g_env_milestones.gs18_branch_seen = 1;
        g_env_milestones.gs18_branch_taken =
            event.kind == BRANCH_CONDITIONAL_TAKEN;
    }

    append_branch(event);
    if (event.kind == BRANCH_DIRECT_CALL || event.kind == BRANCH_INDIRECT_CALL) {
        g_return_addr_pushed++;
    } else if (event.kind == BRANCH_RETURN) {
        g_return_addr_read++;
    }
    if (g_jump_log) {
        const char* mnemonic = "jcc";
        if (event.kind == BRANCH_DIRECT_CALL || event.kind == BRANCH_INDIRECT_CALL)
            mnemonic = "call";
        else if (event.kind == BRANCH_DIRECT_JMP || event.kind == BRANCH_INDIRECT_JMP)
            mnemonic = "jmp";
        else if (event.kind == BRANCH_RETURN)
            mnemonic = "ret";

        char operand[32];
        snprintf(operand, sizeof(operand), "0x%016" PRIXPTR, to);
        if (event.kind == BRANCH_INDIRECT_CALL || event.kind == BRANCH_INDIRECT_JMP) {
            size_t p = prefix.length;
            if (bytes[p] == 0xFF) {
                uint8_t rex = p ? bytes[p - 1] : 0;
                uint8_t modrm = bytes[p + 1];
                if ((modrm >> 6) == 3) {
                    unsigned reg = (modrm & 7) | ((rex & 1) ? 8 : 0);
                    snprintf(operand, sizeof(operand), "%s", g_reg_names[reg & 15]);
                }
            }
        }
        fprintf(g_jump_log,
                "Jump from %016" PRIXPTR " to %s %s"
                " rax:%016" PRIX64 " rdx:%016" PRIX64
                " rcx:%016" PRIX64 " r8:%016" PRIX64
                " r9:%016" PRIX64 " r10:%016" PRIX64
                " r11:%016" PRIX64 " rflags:%016" PRIX64
                " pf:%u\n",
                from, mnemonic, operand, pre->gpr[0], pre->gpr[2],
                pre->gpr[1], pre->gpr[8], pre->gpr[9], pre->gpr[10],
                pre->gpr[11], pre->rflags, (unsigned)((pre->rflags >> 2) & 1));
    }
}

static void observe_return_address_data(const GPR_SNAPSHOT* regs) {
    uint8_t bytes[BYTE_SNAPSHOT];
    copy_instruction_bytes(regs->rip, bytes);
    PREFIX_INFO prefix = parse_prefixes(bytes);
    size_t p = prefix.length;
    size_t opcode_length = 1;
    uint8_t opcode = bytes[p];
    if (opcode == 0x0F) opcode_length = 2;
    else if (opcode != 0x8A && opcode != 0x8B && opcode != 0x38 &&
             opcode != 0x39 && opcode != 0x3A && opcode != 0x3B &&
             opcode != 0x84 && opcode != 0x85)
        return;

    MEM_DECODE mem = decode_memory_operand(regs->rip, bytes, prefix,
                                           opcode_length, 0, regs);
    if (!mem.valid || mem.ea < regs->gpr[4] ||
        mem.ea >= regs->gpr[4] + 0x100)
        return;

    uint64_t value = 0;
    memcpy(&value, (const void*)mem.ea, sizeof(value));
    int guest = value >= g_image_base && value < g_image_end;
    int host = g_host_image_base &&
               value >= g_host_image_base &&
               value < g_host_image_base + (g_image_end - g_image_base);
    if (!guest && !host) return;
    ++g_return_addr_data_reads;
    if (guest) ++g_return_addr_data_guest;
    if (host) ++g_return_addr_data_host;
    if (g_return_addr_data_log_count < 16) {
        fprintf(stderr, "[RETURN_ADDRESS_DATA] rip=0x%016" PRIXPTR
                        " ea_rsp_delta=0x%03" PRIXPTR
                        " value=0x%016" PRIX64 " class=%s\n",
                regs->rip, mem.ea - regs->gpr[4], value,
                host ? "host" : "guest");
        ++g_return_addr_data_log_count;
    }
}

static void observe_entry_pointer_provenance(const GPR_SNAPSHOT* regs) {
    for (unsigned r = 0; r < 16; ++r) {
        uintptr_t value = (uintptr_t)regs->gpr[r];
        if (((g_driver_object_host && value >= g_driver_object_host &&
              value < g_driver_object_host + sizeof(DRIVER_OBJECT)) ||
             (g_driver_object_guest && value >= g_driver_object_guest &&
              value < g_driver_object_guest + sizeof(DRIVER_OBJECT))) &&
            !g_driver_object_observed) {
            g_driver_object_observed = 1;
            g_driver_object_first_rip = regs->rip;
        }
        if (((g_registry_path_host && value >= g_registry_path_host &&
              value < g_registry_path_host + sizeof(UNICODE_STRING)) ||
             (g_registry_path_guest && value >= g_registry_path_guest &&
              value < g_registry_path_guest + sizeof(UNICODE_STRING))) &&
            !g_registry_path_observed) {
            g_registry_path_observed = 1;
            g_registry_path_first_rip = regs->rip;
        }
        if (((g_registry_buffer_host && value >= g_registry_buffer_host &&
              value < g_registry_buffer_host + 256) ||
             (g_registry_buffer_guest && value >= g_registry_buffer_guest &&
              value < g_registry_buffer_guest + 256)) &&
            !g_registry_buffer_observed) {
            g_registry_buffer_observed = 1;
            g_registry_buffer_first_rip = regs->rip;
        }
    }
}

static void observe_entry_memory_access(const GPR_SNAPSHOT* regs) {
    uint8_t bytes[BYTE_SNAPSHOT];
    copy_instruction_bytes(regs->rip, bytes);
    PREFIX_INFO prefix = parse_prefixes(bytes);
    size_t p = prefix.length;
    uint8_t opcode = bytes[p];
    size_t opcode_length = opcode == 0x0F ? 2 : 1;
    if (opcode == 0x0F) {
        opcode = bytes[p + 1];
        if (opcode < 0x80 || opcode > 0xBF) return;
    } else if (opcode != 0x38 && opcode != 0x39 && opcode != 0x3A &&
               opcode != 0x3B && opcode != 0x84 && opcode != 0x85 &&
               opcode != 0x88 && opcode != 0x89 && opcode != 0x8A &&
               opcode != 0x8B && opcode != 0xC6 && opcode != 0xC7 &&
               opcode != 0xFF) {
        return;
    }
    MEM_DECODE mem = decode_memory_operand(regs->rip, bytes, prefix,
                                           opcode_length, 0, regs);
    if (!mem.valid) return;
    if (g_driver_object_host && mem.ea >= g_driver_object_host &&
        mem.ea < g_driver_object_host + sizeof(DRIVER_OBJECT)) {
        ++g_driver_object_accesses;
        if (!g_driver_object_first_access_rip)
            g_driver_object_first_access_rip = regs->rip;
    }
    if (g_registry_path_host && mem.ea >= g_registry_path_host &&
        mem.ea < g_registry_path_host + sizeof(UNICODE_STRING)) {
        ++g_registry_path_accesses;
        if (!g_registry_path_first_access_rip)
            g_registry_path_first_access_rip = regs->rip;
    }
}

static int instruction_materializes_pointer(uintptr_t rip) {
    uint64_t prof = STEP_PROFILE_BEGIN();
    uint8_t bytes[BYTE_SNAPSHOT];
    copy_instruction_bytes(rip, bytes);
    PREFIX_INFO prefix = parse_prefixes(bytes);
    uint8_t opcode = bytes[prefix.length];
    STEP_PROFILE_END(STEP_PROFILE_MATERIALIZE_PART, prof);
    return opcode == 0x8D || opcode == 0x8A || opcode == 0x8B ||
           opcode == 0xFF || opcode == 0xE8;
}

/* ------------------------------------------------------------------------- */
/* Candidate capture                                                         */
/* ------------------------------------------------------------------------- */

enum {
    STACK_SNAPSHOT_S0 = 0,
    STACK_SNAPSHOT_S1 = 1,
    STACK_SNAPSHOT_S2 = 2,
    STACK_SNAPSHOT_S3 = 3,
    STACK_SNAPSHOT_S4 = 4,
    STACK_SNAPSHOT_S5 = 5,
    STACK_SNAPSHOT_S6 = 6,
    STACK_SNAPSHOT_S7 = 7,
    STACK_SNAPSHOT_S8 = 8,
    STACK_SNAPSHOT_COUNT = 9,
};

enum {
    EARLY_SNAPSHOT_A0 = 0,
    EARLY_SNAPSHOT_A1,
    EARLY_SNAPSHOT_A2,
    EARLY_SNAPSHOT_A3,
    EARLY_SNAPSHOT_A4,
    EARLY_SNAPSHOT_A5,
    EARLY_SNAPSHOT_A6,
    EARLY_SNAPSHOT_COUNT,
};

static uint8_t* g_stack_snapshots[STACK_SNAPSHOT_COUNT] = {0};
static uint8_t* g_early_snapshots[EARLY_SNAPSHOT_COUNT] = {0};
static uintptr_t g_stack_snapshot_base = 0;
static size_t g_stack_snapshot_size = 0;
static uintptr_t g_critical_ea = 0;
static uintptr_t g_saved_critical_ea = 0;
static ucontext_t g_context_before_make;
static int g_context_before_make_valid = 0;
static ucontext_t g_driver_context;
static void* g_driver_stack = NULL;
static LWK_GUEST_STACK g_guest_stack = {0};
static PDRIVER_INITIALIZE g_driver_entry = NULL;
static PDRIVER_OBJECT g_driver_object = NULL;
static PUNICODE_STRING g_registry_path = NULL;
static LWK_NATIVE_CONTEXT g_native_context;
static LWK_GUEST_RETURN_GATE g_native_gate;
static volatile sig_atomic_t g_native_gate_seen;
static volatile sig_atomic_t g_native_gate_error;
static uint64_t g_next_execution_id = 1;
static LWK_NATIVE_FRAME_STACK g_native_frames;
static LWK_NATIVE_FRAME* g_native_frame;

static void stack_snapshot_capture(unsigned phase, const char* name);
static void stack_snapshot_print_critical(void);
static int stack_snapshot_value(unsigned phase, uintptr_t ea, uint64_t* value);

static const uint32_t g_cpuid_trap_rvas[] = {
    0x15488, 0x15785, 0x1a69b, 0x1aa04, 0x1ad01,
    0x8ea22, 0x8ea31, 0x8ea82, 0x96d71,
    0x9d7d6, 0x9d7f3, 0x9d876, 0x9d896, 0x9d8dd, 0x9d8fa,
    0x9d966, 0x9d986, 0x9da5e, 0x9da77, 0x9dada, 0x9daf3,
    0x2c98520, 0x2c9bb13, 0x2cfe16e, 0x2d05082, 0x2d50491,
};
static const uint64_t g_cpuid_site_rvas[] = {
    UINT64_C(0x8ea22), UINT64_C(0x8ea31),
    UINT64_C(0x8ea82), UINT64_C(0x290e29),
    UINT64_C(0x191762), UINT64_C(0x191771),
    UINT64_C(0x1917c2), UINT64_C(0x3302991),
    UINT64_C(0x40b869a), UINT64_C(0x1fa9e7c),
    UINT64_C(0x1aec96e),
};
static int g_cpuid_traps_installed;
static unsigned g_cpuid_emu_count;
static uint32_t g_cpuid_emu_rvas[128];
static uint64_t g_cpuid_emu_hits[128];
static size_t g_cpuid_emu_rva_count;
static void cpuid_emu_note(uintptr_t rip) {
    if (rip < g_image_base || rip >= g_image_end) return;
    uint32_t rva = (uint32_t)(rip - g_image_base);
    for (size_t i = 0; i < g_cpuid_emu_rva_count; ++i) {
        if (g_cpuid_emu_rvas[i] == rva) {
            ++g_cpuid_emu_hits[i];
            return;
        }
    }
    if (g_cpuid_emu_rva_count <
        sizeof(g_cpuid_emu_rvas) / sizeof(g_cpuid_emu_rvas[0])) {
        size_t i = g_cpuid_emu_rva_count++;
        g_cpuid_emu_rvas[i] = rva;
        g_cpuid_emu_hits[i] = 1;
    }
}
static uint32_t g_cpuid_extra_rvas[256];
static size_t g_cpuid_extra_count;
static uint32_t g_cpuid_extra_seen[128];
static size_t g_cpuid_extra_seen_count;

static void patch_cpuid_rva(uint32_t rva, size_t* installed) {
    uintptr_t address = g_image_base + (uintptr_t)rva;
    if (address + 2 > g_image_end) return;
    volatile uint8_t* p = (volatile uint8_t*)address;
    if (p[0] != 0x0F || p[1] != 0xA2) return;
    uintptr_t page = address & ~(uintptr_t)0xFFF;
    (void)mprotect((void*)page, 0x1000, PROT_READ | PROT_WRITE | PROT_EXEC);
    p[0] = 0x0F;
    p[1] = 0x0B; /* UD2: trap to the CPUID model below */
    __builtin___clear_cache((char*)address, (char*)address + 2);
    ++*installed;
}

static int g_cpuid_deferred_after_stub;
static unsigned long g_guest_api_dispatch_count;

static void install_cpuid_ud2_patches(void) {
    const char* extra = getenv("LWK_CPUID_UD2_EXTRA");
    int use_base = getenv("LWK_CPUID_UD2_TRAP") != NULL;
    if ((!use_base && (!extra || !*extra)) ||
        g_cpuid_traps_installed || !g_image_base)
        return;
    g_cpuid_extra_count = 0;
    if (extra && *extra) {
        const char* cursor = extra;
        while (*cursor && g_cpuid_extra_count <
                                sizeof(g_cpuid_extra_rvas) /
                                sizeof(g_cpuid_extra_rvas[0])) {
            while (*cursor == ',' || *cursor == ' ' || *cursor == '\t')
                ++cursor;
            if (!*cursor) break;
            char* end = NULL;
            unsigned long long v = strtoull(cursor, &end, 0);
            if (end == cursor) break;
            g_cpuid_extra_rvas[g_cpuid_extra_count++] = (uint32_t)v;
            cursor = end;
        }
    }
    size_t installed = 0;
    size_t total = sizeof(g_cpuid_trap_rvas) / sizeof(g_cpuid_trap_rvas[0]);
    if (use_base) {
        for (size_t i = 0; i < total; ++i)
            patch_cpuid_rva(g_cpuid_trap_rvas[i], &installed);
    }
    for (size_t i = 0; i < g_cpuid_extra_count; ++i)
        patch_cpuid_rva(g_cpuid_extra_rvas[i], &installed);
    g_cpuid_traps_installed = 1;
    fprintf(stderr, "[CPUID_TRAP_SETUP] installed=%zu base_total=%zu"
                    " extra_total=%zu mode=native\n",
            installed, total, g_cpuid_extra_count);
}

static void install_cpuid_traps(void) {
    const char* deferred = getenv("LWK_CPUID_UD2_AFTER_STUB");
    if (deferred && *deferred) {
        long n = strtol(deferred, NULL, 0);
        if (n > 0) {
            g_cpuid_deferred_after_stub = (int)n;
            fprintf(stderr, "[CPUID_TRAP_SETUP] deferred_after_stub=%ld\n",
                    n);
            return;
        }
    }
    install_cpuid_ud2_patches();
}

static void cpuid_emu_for_rip(uintptr_t rip, ULONG leaf, ULONG subleaf,
                              ULONG out[4]) {
    const char* env = getenv("LWK_CPUID_HOST_GRFN1");
    if (env && *env && strcmp(env, "0") != 0 && g_image_base &&
        rip >= g_image_base + 0x21d000 &&
        rip < g_image_base + 0x6d29000) {
        lwk_cpuid_host(leaf, subleaf, out);
        return;
    }
    lwk_cpuid_raptorlake(leaf, subleaf, out);
}

static int emulate_cpuid_trap(ucontext_t* context) {
    if (!context || !g_cpuid_traps_installed || !g_image_base) return 0;
    greg_t* raw = context->uc_mcontext.gregs;
    uintptr_t rip = (uintptr_t)raw[REG_RIP];
    if (rip < g_image_base || rip >= g_image_end) return 0;
    uint32_t rva = (uint32_t)(rip - g_image_base);
    int match = 0;
    int is_extra = 0;
    for (size_t i = 0;
         i < sizeof(g_cpuid_trap_rvas) / sizeof(g_cpuid_trap_rvas[0]); ++i)
        if (g_cpuid_trap_rvas[i] == rva) { match = 1; break; }
    if (!match) {
        for (size_t i = 0; i < g_cpuid_extra_count; ++i)
            if (g_cpuid_extra_rvas[i] == rva) {
                match = 1;
                is_extra = 1;
                break;
            }
    }
    if (!match) return 0;
    ULONG leaf = (ULONG)raw[REG_RAX];
    ULONG subleaf = (ULONG)raw[REG_RCX];
    ULONG regs[4] = {0, 0, 0, 0};
    cpuid_emu_for_rip(rip, leaf, subleaf, regs);
    raw[REG_RAX] = (greg_t)regs[0];
    raw[REG_RBX] = (greg_t)regs[1];
    raw[REG_RCX] = (greg_t)regs[2];
    raw[REG_RDX] = (greg_t)regs[3];
    raw[REG_RIP] = (greg_t)(rip + 2);
    ++g_cpuid_emu_count;
    cpuid_emu_note(rip);
    if (is_extra) {
        int seen = 0;
        for (size_t i = 0; i < g_cpuid_extra_seen_count; ++i)
            if (g_cpuid_extra_seen[i] == rva) { seen = 1; break; }
        if (!seen && g_cpuid_extra_seen_count <
                         sizeof(g_cpuid_extra_seen) /
                         sizeof(g_cpuid_extra_seen[0])) {
            g_cpuid_extra_seen[g_cpuid_extra_seen_count++] = rva;
            fprintf(stderr, "[CPUID_EMU_EXTRA] rip=0x%016" PRIXPTR
                            " leaf=0x%08X sub=0x%08X -> eax=0x%08X"
                            " ebx=0x%08X ecx=0x%08X edx=0x%08X\n",
                    rip, leaf, subleaf, regs[0], regs[1], regs[2], regs[3]);
        }
    }
    if (g_cpuid_emu_count <= 16)
        fprintf(stderr, "[CPUID_EMU] rip=0x%016" PRIXPTR
                        " leaf=0x%08X sub=0x%08X -> eax=0x%08X ebx=0x%08X"
                        " ecx=0x%08X edx=0x%08X\n",
                rip, leaf, subleaf, regs[0], regs[1], regs[2], regs[3]);
    return 1;
}

static void native_return_gate_handler(int signal_number, siginfo_t* info,
                                       void* opaque) {
    (void)info;
    if (signal_number == SIGILL && opaque) {
        if (emulate_cpuid_trap((ucontext_t*)opaque)) return;
    }
    if (signal_number != SIGILL || !opaque || !g_native_gate.registered) {
        g_native_gate_error = 1;
        return;
    }
    ucontext_t* context = (ucontext_t*)opaque;
    greg_t* raw = context->uc_mcontext.gregs;
    if ((uint64_t)raw[REG_RIP] != g_native_gate.guest_base ||
        !g_native_context.valid ||
        g_native_context.expected_return_gate != g_native_gate.guest_base) {
        g_native_gate_error = 1;
        return;
    }
    if (lwk_tsc_pin_disarm() != 0) {
        static const char message[] =
            "[RDTSC_PIN_NATIVE] failed to disarm at guest return gate\n";
        ssize_t ignored = write(STDERR_FILENO, message, sizeof(message) - 1);
        (void)ignored;
        _exit(127);
    }
    if (lwk_native_frame_mark_gate(&g_native_frames,
                                   g_native_gate.guest_base,
                                   (uint64_t)raw[REG_RSP]) != LWK_FRAME_OK) {
        g_native_gate_error = 1;
        return;
    }
    g_native_context.return_status = (uint64_t)raw[REG_RAX];
    ++g_native_gate_seen;
    raw[REG_RIP] = (greg_t)g_native_frame->continuation_address;
    raw[REG_RSP] = (greg_t)g_native_context.host_rsp;
    raw[REG_RDI] = (greg_t)(uintptr_t)&g_native_context;
}

static uint64_t post_driver_read_u64(uint64_t guest_va) {
    const void* host = lwk_address_space_translate_read(guest_va, 8);
    if (!host) return UINT64_MAX;
    uint64_t value = 0;
    memcpy(&value, host, sizeof(value));
    return value;
}

static uint32_t post_driver_read_u32(uint64_t guest_va) {
    const void* host = lwk_address_space_translate_read(guest_va, 4);
    if (!host) return UINT32_MAX;
    uint32_t value = 0;
    memcpy(&value, host, sizeof(value));
    return value;
}

static int post_driver_write_guest(uint64_t guest_va, const void* data,
                                   size_t length) {
    if (!guest_va || !data) return 0;
    const uint8_t* src = (const uint8_t*)data;
    while (length) {
        guest_ptr_result_t tr = runtime_guest_to_host(
            guest_va, length, GUEST_ACCESS_WRITE);
        if (!tr.host_ptr) return 0;
        size_t chunk = tr.available_bytes ? tr.available_bytes : length;
        if (chunk > length) chunk = length;
        memcpy(tr.host_ptr, src, chunk);
        guest_va += chunk;
        src += chunk;
        length -= chunk;
    }
    return 1;
}

static int post_driver_zero_guest(uint64_t guest_va, size_t length) {
    if (!guest_va) return 0;
    while (length) {
        guest_ptr_result_t tr = runtime_guest_to_host(
            guest_va, length, GUEST_ACCESS_WRITE);
        if (!tr.host_ptr) return 0;
        size_t chunk = tr.available_bytes ? tr.available_bytes : length;
        if (chunk > length) chunk = length;
        memset(tr.host_ptr, 0, chunk);
        guest_va += chunk;
        length -= chunk;
    }
    return 1;
}

static const uint64_t g_post_monitor_events[6] = {
    UINT64_C(0x1400B4058), UINT64_C(0x1400B4080),
    UINT64_C(0x1400B40A8), UINT64_C(0x1400B40D0),
    UINT64_C(0x1400B40F8), UINT64_C(0x1400B4120),
};

static void post_driver_log_monitor_event(const char* phase, int index) {
    if (index < 0 || index >= 6) return;
    uint64_t event = g_post_monitor_events[index];
    uint32_t signal = post_driver_read_u32(event + 4);
    uint32_t status = post_driver_read_u32(event + 0x1c);
    uint64_t context = post_driver_read_u64(event + 0x20);
    fprintf(stderr,
            "[POST_DRIVER_MONITOR_EVENT] phase=%s index=%d event=0x%016" PRIX64
            " signal=%u status=0x%08X context=0x%016" PRIX64 "\n",
            phase, index, event, signal, status, context);
}

static void post_driver_log_scan_ring_at(const char* phase, const char* label,
                                         uint64_t base) {
    unsigned used = 0;
    for (unsigned i = 0; i < 32; ++i) {
        uint64_t slot = base + (uint64_t)i * 0x20u;
        uint64_t q0 = post_driver_read_u64(slot);
        uint64_t q1 = post_driver_read_u64(slot + 8);
        uint64_t q2 = post_driver_read_u64(slot + 0x10);
        uint64_t q3 = post_driver_read_u64(slot + 0x18);
        if (!q0 && !q1 && !q2 && !q3) continue;
        ++used;
        if (used <= 8) {
            fprintf(stderr,
                    "[POST_DRIVER_%s_SCAN_SLOT] phase=%s index=%u"
                    " q0=0x%016" PRIX64 " q1=0x%016" PRIX64
                    " q2=0x%016" PRIX64 " q3=0x%016" PRIX64 "\n",
                    label, phase, i, q0, q1, q2, q3);
        }
    }
    fprintf(stderr, "[POST_DRIVER_%s_SCAN_RING] phase=%s used=%u\n", label,
            phase, used);
}

static void post_driver_log_scan_ring(const char* phase) {
    post_driver_log_scan_ring_at(phase, "", UINT64_C(0x1400B36E8));
    post_driver_log_scan_ring_at(phase, "THREAD", UINT64_C(0x1400B3AF0));
}

static void post_driver_write_utf16(uint64_t guest_va, size_t capacity_chars,
                                    const char* text) {
    if (!guest_va || !text) return;
    size_t len = strlen(text);
    if (len + 1 > capacity_chars) len = capacity_chars - 1;
    for (size_t i = 0; i <= len; ++i) {
        uint16_t ch = i < len ? (uint16_t)(uint8_t)text[i] : 0;
        (void)post_driver_write_guest(guest_va + i * 2, &ch, sizeof(ch));
    }
}

static void post_driver_register_synthetic_vgc_image(void);

static int synth_riot_header_enabled(void) {
    const char* v = getenv("LWK_SYNTH_PROCESS_RIOT_HEADER");
    return !v || !*v || strcmp(v, "0") != 0;
}

static uint64_t post_driver_alloc_synthetic_process(const char* image_name,
                                                    uint64_t pid) {
    uint64_t process = (uint64_t)(uintptr_t)ExAllocatePoolWithTag(
        0, 0x1000, 0x43524F50u);
    if (!process) return 0;
    (void)post_driver_zero_guest(process, 0x1000);
    uint64_t section_base = UINT64_C(0x140000000);
    if (synth_riot_header_enabled()) {
        post_driver_register_synthetic_vgc_image();
        uint64_t image = (uint64_t)(uintptr_t)ExAllocatePoolWithTag(
            0, 0x1000, 0x474D4952u); /* 'RIMG' */
        if (image) {
            (void)post_driver_zero_guest(image, 0x1000);
            const uint8_t dos[0x20] = {
                'M','Z',0x90,0x00,0x03,0x00,0x00,0x00,
                0x04,0x00,0x00,0x00,0xff,0xff,'R','I',
                'O','T',0x00,0x00,0x07,0x14,0x03,0xba,
                0x40,0x00,0x00,0x00,0x00,0x00,0x00,0x00
            };
            (void)post_driver_write_guest(image, dos, sizeof(dos));
            uint32_t pe_off = 0x80;
            const uint8_t pe_sig[4] = { 'P', 'E', 0, 0 };
            (void)post_driver_write_guest(image + 0x3c, &pe_off, 4);
            (void)post_driver_write_guest(image + pe_off, pe_sig, 4);
            section_base = image;
        }
    }
    uint64_t unique_pid = pid;
    uint32_t active_threads = 1;
    uint64_t session = (uint64_t)(uintptr_t)ExAllocatePoolWithTag(
        0, 0x20, 0x53534553u);
    if (session) {
        (void)post_driver_zero_guest(session, 0x20);
        uint32_t session_id = 1;
        (void)post_driver_write_guest(session + 8, &session_id,
                                      sizeof(session_id));
        (void)post_driver_write_guest(process + 0x2e8, &session,
                                      sizeof(session));
    }
    (void)post_driver_write_guest(process + 0x1d0, &unique_pid, 8);
    (void)post_driver_write_guest(process + 0x2b0, &section_base, 8);
    (void)post_driver_write_guest(process + 0x380, &active_threads, 4);
    size_t name_len = strlen(image_name);
    if (name_len > 15) name_len = 15;
    (void)post_driver_write_guest(process + 0x338, image_name, name_len);
    fprintf(stderr,
            "[POST_DRIVER_SYNTH_PROCESS] guest=0x%016" PRIX64
            " pid=%" PRIu64 " name=%s read_pid=%" PRIu64
            " read_name=%s read_section=0x%016" PRIX64
            " read_session=0x%016" PRIX64 "\n",
            process, pid, image_name,
            post_driver_read_u64(process + 0x1d0),
            (const char*)(lwk_address_space_translate_read(process + 0x338, 1)
                              ? (const char*)lwk_address_space_translate_read(
                                    process + 0x338, 1)
                              : ""),
            post_driver_read_u64(process + 0x2b0),
            post_driver_read_u64(process + 0x2e8));
    return process;
}

static void post_driver_find_pointer(const char* phase, uint64_t value) {
    if (!value) return;
    unsigned hits = 0;
    for (uint64_t addr = UINT64_C(0x1400AF000);
         addr + 8 <= UINT64_C(0x1400C4000); addr += 8) {
        if (post_driver_read_u64(addr) == value) {
            ++hits;
            if (hits <= 8)
                fprintf(stderr,
                        "[POST_DRIVER_PTR_HIT] phase=%s value=0x%016" PRIX64
                        " addr=0x%016" PRIX64 "\n",
                        phase, value, addr);
        }
    }
    fprintf(stderr,
            "[POST_DRIVER_PTR_SCAN] phase=%s value=0x%016" PRIX64
            " hits=%u\n", phase, value, hits);
}

static void post_driver_register_synthetic_vgc_image(void) {
    static int registered = 0;
    if (registered) return;
    registered = 1;
    static uint8_t image[0x2000];
    memset(image, 0, sizeof(image));
    static const uint8_t dos[0x20] = {
        'M','Z',0x90,0x00,0x03,0x00,0x00,0x00,
        0x04,0x00,0x00,0x00,0xff,0xff,'R','I',
        'O','T',0x00,0x00,0x07,0x14,0x03,0xba,
        0x40,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    };
    memcpy(image, dos, sizeof(dos));
    uint32_t pe_off = 0x80;
    memcpy(image + 0x3c, &pe_off, sizeof(pe_off));
    static const uint8_t pe_sig[4] = { 'P','E',0,0 };
    memcpy(image + pe_off, pe_sig, sizeof(pe_sig));
    (void)lwk_file_stub_register_image(
        "\\SystemRoot\\System32\\vgc.exe", image, sizeof(image));
    (void)lwk_file_stub_register_image(
        "\\Device\\HarddiskVolume1\\Windows\\System32\\vgc.exe",
        image, sizeof(image));
    (void)lwk_fs_set_signature_valid_utf8(
        "\\SystemRoot\\System32\\vgc.exe", 1);
    (void)lwk_fs_set_signature_valid_utf8(
        "\\Device\\HarddiskVolume1\\Windows\\System32\\vgc.exe", 1);
    fprintf(stderr,
            "[POST_DRIVER_CLASSIFY_IMAGE] paths=2 size=0x%zX marker=RIOT"
            " signature=valid\n",
            sizeof(image));
}

static void post_driver_probe_classify(void) {
    LWK_GUEST_STACK probe_stack;
    memset(&probe_stack, 0, sizeof(probe_stack));
    if (synth_riot_header_enabled()) post_driver_register_synthetic_vgc_image();
    uint64_t probe_rsp = 0;
    if (lwk_guest_stack_create_owned(&probe_stack, UINT64_C(0x50524F42),
                                     0, 0x100000) == 0)
        probe_rsp = (probe_stack.guest_base + probe_stack.size - 0x200) &
                    ~UINT64_C(0xF);
    uint64_t vgc_process = post_driver_alloc_synthetic_process("vgc.exe", 12);
    uint64_t model_vgc = 0;
    {
        /* model process index 40 (pid 164) when LWK_MODEL_PROCESS_OVERRIDE is set */
        uint64_t pid = 164;
        void* out = NULL;
        if (NT_SUCCESS(PsLookupProcessByProcessId(pid, &out)))
            model_vgc = (uint64_t)(uintptr_t)out;
    }
    uint64_t candidates[3] = { vgc_process, model_vgc, UINT64_C(0) };
    const char* names[3] = { "synth_vgc", "model_pid164", "none" };
    for (int i = 0; i < 3; ++i) {
        if (!candidates[i]) continue;
        uint64_t out_buf = (uint64_t)(uintptr_t)ExAllocatePoolWithTag(
            0, 0x100, 0x434C4153u);
        if (!out_buf) continue;
        (void)post_driver_zero_guest(out_buf, 0x100);
        LWK_GUEST_CALL call1;
        memset(&call1, 0, sizeof(call1));
        call1.entry = UINT64_C(0x140080028);
        call1.rcx = candidates[i];
        call1.rdx = out_buf;
        call1.rsp = probe_rsp;
        int rc1 = lwk_guest_call_msabi(&call1);
        fprintf(stderr,
                "[POST_DRIVER_CLASSIFY] name=%s fn=0x140080028 rc=%d"
                " rax=0x%016" PRIX64 " out0=0x%016" PRIX64
                " out8=0x%016" PRIX64 "\n",
                names[i], rc1, call1.result_rax,
                post_driver_read_u64(out_buf),
                post_driver_read_u64(out_buf + 8));

        (void)post_driver_zero_guest(out_buf, 0x100);
        LWK_GUEST_CALL call2;
        memset(&call2, 0, sizeof(call2));
        call2.entry = UINT64_C(0x14007fdc0);
        call2.rcx = candidates[i];
        call2.rdx = out_buf;
        call2.r8 = out_buf + 0x10;
        call2.rsp = probe_rsp;
        int rc2 = lwk_guest_call_msabi(&call2);
        fprintf(stderr,
                "[POST_DRIVER_CLASSIFY] name=%s fn=0x14007fdc0 rc=%d"
                " rax=0x%016" PRIX64 " out0=0x%016" PRIX64
                " out8=0x%016" PRIX64 " out10=0x%016" PRIX64 "\n",
                names[i], rc2, call2.result_rax,
                post_driver_read_u64(out_buf),
                post_driver_read_u64(out_buf + 8),
                post_driver_read_u64(out_buf + 0x10));
    }
    if (probe_stack.registered) lwk_guest_stack_destroy(&probe_stack);
}

static void post_driver_invoke_callbacks(void) {
    fprintf(stderr,
            "[POST_DRIVER_CALLBACKS] counts process_legacy=%zu process_ex=%zu"
            " thread=%zu image=%zu object=%zu registry=%zu\n",
            lwk_kernel_callbacks_count(6), lwk_kernel_callbacks_count(1),
            lwk_kernel_callbacks_count(2), lwk_kernel_callbacks_count(3),
            lwk_kernel_callbacks_count(4), lwk_kernel_callbacks_count(5));
    post_driver_log_scan_ring("before-callbacks");

    uint64_t vgc_process = post_driver_alloc_synthetic_process("vgc.exe", 12);
    g_post_driver_vgc_process = vgc_process;
    uint64_t val_process = post_driver_alloc_synthetic_process(
        "VALORANT-Win64-Shipping.exe", 16);
    const char* callback_pid_env = getenv("LWK_POST_DRIVER_CALLBACK_PID");
    uint64_t callback_pid = (callback_pid_env && *callback_pid_env)
        ? strtoull(callback_pid_env, NULL, 0) : 12;
    const char* callback_image_env = getenv("LWK_POST_DRIVER_CALLBACK_IMAGE");
    const char* load_image_name = (callback_image_env && *callback_image_env)
        ? callback_image_env : "\\SystemRoot\\System32\\loader.exe";
    uint64_t result = 0;
    int rc = 0;

    /* Legacy process notify: ParentId, ProcessId, Create. */
    rc = lwk_kernel_callbacks_invoke_kind(6, 4, 12, 1, 0, &result);
    fprintf(stderr,
            "[POST_DRIVER_CALLBACK_RESULT] kind=6 invoked=%d result=0x%016"
            PRIX64 " flags=0x%08X\n", rc, result,
            post_driver_read_u32(UINT64_C(0x1400B36D8)));

    /* Extended process notify: EPROCESS, ProcessId, PS_CREATE_NOTIFY_INFO. */
    if (vgc_process) {
        uint64_t info = (uint64_t)(uintptr_t)ExAllocatePoolWithTag(
            0, 0x100, 0x4E435450u);
        if (info) {
            (void)post_driver_zero_guest(info, 0x100);
            uint64_t size = 0x48;
            uint32_t flags = 1;
            uint64_t parent = 4;
            uint64_t creating_process = 4;
            uint64_t creating_thread = 0x800;
            uint64_t image_name = info + 0x60;
            uint64_t image_buffer = info + 0x80;
            uint32_t image_length = 14;
            uint32_t image_maximum = 16;
            uint16_t image_text[8] = { 'v','g','c','.','e','x','e', 0 };
            (void)post_driver_write_guest(info + 0x00, &size, 8);
            (void)post_driver_write_guest(info + 0x08, &flags, 4);
            (void)post_driver_write_guest(info + 0x10, &parent, 8);
            (void)post_driver_write_guest(info + 0x18, &creating_process, 8);
            (void)post_driver_write_guest(info + 0x20, &creating_thread, 8);
            (void)post_driver_write_guest(info + 0x30, &image_name, 8);
            (void)post_driver_write_guest(image_name + 0, &image_length, 2);
            (void)post_driver_write_guest(image_name + 2, &image_maximum, 2);
            (void)post_driver_write_guest(image_name + 8, &image_buffer, 8);
            (void)post_driver_write_guest(image_buffer, image_text,
                                          sizeof(image_text));
            rc = lwk_kernel_callbacks_invoke_kind(1, vgc_process, 12, info, 0,
                                                  &result);
            fprintf(stderr,
                    "[POST_DRIVER_CALLBACK_RESULT] kind=1 invoked=%d"
                    " result=0x%016" PRIX64 " flags=0x%08X\n", rc, result,
                    post_driver_read_u32(UINT64_C(0x1400B36D8)));
        }
    }
    if (val_process) {
        rc = lwk_kernel_callbacks_invoke_kind(1, val_process, 16, 0, 0,
                                              &result);
        fprintf(stderr,
                "[POST_DRIVER_CALLBACK_RESULT] kind=1(exit) invoked=%d"
                " result=0x%016" PRIX64 " flags=0x%08X\n", rc, result,
                post_driver_read_u32(UINT64_C(0x1400B36D8)));
    }

    /* Thread notify: ProcessId, ThreadId, Create.  Give the synthetic thread
     * the synthetic vgc.exe EPROCESS so the callback sees a consistent pair. */
    uint64_t thread_out_guest = (uint64_t)(uintptr_t)ExAllocatePoolWithTag(
        0, 8, 0x4D485452u);
    uint64_t ethread = 0;
    if (thread_out_guest) {
        (void)post_driver_zero_guest(thread_out_guest, 8);
        (void)PsLookupThreadByThreadId(
            (uint64_t)0x800, (void*)(uintptr_t)thread_out_guest);
        ethread = post_driver_read_u64(thread_out_guest);
        if (ethread && vgc_process)
            (void)post_driver_write_guest(ethread + 0x220, &vgc_process, 8);
    }
    fprintf(stderr,
            "[POST_DRIVER_CALLBACK_THREAD] ethread=0x%016" PRIX64
            " process=0x%016" PRIX64 "\n", ethread, vgc_process);
    rc = lwk_kernel_callbacks_invoke_kind(2, 12, 0x800, 1, 0, &result);
    fprintf(stderr,
            "[POST_DRIVER_CALLBACK_RESULT] kind=2 invoked=%d result=0x%016"
            PRIX64 " flags=0x%08X\n", rc, result,
            post_driver_read_u32(UINT64_C(0x1400B36D8)));

    /* Load-image notify: FullImageName, ProcessId, IMAGE_INFO. */
    {
        uint64_t name_info = (uint64_t)(uintptr_t)ExAllocatePoolWithTag(
            0, 0x100, 0x4D47494Cu);
        uint64_t image_info = (uint64_t)(uintptr_t)ExAllocatePoolWithTag(
            0, 0x40, 0x494D4749u);
        if (name_info && image_info) {
            (void)post_driver_zero_guest(name_info, 0x100);
            (void)post_driver_zero_guest(image_info, 0x40);
            uint64_t image_base = UINT64_C(0x140000000);
            uint64_t image_size = UINT64_C(0x100000);
            uint32_t properties = 0;
            (void)post_driver_write_guest(image_info + 0x00, &properties, 4);
            (void)post_driver_write_guest(image_info + 0x08, &image_base, 8);
            (void)post_driver_write_guest(image_info + 0x18, &image_size, 8);
            const char* all_images_env = getenv("LWK_POST_DRIVER_CALLBACK_ALL_IMAGES");
            const char* candidate_images[] = {
                "\\SystemRoot\\System32\\gamingservices.exe",
                "\\SystemRoot\\System32\\WmiPrvSE.exe",
                "\\SystemRoot\\System32\\loader.exe",
                "\\SystemRoot\\System32\\RiotClientServices.exe",
            };
            int candidate_count = (all_images_env && *all_images_env) ? 4 : 1;
            for (int ci = 0; ci < candidate_count; ++ci) {
                const char* full_path = (candidate_count > 1)
                    ? candidate_images[ci] : load_image_name;
                uint16_t length = (uint16_t)(strlen(full_path) * 2);
                uint16_t maximum = (uint16_t)(length + 2);
                uint64_t buffer_va = name_info + 0x40;
                (void)post_driver_zero_guest(name_info, 0x80);
                (void)post_driver_write_guest(name_info + 0, &length, 2);
                (void)post_driver_write_guest(name_info + 2, &maximum, 2);
                (void)post_driver_write_guest(name_info + 8, &buffer_va, 8);
                post_driver_write_utf16(buffer_va, 64, full_path);
                rc = lwk_kernel_callbacks_invoke_kind(3, name_info, callback_pid,
                                                      image_info, 0, &result);
                fprintf(stderr,
                        "[POST_DRIVER_CALLBACK_RESULT] kind=3 image=%s invoked=%d"
                        " result=0x%016" PRIX64 " flags=0x%08X\n",
                        full_path, rc, result,
                        post_driver_read_u32(UINT64_C(0x1400B36D8)));
                post_driver_log_scan_ring("after-image");
            }
        }
    }

    const char* cb_matrix_env = getenv("LWK_POST_DRIVER_CALLBACK_MATRIX");
    if (cb_matrix_env && *cb_matrix_env) {
        static const char* image_names[] = {
            "\\SystemRoot\\System32\\vgc.exe",
            "\\SystemRoot\\System32\\drivers\\vgk.sys",
            "\\SystemRoot\\System32\\VALORANT-Win64-Shipping.exe",
            "\\SystemRoot\\System32\\League of Legends.exe",
            "\\SystemRoot\\System32\\gamingservices.exe",
            "\\SystemRoot\\System32\\WmiPrvSE.exe",
            "\\SystemRoot\\System32\\RiotClientServices.exe",
            "\\SystemRoot\\System32\\vgtray.exe",
        };
        if (vgc_process) {
            rc = lwk_kernel_callbacks_invoke_kind(1, vgc_process, 12, 0, 0,
                                                  &result);
            fprintf(stderr,
                    "[POST_DRIVER_CALLBACK_RESULT] matrix=kind1_vgc_exit"
                    " invoked=%d result=0x%016" PRIX64 " flags=0x%08X\n",
                    rc, result,
                    post_driver_read_u32(UINT64_C(0x1400B36D8)));
        }
        if (val_process) {
            uint64_t minfo = (uint64_t)(uintptr_t)ExAllocatePoolWithTag(
                0, 0x100, 0x4E435450u);
            if (minfo) {
                (void)post_driver_zero_guest(minfo, 0x100);
                uint64_t size = 0x48;
                uint32_t flags = 1;
                uint64_t parent = 4;
                uint64_t creating_process = 4;
                uint64_t creating_thread = 0x800;
                uint64_t image_name = minfo + 0x60;
                uint64_t image_buffer = minfo + 0x80;
                const char* vn = "VALORANT-Win64-Shipping.exe";
                uint32_t image_length = (uint32_t)(strlen(vn) * 2);
                uint32_t image_maximum = image_length + 2;
                uint16_t image_text[64];
                memset(image_text, 0, sizeof(image_text));
                for (size_t ci = 0; vn[ci] && ci < 63; ++ci)
                    image_text[ci] = (uint16_t)(unsigned char)vn[ci];
                (void)post_driver_write_guest(minfo + 0x00, &size, 8);
                (void)post_driver_write_guest(minfo + 0x08, &flags, 4);
                (void)post_driver_write_guest(minfo + 0x10, &parent, 8);
                (void)post_driver_write_guest(minfo + 0x18, &creating_process,
                                              8);
                (void)post_driver_write_guest(minfo + 0x20, &creating_thread,
                                              8);
                (void)post_driver_write_guest(minfo + 0x30, &image_name, 8);
                (void)post_driver_write_guest(image_name + 0, &image_length,
                                              2);
                (void)post_driver_write_guest(image_name + 2, &image_maximum,
                                              2);
                (void)post_driver_write_guest(image_name + 8, &image_buffer,
                                              8);
                (void)post_driver_write_guest(image_buffer, image_text,
                                              sizeof(image_text));
                rc = lwk_kernel_callbacks_invoke_kind(1, val_process, 16,
                                                      minfo, 0, &result);
                fprintf(stderr,
                        "[POST_DRIVER_CALLBACK_RESULT] matrix=kind1_val_create"
                        " invoked=%d result=0x%016" PRIX64 " flags=0x%08X\n",
                        rc, result,
                        post_driver_read_u32(UINT64_C(0x1400B36D8)));
            }
        }
        for (int pi = 0; pi < 2; ++pi) {
            uint64_t p = pi ? val_process : vgc_process;
            uint64_t pid = pi ? 16 : 12;
            if (!p) continue;
            for (int create = 1; create >= 0; --create) {
                rc = lwk_kernel_callbacks_invoke_kind(
                    6, 4, pid, (uint64_t)create, 0, &result);
                fprintf(stderr,
                        "[POST_DRIVER_CALLBACK_RESULT] matrix=kind6 pid=%" PRIu64
                        " create=%d invoked=%d result=0x%016" PRIX64
                        " flags=0x%08X\n",
                        pid, create, rc, result,
                        post_driver_read_u32(UINT64_C(0x1400B36D8)));
                rc = lwk_kernel_callbacks_invoke_kind(
                    2, pid, 0x800 + (uint64_t)pi, (uint64_t)create, 0,
                    &result);
                fprintf(stderr,
                        "[POST_DRIVER_CALLBACK_RESULT] matrix=kind2 pid=%" PRIu64
                        " create=%d invoked=%d result=0x%016" PRIX64
                        " flags=0x%08X\n",
                        pid, create, rc, result,
                        post_driver_read_u32(UINT64_C(0x1400B36D8)));
            }
        }
        uint64_t mname = (uint64_t)(uintptr_t)ExAllocatePoolWithTag(
            0, 0x100, 0x4D47494Cu);
        uint64_t mimage = (uint64_t)(uintptr_t)ExAllocatePoolWithTag(
            0, 0x40, 0x494D4749u);
        if (mname && mimage &&
            lwk_kernel_callbacks_count(3) > 0) {
            for (size_t ii = 0;
                 ii < sizeof(image_names) / sizeof(image_names[0]); ++ii) {
                (void)post_driver_zero_guest(mname, 0x100);
                (void)post_driver_zero_guest(mimage, 0x40);
                uint64_t image_base = UINT64_C(0x140000000);
                uint64_t image_size = UINT64_C(0x100000);
                uint32_t properties = 0;
                (void)post_driver_write_guest(mimage + 0x00, &properties, 4);
                (void)post_driver_write_guest(mimage + 0x08, &image_base, 8);
                (void)post_driver_write_guest(mimage + 0x18, &image_size, 8);
                const char* full_path = image_names[ii];
                uint16_t length = (uint16_t)(strlen(full_path) * 2);
                uint16_t maximum = (uint16_t)(length + 2);
                uint64_t buffer_va = mname + 0x40;
                (void)post_driver_write_guest(mname + 0, &length, 2);
                (void)post_driver_write_guest(mname + 2, &maximum, 2);
                (void)post_driver_write_guest(mname + 8, &buffer_va, 8);
                post_driver_write_utf16(buffer_va, 64, full_path);
                rc = lwk_kernel_callbacks_invoke_kind(3, mname, callback_pid,
                                                      mimage, 0, &result);
                fprintf(stderr,
                        "[POST_DRIVER_CALLBACK_RESULT] matrix=kind3 image=%s"
                        " invoked=%d result=0x%016" PRIX64
                        " flags=0x%08X\n",
                        full_path, rc, result,
                        post_driver_read_u32(UINT64_C(0x1400B36D8)));
            }
        }
    }

    const char* ext_cb_env = getenv("LWK_POST_DRIVER_INVOKE_EXT_CALLBACKS");
    if (ext_cb_env && *ext_cb_env) {
        uint64_t ext_result = 0;
        fprintf(stderr, "[POST_DRIVER_EXT_CALLBACKS] begin vgc=0x%016" PRIX64
                        " ethread=0x%016" PRIX64 "\n",
                vgc_process, ethread);
        for (uint64_t operation = 1; operation <= 2; ++operation) {
            int inv = lwk_kernel_callbacks_invoke_ob(
                operation, vgc_process, 0, 0x1FFFFF, 0, &ext_result);
            fprintf(stderr,
                    "[POST_DRIVER_EXT_CALLBACK_RESULT] phase=ob_pre"
                    " operation=%" PRIu64 " object=0x%016" PRIX64
                    " invoked=%d result=0x%016" PRIX64 "\n",
                    operation, vgc_process, inv, ext_result);
            inv = lwk_kernel_callbacks_invoke_ob(
                operation, vgc_process, 0, 0x1FFFFF, 1, &ext_result);
            fprintf(stderr,
                    "[POST_DRIVER_EXT_CALLBACK_RESULT] phase=ob_post"
                    " operation=%" PRIu64 " object=0x%016" PRIX64
                    " invoked=%d result=0x%016" PRIX64 "\n",
                    operation, vgc_process, inv, ext_result);
            if (ethread) {
                inv = lwk_kernel_callbacks_invoke_ob(
                    operation, ethread, 0, 0x1FFFFF, 0, &ext_result);
                fprintf(stderr,
                        "[POST_DRIVER_EXT_CALLBACK_RESULT] phase=ob_pre"
                        " operation=%" PRIu64 " object=0x%016" PRIX64
                        " invoked=%d result=0x%016" PRIX64 "\n",
                        operation, ethread, inv, ext_result);
                inv = lwk_kernel_callbacks_invoke_ob(
                    operation, ethread, 0, 0x1FFFFF, 1, &ext_result);
                fprintf(stderr,
                        "[POST_DRIVER_EXT_CALLBACK_RESULT] phase=ob_post"
                        " operation=%" PRIu64 " object=0x%016" PRIX64
                        " invoked=%d result=0x%016" PRIX64 "\n",
                        operation, ethread, inv, ext_result);
            }
        }
        uint64_t cm_info = (uint64_t)(uintptr_t)ExAllocatePoolWithTag(
            0, 0x200, 0x434D496Eu);
        if (cm_info) {
            uint8_t zero[0x200];
            memset(zero, 0, sizeof(zero));
            (void)guest_ptr_write(cm_info, zero, sizeof(zero));
            static const uint32_t default_classes[] = {
                0, 1, 2, 3, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
                20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31
            };
            const char* classes_env =
                getenv("LWK_POST_DRIVER_EXT_CALLBACK_CLASSES");
            if (classes_env && *classes_env) {
                const char* cursor = classes_env;
                while (*cursor) {
                    char* end = NULL;
                    unsigned long cls = strtoul(cursor, &end, 0);
                    if (end == cursor) break;
                    fprintf(stderr,
                            "[POST_DRIVER_EXT_CALLBACK_RESULT] phase=cm"
                            " class=0x%lX\n", cls);
                    int inv = lwk_kernel_callbacks_invoke_cm(
                        cls, cm_info, &ext_result);
                    fprintf(stderr,
                            "[POST_DRIVER_EXT_CALLBACK_RESULT] phase=cm_done"
                            " class=0x%lX invoked=%d result=0x%016" PRIX64 "\n",
                            cls, inv, ext_result);
                    cursor = end;
                    while (*cursor == ',' || *cursor == ' ')
                        ++cursor;
                }
            } else {
                for (size_t ci = 0;
                     ci < sizeof(default_classes) / sizeof(default_classes[0]);
                     ++ci) {
                    uint32_t cls = default_classes[ci];
                    fprintf(stderr,
                            "[POST_DRIVER_EXT_CALLBACK_RESULT] phase=cm"
                            " class=0x%X\n", cls);
                    int inv = lwk_kernel_callbacks_invoke_cm(
                        cls, cm_info, &ext_result);
                    fprintf(stderr,
                            "[POST_DRIVER_EXT_CALLBACK_RESULT] phase=cm_done"
                            " class=0x%X invoked=%d result=0x%016" PRIX64 "\n",
                            cls, inv, ext_result);
                }
            }
        }
        fprintf(stderr, "[POST_DRIVER_EXT_CALLBACKS] end\n");
    }

    const char* ex_cb_env = getenv("LWK_POST_DRIVER_INVOKE_EX_CALLBACKS");
    if (ex_cb_env && *ex_cb_env) {
        uint64_t ex_result = 0;
        static const uint64_t ex_values[] = {
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0xFFFFFFFFFFFFFFFFULL
        };
        uint64_t ex_info = (uint64_t)(uintptr_t)ExAllocatePoolWithTag(
            0, 0x100, 0x4558494Eu);
        if (ex_info) {
            uint8_t zero[0x100];
            memset(zero, 0, sizeof(zero));
            (void)guest_ptr_write(ex_info, zero, sizeof(zero));
        }
        int inv = lwk_kernel_callbacks_invoke_ex(0, 0, &ex_result);
        fprintf(stderr,
                "[POST_DRIVER_EXT_CALLBACK_RESULT] phase=ex arg1=0 arg2=0"
                " invoked=%d result=0x%016" PRIX64 "\n",
                inv, ex_result);
        for (size_t vi = 0;
             vi < sizeof(ex_values) / sizeof(ex_values[0]); ++vi) {
            inv = lwk_kernel_callbacks_invoke_ex(ex_values[vi], 0,
                                                 &ex_result);
            fprintf(stderr,
                    "[POST_DRIVER_EXT_CALLBACK_RESULT] phase=ex"
                    " arg1=0x%" PRIX64 " arg2=0 invoked=%d result=0x%016"
                    PRIX64 "\n",
                    ex_values[vi], inv, ex_result);
            inv = lwk_kernel_callbacks_invoke_ex(0, ex_values[vi],
                                                 &ex_result);
            fprintf(stderr,
                    "[POST_DRIVER_EXT_CALLBACK_RESULT] phase=ex"
                    " arg1=0 arg2=0x%" PRIX64 " invoked=%d result=0x%016"
                    PRIX64 "\n",
                    ex_values[vi], inv, ex_result);
            if (ex_info) {
                inv = lwk_kernel_callbacks_invoke_ex(ex_values[vi], ex_info,
                                                     &ex_result);
                fprintf(stderr,
                        "[POST_DRIVER_EXT_CALLBACK_RESULT] phase=ex"
                        " arg1=0x%" PRIX64 " arg2=info invoked=%d"
                        " result=0x%016" PRIX64 "\n",
                        ex_values[vi], inv, ex_result);
            }
        }
    }

    post_driver_log_scan_ring("after-callbacks");
    post_driver_find_pointer("after-callbacks", vgc_process);
    post_driver_find_pointer("after-callbacks", val_process);
    post_driver_find_pointer("after-callbacks", UINT64_C(0xFFFF9000002AE000));
}

static int post_driver_parse_env_pair_u64(const char* name,
                                          uint64_t* out0, uint64_t* out1,
                                          int base) {
    const char* v = getenv(name);
    if (!v || !*v || !out0 || !out1) return 0;
    char* end = NULL;
    unsigned long long a = strtoull(v, &end, base);
    if (end == v) return 0;
    unsigned long long b = a;
    while (*end == ' ' || *end == '\t') ++end;
    if (*end == ',') {
        const char* second = end + 1;
        char* end2 = NULL;
        unsigned long long parsed = strtoull(second, &end2, base);
        if (end2 != second) b = parsed;
    }
    *out0 = (uint64_t)a;
    *out1 = (uint64_t)b;
    return 1;
}

static void post_driver_inject_scan_ring(void) {
    uint64_t vgc_process = post_driver_alloc_synthetic_process("vgc.exe", 0x200);
    uint64_t val_process = post_driver_alloc_synthetic_process(
        "VALORANT-Win64-Shipping.exe", 0x204);
    uint64_t slot0 = UINT64_C(0x1400B36E8);
    uint64_t slot1 = slot0 + 0x20;
    uint64_t age_ms[2] = {0, 0};
    uint64_t timestamps[2] = {0, 0};
    uint64_t flags[2] = {0x18, 0x18};
    int age_set = post_driver_parse_env_pair_u64(
        "LWK_POST_DRIVER_INJECT_RING_AGE_MS", &age_ms[0], &age_ms[1], 10);
    int ts_set = post_driver_parse_env_pair_u64(
        "LWK_POST_DRIVER_INJECT_RING_TIMESTAMP", &timestamps[0],
        &timestamps[1], 0);
    int flags_set = post_driver_parse_env_pair_u64(
        "LWK_POST_DRIVER_INJECT_RING_FLAGS", &flags[0], &flags[1], 0);
    uint64_t now_100ns = post_driver_read_u64(UINT64_C(0xFFFFF78000000014));
    if (now_100ns == UINT64_MAX) now_100ns = 0;
    for (unsigned i = 0; i < 2; ++i) {
        if (ts_set) continue;
        if (!age_set) {
            timestamps[i] = 0;
            continue;
        }
        uint64_t delta = age_ms[i] > UINT64_MAX / 10000
                             ? UINT64_MAX
                             : age_ms[i] * UINT64_C(10000);
        timestamps[i] = now_100ns > delta ? now_100ns - delta : 0;
    }
    if (!flags_set) {
        flags[0] = 0x18;
        flags[1] = 0x18;
    }
    if (vgc_process) {
        uint16_t type = 7;
        uint32_t reason = 0x122;
        uint32_t sub_record = (uint32_t)flags[0];
        (void)post_driver_zero_guest(slot0, 0x20);
        (void)post_driver_write_guest(slot0 + 0, &type, 2);
        (void)post_driver_write_guest(slot0 + 8, &reason, 4);
        (void)post_driver_write_guest(slot0 + 0x0c, &sub_record, 4);
        (void)post_driver_write_guest(slot0 + 0x10, &vgc_process, 8);
        (void)post_driver_write_guest(slot0 + 0x18, &timestamps[0], 8);
    }
    if (val_process) {
        uint16_t type = 6;
        uint32_t reason = 0x1FDF;
        uint32_t sub_record = (uint32_t)flags[1];
        (void)post_driver_zero_guest(slot1, 0x20);
        (void)post_driver_write_guest(slot1 + 0, &type, 2);
        (void)post_driver_write_guest(slot1 + 8, &reason, 4);
        (void)post_driver_write_guest(slot1 + 0x0c, &sub_record, 4);
        (void)post_driver_write_guest(slot1 + 0x10, &val_process, 8);
        (void)post_driver_write_guest(slot1 + 0x18, &timestamps[1], 8);
    }
    fprintf(stderr,
            "[POST_DRIVER_RING_INJECT] vgc_process=0x%016" PRIX64
            " val_process=0x%016" PRIX64
            " flags0=0x%08X flags1=0x%08X"
            " age_ms0=%" PRIu64 " age_ms1=%" PRIu64
            " stamp0=0x%016" PRIX64 " stamp1=0x%016" PRIX64
            " kuser_0x14=0x%016" PRIX64 " age_env=%d ts_env=%d flags_env=%d\n",
            vgc_process, val_process, (unsigned)flags[0], (unsigned)flags[1],
            age_ms[0], age_ms[1], timestamps[0], timestamps[1], now_100ns,
            age_set, ts_set, flags_set);
    post_driver_log_scan_ring("after-ring-inject");
}

static void post_driver_signal_monitor_event(int index) {
    if (index < 0 || index >= 6) return;
    uint64_t event = g_post_monitor_events[index];
    uint64_t context = 0;
    if (index != 0) {
        context = (uint64_t)(uintptr_t)ExAllocatePoolWithTag(
            0, 0x1000, 0x58544350u);
        if (context) {
            (void)post_driver_zero_guest(context, 0x1000);
            uint32_t request_length = 0x40u;
            (void)post_driver_write_guest(context, &request_length,
                                          sizeof(request_length));
            (void)post_driver_write_guest(event + 0x20, &context,
                                          sizeof(context));
            uint32_t zero_status = 0;
            (void)post_driver_write_guest(event + 0x1c, &zero_status,
                                          sizeof(zero_status));
        }
    }
    int32_t previous = KeSetEvent((void*)(uintptr_t)event, 1, 0);
    fprintf(stderr,
            "[POST_DRIVER_EVENT_SIGNAL] index=%d event=0x%016" PRIX64
            " context=0x%016" PRIX64 " previous_state=%d\n",
            index, event, context, (int)previous);
    post_driver_log_monitor_event("after-signal", index);
}

#define POST_DRIVER_LBR_CTX_BASE UINT64_C(0x1400BF4D0)
#define POST_DRIVER_LBR_CTX_LEN 0x80u
#define POST_DRIVER_LBR_GLOBAL_BASE UINT64_C(0x1400C2FD0)
#define POST_DRIVER_LBR_GLOBAL_LEN 0x660u
#define POST_DRIVER_LBR_SNAPSHOT_QWORDS \
    ((POST_DRIVER_LBR_CTX_LEN + POST_DRIVER_LBR_GLOBAL_LEN) / 8u)

static void post_driver_lbr_snapshot(const char* phase) {
    static uint64_t prev[POST_DRIVER_LBR_SNAPSHOT_QWORDS];
    static int have_prev = 0;
    uint64_t cur[POST_DRIVER_LBR_SNAPSHOT_QWORDS];
    size_t index = 0;
    for (uint64_t off = 0; off < POST_DRIVER_LBR_CTX_LEN; off += 8)
        cur[index++] = post_driver_read_u64(POST_DRIVER_LBR_CTX_BASE + off);
    for (uint64_t off = 0; off < POST_DRIVER_LBR_GLOBAL_LEN; off += 8)
        cur[index++] = post_driver_read_u64(POST_DRIVER_LBR_GLOBAL_BASE + off);
    fprintf(stderr,
            "[POST_DRIVER_LBR_STATE] phase=%s"
            " ctx00=0x%016" PRIX64 " ctx08=0x%016" PRIX64
            " ctx10=0x%016" PRIX64 " ctx18=0x%016" PRIX64
            " ctx20=0x%016" PRIX64 " ctx28=0x%016" PRIX64
            " ctx30=0x%016" PRIX64 " ctx38=0x%016" PRIX64
            " ring1=0x%016" PRIX64 " ring2=0x%016" PRIX64
            " ring1_alias=0x%016" PRIX64 " ring2_alias=0x%016" PRIX64
            " count1=0x%016" PRIX64 " entry1=0x%016" PRIX64
            " count2=0x%016" PRIX64 " entry2=0x%016" PRIX64
            " lockA=0x%016" PRIX64 " lockB=0x%016" PRIX64
            " lockC=0x%016" PRIX64 " vendor=0x%016" PRIX64
            " lockB3AE8=0x%016" PRIX64 "\n",
            phase, cur[0], cur[1], cur[2], cur[3], cur[4], cur[5], cur[6],
            cur[7],
            post_driver_read_u64(UINT64_C(0x1400C3530)),
            post_driver_read_u64(UINT64_C(0x1400C3538)),
            post_driver_read_u64(UINT64_C(0x1400C35B8)),
            post_driver_read_u64(UINT64_C(0x1400C35E8)),
            post_driver_read_u64(UINT64_C(0x1400C35D0)),
            post_driver_read_u64(UINT64_C(0x1400C35D8)),
            post_driver_read_u64(UINT64_C(0x1400C3600)),
            post_driver_read_u64(UINT64_C(0x1400C3608)),
            post_driver_read_u64(UINT64_C(0x1400C2FE8)),
            post_driver_read_u64(UINT64_C(0x1400C35E0)),
            post_driver_read_u64(UINT64_C(0x1400C3610)),
            post_driver_read_u64(UINT64_C(0x1400C3558)),
            post_driver_read_u64(UINT64_C(0x1400B3AE8)));
    if (have_prev) {
        unsigned shown = 0;
        for (size_t i = 0; i < index; ++i) {
            if (cur[i] == prev[i]) continue;
            uint64_t addr = i < (POST_DRIVER_LBR_CTX_LEN / 8u)
                                ? POST_DRIVER_LBR_CTX_BASE + i * 8u
                                : POST_DRIVER_LBR_GLOBAL_BASE +
                                      (i - POST_DRIVER_LBR_CTX_LEN / 8u) * 8u;
            if (shown < 24)
                fprintf(stderr,
                        "[POST_DRIVER_LBR_DIFF] phase=%s addr=0x%016" PRIX64
                        " old=0x%016" PRIX64 " new=0x%016" PRIX64 "\n",
                        phase, addr, prev[i], cur[i]);
            ++shown;
        }
        if (shown)
            fprintf(stderr,
                    "[POST_DRIVER_LBR_DIFF_SUMMARY] phase=%s changed=%u\n",
                    phase, shown);
    }
    memcpy(prev, cur, sizeof(prev));
    have_prev = 1;
}

#define POST_DRIVER_QUEUE_DPC_CONTEXT UINT64_C(0x1111111111111111)
#define POST_DRIVER_QUEUE_DPC_ARG1 UINT64_C(0x2222222222222222)
#define POST_DRIVER_QUEUE_DPC_ARG2 UINT64_C(0x3333333333333333)
#define POST_DRIVER_QUEUE_APC_CONTEXT UINT64_C(0x4444444444444444)
#define POST_DRIVER_QUEUE_APC_ARG1 UINT64_C(0x5555555555555555)
#define POST_DRIVER_QUEUE_APC_ARG2 UINT64_C(0x6666666666666666)
#define POST_DRIVER_QUEUE_WORK_DEVICE UINT64_C(0x7777777777777777)
#define POST_DRIVER_QUEUE_WORK_CONTEXT UINT64_C(0x8888888888888888)

static int g_post_driver_dpc_hits = 0;
static int g_post_driver_dpc_args_ok = 0;
static int g_post_driver_apc_hits = 0;
static int g_post_driver_apc_args_ok = 0;
static int g_post_driver_work_hits = 0;
static int g_post_driver_work_args_ok = 0;

static void __attribute__((ms_abi))
post_driver_queue_dpc_callback(void* dpc, void* context, void* arg1,
                               void* arg2) {
    int args_ok = (uint64_t)(uintptr_t)context ==
                      POST_DRIVER_QUEUE_DPC_CONTEXT &&
                  (uint64_t)(uintptr_t)arg1 == POST_DRIVER_QUEUE_DPC_ARG1 &&
                  (uint64_t)(uintptr_t)arg2 == POST_DRIVER_QUEUE_DPC_ARG2;
    ++g_post_driver_dpc_hits;
    if (args_ok) ++g_post_driver_dpc_args_ok;
    fprintf(stderr,
            "[POST_DRIVER_QUEUE_PROBE] phase=execute kind=dpc hit=%d"
            " dpc=0x%016" PRIX64 " context=0x%016" PRIX64
            " arg1=0x%016" PRIX64 " arg2=0x%016" PRIX64 " args_ok=%d\n",
            g_post_driver_dpc_hits, (uint64_t)(uintptr_t)dpc,
            (uint64_t)(uintptr_t)context, (uint64_t)(uintptr_t)arg1,
            (uint64_t)(uintptr_t)arg2, args_ok);
    post_driver_signal_monitor_event(1);
}

static void __attribute__((ms_abi))
post_driver_queue_apc_callback(void* context, void* arg1, void* arg2) {
    int args_ok = (uint64_t)(uintptr_t)context ==
                      POST_DRIVER_QUEUE_APC_CONTEXT &&
                  (uint64_t)(uintptr_t)arg1 == POST_DRIVER_QUEUE_APC_ARG1 &&
                  (uint64_t)(uintptr_t)arg2 == POST_DRIVER_QUEUE_APC_ARG2;
    ++g_post_driver_apc_hits;
    if (args_ok) ++g_post_driver_apc_args_ok;
    fprintf(stderr,
            "[POST_DRIVER_QUEUE_PROBE] phase=execute kind=apc hit=%d"
            " context=0x%016" PRIX64 " arg1=0x%016" PRIX64
            " arg2=0x%016" PRIX64 " args_ok=%d\n",
            g_post_driver_apc_hits, (uint64_t)(uintptr_t)context,
            (uint64_t)(uintptr_t)arg1, (uint64_t)(uintptr_t)arg2, args_ok);
    post_driver_signal_monitor_event(2);
}

static void __attribute__((ms_abi))
post_driver_queue_work_callback(void* device, void* context) {
    int args_ok = (uint64_t)(uintptr_t)device ==
                      POST_DRIVER_QUEUE_WORK_DEVICE &&
                  (uint64_t)(uintptr_t)context ==
                      POST_DRIVER_QUEUE_WORK_CONTEXT;
    ++g_post_driver_work_hits;
    if (args_ok) ++g_post_driver_work_args_ok;
    fprintf(stderr,
            "[POST_DRIVER_QUEUE_PROBE] phase=execute kind=work_item hit=%d"
            " device=0x%016" PRIX64 " context=0x%016" PRIX64
            " args_ok=%d\n",
            g_post_driver_work_hits, (uint64_t)(uintptr_t)device,
            (uint64_t)(uintptr_t)context, args_ok);
    post_driver_signal_monitor_event(3);
}

static void post_driver_probe_queue(void) {
    if (!getenv("LWK_QUEUE_DIAG")) setenv("LWK_QUEUE_DIAG", "1", 1);
    g_post_driver_dpc_hits = 0;
    g_post_driver_dpc_args_ok = 0;
    g_post_driver_apc_hits = 0;
    g_post_driver_apc_args_ok = 0;
    g_post_driver_work_hits = 0;
    g_post_driver_work_args_ok = 0;
    uint64_t dpc = (uint64_t)(uintptr_t)ExAllocatePoolWithTag(
        0, 0x40, 0x4350444Bu);
    uint64_t apc = (uint64_t)(uintptr_t)ExAllocatePoolWithTag(
        0, 0x40, 0x4150434Bu);
    if (dpc)
        KeInitializeDpc((void*)(uintptr_t)dpc,
                        (void*)post_driver_queue_dpc_callback,
                        (void*)(uintptr_t)POST_DRIVER_QUEUE_DPC_CONTEXT);
    int dpc_queued = dpc ? KeInsertQueueDpc(
        (void*)(uintptr_t)dpc, (void*)(uintptr_t)POST_DRIVER_QUEUE_DPC_ARG1,
        (void*)(uintptr_t)POST_DRIVER_QUEUE_DPC_ARG2) : 0;
    int dpc_dup = dpc ? KeInsertQueueDpc(
        (void*)(uintptr_t)dpc, NULL, NULL) : 0;
    if (apc)
        KeInitializeApc((void*)(uintptr_t)apc, NULL, 0, NULL, NULL,
                        (void*)post_driver_queue_apc_callback, 0,
                        (void*)(uintptr_t)POST_DRIVER_QUEUE_APC_CONTEXT);
    int apc_queued = apc ? KeInsertQueueApc(
        (void*)(uintptr_t)apc, (void*)(uintptr_t)POST_DRIVER_QUEUE_APC_ARG1,
        (void*)(uintptr_t)POST_DRIVER_QUEUE_APC_ARG2, 0) : 0;
    int apc_dup = apc ? KeInsertQueueApc(
        (void*)(uintptr_t)apc, NULL, NULL, 0) : 0;
    void* work = IoAllocateWorkItem(
        (void*)(uintptr_t)POST_DRIVER_QUEUE_WORK_DEVICE);
    if (work)
        IoQueueWorkItem(work, (void*)post_driver_queue_work_callback, 0,
                        (void*)(uintptr_t)POST_DRIVER_QUEUE_WORK_CONTEXT);
    fprintf(stderr,
            "[POST_DRIVER_QUEUE_PROBE] phase=enqueue dpc=0x%016" PRIX64
            " apc=0x%016" PRIX64 " work=0x%016" PRIX64
            " dpc_queued=%d dpc_dup=%d apc_queued=%d apc_dup=%d work_queued=%d\n",
            dpc, apc, (uint64_t)(uintptr_t)work, dpc_queued, dpc_dup,
            apc_queued, apc_dup, work != NULL);
}

static void post_driver_queue_probe_summary(void) {
    uint32_t signal[4] = {0, 0, 0, 0};
    uint32_t status[4] = {0, 0, 0, 0};
    for (int index = 1; index <= 3; ++index) {
        uint64_t event = g_post_monitor_events[index];
        signal[index] = post_driver_read_u32(event + 4);
        status[index] = post_driver_read_u32(event + 0x1c);
    }
    fprintf(stderr,
            "[POST_DRIVER_QUEUE_PROBE] phase=summary"
            " dpc_hits=%d dpc_args_ok=%d apc_hits=%d apc_args_ok=%d"
            " work_hits=%d work_args_ok=%d"
            " event1_signal=%u event1_status=0x%08X"
            " event2_signal=%u event2_status=0x%08X"
            " event3_signal=%u event3_status=0x%08X\n",
            g_post_driver_dpc_hits, g_post_driver_dpc_args_ok,
            g_post_driver_apc_hits, g_post_driver_apc_args_ok,
            g_post_driver_work_hits, g_post_driver_work_args_ok,
            signal[1], status[1], signal[2], status[2], signal[3],
            status[3]);
}

static void post_driver_phase_log(const char* phase) {
    if (!phase) phase = "?";
    const uint64_t tick = post_driver_read_u64(UINT64_C(0x1400B36E0));
    const uint64_t flags = post_driver_read_u64(UINT64_C(0x1400B36D8));
    const uint64_t mailbox = post_driver_read_u64(UINT64_C(0x1400B36B4));
    const uint64_t mailbox_prev = post_driver_read_u64(UINT64_C(0x1400B36B8));
    const uint64_t scan1 = post_driver_read_u64(UINT64_C(0x1400B3348));
    const uint64_t scan1_cfg = post_driver_read_u64(UINT64_C(0x1400B3350));
    const uint64_t scan2 = post_driver_read_u64(UINT64_C(0x1400B3358));
    const uint64_t scan2_cfg = post_driver_read_u64(UINT64_C(0x1400B3360));
    const uint64_t scan_event = post_driver_read_u64(UINT64_C(0x1400B3368));
    fprintf(stderr,
            "[POST_DRIVER_SNAPSHOT] phase=%s pending=%zu threads=%zu"
            " scan_tick=0x%016" PRIX64 " scan_flags=0x%016" PRIX64
            " mailbox_new=0x%016" PRIX64 " mailbox_old=0x%016" PRIX64
            " scan1_ctx=0x%016" PRIX64 " scan1_cfg=0x%016" PRIX64
            " scan2_ctx=0x%016" PRIX64 " scan2_cfg=0x%016" PRIX64
            " scan_event_header=0x%016" PRIX64 "\n",
            phase, lwk_scheduler_pending(),
            lwk_process_registry_thread_count(), tick, flags, mailbox,
            mailbox_prev, scan1, scan1_cfg, scan2, scan2_cfg, scan_event);
}

static void post_driver_log_device_namespace(const char* phase) {
    if (!phase) phase = "?";
    const size_t devices = device_count();
    const size_t links = device_symbolic_link_count();
    fprintf(stderr,
            "[POST_DRIVER_DEVICE_NAMESPACE] phase=%s devices=%zu links=%zu\n",
            phase, devices, links);
    for (size_t i = 0; i < devices; ++i) {
        PDEVICE_OBJECT device = device_at(i);
        if (!device) continue;
        const char* name = device_get_name(device);
        uint64_t guest_va = device_get_guest_address(device);
        fprintf(stderr,
                "[POST_DRIVER_DEVICE] phase=%s index=%zu name=%s"
                " host=%p guest=0x%016" PRIX64 " type=0x%X flags=0x%X"
                " device_type=0x%X characteristics=0x%X extension=%p\n",
                phase, i, name ? name : "<unnamed>", (void*)device, guest_va,
                (unsigned)device->Type, (unsigned)device->Flags,
                (unsigned)device->DeviceType,
                (unsigned)device->Characteristics, device->DeviceExtension);
        if (guest_va) {
            uint64_t guest_flags = post_driver_read_u32(guest_va + 0x30);
            uint64_t guest_type = post_driver_read_u32(guest_va + 0x48);
            uint64_t guest_extension = post_driver_read_u64(guest_va + 0x40);
            fprintf(stderr,
                    "[POST_DRIVER_DEVICE_GUEST_VIEW] phase=%s index=%zu"
                    " flags=0x%llX device_type=0x%llX extension=0x%016" PRIX64
                    "\n",
                    phase, i, (unsigned long long)guest_flags,
                    (unsigned long long)guest_type, guest_extension);
        }
    }
    for (size_t i = 0; i < links; ++i) {
        const char* link_name = NULL;
        const char* target_name = NULL;
        PDEVICE_OBJECT target = NULL;
        if (device_symbolic_link_at(i, &link_name, &target_name, &target) == 0) {
            fprintf(stderr,
                    "[POST_DRIVER_SYMLINK] phase=%s index=%zu link=%s"
                    " target=%s device=%p\n",
                    phase, i, link_name ? link_name : "<null>",
                    target_name ? target_name : "<null>", (void*)target);
        }
    }
    if (g_driver_object_host) {
        PDRIVER_OBJECT live = (PDRIVER_OBJECT)(uintptr_t)g_driver_object_host;
        fprintf(stderr,
                "[POST_DRIVER_DRIVER_OBJECT] phase=%s host=%p guest=0x%016" PRIX64
                " type=%u size=0x%X flags=0x%X DeviceObject=%p"
                " DriverUnload=%p\n",
                phase, (void*)live, (uint64_t)g_driver_object_guest,
                (unsigned)live->Type, (unsigned)live->Size,
                (unsigned)live->Flags, (void*)live->DeviceObject,
                (void*)(uintptr_t)live->DriverUnload);
        for (int i = 0; i < IRP_MJ_FUNCTION_COUNT; ++i) {
            uint64_t handler = (uint64_t)(uintptr_t)live->MajorFunction[i];
            if (!handler) continue;
            fprintf(stderr,
                    "[POST_DRIVER_MAJOR_FUNCTION] phase=%s major=0x%02X"
                    " handler=0x%016" PRIX64,
                    phase, i, handler);
            if (g_image_base && handler >= g_image_base &&
                handler < g_image_end)
                fprintf(stderr, " rva=0x%016" PRIX64,
                        handler - (uint64_t)g_image_base);
            fprintf(stderr, "\n");
        }
    }
}

typedef struct _POST_DRIVER_PROBE_PROCESS {
    int bound;
    uint64_t saved_thread_process;
    uint64_t kthread_va;
    uint64_t saved_kthread_process;
    uint64_t saved_kthread_apc_process;
    int kthread_modified;
    uint64_t probe_process;
} POST_DRIVER_PROBE_PROCESS;

static uint64_t post_driver_bind_probe_process(
    const char* image_name, POST_DRIVER_PROBE_PROCESS* context) {
    memset(context, 0, sizeof(*context));
    if (!image_name || !*image_name || strcmp(image_name, "none") == 0)
        return 0;

    /* Use an EPROCESS that PsLookupProcessByProcessId() also resolves, so
     * a driver that cross-checks current-process pid/name sees one object. */
    uint64_t pid = 164;
    void* looked_up = NULL;
    uint64_t process = 0;
    if (NT_SUCCESS(PsLookupProcessByProcessId(pid, &looked_up)) && looked_up)
        process = (uint64_t)(uintptr_t)looked_up;
    if (!process)
        process = post_driver_alloc_synthetic_process(image_name, pid);
    if (!process) return 0;

    (void)post_driver_write_guest(
        process + LWK_CONTEXT_EPROCESS_UNIQUE_PROCESS_ID_OFFSET,
        &pid, sizeof(pid));
    char truncated[16];
    memset(truncated, 0, sizeof(truncated));
    size_t name_len = strlen(image_name);
    if (name_len > 15) name_len = 15;
    memcpy(truncated, image_name, name_len);
    (void)post_driver_zero_guest(
        process + LWK_CONTEXT_EPROCESS_IMAGE_FILE_NAME_OFFSET,
        sizeof(truncated));
    (void)post_driver_write_guest(
        process + LWK_CONTEXT_EPROCESS_IMAGE_FILE_NAME_OFFSET,
        truncated, sizeof(truncated));
    uint64_t section_base = UINT64_C(0x140000000);
    (void)post_driver_write_guest(
        process + LWK_CONTEXT_EPROCESS_SECTION_BASE_ADDRESS_OFFSET,
        &section_base, sizeof(section_base));

    LWK_THREAD_CONTEXT* thread = lwk_current_thread_context();
    context->saved_thread_process = thread->guest_process_va;
    context->kthread_va = thread->guest_kthread_va;
    context->probe_process = process;
    if (context->kthread_va) {
        context->saved_kthread_process = post_driver_read_u64(
            context->kthread_va + LWK_CONTEXT_KTHREAD_PROCESS_OFFSET);
        context->saved_kthread_apc_process = post_driver_read_u64(
            context->kthread_va +
                LWK_CONTEXT_KTHREAD_APC_STATE_PROCESS_OFFSET);
        (void)post_driver_write_guest(
            context->kthread_va + LWK_CONTEXT_KTHREAD_PROCESS_OFFSET,
            &process, sizeof(process));
        (void)post_driver_write_guest(
            context->kthread_va +
                LWK_CONTEXT_KTHREAD_APC_STATE_PROCESS_OFFSET,
            &process, sizeof(process));
        context->kthread_modified = 1;
    }
    thread->guest_process_va = process;
    context->bound = 1;
    fprintf(stderr,
            "[POST_DRIVER_DEVICE_PROCESS] phase=bind guest=0x%016" PRIX64
            " pid=%" PRIu64 " name=%s saved_process=0x%016" PRIX64
            " kthread=0x%016" PRIX64 "\n",
            process, pid, truncated, context->saved_thread_process,
            context->kthread_va);
    return process;
}

static void post_driver_restore_probe_process(
    POST_DRIVER_PROBE_PROCESS* context) {
    if (!context || !context->bound) return;
    LWK_THREAD_CONTEXT* thread = lwk_current_thread_context();
    thread->guest_process_va = context->saved_thread_process;
    if (context->kthread_modified && context->kthread_va) {
        (void)post_driver_write_guest(
            context->kthread_va + LWK_CONTEXT_KTHREAD_PROCESS_OFFSET,
            &context->saved_kthread_process,
            sizeof(context->saved_kthread_process));
        (void)post_driver_write_guest(
            context->kthread_va +
                LWK_CONTEXT_KTHREAD_APC_STATE_PROCESS_OFFSET,
            &context->saved_kthread_apc_process,
            sizeof(context->saved_kthread_apc_process));
    }
    fprintf(stderr,
            "[POST_DRIVER_DEVICE_PROCESS] phase=restore process=0x%016" PRIX64
            "\n", context->saved_thread_process);
    context->bound = 0;
}

static int post_driver_probe_ring_add_process(const char* image_name,
                                              uint64_t process,
                                              uint8_t saved_slot[0x20],
                                              uint64_t* slot_out) {
    if (!process || !saved_slot || !slot_out) return 0;
    const uint64_t ring_base = UINT64_C(0x1400B36E8);
    for (unsigned i = 0; i < 32; ++i) {
        uint64_t slot = ring_base + (uint64_t)i * 0x20u;
        if (post_driver_read_u64(slot) || post_driver_read_u64(slot + 8) ||
            post_driver_read_u64(slot + 0x10) ||
            post_driver_read_u64(slot + 0x18))
            continue;
        if (lwk_guest_read(slot, saved_slot, 0x20) != STATUS_SUCCESS) return 0;
        uint16_t type = 7;
        uint32_t reason = 0x122u;
        if (image_name && strstr(image_name, "VALORANT")) {
            type = 6;
            reason = 0x1FDFu;
        }
        uint32_t sub_record = 0x18u;
        uint64_t stamp = 0;
        (void)post_driver_zero_guest(slot, 0x20);
        (void)post_driver_write_guest(slot + 0x00, &type, sizeof(type));
        (void)post_driver_write_guest(slot + 0x08, &reason, sizeof(reason));
        (void)post_driver_write_guest(slot + 0x0c, &sub_record,
                                      sizeof(sub_record));
        (void)post_driver_write_guest(slot + 0x10, &process,
                                      sizeof(process));
        (void)post_driver_write_guest(slot + 0x18, &stamp, sizeof(stamp));
        *slot_out = slot;
        fprintf(stderr,
                "[POST_DRIVER_DEVICE_RING] phase=insert slot=0x%016" PRIX64
                " process=0x%016" PRIX64 " type=%u reason=0x%X\n",
                slot, process, (unsigned)type, reason);
        return 1;
    }
    fprintf(stderr, "[POST_DRIVER_DEVICE_RING] no empty ring slot\n");
    return 0;
}

static void post_driver_probe_ring_remove_process(uint64_t slot,
                                                  const uint8_t saved_slot[0x20]) {
    if (!slot || !saved_slot) return;
    (void)post_driver_write_guest(slot, saved_slot, 0x20);
    fprintf(stderr, "[POST_DRIVER_DEVICE_RING] phase=remove slot=0x%016"
                    PRIX64 "\n", slot);
}

static void post_driver_log_device_file_object(const char* phase,
                                               uint64_t file_object_guest) {
    if (!file_object_guest) return;
    uint64_t device = post_driver_read_u64(file_object_guest + 0x08);
    uint64_t fs_context = post_driver_read_u64(file_object_guest + 0x18);
    uint64_t fs_context2 = post_driver_read_u64(file_object_guest + 0x20);
    uint64_t flags = post_driver_read_u64(file_object_guest + 0x50);
    uint32_t type = post_driver_read_u32(file_object_guest + 0x00);
    uint32_t size = post_driver_read_u32(file_object_guest + 0x02);
    fprintf(stderr,
            "[POST_DRIVER_DEVICE_FILE_OBJECT] phase=%s guest=0x%016" PRIX64
            " type=0x%X size=0x%X device=0x%016" PRIX64
            " fs_context=0x%016" PRIX64 " fs_context2=0x%016" PRIX64
            " flags=0x%016" PRIX64 "\n",
            phase, file_object_guest, type, size & 0xFFFF, device,
            fs_context, fs_context2, flags);
}

static uint64_t g_post_driver_probe_irp_information = 0;

static NTSTATUS post_driver_dispatch_probe_irp(
    PDRIVER_OBJECT live, uint64_t device_guest, int major, ULONG code,
    const char* input, ULONG input_length, uint8_t* output,
    ULONG output_length, uint64_t file_object_guest,
    uint32_t create_options, const char* tag) {
    g_post_driver_probe_irp_information = 0;
    uint64_t handler = (uint64_t)(uintptr_t)live->MajorFunction[major];
    KPROCESSOR_MODE previous_mode = runtime_get_previous_mode();
    runtime_set_previous_mode(UserMode);
    PIRP irp = NULL;
    if (major == IRP_MJ_DEVICE_CONTROL) {
        irp = irp_create_guest_device_control(
            code, (void*)input, input_length, output, output_length);
    } else {
        irp = irp_create_guest();
    }
    runtime_set_previous_mode(previous_mode);
    fprintf(stderr,
            "[POST_DRIVER_DEVICE_IOCTL_START] tag=%s major=0x%02X"
            " code=0x%08X device=0x%016" PRIX64 " handler=0x%016" PRIX64
            " input_len=%lu output_len=%lu file_object=0x%016" PRIX64
            " requestor_mode=%d\n",
            tag ? tag : "", major, code, device_guest, handler,
            (unsigned long)input_length, (unsigned long)output_length,
            file_object_guest, (int)UserMode);
    if (getenv("LWK_DUMP_IOCTL_HEX") && major == IRP_MJ_DEVICE_CONTROL) {
        fprintf(stderr, "[POST_DRIVER_DEVICE_INPUT_FULL_HEX] tag=%s len=%lu hex=",
                tag ? tag : "", (unsigned long)input_length);
        for (ULONG i = 0; i < input_length; ++i)
            fprintf(stderr, "%02X", (unsigned char)input[i]);
        fprintf(stderr, "\n");
    }
    if (!irp) {
        fprintf(stderr, "[POST_DRIVER_DEVICE_IOCTL] IRP creation failed\n");
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    irp->RequestorMode = (char)UserMode;
    if (major == IRP_MJ_CREATE)
        irp->Flags |= 0x80u;  /* IRP_CREATE_OPERATION */
    else if (major == IRP_MJ_CLOSE)
        irp->Flags |= 0x400u; /* IRP_CLOSE_OPERATION */
    else if (major == IRP_MJ_DEVICE_CONTROL) {
        irp->Flags |= 0x10u;  /* IRP_BUFFERED_IO */
        if (input_length) irp->Flags |= 0x40u; /* IRP_INPUT_OPERATION */
    }
    if (file_object_guest)
        irp->Tail.Overlay.OriginalFileObject =
            (PVOID)(uintptr_t)file_object_guest;

    PIO_STACK_LOCATION stack = irp_get_current_stack_location(irp);
    if (stack) {
        if (file_object_guest && !stack->FileObject)
            stack->FileObject = (PVOID)(uintptr_t)file_object_guest;
        if (major == IRP_MJ_CREATE) {
            /* IO_STACK_LOCATION.Parameters.Create (Win64 offsets). */
            uint8_t* raw = (uint8_t*)stack;
            uint64_t security_context = 0;
            uint16_t file_attributes = 0x80;
            uint16_t share_access = 3;
            ULONG ea_length = 0;
            memcpy(raw + 0x08, &security_context, sizeof(security_context));
            memcpy(raw + 0x10, &create_options, sizeof(create_options));
            memcpy(raw + 0x14, &file_attributes, sizeof(file_attributes));
            memcpy(raw + 0x16, &share_access, sizeof(share_access));
            memcpy(raw + 0x18, &ea_length, sizeof(ea_length));
        }
    }

    LWK_GUEST_OBJECT iosb_object = {0};
    uint64_t iosb_guest = 0;
    if (lwk_guest_kernel_alloc(sizeof(IO_STATUS_BLOCK), 8,
                               "ProbeIrp.IoStatus", &iosb_object) == 0) {
        iosb_guest = iosb_object.guest_va;
        irp->UserIosb = (PVOID)(uintptr_t)iosb_guest;
    }

    NTSTATUS dispatch_status = dispatch_irp(
        live, (PDEVICE_OBJECT)(uintptr_t)device_guest, major, irp);
    NTSTATUS io_status = dispatch_status;
    uint64_t information = 0;
    if (irp_is_completed(irp)) {
        NTSTATUS finalize_status = irp_finalize(irp);
        io_status = irp_get_completion_status(irp);
        information = irp_get_completion_information(irp);
        g_post_driver_probe_irp_information = information;
        if (major == IRP_MJ_DEVICE_CONTROL && code == 0x22C00Cu &&
            output_length >= 12) {
            const char* override_env = getenv("LWK_OVERRIDE_22C00C_LAST");
            if (override_env && *override_env) {
                unsigned char before = output[11];
                output[11] = (unsigned char)strtoul(override_env, NULL, 0);
                fprintf(stderr,
                        "[TEST_OVERRIDE_22C00C_LAST] before=0x%02X after=0x%02X\n",
                        before, output[11]);
            }
        }
        fprintf(stderr,
                "[POST_DRIVER_DEVICE_IOCTL_RESULT] tag=%s major=0x%02X"
                " dispatch=0x%08X io=0x%08X"
                " info=%" PRIu64 " finalize=0x%08X bytes=",
                tag ? tag : "", major, (unsigned)dispatch_status,
                (unsigned)io_status, information, (unsigned)finalize_status);
        if (major == IRP_MJ_DEVICE_CONTROL) {
            size_t shown = information < 32 ? (size_t)information : 32;
            for (size_t i = 0; i < shown; ++i)
                fprintf(stderr, "%02X", output[i]);
        }
        fprintf(stderr, "\n");
        if (getenv("LWK_DUMP_IOCTL_HEX") && major == IRP_MJ_DEVICE_CONTROL) {
            size_t full = (size_t)information;
            if (full > output_length) full = output_length;
            fprintf(stderr, "[POST_DRIVER_DEVICE_OUTPUT_FULL_HEX] tag=%s len=%zu hex=",
                    tag ? tag : "", full);
            for (size_t i = 0; i < full; ++i)
                fprintf(stderr, "%02X", output[i]);
            fprintf(stderr, "\n");
        }
        (void)irp_free_request(irp, irp_get_request_id(irp));
    } else {
        fprintf(stderr,
                "[POST_DRIVER_DEVICE_IOCTL_RESULT] tag=%s major=0x%02X"
                " dispatch=0x%08X io=0x%08X completed=0 (left owned)\n",
                tag ? tag : "", major, (unsigned)dispatch_status,
                (unsigned)irp->IoStatus.Status);
        if (dispatch_status != STATUS_PENDING)
            (void)irp_free_request(irp, irp_get_request_id(irp));
    }
    if (iosb_guest) (void)iosb_guest;
    if (iosb_object.host_ptr) lwk_driver_entry_free_object(&iosb_object);
    return io_status;
}

static void post_driver_probe_device_ioctl(void) {
    const char* code_env = getenv("LWK_POST_DRIVER_PROBE_IOCTL");
    if (!code_env || !*code_env) return;
    if (!g_driver_object_host) {
        fprintf(stderr, "[POST_DRIVER_DEVICE_IOCTL] no live DriverObject\n");
        return;
    }
    PDRIVER_OBJECT live = (PDRIVER_OBJECT)(uintptr_t)g_driver_object_host;
    ULONG code = (ULONG)strtoul(code_env, NULL, 0);
    int major = IRP_MJ_DEVICE_CONTROL;
    const char* major_env = getenv("LWK_POST_DRIVER_PROBE_MAJOR");
    if (major_env && *major_env) major = (int)strtol(major_env, NULL, 0);
    if (major < 0 || major >= IRP_MJ_FUNCTION_COUNT) major = IRP_MJ_DEVICE_CONTROL;

    const char* input_env = getenv("LWK_POST_DRIVER_PROBE_INPUT");
    const char* input_hex_env = getenv("LWK_POST_DRIVER_PROBE_INPUT_HEX");
    static uint8_t probe_input_hex[4096];
    const char* input = (input_env && *input_env) ? input_env
                                                   : "device-ioctl-probe";
    ULONG input_length = (ULONG)(strlen(input) + 1);
    if (input_hex_env && *input_hex_env) {
        size_t hex_len = strlen(input_hex_env);
        size_t bytes = 0;
        for (size_t i = 0; i + 1 < hex_len && bytes < sizeof(probe_input_hex);
             i += 2) {
            unsigned int byte = 0;
            if (sscanf(input_hex_env + i, "%2x", &byte) != 1) break;
            probe_input_hex[bytes++] = (uint8_t)byte;
        }
        input = (const char*)probe_input_hex;
        input_length = (ULONG)bytes;
        fprintf(stderr, "[POST_DRIVER_DEVICE_INPUT_HEX] bytes=%zu\n", bytes);
    }
    uint8_t output[4096];
    memset(output, 0xCC, sizeof(output));
    ULONG output_length = 256;
    const char* output_len_env = getenv("LWK_POST_DRIVER_PROBE_OUTPUT_LEN");
    if (output_len_env && *output_len_env) {
        unsigned long parsed = strtoul(output_len_env, NULL, 0);
        if (parsed > 0 && parsed <= sizeof(output))
            output_length = (ULONG)parsed;
    }

    uint64_t device_guest = (uint64_t)(uintptr_t)live->DeviceObject;
    if (!device_guest && device_count() > 0)
        device_guest = device_get_guest_address(device_at(0));
    if (!device_guest) {
        fprintf(stderr, "[POST_DRIVER_DEVICE_IOCTL] no device object\n");
        return;
    }
    PDEVICE_OBJECT host_device = NULL;
    for (size_t i = 0; i < device_count(); ++i) {
        PDEVICE_OBJECT candidate = device_at(i);
        if (candidate && device_get_guest_address(candidate) == device_guest) {
            host_device = candidate;
            break;
        }
    }
    if (!host_device && device_count() > 0) host_device = device_at(0);

    POST_DRIVER_PROBE_PROCESS process_context;
    const char* process_env = getenv("LWK_POST_DRIVER_PROBE_PROCESS");
    const char* process_name =
        (process_env && *process_env) ? process_env : "vgc.exe";
    uint64_t probe_process =
        post_driver_bind_probe_process(process_name, &process_context);
    uint8_t saved_ring_slot[0x20];
    uint64_t probe_ring_slot = 0;
    if (probe_process)
        (void)post_driver_probe_ring_add_process(
            process_name, probe_process, saved_ring_slot,
            &probe_ring_slot);

    LWK_GUEST_OBJECT file_object = {0};
    uint64_t file_object_guest = 0;
    const char* fileobj_env = getenv("LWK_POST_DRIVER_PROBE_FILEOBJECT");
    if (host_device &&
        device_file_object_create(host_device, &file_object) ==
            STATUS_SUCCESS) {
        file_object_guest = file_object.guest_va;
        post_driver_log_device_file_object("created", file_object_guest);
    } else if (fileobj_env && *fileobj_env) {
        file_object_guest = strtoull(fileobj_env, NULL, 0);
    }

    ULONG create_options = 0x20; /* FILE_SYNCHRONOUS_IO_NONALERT */
    const char* options_env = getenv("LWK_POST_DRIVER_PROBE_CREATE_OPTIONS");
    if (options_env && *options_env)
        create_options = (ULONG)strtoul(options_env, NULL, 0);
    int no_create = getenv("LWK_POST_DRIVER_PROBE_NO_CREATE") &&
                    *getenv("LWK_POST_DRIVER_PROBE_NO_CREATE");
    int do_close = getenv("LWK_POST_DRIVER_PROBE_CLOSE") &&
                   *getenv("LWK_POST_DRIVER_PROBE_CLOSE");

    NTSTATUS open_status = STATUS_SUCCESS;
    int ran_open = 0;
    if (major == IRP_MJ_CREATE ||
        (major == IRP_MJ_DEVICE_CONTROL && !no_create)) {
        open_status = post_driver_dispatch_probe_irp(
            live, device_guest, IRP_MJ_CREATE, 0, input, input_length,
            output, output_length, file_object_guest, create_options,
            "open");
        ran_open = 1;
        post_driver_log_device_file_object("after-create", file_object_guest);
    }
    if (major != IRP_MJ_CREATE) {
        if (major == IRP_MJ_DEVICE_CONTROL) {
            (void)post_driver_dispatch_probe_irp(
                live, device_guest, major, code, input, input_length,
                output, output_length, file_object_guest,
                create_options, "ioctl");
        } else {
            (void)post_driver_dispatch_probe_irp(
                live, device_guest, major, code, input, input_length,
                output, output_length, file_object_guest,
                create_options, "major");
        }
        post_driver_log_device_file_object("after-major", file_object_guest);
        if (major != IRP_MJ_CLOSE && do_close) {
            (void)post_driver_dispatch_probe_irp(
                live, device_guest, IRP_MJ_CLOSE, 0, input, input_length,
                output, output_length, file_object_guest,
                create_options, "close");
            post_driver_log_device_file_object("after-close",
                                               file_object_guest);
        }
    }
    fprintf(stderr,
            "[POST_DRIVER_DEVICE_PROBE_SUMMARY] process=%s open_ran=%d"
            " open_status=0x%08X file_object=0x%016" PRIX64 "\n",
            process_name, ran_open, (unsigned)open_status, file_object_guest);

    post_driver_probe_ring_remove_process(probe_ring_slot, saved_ring_slot);
    post_driver_restore_probe_process(&process_context);
    if (file_object.guest_va)
        device_file_object_destroy(&file_object);
}

static void post_driver_probe_lifecycle(void) {
    const char* shutdown_env = getenv("LWK_POST_DRIVER_PROBE_SHUTDOWN");
    const char* unload_env = getenv("LWK_POST_DRIVER_PROBE_UNLOAD");
    int do_shutdown = shutdown_env && *shutdown_env;
    int do_unload = unload_env && *unload_env;
    if (!do_shutdown && !do_unload) return;
    if (!g_driver_object_host) {
        fprintf(stderr, "[POST_DRIVER_LIFECYCLE] no live DriverObject\n");
        return;
    }
    DRIVER_RUNTIME runtime;
    memset(&runtime, 0, sizeof(runtime));
    runtime.Loaded = 1;
    runtime.DriverObjectHost = (PDRIVER_OBJECT)(uintptr_t)g_driver_object_host;
    runtime.DriverObjectGuest = g_driver_object_guest;
    runtime.DeviceObject = device_count() ? device_at(0) : NULL;
    runtime.DeviceObjectGuest = runtime.DeviceObject
        ? device_get_guest_address(runtime.DeviceObject) : 0;

    if (do_shutdown) {
        NTSTATUS shutdown_status = driver_runtime_shutdown(&runtime);
        fprintf(stderr,
                "[POST_DRIVER_LIFECYCLE] shutdown=0x%08X"
                " stage=0x%08X valid=%d notifications=%zu\n",
                (unsigned)shutdown_status,
                (unsigned)runtime.Stages.ShutdownStatus,
                runtime.Stages.ShutdownStatusValid,
                device_shutdown_notification_count());
    }
    if (do_unload) {
        driver_runtime_unload(&runtime);
        fprintf(stderr,
                "[POST_DRIVER_LIFECYCLE] unload loaded=%d device=%p"
                " stage=0x%08X valid=%d devices=%zu shutdown_notifications=%zu\n",
                runtime.Loaded, (void*)runtime.DeviceObject,
                (unsigned)runtime.Stages.ShutdownStatus,
                runtime.Stages.ShutdownStatusValid,
                device_count(), device_shutdown_notification_count());
    }
}

#ifndef _WIN32
static int post_driver_bind_explicit_process(uint64_t process,
                                             POST_DRIVER_PROBE_PROCESS* context) {
    memset(context, 0, sizeof(*context));
    if (!process) return 0;
    LWK_THREAD_CONTEXT* thread = lwk_current_thread_context();
    context->saved_thread_process = thread->guest_process_va;
    context->kthread_va = thread->guest_kthread_va;
    context->probe_process = process;
    if (context->kthread_va) {
        context->saved_kthread_process = post_driver_read_u64(
            context->kthread_va + LWK_CONTEXT_KTHREAD_PROCESS_OFFSET);
        context->saved_kthread_apc_process = post_driver_read_u64(
            context->kthread_va +
                LWK_CONTEXT_KTHREAD_APC_STATE_PROCESS_OFFSET);
        (void)post_driver_write_guest(
            context->kthread_va + LWK_CONTEXT_KTHREAD_PROCESS_OFFSET,
            &process, sizeof(process));
        (void)post_driver_write_guest(
            context->kthread_va +
                LWK_CONTEXT_KTHREAD_APC_STATE_PROCESS_OFFSET,
            &process, sizeof(process));
        context->kthread_modified = 1;
    }
    thread->guest_process_va = process;
    context->bound = 1;
    return 1;
}

static int post_driver_ipc_read_full(int fd, void* buffer, size_t length) {
    uint8_t* p = (uint8_t*)buffer;
    while (length) {
        ssize_t n = read(fd, p, length);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return length ? 0 : 1;
        p += (size_t)n;
        length -= (size_t)n;
    }
    return 1;
}

static int post_driver_ipc_write_full(int fd, const void* buffer, size_t length) {
    const uint8_t* p = (const uint8_t*)buffer;
    while (length) {
        ssize_t n = write(fd, p, length);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        p += (size_t)n;
        length -= (size_t)n;
    }
    return 0;
}

static void post_driver_ipc_server(void) {
    const char* path = getenv("LWK_POST_DRIVER_IPC_SOCKET");
    if (!path || !*path) return;
    if (!g_driver_object_host) {
        fprintf(stderr, "[POST_DRIVER_IPC] no live DriverObject\n");
        return;
    }
    PDRIVER_OBJECT live = (PDRIVER_OBJECT)(uintptr_t)g_driver_object_host;
    uint64_t device_guest = (uint64_t)(uintptr_t)live->DeviceObject;
    if (!device_guest && device_count() > 0)
        device_guest = device_get_guest_address(device_at(0));
    PDEVICE_OBJECT host_device = NULL;
    for (size_t i = 0; i < device_count(); ++i) {
        PDEVICE_OBJECT candidate = device_at(i);
        if (candidate && device_get_guest_address(candidate) == device_guest) {
            host_device = candidate;
            break;
        }
    }
    if (!host_device && device_count() > 0) host_device = device_at(0);
    if (!host_device || !device_guest) {
        fprintf(stderr, "[POST_DRIVER_IPC] no device object\n");
        return;
    }

    /* Model vgc.exe process/load notifications through the driver's real
     * registered callbacks; the classifier/insert path fills B36E8 naturally. */
    if (!g_post_driver_vgc_process) post_driver_invoke_callbacks();
    uint64_t vgc_process = g_post_driver_vgc_process;
    post_driver_log_scan_ring("ipc-setup");
    if (!vgc_process) {
        fprintf(stderr, "[POST_DRIVER_IPC] no vgc process model\n");
        return;
    }
    POST_DRIVER_PROBE_PROCESS process_context;
    post_driver_bind_explicit_process(vgc_process, &process_context);
    fprintf(stderr,
            "[POST_DRIVER_IPC_SETUP] path=%s device=%s guest=0x%016" PRIX64
            " process=0x%016" PRIX64 "\n", path,
            device_get_name(host_device) ? device_get_name(host_device) : "?",
            device_guest, vgc_process);

    struct sockaddr_un addr;
    if (strlen(path) >= sizeof(addr.sun_path)) {
        fprintf(stderr, "[POST_DRIVER_IPC] socket path too long\n");
        post_driver_restore_probe_process(&process_context);
        return;
    }
    int listen_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (listen_fd < 0) {
        fprintf(stderr, "[POST_DRIVER_IPC] socket failed errno=%d\n", errno);
        post_driver_restore_probe_process(&process_context);
        return;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, path, sizeof(addr.sun_path) - 1);
    unlink(path);
    if (bind(listen_fd, (struct sockaddr*)&addr, sizeof(addr)) < 0 ||
        listen(listen_fd, 8) < 0) {
        fprintf(stderr, "[POST_DRIVER_IPC] bind/listen failed errno=%d\n", errno);
        close(listen_fd);
        post_driver_restore_probe_process(&process_context);
        return;
    }
    chmod(path, 0666);
    unsigned long max_requests = 0;
    const char* max_env = getenv("LWK_POST_DRIVER_IPC_MAX_REQUESTS");
    if (max_env && *max_env) max_requests = strtoul(max_env, NULL, 0);
    if (getenv("LWK_TEST_ZERO_E1368")) {
        uint32_t before = post_driver_read_u32(UINT64_C(0x1401E1368));
        uint32_t zero = 0;
        post_driver_write_guest(UINT64_C(0x1401E1368), &zero, sizeof(zero));
        fprintf(stderr, "[TEST_ZERO_E1368] before=0x%08X after=0x%08X\n",
                before, post_driver_read_u32(UINT64_C(0x1401E1368)));
    }
    {
        const char* clear_env = getenv("LWK_TEST_CLEAR_E1368_MASK");
        if (clear_env && *clear_env) {
            uint32_t before = post_driver_read_u32(UINT64_C(0x1401E1368));
            uint32_t mask = (uint32_t)strtoul(clear_env, NULL, 0);
            uint32_t after = before & ~mask;
            post_driver_write_guest(UINT64_C(0x1401E1368), &after, sizeof(after));
            fprintf(stderr,
                    "[TEST_CLEAR_E1368_MASK] before=0x%08X mask=0x%08X after=0x%08X\n",
                    before, mask, post_driver_read_u32(UINT64_C(0x1401E1368)));
        }
    }
    if (getenv("LWK_POST_DRIVER_DIAG_BITMASK"))
        fprintf(stderr, "[POST_DRIVER_BITMASK] E1368=0x%08X E136C=0x%08X"
                        " chk=%08X,%08X,%08X,%08X,%08X state=%08X/%08X\n",
                post_driver_read_u32(UINT64_C(0x1401E1368)),
                post_driver_read_u32(UINT64_C(0x1401E136C)),
                post_driver_read_u32(UINT64_C(0x1401BCB70)),
                post_driver_read_u32(UINT64_C(0x1401BCB74)),
                post_driver_read_u32(UINT64_C(0x1401BCB78)),
                post_driver_read_u32(UINT64_C(0x1401BCB84)),
                post_driver_read_u32(UINT64_C(0x1401BCB88)),
                post_driver_read_u32(UINT64_C(0x1401E1CC4)),
                post_driver_read_u32(UINT64_C(0x1401E1CC8)));
    fprintf(stderr, "[POST_DRIVER_IPC_LISTEN] path=%s max_requests=%lu\n",
            path, max_requests);
    fflush(stderr);

    LWK_GUEST_OBJECT file_object;
    memset(&file_object, 0, sizeof(file_object));
    uint64_t file_object_guest = 0;
    unsigned long served = 0;
    int stop = 0;
    while (!stop) {
        int client_fd = accept(listen_fd, NULL, NULL);
        if (client_fd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        for (;;) {
            struct lwk_ipc_header request;
            struct lwk_ipc_header response;
            memset(&request, 0, sizeof(request));
            int rr = post_driver_ipc_read_full(client_fd, &request, sizeof(request));
            if (rr <= 0) break;
            memset(&response, 0, sizeof(response));
            response.magic = LWK_IPC_MAGIC;
            response.op = request.op;
            response.code = request.code;
            response.handle = request.handle;
            uint8_t* input = NULL;
            uint8_t* output = NULL;
            if (request.magic != LWK_IPC_MAGIC ||
                request.input_len > LWK_IPC_MAX_PAYLOAD ||
                request.output_len > LWK_IPC_MAX_PAYLOAD) {
                response.status = LWK_NT_INVALID_DEVICE_REQUEST;
                (void)post_driver_ipc_write_full(client_fd, &response,
                                                 sizeof(response));
                served++;
                if (max_requests && served >= max_requests) stop = 1;
                break;
            }
            if (request.input_len) {
                input = (uint8_t*)malloc(request.input_len);
                if (!input ||
                    post_driver_ipc_read_full(client_fd, input,
                                              request.input_len) <= 0) {
                    free(input);
                    break;
                }
            }
            if (request.output_len) {
                output = (uint8_t*)calloc(1, request.output_len);
                if (!output) {
                    free(input);
                    response.status = LWK_NT_UNSUCCESSFUL;
                    (void)post_driver_ipc_write_full(client_fd, &response,
                                                     sizeof(response));
                    served++;
                    if (max_requests && served >= max_requests) stop = 1;
                    break;
                }
            }
            NTSTATUS status = STATUS_SUCCESS;
            switch (request.op) {
                case LWK_IPC_OP_PING:
                    status = STATUS_SUCCESS;
                    break;
                case LWK_IPC_OP_OPEN:
                    if (!file_object_guest) {
                        if (device_file_object_create(host_device, &file_object) !=
                            STATUS_SUCCESS) {
                            status = STATUS_INSUFFICIENT_RESOURCES;
                            break;
                        }
                        file_object_guest = file_object.guest_va;
                        status = post_driver_dispatch_probe_irp(
                            live, device_guest, IRP_MJ_CREATE, 0, NULL, 0,
                            NULL, 0, file_object_guest, 0x20, "ipc-open");
                    }
                    if (NT_SUCCESS(status)) response.handle = 1;
                    break;
                case LWK_IPC_OP_IOCTL:
                    if (!file_object_guest) {
                        status = STATUS_INVALID_HANDLE;
                        break;
                    }
                    status = post_driver_dispatch_probe_irp(
                        live, device_guest, IRP_MJ_DEVICE_CONTROL,
                        request.code, (const char*)input, request.input_len,
                        output, request.output_len, file_object_guest, 0x20,
                        "ipc-ioctl");
                    if (NT_SUCCESS(status)) {
                        uint64_t info = g_post_driver_probe_irp_information;
                        if (info > request.output_len) {
                            status = STATUS_INFO_LENGTH_MISMATCH;
                        } else {
                            response.bytes_returned = (uint32_t)info;
                            response.output_len = (uint32_t)info;
                        }
                    }
                    break;
                case LWK_IPC_OP_CLOSE:
                    if (file_object_guest) {
                        status = post_driver_dispatch_probe_irp(
                            live, device_guest, IRP_MJ_CLOSE, 0, NULL, 0,
                            NULL, 0, file_object_guest, 0x20, "ipc-close");
                        device_file_object_destroy(&file_object);
                        file_object_guest = 0;
                    }
                    break;
                default:
                    status = LWK_NT_NOT_IMPLEMENTED;
                    break;
            }
            response.status = (int32_t)status;
            if (post_driver_ipc_write_full(client_fd, &response,
                                           sizeof(response)) < 0) {
                free(input);
                free(output);
                break;
            }
            if (response.output_len &&
                post_driver_ipc_write_full(client_fd, output,
                                           response.output_len) < 0) {
                free(input);
                free(output);
                break;
            }
            free(input);
            free(output);
            served++;
            if (max_requests && served >= max_requests) {
                stop = 1;
                break;
            }
        }
        close(client_fd);
    }
    close(listen_fd);
    unlink(path);
    if (file_object.guest_va) device_file_object_destroy(&file_object);
    post_driver_restore_probe_process(&process_context);
    fprintf(stderr, "[POST_DRIVER_IPC_DONE] served=%lu\n", served);
}
#endif

/* Post-DriverEntry phase.  The product runtime schedules queued worker
 * threads after a successful DriverEntry by default (one canonical round);
 * LWK_SCHEDULE_SYSTEM_THREAD=0 keeps the old gate-only behavior for tests and
 * LWK_POST_DRIVER_ROUNDS overrides the round count. */
static void run_post_driver_phase(NTSTATUS status) {
    const char* mode = getenv("LWK_SCHEDULE_SYSTEM_THREAD");
    if (mode && strcmp(mode, "0") == 0) return;
    if (!mode || !*mode) mode = "1";
    if (!NT_SUCCESS(status)) {
        fprintf(stderr, "[POST_DRIVER_PHASE_SKIP] status=0x%08X non-success\n",
                (unsigned)status);
        return;
    }
    if (lwk_scheduler_pending() == 0) {
        fprintf(stderr, "[POST_DRIVER_PHASE_SKIP] no pending threads\n");
        return;
    }
    const char* rounds_env = getenv("LWK_POST_DRIVER_ROUNDS");
    unsigned rounds = 1;
    if (rounds_env && *rounds_env) {
        unsigned long parsed = strtoul(rounds_env, NULL, 0);
        if (parsed <= 1000) rounds = (unsigned)parsed;
    }
    fprintf(stderr,
            "[POST_DRIVER_PHASE_START] status=0x%08X mode=%s pending=%zu"
            " threads=%zu rounds=%u\n",
            (unsigned)status, mode, lwk_scheduler_pending(),
            lwk_process_registry_thread_count(), rounds);
    if (!g_start_bp.installed && g_trace_start_address &&
        !g_trace_active && g_single_step_disabled == 0) {
        const char* defer_start = getenv("LWK_DEFER_START_BP");
        if (defer_start && *defer_start && strcmp(defer_start, "0") != 0) {
            int bp_rc = install_breakpoint(&g_start_bp, g_trace_start_address);
            fprintf(stderr, "[DEFERRED_START_BP] rip=0x%016" PRIXPTR
                            " installed=%d\n", g_trace_start_address,
                    bp_rc == 0 ? 1 : 0);
        }
    }
    /* System-thread stacks are created during DriverEntry (PsCreateSystemThread
     * enqueues above).  A watchpoint requested on such a stack slot could not
     * translate when the early arm ran before that allocation existed; retry
     * here once the thread-stack regions are registered. */
    if (g_hwwrite_ea && g_hwwrite_armed != 1 && g_hwwrite_fd < 0) {
        release_cpuid_hwbp();
        g_hwwrite_armed = install_hwwrite_watchpoint(g_hwwrite_ea) == 0 ? 1 : 0;
        fprintf(stderr, "[HWWRITE_POST_DRIVER_ARM] ea=0x%016" PRIXPTR
                        " armed=%d\n", g_hwwrite_ea, g_hwwrite_armed);
    }
    const char* trace_loops_env = getenv("LWK_POST_DRIVER_TRACE_LOOPS");
    int trace_loops = trace_loops_env && *trace_loops_env &&
                      strcmp(trace_loops_env, "0") != 0;
    const char* queue_probe_env = getenv("LWK_POST_DRIVER_PROBE_QUEUE");
    int queue_probe = queue_probe_env && *queue_probe_env &&
                      strcmp(queue_probe_env, "0") != 0;
    const char* ring_inject_env = getenv("LWK_POST_DRIVER_INJECT_RING");
    int ring_inject = ring_inject_env && *ring_inject_env &&
                      strcmp(ring_inject_env, "0") != 0;
    const RUNTIME_TRAP_STATE* trap_before = runtime_trap_get_state();
    uint64_t trap_hits_before = trap_before ? trap_before->HitCount : 0;
    post_driver_phase_log("before");
    if (trace_loops) post_driver_lbr_snapshot("before");
    const char* dump_env = getenv("LWK_POST_DRIVER_DUMP_RANGE");
    if (dump_env && *dump_env) {
        char range_buf[256];
        strncpy(range_buf, dump_env, sizeof(range_buf) - 1);
        range_buf[sizeof(range_buf) - 1] = '\0';
        char* second = strchr(range_buf, ':');
        char* third = second ? strchr(second + 1, ':') : NULL;
        if (second && third) {
            *second = '\0';
            *third = '\0';
            uint64_t dump_va = strtoull(range_buf, NULL, 0);
            size_t dump_len = (size_t)strtoull(second + 1, NULL, 0);
            const char* dump_path = third + 1;
            uint8_t* dump_buf = dump_len ? malloc(dump_len) : NULL;
            if (dump_buf && lwk_guest_read(dump_va, dump_buf, dump_len) == 0) {
                FILE* dump_fp = fopen(dump_path, "wb");
                if (dump_fp) {
                    size_t wrote = fwrite(dump_buf, 1, dump_len, dump_fp);
                    fclose(dump_fp);
                    fprintf(stderr,
                            "[POST_DRIVER_DUMP_RANGE] va=0x%016" PRIX64
                            " len=0x%zX path=%s wrote=0x%zX\n",
                            dump_va, dump_len, dump_path, wrote);
                } else {
                    fprintf(stderr,
                            "[POST_DRIVER_DUMP_RANGE] open failed path=%s\n",
                            dump_path);
                }
            } else {
                fprintf(stderr,
                        "[POST_DRIVER_DUMP_RANGE] read failed va=0x%016" PRIX64
                        " len=0x%zX\n", dump_va, dump_len);
            }
            free(dump_buf);
        }
    }
    const char* probe_classify_env = getenv("LWK_POST_DRIVER_PROBE_CLASSIFY");
    if (probe_classify_env && *probe_classify_env)
        post_driver_probe_classify();
    const char* invoke_env = getenv("LWK_POST_DRIVER_INVOKE_CALLBACKS");
    if (invoke_env && *invoke_env) {
        post_driver_invoke_callbacks();
        post_driver_phase_log("after-callbacks");
    }
    if (ring_inject) post_driver_inject_scan_ring();
    if (trace_loops) post_driver_lbr_snapshot("after-ring-inject");
    if (queue_probe) post_driver_probe_queue();
    int signal_events[16];
    unsigned signal_round = 0;
    int signal_event_count = 0;
    const char* signal_env = getenv("LWK_POST_DRIVER_SIGNAL_EVENT");
    if (signal_env && *signal_env) {
        const char* cursor = signal_env;
        while (*cursor && signal_event_count < 16) {
            char* end = NULL;
            long parsed = strtol(cursor, &end, 0);
            if (end == cursor) break;
            if (parsed >= 0 && parsed <= 5)
                signal_events[signal_event_count++] = (int)parsed;
            cursor = end;
            while (*cursor == ',' || *cursor == ' ' || *cursor == '\t')
                ++cursor;
        }
    }
    const char* signal_round_env = getenv("LWK_POST_DRIVER_EVENT_ROUND");
    if (signal_round_env && *signal_round_env) {
        unsigned long parsed = strtoul(signal_round_env, NULL, 0);
        if (parsed < 1000) signal_round = (unsigned)parsed;
    }
    int signaled_count = 0;
    unsigned ran_total = 0;
    for (unsigned round = 0; round < rounds; ++round) {
        size_t ran = lwk_scheduler_run();
        ran_total += (unsigned)ran;
        fprintf(stderr,
                "[POST_DRIVER_ROUND] index=%u ran=%zu pending=%zu"
                " ran_total=%u\n",
                round, ran, lwk_scheduler_pending(), ran_total);
        post_driver_phase_log("round");
        if (trace_loops) {
            char phase_buf[32];
            snprintf(phase_buf, sizeof(phase_buf), "round%u", round);
            post_driver_lbr_snapshot(phase_buf);
            post_driver_log_scan_ring(phase_buf);
        }
        while (signaled_count < signal_event_count &&
               round >= signal_round + (unsigned)signaled_count) {
            post_driver_signal_monitor_event(
                signal_events[signaled_count++]);
        }
        if (ran == 0) break;
        if (lwk_scheduler_pending() == 0) break;
    }
    if (trace_loops) post_driver_lbr_snapshot("after");
    if (queue_probe) post_driver_queue_probe_summary();
    if (trace_loops || ring_inject || queue_probe) {
        const RUNTIME_TRAP_STATE* trap = runtime_trap_get_state();
        uint64_t hits = trap ? trap->HitCount : 0;
        fprintf(stderr,
                "[POST_DRIVER_TRAP_STATE] phase=after hit=%d name=%s"
                " hit_count=%" PRIu64 " delta=%" PRIu64
                " arg0=0x%016" PRIX64 " arg1=0x%016" PRIX64 "\n",
                trap ? trap->Hit : 0,
                trap && trap->Name ? trap->Name : "<none>",
                hits, hits >= trap_hits_before ? hits - trap_hits_before : 0,
                trap ? trap->Args[0] : 0, trap ? trap->Args[1] : 0);
    }
    if (invoke_env && *invoke_env) post_driver_find_pointer(
        "after-rounds", UINT64_C(0xFFFF9000002AE000));
    post_driver_log_scan_ring("after-rounds");
    for (int i = 0; i < signal_event_count; ++i)
        post_driver_log_monitor_event("final", signal_events[i]);
    size_t count = lwk_process_registry_thread_count();
    for (size_t i = 0; i < count; ++i) {
        LWK_THREAD_RECORD record;
        if (lwk_process_registry_get_thread_at(i, &record) != 0) continue;
        fprintf(stderr,
                "[POST_DRIVER_THREAD] index=%zu start=0x%016" PRIX64
                " context=0x%016" PRIX64 " ethread=0x%016" PRIX64
                " state=%d\n",
                i, (uint64_t)(uintptr_t)record.start_routine,
                (uint64_t)(uintptr_t)record.start_context,
                record.guest_ethread, (int)record.state);
    }
    post_driver_phase_log("after");
    fprintf(stderr,
            "[POST_DRIVER_PHASE_END] ran_total=%u pending=%zu threads=%zu\n",
            ran_total, lwk_scheduler_pending(), count);
}

static void early_snapshot_capture(unsigned phase, const char* name) {
    if (phase >= EARLY_SNAPSHOT_COUNT || !g_stack_snapshot_base ||
        !g_stack_snapshot_size || !name) return;
    if (!g_early_snapshots[phase])
        g_early_snapshots[phase] = malloc(g_stack_snapshot_size);
    if (!g_early_snapshots[phase]) return;
    memcpy(g_early_snapshots[phase], (const void*)g_stack_snapshot_base,
           g_stack_snapshot_size);
    fprintf(stderr, "[STACK_EARLY_SNAPSHOT] phase=%s\n", name);
}

static void early_snapshot_print_candidate(uintptr_t ea) {
    if (!ea || ea < g_stack_snapshot_base ||
        ea > g_stack_snapshot_base + g_stack_snapshot_size - sizeof(uint64_t))
        return;
    fprintf(stderr, "[STACK_EARLY_CANDIDATE] ea=0x%016" PRIXPTR
                    " offset=0x%zX\n", ea,
            (size_t)(ea - g_stack_snapshot_base));
    for (unsigned phase = 0; phase < EARLY_SNAPSHOT_COUNT; ++phase) {
        if (!g_early_snapshots[phase]) continue;
        uint64_t value = 0;
        memcpy(&value, g_early_snapshots[phase] + (ea - g_stack_snapshot_base),
               sizeof(value));
        fprintf(stderr, "[STACK_EARLY_VALUE] phase=A%u value=0x%016" PRIX64 "\n",
                phase, value);
    }
}

static void print_context_registers(const char* phase, const ucontext_t* context) {
    if (!context) return;
    const greg_t* regs = context->uc_mcontext.gregs;
    fprintf(stderr, "[STACK_CONTEXT] phase=%s RIP=0x%016" PRIXPTR
                    " RSP=0x%016" PRIXPTR " RBP=0x%016" PRIXPTR,
            phase, (uintptr_t)regs[REG_RIP], (uintptr_t)regs[REG_RSP],
            (uintptr_t)regs[REG_RBP]);
    for (unsigned i = 0; i < NGREG; ++i)
        fprintf(stderr, " g%u=0x%016" PRIXPTR, i, (uintptr_t)regs[i]);
    fprintf(stderr, "\n");
}

static void print_stack_aliases(const char* phase, uintptr_t rsp,
                                uintptr_t recalculated_ea) {
    fprintf(stderr, "[STACK_ALIAS] phase=%s saved=0x%016" PRIXPTR
                    " recalculated=0x%016" PRIXPTR
                    " rsp=0x%016" PRIXPTR
                    " saved_minus_base=0x%zX saved_minus_rsp=0x%zX\n",
            phase, g_saved_critical_ea, recalculated_ea, rsp,
            (size_t)(g_saved_critical_ea - g_stack_snapshot_base),
            (size_t)(g_saved_critical_ea - rsp));
}

static void dump_restored_frame(const char* phase, unsigned snapshot_phase,
                                uintptr_t rsp, const ucontext_t* context) {
    if (!phase || !rsp || !g_stack_snapshot_base) return;
    fprintf(stderr, "[RESTORED_FRAME] phase=%s rsp=0x%016" PRIXPTR
                    " range=[-0x200,+0x100]\n", phase, rsp);
    for (int64_t relative = -0x200; relative <= 0x100; relative += 8) {
        uintptr_t ea = (uintptr_t)((int64_t)rsp + relative);
        uint64_t value = 0;
        if (!stack_snapshot_value(snapshot_phase, ea, &value)) continue;
        int match = -1;
        if (context) {
            for (unsigned i = 0; i < NGREG; ++i) {
                if ((uint64_t)context->uc_mcontext.gregs[i] == value) {
                    match = (int)i;
                    break;
                }
            }
        }
        fprintf(stderr, "[RESTORED_FRAME_WORD] phase=%s rel=%04" PRIX64
                        " ea=0x%016" PRIXPTR " value=0x%016" PRIX64,
                phase, (uint64_t)relative, ea, value);
        if (match >= 0) fprintf(stderr, " matches_ucontext_g%u", match);
        fprintf(stderr, "\n");
    }
}

static void print_context_diff(void) {
    if (!g_context_before_make_valid) return;
    const uint8_t* before = (const uint8_t*)&g_context_before_make;
    const uint8_t* after = (const uint8_t*)&g_driver_context;
    size_t changed = 0;
    for (size_t i = 0; i < sizeof(g_driver_context); ++i)
        if (before[i] != after[i]) ++changed;
    fprintf(stderr, "[STACK_CONTEXT_DIFF] before_make_vs_after_make changed=%zu/%zu\n",
            changed, sizeof(g_driver_context));
}

static void print_stack_page_diff(void) {
    if (!g_stack_snapshots[STACK_SNAPSHOT_S3] ||
        !g_stack_snapshots[STACK_SNAPSHOT_S4]) return;
    uintptr_t page = g_saved_critical_ea & ~(uintptr_t)0xFFF;
    size_t page_offset = (size_t)(page - g_stack_snapshot_base);
    unsigned count = 0;
    for (size_t offset = 0; offset + sizeof(uint64_t) <= 0x1000;
         offset += sizeof(uint64_t)) {
        uint64_t before = 0;
        uint64_t after = 0;
        memcpy(&before, g_stack_snapshots[STACK_SNAPSHOT_S3] + page_offset + offset,
               sizeof(before));
        memcpy(&after, g_stack_snapshots[STACK_SNAPSHOT_S4] + page_offset + offset,
               sizeof(after));
        if (before == after) continue;
        fprintf(stderr, "[STACK_PAGE_DIFF] ea=0x%016" PRIXPTR
                        " offset=0x%03zX before=0x%016" PRIX64
                        " after=0x%016" PRIX64 "\n",
                page + offset, offset, before, after);
        if (++count == 128) {
            fprintf(stderr, "[STACK_PAGE_DIFF] truncated\n");
            break;
        }
    }
}

static uint64_t load_memory_value(uintptr_t ea, unsigned width) {
    uint64_t value = 0;
    if (width > sizeof(value)) width = sizeof(value);
    memcpy(&value, (const void*)ea, width);
    return value;
}

static void log_rsp_edge(const GPR_SNAPSHOT* before,
                         const GPR_SNAPSHOT* after) {
    if (!before || !after || before->gpr[4] == after->gpr[4]) return;
    uintptr_t cell = (uintptr_t)after->gpr[4] - UINT64_C(0xF0);
    int64_t delta = (int64_t)(after->gpr[4] - before->gpr[4]);
    int is_frame_pop = delta == INT64_C(0x648);
    uintptr_t instruction_rip = before->rip;
    if (is_frame_pop) {
        ++g_frame_edge_648_occurrence;
        g_frame_edge_648_seen = 1;
        fprintf(stderr, "[FRAME_EDGE_0x648] occurrence=%u\n",
                g_frame_edge_648_occurrence);
        if (g_frame_edge_648_occurrence == 1 && g_critical_ea) {
            g_tracked_cell_ea = g_critical_ea;
            g_tracked_cell_initial = load_memory_value(g_tracked_cell_ea, 8);
            g_cell_trace_armed = 1;
            fprintf(stderr, "[CELL_ARM] occurrence=1 ea=0x%016" PRIXPTR
                            " rsp=0x%016" PRIX64 " offset=%+" PRId64
                            " initial_qword=0x%016" PRIX64 "\n",
                    g_tracked_cell_ea, after->gpr[4],
                    (int64_t)g_tracked_cell_ea - (int64_t)after->gpr[4],
                    g_tracked_cell_initial);
            if (getenv("LWK_STACK_WRITE_TRACE"))
                stack_write_trace_enable();
        }
    }
    uintptr_t tracked_ea = g_tracked_cell_ea ? g_tracked_cell_ea : g_critical_ea;
    int64_t before_offset = (int64_t)tracked_ea - (int64_t)before->gpr[4];
    int64_t after_offset = (int64_t)tracked_ea - (int64_t)after->gpr[4];
    if (g_frame_edge_648_seen && !g_frame_geometry_reacquired &&
        after_offset == INT64_C(0x8A8) && !is_frame_pop) {
        g_frame_geometry_reacquired = 1;
        fprintf(stderr, "[FRAME_GEOMETRY_REACQUIRED] rip=0x%016" PRIXPTR
                        " rsp=0x%016" PRIX64 " final_ea=0x%016" PRIXPTR
                        " offset=0x8A8\n",
                after->rip, after->gpr[4], tracked_ea);
    }
    uint64_t final_value = load_memory_value(tracked_ea, 8);
    if (g_frame_edge_648_seen && (!g_final_cell_value_valid ||
                                  final_value != g_final_cell_last_value)) {
        fprintf(stderr, "[FINAL_EA_VALUE_CHANGE] edge_occurrence=%u"
                        " rip=0x%016" PRIXPTR " rsp=0x%016" PRIX64
                        " final_ea=0x%016" PRIXPTR
                        " old=0x%016" PRIX64 " new=0x%016" PRIX64
                        " final_minus_rsp=%+" PRId64 "\n",
                g_frame_edge_648_occurrence, after->rip, after->gpr[4],
                tracked_ea, g_final_cell_value_valid ? g_final_cell_last_value : 0,
                final_value, after_offset);
        g_final_cell_last_value = final_value;
        g_final_cell_value_valid = 1;
    }
    if (!diagnostic_trace_enabled()) return;
    fprintf(stderr, "[RSP_EDGE] rip=0x%016" PRIXPTR
                    " instruction_rip=0x%016" PRIXPTR
                    " insn=%s"
                    " old_rsp=0x%016" PRIX64 " new_rsp=0x%016" PRIX64
                    " delta=%+" PRId64 " final_ea=0x%016" PRIXPTR
                    " final_value=0x%016" PRIX64
                    " final_minus_old=%+" PRId64
                    " final_minus_new=%+" PRId64
                    " rsp_minus_f0=0x%016" PRIXPTR
                    " rsp_minus_f0_value=0x%016" PRIX64 "\n",
            after->rip, instruction_rip,
            is_frame_pop ? "add rsp,0x648" : "rsp-adjust",
            before->gpr[4], after->gpr[4], delta, tracked_ea,
            final_value, before_offset, after_offset, cell,
            load_memory_value(cell, 8));
}

static void capture_candidate(const GPR_SNAPSHOT* regs) {
    uintptr_t ea = 0;
    unsigned destination = 0;
    unsigned width = 0;
    uintptr_t rip = g_image_base + CANDIDATE_READ_RVA;

    /* The target load is mov rdx,[rsp+rcx+0x688], with rcx=0x220 in
     * the reference occurrence. Keep temporal provenance available even
     * when the generic decoder does not recognize this addressing form. */
    if (regs)
        g_critical_ea = (uintptr_t)regs->gpr[4] + UINT64_C(0x8A8);

    if (g_candidate.captured) {
        if (g_candidate_value_count >= 2 ||
            !decode_mov_memory_read(rip, regs, &ea, &destination, &width)) return;
        g_candidate_values[g_candidate_value_count++] = load_memory_value(ea, width);
        g_second_state_writer_found = find_last_writer(ea, width, &g_second_state_writer);
        return;
    }

    g_candidate.captured = 1;
    g_candidate.read_rip = rip;
    g_candidate.regs = *regs;

    if (!decode_mov_memory_read(rip, regs, &ea, &destination, &width)) {
        ea = g_critical_ea;
        width = 8;
    }

    g_critical_ea = ea;
    stack_snapshot_capture(STACK_SNAPSHOT_S8, "S8");

    g_candidate.ea = ea;
    g_candidate.value = load_memory_value(ea, width);
    fprintf(stderr, "[RUNTIME_POINTER_ORIGIN] value=0x%016" PRIX64
                    " context=0x%016" PRIXPTR " stack=0x%016" PRIXPTR
                    " stack_base=0x%016" PRIXPTR " stack_end=0x%016" PRIXPTR
                    " uc_link=0x%016" PRIXPTR " entry=0x%016" PRIXPTR
                    " driver=0x%016" PRIXPTR " registry=0x%016" PRIXPTR "\n",
            g_candidate.value, (uintptr_t)&g_driver_context,
            (uintptr_t)g_driver_stack, g_stack_snapshot_base,
            g_stack_snapshot_base + g_stack_snapshot_size,
            (uintptr_t)g_driver_context.uc_link, (uintptr_t)g_driver_entry,
            (uintptr_t)g_driver_object, (uintptr_t)g_registry_path);
    g_candidate_values[g_candidate_value_count++] = g_candidate.value;
    g_candidate.writer_found = find_last_writer(ea, width, &g_candidate.writer);
}

static void capture_state_snapshot(const GPR_SNAPSHOT* regs) {
    if (g_state_snapshot_count >= 2) return;
    STATE_SNAPSHOT* snapshot = &g_state_snapshots[g_state_snapshot_count++];
    snapshot->step = g_p33_step;
    snapshot->state_base = regs->gpr[4] + STATE_BASE_OFFSET;
    memcpy(snapshot->bytes, (const void*)snapshot->state_base,
           sizeof(snapshot->bytes));
}

static int install_state_watchpoint(uintptr_t ea) {
    struct perf_event_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.type = PERF_TYPE_BREAKPOINT;
    attr.size = sizeof(attr);
    attr.bp_type = HW_BREAKPOINT_W;
    attr.bp_addr = ea;
    attr.bp_len = HW_BREAKPOINT_LEN_8;
    attr.sample_period = 1;
    attr.sample_type = PERF_SAMPLE_IP;
    attr.wakeup_events = 1;
    attr.disabled = 1;
    g_state_watch_fd = (int)syscall(__NR_perf_event_open, &attr, gettid(),
                                    -1, -1, 0);
    if (g_state_watch_fd < 0) return -1;
    g_state_watch_ea = ea;
    struct f_owner_ex owner = { .type = F_OWNER_TID, .pid = gettid() };
    if (fcntl(g_state_watch_fd, F_SETFL, O_ASYNC | O_NONBLOCK) != 0 ||
        fcntl(g_state_watch_fd, F_SETOWN_EX, &owner) != 0 ||
        fcntl(g_state_watch_fd, F_SETSIG, SIGTRAP) != 0) {
        close(g_state_watch_fd);
        g_state_watch_fd = -1;
        g_state_watch_ea = 0;
        return -1;
    }
    if (ioctl(g_state_watch_fd, PERF_EVENT_IOC_RESET, 0) != 0 ||
        ioctl(g_state_watch_fd, PERF_EVENT_IOC_ENABLE, 0) != 0) {
        close(g_state_watch_fd);
        g_state_watch_fd = -1;
        g_state_watch_ea = 0;
        return -1;
    }
    (void)bp_slot_acquire("state", 1);
    return 0;
}

static int install_tf_slot_watchpoint(uintptr_t ea) {
    struct perf_event_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.type = PERF_TYPE_BREAKPOINT;
    attr.size = sizeof(attr);
    attr.bp_type = HW_BREAKPOINT_W;
    attr.bp_addr = ea;
    attr.bp_len = HW_BREAKPOINT_LEN_8;
    attr.sample_period = 1;
    attr.wakeup_events = 1;
    attr.disabled = 1;
    attr.exclude_kernel = 1;
    attr.exclude_hv = 1;
    g_tf_slot_watch_fd = (int)syscall(__NR_perf_event_open, &attr, gettid(), -1, -1,
                                      PERF_FLAG_FD_CLOEXEC);
    if (g_tf_slot_watch_fd < 0) {
        fprintf(stderr, "[TF_SLOT_HWBP_SETUP] perf_event_open failed errno=%d\n",
                errno);
        return -1;
    }
    g_tf_slot_watch_ea = ea;
    struct f_owner_ex owner = {
        .type = F_OWNER_TID,
        .pid = gettid(),
    };
    int flags = fcntl(g_tf_slot_watch_fd, F_GETFL);
    if (flags < 0 || fcntl(g_tf_slot_watch_fd, F_SETOWN_EX, &owner) != 0 ||
        fcntl(g_tf_slot_watch_fd, F_SETSIG, SIGRTMIN + 7) != 0 ||
        fcntl(g_tf_slot_watch_fd, F_SETFL, flags | O_ASYNC | O_NONBLOCK) != 0 ||
        ioctl(g_tf_slot_watch_fd, PERF_EVENT_IOC_RESET, 0) != 0 ||
        ioctl(g_tf_slot_watch_fd, PERF_EVENT_IOC_ENABLE, 0) != 0) {
        fprintf(stderr, "[TF_SLOT_HWBP_SETUP] fcntl/ioctl failed errno=%d\n",
                errno);
        close(g_tf_slot_watch_fd);
        g_tf_slot_watch_fd = -1;
        return -1;
    }
    fprintf(stderr, "[TF_SLOT_HWBP_SETUP] ea=0x%016" PRIXPTR
                    " step=%" PRIu64 " fd=%d sig=%d\n",
            ea, g_p33_step, g_tf_slot_watch_fd, SIGRTMIN + 7);
    (void)bp_slot_acquire("tf_slot", 1);
    return 0;
}

static void disable_tf_slot_watchpoint(void) {
    if (g_tf_slot_watch_fd < 0) return;
    (void)ioctl(g_tf_slot_watch_fd, PERF_EVENT_IOC_DISABLE, 0);
    close(g_tf_slot_watch_fd);
    g_tf_slot_watch_fd = -1;
    bp_slot_release("tf_slot");
}

static int install_hwwrite_watchpoint(uintptr_t ea) {
    struct perf_event_attr attr;
    if (!ea) return -1;
    uintptr_t host_ea = 0;
    const char* raw_host = getenv("LWK_HWWRITE_RAW_HOST");
    if (raw_host && *raw_host && strcmp(raw_host, "0") != 0) {
        /* Diagnostic raw-host address watch (stack slots of native guest code
         * invoked on the host stack). Not part of the guest EA contract. */
        g_hwwrite_host_ptr = (uintptr_t)ea;
        host_ea = ea;
    } else {
        /* The watch needs the host backing address; the EA passed in is guest. */
        guest_ptr_result_t host = runtime_guest_to_host(ea, 8, GUEST_ACCESS_WRITE);
        if ((!host.host_ptr || host.available_bytes < 8) && g_guest_stack.host_base &&
            ea >= g_guest_stack.guest_base && ea + 8 <= g_guest_stack.guest_base + g_guest_stack.size) {
            /* The owned driver stack is one linear host buffer; the page-provider
             * window only covers its top pages, so translate it directly. */
            host.host_ptr = (uint8_t*)g_guest_stack.host_base + (ea - g_guest_stack.guest_base);
            host.available_bytes = g_guest_stack.guest_base + g_guest_stack.size - ea;
        }
        if (!host.host_ptr || host.available_bytes < 8) {
            fprintf(stderr, "[HWWRITE_SETUP] guest->host translation failed ea=0x%016"
                            PRIXPTR " region=%s reason=%s stack=[0x%016" PRIX64
                            ",+0x%zX) host_base=%p\n", ea,
                    host.region_name ? host.region_name : "?",
                    host.fail_reason ? host.fail_reason : "none",
                    g_guest_stack.guest_base, g_guest_stack.size,
                    g_guest_stack.host_base);
            return -1;
        }
        g_hwwrite_host_ptr = (uintptr_t)host.host_ptr;
        host_ea = (uintptr_t)host.host_ptr;
    }
    memset(&attr, 0, sizeof(attr));
    attr.type = PERF_TYPE_BREAKPOINT;
    attr.size = sizeof(attr);
    attr.bp_type = HW_BREAKPOINT_W;
    attr.bp_addr = host_ea;
    attr.bp_len = HW_BREAKPOINT_LEN_8;
    attr.sample_period = 1;
    attr.wakeup_events = 1;
    attr.disabled = 1;
    attr.exclude_kernel = 1;
    attr.exclude_hv = 1;
    g_hwwrite_fd = (int)syscall(__NR_perf_event_open, &attr, gettid(), -1, -1,
                                PERF_FLAG_FD_CLOEXEC);
    if (g_hwwrite_fd < 0) {
        fprintf(stderr, "[HWWRITE_SETUP] perf_event_open failed ea=0x%016"
                        PRIXPTR " host_ea=0x%016" PRIXPTR " errno=%d\n",
                ea, host_ea, errno);
        return -1;
    }
    g_hwwrite_host_ptr = host_ea;
    struct f_owner_ex owner = {
        .type = F_OWNER_TID,
        .pid = gettid(),
    };
    /* Map the sampling ring and drain it from the handler.  Without this the
     * kernel throttles the breakpoint once its ring buffer fills. */
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    g_hwwrite_mmap_len = page * (1 + 8);
    g_hwwrite_mmap = mmap(NULL, g_hwwrite_mmap_len, PROT_READ | PROT_WRITE,
                          MAP_SHARED, g_hwwrite_fd, 0);
    if (g_hwwrite_mmap == MAP_FAILED) {
        fprintf(stderr, "[HWWRITE_SETUP] mmap failed ea=0x%016" PRIXPTR
                        " errno=%d\n", ea, errno);
        close(g_hwwrite_fd);
        g_hwwrite_fd = -1;
        g_hwwrite_mmap_len = 0;
        return -1;
    }
    int flags = fcntl(g_hwwrite_fd, F_GETFL);
    if (flags < 0 || fcntl(g_hwwrite_fd, F_SETOWN_EX, &owner) != 0 ||
        fcntl(g_hwwrite_fd, F_SETSIG, HWWRITE_SIGNAL) != 0 ||
        fcntl(g_hwwrite_fd, F_SETFL, flags | O_ASYNC | O_NONBLOCK) != 0 ||
        ioctl(g_hwwrite_fd, PERF_EVENT_IOC_RESET, 0) != 0 ||
        ioctl(g_hwwrite_fd, PERF_EVENT_IOC_ENABLE, 0) != 0) {
        fprintf(stderr, "[HWWRITE_SETUP] fcntl/ioctl failed ea=0x%016"
                        PRIXPTR " errno=%d\n", ea, errno);
        if (g_hwwrite_mmap != MAP_FAILED) {
            munmap(g_hwwrite_mmap, g_hwwrite_mmap_len);
            g_hwwrite_mmap = MAP_FAILED;
            g_hwwrite_mmap_len = 0;
        }
        close(g_hwwrite_fd);
        g_hwwrite_fd = -1;
        return -1;
    }
    fprintf(stderr, "[HWWRITE_SETUP] ea=0x%016" PRIXPTR
                    " host_ea=0x%016" PRIXPTR " step=%" PRIu64
                    " fd=%d sig=%d dump_all=%d\n",
            g_hwwrite_ea, g_hwwrite_host_ptr, g_p33_step, g_hwwrite_fd,
            HWWRITE_SIGNAL, g_hwwrite_dump_all);
    (void)bp_slot_acquire("hwwrite", 1);
    return 0;
}

static void disable_hwwrite_watchpoint(void) {
    if (g_hwwrite_mmap != MAP_FAILED) {
        munmap(g_hwwrite_mmap, g_hwwrite_mmap_len);
        g_hwwrite_mmap = MAP_FAILED;
        g_hwwrite_mmap_len = 0;
    }
    if (g_hwwrite_fd < 0) return;
    (void)ioctl(g_hwwrite_fd, PERF_EVENT_IOC_DISABLE, 0);
    close(g_hwwrite_fd);
    g_hwwrite_fd = -1;
    bp_slot_release("hwwrite");
}

/* Execution-anchored relative write watch.
 *
 * LWK_HWWRITE_SLOT_OFFSET alone needs a TF trap at the anchor RIP, which never
 * happens in the native region (the writer's function runs with TF off).
 * LWK_HWWRITE_ANCHOR_RIP arms a *native* execute HWBP at the anchor; on the hit
 * the handler captures RSP, computes ea = rsp + offset and installs the write
 * watch there -- no TF required. */
#define HWWRITE_ANCHOR_SIGNAL (SIGRTMIN + 10)
static int g_hwwrite_anchor_fd = -1;
static uintptr_t g_hwwrite_anchor_rip = 0;

static int install_anchor_exec_watchpoint(uintptr_t rip) {
    struct perf_event_attr attr;
    if (!rip) return -1;
    memset(&attr, 0, sizeof(attr));
    attr.type = PERF_TYPE_BREAKPOINT;
    attr.size = sizeof(attr);
    attr.bp_type = HW_BREAKPOINT_X;
    attr.bp_addr = rip;
    attr.bp_len = sizeof(long);
    attr.sample_period = 1;
    attr.wakeup_events = 1;
    attr.disabled = 0;
    attr.exclude_kernel = 1;
    attr.exclude_hv = 1;
    int fd = (int)syscall(__NR_perf_event_open, &attr, gettid(), -1, -1,
                          PERF_FLAG_FD_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "[HWWRITE_ANCHOR] perf_event_open failed errno=%d\n", errno);
        return -1;
    }
    struct f_owner_ex owner = { .type = F_OWNER_TID, .pid = gettid() };
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || fcntl(fd, F_SETOWN_EX, &owner) != 0 ||
        fcntl(fd, F_SETSIG, HWWRITE_ANCHOR_SIGNAL) != 0 ||
        fcntl(fd, F_SETFL, flags | O_ASYNC | O_NONBLOCK) != 0 ||
        ioctl(fd, PERF_EVENT_IOC_RESET, 0) != 0 ||
        ioctl(fd, PERF_EVENT_IOC_ENABLE, 0) != 0) {
        fprintf(stderr, "[HWWRITE_ANCHOR] configure failed errno=%d\n", errno);
        close(fd);
        return -1;
    }
    g_hwwrite_anchor_fd = fd;
    fprintf(stderr, "[HWWRITE_ANCHOR_ARM] rip=0x%016" PRIXPTR
                    " offset=0x%" PRIX64 " fd=%d signal=%d\n",
            rip, g_hwwrite_slot_offset, fd, HWWRITE_ANCHOR_SIGNAL);
    return 0;
}

static void disable_anchor_exec_watchpoint(void) {
    if (g_hwwrite_anchor_fd < 0) return;
    (void)ioctl(g_hwwrite_anchor_fd, PERF_EVENT_IOC_DISABLE, 0);
    close(g_hwwrite_anchor_fd);
    g_hwwrite_anchor_fd = -1;
}

static void anchor_hwbp_handler(int signal_number, siginfo_t* info,
                                void* context_ptr) {
    (void)signal_number;
    if (!context_ptr || !info || g_hwwrite_anchor_fd < 0 ||
        info->si_fd != g_hwwrite_anchor_fd)
        return;
    ucontext_t* ctx = (ucontext_t*)context_ptr;
    greg_t* raw = ctx->uc_mcontext.gregs;
    uint64_t rsp_now = (uint64_t)raw[REG_RSP];
    uintptr_t rel_ea = (uintptr_t)(rsp_now + g_hwwrite_slot_offset);
    disable_anchor_exec_watchpoint();
    g_hwwrite_ea = rel_ea;
    uint64_t value_before_watch = load_memory_value(rel_ea, 8);
    fprintf(stderr, "[HWWRITE_ANCHOR] at_rip=0x%016" PRIXPTR
                    " rsp=0x%016" PRIX64 " offset=0x%" PRIX64
                    " ea=0x%016" PRIXPTR " value_before_watch=0x%016" PRIX64 "\n",
            (uintptr_t)raw[REG_RIP], rsp_now, g_hwwrite_slot_offset, rel_ea,
            value_before_watch);
    g_hwwrite_armed = install_hwwrite_watchpoint(rel_ea) == 0 ? 1 : 0;
}

/* Consumer anchor: a *native* execute HWBP at the load that consumes the slot.
 * On the hit it records the value read and the current write-hit count, so the
 * driver can pick the write that actually reaches the read (temporal + value
 * differentiator) instead of guessing from RIP order alone. */
#define HWWRITE_CONSUMER_SIGNAL (SIGRTMIN + 11)
static int g_hwwrite_consumer_fd = -1;
static uintptr_t g_hwwrite_consumer_rip = 0;

static int install_consumer_exec_watchpoint(uintptr_t rip) {
    struct perf_event_attr attr;
    if (!rip) return -1;
    memset(&attr, 0, sizeof(attr));
    attr.type = PERF_TYPE_BREAKPOINT;
    attr.size = sizeof(attr);
    attr.bp_type = HW_BREAKPOINT_X;
    attr.bp_addr = rip;
    attr.bp_len = sizeof(long);
    attr.sample_period = 1;
    attr.wakeup_events = 1;
    attr.disabled = 0;
    attr.exclude_kernel = 1;
    attr.exclude_hv = 1;
    int fd = (int)syscall(__NR_perf_event_open, &attr, gettid(), -1, -1,
                          PERF_FLAG_FD_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "[HWWRITE_CONSUMER] perf_event_open failed errno=%d\n", errno);
        return -1;
    }
    struct f_owner_ex owner = { .type = F_OWNER_TID, .pid = gettid() };
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || fcntl(fd, F_SETOWN_EX, &owner) != 0 ||
        fcntl(fd, F_SETSIG, HWWRITE_CONSUMER_SIGNAL) != 0 ||
        fcntl(fd, F_SETFL, flags | O_ASYNC | O_NONBLOCK) != 0 ||
        ioctl(fd, PERF_EVENT_IOC_RESET, 0) != 0 ||
        ioctl(fd, PERF_EVENT_IOC_ENABLE, 0) != 0) {
        fprintf(stderr, "[HWWRITE_CONSUMER] configure failed errno=%d\n", errno);
        close(fd);
        return -1;
    }
    g_hwwrite_consumer_fd = fd;
    fprintf(stderr, "[HWWRITE_CONSUMER_ARM] rip=0x%016" PRIXPTR
                    " fd=%d signal=%d\n", rip, fd, HWWRITE_CONSUMER_SIGNAL);
    return 0;
}

static void disable_consumer_exec_watchpoint(void) {
    if (g_hwwrite_consumer_fd < 0) return;
    (void)ioctl(g_hwwrite_consumer_fd, PERF_EVENT_IOC_DISABLE, 0);
    close(g_hwwrite_consumer_fd);
    g_hwwrite_consumer_fd = -1;
}

static void consumer_hwbp_handler(int signal_number, siginfo_t* info,
                                  void* context_ptr) {
    (void)signal_number;
    if (!context_ptr || !info || g_hwwrite_consumer_fd < 0 ||
        info->si_fd != g_hwwrite_consumer_fd)
        return;
    ucontext_t* ctx = (ucontext_t*)context_ptr;
    greg_t* raw = ctx->uc_mcontext.gregs;
    uint64_t val = g_hwwrite_host_ptr
        ? load_memory_value(g_hwwrite_host_ptr, 8)
        : load_memory_value(g_hwwrite_ea, 8);
    /* The consumer's RSP identifies its frame: a stack EA is reused by many
     * frames, so only writes with the same RSP are the same slot. */
    fprintf(stderr, "[HWWRITE_CONSUMER] rip=0x%016" PRIXPTR
                    " value=0x%016" PRIX64 " rsp=0x%016" PRIX64
                    " hits=%" PRIu64 "\n",
            (uintptr_t)raw[REG_RIP], val, (uint64_t)raw[REG_RSP], g_hwwrite_hits);
    disable_consumer_exec_watchpoint();
}

/* Opt-in native execute HWBP sequence (perf_event, no code patching). Exactly
 * one address is armed at a time; each hit disables/closes that HWBP and arms
 * the next address, preserving the requested sequence with one debug slot.
 * Example: LWK_EXEC_PROBE_RIP=0x14069D466,0x14069D47A,0x14069D48E */
#define EXEC_PROBE_MAX_RIPS 32
typedef struct {
    uintptr_t rip;
    int fd;
} EXEC_PROBE_ENTRY;
static EXEC_PROBE_ENTRY g_exec_probe_entries[EXEC_PROBE_MAX_RIPS];
static unsigned g_exec_probe_count = 0;
static volatile sig_atomic_t g_exec_probe_next = 0;
static uint64_t g_exec_probe_hits = 0;
static struct sigaction g_exec_probe_old_action;
static int g_exec_probe_action_installed = 0;

static int exec_probe_open_disabled(uintptr_t address) {
    struct perf_event_attr attr;
    if (!address) return -1;
    memset(&attr, 0, sizeof(attr));
    attr.type = PERF_TYPE_BREAKPOINT;
    attr.size = sizeof(attr);
    attr.bp_type = HW_BREAKPOINT_X;
    attr.bp_addr = address;
    attr.bp_len = sizeof(long);
    attr.sample_period = 1;
    attr.wakeup_events = 1;
    attr.disabled = 1;
    attr.exclude_kernel = 1;
    attr.exclude_hv = 1;
    int fd = (int)syscall(__NR_perf_event_open, &attr, gettid(),
                          -1, -1, PERF_FLAG_FD_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "[EXEC_PROBE] perf_event_open failed errno=%d\n", errno);
        return -1;
    }
    struct f_owner_ex owner = { .type = F_OWNER_TID, .pid = gettid() };
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || fcntl(fd, F_SETOWN_EX, &owner) != 0 ||
        fcntl(fd, F_SETSIG, SIGRTMIN + 8) != 0 ||
        fcntl(fd, F_SETFL, flags | O_ASYNC | O_NONBLOCK) != 0 ||
        ioctl(fd, PERF_EVENT_IOC_RESET, 0) != 0) {
        fprintf(stderr, "[EXEC_PROBE] configure failed errno=%d\n", errno);
        close(fd);
        return -1;
    }
    (void)bp_slot_acquire("exec_probe", 0);
    return fd;
}

static void exec_probe_handler(int sig, siginfo_t* info, void* ctx) {
    (void)sig;
    unsigned index = (unsigned)g_exec_probe_next;
    if (index >= g_exec_probe_count || !info ||
        info->si_fd != g_exec_probe_entries[index].fd)
        return;

    ++g_exec_probe_hits;
    ucontext_t* uc = (ucontext_t*)ctx;
    if (uc) {
        greg_t* r = uc->uc_mcontext.gregs;
        fprintf(stderr, "[EXEC_PROBE] index=%u hit=%" PRIu64
                        " rip=0x%016" PRIXPTR " rax=0x%016" PRIX64
                        " rcx=0x%016" PRIX64 " rdx=0x%016" PRIX64
                        " r8=0x%016" PRIX64 " r9=0x%016" PRIX64
                            " r11=0x%016" PRIX64 " r12=0x%016" PRIX64
                            " r13=0x%016" PRIX64 " r15=0x%016" PRIX64
                            " r14=0x%016" PRIX64 " rsi=0x%016" PRIX64
                            " rdi=0x%016" PRIX64
                            " rsp=0x%016" PRIX64 " eflags=0x%016" PRIX64
                            " step=%" PRIu64 " trace_active=%d"
                            " guest_flags=0x%016" PRIX64
                            " tracer_mask=0x%016" PRIX64
                            " guest_db=%" PRIu64 " delivered_db=%" PRIu64 "\n",
                    index, g_exec_probe_hits, g_exec_probe_entries[index].rip,
                    (uint64_t)r[REG_RAX], (uint64_t)r[REG_RCX],
                    (uint64_t)r[REG_RDX], (uint64_t)r[REG_R8],
                    (uint64_t)r[REG_R9], (uint64_t)r[REG_R11],
                    (uint64_t)r[REG_R12], (uint64_t)r[REG_R13],
                    (uint64_t)r[REG_R15], (uint64_t)r[REG_R14],
                    (uint64_t)r[REG_RSI], (uint64_t)r[REG_RDI],
                    (uint64_t)r[REG_RSP],
                    (uint64_t)r[REG_EFL], g_p33_step, (int)g_trace_active,
                    g_debug_flags_initialized
                        ? lwk_debug_flags_guest_visible(&g_debug_flags) : 0,
                    g_debug_flags_initialized
                        ? g_debug_flags.tracer_forced_mask : 0,
                    g_guest_db_count, g_guest_db_delivered_count);
    }

    const char* slot_env = getenv("LWK_EXEC_PROBE_DUMP_RSP");
    if (slot_env && *slot_env && uc) {
        greg_t* sr = uc->uc_mcontext.gregs;
        uintptr_t srsp = (uintptr_t)sr[REG_RSP];
        fprintf(stderr, "[EXEC_PROBE_SLOTS] rip=0x%016" PRIXPTR
                        " rsp=0x%016" PRIXPTR,
                (uintptr_t)sr[REG_RIP], srsp);
        const char* c = slot_env;
        while (*c) {
            char* end = NULL;
            unsigned long long off = strtoull(c, &end, 0);
            if (end == c) break;
            uint64_t v = load_memory_value(srsp + (uintptr_t)off, 8);
            fprintf(stderr, " [rsp+0x%llX]=0x%016" PRIX64, off, v);
            c = end;
            while (*c == ',' || *c == ' ' || *c == '\t') ++c;
        }
        fprintf(stderr, "\n");
    }

    const char* ea_env = getenv("LWK_EXEC_PROBE_DUMP_EA");
    if (ea_env && *ea_env && uc) {
        /* Dump absolute guest EAs at a probe hit and classify the qword: a host
         * address in an IAT slot is exactly the contract violation we track, so
         * report both the raw value and its classification. */
        extern bool runtime_host_to_guest(const void* host, uint64_t* guest_out);
        fprintf(stderr, "[EXEC_PROBE_EA] rip=0x%016" PRIXPTR,
                (uintptr_t)uc->uc_mcontext.gregs[REG_RIP]);
        const char* c = ea_env;
        while (*c) {
            char* end = NULL;
            uint64_t ea = strtoull(c, &end, 0);
            if (end == c) break;
            uint64_t v = load_memory_value((uintptr_t)ea, 8);
            uint64_t g = 0;
            int host_maps = runtime_host_to_guest((const void*)(uintptr_t)v, &g);
            fprintf(stderr, " [0x%llX]=0x%016" PRIX64 "(%s)",
                    (unsigned long long)ea, v,
                    host_maps ? "HOST-maps-to-guest" : "not-a-known-host-backing");
            c = end;
            while (*c == ',' || *c == ' ' || *c == '\t') ++c;
        }
        fprintf(stderr, "\n");
    }

    const char* flip_env = getenv("LWK_EXEC_PROBE_FLIP_ZF_RIP");
    if (flip_env && *flip_env && uc &&
        strtoull(flip_env, NULL, 0) == g_exec_probe_entries[index].rip) {
        greg_t* fr = uc->uc_mcontext.gregs;
        unsigned zf_before = (unsigned)((fr[REG_EFL] >> 6) & 1u);
        fr[REG_EFL] ^= (greg_t)0x40;
        fprintf(stderr, "[EXEC_PROBE_FLIP] rip=0x%016" PRIXPTR
                        " zf_before=%u zf_after=%u\n",
                (uintptr_t)fr[REG_RIP], zf_before,
                (unsigned)((fr[REG_EFL] >> 6) & 1u));
    }

    /* Test-only mutation (SOP §6): LWK_EXEC_PROBE_SET_REG=rip:reg=value or
     * rip:reg^=value, ';'-separated. Applied to the probe's ucontext, so it
     * takes effect before the instruction at rip executes. Off by default. */
    const char* setreg_env = getenv("LWK_EXEC_PROBE_SET_REG");
    if (setreg_env && *setreg_env && uc) {
        greg_t* sr = uc->uc_mcontext.gregs;
        const char* spec = setreg_env;
        while (*spec) {
            char* end = NULL;
            uintptr_t rip = (uintptr_t)strtoull(spec, &end, 0);
            if (end == spec || *end != ':') break;
            const char* p = end + 1;
            char name[8] = {0};
            size_t n = 0;
            while (*p && *p != '=' && *p != '^' && n < sizeof(name) - 1)
                name[n++] = *p++;
            int xor_op = (*p == '^');
            if (*p == '^') ++p;
            if (*p != '=') break;
            unsigned long long val = strtoull(p + 1, &end, 0);
            if (rip == g_exec_probe_entries[index].rip) {
                int reg = -1;
                static const struct { const char* n; int r; } names[] = {
                    {"rax", REG_RAX}, {"rcx", REG_RCX}, {"rdx", REG_RDX},
                    {"rbx", REG_RBX}, {"rsp", REG_RSP}, {"rbp", REG_RBP},
                    {"rsi", REG_RSI}, {"rdi", REG_RDI}, {"r8", REG_R8},
                    {"r9", REG_R9}, {"r10", REG_R10}, {"r11", REG_R11},
                    {"r12", REG_R12}, {"r13", REG_R13}, {"r14", REG_R14},
                    {"r15", REG_R15}};
                for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i)
                    if (strcmp(name, names[i].n) == 0) reg = names[i].r;
                if (reg >= 0) {
                    uint64_t before = (uint64_t)sr[reg];
                    sr[reg] = xor_op ? (greg_t)(before ^ (uint64_t)val)
                                     : (greg_t)val;
                    fprintf(stderr, "[EXEC_PROBE_SET] rip=0x%016" PRIXPTR
                                    " reg=%s op=%s before=0x%016" PRIX64
                                    " after=0x%016" PRIX64 "\n",
                            rip, name, xor_op ? "xor" : "set", before,
                            (uint64_t)sr[reg]);
                }
            }
            spec = end;
            while (*spec == ';' || *spec == ' ' || *spec == '\t') ++spec;
        }
    }

    /* Focused counterfactual for the load at 0x2ADE37B: increment only the
     * low byte at its effective source address before the instruction runs.
     * This does not alter registers, flags, or control flow directly. */
    const char* inc_load_byte_env = getenv("LWK_EXEC_PROBE_INC_LOAD_BYTE_RIP");
    if (inc_load_byte_env && *inc_load_byte_env && uc &&
        strtoull(inc_load_byte_env, NULL, 0) ==
            g_exec_probe_entries[index].rip) {
        greg_t* mr = uc->uc_mcontext.gregs;
        uintptr_t ea = (uintptr_t)((uint64_t)mr[REG_RAX] +
                                   (uint64_t)mr[REG_RDX] * 2 + 1);
        volatile uint8_t* source = (volatile uint8_t*)ea;
        uint8_t before = *source;
        *source = (uint8_t)(before + 1);
        fprintf(stderr, "[EXEC_PROBE_INC_LOAD_BYTE] rip=0x%016" PRIXPTR
                        " ea=0x%016" PRIXPTR " before=0x%02X after=0x%02X\n",
                (uintptr_t)mr[REG_RIP], ea, before, *source);
    }

    if (g_hwwrite_ea && g_hwwrite_armed != 1 && getenv("LWK_HWWRITE_ARM_AT_PROBE")) {
        g_hwwrite_armed = install_hwwrite_watchpoint(g_hwwrite_ea) == 0 ? 1 : 0;
        fprintf(stderr, "[HWWRITE_ARM_AT_PROBE] index=%u armed=%d\n",
                index, g_hwwrite_armed);
    }

    (void)ioctl(g_exec_probe_entries[index].fd, PERF_EVENT_IOC_DISABLE, 0);
    close(g_exec_probe_entries[index].fd);
    g_exec_probe_entries[index].fd = -1;
    bp_slot_release("exec_probe");
    ++g_exec_probe_next;
    if (getenv("LWK_EXEC_PROBE_START_TRACE") && uc) {
        greg_t* tr = uc->uc_mcontext.gregs;
        GPR_SNAPSHOT current;
        snapshot_regs(tr, &current);
        current.rip = (uintptr_t)tr[REG_RIP];
        g_trace_active = 1;
        g_trace_done = 0;
        g_single_step_disabled = 0;
        if (!g_debug_flags_initialized) {
            lwk_debug_flags_init(&g_debug_flags, current.rflags);
            g_debug_flags_initialized = 1;
        }
        lwk_debug_flags_set_tracer(&g_debug_flags, 1);
        g_prev_rip = current.rip;
        g_prev_regs = current;
        g_guest_tf_before_instruction =
            (guest_visible_rflags(&current) & LWK_X86_EFLAGS_TF) != 0;
        g_guest_tf_before_valid = 1;
        rktrace_emit_pre(&current);
        tracer_resume_flags(tr);
        fprintf(stderr, "[EXEC_PROBE_TRACE_START] rip=0x%016" PRIXPTR
                        " max_steps=%" PRIu64 "\n",
                current.rip, g_trace_max_steps);
        return;
    }
    if ((unsigned)g_exec_probe_next < g_exec_probe_count) {
        unsigned next = (unsigned)g_exec_probe_next;
        g_exec_probe_entries[next].fd = exec_probe_open_disabled(
            g_exec_probe_entries[next].rip);
        if (g_exec_probe_entries[next].fd < 0 ||
            ioctl(g_exec_probe_entries[next].fd, PERF_EVENT_IOC_ENABLE, 0) != 0)
            fprintf(stderr, "[EXEC_PROBE] enable index=%u failed errno=%d\n",
                    next, errno);
        else
            fprintf(stderr, "[EXEC_PROBE_ARMED] index=%u rip=0x%016" PRIXPTR "\n",
                    next, g_exec_probe_entries[next].rip);
    } else {
        fprintf(stderr, "[EXEC_PROBE_DONE] hits=%" PRIu64 "\n",
                g_exec_probe_hits);
    }
}

static int install_exec_probe_list(const char* list) {
    if (!list || !*list) return -1;
    const char* cursor = list;
    while (*cursor && g_exec_probe_count < EXEC_PROBE_MAX_RIPS) {
        while (*cursor == ',' || *cursor == ';' || *cursor == ' ' ||
               *cursor == '\t' || *cursor == '\n')
            ++cursor;
        if (!*cursor) break;
        errno = 0;
        char* end = NULL;
        unsigned long long value = strtoull(cursor, &end, 0);
        if (end == cursor || errno != 0 || value == 0) {
            fprintf(stderr, "[EXEC_PROBE] invalid RIP list near '%s'\n", cursor);
            return -1;
        }
        EXEC_PROBE_ENTRY* entry = &g_exec_probe_entries[g_exec_probe_count++];
        entry->rip = (uintptr_t)value;
        entry->fd = -1;
        cursor = end;
        if (*cursor && *cursor != ',' && *cursor != ';' &&
            *cursor != ' ' && *cursor != '\t' && *cursor != '\n') {
            fprintf(stderr, "[EXEC_PROBE] invalid separator near '%s'\n", cursor);
            return -1;
        }
    }
    if (*cursor) {
        fprintf(stderr, "[EXEC_PROBE] too many RIPs (max=%u)\n",
                EXEC_PROBE_MAX_RIPS);
        return -1;
    }
    if (!g_exec_probe_count) return -1;

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = exec_probe_handler;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESTART;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGRTMIN + 8, &sa, &g_exec_probe_old_action) != 0) {
        fprintf(stderr, "[EXEC_PROBE] sigaction failed errno=%d\n", errno);
        goto fail;
    }
    g_exec_probe_action_installed = 1;
    g_exec_probe_next = 0;
    g_exec_probe_entries[0].fd = exec_probe_open_disabled(
        g_exec_probe_entries[0].rip);
    if (g_exec_probe_entries[0].fd < 0) {
        (void)sigaction(SIGRTMIN + 8, &g_exec_probe_old_action, NULL);
        g_exec_probe_action_installed = 0;
        goto fail;
    }
    if (ioctl(g_exec_probe_entries[0].fd, PERF_EVENT_IOC_ENABLE, 0) != 0) {
        fprintf(stderr, "[EXEC_PROBE] initial enable failed errno=%d\n", errno);
        (void)sigaction(SIGRTMIN + 8, &g_exec_probe_old_action, NULL);
        g_exec_probe_action_installed = 0;
        goto fail;
    }
    fprintf(stderr, "[EXEC_PROBE_SETUP] count=%u sig=%d\n",
            g_exec_probe_count, SIGRTMIN + 8);
    for (unsigned i = 0; i < g_exec_probe_count; ++i)
        fprintf(stderr, "[EXEC_PROBE_RIP] index=%u rip=0x%016" PRIXPTR
                        " state=%s\n", i, g_exec_probe_entries[i].rip,
                i == 0 ? "ARMED" : "queued");
    return 0;

fail:
    for (unsigned i = 0; i < g_exec_probe_count; ++i) {
        if (g_exec_probe_entries[i].fd >= 0) {
            close(g_exec_probe_entries[i].fd);
            g_exec_probe_entries[i].fd = -1;
        }
    }
    g_exec_probe_count = 0;
    return -1;
}

static void disable_exec_probe(void) {
    for (unsigned i = 0; i < g_exec_probe_count; ++i) {
        if (g_exec_probe_entries[i].fd >= 0) {
            (void)ioctl(g_exec_probe_entries[i].fd, PERF_EVENT_IOC_DISABLE, 0);
            close(g_exec_probe_entries[i].fd);
            g_exec_probe_entries[i].fd = -1;
        }
    }
    if (g_exec_probe_action_installed) {
        (void)sigaction(SIGRTMIN + 8, &g_exec_probe_old_action, NULL);
        g_exec_probe_action_installed = 0;
    }
    if (g_exec_probe_count)
        fprintf(stderr, "[EXEC_PROBE_TOTAL] hits=%" PRIu64
                        " completed=%u count=%u\n", g_exec_probe_hits,
                (unsigned)g_exec_probe_next, g_exec_probe_count);
    g_exec_probe_count = 0;
}

#define CPUID_HWBP_MAX 16
#define CPUID_HWBP_HW_SLOTS 4
typedef struct _CPUID_HWBP_ENTRY {
    uintptr_t address;
    int fd;
    void* mmap;
    size_t mmap_len;
} CPUID_HWBP_ENTRY;

static CPUID_HWBP_ENTRY g_cpuid_hwbp[CPUID_HWBP_MAX];
static unsigned g_cpuid_hwbp_count;
static unsigned g_cpuid_hwbp_armed;
static uintptr_t g_cpuid_hwbp_pending[CPUID_HWBP_MAX];
static unsigned g_cpuid_hwbp_pending_count;
static struct sigaction g_cpuid_hwbp_old_action;
static int g_cpuid_hwbp_sigaction_installed;

static int cpuid_hwbp_open(uintptr_t address) {
    struct perf_event_attr attr;
    if (!address) return -1;
    memset(&attr, 0, sizeof(attr));
    attr.type = PERF_TYPE_BREAKPOINT;
    attr.size = sizeof(attr);
    attr.bp_type = HW_BREAKPOINT_X;
    attr.bp_addr = address;
    attr.bp_len = sizeof(long);
    attr.sample_period = 1;
    attr.wakeup_events = 1;
    attr.disabled = 1;
    attr.exclude_kernel = 1;
    attr.exclude_hv = 1;
    int fd = (int)syscall(__NR_perf_event_open, &attr, gettid(),
                          -1, -1, PERF_FLAG_FD_CLOEXEC);
    if (fd < 0) return -1;
    struct f_owner_ex owner = { .type = F_OWNER_TID, .pid = gettid() };
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || fcntl(fd, F_SETOWN_EX, &owner) != 0 ||
        fcntl(fd, F_SETSIG, SIGRTMIN + 9) != 0 ||
        fcntl(fd, F_SETFL, flags | O_ASYNC | O_NONBLOCK) != 0 ||
        ioctl(fd, PERF_EVENT_IOC_RESET, 0) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int cpuid_hwbp_arm_one(uintptr_t address, const char* phase,
                               uintptr_t released) {
    int fd = cpuid_hwbp_open(address);
    if (fd < 0) return -1;
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    size_t mmap_len = page * (1 + 8);
    void* mmap_ptr = mmap(NULL, mmap_len, PROT_READ | PROT_WRITE,
                          MAP_SHARED, fd, 0);
    if (mmap_ptr == MAP_FAILED) {
        close(fd);
        return -1;
    }
    if (ioctl(fd, PERF_EVENT_IOC_ENABLE, 0) != 0) {
        munmap(mmap_ptr, mmap_len);
        close(fd);
        return -1;
    }
    if (g_cpuid_hwbp_count >= CPUID_HWBP_MAX) {
        (void)ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
        munmap(mmap_ptr, mmap_len);
        close(fd);
        return -1;
    }
    unsigned index = g_cpuid_hwbp_count++;
    g_cpuid_hwbp[index].address = address;
    g_cpuid_hwbp[index].fd = fd;
    g_cpuid_hwbp[index].mmap = mmap_ptr;
    g_cpuid_hwbp[index].mmap_len = mmap_len;
    ++g_cpuid_hwbp_armed;
    if (released)
        fprintf(stderr, "[CPUID_HWBP_SWAP] phase=%s released=0x%016" PRIXPTR
                        " armed=0x%016" PRIXPTR " index=%u fd=%d armed=%u"
                        " pending=%u\n", phase, released, address, index, fd,
                g_cpuid_hwbp_armed, g_cpuid_hwbp_pending_count);
    else
        fprintf(stderr, "[CPUID_HWBP_SETUP] index=%u rip=0x%016" PRIXPTR
                        " fd=%d armed\n", index, address, fd);
    return (int)index;
}

static void cpuid_hwbp_handler(int sig, siginfo_t* info, void* context_ptr) {
    (void)sig;
    if (!info || !context_ptr) return;
    ucontext_t* ctx = (ucontext_t*)context_ptr;
    greg_t* raw = ctx->uc_mcontext.gregs;
    int slot = -1;
    for (unsigned i = 0; i < g_cpuid_hwbp_count; ++i)
        if (g_cpuid_hwbp[i].fd >= 0 && g_cpuid_hwbp[i].fd == info->si_fd) {
            slot = (int)i;
            break;
        }
    if (slot < 0) return;
    uintptr_t rip = (uintptr_t)raw[REG_RIP];
    if (rip != g_cpuid_hwbp[slot].address) {
        fprintf(stderr, "[CPUID_HWBP_MISMATCH] expected=0x%016" PRIXPTR
                        " rip=0x%016" PRIXPTR " signal=%d si_code=%d fd=%d\n",
                g_cpuid_hwbp[slot].address, rip, sig,
                info->si_code, info->si_fd);
        return;
    }
    ULONG leaf = (ULONG)raw[REG_RAX];
    ULONG subleaf = (ULONG)raw[REG_RCX];
    ULONG out[4] = {0, 0, 0, 0};
    cpuid_emu_for_rip(rip, leaf, subleaf, out);
    raw[REG_RAX] = (greg_t)out[0];
    raw[REG_RBX] = (greg_t)out[1];
    raw[REG_RCX] = (greg_t)out[2];
    raw[REG_RDX] = (greg_t)out[3];
    raw[REG_RIP] = (greg_t)(rip + 2);
    ++g_cpuid_emu_count;
    cpuid_emu_note(rip);
    if (g_cpuid_emu_count <= 32)
        fprintf(stderr, "[CPUID_EMU] hwbp rip=0x%016" PRIXPTR
                        " leaf=0x%08X sub=0x%08X -> eax=0x%08X ebx=0x%08X"
                        " ecx=0x%08X edx=0x%08X\n",
                rip, leaf, subleaf, out[0], out[1], out[2], out[3]);
    /* Only four hardware breakpoint slots exist.  Once this site fired, hand
     * its slot to the next queued CPUID site (late .grfn1 sites execute after
     * the startup helper sites).  Remaining armed sites stay armed. */
    if (g_cpuid_hwbp_pending_count > 0) {
        int old_fd = g_cpuid_hwbp[slot].fd;
        uintptr_t released = g_cpuid_hwbp[slot].address;
        g_cpuid_hwbp[slot].fd = -1;
        if (old_fd >= 0) {
            (void)ioctl(old_fd, PERF_EVENT_IOC_DISABLE, 0);
            close(old_fd);
            --g_cpuid_hwbp_armed;
        }
        if (g_cpuid_hwbp[slot].mmap &&
            g_cpuid_hwbp[slot].mmap != MAP_FAILED) {
            munmap(g_cpuid_hwbp[slot].mmap, g_cpuid_hwbp[slot].mmap_len);
            g_cpuid_hwbp[slot].mmap = MAP_FAILED;
            g_cpuid_hwbp[slot].mmap_len = 0;
        }
        uintptr_t next = g_cpuid_hwbp_pending[0];
        for (unsigned i = 1; i < g_cpuid_hwbp_pending_count; ++i)
            g_cpuid_hwbp_pending[i - 1] = g_cpuid_hwbp_pending[i];
        --g_cpuid_hwbp_pending_count;
        if (cpuid_hwbp_arm_one(next, "after_hit", released) < 0) {
            fprintf(stderr, "[CPUID_HWBP_SWAP_FAIL] released=0x%016" PRIXPTR
                            " next=0x%016" PRIXPTR " errno=%d\n",
                    released, next, errno);
        }
    } else if (g_cpuid_hwbp[slot].fd >= 0) {
        /* Keep this site active across repeated executions: drain the
         * sampling ring and refresh the one-period breakpoint. */
        if (g_cpuid_hwbp[slot].mmap &&
            g_cpuid_hwbp[slot].mmap != MAP_FAILED) {
            struct perf_event_mmap_page* meta =
                (struct perf_event_mmap_page*)g_cpuid_hwbp[slot].mmap;
            __u64 head = meta->data_head;
            __sync_synchronize();
            meta->data_tail = head;
        }
        (void)ioctl(g_cpuid_hwbp[slot].fd, PERF_EVENT_IOC_REFRESH, 1);
    }
    /* A pending LWK_HWWRITE_EA watchpoint could not open at startup because
     * the four CPUID hardware slots were all armed.  Once the queued CPUID
     * sites are exhausted, retire this hit site and hand its slot to the
     * write watchpoint. */
    if (g_cpuid_hwbp_pending_count == 0 && g_hwwrite_ea &&
        g_hwwrite_armed != 1 && g_hwwrite_fd < 0) {
        int old_fd = g_cpuid_hwbp[slot].fd;
        uintptr_t released = g_cpuid_hwbp[slot].address;
        g_cpuid_hwbp[slot].fd = -1;
        if (old_fd >= 0) {
            (void)ioctl(old_fd, PERF_EVENT_IOC_DISABLE, 0);
            close(old_fd);
            --g_cpuid_hwbp_armed;
        }
        int hw_rc = install_hwwrite_watchpoint(g_hwwrite_ea);
        g_hwwrite_armed = (hw_rc == 0) ? 1 : 0;
        fprintf(stderr, "[HWWRITE_ARM_AFTER_CPUID] released=0x%016" PRIXPTR
                        " ea=0x%016" PRIXPTR " armed=%d\n",
                released, g_hwwrite_ea, g_hwwrite_armed);
    }
}

static void release_cpuid_hwbp(void) {
    for (unsigned i = 0; i < g_cpuid_hwbp_count; ++i) {
        if (g_cpuid_hwbp[i].fd >= 0) {
            (void)ioctl(g_cpuid_hwbp[i].fd, PERF_EVENT_IOC_DISABLE, 0);
            close(g_cpuid_hwbp[i].fd);
            g_cpuid_hwbp[i].fd = -1;
        }
        if (g_cpuid_hwbp[i].mmap && g_cpuid_hwbp[i].mmap != MAP_FAILED) {
            munmap(g_cpuid_hwbp[i].mmap, g_cpuid_hwbp[i].mmap_len);
            g_cpuid_hwbp[i].mmap = MAP_FAILED;
            g_cpuid_hwbp[i].mmap_len = 0;
        }
    }
    if (g_cpuid_hwbp_count) {
        if (g_cpuid_hwbp_sigaction_installed)
            (void)sigaction(SIGRTMIN + 9, &g_cpuid_hwbp_old_action, NULL);
        g_cpuid_hwbp_sigaction_installed = 0;
        fprintf(stderr, "[CPUID_HWBP_RELEASE] count=%u\n",
                g_cpuid_hwbp_count);
    }
    for (size_t i = 0; i < g_cpuid_emu_rva_count; ++i)
        fprintf(stderr, "[CPUID_SITE_HITS] rva=0x%08" PRIX32
                        " hits=%" PRIu64 "\n",
                g_cpuid_emu_rvas[i], g_cpuid_emu_hits[i]);
    g_cpuid_hwbp_count = 0;
    g_cpuid_hwbp_armed = 0;
    g_cpuid_hwbp_pending_count = 0;
}

static int install_cpuid_hwbp(void) {
    const char* env = getenv("LWK_CPUID_HWBP");
    if (env && strcmp(env, "0") == 0) return 0;
    if (!g_image_base) return 0;
    uintptr_t addresses[CPUID_HWBP_MAX] = {0};
    unsigned count = 0;
    if (env && *env) {
        const char* cursor = env;
        while (*cursor && count < CPUID_HWBP_MAX) {
            while (*cursor == ',' || *cursor == ' ' || *cursor == '\t')
                ++cursor;
            if (!*cursor) break;
            char* end = NULL;
            unsigned long long v = strtoull(cursor, &end, 0);
            if (end == cursor) break;
            addresses[count++] = (uintptr_t)v;
            cursor = end;
        }
    } else {
        /* Default CPUID sites for the known target builds.  Select by the
         * actual 0F A2 bytes at each candidate RVA so a build never arms a
         * v1.19 site in v1.18 (or vice versa).  This is the validated v1.19
         * set: v1.19 executes four .text sites during core init plus three
         * .grfn1 sites (one later leaf 0x80000008 site after the
         * physical-address scan). */
        for (size_t i = 0;
             i < sizeof(g_cpuid_site_rvas) / sizeof(g_cpuid_site_rvas[0]) &&
             count < CPUID_HWBP_MAX;
             ++i) {
            uintptr_t addr = g_image_base + (uintptr_t)g_cpuid_site_rvas[i];
            if (!g_image_end || addr + 2 > g_image_end) continue;
            const uint8_t* code =
                (const uint8_t*)lwk_address_space_translate_read(addr, 2);
            if (!code) code = (const uint8_t*)addr;
            if (code && code[0] == 0x0f && code[1] == 0xa2)
                addresses[count++] = addr;
        }
    }
    if (!count) return 0;
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = cpuid_hwbp_handler;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESTART;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGRTMIN + 9, &sa, &g_cpuid_hwbp_old_action) != 0) {
        fprintf(stderr, "[CPUID_HWBP_SETUP] sigaction failed errno=%d\n", errno);
        return -1;
    }
    g_cpuid_hwbp_sigaction_installed = 1;
    g_cpuid_hwbp_count = 0;
    g_cpuid_hwbp_armed = 0;
    g_cpuid_hwbp_pending_count = 0;
    for (unsigned i = 0; i < count; ++i) {
        if (g_cpuid_hwbp_armed < CPUID_HWBP_HW_SLOTS &&
            cpuid_hwbp_arm_one(addresses[i], NULL, 0) >= 0)
            continue;
        if (g_cpuid_hwbp_pending_count < CPUID_HWBP_MAX) {
            g_cpuid_hwbp_pending[g_cpuid_hwbp_pending_count++] = addresses[i];
            fprintf(stderr, "[CPUID_HWBP_QUEUED] rip=0x%016" PRIXPTR
                            " pending=%u\n", addresses[i],
                    g_cpuid_hwbp_pending_count);
        }
    }
    if (!g_cpuid_hwbp_armed) {
        (void)sigaction(SIGRTMIN + 9, &g_cpuid_hwbp_old_action, NULL);
        g_cpuid_hwbp_sigaction_installed = 0;
        fprintf(stderr, "[CPUID_HWBP_UNAVAILABLE] sites=%u reason=perf_unavailable\n",
                count);
        return -1;
    }
    return 0;
}

static int install_frame_return_breakpoint(FRAME_RETURN_BREAKPOINT* bp,
                                           uintptr_t address) {
    struct perf_event_attr attr;
    if (!bp || !address) return -1;
    memset(&attr, 0, sizeof(attr));
    attr.type = PERF_TYPE_BREAKPOINT;
    attr.size = sizeof(attr);
    attr.bp_type = HW_BREAKPOINT_X;
    attr.bp_addr = address;
    /* x86 perf execution breakpoints require sizeof(long) on this kernel. */
    attr.bp_len = sizeof(long);
    attr.sample_period = 1;
    attr.wakeup_events = 1;
    attr.disabled = 1;
    attr.exclude_kernel = 1;
    attr.exclude_hv = 1;
    bp->fd = (int)syscall(__NR_perf_event_open, &attr, 0, -1, -1, 0);
    if (bp->fd < 0) return -1;
    bp->address = address;
    if (fcntl(bp->fd, F_SETFL, O_ASYNC | O_NONBLOCK) != 0 ||
        fcntl(bp->fd, F_SETOWN, getpid()) != 0 ||
        fcntl(bp->fd, F_SETSIG, SIGTRAP) != 0 ||
        ioctl(bp->fd, PERF_EVENT_IOC_RESET, 0) != 0 ||
        ioctl(bp->fd, PERF_EVENT_IOC_ENABLE, 0) != 0) {
        close(bp->fd);
        bp->fd = -1;
        return -1;
    }
    (void)bp_slot_acquire("frame_return", 0);
    return 0;
}

static int install_cmov_sink_probe(CMOV_SINK_PROBE* probe, uintptr_t address) {
    if (!probe || !address) return -1;
    FRAME_RETURN_BREAKPOINT bp = {
        .fd = -1,
        .address = address,
    };
    if (install_frame_return_breakpoint(&bp, address) != 0) return -1;
    probe->fd = bp.fd;
    probe->address = address;
    probe->hits = 0;
    probe->captured = 0;
    return 0;
}

static int cmov_sink_probe_hit(uintptr_t rip, const greg_t* raw) {
    if (!raw) return 0;
    for (unsigned i = 0; i < g_cmov_sink_probe_count; ++i) {
        CMOV_SINK_PROBE* probe = &g_cmov_sink_probes[i];
        if (probe->fd < 0 || probe->address != rip) continue;
        ++probe->hits;
        probe->rip = rip;
        probe->rflags = (uint64_t)raw[REG_EFL];
        probe->rcx = (uint64_t)raw[REG_RCX];
        probe->r13 = (uint64_t)raw[REG_R13];
        probe->rsp = (uint64_t)raw[REG_RSP];
        probe->rsp70 = *(const volatile uint64_t*)((uintptr_t)raw[REG_RSP] + 0x70);
        probe->captured = 1;
        (void)ioctl(probe->fd, PERF_EVENT_IOC_DISABLE, 0);
        close(probe->fd);
        probe->fd = -1;
        ++g_cmov_sink_probe_next;
        if (g_cmov_sink_probe_next < g_cmov_sink_probe_count) {
            CMOV_SINK_PROBE* next = &g_cmov_sink_probes[g_cmov_sink_probe_next];
            (void)install_cmov_sink_probe(next, next->address);
        }
        return 1;
    }
    return 0;
}

static void disable_cmov_sink_probes(void) {
    for (unsigned i = 0; i < g_cmov_sink_probe_count; ++i) {
        if (g_cmov_sink_probes[i].fd >= 0) {
            (void)ioctl(g_cmov_sink_probes[i].fd, PERF_EVENT_IOC_DISABLE, 0);
            close(g_cmov_sink_probes[i].fd);
            g_cmov_sink_probes[i].fd = -1;
        }
    }
    g_cmov_sink_probe_count = 0;
    g_cmov_sink_probe_next = 0;
}

static int trace_ignore_parse_u64(const char* text, uintptr_t* out) {
    if (!text || !*text || !out) return 0;
    char* end = NULL;
    unsigned long long value = strtoull(text, &end, 0);
    if (end == text) return 0;
    *out = (uintptr_t)value;
    return 1;
}

static int configure_trace_ignore_pairs(void) {
    g_trace_ignore_pair_count = 0;
    const char* list = getenv("LWK_TRACE_IGNORE_PAIRS");
    if (list && *list) {
        const char* cursor = list;
        while (*cursor && g_trace_ignore_pair_count < TRACE_IGNORE_MAX_PAIRS) {
            while (*cursor == ',' || *cursor == ';' || *cursor == ' ' ||
                   *cursor == '\t' || *cursor == '\n')
                ++cursor;
            if (!*cursor) break;
            const char* sep = cursor;
            while (*sep && *sep != ':') ++sep;
            if (*sep != ':') break;
            char start_buf[32];
            size_t start_len = (size_t)(sep - cursor);
            if (start_len == 0 || start_len >= sizeof(start_buf)) break;
            memcpy(start_buf, cursor, start_len);
            start_buf[start_len] = '\0';
            const char* exit_begin = sep + 1;
            const char* exit_end = exit_begin;
            while (*exit_end && *exit_end != ',' && *exit_end != ';')
                ++exit_end;
            char exit_buf[32];
            size_t exit_len = (size_t)(exit_end - exit_begin);
            if (exit_len == 0 || exit_len >= sizeof(exit_buf)) break;
            memcpy(exit_buf, exit_begin, exit_len);
            exit_buf[exit_len] = '\0';
            uintptr_t start = 0, exit_rip = 0;
            if (trace_ignore_parse_u64(start_buf, &start) &&
                trace_ignore_parse_u64(exit_buf, &exit_rip) &&
                start && exit_rip) {
                TRACE_IGNORE_PAIR* pair =
                    &g_trace_ignore_pairs[g_trace_ignore_pair_count++];
                pair->start_rip = start;
                pair->end_rip = exit_rip;
                pair->fd = -1;
            }
            cursor = exit_end;
        }
    }
    if (g_trace_ignore_pair_count == 0) {
        uintptr_t start = 0, exit_rip = 0;
        if (trace_ignore_parse_u64(getenv("LWK_TRACE_IGNORE_START_RIP"),
                                   &start) &&
            trace_ignore_parse_u64(getenv("LWK_TRACE_IGNORE_EXIT_RIP"),
                                   &exit_rip) &&
            start && exit_rip) {
            g_trace_ignore_pairs[0].start_rip = start;
            g_trace_ignore_pairs[0].end_rip = exit_rip;
            g_trace_ignore_pairs[0].fd = -1;
            g_trace_ignore_pair_count = 1;
        }
    }
    for (unsigned i = 0; i < g_trace_ignore_pair_count; ++i)
        fprintf(stderr, "[TRACE_IGNORE_PAIR] #%u start=0x%016" PRIXPTR
                        " exit=0x%016" PRIXPTR "\n",
                i, g_trace_ignore_pairs[i].start_rip,
                g_trace_ignore_pairs[i].end_rip);
    g_trace_ignore_configured = g_trace_ignore_pair_count > 0;
    return (int)g_trace_ignore_pair_count;
}

static int configure_trace_allow_pairs(void) {
    g_trace_allow_count = 0;
    const char* list = getenv("LWK_TRACE_ALLOW_PAIRS");
    if (list && *list) {
        const char* cursor = list;
        while (*cursor && g_trace_allow_count < TRACE_ALLOW_MAX_REGIONS) {
            while (*cursor == ',' || *cursor == ';' || *cursor == ' ' ||
                   *cursor == '\t' || *cursor == '\n')
                ++cursor;
            if (!*cursor) break;
            const char* sep = cursor;
            while (*sep && *sep != ':') ++sep;
            if (*sep != ':') break;
            char start_buf[32];
            size_t start_len = (size_t)(sep - cursor);
            if (start_len == 0 || start_len >= sizeof(start_buf)) break;
            memcpy(start_buf, cursor, start_len);
            start_buf[start_len] = '\0';
            const char* exit_begin = sep + 1;
            const char* exit_end = exit_begin;
            while (*exit_end && *exit_end != ',' && *exit_end != ';')
                ++exit_end;
            char exit_buf[32];
            size_t exit_len = (size_t)(exit_end - exit_begin);
            if (exit_len == 0 || exit_len >= sizeof(exit_buf)) break;
            memcpy(exit_buf, exit_begin, exit_len);
            exit_buf[exit_len] = '\0';
            uintptr_t start = 0, exit_rip = 0;
            if (trace_ignore_parse_u64(start_buf, &start) &&
                trace_ignore_parse_u64(exit_buf, &exit_rip) && start && exit_rip) {
                TRACE_ALLOW_REGION* region = &g_trace_allow_regions[g_trace_allow_count++];
                region->start_rip = start;
                region->exit_rip = exit_rip;
                region->fd = -1;
            }
            cursor = exit_end;
        }
    }
    const char* max_env = getenv("LWK_TRACE_ALLOW_MAX");
    if (max_env && *max_env) {
        char* end = NULL;
        unsigned long long value = strtoull(max_env, &end, 0);
        if (end != max_env && value > 0) g_trace_allow_max = value;
    }
    const char* step_over_env = getenv("LWK_TRACE_ALLOW_STEP_OVER");
    g_trace_allow_step_over = step_over_env && *step_over_env &&
                              strcmp(step_over_env, "0") != 0;
    for (unsigned i = 0; i < g_trace_allow_count; ++i)
        fprintf(stderr, "[TRACE_ALLOW_PAIR] #%u start=0x%016" PRIXPTR
                        " exit=0x%016" PRIXPTR "\n",
                i, g_trace_allow_regions[i].start_rip,
                g_trace_allow_regions[i].exit_rip);
    g_trace_allow_configured = g_trace_allow_count > 0;
    return (int)g_trace_allow_count;
}

static void trace_ignore_async_handler(int signal_number, siginfo_t* info,
                                       void* context_ptr) {
    ++g_trace_ignore_signal_hits;
    g_trace_ignore_signal_active = g_trace_ignore_region.active;
    g_trace_ignore_signal_fd = info ? info->si_fd : -1;
    g_trace_ignore_signal_rip = context_ptr
        ? (uintptr_t)((ucontext_t*)context_ptr)->uc_mcontext.gregs[REG_RIP] : 0;
    if (!context_ptr || !info || info->si_fd != g_trace_ignore_fd ||
        g_trace_ignore_signal_rip != g_trace_ignore_region.end_rip)
        return;
    ucontext_t* context = (ucontext_t*)context_ptr;
    greg_t* raw = context->uc_mcontext.gregs;
    g_trace_ignore_exit_guest_tf =
        (lwk_debug_flags_guest_visible(&g_debug_flags) &
         LWK_X86_EFLAGS_TF) != 0;
    g_trace_ignore_debug_capture = 1;
    trace_ignore_debug_snapshot(IGNDBG_SIGRT_PRE, signal_number, info, raw,
                                 g_guest_tf_before_instruction,
                                 (raw[REG_EFL] & LWK_X86_EFLAGS_TF) != 0, 0);
    g_trace_ignore_region.active = 0;
    ++g_trace_ignore_region.exit_count;
    fprintf(stderr, "[VIRTUALIZE] kind=IGNORE_EXIT from=0x%016" PRIXPTR
                    " to=0x%016" PRIXPTR " actual=1 round=%" PRIu64 "\n",
            g_trace_ignore_region.start_rip, g_trace_ignore_signal_rip,
            g_trace_ignore_region.exit_count);
    /* Native step-out must use the same fault path as the no-step run. */
    g_trace_active = g_trace_ignore_async.trace_active_before;
    /* Disarm and release the exit breakpoint; it is opened again on the next
     * matching start so only one slot is held at a time. */
    (void)ioctl(info->si_fd, PERF_EVENT_IOC_DISABLE, 0);
    close(info->si_fd);
    bp_slot_release("ignore_exit");
    if (g_trace_ignore_active_pair >= 0 &&
        g_trace_ignore_active_pair < (int)g_trace_ignore_pair_count)
        g_trace_ignore_pairs[g_trace_ignore_active_pair].fd = -1;
    g_trace_ignore_active_pair = -1;
    g_trace_ignore_fd = -1;
    g_trace_ignore_signal_valid = 1;
    trace_ignore_set_state(TRACE_IGNORE_REARM_PENDING,
                           IGNORE_WRITE_SIGRT_EXIT,
                           g_trace_ignore_signal_rip);
    g_trace_ignore_async.exit_hits++;
    g_trace_ignore_async.signal_valid = 1;
    g_trace_ignore_async.rearm_pending = 1;
    raw[REG_EFL] |= (greg_t)(X86_EFLAGS_RF | LWK_X86_EFLAGS_TF);
    /* Preserve guest ownership separately; the TF added below belongs to the
     * tracer and is reconciled by the first SIGTRAP after the exit signal. */
    g_guest_tf_before_instruction = g_trace_ignore_exit_guest_tf;
    g_guest_tf_before_valid = 1;
    trace_ignore_debug_snapshot(IGNDBG_SIGRT_POST_RAW, signal_number, info, raw,
                                g_guest_tf_before_instruction, 1, 0);
    trace_ignore_debug_snapshot(IGNDBG_SIGRT_POST_DEBUG, signal_number, info, raw,
                                g_guest_tf_before_instruction, 1, 0);
}

static void tf_slot_hwbp_handler(int signal_number, siginfo_t* info,
                                 void* context_ptr) {
    (void)signal_number;
    if (g_tf_slot_watch_done) return;
    if (!context_ptr || !info || info->si_fd != g_tf_slot_watch_fd) return;
    ucontext_t* ctx = (ucontext_t*)context_ptr;
    greg_t* raw = ctx->uc_mcontext.gregs;
    uintptr_t writer_rip = (uintptr_t)raw[REG_RIP];
    if (!lwk_address_space_is_guest_exec(writer_rip)) {
        ++g_tf_slot_watch_host_hits;
        if (g_tf_slot_watch_host_hits <= 4)
            fprintf(stderr, "[TF_SLOT_HWBP_HOST_IGNORED] rip=0x%016" PRIXPTR
                            " ea=0x%016" PRIXPTR " count=%" PRIu64 "\n",
                    writer_rip, g_tf_slot_watch_ea, g_tf_slot_watch_host_hits);
        return;
    }
    uint64_t slot_value = load_memory_value(g_tf_slot_watch_ea, 8);
    if ((slot_value & LWK_X86_EFLAGS_TF) == 0) return;
    g_tf_slot_watch_done = 1;
    fprintf(stderr,
            "[TF_SLOT_HWBP] ea=0x%016" PRIXPTR " value=0x%016" PRIX64
            " rip=0x%016" PRIXPTR " rsp=0x%016" PRIX64
            " raw_flags=0x%016" PRIX64 " guest_flags=0x%016" PRIX64
            " tracer_mask=0x%016" PRIX64 " prev_rip=0x%016" PRIXPTR
            " step=%" PRIu64 " tid=%d owner_tid=%d\n",
            g_tf_slot_watch_ea, slot_value,
            (uintptr_t)raw[REG_RIP], (uint64_t)raw[REG_RSP],
            (uint64_t)raw[REG_EFL],
            g_debug_flags_initialized
                ? lwk_debug_flags_guest_visible(&g_debug_flags) : 0,
            g_debug_flags_initialized
                ? g_debug_flags.tracer_forced_mask : 0,
            g_prev_rip, g_p33_step, gettid(), getpid());
    uintptr_t post_rip = (uintptr_t)raw[REG_RIP];
    fprintf(stderr, "[TF_SLOT_HWBP_CODE] post_rip=0x%016" PRIXPTR " bytes=",
            post_rip);
    for (int i = -16; i < 16; ++i)
        fprintf(stderr, "%02X", ((const uint8_t*)post_rip)[i]);
    fputc('\n', stderr);
    for (unsigned i = 0; i < 16; ++i)
        fprintf(stderr, "  %s=0x%016" PRIX64 "\n", g_reg_names[i],
                (uint64_t)ctx->uc_mcontext.gregs[g_ucontext_regs[i]]);
    (void)ioctl(g_tf_slot_watch_fd, PERF_EVENT_IOC_DISABLE, 0);
    disable_tf_slot_watchpoint();
}

/* Generic HW write watch handler.  No TF gate: reports the store even while
 * the target is executing natively.  Read-only w.r.t. guest state. */
static void drain_hwwrite_ring(void) {
    if (g_hwwrite_mmap == MAP_FAILED) return;
    struct perf_event_mmap_page* meta =
        (struct perf_event_mmap_page*)g_hwwrite_mmap;
    __u64 head = meta->data_head;
    /* Pair the head load with the sample data written by the kernel. */
    __sync_synchronize();
    /* We do not need the samples themselves; advancing the tail discards them
     * and keeps the event from being throttled. */
    meta->data_tail = head;
}

/* Store decoder for the HWWRITE value filter.
 *
 * The data breakpoint traps after the store, so reading memory at the watched
 * address can return the previous value (or a half-updated one when the store
 * is narrower than the read).  Decode the retired instruction and return the
 * value it actually stored when its effective address is `ea`.
 *
 * Covered forms (enough for a hot stack slot): mov r/m,r (88/89),
 * mov r/m,imm (C6/C7), push r64 / push imm, call rel32.  Returns 0 when the
 * instruction cannot be attributed to `ea`, leaving the memory read as-is. */
static int hwwrite_store_value(uintptr_t post_rip, const greg_t* raw,
                               uintptr_t ea, uint64_t* out, int* out_width) {
    const uint8_t* code = (const uint8_t*)post_rip;
    if (!code || !out || !out_width) return 0;
    for (int back = 1; back <= 15; ++back) {
        const uint8_t* p = code - back;
        int rex = 0;
        while (*p == 0x66 || *p == 0x67 || *p == 0xF2 || *p == 0xF3 ||
               *p == 0x2E || *p == 0x36 || *p == 0x3E || *p == 0x26 ||
               *p == 0x64 || *p == 0x65 ||
               (*p >= 0x40 && *p <= 0x4F)) {
            if (*p >= 0x40 && *p <= 0x4F) rex = *p;
            ++p;
        }
        const uint8_t op = *p++;
        if (op >= 0x50 && op <= 0x57) {
            if (p != code) continue;              /* no immediate/prefix tail */
            if ((uintptr_t)raw[REG_RSP] != ea) continue;
            int reg = (op - 0x50) | ((rex & 1) ? 8 : 0);
            *out = (uint64_t)raw[g_ucontext_regs[reg]];
            *out_width = 8;
            return 1;
        }
        if (op == 0xE8) {
            if (p + 4 != code) continue;
            if ((uintptr_t)raw[REG_RSP] != ea) continue;
            *out = (uint64_t)post_rip;            /* pushed return address */
            *out_width = 8;
            return 1;
        }
        if (op == 0x6A || op == 0x68) {
            const int imm_len = (op == 0x6A) ? 1 : 4;
            if (p + imm_len != code) continue;
            if ((uintptr_t)raw[REG_RSP] != ea) continue;
            *out = (op == 0x6A)
                ? (uint64_t)(int64_t)(int8_t)p[0]
                : (uint64_t)(int64_t)(int32_t)((uint32_t)p[0] |
                                               ((uint32_t)p[1] << 8) |
                                               ((uint32_t)p[2] << 16) |
                                               ((uint32_t)p[3] << 24));
            *out_width = 8;
            return 1;
        }
        if (op != 0x88 && op != 0x89 && op != 0xC6 && op != 0xC7) continue;
        const uint8_t modrm = *p++;
        const int mod = modrm >> 6;
        const int rm = modrm & 7;
        if (mod == 3) continue;
        int base_reg = rm;
        int index_reg = -1;
        int scale = 1;
        int32_t disp = 0;
        int rip_relative = 0;
        if (rm == 4) {
            const uint8_t sib = *p++;
            base_reg = sib & 7;
            index_reg = ((sib >> 3) & 7) | ((rex & 2) ? 8 : 0);
            scale = 1 << (sib >> 6);
            if (base_reg == 5 && mod == 0) {
                base_reg = -1;                     /* disp32 only */
            }
        } else if (rm == 5 && mod == 0) {
            rip_relative = 1;
        }
        if (mod == 1) {
            disp = (int8_t)*p++;
        } else if (mod == 2 || (rip_relative && mod == 0)) {
            int32_t d = 0;
            memcpy(&d, p, sizeof(d));
            p += 4;
            disp = d;
        }
        const size_t imm_len = (op == 0xC6) ? 1u : (op == 0xC7) ? 4u : 0u;
        if (p + imm_len != code) continue;
        uint64_t addr;
        if (rip_relative) {
            addr = (uint64_t)(uintptr_t)(p + imm_len) + (int64_t)disp;
        } else {
            const uint64_t base_val =
                (base_reg >= 0) ? (uint64_t)raw[g_ucontext_regs[base_reg]] : 0;
            const uint64_t idx_val =
                (index_reg >= 0) ? (uint64_t)raw[g_ucontext_regs[index_reg]] : 0;
            addr = base_val + idx_val * (uint64_t)scale + (int64_t)disp;
        }
        if ((uintptr_t)addr != ea) continue;
        if (op == 0x88 || op == 0x89) {
            const int reg = ((modrm >> 3) & 7) | ((rex & 4) ? 8 : 0);
            *out = (uint64_t)raw[g_ucontext_regs[reg]];
            *out_width = (op == 0x88) ? 1 : ((rex & 8) ? 8 : 4);
        } else {
            *out = (op == 0xC6)
                ? (uint64_t)p[0]
                : (uint64_t)(uint32_t)((uint32_t)p[0] |
                                       ((uint32_t)p[1] << 8) |
                                       ((uint32_t)p[2] << 16) |
                                       ((uint32_t)p[3] << 24));
            *out_width = (op == 0xC6) ? 1 : ((rex & 8) ? 8 : 4);
        }
        return 1;
    }
    return 0;
}

static void hwwrite_hwbp_handler(int signal_number, siginfo_t* info,
                                 void* context_ptr) {
    (void)signal_number;
    if (g_hwwrite_done) return;
    /* Same si_fd guard as the TF-slot handler: ignore stray/NULL/mismatched. */
    if (!context_ptr || !info || g_hwwrite_fd < 0 ||
        info->si_fd != g_hwwrite_fd)
        return;
    drain_hwwrite_ring();
    /* A throttled sampling event is re-armed through REFRESH; combined with
     * draining this keeps notifications flowing for both guest and host hits. */
    (void)ioctl(g_hwwrite_fd, PERF_EVENT_IOC_REFRESH, 1);
    ucontext_t* ctx = (ucontext_t*)context_ptr;
    greg_t* raw = ctx->uc_mcontext.gregs;
    uintptr_t writer_rip = (uintptr_t)raw[REG_RIP];
    if (!lwk_address_space_is_guest_exec(writer_rip)) {
        ++g_hwwrite_host_hits;
        if (g_hwwrite_host_hits <= 4)
            fprintf(stderr, "[HWWRITE_HOST_IGNORED] rip=0x%016" PRIXPTR
                            " ea=0x%016" PRIXPTR " count=%" PRIu64 "\n",
                    writer_rip, g_hwwrite_ea, g_hwwrite_host_hits);
        return;
    }
    uint64_t value = g_hwwrite_host_ptr
        ? load_memory_value(g_hwwrite_host_ptr, 8)
        : load_memory_value(g_hwwrite_ea, 8);
    int store_width = 8;
    {
        /* Prefer the value the instruction actually stored: the memory read
         * above can return the previous value (or a partial one for narrow
         * stores), which made the value filter miss the write it was looking
         * for. */
        uint64_t stored = 0;
        int stored_width = 0;
        if (hwwrite_store_value((uintptr_t)raw[REG_RIP], raw, g_hwwrite_ea,
                                &stored, &stored_width)) {
            value = stored;
            store_width = stored_width;
            ++g_hwwrite_decoded;
        }
    }
    ++g_hwwrite_hits;
    /* Optional value filter: on a hot slot, log only the write whose stored
     * value matches, so the one-shot/DUMP_ALL cap is not consumed by churn. */
    if (g_hwwrite_filter_enable && value != g_hwwrite_filter_value)
        return;
    ++g_hwwrite_logged;
    /* One buffered write per hit: the unbuffered multi-fprintf form issues ~20
     * write() syscalls per hit, which is slow enough to let the kernel throttle
     * a dense burst of stores. */
    char line[2048];
    int n = snprintf(line, sizeof(line),
            "[HWWRITE] ea=0x%016" PRIXPTR " value=0x%016" PRIX64
            " rip_writer=0x%016" PRIXPTR " rsp=0x%016" PRIX64
            " prev_rip=0x%016" PRIXPTR " step=%" PRIu64 " tid=%d"
            " hit=%" PRIu64 " dump_all=%d\n",
            g_hwwrite_ea, value, (uintptr_t)raw[REG_RIP],
            (uint64_t)raw[REG_RSP], g_prev_rip, g_p33_step, gettid(),
            g_hwwrite_hits, g_hwwrite_dump_all);
    uintptr_t post_rip = (uintptr_t)raw[REG_RIP];
    n += snprintf(line + n, sizeof(line) - (size_t)n,
                  "[HWWRITE_CODE] post_rip=0x%016" PRIXPTR " bytes=",
                  post_rip);
    for (int i = -16; i < 16 && n < (int)sizeof(line) - 3; ++i)
        n += snprintf(line + n, sizeof(line) - (size_t)n, "%02X",
                      ((const uint8_t*)post_rip)[i]);
    n += snprintf(line + n, sizeof(line) - (size_t)n, "\n");
    for (unsigned i = 0; i < 16 && n < (int)sizeof(line) - 32; ++i)
        n += snprintf(line + n, sizeof(line) - (size_t)n,
                      " %s=0x%016" PRIX64, g_reg_names[i],
                      (uint64_t)ctx->uc_mcontext.gregs[g_ucontext_regs[i]]);
    n += snprintf(line + n, sizeof(line) - (size_t)n, "\n");
    if (n > 0) {
        ssize_t unused = write(STDERR_FILENO, line, (size_t)n);
        (void)unused;
    }
    if (getenv("LWK_HWWRITE_STACK")) {
        char stack_line[2048];
        uintptr_t sp = (uintptr_t)raw[REG_RSP];
        int sn = snprintf(stack_line, sizeof(stack_line),
                          "[HWWRITE_STACK] rip=0x%016" PRIXPTR
                          " rsp=0x%016" PRIXPTR,
                          (uintptr_t)raw[REG_RIP], sp);
        for (unsigned i = 0; i < 32; ++i) {
            if (sn >= (int)sizeof(stack_line) - 40) break;
            uint64_t word = load_memory_value(sp + (uintptr_t)i * 8, 8);
            sn += snprintf(stack_line + sn, sizeof(stack_line) - (size_t)sn,
                           " %02u=0x%016" PRIX64, i, word);
        }
        sn += snprintf(stack_line + sn, sizeof(stack_line) - (size_t)sn, "\n");
        if (sn > 0) (void)write(STDERR_FILENO, stack_line, (size_t)sn);
    }
    if (!g_hwwrite_dump_all || g_hwwrite_logged >= g_hwwrite_max_lines) {
        g_hwwrite_done = 1;
        (void)ioctl(g_hwwrite_fd, PERF_EVENT_IOC_DISABLE, 0);
        disable_hwwrite_watchpoint();
        fprintf(stderr, "[HWWRITE_DONE] hits=%" PRIu64 " logged=%" PRIu64
                        " decoded=%" PRIu64 " final=1\n",
                        g_hwwrite_hits, g_hwwrite_logged, g_hwwrite_decoded);
    }
}

static int open_execute_hwbp(uintptr_t address, pid_t tid) {
    struct perf_event_attr attr;
    if (!address) return -1;
    memset(&attr, 0, sizeof(attr));
    attr.type = PERF_TYPE_BREAKPOINT;
    attr.size = sizeof(attr);
    attr.bp_type = HW_BREAKPOINT_X;
    attr.bp_addr = address;
    /* Linux x86 requires sizeof(long) for execute breakpoints, even though
     * the underlying DR encoding treats execution as an address event. */
    attr.bp_len = sizeof(long);
    attr.sample_period = 1;
    attr.sample_type = PERF_SAMPLE_IP;
    attr.wakeup_events = 1;
    attr.disabled = 1;
    attr.exclude_kernel = 1;
    attr.exclude_hv = 1;
    g_trace_ignore_attr = attr;
    g_trace_ignore_setup_tid = tid;
    int fd = (int)syscall(SYS_perf_event_open, &attr, tid, -1, -1,
                          PERF_FLAG_FD_CLOEXEC);
    fprintf(stderr, "[TRACE_IGNORE_HWBP_ATTR] tid=%d type=%u size=%u config=%" PRIu64
                    " bp_type=%u bp_addr=0x%016" PRIXPTR " bp_len=%" PRIu64
                    " disabled=%u exclude_user=%u"
                    " exclude_kernel=%u exclude_hv=%u sample_period=%" PRIu64 "\n",
            (int)g_trace_ignore_setup_tid, attr.type, attr.size,
            (uint64_t)attr.config, attr.bp_type, address,
            (uint64_t)attr.bp_len, attr.disabled,
             attr.exclude_user, attr.exclude_kernel, attr.exclude_hv,
            (uint64_t)attr.sample_period);
    if (fd < 0) {
        fprintf(stderr, "[TRACE_IGNORE_HWBP_SETUP] perf_event_open failed"
                        " rip=0x%016" PRIXPTR " errno=%d\n", address, errno);
        return -1;
    }
    struct f_owner_ex owner = {
        .type = F_OWNER_TID,
        .pid = tid,
    };
    g_trace_ignore_signal = SIGRTMIN + 6;
    int file_flags = fcntl(fd, F_GETFL);
    if (file_flags < 0 || fcntl(fd, F_SETFL,
                               file_flags | O_ASYNC | O_NONBLOCK) != 0 ||
        fcntl(fd, F_SETOWN_EX, &owner) != 0 ||
        fcntl(fd, F_SETSIG, g_trace_ignore_signal) != 0 ||
        ioctl(fd, PERF_EVENT_IOC_RESET, 0) != 0) {
        fprintf(stderr, "[TRACE_IGNORE_HWBP_SETUP] configure failed errno=%d\n", errno);
        close(fd);
        return -1;
    }
    /* Opened disabled: enabled in trap_handler() when the start retires. */
    fprintf(stderr, "[TRACE_IGNORE_HWBP_SETUP] target=0x%016" PRIXPTR
                    " slot=DR%d tid=%d fd=%d\n", address,
            g_trace_ignore_region.entry_dr, (int)tid, fd);
    (void)bp_slot_acquire("ignore_exit", 0);
    return fd;
}

/* Execute HWBP at an allow-region start, delivered asynchronously on
 * SIGRTMIN+4 while the process runs native. */
static int open_allow_hwbp(uintptr_t address, pid_t tid) {
    struct perf_event_attr attr;
    if (!address) return -1;
    memset(&attr, 0, sizeof(attr));
    attr.type = PERF_TYPE_BREAKPOINT;
    attr.size = sizeof(attr);
    attr.bp_type = HW_BREAKPOINT_X;
    attr.bp_addr = address;
    attr.bp_len = sizeof(long);
    attr.sample_period = 1;
    attr.sample_type = PERF_SAMPLE_IP;
    attr.wakeup_events = 1;
    attr.disabled = 1;
    attr.exclude_kernel = 1;
    attr.exclude_hv = 1;
    int fd = (int)syscall(SYS_perf_event_open, &attr, tid, -1, -1,
                          PERF_FLAG_FD_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "[ALLOW_HWBP_SETUP] perf_event_open failed"
                        " rip=0x%016" PRIXPTR " errno=%d\n", address, errno);
        return -1;
    }
    struct f_owner_ex owner = { .type = F_OWNER_TID, .pid = tid };
    int file_flags = fcntl(fd, F_GETFL);
    if (file_flags < 0 || fcntl(fd, F_SETFL, file_flags | O_ASYNC | O_NONBLOCK) != 0 ||
        fcntl(fd, F_SETOWN_EX, &owner) != 0 ||
        fcntl(fd, F_SETSIG, SIGRTMIN + 4) != 0 ||
        ioctl(fd, PERF_EVENT_IOC_RESET, 0) != 0) {
        fprintf(stderr, "[ALLOW_HWBP_SETUP] configure failed errno=%d\n", errno);
        close(fd);
        return -1;
    }
    return fd;
}

/* Step-over support (LWK_TRACE_ALLOW_STEP_OVER): open an execute HWBP on a
 * callee's dynamic return address, delivered on TRACE_ALLOW_RETURN_SIGNAL. */
static int open_allow_return_hwbp(uintptr_t address, pid_t tid) {
    struct perf_event_attr attr;
    if (!address) return -1;
    memset(&attr, 0, sizeof(attr));
    attr.type = PERF_TYPE_BREAKPOINT;
    attr.size = sizeof(attr);
    attr.bp_type = HW_BREAKPOINT_X;
    attr.bp_addr = address;
    attr.bp_len = sizeof(long);
    attr.sample_period = 1;
    attr.sample_type = PERF_SAMPLE_IP;
    attr.wakeup_events = 1;
    attr.disabled = 1;
    attr.exclude_kernel = 1;
    attr.exclude_hv = 1;
    int fd = (int)syscall(SYS_perf_event_open, &attr, tid, -1, -1,
                          PERF_FLAG_FD_CLOEXEC);
    if (fd < 0) return -1;
    struct f_owner_ex owner = { .type = F_OWNER_TID, .pid = tid };
    int file_flags = fcntl(fd, F_GETFL);
    if (file_flags < 0 || fcntl(fd, F_SETFL, file_flags | O_ASYNC | O_NONBLOCK) != 0 ||
        fcntl(fd, F_SETOWN_EX, &owner) != 0 ||
        fcntl(fd, F_SETSIG, TRACE_ALLOW_RETURN_SIGNAL) != 0 ||
        ioctl(fd, PERF_EVENT_IOC_RESET, 0) != 0 ||
        ioctl(fd, PERF_EVENT_IOC_ENABLE, 0) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* True when the instruction at ``prev_rip`` is a call; on success ``ret_out``
 * is the return address the call pushed (the value at [rsp]). */
static int allow_step_over_call_return(uintptr_t prev_rip, uintptr_t rsp,
                                       uintptr_t* ret_out) {
    if (!prev_rip || !ret_out || !trace_rip_is_plausible(prev_rip)) return 0;
    uint8_t bytes[BYTE_SNAPSHOT] = {0};
    copy_instruction_bytes(prev_rip, bytes);
    PREFIX_INFO pfx = parse_prefixes(bytes);
    uint8_t op = bytes[pfx.length];
    uintptr_t ret = (uintptr_t)load_memory_value(rsp, 8);
    if (op == 0xE8) { /* call rel32 */
        if (ret != prev_rip + pfx.length + 5) return 0;
        *ret_out = ret;
        return 1;
    }
    if (op == 0xFF) { /* call r/m64 (ModRM.reg == 2) */
        uint8_t modrm = bytes[pfx.length + 1];
        if (((modrm >> 3) & 7u) != 2u) return 0;
        if (!trace_rip_is_plausible(ret)) return 0;
        *ret_out = ret;
        return 1;
    }
    return 0;
}

/* Callee returned: record the return-address instruction's pre-state (the
 * following single-step trap records the instruction after it), then resume
 * single-stepping the region. */
/* Import redirect semantics (Kernemul parity): an import call changes only
 * RAX.  The LWK runs the real ms_abi host function on the guest stack, so the
 * compiler's volatile-register clobbers would otherwise leak into the guest's
 * saved VM state (observed: RDX held the call's return address instead of the
 * caller's size argument, and RCX/R8/R9 were zeroed in the packer's spill
 * slots).  Stash the volatile argument registers at dispatch and put them back
 * when the return address is reached. */
static struct {
    int active;
    uintptr_t return_address;
    greg_t rcx, rdx, r8, r9, r10, r11;
} g_import_redirect;

/* Host-binding trampoline.
 *
 * Host stubs are real ms_abi C functions; they must not run on the guest stack
 * (that leaves host return addresses/frames in guest stack slots the packer
 * later reuses) and they must not leak their caller-saved register clobbers
 * into the guest's saved VM state (Kernemul's redirect changes only RAX).  Run
 * each binding on a dedicated host stack segment under the same MS ABI frame
 * (copied stack args/shadow space), returning through a tiny assembly
 * trampoline that restores RFLAGS and the volatile GPRs and jumps back to the
 * original guest return with the guest RSP advanced exactly as a `ret` would.
 * In traced mode the existing return-execution HWBP still fires at the guest
 * return address after the trampoline jumps there. */
typedef struct _HOST_BINDING_FRAME {
    uint64_t guest_rsp_post; /* 0x00 guest RSP after the call returns */
    uint64_t rflags;         /* 0x08 guest EFLAGS (TF masked) */
    uint64_t rcx;            /* 0x10 */
    uint64_t rdx;            /* 0x18 */
    uint64_t r8;             /* 0x20 */
    uint64_t r9;             /* 0x28 */
    uint64_t r10;            /* 0x30 */
    uint64_t r11;            /* 0x38 */
    uint64_t prev;           /* 0x40 previous frame (nested bindings) */
    LWK_TSC_SCOPE tsc_scope;  /* 0x48 token survives guest ucontext suspension */
    uint64_t host_return_rax; /* 0x50 result preserved around scope restore */
} HOST_BINDING_FRAME;
_Static_assert(offsetof(HOST_BINDING_FRAME, guest_rsp_post) == 0x00, "frame.guest_rsp_post");
_Static_assert(offsetof(HOST_BINDING_FRAME, rflags) == 0x08, "frame.rflags");
_Static_assert(offsetof(HOST_BINDING_FRAME, rcx) == 0x10, "frame.rcx");
_Static_assert(offsetof(HOST_BINDING_FRAME, rdx) == 0x18, "frame.rdx");
_Static_assert(offsetof(HOST_BINDING_FRAME, r8) == 0x20, "frame.r8");
_Static_assert(offsetof(HOST_BINDING_FRAME, r9) == 0x28, "frame.r9");
_Static_assert(offsetof(HOST_BINDING_FRAME, r10) == 0x30, "frame.r10");
_Static_assert(offsetof(HOST_BINDING_FRAME, r11) == 0x38, "frame.r11");
_Static_assert(offsetof(HOST_BINDING_FRAME, prev) == 0x40, "frame.prev");
_Static_assert(offsetof(HOST_BINDING_FRAME, tsc_scope) == 0x48,
               "frame.tsc_scope");
_Static_assert(offsetof(HOST_BINDING_FRAME, host_return_rax) == 0x50,
               "frame.host_return_rax");

#define HOST_BINDING_MAX_DEPTH 16
#define HOST_BINDING_STACK_SIZE 0x20000u
#define HOST_BINDING_ARG_WINDOW 0x800u
HOST_BINDING_FRAME g_host_binding_frames[HOST_BINDING_MAX_DEPTH];
HOST_BINDING_FRAME* g_host_binding_top;
unsigned g_host_binding_depth;
uint8_t g_host_binding_stacks[HOST_BINDING_MAX_DEPTH][HOST_BINDING_STACK_SIZE]
    __attribute__((aligned(16)));
static uint64_t g_host_binding_trampoline_uses;
uint64_t g_last_binding_rax;

static void check_last_binding_host_leak(const char* where) {
    if (!g_last_binding_guest_va || g_last_binding_rax_reported) return;
    g_last_binding_rax_reported = 1;
    uint64_t value = g_last_binding_rax;
    if (!value) return;
    if (!((value >= UINT64_C(0x500000000000) &&
           value < UINT64_C(0x600000000000)) ||
          (value >= UINT64_C(0x7F0000000000) &&
           value < UINT64_C(0x800000000000))))
        return;
    const LwkGuestRegion* host_region =
        lwk_address_space_lookup_host((const void*)(uintptr_t)value);
    const LwkGuestRegion* guest_region =
        lwk_address_space_lookup_guest(value);
    if (host_region && !guest_region) {
        static unsigned reports;
        if (reports < 64) {
            ++reports;
            fprintf(stderr,
                    "[API_RET_HOST_BACKING] #%u where=%s api_guest=0x%016" PRIX64
                    " rax=0x%016" PRIX64 " region_guest=0x%016" PRIX64
                    " region_class=%d offset=0x%016" PRIX64 "\n",
                    reports, where, g_last_binding_guest_va, value,
                    host_region->guest_base, (int)host_region->region_class,
                    value - (uint64_t)(uintptr_t)host_region->host_base);
        }
    }
}

extern void lwk_host_binding_return_trampoline(void);
__attribute__((used, noinline))
void lwk_host_binding_tsc_scope_leave_or_abort(void) {
    HOST_BINDING_FRAME* frame = g_host_binding_top;
    if (!frame ||
        lwk_tsc_scope_leave(&frame->tsc_scope) != 0) {
        static const char message[] =
            "[RDTSC_HOST_SCOPE] failed to restore guest TSC trap\n";
        ssize_t ignored = write(STDERR_FILENO, message, sizeof(message) - 1);
        (void)ignored;
        _exit(127);
    }
}

__asm__(
".text\n"
".globl lwk_host_binding_return_trampoline\n"
".type lwk_host_binding_return_trampoline,@function\n"
"lwk_host_binding_return_trampoline:\n"
"    movq %rax, g_last_binding_rax(%rip)\n"
"    movq g_host_binding_top(%rip), %r11\n"
"    movq %rax, 0x50(%r11)\n"
"    cmpq $0, 0x48(%r11)\n"
"    je 1f\n"
"    call lwk_host_binding_tsc_scope_leave_or_abort\n"
"1:\n"
"    movq g_host_binding_top(%rip), %r11\n"
"    movq 0x50(%r11), %rax\n"
"    movq 0x40(%r11), %r10\n"
"    movq %r10, g_host_binding_top(%rip)\n"
"    subl $1, g_host_binding_depth(%rip)\n"
"    pushq 0x08(%r11)\n"
"    popfq\n"
"    movq 0x10(%r11), %rcx\n"
"    movq 0x18(%r11), %rdx\n"
"    movq 0x20(%r11), %r8\n"
"    movq 0x28(%r11), %r9\n"
"    movq 0x30(%r11), %r10\n"
"    movq 0x00(%r11), %rsp\n"
"    movq 0x38(%r11), %r11\n"
"    jmp *-8(%rsp)\n"
".size lwk_host_binding_return_trampoline, .-lwk_host_binding_return_trampoline\n"
);

static void trace_allow_return_handler(int signal_number, siginfo_t* info,
                                       void* context_ptr) {
    (void)signal_number;
    if (!context_ptr || !info) return;
    if (g_trace_allow_return_fd < 0 || info->si_fd != g_trace_allow_return_fd)
        return;
    ucontext_t* context = (ucontext_t*)context_ptr;
    greg_t* raw = context->uc_mcontext.gregs;
    if ((uintptr_t)raw[REG_RIP] != g_trace_allow_return_addr) return;
    /* Import redirect: restore the volatile registers the host stub clobbered,
     * so the guest sees the same post-call state as the Kernemul redirect
     * (only RAX changes). */
    if (g_import_redirect.active &&
        g_import_redirect.return_address == (uintptr_t)raw[REG_RIP]) {
        raw[REG_RCX] = g_import_redirect.rcx;
        raw[REG_RDX] = g_import_redirect.rdx;
        raw[REG_R8] = g_import_redirect.r8;
        raw[REG_R9] = g_import_redirect.r9;
        raw[REG_R10] = g_import_redirect.r10;
        raw[REG_R11] = g_import_redirect.r11;
        g_import_redirect.active = 0;
    }
    GPR_SNAPSHOT current;
    snapshot_regs(raw, &current);
    current.rip = g_trace_allow_return_addr;
    g_prev_rip = g_trace_allow_return_addr;
    g_prev_regs = current;
    rktrace_emit_pre(&current);
    (void)ioctl(info->si_fd, PERF_EVENT_IOC_DISABLE, 0);
    close(info->si_fd);
    bp_slot_release("allow_step_over");
    g_trace_allow_return_fd = -1;
    g_trace_allow_return_addr = 0;
    g_trace_allow_stepping_over = 0;
    g_single_step_disabled = 0;
    g_trace_active = 1;
    if (!g_debug_flags_initialized) {
        lwk_debug_flags_init(&g_debug_flags, current.rflags);
        g_debug_flags_initialized = 1;
    }
    lwk_debug_flags_set_tracer(&g_debug_flags, 1);
    g_guest_tf_before_instruction =
        (lwk_debug_flags_guest_visible(&g_debug_flags) & LWK_X86_EFLAGS_TF) != 0;
    g_guest_tf_before_valid = 1;
    raw[REG_EFL] |= (greg_t)LWK_X86_EFLAGS_TF;
    fprintf(stderr, "[ALLOW_STEP_RETURN] rip=0x%016" PRIXPTR "\n",
            g_prev_rip);
}

static void trace_allow_async_handler(int signal_number, siginfo_t* info,
                                      void* context_ptr) {
    (void)signal_number;
    if (!context_ptr || !info) return;
    int index = -1;
    for (unsigned i = 0; i < g_trace_allow_count; ++i) {
        if (g_trace_allow_regions[i].fd >= 0 && info->si_fd == g_trace_allow_regions[i].fd) {
            index = (int)i;
            break;
        }
    }
    if (index < 0) return;
    if (g_trace_allow_active >= 0) return; /* already inside a region */
    if (g_trace_allow_abort) return;
    ucontext_t* ctx = (ucontext_t*)context_ptr;
    greg_t* raw = ctx->uc_mcontext.gregs;
    GPR_SNAPSHOT current;
    snapshot_regs(raw, &current);
    g_trace_allow_saved_trace_active = g_trace_active;
    g_trace_allow_active = index;
    g_trace_allow_region_steps = 0;
    g_trace_allow_suppress_emit = 0;
    g_single_step_disabled = 0;
    g_trace_active = 1;
    if (!g_debug_flags_initialized) {
        lwk_debug_flags_init(&g_debug_flags, current.rflags);
        g_debug_flags_initialized = 1;
    }
    lwk_debug_flags_set_tracer(&g_debug_flags, 1);
    g_guest_tf_before_instruction =
        (lwk_debug_flags_guest_visible(&g_debug_flags) & LWK_X86_EFLAGS_TF) != 0;
    g_guest_tf_before_valid = 1;
    g_prev_rip = (uintptr_t)raw[REG_RIP];
    g_prev_regs = current;
    raw[REG_EFL] |= (greg_t)LWK_X86_EFLAGS_TF;
    tracer_claim_tf();
    /* Entry inclusive: record the pre-state of the region-start instruction
     * itself, which the following single-step trap would otherwise skip. */
    rktrace_emit_pre(&current);
    ++g_trace_allow_entered;
    fprintf(stderr, "[ALLOW_ENTRY] rip=0x%016" PRIXPTR " to=0x%016" PRIXPTR
                    " tf_after=1 round=%d\n",
            (uintptr_t)raw[REG_RIP], g_trace_allow_regions[index].exit_rip,
            (int)g_trace_allow_entered);
}

static int install_trace_allow_regions(void) {
    if (!g_trace_allow_configured) return -1;
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = trace_allow_async_handler;
    sa.sa_flags = SA_SIGINFO | SA_RESTART;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGRTMIN + 4, &sa, NULL) != 0) {
        fprintf(stderr, "[ALLOW_ARM] sigaction failed errno=%d\n", errno);
        return -1;
    }
    if (g_trace_allow_step_over && !g_trace_allow_return_action_installed) {
        struct sigaction sret;
        memset(&sret, 0, sizeof(sret));
        sret.sa_sigaction = trace_allow_return_handler;
        sret.sa_flags = SA_SIGINFO | SA_RESTART;
        sigemptyset(&sret.sa_mask);
        if (sigaction(TRACE_ALLOW_RETURN_SIGNAL, &sret, NULL) != 0) {
            fprintf(stderr, "[ALLOW_STEP_OVER] sigaction failed errno=%d\n", errno);
            g_trace_allow_step_over = 0;
        } else {
            g_trace_allow_return_action_installed = 1;
            fprintf(stderr, "[ALLOW_STEP_OVER_MODE] enabled signal=%d\n",
                    TRACE_ALLOW_RETURN_SIGNAL);
        }
    }
    pid_t tid = (pid_t)syscall(SYS_gettid);
    unsigned armed = 0;
    for (unsigned i = 0; i < g_trace_allow_count; ++i) {
        if (bp_slot_free() <= 0) {
            fprintf(stderr, "[BP_SLOTS] DENY owner=allow_exec region=%u free=0\n", i);
            break;
        }
        g_trace_allow_regions[i].fd = open_allow_hwbp(g_trace_allow_regions[i].start_rip, tid);
        if (g_trace_allow_regions[i].fd < 0) continue;
        if (ioctl(g_trace_allow_regions[i].fd, PERF_EVENT_IOC_ENABLE, 0) != 0) {
            close(g_trace_allow_regions[i].fd);
            g_trace_allow_regions[i].fd = -1;
            continue;
        }
        (void)bp_slot_acquire("allow_exec", 0);
        ++armed;
    }
    g_trace_allow_active = -1;
    g_trace_allow_abort = 0;
    fprintf(stderr, "[ALLOW_ARM_MODE] regions=%u armed=%u max_steps=%" PRIu64
                    " signal=%d\n", g_trace_allow_count, armed,
            g_trace_allow_max, SIGRTMIN + 4);
    return (int)armed;
}

static void disarm_trace_allow_regions(void) {
    if (!g_trace_allow_configured) return;
    g_trace_allow_abort = 1;
    for (unsigned i = 0; i < g_trace_allow_count; ++i) {
        if (g_trace_allow_regions[i].fd >= 0) {
            (void)ioctl(g_trace_allow_regions[i].fd, PERF_EVENT_IOC_DISABLE, 0);
            close(g_trace_allow_regions[i].fd);
            g_trace_allow_regions[i].fd = -1;
        }
    }
    if (g_trace_allow_return_fd >= 0) {
        (void)ioctl(g_trace_allow_return_fd, PERF_EVENT_IOC_DISABLE, 0);
        close(g_trace_allow_return_fd);
        g_trace_allow_return_fd = -1;
        g_trace_allow_return_addr = 0;
        g_trace_allow_stepping_over = 0;
        bp_slot_release("allow_step_over");
    }
    bp_slot_release("allow_exec");
    fprintf(stderr, "[ALLOW_COUNTERS] entered=%d exited=%d active=%d abort=%d\n",
            (int)g_trace_allow_entered, (int)g_trace_allow_exited,
            g_trace_allow_active, (int)g_trace_allow_abort);
}

/* Called from the single-step trap.  Returns 1 when this trap is the region
 * exit (so the caller can exclude the exit instruction from the trace). */
static int trace_allow_exit_check(uintptr_t rip) {
    int index = g_trace_allow_active;
    if (index < 0 || index >= (int)g_trace_allow_count) return 0;
    if (rip != g_trace_allow_regions[index].exit_rip) {
        ++g_trace_allow_region_steps;
        if (g_trace_allow_max && g_trace_allow_region_steps >= g_trace_allow_max) {
            fprintf(stderr, "[ALLOW_MAX_STOP] region=%d rip=0x%016" PRIXPTR
                            " steps=%" PRIu64 "\n",
                    index, rip, g_trace_allow_region_steps);
            g_trace_allow_active = -1;
            g_single_step_disabled = 1;
            g_trace_active = g_trace_allow_saved_trace_active;
            lwk_debug_flags_set_tracer(&g_debug_flags, 0);
            return 1;
        }
        return 0;
    }
    /* Exit: back to native.  Exclude the exit instruction from the trace. */
    g_trace_allow_active = -1;
    g_single_step_disabled = 1;
    g_trace_active = g_trace_allow_saved_trace_active;
    lwk_debug_flags_set_tracer(&g_debug_flags, 0);
    ++g_trace_allow_exited;
    fprintf(stderr, "[ALLOW_EXIT] rip=0x%016" PRIXPTR " tf_after=0 round=%d"
                    " steps=%" PRIu64 "\n",
            rip, (int)g_trace_allow_exited, g_trace_allow_region_steps);
    return 1;
}

static void disable_frame_return_breakpoints(void) {
    for (unsigned i = 0; i < g_frame_return_bp_count; ++i) {
        if (g_frame_return_bps[i].fd >= 0) {
            (void)ioctl(g_frame_return_bps[i].fd, PERF_EVENT_IOC_DISABLE, 0);
            close(g_frame_return_bps[i].fd);
            g_frame_return_bps[i].fd = -1;
        }
    }
    if (g_frame_return_bp_count) bp_slot_release("frame_return");
    g_frame_return_bp_count = 0;
}

static int frame_return_breakpoint_hit(uintptr_t rip) {
    for (unsigned i = 0; i < g_frame_return_bp_count; ++i) {
        FRAME_RETURN_BREAKPOINT* bp = &g_frame_return_bps[i];
        if (bp->fd >= 0 && bp->address == rip) {
            ++bp->hits;
            fprintf(stderr, "[FRAME_RETURN_HWBP] frame=%u rip=0x%016" PRIXPTR
                            " hits=%u\n", bp->frame_id, rip, bp->hits);
            (void)ioctl(bp->fd, PERF_EVENT_IOC_DISABLE, 0);
            close(bp->fd);
            bp->fd = -1;
            /* Linux commonly exposes only four execution breakpoint slots.
             * Fill the first slot that could not be armed after one fires. */
            for (unsigned next = g_frame_return_bp_count; next-- > 0;) {
                FRAME_RETURN_BREAKPOINT* pending = &g_frame_return_bps[next];
                if (pending->hits != 0 || pending->fd >= 0) continue;
                if (install_frame_return_breakpoint(pending, pending->address) == 0) {
                    fprintf(stderr, "[FRAME_RETURN_HWBP_SETUP] frame=%u rip=0x%016" PRIXPTR
                                    " armed_after_hit\n", pending->frame_id, pending->address);
                }
                break;
            }
            return 1;
        }
    }
    return 0;
}

static void disable_state_watchpoint(void) {
    if (g_state_watch_fd < 0) return;
    (void)ioctl(g_state_watch_fd, PERF_EVENT_IOC_DISABLE, 0);
    close(g_state_watch_fd);
    g_state_watch_fd = -1;
    bp_slot_release("state");
}

static void record_state_watchpoint_hit(const GPR_SNAPSHOT* current) {
    if (g_state_watch_hit_count >= sizeof(g_state_watch_hits) /
                                    sizeof(g_state_watch_hits[0])) return;
    WATCHPOINT_HIT* hit = &g_state_watch_hits[g_state_watch_hit_count++];
    hit->step = g_p33_step;
    hit->rip = current->rip;
    hit->ea = g_state_watch_ea;
    hit->value = load_memory_value(g_state_watch_ea, 8);
}

/* ------------------------------------------------------------------------- */
/* Breakpoints                                                               */
/* ------------------------------------------------------------------------- */

static int install_breakpoint(BREAKPOINT* bp, uintptr_t address) {
    bp->address = address;
    bp->original = *(volatile uint8_t*)address;
    *(volatile uint8_t*)address = 0xCC;
    __builtin___clear_cache((char*)address, (char*)address + 1);
    fprintf(stderr, "[SW_BP] install addr=0x%016" PRIXPTR
                    " orig=0x%02x caller=0x%016" PRIXPTR "\n",
            (uintptr_t)address, bp->original,
            (uintptr_t)__builtin_return_address(0));
    bp->installed = 1;
    return 0;
}

static void restore_breakpoint(BREAKPOINT* bp) {
    if (!bp->installed) return;
    *(volatile uint8_t*)bp->address = bp->original;
    __builtin___clear_cache((char*)bp->address, (char*)bp->address + 1);
    bp->installed = 0;
}

static FILE* g_loop_trace_fp = NULL;

static void loop_trace_stop(greg_t* raw, const char* reason) {
    if (raw) raw[REG_EFL] &= ~((greg_t)0x100);
    if (g_loop_trace_fp) {
        fflush(g_loop_trace_fp);
        fclose(g_loop_trace_fp);
        g_loop_trace_fp = NULL;
    }
    if (g_loop_trace_active || g_loop_trace_enabled) {
        fprintf(stderr, "[LOOP_TRACE_STOP] reason=%s steps=%" PRIu64
                        " prev_rip=0x%016" PRIXPTR "\n",
                reason ? reason : "?", g_loop_trace_steps,
                g_loop_trace_prev_rip);
    }
    g_loop_trace_active = 0;
    g_loop_trace_done = 1;
    g_loop_trace_has_prev = 0;
}

static int host_swap_bp_index(uintptr_t address) {
    for (unsigned i = 0; i < 4; ++i)
        if (g_host_swap_bp[i].installed && g_host_swap_bp[i].address == address)
            return (int)i;
    return -1;
}

static void host_swap_log(const char* phase, unsigned id,
                          const GPR_SNAPSHOT* regs) {
    if (!phase || !regs || id >= 4) return;
    uintptr_t rsp_cell = regs->gpr[4] - UINT64_C(0xF0);
    fprintf(stderr, "[HOST_CONTEXT_BP] phase=%s name=%s rip=0x%016" PRIXPTR
                    " rsp=0x%016" PRIX64 " delta_from_uc=0x%016" PRIX64
                    " final_ea=0x%016" PRIXPTR " final_value=0x%016" PRIX64
                    " rsp_minus_f0=0x%016" PRIXPTR
                    " rsp_minus_f0_value=0x%016" PRIX64 "\n",
            phase, g_host_swap_bp_names[id], regs->rip, regs->gpr[4],
            (uint64_t)(regs->gpr[4] - g_driver_context.uc_mcontext.gregs[REG_RSP]),
            g_critical_ea, load_memory_value(g_critical_ea, 8), rsp_cell,
            load_memory_value(rsp_cell, 8));
}

static int host_swap_bp_dispatch(greg_t* raw, int is_breakpoint, int trap_code) {
    if (!raw) return 0;
    if (g_host_swap_step_active && trap_code == TRAP_TRACE) {
        GPR_SNAPSHOT post;
        snapshot_regs(raw, &post);
        host_swap_log("POST", g_host_swap_step_bp, &post);
        install_breakpoint(&g_host_swap_bp[g_host_swap_step_bp],
                           g_host_swap_bp[g_host_swap_step_bp].address);
        g_host_swap_step_active = 0;
        raw[REG_EFL] &= ~((greg_t)0x100);
        return 1;
    }
    if (!is_breakpoint) return 0;
    uintptr_t address = (uintptr_t)raw[REG_RIP] - 1;
    int id = host_swap_bp_index(address);
    if (id < 0) return 0;
    restore_breakpoint(&g_host_swap_bp[id]);
    raw[REG_RIP] = (greg_t)address;
    GPR_SNAPSHOT pre;
    snapshot_regs(raw, &pre);
    pre.rip = address;
    host_swap_log("PRE", (unsigned)id, &pre);
    g_host_swap_step_bp = (unsigned)id;
    g_host_swap_step_active = 1;
    raw[REG_EFL] |= (greg_t)0x100;
    tracer_claim_tf();
    return 1;
}

/* Targeted probe for the bisected leak instruction 0x14315A7CD (pop rbx) in
 * the target image.  Set LWK_POP_PROBE=1 to emit.  Only the architectural
 * fields needed to locate the corrupted phase are printed. */
static uint64_t pop_probe_read(uint64_t guest_ea) {
    guest_ptr_result_t t = runtime_guest_to_host(guest_ea, 8, GUEST_ACCESS_READ);
    if (!t.host_ptr || t.available_bytes < 8) return UINT64_MAX;
    uint64_t v = 0;
    memcpy(&v, t.host_ptr, 8);
    return v;
}

static void pop_probe(const char* phase, greg_t* raw, uintptr_t prev_rip) {
    static int enabled = -1;
    if (enabled < 0) enabled = getenv("LWK_POP_PROBE") != NULL;
    if (!raw || !g_image_base || !enabled) return;
    const uintptr_t pop_rip = g_image_base + (uintptr_t)UINT64_C(0x315A7CD);
    const uintptr_t next_rip = g_image_base + (uintptr_t)UINT64_C(0x315A7CE);
    uintptr_t rip = (uintptr_t)raw[REG_RIP];
    if (rip != pop_rip && rip != next_rip && prev_rip != pop_rip) return;
    fprintf(stderr,
            "[POP_PROBE] phase=%s rip=0x%016" PRIXPTR " prev=0x%016" PRIXPTR
            " rsp=0x%016" PRIX64 " rbx=0x%016" PRIX64
            " mem_rsp=0x%016" PRIX64 " raw_flags=0x%016" PRIX64
            " guest_flags=0x%016" PRIX64 " physical_tf=%d step=%" PRIu64 "\n",
            phase, rip, prev_rip, (uint64_t)raw[REG_RSP],
            (uint64_t)raw[REG_RBX], pop_probe_read((uint64_t)raw[REG_RSP]),
            (uint64_t)raw[REG_EFL],
            g_debug_flags_initialized
                ? (uint64_t)lwk_debug_flags_guest_visible(&g_debug_flags)
                : 0,
            (int)((raw[REG_EFL] & LWK_X86_EFLAGS_TF) != 0), g_p33_step);
}

/* Minimal PUSH/POP/MOV store probe.  decode_memory_store() only covers
 * 88/89/C6/C7; a VM flags save uses `push [rsp+disp]`, which is invisible to
 * the ring.  Emit the source/destination of any store that lands on the guest
 * stack carrying TF, or that hits an explicitly watched absolute slot. */
static void stack_store_probe(uintptr_t rip, const GPR_SNAPSHOT* regs) {
    if (!regs || !g_image_base || rip < g_image_base || rip >= g_image_end)
        return;
    int tf_trace = getenv("LWK_TF_STACK_WRITE") != NULL;
    int watched = 0;
    const char* watch_env = getenv("LWK_SLOT_WATCH_EA");
    uintptr_t watch_ea = watch_env && *watch_env
        ? (uintptr_t)strtoull(watch_env, NULL, 0) : 0;
    if (!tf_trace && !watch_ea) return;

    uint8_t bytes[BYTE_SNAPSHOT];
    copy_instruction_bytes(rip, bytes);
    PREFIX_INFO prefix = parse_prefixes(bytes);
    size_t op = prefix.length;
    uint8_t opcode = bytes[op];

    uintptr_t store_ea = 0;
    uint64_t store_value = 0;
    uintptr_t src_ea = 0;
    const char* kind = "?";
    int have = 0;
    uint64_t rsp = regs->gpr[4];

    if (opcode >= 0x50 && opcode <= 0x57) {
        store_ea = rsp - 8;
        store_value = regs->gpr[opcode - 0x50];
        kind = "PUSH_REG"; have = 1;
    } else if (opcode == 0x6A || opcode == 0x68) {
        store_ea = rsp - 8;
        store_value = (opcode == 0x6A)
            ? (uint64_t)(int64_t)(int8_t)bytes[op + 1]
            : (uint64_t)(int64_t)(int32_t)load_u32(bytes + op + 1);
        kind = "PUSH_IMM"; have = 1;
    } else if (opcode == 0xFF && ((bytes[op + 1] >> 3) & 7u) == 6u) {
        MEM_DECODE mem = decode_memory_operand(rip, bytes, prefix, 1, 0, regs);
        if (mem.valid && ((mem.modrm >> 6) & 3u) != 3u) {
            store_ea = rsp - 8;
            src_ea = mem.ea;
            store_value = load_memory_value(src_ea, 8);
            kind = "PUSH_MEM"; have = 1;
        }
    } else if (opcode == 0x8F && ((bytes[op + 1] >> 3) & 7u) == 0u) {
        MEM_DECODE mem = decode_memory_operand(rip, bytes, prefix, 1, 0, regs);
        if (mem.valid && ((mem.modrm >> 6) & 3u) != 3u) {
            store_ea = mem.ea;
            store_value = load_memory_value(rsp, 8);
            src_ea = rsp;
            kind = "POP_MEM"; have = 1;
        }
    } else {
        MEM_WRITE_EVENT ev;
        if (decode_memory_store(rip, regs, &ev)) {
            store_ea = ev.ea; store_value = ev.value;
            kind = "MOV"; have = 1;
        }
    }
    if (!have) return;

    int is_stack = store_ea >= UINT64_C(0x600000000000) &&
                   store_ea < UINT64_C(0x600000080000);
    int has_tf = (store_value & LWK_X86_EFLAGS_TF) != 0;
    if (watch_ea && store_ea == watch_ea) watched = 1;
    if (!watched && !(tf_trace && is_stack && has_tf)) return;

    uint64_t old_value = load_memory_value(store_ea, 8);
    fprintf(stderr,
            "[STACK_STORE] kind=%s rip=0x%016" PRIXPTR
            " dst_ea=0x%016" PRIXPTR " dst_old=0x%016" PRIX64
            " dst_new=0x%016" PRIX64 " src_ea=0x%016" PRIXPTR
            " src_value=0x%016" PRIX64 " rsp=0x%016" PRIX64
            " watched=%d step=%" PRIu64 "\n",
            kind, rip, store_ea, old_value, store_value, src_ea,
            src_ea ? load_memory_value(src_ea, 8) : store_value,
            rsp, watched, g_p33_step);
}

static void prepare_current_instruction(uintptr_t rip,
                                        const GPR_SNAPSHOT* regs) {
    /* Host bindings can return through host-backed code while tracing. */
    if (!g_image_base || rip < g_image_base || rip >= g_image_end) {
        g_pending_write.valid = 0;
        return;
    }
    stack_store_probe(rip, regs);
    g_pending_write.valid = decode_memory_store(rip, regs, &g_pending_write.event);
    if (g_pending_write.valid) {
        size_t width = g_pending_write.event.width;
        if (width > sizeof(uint64_t)) width = sizeof(uint64_t);
        memcpy(&g_pending_write.event.old_value,
               (const void*)g_pending_write.event.ea, width);
    }

    /* Never write the instrumentation TF bit into guest-visible stack data. */
}

static int mutation_register_index(const char* name) {
    static const struct {
        const char* name;
        int index;
    } registers[] = {
        {"RAX", REG_RAX}, {"RBX", REG_RBX}, {"RCX", REG_RCX},
        {"RDX", REG_RDX}, {"RSI", REG_RSI}, {"RDI", REG_RDI},
        {"RBP", REG_RBP}, {"RSP", REG_RSP}, {"R8", REG_R8},
        {"R9", REG_R9}, {"R10", REG_R10}, {"R11", REG_R11},
        {"R12", REG_R12}, {"R13", REG_R13}, {"R14", REG_R14},
        {"R15", REG_R15}, {"RFLAGS", REG_EFL},
    };
    if (!name) return -1;
    for (size_t i = 0; i < sizeof(registers) / sizeof(registers[0]); ++i) {
        const char* candidate = registers[i].name;
        size_t j = 0;
        while (candidate[j]) {
            char left = name[j];
            if (left >= 'a' && left <= 'z') left = (char)(left - 'a' + 'A');
            if (left != candidate[j]) break;
            ++j;
        }
        if (!candidate[j] && !name[j]) return registers[i].index;
    }
    return -1;
}

static void parse_reg_at_mutation(void) {
    const char* env = getenv("LWK_MUT_REG_AT");
    if (!env || !*env) return;
    char spec[192];
    snprintf(spec, sizeof(spec), "%s", env);
    char* fields[4] = {0};
    unsigned count = 0;
    char* cursor = spec;
    while (count < 4) {
        fields[count++] = cursor;
        char* colon = strchr(cursor, ':');
        if (!colon) break;
        *colon = '\0';
        cursor = colon + 1;
    }
    if (count < 3) {
        fprintf(stderr, "[MUTATION] LWK_MUT_REG_AT=%s ignored: expected RVA:REG:VALUE[:N]\n",
                env);
        return;
    }
    g_mut_reg_at_rva = strtoull(fields[0], NULL, 16);
    g_mut_reg_at_reg = mutation_register_index(fields[1]);
    g_mut_reg_at_value = strtoull(fields[2], NULL, 16);
    g_mut_reg_at_target = (count >= 4 && fields[3] && *fields[3])
        ? (unsigned)strtoul(fields[3], NULL, 10) : 1;
    if (g_mut_reg_at_target == 0) g_mut_reg_at_target = 1;
    g_mut_reg_at_enabled = g_mut_reg_at_reg >= 0;
    fprintf(stderr, "[MUTATION] reg_at rva=0x%016" PRIX64 " reg=%s"
                    " value=0x%016" PRIX64 " occurrence=%u enabled=%d\n",
            g_mut_reg_at_rva, fields[1], g_mut_reg_at_value,
            g_mut_reg_at_target, g_mut_reg_at_enabled);
}

/* Shared hit accounting for LWK_MUT_REG_AT.  Both delivery paths call this so
 * the Nth execution of the target RVA is counted exactly once per run.
 * Returns 1 when the override was applied on this hit. */
static int mut_reg_at_observe(greg_t* raw, uintptr_t rip, const char* via) {
    if (!g_mut_reg_at_enabled || !raw) return 0;
    if (rip != g_image_base + (uintptr_t)g_mut_reg_at_rva) return 0;
    ++g_mut_reg_at_seen;
    if (g_mut_reg_at_seen != g_mut_reg_at_target) return 0;
    raw[g_mut_reg_at_reg] = (greg_t)g_mut_reg_at_value;
    ++g_mut_reg_at_applied;
    fprintf(stderr, "[MUTATION] reg_at applied rip=0x%016" PRIXPTR
                    " value=0x%016" PRIX64 " applied=%u step=%" PRIu64
                    " via=%s\n",
            rip, (uint64_t)raw[g_mut_reg_at_reg], g_mut_reg_at_applied,
            (uint64_t)g_p33_step, via ? via : "?");
    return 1;
}

/* Single-step path: called from the trap handler next to the other RVA-scoped
 * mutations.  When the native execute HWBP owns the target, the step handler
 * must not count the same hit again. */
static void apply_reg_at_mutation(greg_t* raw, uintptr_t rip) {
    if (!g_mut_reg_at_enabled || !raw) return;
    if (g_mut_reg_at_hwbp_armed) return;
    (void)mut_reg_at_observe(raw, rip, "single_step");
}

/* True when the target RVA is observed by the single-step handler: either TF is
 * on globally, or the target lies inside a configured allow-pair region where
 * the tracer turns TF on. */
static int mut_reg_at_under_single_step(uintptr_t target) {
    if (!g_single_step_disabled) return 1;
    for (unsigned i = 0; i < g_trace_allow_count; ++i) {
        const TRACE_ALLOW_REGION* region = &g_trace_allow_regions[i];
        if (target >= region->start_rip && target <= region->exit_rip)
            return 1;
    }
    return 0;
}

static int open_mut_reg_at_hwbp(uintptr_t address, pid_t tid) {
    struct perf_event_attr attr;
    if (!address) return -1;
    memset(&attr, 0, sizeof(attr));
    attr.type = PERF_TYPE_BREAKPOINT;
    attr.size = sizeof(attr);
    attr.bp_type = HW_BREAKPOINT_X;
    attr.bp_addr = address;
    attr.bp_len = sizeof(long);
    attr.sample_period = 1;
    attr.sample_type = PERF_SAMPLE_IP;
    attr.wakeup_events = 1;
    attr.disabled = 1;
    attr.exclude_kernel = 1;
    attr.exclude_hv = 1;
    int fd = (int)syscall(SYS_perf_event_open, &attr, tid, -1, -1,
                          PERF_FLAG_FD_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "[MUT_REG_AT_HWBP_SETUP] perf_event_open failed"
                        " rip=0x%016" PRIXPTR " errno=%d\n", address, errno);
        return -1;
    }
    struct f_owner_ex owner = { .type = F_OWNER_TID, .pid = tid };
    int file_flags = fcntl(fd, F_GETFL);
    if (file_flags < 0 || fcntl(fd, F_SETFL, file_flags | O_ASYNC | O_NONBLOCK) != 0 ||
        fcntl(fd, F_SETOWN_EX, &owner) != 0 ||
        fcntl(fd, F_SETSIG, MUT_REG_AT_SIGNAL) != 0 ||
        ioctl(fd, PERF_EVENT_IOC_RESET, 0) != 0) {
        fprintf(stderr, "[MUT_REG_AT_HWBP_SETUP] configure failed errno=%d\n", errno);
        close(fd);
        return -1;
    }
    return fd;
}

static void disarm_mut_reg_at_hwbp(void) {
    if (g_mut_reg_at_hwbp_fd < 0) return;
    (void)ioctl(g_mut_reg_at_hwbp_fd, PERF_EVENT_IOC_DISABLE, 0);
    close(g_mut_reg_at_hwbp_fd);
    g_mut_reg_at_hwbp_fd = -1;
    g_mut_reg_at_hwbp_addr = 0;
    if (g_mut_reg_at_hwbp_armed) {
        g_mut_reg_at_hwbp_armed = 0;
        bp_slot_release("mut_reg_at");
    }
    fprintf(stderr, "[MUT_REG_AT_HWBP] disarmed seen=%u applied=%u\n",
            g_mut_reg_at_seen, g_mut_reg_at_applied);
}

/* Native path: the execute HWBP fires with RIP == the target before the
 * instruction retires, so the override lands in the same register state the
 * single-step path would have seen.  Guest execution continues without TF. */
static void mut_reg_at_hwbp_handler(int signal_number, siginfo_t* info,
                                    void* context_ptr) {
    (void)signal_number;
    if (!context_ptr || !info) return;
    if (g_mut_reg_at_hwbp_fd < 0 || info->si_fd != g_mut_reg_at_hwbp_fd)
        return;
    ucontext_t* context = (ucontext_t*)context_ptr;
    greg_t* raw = context->uc_mcontext.gregs;
    uintptr_t rip = (uintptr_t)raw[REG_RIP];
    if (rip != g_mut_reg_at_hwbp_addr) return;
    if (mut_reg_at_observe(raw, rip, "hwbp"))
        disarm_mut_reg_at_hwbp(); /* occurrence consumed: free the slot */
}

/* Arm the native execute HWBP only when the single-step handler cannot observe
 * the target (native execution with TF off, or the target outside every
 * allow-pair region).  Uses one of the four debug slots; released on apply and
 * on cleanup. */
static void install_mut_reg_at_hwbp(void) {
    if (!g_mut_reg_at_enabled || !g_image_base) return;
    uintptr_t target = g_image_base + (uintptr_t)g_mut_reg_at_rva;
    if (target < g_image_base || target >= g_image_end) {
        fprintf(stderr, "[MUT_REG_AT_HWBP_SETUP] rva=0x%016" PRIX64
                        " ignored reason=outside_image\n", g_mut_reg_at_rva);
        return;
    }
    if (mut_reg_at_under_single_step(target)) {
        fprintf(stderr, "[MUT_REG_AT_PATH] mode=single_step rip=0x%016"
                        PRIXPTR " single_step_disabled=%d allow_regions=%u\n",
                target, (int)g_single_step_disabled, g_trace_allow_count);
        return;
    }
    if (bp_slot_free() <= 0) {
        fprintf(stderr, "[MUT_REG_AT_HWBP_SETUP] rip=0x%016" PRIXPTR
                        " denied reason=no_debug_slot\n", target);
        return;
    }
    if (!g_mut_reg_at_hwbp_action_installed) {
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_sigaction = mut_reg_at_hwbp_handler;
        sa.sa_flags = SA_SIGINFO | SA_RESTART;
        sigemptyset(&sa.sa_mask);
        if (sigaction(MUT_REG_AT_SIGNAL, &sa, NULL) != 0) {
            fprintf(stderr, "[MUT_REG_AT_HWBP_SETUP] sigaction failed errno=%d\n",
                    errno);
            return;
        }
        g_mut_reg_at_hwbp_action_installed = 1;
    }
    int fd = open_mut_reg_at_hwbp(target, (pid_t)syscall(SYS_gettid));
    if (fd < 0) return;
    if (ioctl(fd, PERF_EVENT_IOC_ENABLE, 0) != 0) {
        fprintf(stderr, "[MUT_REG_AT_HWBP_SETUP] enable failed errno=%d\n", errno);
        close(fd);
        return;
    }
    g_mut_reg_at_hwbp_fd = fd;
    g_mut_reg_at_hwbp_addr = target;
    g_mut_reg_at_hwbp_armed = 1;
    (void)bp_slot_acquire("mut_reg_at", 0);
    fprintf(stderr, "[MUT_REG_AT_HWBP_SETUP] rip=0x%016" PRIXPTR
                    " rva=0x%016" PRIX64 " fd=%d sig=%d occurrence=%u"
                    " mode=native\n",
            target, g_mut_reg_at_rva, fd, MUT_REG_AT_SIGNAL,
            g_mut_reg_at_target);
}

static void apply_sgm_mutation(greg_t* raw, uintptr_t rip) {
    uintptr_t entry = TARGET_VA(sgm_entry_rva);
    if (!raw || rip != entry) return;
    uintptr_t previous = g_prev_rip;
    uintptr_t sgm1_jmp = TARGET_VA(sgm1_jmp_rva);
    uintptr_t sgm2_jmp = TARGET_VA(sgm2_jmp_rva);
    int is_sgm1 = previous == sgm1_jmp;
    int is_sgm2 = previous == sgm2_jmp;
    ++g_mut_sgm_occurrence;
    fprintf(stderr, "[SGM_ENTRY] occurrence=%u source=0x%016" PRIXPTR
                    " sgm=%s R8=0x%016" PRIX64 " RAX=0x%016" PRIX64 "\n",
            g_mut_sgm_occurrence, previous,
            is_sgm1 ? "1" : (is_sgm2 ? "2" : "?"),
            (uint64_t)raw[REG_R8], (uint64_t)raw[REG_RAX]);

    if (is_sgm1 && (g_mut_sgm1_r8_enabled || g_mut_sgm1_rax_enabled)) {
        if (g_mut_sgm1_r8_enabled) raw[REG_R8] = (greg_t)g_mut_sgm1_r8;
        if (g_mut_sgm1_rax_enabled) raw[REG_RAX] = (greg_t)g_mut_sgm1_rax;
        fprintf(stderr, "[MUTATION] SGM1 R8=0x%016" PRIX64
                        " RAX=0x%016" PRIX64 "\n",
                (uint64_t)raw[REG_R8], (uint64_t)raw[REG_RAX]);
        ++g_mut_sgm_applied;
        return;
    }
    if (is_sgm2 && (g_mut_sgm2_r8_enabled || g_mut_sgm2_rax_enabled)) {
        if (g_mut_sgm2_r8_enabled) raw[REG_R8] = (greg_t)g_mut_sgm2_r8;
        if (g_mut_sgm2_rax_enabled) raw[REG_RAX] = (greg_t)g_mut_sgm2_rax;
        fprintf(stderr, "[MUTATION] SGM2 R8=0x%016" PRIX64
                        " RAX=0x%016" PRIX64 "\n",
                (uint64_t)raw[REG_R8], (uint64_t)raw[REG_RAX]);
        ++g_mut_sgm_applied;
        return;
    }
    if (g_mut_sgm_occurrence != g_mut_sgm_target_occurrence) return;

    if (g_mut_sgm_r8_enabled) {
        raw[REG_R8] = (greg_t)g_mut_sgm_r8;
        fprintf(stderr, "[MUTATION] SGM occurrence=%u R8=0x%016" PRIX64 "\n",
                g_mut_sgm_occurrence, g_mut_sgm_r8);
    }
    if (g_mut_sgm_rax_enabled) {
        raw[REG_RAX] = (greg_t)g_mut_sgm_rax;
        fprintf(stderr, "[MUTATION] SGM occurrence=%u RAX=0x%016" PRIX64 "\n",
                g_mut_sgm_occurrence, g_mut_sgm_rax);
    }
    if (g_mut_sgm_r8_enabled || g_mut_sgm_rax_enabled) ++g_mut_sgm_applied;
}

static void apply_bcd_source_mutation(greg_t* raw, uintptr_t rip) {
    if (!g_bcd_source_mutation_enabled || !raw ||
        rip != g_image_base + UINT64_C(0x25BCD05))
        return;
    ++g_bcd_source_mutation_hits;
    if (g_bcd_source_mutation_hits != 2) return;
    uint64_t before = (uint64_t)raw[REG_RCX];
    raw[REG_RCX] = (greg_t)g_bcd_source_mutation_value;
    fprintf(stderr, "[MUTATION] BCD05 second occurrence RCX=0x%016" PRIX64
                    " before=0x%016" PRIX64 "\n",
            g_bcd_source_mutation_value, before);
}

static void apply_cookie_jcc_mutation(greg_t* raw, uintptr_t rip) {
    if (!raw || !g_mut_cookie_jcc_offset || g_mut_cookie_jcc_applied)
        return;
    uintptr_t offset = rip - g_image_base;
    if (offset != g_mut_cookie_jcc_offset) return;
    uint64_t before = (uint64_t)raw[REG_EFL];
    raw[REG_EFL] ^= (greg_t)0x40;
    ++g_mut_cookie_jcc_applied;
    fprintf(stderr, "[MUTATION] security-cookie JCC offset=0x%" PRIX64
                    " rip=0x%016" PRIXPTR " rflags=0x%016" PRIX64
                    " -> 0x%016" PRIX64 "\n",
            g_mut_cookie_jcc_offset, rip, before, (uint64_t)raw[REG_EFL]);
}

static void trace_local_rcx_chain(const GPR_SNAPSHOT* current) {
    static int enabled = -1;
    if (enabled < 0) enabled = getenv("LWK_LOCAL_CHAIN_TRACE") != NULL;
    if (!enabled || !current) return;
    uintptr_t off = current->rip - g_image_base;
    if (off == UINT64_C(0x25BCD09)) {
        fprintf(stderr, "[LOCAL_CHAIN] rip=0x%016" PRIXPTR
                        " ins=mov [rsp+0xE8],rdx ea=0x%016" PRIXPTR
                        " rdx=0x%016" PRIX64 "\n",
                current->rip, current->gpr[4] + 0xE8, current->gpr[3]);
    } else if (off == UINT64_C(0x25BD5AE)) {
        fprintf(stderr, "[LOCAL_CHAIN] rip=0x%016" PRIXPTR
                        " ins=mov r8,[rsp+0xE8] ea=0x%016" PRIXPTR
                        " value=0x%016" PRIX64 " r8_before=0x%016" PRIX64 "\n",
                current->rip, current->gpr[4] + 0xE8,
                load_memory_value(current->gpr[4] + 0xE8, 8), current->gpr[8]);
    } else if (off == UINT64_C(0x25BD5B6) ||
               off == UINT64_C(0x25BD5B9) ||
               off == UINT64_C(0x25BD5BD) ||
               off == UINT64_C(0x25BD5E5) ||
               off == UINT64_C(0x25BD5E8) ||
               off == UINT64_C(0x25BD776)) {
        fprintf(stderr, "[LOCAL_CHAIN] rip=0x%016" PRIXPTR
                        " rcx_before=0x%016" PRIX64
                        " rax=0x%016" PRIX64 " rbx=0x%016" PRIX64
                        " rflags=0x%016" PRIX64 "\n",
                current->rip, current->gpr[1], current->gpr[0],
                current->gpr[3], current->rflags);
    } else if (off == UINT64_C(0x25BD77C)) {
        fprintf(stderr, "[LOCAL_CHAIN] rip=0x%016" PRIXPTR
                        " ins=test r13b,1 r13=0x%016" PRIX64
                        " rflags=0x%016" PRIX64 " zf=%u\n",
                current->rip, current->gpr[13], current->rflags,
                (unsigned)((current->rflags >> 6) & 1u));
    } else if (off == UINT64_C(0x25BD780)) {
        fprintf(stderr, "[LOCAL_CHAIN] rip=0x%016" PRIXPTR
                        " ins=cmovne rcx,[rsp+0x70] rcx=0x%016" PRIX64
                        " operand_ea=0x%016" PRIXPTR
                        " operand=0x%016" PRIX64 " zf=%u taken=%s\n",
                current->rip, current->gpr[1], current->gpr[4] + 0x70,
                load_memory_value(current->gpr[4] + 0x70, 8),
                (unsigned)((current->rflags >> 6) & 1u),
                ((current->rflags >> 6) & 1u) ? "NO" : "YES");
    } else if (off == UINT64_C(0x25BD786)) {
        fprintf(stderr, "[LOCAL_CHAIN] rip=0x%016" PRIXPTR
                        " ins=mov rax,[rcx] rcx=0x%016" PRIX64 " ea=0x%016" PRIX64 "\n",
                current->rip, current->gpr[1], current->gpr[1]);
    }
}

static int is_zero_predicate_rip(uintptr_t rip) {
    static const uintptr_t offsets[] = {
        0x2F5FABA, 0x2F5FAD0,
        0x2F6042F, 0x2F60452, 0x2F60479,
        0x2F604A5, 0x2F604BB, 0x2F604F8
    };
    for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); ++i)
        if (rip == g_image_base + offsets[i]) return 1;
    return 0;
}

static void force_one_predicate(greg_t* raw, uintptr_t rip) {
    if (!g_force_one_predicates || !is_zero_predicate_rip(rip)) return;
    raw[REG_EFL] |= (greg_t)0x40;
}

/* ------------------------------------------------------------------------- */
/* Fault redirection                                                         */
/* ------------------------------------------------------------------------- */

static int redirect_legacy_image_fault(siginfo_t* info, ucontext_t* ctx) {
    if (!info || !ctx || !g_image_base) return 0;

    uintptr_t fault = (uintptr_t)info->si_addr;
    size_t image_size = g_image_end - g_image_base;
    if (fault < LEGACY_IMAGE_BASE || fault >= LEGACY_IMAGE_BASE + image_size) return 0;

    greg_t* regs = ctx->uc_mcontext.gregs;
    int changed = 0;
    for (unsigned i = 0; i < 16; ++i) {
        uintptr_t value = (uintptr_t)regs[g_ucontext_regs[i]];
        if (value >= LEGACY_IMAGE_BASE && value < LEGACY_IMAGE_BASE + image_size) {
            regs[g_ucontext_regs[i]] =
                (greg_t)(g_image_base + (value - LEGACY_IMAGE_BASE));
            ++changed;
        }
    }
    return changed != 0;
}

static uint64_t fault_reg_value(const greg_t* regs, unsigned index) {
    return (uint64_t)regs[g_ucontext_regs[index & 15]];
}

static void fault_reg_store(greg_t* regs, unsigned index, uint64_t value,
                            unsigned width) {
    greg_t* slot = &regs[g_ucontext_regs[index & 15]];
    if (width == 8) *slot = (greg_t)value;
    else if (width == 4) *slot = (greg_t)(uint32_t)value;
    else if (width == 2) *slot = (*slot & ~UINT64_C(0xFFFF)) | (value & 0xFFFF);
    else *slot = (*slot & ~UINT64_C(0xFF)) | (value & 0xFF);
}

static uint64_t fault_width_mask(unsigned width) {
    return width == 8 ? UINT64_MAX : ((UINT64_C(1) << (width * 8)) - 1);
}

static uint64_t fault_xchg_reg_load(greg_t* regs, unsigned index,
                                    unsigned width, uint8_t opcode,
                                    uint8_t rex) {
    if (opcode == 0x86 && width == 1 && rex == 0 &&
        index >= 4 && index <= 7) {
        uint64_t value = fault_reg_value(regs, index - 4);
        return (value >> 8) & UINT64_C(0xFF);
    }
    return fault_reg_value(regs, index) & fault_width_mask(width);
}

static void fault_xchg_reg_store(greg_t* regs, unsigned index,
                                 unsigned width, uint8_t opcode,
                                 uint8_t rex, uint64_t value) {
    if (opcode == 0x86 && width == 1 && rex == 0 &&
        index >= 4 && index <= 7) {
        greg_t* slot = &regs[g_ucontext_regs[(index - 4) & 15]];
        *slot = (*slot & ~(greg_t)UINT64_C(0xFF00)) |
                (greg_t)((value & UINT64_C(0xFF)) << 8);
        return;
    }
    fault_reg_store(regs, index, value, width);
}

static unsigned fault_parity8(uint8_t value) {
    unsigned ones = 0;
    for (unsigned i = 0; i < 8; ++i) ones += (value >> i) & 1;
    return (ones & 1) == 0;
}

static void fault_set_logic_flags(greg_t* regs, uint64_t result,
                                  unsigned width) {
    uint64_t mask = fault_width_mask(width);
    result &= mask;
    uint64_t sign = UINT64_C(1) << (width * 8 - 1);
    uint64_t flags = (uint64_t)regs[REG_EFL];
    flags &= ~(UINT64_C(0x8D5)); /* CF,PF,AF,ZF,SF,OF */
    if (fault_parity8((uint8_t)result) != 0) flags |= UINT64_C(0x004);
    if (result == 0) flags |= UINT64_C(0x040);
    if (result & sign) flags |= UINT64_C(0x080);
    regs[REG_EFL] = (greg_t)flags;
}

static void fault_set_sub_flags(greg_t* regs, uint64_t left, uint64_t right,
                                unsigned width) {
    uint64_t mask = fault_width_mask(width);
    uint64_t result = (left - right) & mask;
    uint64_t sign = UINT64_C(1) << (width * 8 - 1);
    uint64_t flags = (uint64_t)regs[REG_EFL];
    flags &= ~(UINT64_C(0x8D5)); /* CF,PF,AF,ZF,SF,OF */
    if (left < right) flags |= UINT64_C(0x001);
    if (fault_parity8((uint8_t)result) != 0) flags |= UINT64_C(0x004);
    if (((left ^ right ^ result) & UINT64_C(0x10)) != 0) flags |= UINT64_C(0x010);
    if (result == 0) flags |= UINT64_C(0x040);
    if (result & sign) flags |= UINT64_C(0x080);
    if (((left ^ right) & (left ^ result) & sign) != 0) flags |= UINT64_C(0x800);
    regs[REG_EFL] = (greg_t)flags;
}

static int fault_tx_trace_enabled(void) {
    return getenv("LWK_FAULT_TX_TRACE") != NULL;
}

static volatile sig_atomic_t g_fault_tx_active;
static volatile sig_atomic_t g_fault_tx_count;

static int fault_tx_is_target_rip(uintptr_t rip);

static int fault_tx_begin(uintptr_t rip) {
    if (!fault_tx_trace_enabled() || !fault_tx_is_target_rip(rip)) return 0;
    if (g_fault_tx_count >= 16) return 0;
    ++g_fault_tx_count;
    g_fault_tx_active = 1;
    return 1;
}

static int fault_tx_is_target_rip(uintptr_t rip) {
    return rip == g_image_base + UINT64_C(0x2D00088) ||
           rip == g_image_base + UINT64_C(0x2D2A0A9) ||
           rip == g_image_base + UINT64_C(0x2D2A0B1);
}

static void fault_tx_dump_code(void) {
    static int dumped;
    if (dumped || !fault_tx_trace_enabled()) return;
    dumped = 1;
    const uint64_t rvas[] = {
        UINT64_C(0x2D00080), UINT64_C(0x2D2A090)
    };
    for (unsigned n = 0; n < sizeof(rvas) / sizeof(rvas[0]); ++n) {
        const uint8_t* code = (const uint8_t*)(uintptr_t)(g_image_base + rvas[n]);
        fprintf(stderr, "[FAULT_TX_BYTES] guest=0x%016" PRIX64 " bytes=",
                g_image_base + rvas[n]);
        for (unsigned i = 0; i < 0x30; ++i)
            fprintf(stderr, "%02X%s", code[i], i == 0x2F ? "" : " ");
        fprintf(stderr, "\n");
    }
}

static void fault_tx_log_mapping(const char* phase, uint64_t guest, size_t width,
                                 guest_access_t access) {
    if (!fault_tx_trace_enabled()) return;
    guest_ptr_result_t mapping = runtime_guest_to_host(guest, width, access);
    uint64_t value = 0;
    if (mapping.host_ptr && width <= sizeof(value))
        memcpy(&value, mapping.host_ptr, width);
    fprintf(stderr,
            "[%s] guest=0x%016" PRIX64 " width=%zu access=%s host=%p"
            " exact=%d region=%s value=0x%016" PRIX64 "\n",
            phase, guest, width,
            access == GUEST_ACCESS_WRITE ? "WRITE" : "READ",
            mapping.host_ptr, mapping.exact,
            mapping.region_name ? mapping.region_name : "UNKNOWN", value);
}

static uint64_t g_priv_reg_emulations;

static int lwk_modeled_process_dtb(uint64_t* out) {
    LWK_THREAD_CONTEXT* thread = lwk_current_thread_context();
    if (!out || !thread || !thread->guest_process_va) return -1;
    guest_ptr_result_t tr = runtime_guest_to_host(
        thread->guest_process_va + UINT64_C(0x28), sizeof(uint64_t),
        GUEST_ACCESS_READ);
    if (!tr.host_ptr || tr.available_bytes < sizeof(uint64_t)) return -1;
    memcpy(out, tr.host_ptr, sizeof(*out));
    return *out ? 0 : -1;
}

/* Windows kernel code may move CR/DR registers; the instruction is privileged
 * and faults in the user-mode harness.  Apply the move against the modeled
 * register file and resume after it. */
static int emulate_privileged_register(ucontext_t* ctx) {
    greg_t* regs = ctx->uc_mcontext.gregs;
    const uint8_t* bytes = (const uint8_t*)(uintptr_t)regs[REG_RIP];
    lwk_priv_reg_access_t access;
    if (lwk_privileged_register_decode(bytes, 8, &access) != 0) return 0;
    static uint64_t cr[16];
    static uint64_t dr[16];
    static int initialized;
    if (!initialized) {
        const char* env;
        cr[0] = UINT64_C(0x80050033);   /* PE, MP, ET, NE, WP, AM, paging */
        cr[3] = UINT64_C(0x100000000);  /* modeled directory base (Kernemul MMU phys base) */
        cr[4] = UINT64_C(0x000406F0);   /* PAE, MCE, PGE, OSFXSR, OSXMMEXCPT */
        dr[6] = 0;
        dr[7] = 0;
        env = getenv("LWK_CR0_VALUE");
        if (env && *env) cr[0] = strtoull(env, NULL, 0);
        env = getenv("LWK_CR4_VALUE");
        if (env && *env) cr[4] = strtoull(env, NULL, 0);
        env = getenv("LWK_DR6_VALUE");
        if (env && *env) dr[6] = strtoull(env, NULL, 0);
        env = getenv("LWK_DR7_VALUE");
        if (env && *env) dr[7] = strtoull(env, NULL, 0);
        initialized = 1;
    }
    int is_cr = access.kind == LWK_PRIV_REG_READ_CR ||
                access.kind == LWK_PRIV_REG_WRITE_CR;
    int is_read = access.kind == LWK_PRIV_REG_READ_CR ||
                  access.kind == LWK_PRIV_REG_READ_DR;
    uint64_t* table = is_cr ? cr : dr;
    if (access.index >= 16) return 0;
    if (is_read) {
        if (is_cr && access.index == 3) {
            static int cr3_contract_logged;
            uint64_t dtb = 0;
            if (lwk_modeled_process_dtb(&dtb) == 0) {
                if (table[3] != dtb) {
                    fprintf(stderr,
                            "[PRIV_REG_CONTRACT] kind=read_cr3"
                            " value=0x%016" PRIX64
                            " modeled_dtb=0x%016" PRIX64 " match=NO rip=0x%016" PRIXPTR "\n",
                            table[3], dtb, (uintptr_t)regs[REG_RIP]);
                } else if (!cr3_contract_logged) {
                    cr3_contract_logged = 1;
                    fprintf(stderr,
                            "[PRIV_REG_CONTRACT] kind=read_cr3"
                            " value=0x%016" PRIX64
                            " modeled_dtb=0x%016" PRIX64 " match=YES rip=0x%016" PRIXPTR "\n",
                            table[3], dtb, (uintptr_t)regs[REG_RIP]);
                }
            }
        }
        fault_reg_store(regs, access.gpr, table[access.index], 8);
    } else {
        table[access.index] = fault_reg_value(regs, access.gpr);
        if (is_cr && access.index == 3 &&
            lwk_page_table_set_cr3(table[3]) != 0) {
            fprintf(stderr,
                    "[PRIV_REG_CONTRACT] kind=write_cr3"
                    " value=0x%016" PRIX64 " rejected=1 reason=%s\n",
                    table[3], lwk_page_table_last_error());
        }
    }
    if (getenv("LWK_PRIV_DIAG"))
        fprintf(stderr, "[PRIV_REG_DIAG] kind=%s index=%u gpr=%u read=%d"
                " value=0x%016" PRIX64 " rip=0x%016" PRIXPTR "\n",
                lwk_priv_reg_kind_name(access.kind), access.index,
                access.gpr, is_read, table[access.index],
                (uintptr_t)regs[REG_RIP]);
    regs[REG_RIP] += (greg_t)access.length;
    ++g_priv_reg_emulations;
    if (diagnostic_trace_enabled() && g_priv_reg_emulations <= 8)
        fprintf(stderr, "[PRIV_REG] kind=%s index=%u gpr=%u value=0x%016" PRIX64
                        " rip=0x%016" PRIX64 "\n",
                lwk_priv_reg_kind_name(access.kind), access.index,
                access.gpr, table[access.index],
                (uint64_t)(uintptr_t)regs[REG_RIP]);
    return 1;
}

static int emulate_guest_software_interrupt(siginfo_t* info, ucontext_t* ctx) {
    if (!info || !ctx || info->si_code != SI_KERNEL) return 0;
    greg_t* regs = ctx->uc_mcontext.gregs;
    if (regs[REG_TRAPNO] != 13) return 0; /* #GP from user-mode INT gate */
    uintptr_t rip = (uintptr_t)regs[REG_RIP];
    const uint8_t* code =
        (const uint8_t*)lwk_address_space_translate_read(rip, 2);
    if (!code) {
        if (rip >= g_image_base && rip + 2 <= g_image_end)
            code = (const uint8_t*)(uintptr_t)rip;
        else if (g_host_image_base && rip >= g_host_image_base &&
                 rip + 2 <= g_host_image_base + (g_image_end - g_image_base))
            code = (const uint8_t*)(uintptr_t)rip;
        else
            return 0;
    }
    if (code[0] != 0xCD || code[1] < 32) return 0;
    /* Windows' IDT vectors >=32 are interrupts.  The native guest executes
     * `int 0x20` (CD 20) as a probe; Linux's IDT DPL=0 turns it into #GP.
     * Kernemul's Unicorn hook treats vector >=32 as an interrupt and resumes
     * after the instruction without dispatching a handler.  Model the same
     * contract here: consume the two-byte instruction, no registers/flags. */
    regs[REG_RIP] = (greg_t)(rip + 2);
    return 1;
}

static uint64_t g_priv_io_emulations;

/* Privileged port I/O (IN/OUT) is legal in the guest kernel but raises #GP
 * when the translated code runs in the user-mode host.  Model the PC
 * floating-bus default (unmapped ports read all ones; OUT is ignored) and
 * keep the guest-visible register width exact. */
static int emulate_privileged_io_instruction(siginfo_t* info, ucontext_t* ctx) {
    if (!info || !ctx || info->si_code != SI_KERNEL) return 0;
    greg_t* regs = ctx->uc_mcontext.gregs;
    if (regs[REG_TRAPNO] != 13) return 0;
    uintptr_t rip = (uintptr_t)regs[REG_RIP];
    const uint8_t* code = (const uint8_t*)lwk_address_space_translate_read(rip, 8);
    if (!code) {
        if (rip >= g_image_base && rip + 8 <= g_image_end)
            code = (const uint8_t*)(uintptr_t)rip;
        else if (g_host_image_base && rip >= g_host_image_base &&
                 rip + 8 <= g_host_image_base + (g_image_end - g_image_base))
            code = (const uint8_t*)(uintptr_t)rip;
        else
            return 0;
    }
    size_t pos = 0;
    int operand16 = 0;
    while (pos < 6) {
        uint8_t b = code[pos];
        if (b == 0x66) { operand16 = 1; ++pos; continue; }
        if (b == 0x67 || (b >= 0x40 && b <= 0x4f)) { ++pos; continue; }
        break;
    }
    if (pos >= 7) return 0;
    uint8_t opcode = code[pos];
    int is_in = opcode == 0xE4 || opcode == 0xE5 || opcode == 0xEC || opcode == 0xED;
    int is_out = opcode == 0xE6 || opcode == 0xE7 || opcode == 0xEE || opcode == 0xEF;
    if (!is_in && !is_out) return 0;
    uint32_t port = 0;
    size_t length = 0;
    if (opcode == 0xE4 || opcode == 0xE5 || opcode == 0xE6 || opcode == 0xE7) {
        port = code[pos + 1];
        length = pos + 2;
    } else {
        port = (uint32_t)regs[REG_RDX] & 0xFFFFu;
        length = pos + 1;
    }
    int width = (opcode == 0xE4 || opcode == 0xEC ||
                 opcode == 0xE6 || opcode == 0xEE) ? 1 : (operand16 ? 2 : 4);
    uint64_t value = 0;
    if (is_in) {
        /* Floating bus / unassigned legacy port. */
        switch (width) {
            case 1: value = 0xFFu; break;
            case 2: value = 0xFFFFu; break;
            default: value = 0xFFFFFFFFu; break;
        }
        if (port == 0x0455u) {
            const char* port455 = getenv("LWK_PORT455_VALUE");
            if (port455 && *port455) {
                uint64_t raw = strtoull(port455, NULL, 0);
                value = (width == 1) ? (raw & 0xFFu) :
                        (width == 2) ? (raw & 0xFFFFu) : (raw & 0xFFFFFFFFu);
            }
        }
        if (width == 1) {
            regs[REG_RAX] = (greg_t)(((uint64_t)regs[REG_RAX] & ~UINT64_C(0xFF)) |
                                     (value & 0xFF));
        } else if (width == 2) {
            regs[REG_RAX] = (greg_t)(((uint64_t)regs[REG_RAX] & ~UINT64_C(0xFFFF)) |
                                     (value & 0xFFFF));
        } else {
            regs[REG_RAX] = (greg_t)(uint32_t)value;
        }
    } else {
        /* OUT ports are accepted and discarded in the modeled machine. */
        value = regs[REG_RAX] & ((width == 1) ? 0xFFu : (width == 2) ? 0xFFFFu : 0xFFFFFFFFu);
    }
    regs[REG_RIP] = (greg_t)(rip + length);
    ++g_priv_io_emulations;
    if (g_priv_io_emulations <= 8)
        fprintf(stderr,
                "[PRIV_IO] op=%s width=%d port=0x%04X value=0x%08" PRIX64
                " rip=0x%016" PRIXPTR "\n",
                is_in ? "in" : "out", width, port, value, rip);
    return 1;
}

static uint64_t g_priv_flags_emulations;
static int emulate_privileged_flags_instruction(siginfo_t* info, ucontext_t* ctx) {
    if (!info || !ctx || info->si_code != SI_KERNEL) return 0;
    greg_t* regs = ctx->uc_mcontext.gregs;
    if (regs[REG_TRAPNO] != 13) return 0;
    uintptr_t rip = (uintptr_t)regs[REG_RIP];
    const uint8_t* code =
        (const uint8_t*)lwk_address_space_translate_read(rip, 2);
    if (!code) {
        if (rip >= g_image_base && rip + 2 <= g_image_end)
            code = (const uint8_t*)(uintptr_t)rip;
        else if (g_host_image_base && rip >= g_host_image_base &&
                 rip + 2 <= g_host_image_base + (g_image_end - g_image_base))
            code = (const uint8_t*)(uintptr_t)rip;
        else
            return 0;
    }
    /* Windows kernel code executes CLI/STI around critical sections.  In the
     * user-mode host those opcodes raise #GP with si_addr==NULL.  Model them
     * as architectural IF updates and advance past the one-byte instruction. */
    if (code[0] != 0xFA && code[0] != 0xFB) return 0;
    const uint64_t eflags_if = UINT64_C(0x200);
    if (code[0] == 0xFA)
        g_debug_flags.guest_rflags &= ~eflags_if;
    else
        g_debug_flags.guest_rflags |= eflags_if;
    regs[REG_RIP] = (greg_t)(rip + 1);
    ++g_priv_flags_emulations;
    if (diagnostic_trace_enabled() && g_priv_flags_emulations <= 8)
        fprintf(stderr, "[PRIV_FLAGS] op=%s guest_if=%d rip=0x%016" PRIXPTR "\n",
                code[0] == 0xFA ? "CLI" : "STI",
                (int)((g_debug_flags.guest_rflags & eflags_if) != 0),
                rip + 1);
    return 1;
}

static int emulate_guest_msr(siginfo_t* info, ucontext_t* ctx) {
    if (!info || !ctx || info->si_code != SI_KERNEL) return 0;
    greg_t* regs = ctx->uc_mcontext.gregs;
    if (regs[REG_TRAPNO] != 13) return 0;
    uintptr_t rip = (uintptr_t)regs[REG_RIP];
    int in_guest_image = (rip >= g_image_base && rip + 2 <= g_image_end) ||
        (g_host_image_base && rip >= g_host_image_base &&
         rip + 2 <= g_host_image_base + (g_image_end - g_image_base));
    if (!in_guest_image) return 0;
    const uint8_t* code = (const uint8_t*)rip;
    int is_rdmsr = code[0] == 0x0F && code[1] == 0x32;
    int is_wrmsr = code[0] == 0x0F && code[1] == 0x30;
    if (!is_rdmsr && !is_wrmsr) return 0;
    uint32_t msr = (uint32_t)regs[REG_RCX];
    NTSTATUS status;
    if (is_rdmsr) {
        uint64_t value = 0;
        status = lwk_read_msr(msr, &value);
        if (NT_SUCCESS(status)) {
            regs[REG_RAX] = (greg_t)(uint32_t)value;
            regs[REG_RDX] = (greg_t)(uint32_t)(value >> 32);
            regs[REG_RIP] += 2;
            ++g_priv_reg_emulations;
            if (g_priv_reg_emulations <= 16)
                fprintf(stderr, "[MSR_EMU] rdmsr msr=0x%08X -> 0x%016" PRIX64
                                " rip=0x%016" PRIXPTR "\n",
                        msr, value, rip);
            return 1;
        }
    } else {
        uint64_t value = ((uint64_t)(uint32_t)regs[REG_RDX] << 32) |
                         (uint64_t)(uint32_t)regs[REG_RAX];
        status = lwk_write_msr(msr, value);
        if (NT_SUCCESS(status)) {
            regs[REG_RIP] += 2;
            ++g_priv_reg_emulations;
            if (g_priv_reg_emulations <= 16)
                fprintf(stderr, "[MSR_EMU] wrmsr msr=0x%08X <- 0x%016" PRIX64
                                " rip=0x%016" PRIXPTR "\n",
                        msr, value, rip);
            return 1;
        }
    }
    LWK_GUEST_EXCEPTION exc = {
        LWK_EXCEPTION_INVALID_MSR, (uint64_t)rip, 0, 0, 0, 0
    };
    LWK_AMD64_CONTEXT before, after;
    uint64_t est = 0;
    if (lwk_amd64_context_from_ucontext(ctx, &before) != 0) return 0;
    before.rip = (uint64_t)rip;
    before.rflags &= ~(UINT64_C(0x100) | UINT64_C(0x10000));
    LWK_EXCEPTION_DISPATCH_RESULT dr =
        lwk_exception_dispatch(&exc, &before, &after, &est);
    fprintf(stderr, "[MSR_EXCEPTION] op=%s msr=0x%08X status=0x%08X"
                    " rip=0x%016" PRIXPTR " dispatch=%d est=0x%016" PRIX64
                    " after_rip=0x%016" PRIX64 " after_rsp=0x%016" PRIX64 "\n",
            is_rdmsr ? "rdmsr" : "wrmsr", msr, (unsigned)status, rip,
            dr, est, after.rip, after.rsp);
    if (dr == LWK_EXCEPTION_DISPATCH_CONTINUE_EXECUTION) {
        lwk_amd64_context_to_ucontext(&after, ctx);
        ++g_priv_reg_emulations;
        return 1;
    }
    return 0;
}

static int fast_bulk_sse_enabled(void) {
    const char* env = getenv("LWK_FAST_SSE_BULK");
    if (env && *env) return atoi(env) != 0;
    return g_single_step_disabled || !g_trace_active;
}

/* The target CRT does 128 MiB copies through SSE loops.  In hybrid/strict
 * modes the pool is translated, so each vector load/store faults; emulating
 * the loop one vector at a time costs millions of signal round trips.  The
 * loop bodies below are pure copy/fill loops, so retire the remaining
 * iterations in one pass with the same architectural end state.  The tail
 * code after the loop still runs natively (and its few faults are handled by
 * the normal decoder). */
static void fault_set_dec_zero_flags(greg_t* regs, int carry) {
    uint64_t flags = (uint64_t)regs[REG_EFL];
    flags &= ~UINT64_C(0x8D5); /* CF,PF,AF,ZF,SF,OF */
    if (carry) flags |= UINT64_C(0x001);
    flags |= UINT64_C(0x004) | UINT64_C(0x040); /* PF=1, ZF=1 */
    regs[REG_EFL] = (greg_t)flags;
}

static int emulate_bulk_sse_loop(greg_t* regs, ucontext_t* ctx) {
    if (!g_image_base || !fast_bulk_sse_enabled()) return 0;
    uintptr_t rip = (uintptr_t)regs[REG_RIP];
    if (rip < g_image_base) return 0;
    uint64_t rva = (uint64_t)(rip - g_image_base);

    if (rva == UINT64_C(0x9F800)) {
        /* 0x14009f800..0x14009f832: 64-byte non-temporal copy loop.
         * xmm0 holds the pending 16 bytes for [rcx-0x10]; r9 is the number
         * of 64-byte blocks still to process; rdx is src-dest. */
        if (!ctx->uc_mcontext.fpregs) return 0;
        uint64_t rcx = fault_reg_value(regs, 1);
        uint64_t rdx = fault_reg_value(regs, 2);
        uint64_t r9 = fault_reg_value(regs, 9);
        if (!r9 || r9 > (SIZE_MAX - 16) / 64) return 0;
        size_t total = (size_t)(16 + r9 * 64);
        uint64_t dst_guest = rcx - 16;
        uint64_t src_guest = rcx + rdx - 16;
        guest_ptr_result_t dst = runtime_guest_to_host(
            dst_guest, total, GUEST_ACCESS_WRITE);
        guest_ptr_result_t src = runtime_guest_to_host(
            src_guest, total, GUEST_ACCESS_READ);
        if (!dst.host_ptr || !src.host_ptr || !dst.exact || !src.exact ||
            dst.available_bytes < total || src.available_bytes < total)
            return 0;
        uint8_t* d = (uint8_t*)dst.host_ptr;
        memmove(d, src.host_ptr, total);
        uint8_t pending[16];
        memcpy(pending, d + total - 16, sizeof(pending));
        memcpy(&ctx->uc_mcontext.fpregs->_xmm[0], pending, sizeof(pending));
        fault_reg_store(regs, 1, rcx + r9 * 64, 8);
        fault_reg_store(regs, 9, 0, 8);
        fault_set_dec_zero_flags(regs, 0);
        regs[REG_RIP] = (greg_t)(g_image_base + UINT64_C(0x9F834));
        return 1;
    }

    if (rva == UINT64_C(0x8E435)) {
        /* 0x14008e3e0..0x14008e4bf: pattern search over a guest buffer.
         * rcx/rbx is the current haystack cursor, rdx/r15 the stop cursor,
         * r8/r12 the needle pointer, r9/rsi the needle length and
         * r14b the needle's last byte used as the prefilter.  Searching
         * through the fault path costs one signal per byte; translate both
         * ranges once and run the same last-byte prefilter + memcmp on the
         * host backing. */
        uint64_t hay_cur = fault_reg_value(regs, 3);   /* RBX */
        uint64_t hay_stop = fault_reg_value(regs, 15); /* R15 */
        uint64_t needle_ptr = fault_reg_value(regs, 12); /* R12 */
        uint64_t needle_len = fault_reg_value(regs, 6);  /* RSI */
        if (!needle_len || hay_cur >= hay_stop) return 0;
        uint64_t span_limit = hay_stop + needle_len - 1;
        if (span_limit <= hay_cur) return 0;
        size_t hay_len = (size_t)(span_limit - hay_cur);
        if ((uint64_t)hay_len != span_limit - hay_cur) return 0;
        guest_ptr_result_t hay = runtime_guest_to_host(
            hay_cur, hay_len, GUEST_ACCESS_READ);
        guest_ptr_result_t needle = runtime_guest_to_host(
            needle_ptr, (size_t)needle_len, GUEST_ACCESS_READ);
        if (!needle.host_ptr && g_image_base &&
            needle_ptr >= g_image_base &&
            needle_ptr + needle_len <= g_image_end) {
            needle.host_ptr = (void*)(uintptr_t)needle_ptr;
            needle.available_bytes = (size_t)needle_len;
            needle.exact = 1;
        }
        if (!hay.host_ptr || !hay.exact || hay.available_bytes < hay_len ||
            !needle.host_ptr || !needle.exact ||
            needle.available_bytes < (size_t)needle_len)
            return 0;
        const uint8_t* hp = (const uint8_t*)hay.host_ptr;
        const uint8_t* np = (const uint8_t*)needle.host_ptr;
        size_t nlen = (size_t)needle_len;
        uint64_t candidates = hay_stop - hay_cur;
        uint64_t result = 0;
        if (candidates) {
            const uint8_t* search = hp + (nlen - 1);
            const uint8_t* sentinel = hp + (nlen - 1) + candidates;
            while (search < sentinel) {
                const uint8_t* hit = memchr(search, np[nlen - 1],
                                           (size_t)(sentinel - search));
                if (!hit) break;
                size_t off = (size_t)(hit - (hp + (nlen - 1)));
                if (memcmp(hp + off, np, nlen) == 0) {
                    result = hay_cur + off;
                    break;
                }
                search = hit + 1;
            }
        }
        fault_reg_store(regs, 0, result, 8);
        regs[REG_RIP] = (greg_t)(g_image_base + UINT64_C(0x8E4B2));
        return 1;
    }

    if (rva == UINT64_C(0x9F961)) {
        /* 0x14009f961..0x14009f977: 64-byte fill loop.  rcx is the aligned
         * destination, r8 the block count, rdx end-0x10, rax original dest,
         * xmm0 the repeated fill byte. */
        if (!ctx->uc_mcontext.fpregs) return 0;
        uint64_t rcx = fault_reg_value(regs, 1);
        uint64_t rdx = fault_reg_value(regs, 2);
        uint64_t r8 = fault_reg_value(regs, 8);
        uint64_t rax = fault_reg_value(regs, 0);
        uint64_t end = rdx + 16;
        if (!r8 || end <= rax) return 0;
        size_t total = (size_t)(end - rax);
        if ((uint64_t)total != end - rax) return 0;
        guest_ptr_result_t dst = runtime_guest_to_host(
            rax, total, GUEST_ACCESS_WRITE);
        if (!dst.host_ptr || !dst.exact || dst.available_bytes < total)
            return 0;
        uint8_t fill;
        memcpy(&fill, &ctx->uc_mcontext.fpregs->_xmm[0], 1);
        memset(dst.host_ptr, fill, total);
        uint64_t remaining = end - rcx;
        uint64_t tail = remaining & 0x3f;
        fault_reg_store(regs, 1, rcx + r8 * 64, 8);
        fault_reg_store(regs, 8, 0, 8);
        fault_set_dec_zero_flags(regs, (int)((tail >> 5) & 1));
        regs[REG_RIP] = (greg_t)(g_image_base + UINT64_C(0x9F979));
        return 1;
    }
    return 0;
}

static int emulate_guest_memory_fault(siginfo_t* info, ucontext_t* ctx) {
    greg_t* regs = ctx->uc_mcontext.gregs;
    if (emulate_guest_software_interrupt(info, ctx)) return 1;
    if (emulate_privileged_register(ctx)) return 1;
    if (emulate_privileged_io_instruction(info, ctx)) return 1;
    if (emulate_privileged_flags_instruction(info, ctx)) return 1;
    if (emulate_guest_msr(info, ctx)) return 1;
    if (emulate_bulk_sse_loop(regs, ctx)) return 1;
    const int pool_decode_focus =
        (uint64_t)regs[REG_RIP] == g_image_base + g_target_profile.pool_decode_rva;
    const uint8_t* code = (const uint8_t*)(uintptr_t)regs[REG_RIP];
    size_t off = 0;
    int operand16 = 0;
    int mandatory_f2 = 0;
    int mandatory_f3 = 0;
    if (code[off] == 0x66) { operand16 = 1; off++; }
    if (code[off] == 0xF2) { mandatory_f2 = 1; off++; }
    else if (code[off] == 0xF3) { mandatory_f3 = 1; off++; }
    int lock_prefix = 0;
    if (code[off] == 0xF0) { lock_prefix = 1; off++; }
    uint8_t rex = 0;
    if ((code[off] & 0xF0) == 0x40) rex = code[off++];
    uint8_t opcode = code[off++];
    uint8_t opcode2 = 0;
    int two_byte = opcode == 0x0F;
    if (two_byte) opcode2 = code[off++];

    /* A REP STOSB/D/Q over a large guest range is the driver CRT's memset.
     * The generic fault redirect below can only resume one instruction under
     * TF, and on x86 a repeated string instruction with TF traps after every
     * iteration: a 128 MiB memset would take tens of millions of traps (and
     * the register-redirect restore would even rewrite the same first byte).
     * When the entire destination range is already translatable, execute the
     * architectural operation in one pass and advance RIP past the REP. */
    if (mandatory_f3 && !operand16 && (opcode == 0xAA || opcode == 0xAB)) {
        unsigned width = opcode == 0xAA ? 1u : ((rex & 8) ? 8u : 4u);
        uint64_t count = fault_reg_value(regs, 1);
        if (count > 0 && count <= SIZE_MAX / width) {
            size_t total = (size_t)count * width;
            if (total >= 0x10000u) {
                uint64_t rdi = fault_reg_value(regs, 7);
                int df = ((uint64_t)regs[REG_EFL] & UINT64_C(0x400)) != 0;
                uint64_t low = rdi;
                if (df) {
                    if (rdi < (uint64_t)total - width) return 0;
                    low = rdi - ((uint64_t)total - width);
                }
                guest_ptr_result_t dst = runtime_guest_to_host(
                    low, total, GUEST_ACCESS_WRITE);
                if (dst.host_ptr && dst.exact && dst.available_bytes >= total) {
                    uint64_t value = fault_reg_value(regs, 0) & fault_width_mask(width);
                    if (width == 1) {
                        memset(dst.host_ptr, (int)(value & 0xFFu), total);
                    } else {
                        uint8_t* out = (uint8_t*)dst.host_ptr;
                        uint8_t elem[8];
                        memcpy(elem, &value, width);
                        for (size_t i = 0; i < (size_t)count; ++i)
                            memcpy(out + i * width, elem, width);
                    }
                    uint64_t new_rdi = df ? rdi - (uint64_t)total
                                         : rdi + (uint64_t)total;
                    fault_reg_store(regs, 7, new_rdi, 8);
                    fault_reg_store(regs, 1, 0, 8);
                    regs[REG_RIP] += (greg_t)off;
                    return 1;
                }
            }
        }
    }

    int is_compare = opcode == 0x38 || opcode == 0x39 ||
                     opcode == 0x3A || opcode == 0x3B;
    int is_test = opcode == 0x84 || opcode == 0x85 ||
                  opcode == 0xF6 || opcode == 0xF7;
    int is_immediate_compare = opcode == 0x80 || opcode == 0x81 || opcode == 0x83;
    int is_movsxd = opcode == 0x63;
    int is_moffs = opcode >= 0xA0 && opcode <= 0xA3;
    int is_cmpxchg = two_byte && opcode2 == 0xB1;
    int is_xchg = opcode == 0x86 || opcode == 0x87;
    /* SSE/SSE2 vector moves are the only memory operands a guest memmove uses
     * for lengths above 0x20 (the CRT large-copy branch).  Classification and
     * width come from the shared, unit-tested decoder so the runtime cannot
     * drift from the regression test. */
    uint64_t arch_regs[16];
    for (unsigned i = 0; i < 16; ++i) arch_regs[i] = fault_reg_value(regs, i);
    lwk_mem_operand_t decoded;
    int decoded_ok = lwk_guest_memory_operand_decode(
        code, 16, arch_regs, (uint64_t)(uintptr_t)regs[REG_RIP], &decoded) == 0;
    int is_sse_load = decoded_ok && decoded.sse &&
                      decoded.access == LWK_MEM_OPERAND_ACCESS_READ;
    int is_sse_store = decoded_ok && decoded.sse &&
                       decoded.access == LWK_MEM_OPERAND_ACCESS_WRITE;
    unsigned sse_width = decoded_ok && decoded.sse ? decoded.width : 16;
    (void)mandatory_f2;
    (void)mandatory_f3;
    int is_load = opcode == 0x8A || opcode == 0x8B || opcode == 0xA0 ||
        opcode == 0xA1 || is_movsxd || is_compare ||
        is_test || is_immediate_compare || is_sse_load || (two_byte &&
        (opcode2 == 0xB1 || opcode2 == 0xB6 || opcode2 == 0xB7 ||
         opcode2 == 0xBE || opcode2 == 0xBF));
    int is_store = opcode == 0x88 || opcode == 0x89 || opcode == 0xA2 ||
        opcode == 0xA3 || opcode == 0xC6 || opcode == 0xC7 ||
        is_sse_store || is_cmpxchg || is_xchg;
    (void)lock_prefix;
    if (!is_load && !is_store) {
        if (pool_decode_focus)
            fprintf(stderr, "[POOL_DECODE_EMULATE_REJECT] reason=opcode opcode=0x%02X\n", opcode);
        return 0;
    }
    uint8_t modrm = 0;
    unsigned reg = 0;
    uint64_t ea = 0;
    if (is_moffs) {
        /* MOV AL/rAX, moffs64 and MOV moffs64, AL/rAX use a full-width
         * absolute address immediate instead of a ModRM/SIB operand. */
        uint64_t moffs = 0;
        memcpy(&moffs, code + off, sizeof(moffs));
        off += sizeof(moffs);
        ea = moffs;
        reg = 0;
    } else {
        modrm = code[off++];
        unsigned mod = modrm >> 6;
        reg = ((modrm >> 3) & 7) | ((rex & 4) ? 8 : 0);
        unsigned rm = (modrm & 7) | ((rex & 1) ? 8 : 0);
        if (mod == 3) return 0;
        if ((opcode == 0xF6 || opcode == 0xF7) && ((modrm >> 3) & 7) != 0)
            return 0; /* only TEST r/m, imm8/imm32 is modeled */
        if (is_immediate_compare) {
            if (((modrm >> 3) & 7) != 7) return 0;
            is_compare = 1;
        }
        if ((rm & 7) == 4) {
            uint8_t sib = code[off++];
            unsigned scale = sib >> 6;
            unsigned index = ((sib >> 3) & 7) | ((rex & 2) ? 8 : 0);
            unsigned base = (sib & 7) | ((rex & 1) ? 8 : 0);
            if ((sib & 7) == 5 && mod == 0) {
                int32_t disp;
                memcpy(&disp, code + off, sizeof(disp)); off += sizeof(disp);
                ea = (uint64_t)(uintptr_t)regs[REG_RIP] + off + disp;
            } else {
                ea = fault_reg_value(regs, base);
                /* SIB index field=4 means no index unless REX.X selects R12. */
                if (((sib >> 3) & 7) != 4 || (rex & 2))
                    ea += fault_reg_value(regs, index) << scale;
            }
        } else if ((rm & 7) == 5 && mod == 0) {
            int32_t disp;
            memcpy(&disp, code + off, sizeof(disp)); off += sizeof(disp);
            ea = (uint64_t)(uintptr_t)regs[REG_RIP] + off + disp;
        } else {
            ea = fault_reg_value(regs, rm);
        }
        if (mod == 1) { int8_t disp = (int8_t)code[off++]; ea += disp; }
        if (mod == 2) { int32_t disp; memcpy(&disp, code + off, sizeof(disp)); off += sizeof(disp); ea += disp; }
    }
    int noncanonical_pool_alias = 0;
    uint64_t lookup_ea = ea;
    if (info && ctx && info->si_code == SI_KERNEL &&
        (uintptr_t)info->si_addr == 0 &&
        regs[REG_TRAPNO] == 13) {
        uint64_t top = ea >> 48;
        int bit47 = (int)((ea >> 47) & 1u);
        uint64_t candidate = ea & UINT64_C(0x0000FFFFFFFFFFFF);
        if (((top == UINT64_C(0xFFFF) && !bit47) ||
             (top == 0 && bit47)) && candidate) {
            const LwkGuestRegion* alias_region =
                lwk_address_space_lookup_guest(candidate);
            if (alias_region && alias_region->region_class == LWK_REGION_POOL) {
                noncanonical_pool_alias = 1;
                lookup_ea = candidate;
                static unsigned alias_reports;
                if (alias_reports < 16) {
                    ++alias_reports;
                    fprintf(stderr,
                            "[NONCANONICAL_POOL_ALIAS] #%u rip=0x%016" PRIX64
                            " guest_ea=0x%016" PRIX64 " pool_ea=0x%016" PRIX64
                            " access=%s\n",
                            alias_reports, (uint64_t)regs[REG_RIP], ea,
                            candidate, is_store ? "WRITE" : "READ");
                }
            }
        }
    }
    if (!noncanonical_pool_alias && (uintptr_t)info->si_addr != (uintptr_t)ea) {
        if (pool_decode_focus)
            fprintf(stderr,
                    "[POOL_DECODE_EMULATE_REJECT] reason=ea fault=0x%016" PRIXPTR
                    " decoded=0x%016" PRIX64 " r12=0x%016" PRIX64 " modrm=0x%02X\n",
                    (uintptr_t)info->si_addr, ea, fault_reg_value(regs, 12), modrm);
        return 0;
    }
    if (!noncanonical_pool_alias && !is_cmpxchg && !is_xchg &&
        ((regs[REG_ERR] & 0x2) != 0) != is_store) {
        if (pool_decode_focus)
            fprintf(stderr, "[POOL_DECODE_EMULATE_REJECT] reason=access err=0x%llX is_store=%d\n",
                    (unsigned long long)regs[REG_ERR], is_store);
        return 0;
    }
    int fault_tx = g_fault_tx_active;
    if (fault_tx) {
        fprintf(stderr,
                "[FAULT_TX_DECODE] rip=0x%016" PRIX64
                " fault_ea=0x%016" PRIXPTR " ea=0x%016" PRIX64
                " opcode=0x%02X opcode2=0x%02X modrm=0x%02X width_pending\n",
                (uint64_t)regs[REG_RIP], (uintptr_t)info->si_addr, ea,
                opcode, opcode2, modrm);
        fault_tx_dump_code();
    }
    if (is_sse_load || is_sse_store) {
        if (!decoded_ok || (uint64_t)ea != decoded.effective_address) {
            /* Never emulate a vector move whose effective address the shared
             * decoder does not reproduce: that would copy the wrong bytes. */
            if (pool_decode_focus)
                fprintf(stderr,
                        "[POOL_DECODE_EMULATE_REJECT] reason=sse_ea"
                        " fault=0x%016" PRIXPTR " decoded=0x%016" PRIX64
                        " shared=0x%016" PRIX64 "\n",
                        (uintptr_t)info->si_addr, ea,
                        decoded.effective_address);
            return 0;
        }
        if ((ea & 0x0F) != 0 && decoded.sse_alignment_required) return 0;
    }

    unsigned width = operand16 ? 2 : 8;
    unsigned immediate_width = 0;
    if (is_sse_store || is_sse_load)
        width = sse_width;
    else if (is_cmpxchg)
        width = (rex & 8) ? 8 : (operand16 ? 2 : 4);
    else if (is_xchg)
        width = opcode == 0x86 ? 1
            : ((rex & 8) ? 8 : (operand16 ? 2 : 4));
    else if (is_moffs)
        width = (opcode == 0xA0 || opcode == 0xA2)
            ? 1 : ((rex & 8) ? 8 : (operand16 ? 2 : 4));
    else if (two_byte)
        width = (opcode2 == 0xB6 || opcode2 == 0xBE) ? 1 : 2;
    else if (opcode == 0xC6) {
        width = 1;
        immediate_width = 1;
    }
    else if (opcode == 0xC7) {
        /* C7 r/m64, imm32 has an 8-byte architectural result but only a
         * 4-byte encoded immediate.  Keep those widths distinct for resume. */
        width = rex & 8 ? 8 : (operand16 ? 2 : 4);
        immediate_width = operand16 ? 2 : 4;
    }
    else if (is_movsxd)
        width = 4;
    else if (opcode == 0x80 || opcode == 0x8A || opcode == 0x88 ||
             opcode == 0x38 || opcode == 0x3A || opcode == 0x84 ||
             opcode == 0xF6)
        width = 1;
    else if (is_compare || is_test || opcode == 0x8B || opcode == 0x89)
        width = (rex & 8) ? 8 : (operand16 ? 2 : 4);
    if (is_immediate_compare)
        immediate_width = (opcode == 0x80 || opcode == 0x83)
            ? 1 : (operand16 ? 2 : 4);
    guest_ptr_result_t translation = runtime_guest_to_host(lookup_ea, width,
        is_store ? GUEST_ACCESS_WRITE : GUEST_ACCESS_READ);
    if (!translation.host_ptr && g_nt_mock_backing &&
        ea >= g_nt_kernel_guest_base &&
        ea - g_nt_kernel_guest_base < g_nt_kernel_guest_size &&
        width <= UINT64_C(0x100)) {
        /* The mock reserves the import namespace; materialize only an
         * otherwise-unmapped image-data access instead of covering it. */
        uint32_t permissions = LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE;
        (void)lwk_address_space_register(
            ea, (uint8_t*)g_nt_mock_backing + (ea - g_nt_kernel_guest_base),
            width, permissions, LWK_REGION_IMAGE_DATA, 0, NULL);
        translation = runtime_guest_to_host(ea, width,
            is_store ? GUEST_ACCESS_WRITE : GUEST_ACCESS_READ);
    }
    uint8_t page_table_buffer[16] = {0};
    int page_table_access = 0;
    if (!translation.host_ptr && width <= sizeof(page_table_buffer)) {
        uint64_t current_cr3 = lwk_page_table_current_cr3();
        if (current_cr3 &&
            lwk_page_table_virtual_read(current_cr3, ea, page_table_buffer,
                                        width) == 0) {
            page_table_access = 1;
            translation.host_ptr = page_table_buffer;
            translation.available_bytes = width;
            translation.exact = 1;
            translation.region = GUEST_REGION_MEMREGION;
            translation.region_name = "PAGE_TABLE";
            translation.status = LWK_TRANSLATE_OK;
        }
    }
    if (page_table_access && getenv("LWK_PT_ACCESS_TRACE")) {
        uint64_t pt_value = 0;
        size_t pt_n = width <= sizeof(pt_value) ? width : sizeof(pt_value);
        memcpy(&pt_value, page_table_buffer, pt_n);
        fprintf(stderr,
                "[PT_ACCESS] rip=0x%016" PRIX64 " ea=0x%016" PRIX64
                " width=%u %s value=0x%016" PRIX64 "\n",
                (uint64_t)regs[REG_RIP], ea, width,
                is_store ? "WRITE" : "READ", pt_value);
    }
    void* host = translation.host_ptr;
    if (!host) {
        if (pool_decode_focus)
            fprintf(stderr,
                    "[POOL_DECODE_EMULATE_REJECT] reason=translation ea=0x%016" PRIX64
                    " width=%u access=%s\n", ea, width,
                    is_store ? "WRITE" : "READ");
        return 0;
    }
    if (fault_tx) {
        fprintf(stderr,
                "[FAULT_TX_TRANSLATE] rip=0x%016" PRIX64
                " ea=0x%016" PRIX64 " width=%u access=%s host=%p"
                " exact=%d region=%s\n",
                (uint64_t)regs[REG_RIP], ea, width,
                is_store ? "WRITE" : "READ", host, translation.exact,
                translation.region_name ? translation.region_name : "UNKNOWN");
    }

    if (translation.region == GUEST_REGION_KUSER) {
        static unsigned kuser_fault_count;
        if (!is_store) runtime_refresh_kuser_shared_data();
        fprintf(stderr,
                "[KUSER_FAULT #%u] rip=0x%016" PRIX64
                " access=%s width=%u guest_ea=0x%016" PRIX64
                " host_ea=%p source_reg=%s source_before=0x%016" PRIX64 "\n",
                ++kuser_fault_count, (uint64_t)regs[REG_RIP],
                is_store ? "WRITE" : "READ", width, ea, host,
                 g_reg_names[reg & 15], fault_reg_value(regs, reg));
    }
    if ((translation.region == GUEST_REGION_IMAGE ||
         translation.region == GUEST_REGION_MEMREGION) &&
        ea >= g_nt_kernel_guest_base &&
        ea - g_nt_kernel_guest_base < g_nt_kernel_guest_size) {
        uint64_t rva = ea - g_nt_kernel_guest_base;
        unsigned i;
        for (i = 0; i < g_nt_image_logged_count &&
                    g_nt_image_logged_rvas[i] != rva; ++i) {}
        if (i == g_nt_image_logged_count && g_nt_image_logged_count < 20) {
            g_nt_image_logged_rvas[g_nt_image_logged_count++] = rva;
            fprintf(stderr, "[NT_IMAGE_ACCESS] rva=0x%06" PRIX64
                            " size=%u access=%s value_host=%p\n",
                    rva, width, is_store ? "WRITE" : "READ", host);
        }
    }

    uint64_t value = 0;
    if (is_test) {
        memcpy(&value, host, width);
        uint64_t reg_value;
        if (opcode == 0xF6 || opcode == 0xF7) {
            uint64_t immediate = 0;
            unsigned imm_width = opcode == 0xF6 ? 1 : (operand16 ? 2 : 4);
            memcpy(&immediate, code + off, imm_width);
            off += imm_width;
            if (width == 8)
                immediate = (uint64_t)(int64_t)(int32_t)immediate;
            reg_value = immediate & fault_width_mask(width);
        } else {
            reg_value = fault_reg_value(regs, reg) & fault_width_mask(width);
        }
        fault_set_logic_flags(regs, value & reg_value, width);
    } else if (is_compare) {
        memcpy(&value, host, width);
        uint64_t reg_value = fault_reg_value(regs, reg) & fault_width_mask(width);
        uint64_t left = value;
        uint64_t right = reg_value;
        if (opcode == 0x3B || opcode == 0x3A) {
            left = reg_value;
            right = value;
        } else if (is_immediate_compare) {
            uint64_t immediate = 0;
            memcpy(&immediate, code + off, immediate_width);
            off += immediate_width;
            if (opcode == 0x83)
                right = (uint64_t)(int64_t)(int8_t)immediate;
            else if (width == 8)
                right = (uint64_t)(int64_t)(int32_t)immediate;
            else
                right = immediate;
            right &= fault_width_mask(width);
        }
        fault_set_sub_flags(regs, left, right, width);
    } else if (is_sse_store) {
        if (!ctx->uc_mcontext.fpregs) return 0;
        memcpy(host, &ctx->uc_mcontext.fpregs->_xmm[reg], width);
        memcpy(&value, host, sizeof(value));
    } else if (is_sse_load) {
        if (!ctx->uc_mcontext.fpregs) return 0;
        memcpy(&ctx->uc_mcontext.fpregs->_xmm[reg], host, width);
        memcpy(&value, host, width < sizeof(value) ? width : sizeof(value));
    } else if (is_cmpxchg) {
        uint64_t memory_value = 0;
        uint64_t accumulator = fault_reg_value(regs, 0) & fault_width_mask(width);
        uint64_t source = fault_reg_value(regs, reg) & fault_width_mask(width);
        int cmpxchg_trace = getenv("LWK_CMPXCHG_TRACE") != NULL &&
            (uintptr_t)regs[REG_RIP] == g_image_base + UINT64_C(0x2D00088);
        memcpy(&memory_value, host, width);
        memory_value &= fault_width_mask(width);
        fault_set_sub_flags(regs, accumulator, memory_value, width);
        if (accumulator == memory_value) {
            memcpy(host, &source, width);
            value = source;
        } else {
            fault_reg_store(regs, 0, memory_value, width);
            value = memory_value;
        }
        if (cmpxchg_trace) {
            static unsigned cmpxchg_trace_count;
            if (cmpxchg_trace_count < 8) {
                uint64_t memory_after = 0;
                memcpy(&memory_after, host, width);
                fprintf(stderr,
                        "[CMPXCHG_TRACE] attempt=%u ea=0x%016" PRIX64
                        " mem_before=0x%08" PRIX64
                        " eax_before=0x%08" PRIX64
                        " ecx=0x%08" PRIX64
                        " zf_after=%d eax_after=0x%08" PRIX64
                        " mem_after=0x%08" PRIX64 "\n",
                        ++cmpxchg_trace_count, ea, memory_value,
                        accumulator, source,
                        ((uint64_t)regs[REG_EFL] & UINT64_C(0x40)) != 0,
                        (uint64_t)regs[REG_RAX] & UINT64_C(0xFFFFFFFF),
                        memory_after & UINT64_C(0xFFFFFFFF));
            }
        }
    } else if (is_xchg) {
        uint64_t old_value = 0;
        memcpy(&old_value, host, width);
        old_value &= fault_width_mask(width);
        uint64_t new_value = fault_xchg_reg_load(regs, reg, width,
                                                 opcode, rex);
        memcpy(host, &new_value, width);
        fault_xchg_reg_store(regs, reg, width, opcode, rex, old_value);
        value = new_value;
    } else if (is_store) {
        if (opcode == 0xC6 || opcode == 0xC7) {
            if (opcode == 0xC7 && width == 8 && immediate_width == 4) {
                uint32_t immediate = 0;
                memcpy(&immediate, code + off, sizeof(immediate));
                value = (uint64_t)(int64_t)(int32_t)immediate;
            } else {
                memcpy(&value, code + off, immediate_width);
            }
            off += immediate_width;
        } else {
            value = fault_reg_value(regs, reg);
        }
        memcpy(host, &value, width);
    } else {
        memcpy(&value, host, width);
        if (is_movsxd) {
            value = (uint64_t)(int64_t)(int32_t)(uint32_t)value;
            fault_reg_store(regs, reg, value, 8);
        } else if (two_byte && (opcode2 == 0xB6 || opcode2 == 0xB7)) {
            /* MOVZX zero-extends the loaded byte/word to the destination
             * register width; writing r8d must clear bits 63:32, while a 0x66
             * (16-bit) destination only rewrites the low 16 bits. */
            unsigned dest_width = (rex & 8) ? 8 : (operand16 ? 2 : 4);
            fault_reg_store(regs, reg, value, dest_width);
        } else if (two_byte && (opcode2 == 0xBE || opcode2 == 0xBF)) {
            /* MOVSX sign-extends the loaded byte/word to the destination. */
            unsigned dest_width = (rex & 8) ? 8 : (operand16 ? 2 : 4);
            if (width == 1)
                value = (uint64_t)(int64_t)(int8_t)value;
            else
                value = (uint64_t)(int64_t)(int16_t)value;
            fault_reg_store(regs, reg, value, dest_width);
        } else {
            fault_reg_store(regs, reg, value, width);
        }
    }
    if (width == 8 && value &&
        ((value >= UINT64_C(0x500000000000) &&
          value < UINT64_C(0x600000000000)) ||
         (value >= UINT64_C(0x7F0000000000) &&
          value < UINT64_C(0x800000000000)))) {
        const LwkGuestRegion* host_region =
            lwk_address_space_lookup_host((const void*)(uintptr_t)value);
        const LwkGuestRegion* guest_region =
            lwk_address_space_lookup_guest(value);
        if (host_region && !guest_region) {
            static unsigned backing_load_reports;
            if (backing_load_reports < 64) {
                ++backing_load_reports;
                fprintf(stderr,
                        "[HOST_BACKING_VALUE] #%u rip=0x%016" PRIX64
                        " ea=0x%016" PRIX64 " %s value=0x%016" PRIX64
                        " region_guest=0x%016" PRIX64 " region_class=%d\n",
                        backing_load_reports, (uint64_t)regs[REG_RIP], ea,
                        is_store ? "store" : "load", value,
                        host_region->guest_base,
                        (int)host_region->region_class);
            }
        }
    }
    if (page_table_access && is_store) {
        uint64_t current_cr3 = lwk_page_table_current_cr3();
        if (!current_cr3 ||
            lwk_page_table_virtual_write(current_cr3, ea, page_table_buffer,
                                         width) != 0)
            return 0;
    }
    if (fault_tx) {
        uint64_t post_value = 0;
        if (width <= sizeof(post_value)) memcpy(&post_value, host, width);
        fprintf(stderr,
                "[FAULT_TX_EMU_POST] rip=0x%016" PRIX64
                " ea=0x%016" PRIX64 " width=%u value=0x%016" PRIX64
                " rax=0x%016" PRIX64 " rcx=0x%016" PRIX64
                " r8=0x%016" PRIX64 " eflags=0x%016" PRIX64 "\n",
                (uint64_t)regs[REG_RIP], ea, width, post_value,
                (uint64_t)regs[REG_RAX], (uint64_t)regs[REG_RCX],
                (uint64_t)regs[REG_R8], (uint64_t)regs[REG_EFL]);
    }
    if (is_sse_load || is_sse_store) {
        ++g_sse_memory_emulations;
        if (diagnostic_trace_enabled() && g_sse_memory_emulations <= 8)
            fprintf(stderr,
                    "[SSE_MEMORY_EMU] #%llu rip=0x%016" PRIX64 " opcode2=0x%02X"
                    " access=%s width=%u ea=0x%016" PRIX64 " region=%s\n",
                    (unsigned long long)g_sse_memory_emulations,
                    (uint64_t)regs[REG_RIP], opcode2,
                    is_store ? "WRITE" : "READ", width, ea,
                    translation.region_name ? translation.region_name : "UNKNOWN");
    }
    {
        uint64_t lock_base =
            g_nt_kernel_guest_base + g_nt_gs_lock_field_rva;
        if (ea >= lock_base && ea < lock_base + 0x80) {
            static unsigned range_guest_reports;
            if (range_guest_reports < 256) {
                ++range_guest_reports;
                fprintf(stderr,
                        "[LOCK_RANGE_GUEST] #%u rip=0x%016" PRIX64
                        " ea=0x%016" PRIX64 " off=0x%02" PRIX64
                        " width=%u access=%s opcode=0x%02X%02X"
                        " sse=%d value=0x%016" PRIX64 "\n",
                        range_guest_reports, (uint64_t)regs[REG_RIP],
                        ea, ea - lock_base, width,
                        is_store ? "WRITE" : "READ", opcode, opcode2,
                        (is_sse_load || is_sse_store) ? 1 : 0, value);
            }
        }
    }
    record_nt_environment_access(ea, width, is_load || is_compare, is_store,
                                 value);
    if (is_load && ea >= g_nt_kernel_guest_base + UINT64_C(0x134000) &&
        ea < g_nt_kernel_guest_base + UINT64_C(0x134100)) {
        fprintf(stderr, "[NT_EXPORT_READ] rip=0x%016" PRIXPTR
                        " ea=0x%016" PRIX64 " rva=0x%08" PRIX64
                        " width=%u value=0x%016" PRIX64 "\n",
                (uintptr_t)regs[REG_RIP], (uint64_t)ea,
                (uint64_t)(ea - g_nt_kernel_guest_base), width, value);
    }
    if (translation.region == GUEST_REGION_KUSER && is_load) {
        fprintf(stderr, "[KUSER_EMU_RESULT] rip=0x%016" PRIX64
                        " guest_ea=0x%016" PRIX64 " width=%u"
                        " value=0x%016" PRIX64 " dst_reg=%s"
                        " dst_after=0x%016" PRIX64 "\n",
                (uint64_t)regs[REG_RIP], (uint64_t)ea, width, value,
                g_reg_names[reg & 15], fault_reg_value(regs, reg));
    }
    uintptr_t emulated_from = (uintptr_t)regs[REG_RIP];
    uintptr_t emulated_to = emulated_from + off;
    if (getenv("LWK_VIRTUAL_RETIRE_TRACE"))
        fprintf(stderr, "[VIRTUAL_RETIRE] kind=EMULATED_FAULT"
                        " from=0x%016" PRIXPTR " to=0x%016" PRIXPTR
                        " region=%s width=%u access=%s guest_tf_token=%d"
                        " tracer_step=%d\n",
                emulated_from, emulated_to,
                translation.region_name ? translation.region_name : "UNKNOWN",
                width, is_store ? "WRITE" : "READ",
                g_guest_tf_before_valid ? g_guest_tf_before_instruction : -1,
                g_debug_flags_initialized
                    ? g_debug_flags.tracer_step_enabled : 0);
    regs[REG_RIP] = (greg_t)emulated_to;
    return 1;
}

typedef struct _GUEST_REGISTER_RESTORE {
    unsigned index;
    greg_t value;
    greg_t mapped_value;
} GUEST_REGISTER_RESTORE;

static GUEST_REGISTER_RESTORE g_guest_register_restores[16];
static volatile sig_atomic_t g_guest_register_restore_count = 0;
static volatile uintptr_t g_guest_register_restore_origin_rip = 0;
static volatile sig_atomic_t g_guest_register_restore_generation = 0;

static int guest_string_instruction_updates_register(uintptr_t rip,
                                                     int host_reg) {
    if (!rip || (host_reg != REG_RSI && host_reg != REG_RDI)) return 0;
    const uint8_t* code = (const uint8_t*)rip;
    unsigned off = 0;
    for (unsigned i = 0; i < 5; ++i) {
        uint8_t b = code[off];
        if (b == 0x66 || b == 0xF2 || b == 0xF3 ||
            (b >= 0x40 && b <= 0x4F)) {
            ++off;
            continue;
        }
        break;
    }
    uint8_t opcode = code[off];
    if (host_reg == REG_RSI)
        return opcode >= 0xA4 && opcode <= 0xA7; /* MOVS/CMPS */
    return (opcode >= 0xA4 && opcode <= 0xA7) || /* MOVS/CMPS */
           opcode == 0xAA || opcode == 0xAB ||  /* STOS */
           opcode == 0xAE || opcode == 0xAF;    /* SCAS */
}

static void restore_redirected_guest_registers(greg_t* raw,
                                               uintptr_t resume_rip,
                                               const char* reason) {
    if (!raw || g_guest_register_restore_count <= 0) return;
    unsigned count = (unsigned)g_guest_register_restore_count;
    if (count > sizeof(g_guest_register_restores) /
                sizeof(g_guest_register_restores[0]))
        count = sizeof(g_guest_register_restores) /
                sizeof(g_guest_register_restores[0]);
    int diagnostic = getenv("LWK_POINTER_REDIRECT_TRACE") != NULL;
    if (diagnostic)
        fprintf(stderr, "[REG_REDIRECT_RESTORE_BEGIN] generation=%d"
                        " reason=%s origin_rip=0x%016" PRIXPTR
                        " resume_rip=0x%016" PRIXPTR " count=%u\n",
                (int)g_guest_register_restore_generation,
                reason ? reason : "UNKNOWN",
                (uintptr_t)g_guest_register_restore_origin_rip,
                resume_rip, count);
    for (unsigned i = 0; i < count; ++i) {
        unsigned index = g_guest_register_restores[i].index;
        int host_reg = g_ucontext_regs[index];
        uintptr_t host_value = (uintptr_t)raw[host_reg];
        uintptr_t guest_value =
            (uintptr_t)g_guest_register_restores[i].value;
        if (guest_string_instruction_updates_register(
                (uintptr_t)g_guest_register_restore_origin_rip, host_reg)) {
            /* One architecture iteration of a string instruction advances the
             * host backing pointer.  Preserve that delta when translating the
             * register back to its guest address; resetting to the saved
             * start would make a REP MOVS copy the first byte/count times. */
            guest_value += host_value -
                (uintptr_t)g_guest_register_restores[i].mapped_value;
        }
        raw[host_reg] = (greg_t)guest_value;
        if (diagnostic)
            fprintf(stderr, "[REG_REDIRECT_RESTORE] generation=%d"
                            " reg=%s host=0x%016" PRIXPTR
                            " guest=0x%016" PRIXPTR "\n",
                    (int)g_guest_register_restore_generation,
                    g_reg_names[index], host_value, guest_value);
    }
    g_guest_register_restore_count = 0;
    g_guest_register_restore_origin_rip = 0;
}

static int redirect_guest_pointer_fault(siginfo_t* info, ucontext_t* ctx) {
    if (!info || !ctx) return 0;
    if (lwk_address_mode_is_strict()) return 0;

    uintptr_t fault = (uintptr_t)info->si_addr;
    greg_t* regs = ctx->uc_mcontext.gregs;
    guest_access_t access = (regs[REG_ERR] & 0x2)
        ? GUEST_ACCESS_WRITE : GUEST_ACCESS_READ;
    guest_ptr_result_t fault_mapping =
        runtime_guest_to_host(fault, 0, access);
    if (!fault_mapping.host_ptr || !fault_mapping.exact ||
        fault_mapping.region == GUEST_REGION_STACK) {
        return 0;
    }

    int changed = 0;
    unsigned restore_count = 0;
    uintptr_t fault_rip = (uintptr_t)regs[REG_RIP];
    uintptr_t image_size = g_image_end - g_image_base;
    int guest_image_instruction =
        (fault_rip >= g_image_base && fault_rip < g_image_end) ||
        (g_host_image_base && fault_rip >= g_host_image_base &&
         fault_rip < g_host_image_base + image_size);
    for (unsigned i = 0; i < 16; ++i) {
        uintptr_t value = (uintptr_t)regs[g_ucontext_regs[i]];
        guest_ptr_result_t mapping =
            runtime_guest_to_host(value, 0, access);
        if (mapping.host_ptr && mapping.exact &&
            mapping.host_ptr != (void*)value &&
            mapping.region != GUEST_REGION_STACK) {
            int saved = 0;
            if (guest_image_instruction &&
                restore_count < sizeof(g_guest_register_restores) /
                                sizeof(g_guest_register_restores[0])) {
                g_guest_register_restores[restore_count].index = i;
                g_guest_register_restores[restore_count].value =
                    regs[g_ucontext_regs[i]];
                g_guest_register_restores[restore_count].mapped_value =
                    (greg_t)(uintptr_t)mapping.host_ptr;
                ++restore_count;
                saved = 1;
            }
            regs[g_ucontext_regs[i]] = (greg_t)(uintptr_t)mapping.host_ptr;
            ++changed;
            if (getenv("LWK_POINTER_REDIRECT_TRACE"))
                fprintf(stderr, "[REG_REDIRECT_BEGIN] fault_rip=0x%016" PRIXPTR
                                " reg=%s guest=0x%016" PRIXPTR
                                " host=%p saved=%d region=%s\n",
                        fault_rip, g_reg_names[i], value, mapping.host_ptr,
                        saved,
                        mapping.region_name ? mapping.region_name : "UNKNOWN");
        }
    }
    if (restore_count) {
        ++g_guest_register_restore_generation;
        g_guest_register_restore_origin_rip = fault_rip;
        g_guest_register_restore_count = (sig_atomic_t)restore_count;
        regs[REG_EFL] |= (greg_t)0x100;
        tracer_claim_tf();
    }
    return changed != 0;
}

static int exercise_guest_pool_memory(void) {
    void* allocation = ExAllocatePoolWithTag(0, 64, 0x46494445UL);
    if (!allocation) return -1;

    volatile uintptr_t guest_address = (uintptr_t)allocation;
    *(volatile uint8_t*)guest_address = 0x5A;
    uint8_t value = *(volatile uint8_t*)guest_address;
    volatile uint64_t* guest_words = (volatile uint64_t*)guest_address;
    guest_words[1] = UINT64_C(0x1122334455667788);
    uint64_t word = guest_words[1];
    volatile size_t index = 2;
    guest_words[index] = UINT64_C(0x8877665544332211);
    uint64_t indexed = guest_words[index];
    ExFreePoolWithTag((void*)(uintptr_t)guest_address, 0x46494445UL);
    return value == 0x5A && word == UINT64_C(0x1122334455667788) &&
           indexed == UINT64_C(0x8877665544332211) &&
           guest_address == (uintptr_t)allocation ? 0 : -1;
}

/* Sorted-by-address index over the pointer events so a register value only has
 * to look at the ranges that can actually contain it, instead of testing all
 * events (114) against all 16 registers on every step.  The index is rebuilt
 * when the event count shrinks and extended by insertion when it grows; the
 * event order itself is untouched, so the record_escape() call order (event
 * index order, registers inside) is exactly the same as the linear scan. */
#define ESCAPE_ORDER_MAX 512
static uint32_t g_escape_order[ESCAPE_ORDER_MAX];
static size_t g_escape_order_count = 0;
static uint64_t g_escape_max_size = 0;
static uint8_t g_escape_candidate[ESCAPE_ORDER_MAX];

static void escape_order_sync(const LwkGuestPointerEvent* events, size_t count) {
    if (count > ESCAPE_ORDER_MAX) {
        g_escape_order_count = 0;
        return;
    }
    if (count < g_escape_order_count) {
        g_escape_order_count = 0;
        g_escape_max_size = 0;
    }
    if (g_escape_order_count == 0) {
        if (!count) return;
        for (size_t i = 0; i < count; ++i) g_escape_order[i] = (uint32_t)i;
        for (size_t i = 1; i < count; ++i) {
            uint32_t key = g_escape_order[i];
            size_t j = i;
            while (j > 0 && events[g_escape_order[j - 1]].guest_address >
                            events[key].guest_address) {
                g_escape_order[j] = g_escape_order[j - 1];
                --j;
            }
            g_escape_order[j] = key;
        }
        g_escape_order_count = count;
        for (size_t i = 0; i < count; ++i)
            if (events[i].size > g_escape_max_size) g_escape_max_size = events[i].size;
        return;
    }
    for (size_t i = g_escape_order_count; i < count; ++i) {
        uint32_t key = (uint32_t)i;
        size_t j = i;
        while (j > 0 && events[g_escape_order[j - 1]].guest_address >
                        events[key].guest_address) {
            g_escape_order[j] = g_escape_order[j - 1];
            --j;
        }
        g_escape_order[j] = key;
        if (events[i].size > g_escape_max_size) g_escape_max_size = events[i].size;
    }
    g_escape_order_count = count;
}

static void record_guest_register_escapes(const greg_t* regs) {
    const LwkGuestPointerEvent* events = NULL;
    size_t count = lwk_address_space_pointer_events(&events);
    if (!count) return;
    const LwkGuestPointerLifecycle* lifecycles = NULL;
    if (lwk_address_space_pointer_lifecycles(&lifecycles) != count)
        lifecycles = NULL;
    /* Read the 16 registers once instead of once per (event, register) pair. */
    uint64_t values[16];
    for (unsigned r = 0; r < 16; ++r)
        values[r] = (uint64_t)regs[g_ucontext_regs[r]];
    uint64_t rip = (uint64_t)regs[REG_RIP];
    /* A/B switch for the sorted-index path (default on). */
    static int escape_index_enabled = -1;
    if (escape_index_enabled < 0) {
        const char* flag = getenv("LWK_ESCAPE_INDEX");
        escape_index_enabled = !(flag && *flag == '0');
    }
    escape_order_sync(events, count);
    if (escape_index_enabled && g_escape_order_count == count &&
        count <= ESCAPE_ORDER_MAX) {
        memset(g_escape_candidate, 0, count);
        for (unsigned r = 0; r < 16; ++r) {
            uint64_t value = values[r];
            /* first order slot whose start is greater than the value */
            size_t lo = 0, hi = g_escape_order_count;
            while (lo < hi) {
                size_t mid = lo + (hi - lo) / 2;
                if (events[g_escape_order[mid]].guest_address <= value)
                    lo = mid + 1;
                else
                    hi = mid;
            }
            for (size_t p = lo; p-- > 0;) {
                const LwkGuestPointerEvent* event = &events[g_escape_order[p]];
                if (value - event->guest_address >= g_escape_max_size) break;
                if (value - event->guest_address < event->size)
                    g_escape_candidate[g_escape_order[p]] = 1;
            }
        }
        for (size_t i = 0; i < count; ++i) {
            if (!g_escape_candidate[i]) continue;
            if (!events[i].active) continue;
            if (lifecycles && lifecycles[i].state != LWK_POINTER_PRODUCED) continue;
            for (unsigned r = 0; r < 16; ++r) {
                uint64_t value = values[r];
                if (value < events[i].guest_address ||
                    value - events[i].guest_address >= events[i].size)
                    continue;
                (void)lwk_address_space_record_escape(value, rip, g_reg_names[r]);
            }
        }
        return;
    }
    for (size_t i = 0; i < count; ++i) {
        if (!events[i].active) continue;
        /* record_escape() only acts on a PRODUCED lifecycle, so an event that
         * already escaped or was consumed cannot change here. */
        if (lifecycles && lifecycles[i].state != LWK_POINTER_PRODUCED) continue;
        for (unsigned r = 0; r < 16; ++r) {
            uint64_t value = values[r];
            if (value < events[i].guest_address ||
                value - events[i].guest_address >= events[i].size)
                continue;
            (void)lwk_address_space_record_escape(value, rip, g_reg_names[r]);
        }
    }
}

/* ------------------------------------------------------------------------- */
/* Signal handlers                                                           */
/* ------------------------------------------------------------------------- */

typedef struct _CRASH_RESULT {
    int signal_number;
    uintptr_t fault_address;
    uintptr_t error_code;
    GPR_SNAPSHOT regs;
} CRASH_RESULT;

static sigjmp_buf g_crash_jump;
static CRASH_RESULT g_crash = {0};
static LWK_HOST_SIGNAL_STACK g_host_signal_stack;
static volatile sig_atomic_t g_segv_handler_active = 0;
static volatile sig_atomic_t g_spin_trace_left = 0;
static volatile sig_atomic_t g_spin_trace_done = 0;
static uintptr_t g_spin_trace_origin = 0;
/* Guest faults classified by kind: a #PF (SEGV_MAPERR) on a canonical
 * kernel-half address is an access the model must answer (no PTE can exist
 * above TASK_SIZE_MAX in a user process); si_code == SI_KERNEL marks a
 * non-canonical #GP, i.e. a genuine guest bug.  See
 * docs/guest_va_host_va_design.md. */
static uint64_t g_kernel_va_faults = 0;
static uint64_t g_noncanonical_faults = 0;

typedef struct _STACK_WRITE_EVENT {
    uintptr_t rip;
    uintptr_t ea;
    uintptr_t rsp;
    uint64_t old_value;
    uint64_t new_value;
    uint64_t target_old_value;
    uint64_t sequence;
    uint8_t width;
    uint8_t access_kind;
    GPR_SNAPSHOT pre;
} STACK_WRITE_EVENT;

static int g_stack_write_trace_enabled = 0;
static volatile sig_atomic_t g_stack_write_pending = 0;
static STACK_WRITE_EVENT g_stack_write_pending_event;
static STACK_WRITE_EVENT g_stack_write_events[8192];
static unsigned g_stack_write_event_count = 0;
static uint64_t g_stack_write_sequence = 0;

static int stack_write_address(uintptr_t ea);
static void stack_write_trace_print(const STACK_WRITE_EVENT* event);

typedef struct _TRAP_AUDIT {
    int enabled;
    int expected_stack_write;
    uintptr_t stack_start;
    size_t stack_size;
    uint64_t stack_hash;
    uint8_t stack_bytes[0x1800];
    GPR_SNAPSHOT before;
    greg_t* raw;
} TRAP_AUDIT;

static uint64_t trap_audit_stack_hash(uintptr_t start, size_t size) {
    const uint8_t* bytes = (const uint8_t*)start;
    uint64_t hash = UINT64_C(1469598103934665603);
    for (size_t i = 0; i < size; ++i)
        hash = (hash ^ bytes[i]) * UINT64_C(1099511628211);
    return hash;
}

static void trap_audit_cleanup(TRAP_AUDIT* audit) {
    if (!audit || !audit->enabled || !audit->raw) return;

    GPR_SNAPSHOT after;
    snapshot_regs(audit->raw, &after);
    uint64_t after_hash = trap_audit_stack_hash(audit->stack_start,
                                                audit->stack_size);
    unsigned changed_regs = 0;
    for (unsigned i = 0; i < 16; ++i)
        changed_regs += audit->before.gpr[i] != after.gpr[i];
    int rip_changed = audit->before.rip != after.rip;
    int rsp_changed = audit->before.gpr[4] != after.gpr[4];
    int flags_changed = (audit->before.rflags & ~UINT64_C(0x100)) !=
                        (after.rflags & ~UINT64_C(0x100));
    int stack_changed = audit->stack_hash != after_hash;
    if (!changed_regs && !rip_changed && !flags_changed && !stack_changed)
        return;

    uintptr_t first_changed = 0;
    unsigned changed_bytes = 0;
    if (stack_changed) {
        const uint8_t* after_bytes = (const uint8_t*)audit->stack_start;
        for (size_t i = 0; i < audit->stack_size; ++i) {
            if (audit->stack_bytes[i] != after_bytes[i]) {
                if (!first_changed) first_changed = audit->stack_start + i;
                ++changed_bytes;
            }
        }
    }
    fprintf(stderr,
            "[TRACER_STATE_MUTATION] rip=0x%016" PRIXPTR
            " rsp=0x%016" PRIXPTR " changed_regs=%u rsp_changed=%d rip_changed=%d"
            " flags_changed=%d stack_changed=%d changed_bytes=%u"
            " first_changed_va=0x%016" PRIXPTR " expected_write=%s\n",
            audit->before.rip, audit->before.gpr[4], changed_regs, rsp_changed,
            rip_changed,
            flags_changed, stack_changed, changed_bytes, first_changed,
            audit->expected_stack_write ? "yes:PUSHFQ_VIRTUALIZE" : "no");
}

static int guest_db_return_enabled(void) {
    const char* value = getenv("LWK_GUEST_DB_RETURN");
    return !value || strcmp(value, "0") != 0;
}

static int db_causal_diagnostics_enabled(void) {
    static int enabled = -1;
    if (enabled < 0) {
        const char* value = getenv("LWK_DB_CAUSAL_DIAGNOSTICS");
        enabled = value && strcmp(value, "0") != 0;
    }
    return enabled;
}

static int db_loop_rip(uintptr_t rip) {
    return rip == g_image_base + UINT64_C(0x2D00088) ||
           rip == g_image_base + UINT64_C(0x2D0008E) ||
           rip == g_image_base + UINT64_C(0x2D2A0A9) ||
           rip == g_image_base + UINT64_C(0x2D2A0B1);
}

static void db_loop_log(const GPR_SNAPSHOT* current) {
    if (!db_causal_diagnostics_enabled() || !current ||
        !db_loop_rip(current->rip))
        return;
    fprintf(stderr,
            "[DB_LOOP] rip=0x%016" PRIXPTR " bytes=",
            current->rip);
    for (unsigned i = 0; i < 15; ++i)
        fprintf(stderr, "%02X", ((const uint8_t*)current->rip)[i]);
    fprintf(stderr,
            " rsp=0x%016" PRIX64 " stack0=0x%016" PRIX64
            " logical_tf=%d physical_tf=%d\n",
            (uint64_t)current->gpr[4],
            load_memory_value((uintptr_t)current->gpr[4], 8),
            (lwk_debug_flags_guest_visible(&g_debug_flags) & LWK_X86_EFLAGS_TF) != 0,
            ((uint64_t)current->rflags & LWK_X86_EFLAGS_TF) != 0);
}

typedef enum {
    GUEST_DB_NOT_APPLICABLE = 0,
    GUEST_DB_HANDLED = 1,
    GUEST_DB_UNHANDLED = 2,
} GUEST_DB_RESULT;

static void register_guest_stack_window(uint64_t guest_rsp,
                                        uint64_t host_rsp) {
    uint64_t guest_page = guest_rsp & ~(uint64_t)(LWK_PAGE_SIZE - 1);
    uintptr_t host_page = (uintptr_t)host_rsp & ~(uintptr_t)(LWK_PAGE_SIZE - 1);
    uint64_t guest_end = g_guest_stack.guest_end;
    for (unsigned i = 0;
         i < 32 && guest_page <= guest_end - LWK_PAGE_SIZE;
         ++i) {
        LWK_PAGE_INFO info = {
            guest_page + (uint64_t)i * LWK_PAGE_SIZE,
            guest_page + (uint64_t)i * LWK_PAGE_SIZE,
            LWK_PAGE_PRESENT | LWK_PAGE_WRITE,
            LWK_PAGE_MODELED,
            (void*)(host_page + (uintptr_t)i * LWK_PAGE_SIZE)
        };
        (void)lwk_page_provider_register(&info);
    }
}

static GUEST_DB_RESULT deliver_guest_db_and_return(ucontext_t* ctx,
                                                   const GPR_SNAPSHOT* current,
                                                   int tracer_owned) {
    if (!ctx || !current || !guest_db_return_enabled())
        return GUEST_DB_NOT_APPLICABLE;

    greg_t* raw = ctx->uc_mcontext.gregs;
    uint64_t resume_rip = (uint64_t)raw[REG_RIP];
    LWK_GUEST_EXCEPTION exception = {
        LWK_EXCEPTION_DB, resume_rip, 0, 0, 0, 1
    };

    fprintf(stderr, "[GUEST_DB_ENTER] trap_rip=0x%016" PRIX64
                    " guest_owned=1 tracer_owned=%d dr6_bs=1\n",
            resume_rip, tracer_owned);

    /* Windows/ReactOS #DB entry semantics (KiTrap01Handler): the exception
     * context starts with TF cleared.  Consume the completed guest-TF token
     * here so a guest single-step cannot re-fire forever once the tracer
     * re-arms, and so the guest TF no longer disables the tracer.
     * LWK_GUEST_DB_CONSUME_TF=0 keeps the guest TF for A/B comparison. */
    const char* consume_tf = getenv("LWK_GUEST_DB_CONSUME_TF");
    if (!consume_tf || strcmp(consume_tf, "0") != 0)
        lwk_debug_flags_guest_restore(
            &g_debug_flags,
            lwk_debug_flags_guest_visible(&g_debug_flags) & ~LWK_X86_EFLAGS_TF);

    /* Do NOT mutate the guest context (RIP) until a handler is found.
     * UNHANDLED must not be turned into a fabricated successful resume. */
    LWK_AMD64_CONTEXT logical;
    LWK_AMD64_CONTEXT unwound;
    uint64_t establisher = 0;
    LWK_EXCEPTION_DISPATCH_RESULT dispatch_result = LWK_EXCEPTION_DISPATCH_SEARCH;
    int handled = 0;
    if (lwk_amd64_context_from_ucontext(ctx, &logical) == 0) {
        logical.rip = resume_rip;
        logical.rflags = lwk_debug_flags_guest_visible(&g_debug_flags);
        logical.dr6 = UINT64_C(1); /* BS: guest debug exception cause. */
        const LwkGuestRegion* stack_region =
            lwk_address_space_lookup_guest(logical.rsp);
        uint64_t host_rsp = logical.rsp;
        if (stack_region && stack_region->host_base) {
            host_rsp = (uint64_t)(uintptr_t)stack_region->host_base +
                       (logical.rsp - stack_region->guest_base);
        }
        register_guest_stack_window(logical.rsp, host_rsp);
        dispatch_result = lwk_exception_dispatch(&exception, &logical, &unwound,
                                                  &establisher);
        fprintf(stderr, "[GUEST_EXCEPTION_DISPATCH] rip=0x%016" PRIX64
                        " result=%d establisher=0x%016" PRIX64 "\n",
                resume_rip, dispatch_result, establisher);
        if (dispatch_result == LWK_EXCEPTION_DISPATCH_CONTINUE_EXECUTION) {
            /* The guest unwinder accepted the #DB and produced a new guest
             * context.  That context is authoritative architectural state and
             * may set TF again (the handler re-arming the guest's own
             * single-step); record it as guest TF, independently of the
             * tracer. */
            (void)lwk_amd64_context_to_ucontext(&unwound, ctx);
            lwk_debug_flags_guest_restore(&g_debug_flags, unwound.rflags);
            raw[REG_EFL] &= ~((greg_t)LWK_X86_EFLAGS_TF);
            handled = 1;
        }
    }
    /* LWK_GUEST_DB_RETURN remains the explicit compatibility fallback for an
     * unhandled/unsupported guest #DB. */
    if (!handled && lwk_guest_exception_dispatch(&exception) > 0) {
        raw[REG_EFL] &= ~((greg_t)LWK_X86_EFLAGS_TF);
        lwk_debug_flags_guest_restore(
            &g_debug_flags,
            lwk_debug_flags_guest_visible(&g_debug_flags) &
            ~LWK_X86_EFLAGS_TF);
        handled = 1;
    }
    if (!handled) {
        /* No guest handler nor compatibility handler accepted the #DB.  Do not
         * fabricate a resume: leave the pre-dispatch guest context intact and
         * report UNHANDLED so the caller can take the real unhandled path. */
        fprintf(stderr,
                "[UNHANDLED_GUEST_DB] rip=0x%016" PRIX64
                " dispatch_result=%d\n", resume_rip, dispatch_result);
        db_oracle_log("UNHANDLED", SIGTRAP, NULL, raw, 1,
                      (raw[REG_EFL] & LWK_X86_EFLAGS_TF) != 0, 1);
        return GUEST_DB_UNHANDLED;
    }
    g_guest_db_pending = 0;
    ++g_guest_db_delivered_count;
    lwk_debug_flags_set_tracer(&g_debug_flags, 1);
    /* Guest #DB does not stop the tracer: re-arm the physical single-step so
     * the continuation is observed instead of running natively. */
    tracer_resume_flags(raw);

    fprintf(stderr, "[GUEST_DB_RETURN] rip=0x%016" PRIX64
                    " guest_tf=%d tracer_tf=1 physical_tf=%d\n", resume_rip,
            (lwk_debug_flags_guest_visible(&g_debug_flags) &
             LWK_X86_EFLAGS_TF) != 0,
            (raw[REG_EFL] & LWK_X86_EFLAGS_TF) != 0);
    return GUEST_DB_HANDLED;
}

/* Re-run the instruction at the current resume RIP through the PUSHFQ
 * virtualization so the tracer's TF is never materialized into guest-visible
 * state.  Used both for the normal single-step resume and, critically, for the
 * context established by a delivered guest #DB: after the guest handler
 * resumes at a PUSHFQ, the CPU would otherwise execute it with the tracer's
 * physical TF and leak it into the guest stack.
 * Returns 1 if the resume instruction was virtualized (caller must return). */
static int virtualize_resume_sensitive_instruction(ucontext_t* ctx) {
    if (!ctx) return 0;
    greg_t* raw = ctx->uc_mcontext.gregs;
    GPR_SNAPSHOT current;
    snapshot_regs(raw, &current);
    /* PUSHFQ's image is sourced from guest-visible flags, so the model must
     * have consumed the flags of the instruction that just retired.  The trap
     * path observes them before calling here; the fault-emulation resume path
     * does not, and an emulated CMP/MOV writes arithmetic flags that would
     * otherwise arrive one instruction late.  Observing twice is idempotent. */
    if (g_debug_flags_initialized) observe_guest_debug_flags(raw, &current);
    if (!virtualize_flags_instruction(raw, &current)) return 0;

    GPR_SNAPSHOT next;
    snapshot_regs(raw, &next);
    rktrace_emit_pre(&next);
    g_prev_rip = next.rip;
    g_prev_regs = next;
    ++g_p33_step;
    trace_count_progress_maybe(next.rip);
    if (g_trace_max_steps != 0 && g_p33_step >= g_trace_max_steps) {
        g_trace_done = 1;
        g_trace_active = 0;
        lwk_debug_flags_set_tracer(&g_debug_flags, 0);
        raw[REG_EFL] &= ~((greg_t)0x100);
        g_debug_flags_initialized = 0;
        return 1;
    }
    if (!g_trace_raw) prepare_current_instruction(next.rip, &next);
    tracer_resume_flags(raw);
    return 1;
}

/* Defensive event budget: every trap or emulated fault counts, independent of
 * whether the instruction completed a traced step.  A #DB/escape or emulation
 * loop that never retires a step can then no longer run forever and flood the
 * log; once the budget is reached the trace is torn down and TF is dropped. */
static int trace_events_budget_reached(void) {
    if (g_trace_events_stopped) return 1;
    /* Setup probes fault through the same handler before DriverEntry reaches
     * the trace-start breakpoint. They must not consume the target's budget. */
    if (!g_trace_active) return 0;
    if (g_trace_max_steps == 0) return 0;
    if (g_trace_event_count < g_trace_max_steps) {
        ++g_trace_event_count;
        return 0;
    }
    g_trace_events_stopped = 1;
    g_trace_done = 1;
    g_trace_active = 0;
    if (g_debug_flags_initialized) {
        lwk_debug_flags_set_tracer(&g_debug_flags, 0);
        g_debug_flags_initialized = 0;
    }
    fprintf(stderr,
            "[TRACE_EVENT_LIMIT] events=%" PRIu64 " step=%" PRIu64 " rip=0x%016" PRIX64 "\n",
            g_trace_event_count, g_p33_step, g_debug_flags_audit_rip);
    return 1;
}

/* ------------------------------------------------------------------------- */
/* Deep Frame Search (docs/deep_frame_search.md)                             */
/*                                                                           */
/* Gated by LWK_DEEPSEARCH=1.  Discovers the frame tree in STEP (TF on) and  */
/* elides opaque subtrees/loops in RUN (TF off, HWBP wake).  All telemetry   */
/* is [DEEP_*] on stderr; no RKTRACE is required.                            */
/* ------------------------------------------------------------------------- */

#define DF_MAX_STATIC 8192
#define DF_MAX_DEPTH 512
#define DF_MAX_LOOPS 16
#define DF_MAX_PROBES 8
#define DF_EVENT_RING 8192
#define DF_SIGNAL (SIGRTMIN + 9)

enum {
    DF_MODE_STEP = 0,
    DF_MODE_RUN_RETURN,
    DF_MODE_RUN_LOOP
};

enum {
    DF_XFER_IGNORE = 0,
    DF_XFER_CALL,
    DF_XFER_BACKEDGE,
    DF_XFER_OTHER
};

enum {
    DF_ROLE_NONE = 0,
    DF_ROLE_RETURN,
    DF_ROLE_LOOP_HEAD,
    DF_ROLE_LOOP_EXIT
};

enum {
    DF_STATUS_OPEN = 0,
    DF_STATUS_RETURNED,
    DF_STATUS_ELIDED,
    DF_STATUS_GUARDRAIL,
    DF_STATUS_UNKNOWN
};

enum {
    DF_CONF_UNKNOWN = 0,
    DF_CONF_STEP_DISCOVERED,
    DF_CONF_RUN_ENTRY_CONFIRMED,
    DF_CONF_RUN_RETURN_CONFIRMED,
    DF_CONF_NATIVE_CONFIRMED,
    DF_CONF_STEP_ONLY
};

typedef struct {
    uintptr_t head;
    uintptr_t exit;
    uint64_t stepped_hits;
    uint64_t hw_hits;
    int have;
} DF_LOOP_RECORD;

typedef struct {
    uint32_t sid;
    uint32_t parent_sid;
    uint32_t depth;
    uintptr_t callsite;
    uintptr_t entry;
    uintptr_t return_rip;
    uint64_t visits;
    uint64_t returns;
    uint64_t stepped;
    uint64_t rsp_mismatches;
    uint32_t status;
    uint32_t confidence;
    uint32_t loop_count;
    DF_LOOP_RECORD loops[DF_MAX_LOOPS];
} DF_STATIC_FRAME;

typedef struct {
    uintptr_t latch;
    uintptr_t head;
    uint32_t seen;
    int classified;
} DF_LOOP_RT;

typedef struct {
    uint32_t sid;
    uintptr_t entry;
    uintptr_t callsite;
    uintptr_t return_rip;
    uint64_t expected_return_rsp;
    uint32_t tid;
    uint64_t generation;
    int mode;
    uint32_t loop_count;
    DF_LOOP_RT loops[DF_MAX_LOOPS];
} DF_OPEN_FRAME;

typedef struct {
    int fd;
    int role;
    uint32_t sid;
    int loop_slot;
    uintptr_t target;
    uint64_t generation;
} DF_PROBE;

typedef struct {
    int fd;
    int role;
    int unexpected;
    int loop_slot;
    uint32_t sid;
    uintptr_t rip;
    uintptr_t rsp;
    int tid;
    uint64_t counter;
} DF_ASYNC_EVENT;

typedef struct {
    int kind;
    uintptr_t fallthrough;
    int conditional;
} DF_XFER;

static NTSTATUS g_driver_status; /* tentative; defined with initializer later */

static int g_df_enabled = 0;
static int g_df_step_depth = 2;
static uint64_t g_df_max_steps = 5000000;
static uint64_t g_df_loop_cap = 64;
static uint64_t g_df_loop_max_run_ms = 5000;
static uint32_t g_df_max_nodes = DF_MAX_STATIC;
static uintptr_t g_df_root_entry = 0;
static uintptr_t g_df_root_return = 0;

static DF_STATIC_FRAME g_df_static[DF_MAX_STATIC];
static uint32_t g_df_static_count = 0;
static DF_OPEN_FRAME g_df_stack[DF_MAX_DEPTH];
static uint32_t g_df_sp = 0;
static DF_PROBE g_df_probes[DF_MAX_PROBES];
static int g_df_loop_head_fd[DF_MAX_STATIC];
static uint64_t g_df_generation = 1;
static uint64_t g_df_steps_stepped = 0;
static volatile sig_atomic_t g_df_pending_mode = DF_MODE_STEP;
static volatile sig_atomic_t g_df_reenter = 0;
static volatile sig_atomic_t g_df_done = 0;
static volatile sig_atomic_t g_df_events_lost = 0;
static volatile sig_atomic_t g_df_unexpected = 0;
static volatile sig_atomic_t g_df_in_host = 0;
static uint64_t g_df_host_transitions = 0;
static uint64_t g_df_host_retires = 0;
static uint64_t g_df_wall_start_ms = 0;
static uint32_t g_df_max_depth_seen = 0;
static uint64_t g_df_loops_counted = 0;
static uint64_t g_df_loop_iterations_total = 0;
static uint64_t g_df_nodes_created = 0;
static uint32_t g_df_reg_snapshot_count = 0;

static int g_df_expand_valid = 0;
static uint32_t g_df_expand_depth = 0;
static int g_df_expand_have_callsite = 0;
static uintptr_t g_df_expand_callsite = 0;
static uintptr_t g_df_expand_entry = 0;
static int g_df_expand_have_return = 0;
static uintptr_t g_df_expand_return = 0;
static uint32_t g_df_expand_occurrence = 0;

static volatile DF_ASYNC_EVENT g_df_events[DF_EVENT_RING];
static volatile sig_atomic_t g_df_ev_head = 0;
static volatile sig_atomic_t g_df_ev_tail = 0;

static const char* df_confidence_name(uint32_t confidence) {
    switch (confidence) {
        case DF_CONF_STEP_DISCOVERED: return "STEP_DISCOVERED";
        case DF_CONF_RUN_ENTRY_CONFIRMED: return "RUN_ENTRY_CONFIRMED";
        case DF_CONF_RUN_RETURN_CONFIRMED: return "RUN_RETURN_CONFIRMED";
        case DF_CONF_NATIVE_CONFIRMED: return "NATIVE_CONFIRMED";
        case DF_CONF_STEP_ONLY: return "STEP_ONLY";
        default: return "UNKNOWN";
    }
}

static const char* df_status_name(uint32_t status) {
    switch (status) {
        case DF_STATUS_RETURNED: return "RETURNED";
        case DF_STATUS_ELIDED: return "ELIDED";
        case DF_STATUS_GUARDRAIL: return "GUARDRAIL";
        case DF_STATUS_UNKNOWN: return "UNKNOWN";
        default: return "OPEN";
    }
}

static uint64_t df_now_ms(void) {
    struct timespec ts;
    LWK_TSC_SCOPE host_scope = {0};
    if (lwk_tsc_scope_enter(LWK_TSC_DOMAIN_HOST, &host_scope) < 0)
        return 0;
    int clock_result = clock_gettime(CLOCK_MONOTONIC, &ts);
    if (lwk_tsc_scope_leave(&host_scope) != 0 || clock_result != 0)
        return 0;
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000);
}

static uint64_t df_perf_read_count(int fd) {
    uint64_t value = 0;
    if (fd < 0) return 0;
    if (read(fd, &value, sizeof(value)) != (ssize_t)sizeof(value)) return 0;
    return value;
}

static void df_push_event(const DF_ASYNC_EVENT* event) {
    sig_atomic_t head = g_df_ev_head;
    sig_atomic_t next = (sig_atomic_t)((head + 1) % DF_EVENT_RING);
    if (next == g_df_ev_tail) {
        ++g_df_events_lost;
        return;
    }
    g_df_events[head] = *event;
    g_df_ev_head = next;
}

static int df_open_exec_hwbp(uintptr_t address, int counting_only,
                             int signal_number) {
    struct perf_event_attr attr;
    if (!address) return -1;
    memset(&attr, 0, sizeof(attr));
    attr.type = PERF_TYPE_BREAKPOINT;
    attr.size = sizeof(attr);
    attr.bp_type = HW_BREAKPOINT_X;
    attr.bp_addr = address;
    attr.bp_len = sizeof(long);
    attr.disabled = 1;
    attr.exclude_kernel = 1;
    attr.exclude_hv = 1;
    if (counting_only) {
        attr.sample_period = 0; /* silent hardware counter, no signal */
    } else {
        attr.sample_period = 1;
        attr.wakeup_events = 1;
        attr.sample_type = PERF_SAMPLE_IP;
    }
    int fd = (int)syscall(SYS_perf_event_open, &attr, gettid(), -1, -1,
                          PERF_FLAG_FD_CLOEXEC);
    if (fd < 0) return -1;
    if (!counting_only) {
        struct f_owner_ex owner = { .type = F_OWNER_TID, .pid = gettid() };
        int flags = fcntl(fd, F_GETFL);
        if (flags < 0 || fcntl(fd, F_SETOWN_EX, &owner) != 0 ||
            fcntl(fd, F_SETSIG, signal_number) != 0 ||
            fcntl(fd, F_SETFL, flags | O_ASYNC | O_NONBLOCK) != 0) {
            close(fd);
            return -1;
        }
    }
    if (ioctl(fd, PERF_EVENT_IOC_RESET, 0) != 0 ||
        ioctl(fd, PERF_EVENT_IOC_ENABLE, 0) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int df_probe_alloc(int role, uintptr_t target, uint32_t sid,
                          int loop_slot, uint64_t generation,
                          int counting_only) {
    int slot = -1;
    for (unsigned i = 0; i < DF_MAX_PROBES; ++i)
        if (g_df_probes[i].fd < 0) { slot = (int)i; break; }
    if (slot < 0) return -1;
    int fd = df_open_exec_hwbp(target, counting_only, DF_SIGNAL);
    if (fd < 0) {
        fprintf(stderr, "[DEEP_GUARD] sid=%u reason=probe_open_failed"
                        " target=0x%016" PRIXPTR " role=%d errno=%d\n",
                sid, target, role, errno);
        return -1;
    }
    g_df_probes[slot].fd = fd;
    g_df_probes[slot].role = role;
    g_df_probes[slot].sid = sid;
    g_df_probes[slot].loop_slot = loop_slot;
    g_df_probes[slot].target = target;
    g_df_probes[slot].generation = generation;
    return fd;
}

static void df_release_probe_fd(int fd) {
    for (unsigned i = 0; i < DF_MAX_PROBES; ++i) {
        if (g_df_probes[i].fd == fd) {
            g_df_probes[i].fd = -1;
            break;
        }
    }
    if (fd >= 0) close(fd);
}

static void df_release_sid_probes(uint32_t sid) {
    for (unsigned i = 0; i < DF_MAX_PROBES; ++i) {
        if (g_df_probes[i].fd >= 0 && g_df_probes[i].sid == sid) {
            (void)ioctl(g_df_probes[i].fd, PERF_EVENT_IOC_DISABLE, 0);
            close(g_df_probes[i].fd);
            g_df_probes[i].fd = -1;
        }
    }
    if (sid < DF_MAX_STATIC && g_df_loop_head_fd[sid] >= 0) {
        (void)ioctl(g_df_loop_head_fd[sid], PERF_EVENT_IOC_DISABLE, 0);
        close(g_df_loop_head_fd[sid]);
        g_df_loop_head_fd[sid] = -1;
    }
}

static void df_disable_all_probes(void) {
    for (unsigned i = 0; i < DF_MAX_PROBES; ++i) {
        if (g_df_probes[i].fd >= 0) {
            (void)ioctl(g_df_probes[i].fd, PERF_EVENT_IOC_DISABLE, 0);
            close(g_df_probes[i].fd);
            g_df_probes[i].fd = -1;
        }
    }
    for (uint32_t sid = 0; sid < DF_MAX_STATIC; ++sid) {
        if (g_df_loop_head_fd[sid] >= 0) {
            (void)ioctl(g_df_loop_head_fd[sid], PERF_EVENT_IOC_DISABLE, 0);
            close(g_df_loop_head_fd[sid]);
            g_df_loop_head_fd[sid] = -1;
        }
    }
}

static void deep_search_async_handler(int signal_number, siginfo_t* info,
                                      void* context_ptr) {
    (void)signal_number;
    ucontext_t* uc = (ucontext_t*)context_ptr;
    if (g_df_done) {
        /*
         * A perf breakpoint may already be queued when the step budget ends.
         * Do not turn tracing back on for that stale event: it would let the
         * probe machinery single-step guest code after Deep Search is done.
         */
        df_disable_all_probes();
        g_df_reenter = 0;
        g_trace_active = 0;
        lwk_debug_flags_set_tracer(&g_debug_flags, 0);
        if (uc)
            uc->uc_mcontext.gregs[REG_EFL] &=
                ~((greg_t)(X86_EFLAGS_RF | LWK_X86_EFLAGS_TF));
        return;
    }
    DF_ASYNC_EVENT event;
    memset(&event, 0, sizeof(event));
    event.rip = uc ? (uintptr_t)uc->uc_mcontext.gregs[REG_RIP] : 0;
    event.rsp = uc ? (uintptr_t)uc->uc_mcontext.gregs[REG_RSP] : 0;
    event.tid = (int)syscall(SYS_gettid);
    event.fd = info ? info->si_fd : -1;
    event.role = -1;
    event.sid = 0;
    event.loop_slot = -1;
    for (unsigned i = 0; i < DF_MAX_PROBES; ++i) {
        if (g_df_probes[i].fd >= 0 && g_df_probes[i].fd == event.fd) {
            event.role = g_df_probes[i].role;
            event.sid = g_df_probes[i].sid;
            event.loop_slot = g_df_probes[i].loop_slot;
            break;
        }
    }
    if (event.role < 0) {
        event.unexpected = 1;
        df_push_event(&event);
        ++g_df_unexpected;
        return;
    }
    if (event.role == DF_ROLE_LOOP_EXIT && event.sid < DF_MAX_STATIC) {
        int head_fd = g_df_loop_head_fd[event.sid];
        if (head_fd >= 0) {
            (void)ioctl(head_fd, PERF_EVENT_IOC_DISABLE, 0);
            event.counter = df_perf_read_count(head_fd);
        }
    }
    df_push_event(&event);
    df_release_probe_fd(event.fd);
    g_df_reenter = 1;
    g_trace_active = 1;
    lwk_debug_flags_set_tracer(&g_debug_flags, 1);
    if (uc)
        uc->uc_mcontext.gregs[REG_EFL] |=
            (greg_t)(X86_EFLAGS_RF | LWK_X86_EFLAGS_TF);
}

static int df_static_find(uint32_t parent_sid, uint32_t depth,
                          uintptr_t callsite, uintptr_t entry,
                          uintptr_t return_rip) {
    for (uint32_t i = 0; i < g_df_static_count; ++i) {
        DF_STATIC_FRAME* frame = &g_df_static[i];
        if (frame->parent_sid == parent_sid && frame->depth == depth &&
            frame->callsite == callsite && frame->entry == entry &&
            frame->return_rip == return_rip)
            return (int)i;
    }
    return -1;
}

static int df_static_ensure(uint32_t parent_sid, uint32_t depth,
                            uintptr_t callsite, uintptr_t entry,
                            uintptr_t return_rip, int* created) {
    *created = 0;
    int index = df_static_find(parent_sid, depth, callsite, entry, return_rip);
    if (index >= 0) return index;
    if (g_df_static_count >= g_df_max_nodes ||
        g_df_static_count >= DF_MAX_STATIC) {
        fprintf(stderr, "[DEEP_GUARD] sid=nodes reason=max_nodes"
                        " value=%u\n", g_df_static_count);
        return -1;
    }
    index = (int)g_df_static_count++;
    DF_STATIC_FRAME* frame = &g_df_static[index];
    memset(frame, 0, sizeof(*frame));
    frame->sid = (uint32_t)(index + 1);
    frame->parent_sid = parent_sid;
    frame->depth = depth;
    frame->callsite = callsite;
    frame->entry = entry;
    frame->return_rip = return_rip;
    frame->status = DF_STATUS_OPEN;
    frame->confidence = DF_CONF_UNKNOWN;
    *created = 1;
    ++g_df_nodes_created;
    if (depth > g_df_max_depth_seen) g_df_max_depth_seen = depth;
    return index;
}

static int df_expand_matches(uint32_t depth, uintptr_t callsite,
                             uintptr_t entry) {
    if (!g_df_expand_valid) return 0;
    if (depth != g_df_expand_depth) return 0;
    if (g_df_expand_have_callsite && callsite != g_df_expand_callsite)
        return 0;
    if (entry != g_df_expand_entry) return 0;
    return 1;
}

static int df_find_open_sid(uint32_t sid) {
    for (uint32_t i = g_df_sp; i-- > 0;)
        if (g_df_stack[i].sid == sid) return (int)i;
    return -1;
}

/* Guest-executable address: the target image, the modeled NT kernel range, or
 * any address the guest address space registered.  Used to detect the return
 * from the guest root into the host harness, so Deep Search stops instead of
 * classifying host runtime calls as guest frames. */
static int df_is_host_bound_stub(uintptr_t address) {
    if (!address) return 0;
    if (lwk_guest_module_resolve_binding((uint64_t)address)) return 1;
    if (lwk_import_code_kind(address) == LWK_CODE_MAP_STUB) return 1;
    return 0;
}

static int df_is_guest_code(uintptr_t address) {
    /* Imported NT/HAL exports are guest-visible VAs whose implementation is a
     * host binding.  They are not guest frames: opening a DEEP frame for them
     * leaves it open across the host transition and corrupts all later depth
     * and parent attribution. */
    if (df_is_host_bound_stub(address)) return 0;
    if (g_image_base && address >= g_image_base && address < g_image_end)
        return 1;
    if (g_nt_kernel_guest_base && g_nt_kernel_guest_size &&
        address >= g_nt_kernel_guest_base &&
        address < g_nt_kernel_guest_base + g_nt_kernel_guest_size)
        return 1;
    if (lwk_address_space_lookup_guest((uint64_t)address)) return 1;
    return 0;
}

static void df_close_frame(int index, const char* reason) {
    if (index < 0 || index >= (int)g_df_sp) return;
    DF_OPEN_FRAME* frame = &g_df_stack[index];
    DF_STATIC_FRAME* stat = &g_df_static[frame->sid - 1];
    stat->returns++;
    if (frame->mode == DF_MODE_RUN_RETURN &&
        stat->confidence < DF_CONF_RUN_RETURN_CONFIRMED)
        stat->confidence = DF_CONF_RUN_RETURN_CONFIRMED;
    if (stat->status == DF_STATUS_OPEN || stat->status == DF_STATUS_ELIDED) {
        stat->status = DF_STATUS_RETURNED;
        fprintf(stderr, "[DEEP_CLOSE] sid=%u status=RETURNED returns=%" PRIu64
                        " stepped=%" PRIu64 " reason=%s\n",
                frame->sid, stat->returns, stat->stepped, reason);
    }
    df_release_sid_probes(frame->sid);
    g_df_sp = (uint32_t)index;
    if (g_df_sp == 0) {
        g_df_done = 1;
        return;
    }
    DF_OPEN_FRAME* parent = &g_df_stack[g_df_sp - 1];
    if (parent->mode == DF_MODE_STEP) {
        g_df_pending_mode = DF_MODE_STEP;
    } else if (parent->return_rip) {
        if (df_probe_alloc(DF_ROLE_RETURN, parent->return_rip, parent->sid,
                           -1, parent->generation, 0) >= 0)
            g_df_pending_mode = DF_MODE_RUN_RETURN;
        else
            g_df_pending_mode = DF_MODE_STEP;
    } else {
        g_df_pending_mode = DF_MODE_STEP;
    }
}

static void df_classify(uintptr_t from, uintptr_t to, DF_XFER* out) {
    uint8_t bytes[BYTE_SNAPSHOT];
    memset(out, 0, sizeof(*out));
    out->kind = DF_XFER_IGNORE;
    copy_instruction_bytes(from, bytes);
    PREFIX_INFO prefix = parse_prefixes(bytes);
    size_t op = prefix.length;
    uint8_t opcode = bytes[op];
    if (opcode == 0xE8) {
        out->kind = DF_XFER_CALL;
        out->fallthrough = from + prefix.length + 5;
    } else if (opcode == 0xFF) {
        uint8_t modrm = bytes[op + 1];
        unsigned ext = (modrm >> 3) & 7u;
        if (ext == 2u) out->kind = DF_XFER_CALL;
        else out->kind = DF_XFER_IGNORE;
    } else if (opcode >= 0x70 && opcode <= 0x7F) {
        out->conditional = 1;
        out->fallthrough = from + prefix.length + 2;
        out->kind = (to < from) ? DF_XFER_BACKEDGE : DF_XFER_OTHER;
    } else if (opcode == 0x0F && bytes[op + 1] >= 0x80 &&
               bytes[op + 1] <= 0x8F) {
        out->conditional = 1;
        out->fallthrough = from + prefix.length + 6;
        out->kind = (to < from) ? DF_XFER_BACKEDGE : DF_XFER_OTHER;
    } else if (opcode == 0xE9 || opcode == 0xEB || opcode == 0xC3 ||
               opcode == 0xC2 || opcode == 0xCB || opcode == 0xCA) {
        out->kind = DF_XFER_IGNORE;
    } else {
        out->kind = DF_XFER_OTHER;
    }
}

static void df_note_backedge(DF_OPEN_FRAME* frame, uintptr_t from,
                             uintptr_t to, const DF_XFER* xfer) {
    if (!xfer->conditional) {
        fprintf(stderr, "[DEEP_GUARD] sid=%u reason=loop_complex"
                        " latch=0x%016" PRIXPTR " head=0x%016" PRIXPTR "\n",
                frame->sid, from, to);
        return;
    }
    DF_LOOP_RT* rt = NULL;
    for (uint32_t i = 0; i < frame->loop_count; ++i) {
        if (frame->loops[i].latch == from && frame->loops[i].head == to) {
            rt = &frame->loops[i];
            break;
        }
    }
    if (!rt) {
        if (frame->loop_count >= DF_MAX_LOOPS) return;
        rt = &frame->loops[frame->loop_count++];
        memset(rt, 0, sizeof(*rt));
        rt->latch = from;
        rt->head = to;
    }
    if (rt->classified) return;
    ++rt->seen;
    if (rt->seen < g_df_loop_cap) return;

    rt->classified = 1;
    DF_STATIC_FRAME* stat = &g_df_static[frame->sid - 1];
    DF_LOOP_RECORD* record = NULL;
    for (uint32_t i = 0; i < stat->loop_count; ++i) {
        if (stat->loops[i].head == to && stat->loops[i].exit == xfer->fallthrough) {
            record = &stat->loops[i];
            break;
        }
    }
    if (!record) {
        if (stat->loop_count >= DF_MAX_LOOPS) return;
        record = &stat->loops[stat->loop_count++];
        memset(record, 0, sizeof(*record));
        record->head = to;
        record->exit = xfer->fallthrough;
        record->have = 1;
    }
    record->stepped_hits += rt->seen;
    frame->mode = DF_MODE_RUN_LOOP;
    int head_fd = df_open_exec_hwbp(to, 1, DF_SIGNAL);
    if (head_fd < 0) {
        fprintf(stderr, "[DEEP_GUARD] sid=%u reason=loop_head_probe"
                        " head=0x%016" PRIXPTR " errno=%d\n",
                frame->sid, to, errno);
        g_df_pending_mode = DF_MODE_STEP;
        frame->mode = DF_MODE_STEP;
        return;
    }
    g_df_loop_head_fd[frame->sid] = head_fd;
    int exit_slot = (int)(stat->loop_count - 1);
    if (df_probe_alloc(DF_ROLE_LOOP_EXIT, xfer->fallthrough, frame->sid,
                       exit_slot, frame->generation, 0) < 0) {
        (void)ioctl(head_fd, PERF_EVENT_IOC_DISABLE, 0);
        close(head_fd);
        g_df_loop_head_fd[frame->sid] = -1;
        frame->mode = DF_MODE_STEP;
        g_df_pending_mode = DF_MODE_STEP;
        return;
    }
    (void)head_fd;
    fprintf(stderr, "[DEEP_LOOP_ARM] sid=%u head=0x%016" PRIXPTR
                    " exit=0x%016" PRIXPTR " stepped=%" PRIu64 "\n",
            frame->sid, to, xfer->fallthrough, (uint64_t)rt->seen);
    g_df_pending_mode = DF_MODE_RUN_LOOP;
}

static int df_reg_snapshot_requested(uintptr_t entry) {
    const char* list = getenv("LWK_DEEPSEARCH_REG_SNAPSHOT");
    if (!list || !*list) return 0;
    while (*list) {
        while (*list == ',' || *list == ';' || *list == ' ' || *list == '\t')
            ++list;
        if (!*list) break;
        char* end = NULL;
        unsigned long long value = strtoull(list, &end, 0);
        if (end == list) {
            while (*list && *list != ',' && *list != ';') ++list;
            continue;
        }
        if ((uintptr_t)value == entry) return 1;
        list = end;
        while (*list && *list != ',' && *list != ';') ++list;
    }
    return 0;
}

static void df_log_entry_registers(uintptr_t from, uintptr_t to,
                                  uint32_t depth,
                                  const GPR_SNAPSHOT* entry_regs) {
    if (!df_reg_snapshot_requested(to) || g_df_reg_snapshot_count >= 128)
        return;
    unsigned sample = ++g_df_reg_snapshot_count;
    fprintf(stderr, "[DEEP_REG_SNAPSHOT] sample=%u depth=%u callsite=0x%016"
                    PRIXPTR " entry=0x%016" PRIXPTR " rsp=0x%016" PRIX64
                    " rflags=0x%016" PRIX64,
            sample, depth, from, to, entry_regs->gpr[4], entry_regs->rflags);
    for (unsigned i = 0; i < 16; ++i)
        fprintf(stderr, " %s=0x%016" PRIX64, g_reg_names[i],
                entry_regs->gpr[i]);
    fputc('\n', stderr);
}

static void df_open_child(DF_OPEN_FRAME* parent, uintptr_t from, uintptr_t to,
                          const GPR_SNAPSHOT* pre) {
    uintptr_t pre_rsp = (uintptr_t)pre->gpr[4];
    uintptr_t return_rip = (uintptr_t)load_memory_value(pre_rsp - 8, 8);
    uint32_t depth = g_df_sp;
    if (g_df_sp >= DF_MAX_DEPTH) {
        fprintf(stderr, "[DEEP_GUARD] sid=%u reason=max_depth depth=%u\n",
                parent->sid, depth);
        g_df_done = 1;
        return;
    }
    int created = 0;
    int index = df_static_ensure(parent->sid, depth, from, to, return_rip,
                                 &created);
    if (index < 0) { g_df_done = 1; return; }
    DF_STATIC_FRAME* stat = &g_df_static[index];
    stat->visits++;
    DF_OPEN_FRAME* child = &g_df_stack[g_df_sp++];
    memset(child, 0, sizeof(*child));
    child->sid = stat->sid;
    child->entry = to;
    child->callsite = from;
    child->return_rip = return_rip;
    child->expected_return_rsp = pre_rsp;
    child->tid = (uint32_t)syscall(SYS_gettid);
    child->generation = g_df_generation;
    child->mode = DF_MODE_STEP;

    int step = (depth <= (uint32_t)g_df_step_depth) ||
               df_expand_matches(depth, from, to);
    if (created) {
        stat->confidence = step ? DF_CONF_STEP_DISCOVERED
                                : DF_CONF_RUN_ENTRY_CONFIRMED;
        fprintf(stderr, "[DEEP_OPEN] sid=%u parent=%u depth=%u"
                        " callsite=0x%016" PRIXPTR " entry=0x%016" PRIXPTR
                        " return=0x%016" PRIXPTR " mode=%s confidence=%s\n",
                stat->sid, parent->sid, depth, from, to, return_rip,
                step ? "STEP" : "RUN",
                df_confidence_name(stat->confidence));
    }
    if (step || return_rip == 0) {
        if (return_rip == 0) {
            stat->status = DF_STATUS_OPEN;
            fprintf(stderr, "[DEEP_UNKWN] sid=%u rip=0x%016" PRIXPTR
                            " kind=RETURN_ADDRESS_UNAVAILABLE\n",
                    stat->sid, to);
        }
        child->mode = DF_MODE_STEP;
        return;
    }
    child->mode = DF_MODE_RUN_RETURN;
    stat->status = DF_STATUS_ELIDED;
    if (df_probe_alloc(DF_ROLE_RETURN, return_rip, stat->sid, -1,
                       child->generation, 0) >= 0) {
        g_df_pending_mode = DF_MODE_RUN_RETURN;
        fprintf(stderr, "[DEEP_ELIDE] sid=%u parent=%u depth=%u exit=0x%016"
                        PRIXPTR " reason=depth\n", stat->sid, parent->sid,
                depth, return_rip);
    } else {
        child->mode = DF_MODE_STEP;
        g_df_pending_mode = DF_MODE_STEP;
    }
}

static void df_handle_return_event(const DF_ASYNC_EVENT* event) {
    int index = df_find_open_sid(event->sid);
    if (index < 0) {
        ++g_df_unexpected;
        return;
    }
    DF_OPEN_FRAME* frame = &g_df_stack[index];
    DF_STATIC_FRAME* stat = &g_df_static[event->sid - 1];
    if (frame->expected_return_rsp &&
        event->rsp != frame->expected_return_rsp) {
        stat->rsp_mismatches++;
        if (stat->rsp_mismatches == 1) {
            fprintf(stderr, "[DEEP_GUARD] sid=%u reason=return_rsp_mismatch"
                            " expected=0x%016" PRIX64
                            " observed=0x%016" PRIX64 " (further occurrences"
                            " counted, not logged)\n",
                    event->sid, frame->expected_return_rsp, event->rsp);
        }
        /*
         * The return address can be reached by a nested invocation of the
         * same callsite.  A matching RIP alone is not enough to close this
         * frame: keep RUN until the exact caller RSP is observed.
         */
        if (df_probe_alloc(DF_ROLE_RETURN, frame->return_rip, frame->sid, -1,
                           frame->generation, 0) >= 0) {
            frame->mode = DF_MODE_RUN_RETURN;
            g_df_pending_mode = DF_MODE_RUN_RETURN;
            if (stat->rsp_mismatches == 1) {
                fprintf(stderr, "[DEEP_RETURN_REARM] sid=%u"
                                " target=0x%016" PRIXPTR
                                " expected_rsp=0x%016" PRIX64
                                " observed_rsp=0x%016" PRIX64 "\n",
                        event->sid, frame->return_rip,
                        frame->expected_return_rsp, event->rsp);
            }
        } else {
            /* Probe exhaustion: safely fall back to STEP instead of claiming
             * a return we did not verify. */
            frame->mode = DF_MODE_STEP;
            stat->status = DF_STATUS_OPEN;
            g_df_pending_mode = DF_MODE_STEP;
        }
        return;
    }
    df_close_frame(index, "return");
}

static void df_handle_loop_exit_event(const DF_ASYNC_EVENT* event) {
    int index = df_find_open_sid(event->sid);
    if (index < 0) {
        ++g_df_unexpected;
        return;
    }
    DF_OPEN_FRAME* frame = &g_df_stack[index];
    DF_STATIC_FRAME* stat = &g_df_static[event->sid - 1];
    int slot = event->loop_slot;
    if (slot < 0 || slot >= (int)stat->loop_count) slot = 0;
    DF_LOOP_RECORD* record = &stat->loops[slot];
    record->hw_hits += event->counter;
    uint64_t total = record->stepped_hits + record->hw_hits;
    ++g_df_loops_counted;
    g_df_loop_iterations_total += total;
    fprintf(stderr, "[DEEP_LOOP] sid=%u head=0x%016" PRIXPTR
                    " exit=0x%016" PRIXPTR " stepped=%" PRIu64
                    " hardware=%" PRIu64 " total=%" PRIu64 " source=HWBP\n",
            event->sid, record->head, record->exit, record->stepped_hits,
            record->hw_hits, total);
    frame->mode = DF_MODE_STEP;
    g_df_pending_mode = DF_MODE_STEP;
}

static void df_drain_events(void) {
    while (g_df_ev_tail != g_df_ev_head) {
        DF_ASYNC_EVENT event = g_df_events[g_df_ev_tail];
        g_df_ev_tail = (sig_atomic_t)((g_df_ev_tail + 1) % DF_EVENT_RING);
        if (event.unexpected) {
            fprintf(stderr, "[DEEP_UNEXPECTED] fd=%d rip=0x%016" PRIXPTR
                            " role=%d\n", event.fd, event.rip, event.role);
            continue;
        }
        if (event.role == DF_ROLE_RETURN)
            df_handle_return_event(&event);
        else if (event.role == DF_ROLE_LOOP_EXIT)
            df_handle_loop_exit_event(&event);
    }
}

static void deep_search_root_start(uintptr_t entry, greg_t* raw) {
    (void)raw;
    if (!g_df_enabled || g_df_done || g_df_sp != 0) return;
    int created = 0;
    int index = df_static_ensure(0, 0, 0, entry, g_df_root_return, &created);
    if (index < 0) { g_df_done = 1; return; }
    DF_STATIC_FRAME* stat = &g_df_static[index];
    stat->visits++;
    stat->confidence = DF_CONF_STEP_DISCOVERED;
    DF_OPEN_FRAME* frame = &g_df_stack[g_df_sp++];
    memset(frame, 0, sizeof(*frame));
    frame->sid = stat->sid;
    frame->entry = entry;
    frame->return_rip = g_df_root_return;
    frame->tid = (uint32_t)syscall(SYS_gettid);
    frame->generation = g_df_generation;
    frame->mode = DF_MODE_STEP;
    g_df_wall_start_ms = df_now_ms();
    fprintf(stderr, "[DEEP_OPEN] sid=%u parent=0 depth=0 callsite=0x0"
                    " entry=0x%016" PRIXPTR " return=0x%016" PRIXPTR
                    " mode=STEP confidence=STEP_DISCOVERED\n",
            stat->sid, entry, g_df_root_return);
    ++g_df_nodes_created;
}

static void deep_search_on_retired(uintptr_t from, const GPR_SNAPSHOT* pre,
                                   uintptr_t to, const GPR_SNAPSHOT* post,
                                   greg_t* raw) {
    (void)raw;
    if (!g_df_enabled) return;
    df_drain_events();
    if (g_df_done) return;
    if (g_df_reenter) {
        g_df_reenter = 0;
        return;
    }
    if (g_df_sp == 0) return;

    /* Host-executed import bindings run outside modeled guest code.  The
     * runtime dispatches them with the tracer TF managed by the fault path
     * (`GUEST_API_TRACE_MODE ... domain=HOST tf=OFF`).  Treat host execution as
     * transparent: do not classify host retires and do not count them as guest
     * steps; resync and continue when control returns to guest code.  This is
     * what lets STEP cross a stub and keep deepening the guest tree. */
    int from_guest = df_is_guest_code(from);
    int to_guest = df_is_guest_code(to);
    if (!to_guest && df_is_host_bound_stub(to)) {
        /* Call into a host-bound import stub: transparent like any other
         * host transition, without closing the root or opening a guest frame. */
        if (!g_df_in_host) {
            g_df_in_host = 1;
            ++g_df_host_transitions;
        }
        return;
    }
    if (!from_guest && !to_guest) {
        if (!g_df_in_host) {
            g_df_in_host = 1;
            ++g_df_host_transitions;
        }
        ++g_df_host_retires;
        return;
    }
    if (g_df_in_host && to_guest) {
        /* Returned from host to guest: resync, skip the stale transition. */
        g_df_in_host = 0;
        return;
    }
    if (!to_guest) {
        /* Guest -> host.  At root depth this is the guest entry returning into
         * the host harness: terminate.  Deeper down it is a stub body entering
         * host code; keep the frame open and wait for the guest return. */
        if (from_guest && g_df_sp == 1) {
            fprintf(stderr, "[DEEP_GUARD] reason=root_returned_to_host"
                            " from=0x%016" PRIXPTR " to=0x%016" PRIXPTR
                            " depth=%u\n", from, to, g_df_sp);
            g_df_done = 1;
            return;
        }
        if (!g_df_in_host) {
            g_df_in_host = 1;
            ++g_df_host_transitions;
        }
        return;
    }

    DF_OPEN_FRAME* top = &g_df_stack[g_df_sp - 1];
    DF_STATIC_FRAME* stat = &g_df_static[top->sid - 1];
    stat->stepped++;

    if (top->mode != DF_MODE_STEP) return;
    df_log_entry_registers(from, to, g_df_sp - 1, post);

    if (top->return_rip && to == top->return_rip &&
        (top->expected_return_rsp == 0 ||
         (uint64_t)post->gpr[4] == top->expected_return_rsp)) {
        df_close_frame((int)(g_df_sp - 1), "return");
        return;
    }

    DF_XFER xfer;
    df_classify(from, to, &xfer);
    if (xfer.kind == DF_XFER_CALL) {
        df_open_child(top, from, to, pre);
        return;
    }
    if (xfer.kind == DF_XFER_BACKEDGE) {
        df_note_backedge(top, from, to, &xfer);
        return;
    }
    if (++g_df_steps_stepped >= g_df_max_steps) {
        fprintf(stderr, "[DEEP_GUARD] sid=%u reason=max_steps steps=%" PRIu64
                        "\n", top->sid, g_df_steps_stepped);
        g_df_done = 1;
    }
}

static void deep_search_after_resume(greg_t* raw) {
    if (!g_df_enabled || !raw) return;
    if (g_df_done) {
        df_disable_all_probes();
        raw[REG_EFL] &= ~((greg_t)LWK_X86_EFLAGS_TF);
        g_trace_active = 0;
        if (g_debug_flags_initialized)
            lwk_debug_flags_set_tracer(&g_debug_flags, 0);
        g_df_reenter = 0;
        g_df_pending_mode = DF_MODE_STEP;
        return;
    }
    if (g_df_pending_mode == DF_MODE_STEP) {
        g_trace_active = 1;
        if (g_debug_flags_initialized)
            lwk_debug_flags_set_tracer(&g_debug_flags, 1);
        tracer_resume_flags(raw);
        return;
    }
    raw[REG_EFL] &= ~((greg_t)LWK_X86_EFLAGS_TF);
    g_trace_active = 0;
    if (g_debug_flags_initialized)
        lwk_debug_flags_set_tracer(&g_debug_flags, 0);
    g_df_reenter = 0;
    g_df_pending_mode = DF_MODE_STEP;
}

static void deep_search_finish(void) {
    if (!g_df_enabled) return;
    df_disable_all_probes();
    for (uint32_t i = 0; i < g_df_static_count; ++i) {
        DF_STATIC_FRAME* frame = &g_df_static[i];
        fprintf(stderr, "[DEEP_NODE] sid=%u parent=%u depth=%u"
                        " callsite=0x%016" PRIXPTR " entry=0x%016" PRIXPTR
                        " return=0x%016" PRIXPTR " visits=%" PRIu64
                        " returns=%" PRIu64 " stepped=%" PRIu64
                        " rsp_mismatches=%" PRIu64
                        " status=%s confidence=%s\n",
                frame->sid, frame->parent_sid, frame->depth, frame->callsite,
                frame->entry, frame->return_rip, frame->visits, frame->returns,
                frame->stepped, frame->rsp_mismatches,
                df_status_name(frame->status),
                df_confidence_name(frame->confidence));
    }
    uint64_t wall_ms = g_df_wall_start_ms
        ? df_now_ms() - g_df_wall_start_ms : 0;
    uint32_t returned = 0, elided = 0, guardrail = 0;
    for (uint32_t i = 0; i < g_df_static_count; ++i) {
        if (g_df_static[i].status == DF_STATUS_RETURNED) ++returned;
        else if (g_df_static[i].status == DF_STATUS_ELIDED) ++elided;
        else if (g_df_static[i].status == DF_STATUS_GUARDRAIL) ++guardrail;
    }
    fprintf(stderr, "[DEEP_SUMMARY] nodes=%u max_depth=%u returned=%u"
                    " elided=%u guardrail=%u steps_stepped=%" PRIu64
                    " loops_counted=%" PRIu64 " loop_iterations_total=%" PRIu64
                    " wall_ms=%" PRIu64 " trace_records=0 events_lost=%d"
                    " unexpected=%d done=%d sp=%u\n",
            g_df_static_count, g_df_max_depth_seen, returned, elided, guardrail,
            g_df_steps_stepped, g_df_loops_counted, g_df_loop_iterations_total,
            wall_ms, (int)g_df_events_lost, (int)g_df_unexpected, (int)g_df_done,
            g_df_sp);
    if (g_df_static_count) {
        uint64_t hash = 1469598103934665603ull;
        const uint64_t* words = (const uint64_t*)&g_df_static;
        size_t count = g_df_static_count * (sizeof(DF_STATIC_FRAME) / 8);
        for (size_t i = 0; i < count; ++i) {
            hash ^= words[i];
            hash *= 1099511628211ull;
        }
        fprintf(stderr, "[DEEP_FIDELITY] status=0x%08X terminal_rip=0x%016"
                        PRIXPTR " rax=0x%016" PRIX64 " rsp=0x%016" PRIX64
                        " guest_rflags=0x%016" PRIX64 " state_hash=0x%016"
                        PRIX64 "\n",
                (uint32_t)g_driver_status, g_prev_rip,
                (uint64_t)g_prev_regs.gpr[0], (uint64_t)g_prev_regs.gpr[4],
                g_debug_flags_initialized
                    ? lwk_debug_flags_guest_visible(&g_debug_flags) : 0,
                hash);
    }
}

static uintptr_t df_parse_ulong(const char* text) {
    if (!text || !*text) return 0;
    return (uintptr_t)strtoull(text, NULL, 0);
}

static void deep_search_setup(void) {
    const char* enable = getenv("LWK_DEEPSEARCH");
    if (!enable || !*enable || strcmp(enable, "0") == 0) return;

    g_df_step_depth = 2;
    if (getenv("LWK_DEEPSEARCH_STEP_DEPTH"))
        g_df_step_depth = atoi(getenv("LWK_DEEPSEARCH_STEP_DEPTH"));
    if (getenv("LWK_DEEPSEARCH_MAX_STEPS"))
        g_df_max_steps = strtoull(getenv("LWK_DEEPSEARCH_MAX_STEPS"), NULL, 0);
    if (getenv("LWK_DEEPSEARCH_LOOP_CAP"))
        g_df_loop_cap = strtoull(getenv("LWK_DEEPSEARCH_LOOP_CAP"), NULL, 0);
    if (getenv("LWK_DEEPSEARCH_LOOP_MAX_RUN_MS"))
        g_df_loop_max_run_ms = strtoull(
            getenv("LWK_DEEPSEARCH_LOOP_MAX_RUN_MS"), NULL, 0);
    if (getenv("LWK_DEEPSEARCH_MAX_NODES"))
        g_df_max_nodes = (uint32_t)strtoul(
            getenv("LWK_DEEPSEARCH_MAX_NODES"), NULL, 0);

    const char* root = getenv("LWK_DEEPSEARCH_ROOT");
    if (root && *root) {
        const char* colon = strchr(root, ':');
        if (colon) {
            g_df_root_entry = df_parse_ulong(root);
            g_df_root_return = df_parse_ulong(colon + 1);
        } else {
            g_df_root_entry = df_parse_ulong(root);
        }
    }

    const char* expand = getenv("LWK_DEEPSEARCH_EXPAND");
    if (expand && *expand) {
        const char* colon = strchr(expand, ':');
        if (colon && strchr(expand, '=') == NULL) {
            g_df_expand_valid = 1;
            g_df_expand_depth = (uint32_t)strtoul(expand, NULL, 0);
            g_df_expand_entry = df_parse_ulong(colon + 1);
        } else {
            char buffer[512];
            snprintf(buffer, sizeof(buffer), "%s", expand);
            char* save = NULL;
            for (char* token = strtok_r(buffer, ",", &save); token;
                 token = strtok_r(NULL, ",", &save)) {
                char* equals = strchr(token, '=');
                if (!equals) continue;
                *equals = '\0';
                const char* key = token;
                const char* value = equals + 1;
                if (strcmp(key, "depth") == 0)
                    g_df_expand_depth = (uint32_t)strtoul(value, NULL, 0);
                else if (strcmp(key, "callsite") == 0) {
                    g_df_expand_callsite = df_parse_ulong(value);
                    g_df_expand_have_callsite = 1;
                } else if (strcmp(key, "entry") == 0)
                    g_df_expand_entry = df_parse_ulong(value);
                else if (strcmp(key, "return") == 0) {
                    g_df_expand_return = df_parse_ulong(value);
                    g_df_expand_have_return = 1;
                } else if (strcmp(key, "occurrence") == 0)
                    g_df_expand_occurrence = (uint32_t)strtoul(value, NULL, 0);
            }
            g_df_expand_valid = g_df_expand_entry != 0;
        }
    }

    for (unsigned i = 0; i < DF_MAX_PROBES; ++i) g_df_probes[i].fd = -1;
    for (uint32_t i = 0; i < DF_MAX_STATIC; ++i) g_df_loop_head_fd[i] = -1;

    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_sigaction = deep_search_async_handler;
    action.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESTART;
    sigemptyset(&action.sa_mask);
    if (sigaction(DF_SIGNAL, &action, NULL) != 0) {
        fprintf(stderr, "[DEEP_SETUP] sigaction failed errno=%d\n", errno);
        return;
    }
    g_df_enabled = 1;
    g_df_wall_start_ms = df_now_ms();
    fprintf(stderr, "[DEEP_SETUP] step_depth=%d max_steps=%" PRIu64
                    " loop_cap=%" PRIu64 " max_nodes=%u signal=%d"
                    " root_entry=0x%016" PRIXPTR " root_return=0x%016"
                    PRIXPTR " expand=%d\n",
            g_df_step_depth, g_df_max_steps, g_df_loop_cap, g_df_max_nodes,
            DF_SIGNAL, g_df_root_entry, g_df_root_return, g_df_expand_valid);
}

/* Translate a guest range that must be fully readable; NULL when the window
 * is not (partially) registered, so the caller can skip silently. */
static uint8_t* stub_stack_host(uintptr_t guest_ea, size_t length) {
    guest_ptr_result_t t = runtime_guest_to_host((uint64_t)guest_ea, length,
                                                 GUEST_ACCESS_READ);
    if (t.status != LWK_TRANSLATE_OK || !t.host_ptr ||
        t.available_bytes < length)
        return NULL;
    return (uint8_t*)t.host_ptr;
}

/* Diff the pending window against the current guest stack.  One flush per
 * stub, at most STUB_STACK_MAX_WORDS lines. */
static void stub_stack_diff_flush(void) {
    if (!g_stub_stack_pending) return;
    g_stub_stack_pending = 0;
    uint8_t* host = stub_stack_host(g_stub_stack_rsp, STUB_STACK_WINDOW);
    if (!host) return;
    unsigned words = 0;
    for (unsigned off = 0; off < STUB_STACK_WINDOW; off += 8) {
        uint64_t old_value = 0;
        uint64_t new_value = 0;
        memcpy(&old_value, g_stub_stack_snapshot + off, sizeof(old_value));
        memcpy(&new_value, host + off, sizeof(new_value));
        if (old_value == new_value) continue;
        if (words >= STUB_STACK_MAX_WORDS) break;
        ++words;
        fprintf(stderr,
                "[STUB_STACK_DIFF] stub=0x%016" PRIX64 " off=0x%03X"
                " ea=0x%016" PRIXPTR
                " old=0x%016" PRIX64 " new=0x%016" PRIX64 "\n",
                g_stub_stack_va, off, g_stub_stack_rsp + (uintptr_t)off,
                old_value, new_value);
    }
    if (words) ++g_stub_stack_diff_stubs;
}

/* Called at guest-API dispatch before control is redirected to host code. */
static void stub_stack_capture(uint64_t guest_va, uintptr_t guest_rsp) {
    if (!g_stub_stack_trace) return;
    /* A pending window here means the previous stub already returned: save its
     * diff before overwriting the snapshot. */
    stub_stack_diff_flush();
    uint8_t* host = stub_stack_host(guest_rsp, STUB_STACK_WINDOW);
    if (!host) return;
    memcpy(g_stub_stack_snapshot, host, STUB_STACK_WINDOW);
    g_stub_stack_va = guest_va;
    g_stub_stack_rsp = guest_rsp;
    g_stub_stack_pending = 1;
    ++g_stub_stack_stubs;
}

/* One-qword state watch: prints the first step at which the value changes and
 * the instruction that produced it (g_prev_rip is the last executed RIP). */
static void stack_watch_step(const greg_t* raw) {
    if (!g_stack_watch_ea || !raw) return;
    uint64_t value = load_memory_value(g_stack_watch_ea, 8);
    if (!g_stack_watch_armed) {
        g_stack_watch_prev = value;
        g_stack_watch_armed = 1;
        return;
    }
    if (value == g_stack_watch_prev) return;
    if (g_p33_step >= g_stack_watch_from &&
        g_stack_watch_reports < STACK_WATCH_MAX_LINES) {
        ++g_stack_watch_reports;
        fprintf(stderr,
                "[STACK_WATCH] step=%" PRIu64 " ea=0x%016" PRIXPTR
                " old=0x%016" PRIX64 " new=0x%016" PRIX64
                " rip=0x%016" PRIXPTR " prev_rip=0x%016" PRIXPTR
                " rsp=0x%016" PRIX64 " n=%" PRIu64 "\n",
                g_p33_step, g_stack_watch_ea, g_stack_watch_prev, value,
                (uintptr_t)raw[REG_RIP], g_prev_rip, (uint64_t)raw[REG_RSP],
                g_stack_watch_reports);
    }
    g_stack_watch_prev = value;
}

/* LWK_REGDUMP_RVA=<rva> [LWK_REGDUMP_FROM=<step>] [LWK_REGDUMP_LIMIT=<n>]:
 * print every GPR and RFLAGS the first <n> times the instruction at that image
 * RVA is reached at or after <step>.  A deep divergence needs the register
 * values at the exact instruction, and a full trace that depth is far too
 * expensive; this is the focused equivalent. */
static uintptr_t g_regdump_rva = 0;
static uint64_t g_regdump_from = 0;
static uint64_t g_regdump_limit = 0;
static uint64_t g_regdump_hits = 0;

static void regdump_step(const greg_t* raw) {
    if (!g_regdump_rva || !raw || !g_image_base) return;
    if ((uintptr_t)raw[REG_RIP] != g_image_base + g_regdump_rva) return;
    if (g_p33_step < g_regdump_from) return;
    if (g_regdump_hits >= g_regdump_limit) return;
    ++g_regdump_hits;
    fprintf(stderr,
            "[REGDUMP] step=%" PRIu64 " rip=0x%016" PRIXPTR " rflags=0x%016" PRIX64
            " rax=0x%016" PRIX64 " rbx=0x%016" PRIX64 " rcx=0x%016" PRIX64
            " rdx=0x%016" PRIX64 " rsi=0x%016" PRIX64 " rdi=0x%016" PRIX64
            " rbp=0x%016" PRIX64 " rsp=0x%016" PRIX64 " r8=0x%016" PRIX64
            " r9=0x%016" PRIX64 " r10=0x%016" PRIX64 " r11=0x%016" PRIX64
            " r12=0x%016" PRIX64 " r13=0x%016" PRIX64 " r14=0x%016" PRIX64
            " r15=0x%016" PRIX64 " guest_flags=0x%016" PRIX64 "\n",
            g_p33_step, (uintptr_t)raw[REG_RIP], (uint64_t)raw[REG_EFL],
            (uint64_t)raw[REG_RAX], (uint64_t)raw[REG_RBX], (uint64_t)raw[REG_RCX],
            (uint64_t)raw[REG_RDX], (uint64_t)raw[REG_RSI], (uint64_t)raw[REG_RDI],
            (uint64_t)raw[REG_RBP], (uint64_t)raw[REG_RSP], (uint64_t)raw[REG_R8],
            (uint64_t)raw[REG_R9], (uint64_t)raw[REG_R10], (uint64_t)raw[REG_R11],
            (uint64_t)raw[REG_R12], (uint64_t)raw[REG_R13], (uint64_t)raw[REG_R14],
            (uint64_t)raw[REG_R15],
            g_debug_flags_initialized
                ? lwk_debug_flags_guest_visible(&g_debug_flags) : 0);
}

static void trap_handler(int signal_number, siginfo_t* info, void* context_ptr) {
    (void)signal_number;
    if (!context_ptr) return;
    check_last_binding_host_leak("trap");
    STEP_PROFILE_SCOPE step_profile
        __attribute__((cleanup(step_profile_scope_end))) = {0, 0};
    if (g_step_profile_enabled) {
        step_profile.start = step_profile.mark = step_profile_rdtsc();
        ++g_step_profile_steps;
    }

    ucontext_t* ctx = (ucontext_t*)context_ptr;
    greg_t* raw = ctx->uc_mcontext.gregs;
    if (g_spin_trace_left > 0) {
        const uint8_t* c = (const uint8_t*)(uintptr_t)raw[REG_RIP];
        static int spin_trace_mem = -1;
        if (spin_trace_mem < 0)
            spin_trace_mem = getenv("LWK_SPIN_TRACE_MEM") != NULL;
        if (spin_trace_mem) {
            GPR_SNAPSHOT snap;
            snapshot_regs(raw, &snap);
            lwk_mem_operand_t op;
            if (lwk_guest_memory_operand_decode(
                    c, 16, snap.gpr, (uint64_t)(uintptr_t)raw[REG_RIP],
                    &op) == 0 &&
                op.access != LWK_MEM_OPERAND_ACCESS_NONE) {
                uint64_t ea = op.effective_address;
                int on_main_stack =
                    ea >= UINT64_C(0x600000000000) &&
                    ea < UINT64_C(0x600001000000);
                if (!on_main_stack) {
                    uint64_t val = 0;
                    unsigned width = op.width ? op.width : 8;
                    if (width > 8) width = 8;
                    void* host = lwk_address_space_translate_read(ea, width);
                    if (host) memcpy(&val, host, width);
                    fprintf(stderr,
                            "[SPIN_MEM] left=%d rip=0x%016" PRIXPTR
                            " access=%s width=%u ea=0x%016" PRIX64
                            " val=0x%016" PRIX64 " host=%p\n",
                            (int)g_spin_trace_left,
                            (uintptr_t)raw[REG_RIP],
                            lwk_mem_operand_access_name(op.access),
                            op.width ? op.width : 0,
                            (uint64_t)ea, val, host);
                }
            }
        }
        uint8_t b0 = c[0], b1 = c[1];
        int is_branch = (b0 == 0xE8 || b0 == 0xE9 || b0 == 0xEB ||
                         b0 == 0xC3 || b0 == 0xC2 || b0 == 0xE2 ||
                         b0 == 0xE3 || (b0 >= 0x70 && b0 <= 0x7F) ||
                         b0 == 0xFF ||
                         (b0 == 0x0F && b1 >= 0x80 && b1 <= 0x8F));
        if (is_branch) {
            fprintf(stderr,
                    "[SPIN_TRACE] left=%d rip=0x%016" PRIXPTR
                    " rax=0x%016" PRIX64 " rbx=0x%016" PRIX64
                    " rcx=0x%016" PRIX64 " rdx=0x%016" PRIX64
                    " rsi=0x%016" PRIX64 " rdi=0x%016" PRIX64
                    " rsp=0x%016" PRIX64 " eflags=0x%016" PRIX64
                    " bytes=%02X%02X%02X%02X\n",
                    (int)g_spin_trace_left, (uintptr_t)raw[REG_RIP],
                    (uint64_t)raw[REG_RAX], (uint64_t)raw[REG_RBX],
                    (uint64_t)raw[REG_RCX], (uint64_t)raw[REG_RDX],
                    (uint64_t)raw[REG_RSI], (uint64_t)raw[REG_RDI],
                    (uint64_t)raw[REG_RSP], (uint64_t)raw[REG_EFL],
                    c[0], c[1], c[2], c[3]);
        }
        --g_spin_trace_left;
        if (g_spin_trace_left == 0) {
            fprintf(stderr, "[SPIN_TRACE_LIMIT] rip=0x%016" PRIXPTR "\n",
                    (uintptr_t)raw[REG_RIP]);
            raw[REG_EFL] &= ~(greg_t)0x100;
        } else {
            raw[REG_EFL] |= (greg_t)0x100;
        }
        return;
    }
    int trap_code = info ? info->si_code : 0;
    /* First guest boundary after a host binding: report what the stub wrote
     * into the guest stack window captured at dispatch. */
    if (g_stub_stack_pending) stub_stack_diff_flush();
    if (g_stack_watch_ea) stack_watch_step(raw);
    if (g_regdump_rva) regdump_step(raw);
    g_debug_flags_audit_rip = (uint64_t)(uintptr_t)raw[REG_RIP];
    if (g_tf_slot_watch_armed == -1 && g_tf_slot_watch_ea &&
        g_p33_step >= g_tf_slot_watch_arm_step) {
        g_tf_slot_watch_armed =
            install_tf_slot_watchpoint(g_tf_slot_watch_ea) == 0 ? 1 : 0;
    }
    if (g_hwwrite_armed == -1 && g_hwwrite_slot_off_enable) {
        uintptr_t rip_now = (uintptr_t)raw[REG_RIP];
        if (g_hwwrite_at_rip == 0 || rip_now == g_hwwrite_at_rip) {
            uint64_t rsp_now = (uint64_t)raw[REG_RSP];
            uintptr_t rel_ea = (uintptr_t)(rsp_now + g_hwwrite_slot_offset);
            fprintf(stderr, "[HWWRITE_REL] at_rip=0x%016" PRIXPTR
                            " rsp=0x%016" PRIX64 " offset=0x%" PRIX64
                            " ea=0x%016" PRIXPTR "\n",
                    rip_now, rsp_now, g_hwwrite_slot_offset, rel_ea);
            g_hwwrite_ea = rel_ea;
            g_hwwrite_armed =
                install_hwwrite_watchpoint(rel_ea) == 0 ? 1 : 0;
        }
    }
    if (g_hwwrite_armed == -1 && g_hwwrite_ea &&
        g_p33_step >= g_hwwrite_arm_step) {
        g_hwwrite_armed =
            install_hwwrite_watchpoint(g_hwwrite_ea) == 0 ? 1 : 0;
    }
    if (g_env_watch_r15) {
        static int r15_init;
        static uint64_t r15_prev;
        uint64_t r15_now = (uint64_t)raw[REG_R15];
        if (!r15_init || r15_now != r15_prev) {
            /* Flag-like values only; R15 usually holds a pointer. */
            if ((r15_now & LWK_X86_EFLAGS_TF) && r15_now < UINT64_C(0x10000)) {
                uintptr_t src_ea = 0;
                uint64_t src_val = 0;
                if (g_prev_rip == (g_image_base + UINT64_C(0x3044106))) {
                    src_ea = (uintptr_t)raw[REG_RSP] +
                             (uintptr_t)raw[REG_RDX] + 0x28;
                    src_val = load_memory_value(src_ea, 8);
                }
                fprintf(stderr,
                        "[R15_TF] step=%" PRIu64 " rip=0x%016" PRIXPTR
                        " prev_rip=0x%016" PRIXPTR
                        " old=0x%016" PRIX64 " new=0x%016" PRIX64
                        " src_ea=0x%016" PRIXPTR " src_val=0x%016" PRIX64 "\n",
                        g_p33_step, (uintptr_t)raw[REG_RIP], g_prev_rip,
                        r15_init ? r15_prev : 0, r15_now, src_ea, src_val);
            }
            r15_prev = r15_now;
            r15_init = 1;
        }
    }
    /* redirect_guest_pointer_fault() temporarily substitutes host backing
     * pointers and requests one tracer TF. Restore them before any early exit
     * (notably TRACE_EVENT_LIMIT) can return to guest execution. */
    if (trap_code == TRAP_TRACE && g_guest_register_restore_count)
        restore_redirected_guest_registers(raw, (uintptr_t)raw[REG_RIP],
                                           "TRAP_TRACE");
    if (trace_events_budget_reached()) {
        raw[REG_EFL] &= ~((greg_t)LWK_X86_EFLAGS_TF);
        return;
    }
    db_oracle_log("ENTRY", signal_number, info, raw,
                  g_guest_tf_before_valid ? g_guest_tf_before_instruction : -1,
                  (raw[REG_EFL] & LWK_X86_EFLAGS_TF) != 0, 0);
    if (g_image_base &&
        ((uintptr_t)raw[REG_RIP] == g_image_base + (uintptr_t)UINT64_C(0x2CD1A6F) ||
         g_prev_rip == g_image_base + (uintptr_t)UINT64_C(0x2CD1A6F))) {
        fprintf(stderr, "[AT_PUSHFQ] signal=%d code=%d trace_active=%d"
                " ignore_state=%d prev=0x%016" PRIXPTR " rip=0x%016" PRIXPTR
                " raw_flags=0x%016" PRIX64 "\n",
                signal_number, trap_code, (int)g_trace_active,
                (int)g_trace_ignore_async.state, g_prev_rip,
                (uintptr_t)raw[REG_RIP], (uint64_t)raw[REG_EFL]);
    }
    pop_probe("DB_ENTRY", raw, g_prev_rip);
    STEP_PROFILE_MARK(STEP_PROFILE_HANDLER_ENTRY);
    if (trap_code == TRAP_TRACE &&
        g_trace_ignore_async.rearm_pending) {
        trace_ignore_debug_snapshot(IGNDBG_TRAP_RAW, signal_number, info, raw,
                                     g_guest_tf_before_instruction,
                                     (raw[REG_EFL] & LWK_X86_EFLAGS_TF) != 0,
                                     0);
        if ((uintptr_t)raw[REG_RIP] == g_trace_ignore_region.end_rip) {
            ++g_trace_ignore_rearm_same_rip;
            g_guest_tf_before_instruction = 1;
            g_guest_tf_before_valid = 1;
            trace_ignore_abort_fast_path((uintptr_t)raw[REG_RIP]);
        } else {
            ++g_trace_ignore_rearm_trap;
            g_trace_ignore_async.rearm_pending = 0;
            trace_ignore_set_state(TRACE_IGNORE_IDLE,
                                   IGNORE_WRITE_SIGRT_EXIT,
                                   (uintptr_t)raw[REG_RIP]);
            /* Reconcile tracer ownership only after the physical rearm trap. */
            lwk_debug_flags_set_tracer(&g_debug_flags, 1);
            g_guest_tf_before_instruction = g_trace_ignore_exit_guest_tf;
            g_guest_tf_before_valid = 1;
        }
    }
    TRAP_AUDIT audit __attribute__((cleanup(trap_audit_cleanup))) = {0};
    if (g_trap_audit_enabled && !g_trace_count_only &&
        trap_code == TRAP_TRACE && g_trace_active &&
        !g_guest_tf_before_instruction &&
        (uintptr_t)raw[REG_RIP] >= g_image_base &&
        (uintptr_t)raw[REG_RIP] < g_image_end) {
        audit.enabled = 1;
        audit.raw = raw;
        snapshot_regs(raw, &audit.before);
        uintptr_t rsp = (uintptr_t)raw[REG_RSP];
        uintptr_t requested_start = rsp - 0x800;
        uintptr_t requested_end = rsp + 0x1000;
        uintptr_t stack_end = g_stack_snapshot_base + g_stack_snapshot_size;
        audit.stack_start = requested_start > g_stack_snapshot_base
            ? requested_start : g_stack_snapshot_base;
        uintptr_t end = requested_end < stack_end ? requested_end : stack_end;
        if (end > audit.stack_start && end - audit.stack_start <=
            sizeof(audit.stack_bytes)) {
            audit.stack_size = end - audit.stack_start;
            memcpy(audit.stack_bytes, (const void*)audit.stack_start,
                   audit.stack_size);
            audit.stack_hash = trap_audit_stack_hash(audit.stack_start,
                                                      audit.stack_size);
        } else {
            audit.enabled = 0;
        }
    }
    STEP_PROFILE_MARK(STEP_PROFILE_TRAP_AUDIT_INIT);

    uintptr_t signal_rsp = 0;
    __asm__ volatile("mov %%rsp, %0" : "=r"(signal_rsp));
    int on_alt = signal_rsp >= (uintptr_t)g_host_signal_stack.base &&
                 signal_rsp < (uintptr_t)g_host_signal_stack.base +
                     g_host_signal_stack.size;
    if (g_host_signal_stack.installed && !on_alt) {
        fprintf(stderr, "[SIGNAL_STACK_BUG] live_rsp=0x%016" PRIXPTR "\n",
                signal_rsp);
        abort();
    }
    if (g_env_signal_stack_trace) {
        fprintf(stderr, "[SIGNAL_STACK] signal=%d code=%d signal_rsp=0x%016"
                        PRIXPTR " interrupted_rsp=0x%016" PRIXPTR
                        " alt_base=0x%016" PRIXPTR " alt_end=0x%016" PRIXPTR
                        " on_alt=%d\n",
                signal_number, trap_code, signal_rsp, (uintptr_t)raw[REG_RSP],
                (uintptr_t)g_host_signal_stack.base,
                (uintptr_t)g_host_signal_stack.base + g_host_signal_stack.size,
                on_alt);
        if (!on_alt) abort();
    }

    if (trap_code == TRAP_TRACE && raw[REG_RIP] ==
        (greg_t)(g_image_base + UINT64_C(0x32C2EF0))) {
        if (!g_rtl_pc_iat_rva) {
            fprintf(stderr, "[RTLPC_THUNK_TARGET] IAT identity unavailable\n");
            return;
        }
        uintptr_t slot = g_image_base + (uintptr_t)g_rtl_pc_iat_rva;
        uint64_t slot_value = *(volatile uint64_t*)slot;
        fprintf(stderr,
                "[RTLPC_THUNK_TARGET] thunk=0x%016" PRIXPTR
                " slot=0x%016" PRIXPTR " value=0x%016" PRIX64
                " host_target=%p\n",
                (uintptr_t)raw[REG_RIP], slot, slot_value,
                lwk_import_host_target((uintptr_t)slot_value));
    }

    if (g_stack_write_pending) {
        STACK_WRITE_EVENT event = g_stack_write_pending_event;
        MEM_WRITE_EVENT decoded;
        if (decode_memory_store(event.rip, &event.pre, &decoded)) {
            event.width = decoded.width;
            event.access_kind = 1; /* plain store */
        } else {
            event.width = 8;
            event.access_kind = 2; /* RMW or instruction not decoded as a store */
        }
        memcpy(&event.new_value, (const void*)event.ea, sizeof(event.new_value));
        int target_only = g_env_stack_write_target_only;
        uintptr_t target_ea = g_tracked_cell_ea ? g_tracked_cell_ea : g_critical_ea;
        int overlaps_target = event.ea < target_ea + sizeof(uint64_t) &&
                              event.ea + event.width > target_ea;
        if (g_cell_trace_armed && g_tracked_cell_ea &&
            event.ea < g_tracked_cell_ea + sizeof(uint64_t) &&
            event.ea + event.width > g_tracked_cell_ea) {
            fprintf(stderr, "[CELL_WRITE] seq=%" PRIu64
                            " rip=0x%016" PRIXPTR " write_ea=0x%016" PRIXPTR
                            " width=%u target_ea=0x%016" PRIXPTR
                            " qword_before=0x%016" PRIX64
                            " qword_after=0x%016" PRIX64
                            " rsp=0x%016" PRIXPTR " target_minus_rsp=%+" PRId64 "\n",
                    event.sequence, event.rip, event.ea, event.width,
                    g_tracked_cell_ea, event.target_old_value,
                    load_memory_value(g_tracked_cell_ea, 8), event.rsp,
                    (int64_t)g_tracked_cell_ea - (int64_t)event.rsp);
            fprintf(stderr, "[CELL_WRITE_SOURCE] bytes=%02X %02X %02X %02X"
                            " rdi=0x%016" PRIX64 " r11=0x%016" PRIX64
                            " rdx=0x%016" PRIX64 " computed_ea=0x%016" PRIX64
                            " source_class=%s\n",
                    ((const uint8_t*)event.rip)[0], ((const uint8_t*)event.rip)[1],
                    ((const uint8_t*)event.rip)[2], ((const uint8_t*)event.rip)[3],
                    event.pre.gpr[7], event.pre.gpr[11],
                    event.pre.gpr[2], event.pre.gpr[7] + event.pre.gpr[11],
                    event.rip >= g_image_base && event.rip < g_image_end
                        ? "TARGET_IMAGE" : "HOST_OR_RUNTIME");
        }
        if (!target_only || overlaps_target) {
            if (g_stack_write_event_count <
                sizeof(g_stack_write_events) / sizeof(g_stack_write_events[0]))
                g_stack_write_events[g_stack_write_event_count++] = event;
            stack_write_trace_print(&event);
        }
        mprotect((void*)(event.ea & ~(uintptr_t)0xFFF), 0x1000, PROT_READ);
        g_stack_write_pending = 0;
    }

    record_guest_register_escapes(raw);
    STEP_PROFILE_MARK(STEP_PROFILE_ENTRY_AUX);
    uintptr_t rip = (uintptr_t)raw[REG_RIP];
    /* On this kernel, user-mode int3 (0xCC) delivers SIGTRAP with
     * si_code == SI_KERNEL (128) instead of TRAP_BRKPT (1).  Accept both. */
    int is_watchpoint = (trap_code == TRAP_HWBKPT);
#ifdef TRAP_PERF
    is_watchpoint = is_watchpoint || (trap_code == TRAP_PERF);
#endif
    /* The async perf backend delivers the boundary through its realtime
     * signal.  The underlying #DB may still arrive here as SIGTRAP, but it
     * must not consume the region or disable the perf event. */
    if (is_watchpoint && cmov_sink_probe_hit((uintptr_t)raw[REG_RIP], raw))
        return;
    if (is_watchpoint && frame_return_breakpoint_hit((uintptr_t)raw[REG_RIP])) {
        return;
    }
    if (g_state_watch_fd >= 0 && trap_code == SI_KERNEL)
        is_watchpoint = 1;
    if (g_state_watch_fd >= 0 && trap_code != TRAP_TRACE &&
        trap_code != TRAP_BRKPT)
        is_watchpoint = 1;
    int is_breakpoint = (trap_code == TRAP_BRKPT ||
                         (trap_code == SI_KERNEL && !is_watchpoint));
    if (host_swap_bp_dispatch(raw, is_breakpoint, trap_code)) return;
    if (is_watchpoint) {
        if (!lwk_address_space_is_guest_exec(rip)) {
            ++g_state_watch_host_hits;
            if (g_state_watch_host_hits <= 4)
                fprintf(stderr,
                        "[STATE_WATCH_HOST_IGNORED] rip=0x%016" PRIXPTR
                        " ea=0x%016" PRIXPTR " count=%" PRIu64 "\n",
                        rip, g_state_watch_ea, g_state_watch_host_hits);
            return;
        }
        GPR_SNAPSHOT current;
        snapshot_regs(raw, &current);
        record_state_watchpoint_hit(&current);
        return;
    }

    if (is_breakpoint) {
        uintptr_t bp_address = rip - 1;

        if (g_sgm1_bp.installed && bp_address == g_sgm1_bp.address) {
            restore_breakpoint(&g_sgm1_bp);
            raw[REG_RIP] = (greg_t)bp_address;
            raw[REG_R8] = (greg_t)g_mut_sgm1_r8;
            raw[REG_RAX] = (greg_t)g_mut_sgm1_rax;
            fprintf(stderr, "[MUTATION] SGM1 caller=0x%016" PRIXPTR
                            " R8=0x%016" PRIX64 " RAX=0x%016" PRIX64 "\n",
                    bp_address, (uint64_t)raw[REG_R8],
                    (uint64_t)raw[REG_RAX]);
            ++g_mut_sgm_applied;
            tracer_resume_flags(raw);
            return;
        }

        if (g_sink_bp.installed && bp_address == g_sink_bp.address) {
            restore_breakpoint(&g_sink_bp);
            raw[REG_RIP] = (greg_t)bp_address;
            print_sink_snapshot(raw, bp_address);
            if (!g_single_step_disabled) tracer_resume_flags(raw);
            return;
        }

        if (g_single_step_after_bp.installed &&
            bp_address == g_single_step_after_bp.address) {
            restore_breakpoint(&g_single_step_after_bp);
            raw[REG_RIP] = (greg_t)bp_address;
            if (g_loop_trace_enabled && !g_loop_trace_done) {
                if (!g_loop_trace_fp) {
                    g_loop_trace_fp = fopen(g_loop_trace_path, "w");
                    if (!g_loop_trace_fp) g_loop_trace_fp = stderr;
                }
                const char* compact_env = getenv("LWK_LOOP_TRACE_COMPACT");
                g_loop_trace_compact = compact_env && *compact_env &&
                    strcmp(compact_env, "0") != 0;
                const char* value_env = getenv("LWK_LOOP_TRACE_WATCH_VALUE");
                g_loop_trace_value_watch_enabled = value_env && *value_env &&
                    strcmp(value_env, "0") != 0;
                g_loop_trace_value_watch = g_loop_trace_value_watch_enabled
                    ? strtoull(value_env, NULL, 0) : 0;
                g_loop_trace_value_watch_hits = 0;
                g_loop_trace_active = 1;
                g_loop_trace_prev_rip = bp_address;
                g_loop_trace_steps = 0;
                snapshot_regs(raw, &g_loop_trace_prev_state);
                g_loop_trace_has_prev = 1;
                raw[REG_EFL] |= (greg_t)0x100;
                tracer_claim_tf();
                fprintf(stderr, "[LOOP_TRACE_START] rip=0x%016" PRIXPTR
                                " rax=0x%016" PRIX64 " rsp=0x%016" PRIX64
                                " rflags=0x%016" PRIX64 "\n",
                        bp_address, (uint64_t)raw[REG_RAX],
                        (uint64_t)raw[REG_RSP], (uint64_t)raw[REG_EFL]);
                return;
            }
            g_single_step_after_active = 1;
            raw[REG_EFL] |= (greg_t)0x100;
            tracer_claim_tf();
            fprintf(stderr, "[SINGLE_STEP_AFTER_ARMED] before_rip=0x%016" PRIXPTR
                            " rax=0x%016" PRIX64 " rbx=0x%016" PRIX64
                            " rcx=0x%016" PRIX64 " rdx=0x%016" PRIX64
                            " rsi=0x%016" PRIX64 " rdi=0x%016" PRIX64
                            " rbp=0x%016" PRIX64 " r8=0x%016" PRIX64
                            " r9=0x%016" PRIX64 " r10=0x%016" PRIX64
                            " r11=0x%016" PRIX64 " r12=0x%016" PRIX64
                            " r13=0x%016" PRIX64 " r14=0x%016" PRIX64
                            " r15=0x%016" PRIX64
                            " rsp=0x%016" PRIX64 " rflags=0x%016" PRIX64
                            " next_transfer=one_instruction\n", bp_address,
                    (uint64_t)raw[REG_RAX], (uint64_t)raw[REG_RBX],
                    (uint64_t)raw[REG_RCX], (uint64_t)raw[REG_RDX],
                    (uint64_t)raw[REG_RSI], (uint64_t)raw[REG_RDI],
                    (uint64_t)raw[REG_RBP], (uint64_t)raw[REG_R8],
                    (uint64_t)raw[REG_R9], (uint64_t)raw[REG_R10],
                    (uint64_t)raw[REG_R11], (uint64_t)raw[REG_R12],
                    (uint64_t)raw[REG_R13], (uint64_t)raw[REG_R14],
                    (uint64_t)raw[REG_R15],
                    (uint64_t)raw[REG_RSP], (uint64_t)raw[REG_EFL]);
            if (getenv("LWK_LATE_SWBP_STACK")) {
                uintptr_t sp = (uintptr_t)raw[REG_RSP];
                fprintf(stderr, "[LATE_SWBP_STACK] rsp=0x%016" PRIXPTR, sp);
                for (unsigned i = 0; i < 32; ++i) {
                    uint64_t v = 0;
                    memcpy(&v, (const void*)(sp + i * 8), sizeof(v));
                    fprintf(stderr, " %016" PRIX64, v);
                }
                fprintf(stderr, "\n");
            }
            return;
        }

        if (g_start_bp.installed && bp_address == g_start_bp.address) {
            restore_breakpoint(&g_start_bp);
            raw[REG_RIP] = (greg_t)bp_address;

            GPR_SNAPSHOT current;
            snapshot_regs(raw, &current);
            current.rip = bp_address;
            g_prev_rip = bp_address;
            g_prev_regs = current;
            g_trace_active = 1;
            lwk_debug_flags_init(&g_debug_flags, current.rflags);
            lwk_debug_flags_set_tracer(&g_debug_flags, 1);
            g_debug_flags_initialized = 1;
            g_guest_tf_before_instruction =
                (guest_visible_rflags(&current) & LWK_X86_EFLAGS_TF) != 0;
            g_guest_tf_before_valid = 1;
            rktrace_emit_pre(&current);
            /* The normal trace starts at the candidate read, but an entry
             * trace must not decode that later instruction with entry regs. */
            if (g_start_bp.address == g_candidate_bp.address) {
                capture_candidate(&current);
                capture_state_snapshot(&current);
            }
            if (!g_trace_raw) prepare_current_instruction(bp_address, &current);
            if (g_cpuid_hwbp_count > 0) {
                /* A late-rooted trace (for example a Deep Search root opened
                 * on a post-driver worker thread) runs DriverEntry without TF,
                 * so it needs CPUID execute HWBPs until this breakpoint.
                 * From here TF handles CPUID; free the HW slots and restore
                 * the signal handler that deep_search_setup installed. */
                fprintf(stderr, "[PRE_TRACE_CPUID_RELEASE] rip=0x%016"
                                PRIXPTR " count=%u\n", bp_address,
                        g_cpuid_hwbp_count);
                release_cpuid_hwbp();
            }
            tracer_resume_flags(raw);
            if (g_df_enabled) deep_search_root_start(bp_address, raw);
            return;
        }

        if (g_candidate_bp.installed && bp_address == g_candidate_bp.address) {
            restore_breakpoint(&g_candidate_bp);
            raw[REG_RIP] = (greg_t)bp_address;

            GPR_SNAPSHOT current;
            snapshot_regs(raw, &current);
            current.rip = bp_address;
            /* Keep tracing after the first read so the hardware watchpoint
             * can observe a later state transition at the same slot. */
            if (g_trace_active) {
                capture_candidate(&current);
                capture_state_snapshot(&current);
                if (install_state_watchpoint(
                        current.gpr[4] + STATE_BASE_OFFSET + STATE_SELECTOR_OFFSET) != 0) {
                    fprintf(stderr, "DR0 watchpoint unavailable: %s\n", strerror(errno));
                }
                g_prev_rip = bp_address;
                g_prev_regs = current;
                if (!g_trace_raw) prepare_current_instruction(bp_address, &current);
                tracer_resume_flags(raw);
                return;
            }
            raw[REG_EFL] &= ~((greg_t)0x100);
            return;
        }
        return;
    }

    if (trap_code == TRAP_TRACE && g_loop_trace_active) {
        FILE* fp = g_loop_trace_fp ? g_loop_trace_fp : stderr;
        if (g_loop_trace_has_prev && g_loop_trace_prev_rip >= g_image_base &&
            g_loop_trace_prev_rip + 8 <= g_image_end) {
            const uint8_t* code = (const uint8_t*)g_loop_trace_prev_rip;
            size_t pos = 0;
            while (pos < 7 && (code[pos] == 0x66 || code[pos] == 0x67 ||
                               code[pos] == 0xf0 || code[pos] == 0xf2 ||
                               code[pos] == 0xf3 ||
                               (code[pos] >= 0x40 && code[pos] <= 0x4f)))
                ++pos;
            if (pos + 1 < 8 && code[pos] == 0x0f && code[pos + 1] == 0xa2) {
                ULONG leaf = (ULONG)g_loop_trace_prev_state.gpr[0];
                ULONG subleaf = (ULONG)g_loop_trace_prev_state.gpr[1];
                ULONG out[4] = {0, 0, 0, 0};
                cpuid_emu_for_rip(g_loop_trace_prev_rip, leaf, subleaf, out);
                raw[REG_RAX] = (greg_t)out[0];
                raw[REG_RBX] = (greg_t)out[1];
                raw[REG_RCX] = (greg_t)out[2];
                raw[REG_RDX] = (greg_t)out[3];
                ++g_cpuid_emu_count;
                fprintf(stderr,
                        "[LOOP_TRACE_CPUID] step=%" PRIu64
                        " rip=0x%016" PRIXPTR " leaf=0x%08X sub=0x%08X"
                        " -> eax=0x%08X ebx=0x%08X ecx=0x%08X edx=0x%08X\n",
                        g_loop_trace_steps, g_loop_trace_prev_rip, leaf,
                        subleaf, out[0], out[1], out[2], out[3]);
            }
        }
        if (g_loop_trace_value_watch_enabled && g_loop_trace_has_prev) {
            int post_hit = -1;
            int pre_hit = -1;
            for (unsigned gi = 0; gi < 16; ++gi) {
                uint64_t post_value = (uint64_t)raw[g_ucontext_regs[gi]];
                if (post_value == g_loop_trace_value_watch)
                    post_hit = (int)gi;
                if (g_loop_trace_prev_state.gpr[gi] ==
                    g_loop_trace_value_watch)
                    pre_hit = (int)gi;
            }
            if (post_hit >= 0 && pre_hit < 0 &&
                g_loop_trace_value_watch_hits < 32) {
                ++g_loop_trace_value_watch_hits;
                fprintf(stderr,
                        "[LOOP_TRACE_VALUE_HIT] step=%" PRIu64
                        " executed_rip=0x%016" PRIXPTR
                        " next_rip=0x%016" PRIX64 " reg=%s value=0x%016" PRIX64
                        " bytes=",
                        g_loop_trace_steps, g_loop_trace_prev_rip,
                        (uint64_t)raw[REG_RIP], g_reg_names[post_hit],
                        g_loop_trace_value_watch);
                const uint8_t* code =
                    (const uint8_t*)g_loop_trace_prev_rip;
                for (unsigned bi = 0; bi < 15; ++bi)
                    fprintf(stderr, "%02X", code[bi]);
                fprintf(stderr, "\n");
                fprintf(stderr, "[LOOP_TRACE_VALUE_PRE]");
                for (unsigned gi = 0; gi < 16; ++gi)
                    fprintf(stderr, " %s=0x%016" PRIX64, g_reg_names[gi],
                            g_loop_trace_prev_state.gpr[gi]);
                fprintf(stderr, "\n[LOOP_TRACE_VALUE_POST]");
                for (unsigned gi = 0; gi < 16; ++gi)
                    fprintf(stderr, " %s=0x%016" PRIX64, g_reg_names[gi],
                            (uint64_t)raw[g_ucontext_regs[gi]]);
                fprintf(stderr, "\n");
            }
        }
        if (g_loop_trace_compact) {
            fprintf(fp, "%llX\n",
                    (unsigned long long)(g_loop_trace_prev_rip - g_image_base));
        } else {
            fprintf(fp,
                    "%llX eff=%016" PRIX64 " rax=%016" PRIX64 " rbx=%016" PRIX64
                    " rcx=%016" PRIX64 " rdx=%016" PRIX64 " rsi=%016" PRIX64
                    " rdi=%016" PRIX64 " rbp=%016" PRIX64 " rsp=%016" PRIX64
                    " r8=%016" PRIX64 " r9=%016" PRIX64 " r10=%016" PRIX64
                    " r11=%016" PRIX64 " r12=%016" PRIX64 " r13=%016" PRIX64
                    " r14=%016" PRIX64 " r15=%016" PRIX64 " next=%016" PRIX64 "\n",
                    (unsigned long long)(g_loop_trace_prev_rip - g_image_base),
                    (uint64_t)raw[REG_EFL],
                    (uint64_t)raw[REG_RAX], (uint64_t)raw[REG_RBX],
                    (uint64_t)raw[REG_RCX], (uint64_t)raw[REG_RDX],
                    (uint64_t)raw[REG_RSI], (uint64_t)raw[REG_RDI],
                    (uint64_t)raw[REG_RBP], (uint64_t)raw[REG_RSP],
                    (uint64_t)raw[REG_R8], (uint64_t)raw[REG_R9],
                    (uint64_t)raw[REG_R10], (uint64_t)raw[REG_R11],
                    (uint64_t)raw[REG_R12], (uint64_t)raw[REG_R13],
                    (uint64_t)raw[REG_R14], (uint64_t)raw[REG_R15],
                    (uint64_t)raw[REG_RIP]);
        }
        snapshot_regs(raw, &g_loop_trace_prev_state);
        g_loop_trace_has_prev = 1;
        g_loop_trace_prev_rip = (uintptr_t)raw[REG_RIP];
        ++g_loop_trace_steps;
        if (g_loop_trace_steps >= g_loop_trace_limit ||
            !g_loop_trace_prev_rip ||
            g_loop_trace_prev_rip < g_image_base ||
            g_loop_trace_prev_rip >= g_image_end) {
            loop_trace_stop(raw, g_loop_trace_steps >= g_loop_trace_limit
                                    ? "limit" : "left_image");
            return;
        }
        raw[REG_EFL] |= (greg_t)0x100;
        return;
    }
    if (trap_code == TRAP_TRACE && g_single_step_after_active) {
        GPR_SNAPSHOT current;
        snapshot_regs(raw, &current);
        fprintf(stderr, "[SINGLE_STEP_AFTER] rip=0x%016" PRIXPTR
                        " rax=0x%016" PRIX64 " rcx=0x%016" PRIX64
                        " rdx=0x%016" PRIX64 " rsp=0x%016" PRIX64
                        " rflags=0x%016" PRIX64 "\n",
                current.rip, current.gpr[0], current.gpr[1], current.gpr[2],
                current.gpr[4], current.rflags);
        g_single_step_after_active = 0;
        raw[REG_EFL] &= ~((greg_t)0x100);
        db_oracle_log("BRANCH_SINGLE_STEP_AFTER", signal_number, info, raw,
                      g_guest_tf_before_instruction, 0, 0);
        return;
    }
    if (trap_code == TRAP_TRACE && !g_trace_active) {
        raw[REG_EFL] &= ~((greg_t)0x100);
        db_oracle_log("BRANCH_TRACE_INACTIVE", signal_number, info, raw,
                      g_guest_tf_before_instruction, 0, 0);
        return;
    }
    if (trap_code != TRAP_TRACE || !g_trace_active) {
        db_oracle_log("BRANCH_NON_TRACE_OR_INACTIVE", signal_number, info, raw,
                      g_guest_tf_before_instruction, 0, 0);
        return;
    }
    STEP_PROFILE_MARK(STEP_PROFILE_DISPATCH);

    GPR_SNAPSHOT current;
    snapshot_regs(raw, &current);
    /* LWK_RDTSC_PIN: the instruction that just retired is g_prev_rip.  When it
     * was `0F 31` (rdtsc), replace the EDX:EAX result before the guest resumes,
     * so every traced read returns the same counter value. */
    if (g_rdtsc_pin_enabled && g_prev_rip &&
        g_prev_rip >= g_image_base &&
        g_prev_rip + 2 <= g_image_end) {
        const uint8_t* retired = (const uint8_t*)g_prev_rip;
        if (retired[0] == 0x0F && retired[1] == 0x31) {
            const uint64_t pin = g_rdtsc_pin_value;
            raw[REG_RAX] = (greg_t)(uint32_t)pin;
            raw[REG_RDX] = (greg_t)(uint32_t)(pin >> 32);
            current.gpr[0] = (uint64_t)(uint32_t)pin;   /* RAX */
            current.gpr[2] = (uint64_t)(uint32_t)(pin >> 32); /* RDX */
            ++g_rdtsc_pin_hits;
            if (g_rdtsc_pin_hits <= 8)
                fprintf(stderr, "[RDTSC_PIN] at_rip=0x%016" PRIXPTR
                                " value=0x%016" PRIX64 " hit=%llu\n",
                        g_prev_rip, pin,
                        (unsigned long long)g_rdtsc_pin_hits);
        }
    }
    if (g_prev_rip && g_prev_rip >= g_image_base &&
        g_prev_rip + 2 <= g_image_end) {
        const uint8_t* retired = (const uint8_t*)g_prev_rip;
        if (retired[0] == 0x0F && retired[1] == 0xA2) {
            /* gpr[] uses x86 encoding order: 0=RAX, 1=RCX, 2=RDX, 3=RBX. */
            ULONG leaf = (ULONG)g_prev_regs.gpr[0];
            ULONG subleaf = (ULONG)g_prev_regs.gpr[1];
            ULONG out[4] = {0, 0, 0, 0};
            cpuid_emu_for_rip(g_prev_rip, leaf, subleaf, out);
            raw[REG_RAX] = (greg_t)out[0];
            raw[REG_RBX] = (greg_t)out[1];
            raw[REG_RCX] = (greg_t)out[2];
            raw[REG_RDX] = (greg_t)out[3];
            current.gpr[0] = out[0]; /* RAX */
            current.gpr[3] = out[1]; /* RBX */
            current.gpr[1] = out[2]; /* RCX */
            current.gpr[2] = out[3]; /* RDX */
            ++g_cpuid_emu_count;
            cpuid_emu_note(g_prev_rip);
            if (g_cpuid_emu_count <= 16)
                fprintf(stderr, "[CPUID_EMU] trace rip=0x%016" PRIXPTR
                                " leaf=0x%08X sub=0x%08X -> eax=0x%08X"
                                " ebx=0x%08X ecx=0x%08X edx=0x%08X\n",
                        g_prev_rip, leaf, subleaf,
                        out[0], out[1], out[2], out[3]);
        }
    }
    db_loop_log(&current);
    if (g_trace_ignore_async.state == TRACE_IGNORE_IN_REGION &&
        !g_env_trace_ignore_transparent) {
        /* A guest-owned #DB is virtualized while the HWBP owns this epoch. */
        ++g_trace_ignore_in_region_trap_trace;
        ++g_trace_ignore_in_region_guest_db;
        raw[REG_EFL] &= ~((greg_t)LWK_X86_EFLAGS_TF);
        lwk_debug_flags_set_tracer(&g_debug_flags, 0);
        /* Do not execute the guest #DB dispatcher in the skipped region. */
        return;
    }
    int popfq_pending = g_pending_popfq_width != 0;
    int guest_tf_token_valid = g_guest_tf_before_valid;
    int guest_tf_before = guest_tf_token_valid
        ? g_guest_tf_before_instruction
        : ((guest_visible_rflags(&current) & LWK_X86_EFLAGS_TF) != 0);
    /* Consume the completed-instruction token exactly once. */
    g_guest_tf_before_valid = 0;
    observe_guest_debug_flags(raw, &current);
    trace_ignore_debug_snapshot(IGNDBG_TRAP_POST_OBSERVE_FLAGS,
                                 signal_number, info, raw,
                                 guest_tf_before,
                                 (current.rflags & LWK_X86_EFLAGS_TF) != 0, 0);
    /* Reconcile the current trap state before sourcing guest-visible flags.
     * Otherwise PUSHFQ emulation can consume a stale logical flag image. */
    if (virtualize_resume_sensitive_instruction((ucontext_t*)context_ptr)) {
        audit.expected_stack_write = 1;
        g_guest_tf_before_instruction =
            (lwk_debug_flags_guest_visible(&g_debug_flags) &
             LWK_X86_EFLAGS_TF) != 0;
        g_guest_tf_before_valid = 1;
        return;
    }
    STEP_PROFILE_MARK(STEP_PROFILE_CLASSIFY);
    int tracer_trap = 0;
    int guest_trap = 0;
    uint64_t guest_dr6 = lwk_debug_flags_note_trap(
        &g_debug_flags, current.rflags, &tracer_trap, &guest_trap);
    if (popfq_pending)
        guest_tf_before = g_pending_popfq_guest_tf_before;
    tracer_trap = !g_single_step_disabled &&
                  (current.rflags & LWK_X86_EFLAGS_TF) != 0;
    guest_trap = guest_tf_before;
    if (!guest_trap) guest_dr6 &= ~LWK_X86_DR6_BS;
    db_oracle_log("CLASSIFIED", signal_number, info, raw, guest_tf_before,
                  tracer_trap, guest_trap);
    trace_ignore_debug_snapshot(IGNDBG_TRAP_CLASSIFIED, signal_number, info,
                                 raw, guest_tf_before, tracer_trap, guest_trap);
    trace_ignore_debug_snapshot(IGNDBG_TRAP_POST_NOTE_TRAP, signal_number, info,
                                 raw, guest_tf_before, tracer_trap, guest_trap);
    int allow_exit_now = 0;
    if (trap_code == TRAP_TRACE && !guest_trap && g_trace_allow_active >= 0)
        allow_exit_now = trace_allow_exit_check((uintptr_t)raw[REG_RIP]);
    /* Step-over: a retired call means the callee is about to run.  Skip it --
     * do not record its first instruction, run it natively, and resume at its
     * return address.  The call instruction itself was recorded by the previous
     * trap. */
    if (!allow_exit_now && trap_code == TRAP_TRACE && !guest_trap &&
        g_trace_allow_step_over && g_trace_allow_active >= 0 &&
        !g_trace_allow_stepping_over && g_prev_rip) {
        uintptr_t ret_addr = 0;
        if (bp_slot_free() > 0 &&
            allow_step_over_call_return(g_prev_rip,
                                        (uintptr_t)current.gpr[4], &ret_addr)) {
            int fd = open_allow_return_hwbp(ret_addr,
                                            (pid_t)syscall(SYS_gettid));
            if (fd >= 0) {
                (void)bp_slot_acquire("allow_step_over", 0);
                g_trace_allow_return_fd = fd;
                g_trace_allow_return_addr = ret_addr;
                g_trace_allow_stepping_over = 1;
                fprintf(stderr, "[ALLOW_STEP_OVER] call=0x%016" PRIXPTR
                                " target=0x%016" PRIXPTR
                                " ret=0x%016" PRIXPTR " rsp=0x%016" PRIX64 "\n",
                        g_prev_rip, current.rip, ret_addr,
                        (uint64_t)current.gpr[4]);
                g_single_step_disabled = 1;
                g_trace_active = 0;
                lwk_debug_flags_set_tracer(&g_debug_flags, 0);
                raw[REG_EFL] &= ~((greg_t)LWK_X86_EFLAGS_TF);
                g_prev_rip = current.rip;
                g_prev_regs = current;
                return;
            }
        }
    }
    int ignore_pair_index = -1;
    if (trap_code == TRAP_TRACE && !guest_trap &&
        g_trace_ignore_configured &&
        g_trace_ignore_async.state == TRACE_IGNORE_IDLE) {
        for (unsigned i = 0; i < g_trace_ignore_pair_count; ++i) {
            if (g_trace_ignore_pairs[i].start_rip == current.rip) {
                ignore_pair_index = (int)i;
                break;
            }
        }
    }
    if (ignore_pair_index >= 0) {
        TRACE_IGNORE_PAIR* ignore_pair = &g_trace_ignore_pairs[ignore_pair_index];
        /* Open the exit HWBP on demand: only one debug slot is held at a time,
         * so any number of start->exit pairs can be configured. */
        int exit_fd = ignore_pair->fd;
        if (exit_fd < 0) {
            exit_fd = open_execute_hwbp(ignore_pair->end_rip,
                                        (pid_t)syscall(SYS_gettid));
            ignore_pair->fd = exit_fd;
        }
        if (exit_fd >= 0 &&
            ioctl(exit_fd, PERF_EVENT_IOC_ENABLE, 0) == 0) {
            g_trace_ignore_region.start_rip = ignore_pair->start_rip;
            g_trace_ignore_region.end_rip = ignore_pair->end_rip;
            g_trace_ignore_fd = exit_fd;
            g_trace_ignore_active_pair = ignore_pair_index;
            g_trace_ignore_debug_capture =
                !g_env_trace_ignore_transparent;
            trace_ignore_debug_snapshot(IGNDBG_ENTRY_PRE, signal_number, info,
                                         raw, guest_tf_before, tracer_trap,
                                         guest_trap);
            rktrace_observe_frame14(&current);
            g_prev_rip = current.rip;
            g_prev_regs = current;
            ++g_trace_ignore_async.epoch;
            trace_ignore_set_state(TRACE_IGNORE_IN_REGION,
                                   IGNORE_WRITE_HEAD_A_ENTER, current.rip);
            g_trace_ignore_async.entry_hits++;
            g_trace_ignore_region.active = 1;
            ++g_trace_ignore_region.enter_count;
            g_trace_ignore_async.trace_active_before = g_trace_active;
            g_trace_active = 0;
            if (!g_env_trace_ignore_transparent) {
                raw[REG_EFL] &= ~((greg_t)LWK_X86_EFLAGS_TF);
                lwk_debug_flags_set_tracer(&g_debug_flags, 0);
                trace_ignore_debug_snapshot(IGNDBG_ENTRY_POST, signal_number, info,
                                             raw, guest_tf_before, 0, guest_trap);
                fprintf(stderr, "[TRACE_IGNORE_ENTRY] rip=0x%016" PRIXPTR
                                " to=0x%016" PRIXPTR
                                " source=TRAP_TRACE tf_before=1 tf_after=0"
                                " round=%" PRIu64 "\n",
                        current.rip, g_trace_ignore_region.end_rip,
                        g_trace_ignore_region.enter_count);
                return;
            }
            trace_ignore_debug_snapshot(IGNDBG_ENTRY_POST, signal_number, info,
                                         raw, guest_tf_before, tracer_trap, guest_trap);
            fprintf(stderr, "[TRACE_IGNORE_ENTRY] rip=0x%016" PRIXPTR
                            " to=0x%016" PRIXPTR
                            " source=TRAP_TRACE transparent=1 round=%" PRIu64 "\n",
                    current.rip, g_trace_ignore_region.end_rip,
                    g_trace_ignore_region.enter_count);
        } else {
            if (exit_fd >= 0)
                (void)ioctl(exit_fd, PERF_EVENT_IOC_DISABLE, 0);
            fprintf(stderr, "[TRACE_IGNORE_ARM_FAIL] start=0x%016" PRIXPTR
                            " exit=0x%016" PRIXPTR " errno=%d\n",
                    ignore_pair->start_rip, ignore_pair->end_rip, errno);
        }
    }
    if (diagnostic_trace_enabled()) fprintf(stderr, "[TF_DB_CLASSIFY] trap_rip=0x%016" PRIXPTR
                    " instruction_rip=0x%016" PRIXPTR
                    " dr6_bs=%d guest_tf_before=%d logical_after=0x%016" PRIX64
                    " raw_after=0x%016" PRIX64 " owner=%s guest_dispatch=%s\n",
            current.rip, g_prev_rip, (guest_dr6 & LWK_X86_DR6_BS) != 0,
            guest_tf_before, lwk_debug_flags_guest_visible(&g_debug_flags), current.rflags,
            tracer_trap && guest_trap ? "TRACER|GUEST" :
            tracer_trap ? "TRACER" : guest_trap ? "GUEST" : "NONE",
            guest_trap ? "yes" : "no");
    if (guest_trap) {
        g_guest_db_pending = 1;
        ++g_guest_db_count;
        if (g_guest_db_count == 1 || (g_guest_db_count % 100000) == 0)
            fprintf(stderr, "[GUEST_DEBUG_TRAP] count=%" PRIu64
                            " rip=0x%016" PRIXPTR
                            " tracer_owned=%d guest_owned=%d logical_dr6=0x%016" PRIX64 "\n",
                    g_guest_db_count, current.rip, tracer_trap, guest_trap, guest_dr6);
        if (g_env_leak_trace && g_image_base &&
            current.rip >= g_image_base + UINT64_C(0x31B0000) &&
            current.rip <= g_image_base + UINT64_C(0x31B0AA3)) {
            fprintf(stderr,
                    "[LEAK_DB_STATE] rip=0x%016" PRIXPTR
                    " raw_flags=0x%016" PRIX64
                    " guest_flags=0x%016" PRIX64
                    " rcx=0x%016" PRIX64 " rdx=0x%016" PRIX64
                    " r9=0x%016" PRIX64 " r15=0x%016" PRIX64
                    " rsp=0x%016" PRIX64
                    " stack0=0x%016" PRIX64 " stack8=0x%016" PRIX64
                    " stack10=0x%016" PRIX64 " step=%" PRIu64 "\n",
                    current.rip, (uint64_t)current.rflags,
                    lwk_debug_flags_guest_visible(&g_debug_flags),
                    (uint64_t)current.gpr[1],  /* RCX */
                    (uint64_t)current.gpr[2],  /* RDX */
                    (uint64_t)current.gpr[9],  /* R9 */
                    (uint64_t)current.gpr[15], /* R15 */
                    (uint64_t)current.gpr[4],  /* RSP */
                    load_memory_value((uintptr_t)current.gpr[4], 8),
                    load_memory_value((uintptr_t)current.gpr[4] + 8, 8),
                    load_memory_value((uintptr_t)current.gpr[4] + 0x10, 8),
                    g_p33_step);
        }
    }
    if (db_causal_diagnostics_enabled())
        fprintf(stderr,
                "[DB_CAUSAL] trap_rip=0x%016" PRIXPTR
                " completed_rip=0x%016" PRIXPTR
                " token_valid=%d completed_guest_tf=%d"
                " logical_now=0x%016" PRIX64
                " physical_now=0x%016" PRIX64
                " tracer_mask=0x%016" PRIX64
                " db_pending=%d guest_db_due=%d\n",
                current.rip, g_prev_rip, guest_tf_token_valid,
                guest_tf_before,
                lwk_debug_flags_guest_visible(&g_debug_flags),
                (uint64_t)current.rflags,
                g_debug_flags.tracer_forced_mask,
                g_guest_db_pending, guest_trap);
    trace_ignore_debug_snapshot(IGNDBG_TRAP_BEFORE_GUEST_DB, signal_number,
                                 info, raw, guest_tf_before, tracer_trap,
                                 guest_trap);
    if (g_prev_rip && g_prev_rip >= g_image_base && g_prev_rip < g_image_end &&
        g_cpuid_log_count < 256) {
        const uint8_t* pc = (const uint8_t*)g_prev_rip;
        if (pc[0] == 0x0F && pc[1] == 0xA2) {
            ++g_cpuid_log_count;
            fprintf(stderr, "[CPUID_EXEC] rip=0x%016" PRIXPTR
                            " leaf=0x%08X sub=0x%08X -> eax=0x%08X ebx=0x%08X"
                            " ecx=0x%08X edx=0x%08X\n",
                    g_prev_rip, (uint32_t)g_prev_regs.gpr[0], (uint32_t)g_prev_regs.gpr[1],
                    (uint32_t)current.gpr[0], (uint32_t)current.gpr[3],
                    (uint32_t)current.gpr[1], (uint32_t)current.gpr[2]);
        }
    }
    STEP_PROFILE_MARK(STEP_PROFILE_TRAP_BOOKKEEPING);
    if (!allow_exit_now) rktrace_emit_pre(&current);
    STEP_PROFILE_MARK(STEP_PROFILE_RKTRACE_EMIT);
    trace_local_rcx_chain(&current);    trace_ignore_debug_snapshot(IGNDBG_TRAP_BEFORE_EMIT, signal_number, info,
                                 raw, guest_tf_before, tracer_trap, guest_trap);
    STEP_PROFILE_MARK(STEP_PROFILE_LOCAL_CHAIN);
    GUEST_DB_RESULT guest_db_result = GUEST_DB_NOT_APPLICABLE;
    int model_gap_consumed = 0;
    if (guest_trap) {
        guest_db_result = deliver_guest_db_and_return(ctx, &current, tracer_trap);
        if (db_causal_diagnostics_enabled())
            fprintf(stderr,
                    "[DB_RESUME] dispatch_result=%d resume_rip=0x%016" PRIXPTR
                    " logical_resume=0x%016" PRIX64
                    " physical_resume=0x%016" PRIX64
                    " next_guest_tf_token=%d token_valid=%d\n",
                    guest_db_result, (uintptr_t)raw[REG_RIP],
                    lwk_debug_flags_guest_visible(&g_debug_flags),
                    (uint64_t)raw[REG_EFL],
                    (lwk_debug_flags_guest_visible(&g_debug_flags) &
                     LWK_X86_EFLAGS_TF) != 0,
                    g_guest_tf_before_valid);
        if (guest_db_result == GUEST_DB_HANDLED) {
            /* The guest #DB handler set the resume RIP.  If that instruction is
             * a PUSHFQ, virtualize it before returning so tracer TF cannot leak
             * into guest-visible stack data. */
            if (virtualize_resume_sensitive_instruction(ctx))
                audit.expected_stack_write = 1;
            g_guest_tf_before_instruction =
                (lwk_debug_flags_guest_visible(&g_debug_flags) &
                 LWK_X86_EFLAGS_TF) != 0;
            g_guest_tf_before_valid = 1;
            return;
        }
        if (guest_db_result == GUEST_DB_UNHANDLED) {
            /* The dispatcher returned LWK_EXCEPTION_DISPATCH_UNSUPPORTED: our
             * runtime cannot model the guest #DB handler.  That is a MODEL GAP,
             * not an architecturally unhandled exception.  Guest TF was already
             * consumed at #DB entry, so the tracer can keep single-stepping the
             * continuation instead of letting it run natively and disappear
             * from the trace.  Fall through to the normal resume path. */
            g_guest_db_pending = 0;
            g_guest_tf_before_valid = 0;
            model_gap_consumed = 1;
            fprintf(stderr,
                    "[GUEST_DB_MODEL_GAP_CONTINUE] rip=0x%016" PRIXPTR
                    " raw=0x%016" PRIX64 " logical=0x%016" PRIX64
                    " tracer_tf=1 consume=%d\n",
                    (uintptr_t)raw[REG_RIP], (uint64_t)raw[REG_EFL],
                    lwk_debug_flags_guest_visible(&g_debug_flags),
                    model_gap_consumed);
        }
    }
    /* The unmodeled guest #DB is consumed once: do not re-classify the guest's
     * own TF as a fresh guest #DB on every following instruction.  Keep the
     * guest's architectural TF untouched and let the tracer step transparently;
     * LWK_GUEST_DB_CONSUME_TF controls whether the logical TF is cleared. */
    g_guest_tf_before_instruction = model_gap_consumed ? 0 :
        (lwk_debug_flags_guest_visible(&g_debug_flags) & LWK_X86_EFLAGS_TF) != 0;
    g_guest_tf_before_valid = 1;
    if (virtualize_resume_sensitive_instruction(ctx)) {
        audit.expected_stack_write = 1;
        return;
    }
    STEP_PROFILE_MARK(STEP_PROFILE_GUEST_DB);
    if (current.rip >= g_image_base + UINT64_C(0x2D51F90) &&
        current.rip <= g_image_base + UINT64_C(0x2D51FC0)) {
        fprintf(stderr, "[P0_WINDOW] rip=0x%016" PRIXPTR
                        " rax=0x%016" PRIX64 " rcx=0x%016" PRIX64
                        " rdx=0x%016" PRIX64 " r8=0x%016" PRIX64
                        " r9=0x%016" PRIX64 " rsp=0x%016" PRIX64
                        " rflags=0x%016" PRIX64 "\n",
                current.rip, current.gpr[0], current.gpr[1], current.gpr[2],
                current.gpr[8], current.gpr[9], current.gpr[4],
                current.rflags);
    }
    if (current.rip == g_image_base + UINT64_C(0x25BD776)) {
        uintptr_t rsp = (uintptr_t)current.gpr[4];
        fprintf(stderr, "[POST_DIVERGENCE_CANDIDATE] rip=0x%016" PRIXPTR
                        " rsp=0x%016" PRIXPTR
                        " r12=0x%016" PRIX64 " r13=0x%016" PRIX64
                        " r14=0x%016" PRIX64 " r15=0x%016" PRIX64
                        " slot60=0x%016" PRIX64
                        " slot68=0x%016" PRIX64
                        " slot70=0x%016" PRIX64
                        " slot78=0x%016" PRIX64 "\n",
                current.rip, rsp, current.gpr[12], current.gpr[13],
                current.gpr[14], current.gpr[15],
                load_memory_value(rsp + 0x60, 8),
                load_memory_value(rsp + 0x68, 8),
                load_memory_value(rsp + 0x70, 8),
                load_memory_value(rsp + 0x78, 8));
    }
    if (g_env_local_sink_trace &&
        current.rip == g_image_base + UINT64_C(0x25BC0C0)) {
        uintptr_t rsp = (uintptr_t)current.gpr[4];
        ++g_local_sink_c0_occurrences;
        fprintf(stderr, "[LOCAL_SINK_C0] occurrence=%u rsp=0x%016" PRIXPTR
                        " slotE8=0x%016" PRIX64 " slot164=0x%016" PRIX64
                        " rax=0x%016" PRIX64 " rcx=0x%016" PRIX64
                        " r8=0x%016" PRIX64 " rdi=0x%016" PRIX64 "\n",
                g_local_sink_c0_occurrences, rsp,
                load_memory_value(rsp + 0xE8, 8),
                load_memory_value(rsp + 0x164, 8),
                current.gpr[0], current.gpr[1], current.gpr[8], current.gpr[7]);
        if (g_local_sink_c0_occurrences == 2) {
            /* The sink slot is 0x570 bytes below the C0 frame. */
            g_critical_ea = rsp - 0x570;
            g_tracked_cell_ea = g_critical_ea;
            stack_write_trace_enable();
            fprintf(stderr, "[LOCAL_SINK_WRITE_WATCH] ea=0x%016" PRIXPTR "\n",
                    g_critical_ea);
        }
    }
    if (g_prev_rip)
        log_rsp_edge(&g_prev_regs, &current);
    if (current.rip == g_image_base + UINT64_C(0x2F5FA4C)) {
        fprintf(stderr, "[NATIVE_COMPARE] rip=0x%016" PRIXPTR
                        " rsp=0x%016" PRIX64
                        " rax=0x%016" PRIX64 " rbx=0x%016" PRIX64
                        " rcx=0x%016" PRIX64 " rdx=0x%016" PRIX64
                        " r8=0x%016" PRIX64 " r9=0x%016" PRIX64
                        " r10=0x%016" PRIX64 " r11=0x%016" PRIX64
                        " r12=0x%016" PRIX64 " r13=0x%016" PRIX64
                        " r14=0x%016" PRIX64 " r15=0x%016" PRIX64
                        " rflags=0x%016" PRIX64 "\n",
                current.rip, current.gpr[4], current.gpr[0], current.gpr[3],
                current.gpr[1], current.gpr[2], current.gpr[8], current.gpr[9],
                current.gpr[10], current.gpr[11], current.gpr[12], current.gpr[13],
                current.gpr[14], current.gpr[15], current.rflags);
    }
    STEP_PROFILE_MARK(STEP_PROFILE_FIXED_RIP_DIAG);
    snapshot_regs(raw, &current);
    if (g_env_route_trace &&
        current.rip >= g_image_base + UINT64_C(0x2E7D5F9) &&
        current.rip <= g_image_base + UINT64_C(0x2E7D64D) &&
        current.gpr[15] != g_prev_regs.gpr[15]) {
        fprintf(stderr,
                "[ROUTE_R15_CHANGE] step=%" PRIu64
                " rip=0x%016" PRIXPTR " prev_rip=0x%016" PRIXPTR
                " r15=0x%016" PRIX64 " prev_r15=0x%016" PRIX64
                " bit54=%u prev_bit54=%u\n",
                g_p33_step, current.rip, g_prev_rip,
                current.gpr[15], g_prev_regs.gpr[15],
                (unsigned)((current.gpr[15] >> 54) & 1u),
                (unsigned)((g_prev_regs.gpr[15] >> 54) & 1u));
    }
    if (g_env_route_trace &&
        current.rip == TARGET_VA(route_r15_bt_rva)) {
        fprintf(stderr,
                "[ROUTE_R15_BT] step=%" PRIu64
                " rip=0x%016" PRIXPTR " prev_rip=0x%016" PRIXPTR
                " r15=0x%016" PRIX64 " prev_r15=0x%016" PRIX64
                " bit54=%u prev_bit54=%u rflags=0x%016" PRIX64 "\n",
                g_p33_step, current.rip, g_prev_rip,
                current.gpr[15], g_prev_regs.gpr[15],
                (unsigned)((current.gpr[15] >> 54) & 1u),
                (unsigned)((g_prev_regs.gpr[15] >> 54) & 1u),
                current.rflags);
    }
    if (current.rip == g_image_base +
                       g_target_profile.continuation_writer_rva)
        print_continuation_writer_enter(&current);
    apply_sgm_mutation(raw, current.rip);
    apply_bcd_source_mutation(raw, current.rip);
    apply_cookie_jcc_mutation(raw, current.rip);
    apply_reg_at_mutation(raw, current.rip);
    force_one_predicate(raw, current.rip);
    if (g_env_force_reducer_inputs &&
        current.rip == g_image_base + UINT64_C(0x2F606DF)) {
        raw[REG_RDI] = (raw[REG_RDI] & ~((greg_t)0xFF)) | 1;
        fprintf(stderr, "[REDUCER_INPUT_INTERVENTION] dil=1\n");
    }
    if (g_mut_route_r15_bit54 &&
        current.rip == TARGET_VA(route_r15_bt_rva) &&
        g_mut_route_r15_applied == 0) {
        raw[REG_R15] |= (greg_t)(UINT64_C(1) << 54);
        ++g_mut_route_r15_applied;
        fprintf(stderr, "[MUTATION] route R15.bit54=1 before BT rip=0x%016" PRIXPTR "\n",
                current.rip);
    }
    snapshot_regs(raw, &current);
    intervene_state_bit62(&current);
    intervene_reducer_inputs(&current);
    STEP_PROFILE_MARK(STEP_PROFILE_SNAPSHOT_MUTATE);
    if (current.rip == g_image_base + UINT64_C(0x2F606B2)) {
        uint8_t slots[4] = {0};
        slots[0] = *(const uint8_t*)(current.gpr[4] + 0x08);
        slots[1] = *(const uint8_t*)(current.gpr[4] + 0x30);
        slots[2] = *(const uint8_t*)(current.gpr[4] + 0x48);
        slots[3] = (uint8_t)(current.gpr[7] & 0xFFu);
        fprintf(stderr, "[PREDICATE_REDUCER] rsp08=%u rsp30=%u rsp48=%u"
                        " dil=%u r13b=%u\n", slots[0], slots[1], slots[2],
                slots[3], (unsigned)(current.gpr[13] & 0xFFu));
    }
    if (current.rip == g_image_base + UINT64_C(0x2F606F3)) {
        fprintf(stderr, "[PREDICATE_REDUCER_RESULT] al=%u rsp18=%u\n",
                (unsigned)(current.gpr[0] & 0xFFu),
                (unsigned)(*(const uint8_t*)(current.gpr[4] + 0x18)));
    }
    if (current.rip >= g_image_base + UINT64_C(0x2F606DF) &&
        current.rip <= g_image_base + UINT64_C(0x2F606F3)) {
        fprintf(stderr, "[REDUCER_STEP] rip=0x%016" PRIXPTR
                        " al=%u rsp08=%u rsp18=%u rsp30=%u rsp48=%u dil=%u\n",
                current.rip, (unsigned)(current.gpr[0] & 0xFFu),
                (unsigned)(*(const uint8_t*)(current.gpr[4] + 0x08)),
                (unsigned)(*(const uint8_t*)(current.gpr[4] + 0x18)),
                (unsigned)(*(const uint8_t*)(current.gpr[4] + 0x30)),
                (unsigned)(*(const uint8_t*)(current.gpr[4] + 0x48)),
                (unsigned)(current.gpr[7] & 0xFFu));
    }
    if (g_prev_rip == g_image_base + UINT64_C(0x2D782C6)) {
        fprintf(stderr, "[STATE_SINK] step=%" PRIu64
                        " pre_rax=0x%016" PRIX64
                        " pre_rdx=0x%016" PRIX64
                        " pre_r14=0x%016" PRIX64
                        " post_rax=0x%016" PRIX64
                        " post_rdx=0x%016" PRIX64
                        " post_r14=0x%016" PRIX64 "\n",
                g_p33_step, g_prev_regs.gpr[0], g_prev_regs.gpr[2],
                g_prev_regs.gpr[14], current.gpr[0], current.gpr[2],
                current.gpr[14]);
    }
    if (g_prev_rip)
        log_d49_root_rip(&g_prev_regs);
    if (g_prev_rip == g_image_base + 0x2F7D0A4)
        fprintf(stderr, "[KUSER_VALUE] offset=0x320 value=0x%016" PRIX64 "\n",
                current.gpr[8]);
    if (g_prev_rip == g_image_base + 0x2F7D7F7)
        fprintf(stderr, "[KUSER_VALUE] offset=0x004 value=0x%08" PRIX64 "\n",
                current.gpr[9] & 0xFFFFFFFFu);
    {
        static int wv_init = 0;
        static uint64_t wv_target = 0;
        static int wv_logged = 0;
        if (!wv_init) {
            const char* wv = getenv("LWK_WATCH_VAL");
            wv_target = wv ? strtoull(wv, NULL, 0) : 0;
            wv_init = 1;
        }
        if (wv_target && wv_logged < 32) {
            for (unsigned r = 0; r < 16; ++r) {
                uint64_t now = (uint64_t)current.gpr[r];
                uint64_t prev = (uint64_t)g_prev_regs.gpr[r];
                if ((uint32_t)now == (uint32_t)wv_target &&
                    (uint32_t)prev != (uint32_t)wv_target) {
                    fprintf(stderr, "[WATCH_VAL] step=%" PRIu64
                                    " rip=0x%016" PRIXPTR " reg=%s"
                                    " value=0x%016" PRIX64
                                    " prev_rip=0x%016" PRIXPTR "\n",
                            g_p33_step, current.rip, g_reg_names[r], now,
                            g_prev_rip);
                    ++wv_logged;
                }
            }
        }
    }
    STEP_PROFILE_MARK(STEP_PROFILE_FIXED_RIP_DIAG);
    capture_kuser_step(&current);
    observe_entry_pointer_provenance(&current);
    STEP_PROFILE_MARK(STEP_PROFILE_PROVENANCE);
    if (g_host_image_base && current.rip >= g_host_image_base &&
        current.rip < g_host_image_base + (g_image_end - g_image_base))
        ++g_executed_host_image_rips;
    if (g_image_base && current.rip >= g_image_base && current.rip < g_image_end)
        ++g_executed_guest_image_rips;
    if (g_host_image_base) {
        uintptr_t host_end = g_host_image_base + (g_image_end - g_image_base);
        for (unsigned r = 0; r < 16; ++r) {
            uintptr_t value = (uintptr_t)current.gpr[r];
            /* Region lookups are pure and only consumed by the two leak
             * checks below, so they run only for a register the previous
             * instruction actually rewrote into a pointer-sized value.  The
             * region table is large (hundreds of entries late in the run), so
             * scanning it for all 16 registers dominates the per-step cost. */
            if (g_prev_rip && value != (uintptr_t)g_prev_regs.gpr[r] &&
                instruction_materializes_pointer(g_prev_rip)) {
                const LwkGuestRegion* host_region =
                    lwk_address_space_lookup_host((const void*)value);
                const LwkGuestRegion* guest_region =
                    lwk_address_space_lookup_guest((uint64_t)value);
                if (value >= g_host_image_base && value < host_end &&
                    !guest_region) {
                    ++g_host_image_pointer_leaks;
                    if (g_host_image_pointer_leak_log_count < 16) {
                        fprintf(stderr, "[HOST_IMAGE_POINTER] rip=0x%016" PRIXPTR
                                        " reg=%s value=0x%016" PRIXPTR "\n",
                                current.rip, g_reg_names[r], value);
                        ++g_host_image_pointer_leak_log_count;
                    }
                }
                /* Hybrid image mappings may have identical guest/host numerics. */
                if (host_region && !guest_region) {
                    ++g_host_backing_leaks_total;
                    if (g_host_backing_leak_log_count < 16) {
                        fprintf(stderr, "[HOST_BACKING_POINTER] rip=0x%016" PRIXPTR
                                        " reg=%s value=0x%016" PRIXPTR
                                        " guest_base=0x%016" PRIX64 " class=%d\n",
                                current.rip, g_reg_names[r], value,
                                host_region->guest_base, host_region->region_class);
                        ++g_host_backing_leak_log_count;
                    }
                }
            }
            if (g_driver_object_host && value >= g_driver_object_host &&
                value < g_driver_object_host + 0x1000)
                ++g_host_object_pointer_leaks;
            if (g_registry_path_host && value >= g_registry_path_host &&
                value < g_registry_path_host + 0x1000)
                ++g_host_object_pointer_leaks;
            if (g_registry_buffer_host && value >= g_registry_buffer_host &&
                value < g_registry_buffer_host + 0x1000)
                ++g_host_buffer_pointer_leaks;
        }
    }
    STEP_PROFILE_MARK(STEP_PROFILE_LEAK_AUDIT);

    uintptr_t rax_window_start = g_image_base + (uintptr_t)0x304BE00;
    uintptr_t rax_window_end = g_image_base + (uintptr_t)0x304BF20;
    if (current.rip >= rax_window_start && current.rip <= rax_window_end &&
        g_rax_trace_count < sizeof(g_rax_trace) / sizeof(g_rax_trace[0])) {
        g_rax_trace[g_rax_trace_count++] =
            (RAX_TRACE_EVENT){current.rip, current.gpr[0]};
    }

    if (!g_trace_raw && g_pending_write.valid) {
        append_mem_write(g_pending_write.event);
        g_pending_write.valid = 0;
    }

    if (!g_trace_raw &&
        g_prev_rip == TARGET_VA(continuation_read_rva)) {
        uintptr_t context = (uintptr_t)g_prev_regs.gpr[0];
        uint64_t base = current.gpr[0];
        uint64_t offset = UINT64_C(0x4BE84);
        ++g_continuation_base_reads;
        g_continuation_base_last_read = base;
        g_continuation_target_last = base + offset;
        fprintf(stderr, "[CONT_BASE_READ] rip=0x%016" PRIXPTR
                        " context=0x%016" PRIXPTR
                        " base=0x%016" PRIX64
                        " offset=0x%08" PRIX64
                        " target=0x%016" PRIX64
                        " fields=%016" PRIX64 "/%016" PRIX64
                        "/%016" PRIX64 "/%016" PRIX64 "\n",
                g_prev_rip, context, base, offset, g_continuation_target_last,
                load_memory_value(context + 0x00, 8),
                load_memory_value(context + 0x08, 8),
                load_memory_value(context + 0x10, 8),
                load_memory_value(context + 0x18, 8));
    }

    if (!g_trace_raw && g_prev_rip) {
        /* Decode the retired instruction once; every audit below inspects the
         * same bytes and none of them rewrites the image. */
        uint8_t retired_bytes[BYTE_SNAPSHOT];
        copy_instruction_bytes(g_prev_rip, retired_bytes);
        g_step_instruction_rip = g_prev_rip;
        g_step_instruction_bytes = retired_bytes;
        audit_single_step_memory_operand(&g_prev_regs);
        record_gs_access(&g_prev_regs);
        record_gs_derived_access(&g_prev_regs, &current);
        observe_entry_memory_access(&g_prev_regs);
        observe_return_address_data(&g_prev_regs);
        audit_iat_access(g_prev_rip, &g_prev_regs);
        record_zf_writer(g_prev_rip, &g_prev_regs, &current);
        record_register_changes(g_prev_rip, &g_prev_regs, &current);
        record_control_transfer(g_prev_rip, current.rip, &g_prev_regs);
        g_step_instruction_bytes = NULL;
    }
    if (!g_trace_raw &&
        g_prev_rip == g_image_base + UINT64_C(0x2D57031) &&
        current.rip == g_image_base + UINT64_C(0x2D57039)) {
        uintptr_t rsp = (uintptr_t)g_prev_regs.gpr[4];
        fprintf(stderr, "[RSP_SLOT_160_CONSUME] rip=0x%016" PRIXPTR
                        " rsp=0x%016" PRIXPTR " ea=0x%016" PRIXPTR
                        " value=0x%016" PRIX64 " rax=0x%016" PRIX64
                        " rflags=0x%016" PRIX64 "\n",
                current.rip, rsp, rsp + UINT64_C(0x160),
                load_memory_value(rsp + UINT64_C(0x160), 8),
                current.gpr[0], current.rflags);
    }
    if (g_trace_raw && g_prev_rip) {
        record_gs_access(&g_prev_regs);
        record_gs_derived_access(&g_prev_regs, &current);
        record_control_transfer(g_prev_rip, current.rip, &g_prev_regs);
    }
    if (!g_trace_raw && g_slot_160_mutation_enabled &&
        current.rip == g_image_base + UINT64_C(0x2D57031)) {
        apply_slot_160_mutation((uintptr_t)current.gpr[4] + UINT64_C(0x160),
                                "AT_LOAD");
    }
    if (current.rip == g_image_base + (uintptr_t)0x2D4D2BF ||
        g_prev_rip == g_image_base + (uintptr_t)0x2D4D2BF)
        g_env_milestones.gs18_gate = 1;

    /* Capture the CMOV with the flags produced by the preceding instruction.
     * The optional mutation is applied only after that baseline bookkeeping,
     * so the recorded ZF writer remains the real writer, not the experiment. */
    if (current.rip == TARGET_VA(cmov_gate_rva)) {
        if (g_invert_zf_at_gate) {
            raw[REG_EFL] ^= (greg_t)0x40;
            snapshot_regs(raw, &current);
        }
        capture_gate_before(&current);
    } else if (current.rip == TARGET_VA(selector_store_rva)) {
        capture_gate_slot(&current);
    } else if (current.rip == TARGET_VA(dispatcher_rva)) {
        capture_gate_dispatcher(&current);
    }

    if (g_force_zero_predicates && is_zero_predicate_rip(current.rip)) {
        raw[REG_EFL] |= (greg_t)0x40;
        ++g_forced_zero_predicate_count;
    }

    intervene_gap_load(&current);

    if (!g_trace_raw && current.rip == g_candidate_bp.address) {
        capture_candidate(&current);
        capture_state_snapshot(&current);
        if (g_state_watch_fd >= 0) disable_state_watchpoint();
        if (install_state_watchpoint(
                current.gpr[4] + STATE_BASE_OFFSET + STATE_SELECTOR_OFFSET) != 0) {
            fprintf(stderr, "DR0 watchpoint unavailable: %s\n", strerror(errno));
        }
    }
    STEP_PROFILE_MARK(STEP_PROFILE_AUDIT_SUITE);

    if (!trace_rip_is_plausible(current.rip)) {
        uint8_t branch_bytes[BYTE_SNAPSHOT] = {0};
        copy_instruction_bytes(g_prev_rip, branch_bytes);
        const char* branch_kind = "OTHER";
        uint64_t branch_target = current.rip;
        const char* target_source = "unknown";
        if (branch_bytes[0] == 0xFF && branch_bytes[1] == 0xE0) {
            branch_kind = "INDIRECT_JMP_REG";
            branch_target = g_prev_regs.gpr[0];
            target_source = "RAX";
        } else if (branch_bytes[0] == 0xFF && branch_bytes[1] == 0xD0) {
            branch_kind = "INDIRECT_CALL_REG";
            branch_target = g_prev_regs.gpr[0];
            target_source = "RAX";
        } else if (branch_bytes[0] == 0xC3) {
            branch_kind = "RET";
            target_source = "[RSP] (not captured)";
        }
        fprintf(stderr, "[TRACE_RIP_ESCAPE] previous=0x%016" PRIXPTR
                        " current=0x%016" PRIXPTR
                        " rsp=0x%016" PRIX64 " rax=0x%016" PRIX64
                        " r9=0x%016" PRIX64 "\n",
                g_prev_rip, current.rip, current.gpr[4], current.gpr[0],
                current.gpr[9]);
        fprintf(stderr, "[TRACE_RIP_ESCAPE_ANALYSIS] kind=%s predicted=0x%016" PRIX64
                        " actual=0x%016" PRIXPTR
                        " source=%s pre_rax=0x%016" PRIX64
                        " pre_rbx=0x%016" PRIX64 " pre_rcx=0x%016" PRIX64
                        " pre_rdx=0x%016" PRIX64 "\n",
                branch_kind, branch_target, current.rip, target_source,
                g_prev_regs.gpr[0], g_prev_regs.gpr[3],
                g_prev_regs.gpr[1], g_prev_regs.gpr[2]);
        if (branch_target < g_nt_kernel_guest_size) {
            fprintf(stderr, "[LOW_TARGET_LOOKS_LIKE_RVA] raw_target=0x%016" PRIX64
                            " candidate_module=ntoskrnl.exe"
                            " module_base=0x%016" PRIX64
                            " size_of_image=0x%08" PRIX64 " candidate_rva=0x%06" PRIX64
                            " candidate_va=0x%016" PRIX64 " autofix=false\n",
                    branch_target, g_nt_kernel_guest_base,
                    g_nt_kernel_guest_size, branch_target,
                    g_nt_kernel_guest_base + branch_target);
        }
    }
    if (g_df_enabled)
        deep_search_on_retired(g_prev_rip, &g_prev_regs, current.rip, &current,
                               raw);
    g_prev_rip = current.rip;
    g_prev_regs = current;
    if (g_trace_raw && g_raw_step_count < sizeof(g_raw_steps) / sizeof(g_raw_steps[0]))
        g_raw_steps[g_raw_step_count++] = current;
    if (g_trace_raw &&
        current.rip >= g_image_base + (uintptr_t)0x2F60400 &&
        current.rip < g_image_base + (uintptr_t)0x2F60500 &&
        g_raw_predicate_count < sizeof(g_raw_predicates) / sizeof(g_raw_predicates[0])) {
        capture_raw_predicate_slots(&current,
                                    g_raw_predicate_slots[g_raw_predicate_count]);
        g_raw_predicates[g_raw_predicate_count++] = current;
    } else if (g_trace_raw && g_raw_predicate_count != 0 &&
             g_raw_after_predicate_count < sizeof(g_raw_after_predicates) / sizeof(g_raw_after_predicates[0])) {
        capture_raw_predicate_slots(&current,
                                    g_raw_after_predicate_slots[g_raw_after_predicate_count]);
        g_raw_after_predicates[g_raw_after_predicate_count++] = current;
    }
    ++g_p33_step;
    trace_count_progress_maybe(current.rip);
    if (g_trace_stop_rip && current.rip == g_trace_stop_rip && g_trace_active) {
        fprintf(stderr, "[TRACE_STOP_RIP] step=%" PRIu64 " rip=0x%016" PRIXPTR
                        " prev_rip=0x%016" PRIXPTR "\n",
                g_p33_step, current.rip, g_prev_rip);
        g_trace_done = 1;
        g_trace_active = 0;
        raw[REG_EFL] &= ~((greg_t)0x100);
        return;
    }
    if (g_trace_max_steps != 0 && g_p33_step >= g_trace_max_steps) {
        fprintf(stderr,
                "[TRACE_MAX_STOP] step=%" PRIu64 " first_native_rip=0x%016" PRIXPTR
                " prev_rip=0x%016" PRIXPTR " rsp=0x%016" PRIX64
                " rbx=0x%016" PRIX64 " rax=0x%016" PRIX64 " rdx=0x%016" PRIX64 "\n",
                g_p33_step, current.rip, g_prev_rip,
                (uint64_t)raw[REG_RSP], (uint64_t)raw[REG_RBX],
                (uint64_t)raw[REG_RAX], (uint64_t)raw[REG_RDX]);
        g_trace_done = 1;
        g_trace_active = 0;
        raw[REG_EFL] &= ~((greg_t)0x100);
        return;
    }
    if (!g_trace_raw) prepare_current_instruction(current.rip, &current);
    pop_probe("PRE_RESUME", raw, g_prev_rip);
    if (guest_db_result == GUEST_DB_HANDLED) {
        fprintf(stderr, "[BUG] tracer resume reached handled DB path\n");
        return;
    }
    tracer_resume_flags(raw);
    deep_search_after_resume(raw);
    trace_ignore_debug_snapshot(IGNDBG_TRAP_RESUME, signal_number, info, raw,
                                 guest_tf_before, tracer_trap, guest_trap);
    STEP_PROFILE_MARK(STEP_PROFILE_STEP_BOOKKEEPING);
}

static int emulate_rdtsc_pin(ucontext_t* ctx) {
    if (!ctx || !g_rdtsc_pin_enabled) return 0;
    greg_t* regs = ctx->uc_mcontext.gregs;
    if (regs[REG_TRAPNO] != 13) return 0;
    uintptr_t rip = (uintptr_t)regs[REG_RIP];
    int guest_rip = (rip >= g_image_base && rip < g_image_end) ||
        (g_host_image_base && rip >= g_host_image_base &&
         rip < g_host_image_base + (g_image_end - g_image_base));
    if (!guest_rip) return 0;
    const uint8_t* code = (const uint8_t*)rip;
    size_t length = 0;
    if (code[0] == 0x0F && code[1] == 0x31) length = 2;
    else if (code[0] == 0x0F && code[1] == 0x01 && code[2] == 0xF9) length = 3;
    else return 0;
    uint64_t pin = g_rdtsc_pin_value;
    regs[REG_RAX] = (greg_t)(uint32_t)pin;
    regs[REG_RDX] = (greg_t)(uint32_t)(pin >> 32);
    if (length == 3) regs[REG_RCX] = 0;
    regs[REG_RIP] += (greg_t)length;
    ++g_rdtsc_pin_hits;
    if (g_rdtsc_pin_hits <= 8)
        fprintf(stderr, "[RDTSC_PIN] at_rip=0x%016" PRIXPTR
                        " value=0x%016" PRIX64 " hit=%llu source=native\n",
                rip, pin, (unsigned long long)g_rdtsc_pin_hits);
    return 1;
}

static void segv_handler(int signal_number, siginfo_t* info, void* context_ptr) {
    check_last_binding_host_leak("segv");
    ucontext_t* ctx = (ucontext_t*)context_ptr;
    if (ctx && emulate_rdtsc_pin(ctx)) return;
    if (ctx && info &&
        (uintptr_t)info->si_addr ==
            (uintptr_t)ctx->uc_mcontext.gregs[REG_RIP]) {
        uintptr_t gate_host = 0;
        if (lwk_guest_call_return_gate_fault(
                (uint64_t)(uintptr_t)info->si_addr, &gate_host)) {
            greg_t* gate_regs = ctx->uc_mcontext.gregs;
            if (getenv("LWK_RETURN_GATE_LOG")) {
                static unsigned gate_log_count;
                if (gate_log_count++ < 16)
                    fprintf(stderr, "[LWK_RETURN_GATE] guest_rip=0x%016" PRIXPTR
                                    " host=0x%016" PRIXPTR " rax=0x%016" PRIX64
                                    " rbp=0x%016" PRIX64 " rsp=0x%016" PRIX64
                                    " rflags=0x%016" PRIX64 "\n",
                            (uintptr_t)info->si_addr, gate_host,
                            (uint64_t)gate_regs[REG_RAX],
                            (uint64_t)gate_regs[REG_RBP],
                            (uint64_t)gate_regs[REG_RSP],
                            (uint64_t)gate_regs[REG_EFL]);
            }
            gate_regs[REG_RIP] = (greg_t)gate_host;
            gate_regs[REG_EFL] &= ~(greg_t)0x100;
            g_debug_flags_audit_rip = (uint64_t)gate_host;
            return;
        }
    }
    if (ctx) g_debug_flags_audit_rip = (uint64_t)(uintptr_t)ctx->uc_mcontext.gregs[REG_RIP];
    if (getenv("LWK_PUSHFQ_FAULT_TRACE") && ctx) {
        uintptr_t fr = (uintptr_t)ctx->uc_mcontext.gregs[REG_RIP];
        if ((fr >= g_image_base && fr < g_image_end) ||
            (g_host_image_base && fr >= g_host_image_base &&
             fr < g_host_image_base + (g_image_end - g_image_base))) {
            const uint8_t* c = (const uint8_t*)fr;
            if (c[0] == 0x9C || (c[0] == 0x66 && c[1] == 0x9C))
                fprintf(stderr,
                        "[PUSHFQ_FAULT] rip=0x%016" PRIXPTR
                        " si_addr=0x%016" PRIXPTR " rsp=0x%016" PRIX64
                        " raw=0x%016" PRIX64 " prev_rip=0x%016" PRIXPTR
                        " step=%" PRIu64 "\n",
                        fr, info ? (uintptr_t)info->si_addr : 0,
                        (uint64_t)ctx->uc_mcontext.gregs[REG_RSP],
                        (uint64_t)ctx->uc_mcontext.gregs[REG_EFL], g_prev_rip,
                        g_p33_step);
        }
    }
    int events_stopped = trace_events_budget_reached();
    if (ctx && !events_stopped) {
        greg_t* regs = ctx->uc_mcontext.gregs;
        if (fault_entry_log_enabled())
            fprintf(stderr,
                "[FAULT_ENTRY] signal=%d si_addr=%p rip=0x%016" PRIXPTR
                " trapno=%lld err=0x%016" PRIXPTR
                " handler_active=%d trace_active=%d single_step_disabled=%d\n",
                signal_number, info ? info->si_addr : NULL,
                (uintptr_t)regs[REG_RIP],
                (long long)regs[REG_TRAPNO], (uintptr_t)regs[REG_ERR],
                (int)g_segv_handler_active, (int)g_trace_active,
                (int)g_single_step_disabled);
        uintptr_t fault_rip = (uintptr_t)regs[REG_RIP];
        if (info) {
            uintptr_t fault_ea = (uintptr_t)info->si_addr;
            int kernel_half = (fault_ea >> 47) == (uintptr_t)0x1FFFF;
            if (info->si_code == SEGV_MAPERR && kernel_half) {
                ++g_kernel_va_faults;
                if (g_kernel_va_faults <= 16)
                    fprintf(stderr,
                            "[KERNEL_VA_FAULT] #%llu si_addr=0x%016" PRIXPTR
                            " rip=0x%016" PRIXPTR " prev_rip=0x%016" PRIXPTR
                            " step=%" PRIu64 "\n",
                            (unsigned long long)g_kernel_va_faults, fault_ea,
                            fault_rip, g_prev_rip, g_p33_step);
            } else if (info->si_code == SI_KERNEL) {
                ++g_noncanonical_faults;
                if (g_noncanonical_faults <= 16)
                    fprintf(stderr,
                            "[NONCANONICAL_FAULT] #%llu rip=0x%016" PRIXPTR
                            " prev_rip=0x%016" PRIXPTR " step=%" PRIu64 "\n",
                            (unsigned long long)g_noncanonical_faults,
                            fault_rip, g_prev_rip, g_p33_step);
            }
        }
        if (getenv("LWK_FAULT_TRACE")) {
            const LwkGuestRegion* fault_host_region =
                lwk_address_space_lookup_host((const void*)fault_rip);
            const LwkGuestRegion* fault_guest_region =
                info ? lwk_address_space_lookup_guest((uint64_t)(uintptr_t)info->si_addr)
                     : NULL;
            fprintf(stderr,
                    "[C0000005_FOCUS] rip=0x%016" PRIXPTR
                    " si_addr=0x%016" PRIXPTR
                    " raw_flags=0x%016" PRIX64
                    " err=0x%016" PRIXPTR
                    " host_region=%s host_guest_base=0x%016" PRIX64
                    " host_offset=0x%016" PRIX64
                    " ea_region=%s ea_guest_base=0x%016" PRIX64
                    " prev_rip=0x%016" PRIXPTR "\n",
                    fault_rip, info ? (uintptr_t)info->si_addr : 0,
                    (uint64_t)regs[REG_EFL], (uintptr_t)regs[REG_ERR],
                    fault_host_region ? "mapped" : "UNKNOWN",
                    fault_host_region ? fault_host_region->guest_base : 0,
                    fault_host_region
                        ? fault_rip - (uintptr_t)fault_host_region->host_base : 0,
                    fault_guest_region ? "mapped" : "UNKNOWN",
                    fault_guest_region ? fault_guest_region->guest_base : 0,
                    g_prev_rip);
            fprintf(stderr,
                    "[C0000005_REGS] rax=0x%016" PRIX64
                    " rbx=0x%016" PRIX64 " rcx=0x%016" PRIX64
                    " rdx=0x%016" PRIX64 " rsi=0x%016" PRIX64
                    " rdi=0x%016" PRIX64 " rbp=0x%016" PRIX64
                    " rsp=0x%016" PRIX64 " r8=0x%016" PRIX64
                    " r9=0x%016" PRIX64 " r10=0x%016" PRIX64
                    " r11=0x%016" PRIX64 " r12=0x%016" PRIX64
                    " r13=0x%016" PRIX64 " r14=0x%016" PRIX64
                    " r15=0x%016" PRIX64 "\n",
                    (uint64_t)regs[REG_RAX], (uint64_t)regs[REG_RBX],
                    (uint64_t)regs[REG_RCX], (uint64_t)regs[REG_RDX],
                    (uint64_t)regs[REG_RSI], (uint64_t)regs[REG_RDI],
                    (uint64_t)regs[REG_RBP], (uint64_t)regs[REG_RSP],
                    (uint64_t)regs[REG_R8], (uint64_t)regs[REG_R9],
                    (uint64_t)regs[REG_R10], (uint64_t)regs[REG_R11],
                    (uint64_t)regs[REG_R12], (uint64_t)regs[REG_R13],
                    (uint64_t)regs[REG_R14], (uint64_t)regs[REG_R15]);
        }
        if (g_image_base &&
            ((fault_rip >= g_image_base + UINT64_C(0x2D1C9D0) &&
              fault_rip <= g_image_base + UINT64_C(0x2D1CA00)) ||
             (fault_rip >= g_image_base + UINT64_C(0x2D57FC8) &&
              fault_rip <= g_image_base + UINT64_C(0x2D58030)))) {
            uint64_t stack_flags = 0;
            memcpy(&stack_flags, (const void*)(uintptr_t)regs[REG_RSP],
                   sizeof(stack_flags));
            fprintf(stderr,
                    "[POPFQ_ORACLE_FAULT] rip=0x%016" PRIXPTR
                    " raw_flags=0x%016" PRIX64
                    " guest_flags=0x%016" PRIX64
                    " rsp=0x%016" PRIX64 " stack_flags=0x%016" PRIX64
                    " pending_width=%u pending_rsp=0x%016" PRIXPTR
                    " trace_active=%d single_step_disabled=%d\n",
                    fault_rip, (uint64_t)regs[REG_EFL],
                    g_debug_flags_initialized
                        ? lwk_debug_flags_guest_visible(&g_debug_flags)
                        : (uint64_t)regs[REG_EFL] & ~LWK_X86_EFLAGS_TF,
                    (uint64_t)regs[REG_RSP], stack_flags,
                    g_pending_popfq_width, g_pending_popfq_rsp,
                    (int)g_trace_active, (int)g_single_step_disabled);
        }
        int guest_rip = (fault_rip >= g_image_base && fault_rip < g_image_end) ||
            (g_host_image_base && fault_rip >= g_host_image_base &&
             fault_rip < g_host_image_base + (g_image_end - g_image_base));
        pop_probe("FAULT_ENTRY", regs, g_prev_rip);
        if (!guest_rip) {
            fprintf(stderr,
                    "[HOST_FAULT_CONTEXT] prev_rip=0x%016" PRIXPTR
                    " region_state=%d async_state=%d rearm_pending=%d"
                    " epoch=%d pending_write=%d restore_count=%d p33_step=%" PRIu64
                    " stack=",
                    g_prev_rip, (int)g_trace_ignore_region.active,
                    (int)g_trace_ignore_async.state,
                    (int)g_trace_ignore_async.rearm_pending,
                    (int)g_trace_ignore_async.epoch,
                    (int)g_pending_write.valid,
                    (int)g_guest_register_restore_count, g_p33_step);
            uintptr_t stack = (uintptr_t)regs[REG_RSP];
            for (unsigned i = 0; i < 12; ++i) {
                uint64_t value = 0;
                memcpy(&value, (const void*)(stack + i * 8), sizeof(value));
                fprintf(stderr, "%s%016" PRIX64, i ? ":" : "", value);
            }
            fprintf(stderr, "\n");
        }
    }
    if (g_segv_handler_active) {
        if (ctx)
            fprintf(stderr,
                    "[RECURSIVE_FAULT] signal=%d rip=0x%016" PRIXPTR
                    " si_addr=%p trapno=%lld err=0x%llX step=%" PRIu64 "\n",
                    signal_number,
                    (uintptr_t)ctx->uc_mcontext.gregs[REG_RIP],
                    info ? info->si_addr : NULL,
                    (long long)ctx->uc_mcontext.gregs[REG_TRAPNO],
                    (unsigned long long)ctx->uc_mcontext.gregs[REG_ERR],
                    g_p33_step);
        siglongjmp(g_crash_jump, 1);
    }
    g_segv_handler_active = 1;
    g_crash.signal_number = signal_number;
    g_crash.fault_address = info ? (uintptr_t)info->si_addr : 0;
    g_crash.error_code = ctx ? (uintptr_t)ctx->uc_mcontext.gregs[REG_ERR] : 0;
    if (ctx) snapshot_regs(ctx->uc_mcontext.gregs, &g_crash.regs);

    greg_t trapno = ctx ? ctx->uc_mcontext.gregs[REG_TRAPNO] : -1;
    greg_t raw_error = ctx ? ctx->uc_mcontext.gregs[REG_ERR] : 0;
    if (ctx && (trapno != 14 || !info || info->si_addr == NULL)) {
        fprintf(stderr,
                "[HOST_FAULT] trapno=%lld err=0x%llX si_code=%d si_addr=%p"
                " rip=0x%016" PRIXPTR " step=%" PRIu64 "\n",
                (long long)trapno, (unsigned long long)raw_error,
                info ? info->si_code : 0, info ? info->si_addr : NULL,
                (uintptr_t)ctx->uc_mcontext.gregs[REG_RIP], g_p33_step);
    }

    LWK_HANDLER_DIAGNOSTIC handler_diag;
    if (lwk_handler_diagnostic_snapshot(&handler_diag) > 0 && ctx) {
        greg_t* regs = ctx->uc_mcontext.gregs;
        uint8_t handler_bytes[16] = {0};
        int handler_bytes_ok = lwk_guest_read(handler_diag.handler_guest_va,
                                              handler_bytes, sizeof(handler_bytes)) == STATUS_SUCCESS;
        fprintf(stderr,
                "[HANDLER_FAULT] signal=%d si_addr=0x%016" PRIXPTR
                " rip=0x%016" PRIXPTR " handler_guest=0x%016" PRIX64
                " handler_host=0x%016" PRIX64 " err=0x%016" PRIXPTR
                " rcx=0x%016" PRIX64 " rdx=0x%016" PRIX64
                " r8=0x%016" PRIX64 " r9=0x%016" PRIX64
                " rsp=0x%016" PRIX64 " bytes_ok=%d bytes=",
                signal_number, info ? (uintptr_t)info->si_addr : 0,
                (uintptr_t)regs[REG_RIP], handler_diag.handler_guest_va,
                handler_diag.handler_host_va, g_crash.error_code,
                (uint64_t)regs[REG_RCX], (uint64_t)regs[REG_RDX],
                (uint64_t)regs[REG_R8], (uint64_t)regs[REG_R9],
                (uint64_t)regs[REG_RSP], handler_bytes_ok);
        for (unsigned i = 0; i < sizeof(handler_bytes); ++i)
            fprintf(stderr, "%02X%s", handler_bytes[i], i + 1 == sizeof(handler_bytes) ? "" : " ");
        fprintf(stderr, "\n");
        fprintf(stderr, "[HANDLER_FAULT_STACK] rsp=0x%016" PRIX64 " qwords=",
                (uint64_t)regs[REG_RSP]);
        for (unsigned i = 0; i < 8; ++i) {
            uint64_t value = 0;
            memcpy(&value, (const void*)((uintptr_t)regs[REG_RSP] + i * 8), sizeof(value));
            fprintf(stderr, "0x%016" PRIX64 "%s", value, i == 7 ? "" : " ");
        }
        fprintf(stderr, "\n");

        if (trapno != 14) {
            fprintf(stderr, "[HOST_GP_FROM_GUEST] vector=0x%llX err=0x%llX\n",
                    (unsigned long long)(trapno == 13 ? 13 : trapno),
                    (unsigned long long)raw_error);
            g_segv_handler_active = 0;
            siglongjmp(g_crash_jump, 1);
        }
    }

    if (signal_number == SIGBUS && info && ctx && !info->si_addr) {
        uintptr_t fault_rip = (uintptr_t)ctx->uc_mcontext.gregs[REG_RIP];
        uintptr_t fault_rsp = (uintptr_t)ctx->uc_mcontext.gregs[REG_RSP];
        uint64_t return_address = 0;
        const uint8_t* code = NULL;
        if (fault_rip >= g_image_base && fault_rip < g_image_end)
            code = (const uint8_t*)lwk_address_space_translate_read(
                fault_rip, 16);
        if (fault_rsp >= UINT64_C(0x0000700000000000) &&
            fault_rsp < UINT64_C(0x0000800000000000))
            memcpy(&return_address, (const void*)fault_rsp,
                   sizeof(return_address));
        fprintf(stderr,
                "[GUEST_BUS_FAULT] signal=SIGBUS si_addr=0x0"
                " rip=0x%016" PRIXPTR " rsp=0x%016" PRIXPTR
                " err=0x%016" PRIXPTR " return=0x%016" PRIX64
                " hint=SIGBUS_GUEST_RETURN opcode=",
                fault_rip, fault_rsp, g_crash.error_code,
                return_address);
        if (code) {
            for (unsigned i = 0; i < 16; ++i)
                fprintf(stderr, "%02X%s", code[i], i == 15 ? "" : " ");
        } else {
            fprintf(stderr, "UNAVAILABLE");
        }
        fprintf(stderr, "\n");
        siglongjmp(g_crash_jump, 1);
    }

    if (info && ctx && !g_stack_write_pending &&
        (ctx->uc_mcontext.gregs[REG_ERR] & 0x2) &&
        stack_write_address((uintptr_t)info->si_addr)) {
        uintptr_t ea = (uintptr_t)info->si_addr;
        STACK_WRITE_EVENT event = {0};
        event.rip = (uintptr_t)ctx->uc_mcontext.gregs[REG_RIP];
        event.ea = ea;
        event.rsp = (uintptr_t)ctx->uc_mcontext.gregs[REG_RSP];
        snapshot_regs(ctx->uc_mcontext.gregs, &event.pre);
        memcpy(&event.old_value, (const void*)ea, sizeof(event.old_value));
        if (g_cell_trace_armed && g_tracked_cell_ea &&
            ea < g_tracked_cell_ea + sizeof(uint64_t) &&
            ea + 8 > g_tracked_cell_ea)
            event.target_old_value = load_memory_value(g_tracked_cell_ea, 8);
        event.sequence = ++g_stack_write_sequence;
        mprotect((void*)(ea & ~(uintptr_t)0xFFF), 0x1000,
                 PROT_READ | PROT_WRITE);
        g_stack_write_pending_event = event;
        g_stack_write_pending = 1;
        if (!g_single_step_disabled) {
            ctx->uc_mcontext.gregs[REG_EFL] |= 0x100;
            tracer_claim_tf();
        }
        g_segv_handler_active = 0;
        return;
    }

    if (info && ctx) {
        uint64_t fault = (uint64_t)(uintptr_t)info->si_addr;
        const LwkGuestRegion* region = lwk_address_space_lookup_guest(fault);
        if (region) {
            if ((uintptr_t)info->si_addr ==
                (uintptr_t)ctx->uc_mcontext.gregs[REG_RIP]) {
                ++g_guest_exec_faults;
            } else if (ctx->uc_mcontext.gregs[REG_ERR] & 0x2) {
                ++g_guest_write_faults;
            } else {
                ++g_guest_read_faults;
            }
        } else if ((uintptr_t)info->si_addr !=
                   (uintptr_t)ctx->uc_mcontext.gregs[REG_RIP]) {
            ++g_guest_unknown_faults;
        }
    }

    if (redirect_legacy_image_fault(info, ctx)) {
        g_segv_handler_active = 0;
        return;
    }
    if (info && ctx && (uintptr_t)info->si_addr ==
                        (uintptr_t)ctx->uc_mcontext.gregs[REG_RIP]) {
        greg_t* regs = ctx->uc_mcontext.gregs;
        uint64_t rsp = (uint64_t)regs[REG_RSP];
        uint64_t stack_word = 0;
        memcpy(&stack_word, (const void*)(uintptr_t)rsp, sizeof(stack_word));
        fprintf(stderr, "[GUEST_API_FAULT] guest_va=0x%lX\n",
                (unsigned long)(uintptr_t)info->si_addr);
        if (getenv("LWK_API_RET_LOG") && g_last_binding_guest_va)
            fprintf(stderr, "[API_RET] guest_va=0x%016" PRIX64
                    " rax=0x%016" PRIX64 "\n",
                    g_last_binding_guest_va, g_last_binding_rax);
        void* host_target = lwk_import_host_target((uintptr_t)info->si_addr);
        int host_binding = host_target != NULL;
        {
            const char* loop_trace = getenv("LWK_LOOP_TRACE");
            if (loop_trace && *loop_trace &&
                ((uintptr_t)info->si_addr ==
                     g_nt_kernel_guest_base + UINT64_C(0x219460) ||
                 (host_target &&
                  (uintptr_t)host_target ==
                      (uintptr_t)&MmGetPhysicalAddress))) {
                if (!g_loop_trace_path) {
                    const char* path = strchr(loop_trace, ':');
                    g_loop_trace_path = path ? path + 1 : "/tmp/opencode/lwk-loop.rvas";
                    if (path) {
                        const uint64_t limit = strtoull(loop_trace, NULL, 0);
                        if (limit) g_loop_trace_limit = limit;
                    }
                    g_loop_trace_enabled = 1;
                }
                if (g_loop_trace_active && !g_loop_trace_done) {
                    fprintf(g_loop_trace_fp ? g_loop_trace_fp : stderr,
                            "%llX STOP_API rcx=%016" PRIX64 "\n",
                            (unsigned long long)(g_loop_trace_prev_rip - g_image_base),
                            (uint64_t)regs[REG_RCX]);
                    loop_trace_stop(regs, "next_mmpa");
                } else if (g_loop_trace_enabled && !g_loop_trace_done &&
                           !g_loop_trace_active &&
                           ((regs[REG_RCX] >> 39) & 0x1FF) == 493) {
                    uintptr_t ret_addr = (uintptr_t)stack_word;
                    if (ret_addr < g_image_base || ret_addr >= g_image_end)
                        ret_addr = g_image_base + UINT64_C(0x2E8618);
                    g_single_step_after_bp.address = ret_addr;
                    install_breakpoint(&g_single_step_after_bp,
                                       g_single_step_after_bp.address);
                    fprintf(stderr, "[LOOP_TRACE_ARM] ret=0x%016" PRIXPTR
                                    " path=%s limit=%" PRIu64 "\n",
                            (uintptr_t)g_single_step_after_bp.address,
                            g_loop_trace_path, g_loop_trace_limit);
                }
            }
            const char* arm = getenv("LWK_ARM_MMPA_BP");
            if (arm && *arm && !g_single_step_after_bp.installed &&
                (uintptr_t)info->si_addr ==
                    g_nt_kernel_guest_base + UINT64_C(0x219460)) {
                g_single_step_after_bp.address = g_image_base + UINT64_C(0x2E8618);
                install_breakpoint(&g_single_step_after_bp,
                                   g_single_step_after_bp.address);
                fprintf(stderr, "[MMPA_BP_ARM] ret=0x%016" PRIXPTR "\n",
                        (uintptr_t)g_single_step_after_bp.address);
            }
            const char* ret_trace = getenv("LWK_API_RET_TRACE");
            if (ret_trace && *ret_trace && (uintptr_t)info->si_addr ==
                    g_nt_kernel_guest_base + UINT64_C(0x219460))
                fprintf(stderr, "[API_RET_TRACE] guest_va=0x%lX prev_ret=0x%016" PRIX64 "\n",
                        (unsigned long)(uintptr_t)info->si_addr,
                        g_last_binding_rax);
        }
        const char* target_kind = "stub";
        if (!host_target) {
            host_target = lwk_address_space_translate_exec(
                (uintptr_t)info->si_addr, 1);
            target_kind = "image";
            if (host_target) lwk_address_space_record_code_dispatch(1);
        }
        if (host_target) {
            if (g_late_bp_after_free_rip && !g_late_bp_after_free_armed &&
                (uintptr_t)host_target == (uintptr_t)&ExFreePoolWithTag &&
                (uint64_t)regs[REG_RCX] == g_late_bp_after_free_rcx) {
                g_late_bp_after_free_armed = 1;
                g_single_step_after_bp.address = g_late_bp_after_free_rip;
                install_breakpoint(&g_single_step_after_bp,
                                   g_late_bp_after_free_rip);
                fprintf(stderr,
                        "[LATE_SWBP_ARMED] after_free=0x%016" PRIX64
                        " rip=0x%016" PRIXPTR "\n",
                        g_late_bp_after_free_rcx, g_late_bp_after_free_rip);
            }
#ifndef _WIN32
            if ((uintptr_t)host_target == (uintptr_t)&DbgPrompt) {
                LWK_GUEST_EXCEPTION exc = {
                    LWK_EXCEPTION_BREAKPOINT, (uint64_t)(uintptr_t)info->si_addr,
                    0, 0, 0, 0
                };
                LWK_AMD64_CONTEXT before, after;
                uint64_t est = 0;
                if (lwk_amd64_context_from_ucontext(ctx, &before) == 0) {
                    before.rip = (uint64_t)(uintptr_t)info->si_addr;
                    before.rflags &= ~(UINT64_C(0x100) | UINT64_C(0x10000));
                    LWK_EXCEPTION_DISPATCH_RESULT dr =
                        lwk_exception_dispatch(&exc, &before, &after, &est);
                    fprintf(stderr,
                            "[DBGPROMPT_EXCEPTION] guest_va=0x%016" PRIXPTR
                            " dispatch=%d est=0x%016" PRIX64
                            " after_rip=0x%016" PRIX64 " after_rsp=0x%016" PRIX64 "\n",
                            (uintptr_t)info->si_addr, dr, est, after.rip, after.rsp);
                    fprintf(stderr,
                            "[DBGPROMPT_CTX] before_rip=0x%016" PRIX64
                            " before_rsp=0x%016" PRIX64
                            " after_rax=0x%016" PRIX64 " after_rbx=0x%016" PRIX64
                            " after_rcx=0x%016" PRIX64 " after_rdx=0x%016" PRIX64
                            " after_rsi=0x%016" PRIX64 " after_rdi=0x%016" PRIX64
                            " after_rbp=0x%016" PRIX64 " after_r8=0x%016" PRIX64
                            " after_r9=0x%016" PRIX64 " after_r10=0x%016" PRIX64
                            " after_r11=0x%016" PRIX64 " after_r12=0x%016" PRIX64
                            " after_r13=0x%016" PRIX64 " after_r14=0x%016" PRIX64
                            " after_r15=0x%016" PRIX64 " after_rflags=0x%016" PRIX64 "\n",
                            before.rip, before.rsp,
                            after.rax, after.rbx, after.rcx, after.rdx,
                            after.rsi, after.rdi, after.rbp, after.r8,
                            after.r9, after.r10, after.r11, after.r12,
                            after.r13, after.r14, after.r15, after.rflags);
                    if (dr == LWK_EXCEPTION_DISPATCH_CONTINUE_EXECUTION) {
                        const char* dbg_rax_env = getenv("LWK_DBGPROMPT_RAX");
                        if (dbg_rax_env && *dbg_rax_env) {
                            after.rax = strtoull(dbg_rax_env, NULL, 0);
                            fprintf(stderr, "[DBGPROMPT_RAX_OVERRIDE] value=0x%016" PRIX64 "\n", after.rax);
                        }
                        if (getenv("LWK_DBGPROMPT_FIX_SLOTS")) {
                            uintptr_t base = (uintptr_t)after.rsp;
                            uint64_t one = 1;
                            memcpy((void*)(base + 0x1f8), &one, 8);
                            memcpy((void*)(base + 0x2c8), &one, 8);
                            memcpy((void*)(base + 0x3b0), &one, 8);
                            fprintf(stderr, "[DBGPROMPT_SLOTS_FIXED] rsp=0x%016" PRIXPTR "\n", base);
                        }
                        lwk_amd64_context_to_ucontext(&after, ctx);
                        if (!g_single_step_disabled && g_trace_active && !g_trace_done) {
                            ctx->uc_mcontext.gregs[REG_EFL] |= (greg_t)0x100;
                            tracer_claim_tf();
                        }
                        g_segv_handler_active = 0;
                        return;
                    }
                }
            }
#endif
            ++g_guest_api_dispatch_count;
            if (g_cpuid_deferred_after_stub > 0 &&
                g_guest_api_dispatch_count >=
                    (unsigned long)g_cpuid_deferred_after_stub &&
                !g_cpuid_traps_installed) {
                fprintf(stderr,
                        "[CPUID_TRAP_DEFERRED] dispatch=%lu\n",
                        g_guest_api_dispatch_count);
                install_cpuid_ud2_patches();
            }
            if ((uintptr_t)host_target == (uintptr_t)RtlPcToFileHeader)
                fprintf(stderr,
                        "[GUEST_API_ABI] guest_rip=0x%016" PRIXPTR
                        " host_target=%p rsp=0x%016" PRIX64
                        " hint=MS_ABI_ENTRY\n",
                        (uintptr_t)info->si_addr, host_target, rsp);
            fprintf(stderr,
                    "[GUEST_API_DISPATCH_REGS] guest_rip=0x%016" PRIXPTR
                    " host_target=%p rax=0x%016" PRIX64
                    " rcx=0x%016" PRIX64 " rdx=0x%016" PRIX64
                    " r8=0x%016" PRIX64 " r9=0x%016" PRIX64
                    " rsp=0x%016" PRIX64 " stack0=0x%016" PRIX64 "\n",
                    (uintptr_t)info->si_addr, host_target,
                    (uint64_t)regs[REG_RAX], (uint64_t)regs[REG_RCX],
                    (uint64_t)regs[REG_RDX], (uint64_t)regs[REG_R8],
                    (uint64_t)regs[REG_R9], rsp, stack_word);
            fprintf(stderr, "[GUEST_API_EXEC] kind=%s guest_va=0x%lX host_target=%p\n",
                    target_kind, (unsigned long)(uintptr_t)info->si_addr, host_target);
            if (host_binding && g_stub_stack_trace)
                stub_stack_capture((uint64_t)(uintptr_t)info->si_addr, rsp);
            int host_binding_tf_before =
                (ctx->uc_mcontext.gregs[REG_EFL] & (greg_t)0x100) != 0;
            int host_binding_uses_stack = 0;
            if (host_binding && stack_word &&
                g_host_binding_depth < HOST_BINDING_MAX_DEPTH &&
                g_guest_stack.registered &&
                rsp >= g_guest_stack.guest_base &&
                rsp + 8 <= g_guest_stack.guest_base + g_guest_stack.size) {
                unsigned depth = g_host_binding_depth;
                HOST_BINDING_FRAME* frame = &g_host_binding_frames[depth];
                uint8_t* seg = g_host_binding_stacks[depth];
                uint64_t seg_end = (uint64_t)(uintptr_t)(seg + HOST_BINDING_STACK_SIZE);
                uintptr_t host_rsp = (uintptr_t)(seg_end - HOST_BINDING_ARG_WINDOW - 8);
                uint64_t stack_end = g_guest_stack.guest_base + g_guest_stack.size;
                size_t copy_len = HOST_BINDING_ARG_WINDOW;
                if ((uint64_t)rsp + 8 + copy_len > stack_end)
                    copy_len = (size_t)(stack_end - ((uint64_t)rsp + 8));
                memset((void*)(host_rsp + 8), 0, HOST_BINDING_ARG_WINDOW);
                if (copy_len)
                    memcpy((void*)(host_rsp + 8),
                           (const void*)(uintptr_t)(rsp + 8), copy_len);
                *(uint64_t*)host_rsp =
                    (uint64_t)(uintptr_t)&lwk_host_binding_return_trampoline;
                frame->guest_rsp_post = (uint64_t)(rsp + 8);
                frame->rflags = (uint64_t)((uint64_t)regs[REG_EFL] &
                                           ~UINT64_C(0x100));
                frame->rcx = (uint64_t)regs[REG_RCX];
                frame->rdx = (uint64_t)regs[REG_RDX];
                frame->r8 = (uint64_t)regs[REG_R8];
                frame->r9 = (uint64_t)regs[REG_R9];
                frame->r10 = (uint64_t)regs[REG_R10];
                frame->r11 = (uint64_t)regs[REG_R11];
                frame->prev = (uint64_t)(uintptr_t)g_host_binding_top;
                if (lwk_tsc_scope_enter(LWK_TSC_DOMAIN_HOST,
                                        &frame->tsc_scope) < 0) {
                    static const char message[] =
                        "[RDTSC_HOST_SCOPE] failed to suspend guest TSC trap\n";
                    ssize_t ignored = write(STDERR_FILENO, message,
                                            sizeof(message) - 1);
                    (void)ignored;
                    _exit(127);
                }
                g_host_binding_top = frame;
                g_host_binding_depth = depth + 1;
                ctx->uc_mcontext.gregs[REG_RSP] = (greg_t)host_rsp;
                host_binding_uses_stack = 1;
                g_import_redirect.active = 0;
                ++g_host_binding_trampoline_uses;
                if (g_host_binding_trampoline_uses <= 4)
                    fprintf(stderr, "[HOST_BINDING_TRAMPOLINE] guest_va=0x%lX"
                                    " ret=0x%llx depth=%u host_rsp=0x%llx\n",
                            (unsigned long)(uintptr_t)info->si_addr,
                            (unsigned long long)stack_word,
                            g_host_binding_depth,
                            (unsigned long long)host_rsp);
            } else if (host_binding) {
                g_import_redirect.active = 1;
                g_import_redirect.return_address = (uintptr_t)stack_word;
                g_import_redirect.rcx = regs[REG_RCX];
                g_import_redirect.rdx = regs[REG_RDX];
                g_import_redirect.r8 = regs[REG_R8];
                g_import_redirect.r9 = regs[REG_R9];
                g_import_redirect.r10 = regs[REG_R10];
                g_import_redirect.r11 = regs[REG_R11];
            }
            (void)host_binding_uses_stack;
            if (host_binding && !host_binding_uses_stack &&
                g_rdtsc_pin_enabled && g_single_step_disabled) {
                static const char message[] =
                    "[RDTSC_HOST_SCOPE] pinned host binding has no return trampoline\n";
                ssize_t ignored = write(STDERR_FILENO, message,
                                        sizeof(message) - 1);
                (void)ignored;
                _exit(127);
            }
            if (host_binding) {
                g_last_binding_guest_va =
                    (uint64_t)(uintptr_t)info->si_addr;
                g_last_binding_rax = 0;
                g_last_binding_rax_reported = 0;
            }
            ctx->uc_mcontext.gregs[REG_RIP] = (greg_t)(uintptr_t)host_target;
            if (host_binding) {
                /* Host bindings must run atomically with respect to the guest
                 * single-step tracer; otherwise TF traps inside libc. */
                int tf_before = host_binding_tf_before;
                ctx->uc_mcontext.gregs[REG_EFL] &= ~((greg_t)0x100);
                fprintf(stderr,
                        "[GUEST_API_TRACE_MODE] guest_va=0x%016" PRIXPTR
                        " host_target=%p domain=HOST tf=OFF"
                        " hint=HOST_BINDING_ATOMIC\n",
                        (uintptr_t)info->si_addr, host_target);
                /* Mandatory completeness re-arm.  The host binding clears TF so
                 * the stub and its libc calls do not trap per instruction; TF
                 * must be restored on the guest return, otherwise the guest runs
                 * untraced until an incidental trigger and the RKTRACE gets
                 * silent holes of thousands of instructions.  Restore TF only
                 * when it was actually set before the binding (guest- or
                 * tracer-visible) and the pushed return address is a real guest
                 * address. */
                if (stack_word &&
                    lwk_tf_rearm_after_host_binding(
                        tf_before,
                        lwk_address_space_lookup_guest((uintptr_t)stack_word) != NULL,
                        g_trace_allow_return_fd >= 0,
                        bp_slot_free()) == 1) {
                    if (!g_trace_allow_return_action_installed) {
                        struct sigaction sret;
                        memset(&sret, 0, sizeof(sret));
                        sret.sa_sigaction = trace_allow_return_handler;
                        sret.sa_flags = SA_SIGINFO | SA_RESTART;
                        sigemptyset(&sret.sa_mask);
                        if (sigaction(TRACE_ALLOW_RETURN_SIGNAL, &sret, NULL) == 0)
                            g_trace_allow_return_action_installed = 1;
                    }
                    if (g_trace_allow_return_action_installed) {
                        int rfd = open_allow_return_hwbp((uintptr_t)stack_word,
                                                         (pid_t)syscall(SYS_gettid));
                        if (rfd >= 0) {
                            (void)bp_slot_acquire("allow_step_over", 0);
                            g_trace_allow_return_fd = rfd;
                            g_trace_allow_return_addr = (uintptr_t)stack_word;
                            g_trace_allow_stepping_over = 1;
                            fprintf(stderr,
                                    "[GUEST_API_REARM] return=0x%016" PRIX64
                                    " hwbp=on\n", (uint64_t)stack_word);
                        }
                    }
                }
            } else if (!g_single_step_disabled && g_trace_active && !g_trace_done) {
                ctx->uc_mcontext.gregs[REG_EFL] |= (greg_t)0x100;
                tracer_claim_tf();
                fprintf(stderr,
                        "[GUEST_API_TRACE_MODE] guest_va=0x%016" PRIXPTR
                        " host_target=%p domain=GUEST tf=ON"
                        " hint=GUEST_SINGLE_STEP\n",
                        (uintptr_t)info->si_addr, host_target);
            }
            fprintf(stderr,
                    "[GUEST_API_DISPATCH_AFTER] rip=0x%016" PRIX64
                    " rax=0x%016" PRIX64 " rcx=0x%016" PRIX64
                    " rdx=0x%016" PRIX64 " rsp=0x%016" PRIX64 "\n",
                    (uint64_t)regs[REG_RIP], (uint64_t)regs[REG_RAX],
                    (uint64_t)regs[REG_RCX], (uint64_t)regs[REG_RDX],
                    (uint64_t)regs[REG_RSP]);
            g_segv_handler_active = 0;
            return;
        }
        fprintf(stderr, "[GUEST_API_UNMAPPED] guest_va=0x%lX\n",
                (unsigned long)(uintptr_t)info->si_addr);
    }
    if (info && ctx) {
        uintptr_t fault_rip = (uintptr_t)ctx->uc_mcontext.gregs[REG_RIP];
        uintptr_t fault_ea = (uintptr_t)info->si_addr;
        guest_access_t fault_access = (trapno == 14 &&
            (ctx->uc_mcontext.gregs[REG_ERR] & 0x2))
            ? GUEST_ACCESS_WRITE : GUEST_ACCESS_READ;
        guest_ptr_result_t mapping = runtime_guest_to_host(
            fault_ea, 0, fault_access);
        int fault_tx = fault_tx_begin(fault_rip);
        if (fault_tx) {
            fprintf(stderr,
                    "[FAULT_TX_ENTER] rip=0x%016" PRIXPTR
                    " fault_ea=0x%016" PRIXPTR " access=%s"
                    " r8_arch_ea=0x%016" PRIX64
                    " rax=0x%016" PRIX64 " rcx=0x%016" PRIX64
                    " r8=0x%016" PRIX64 " rsp=0x%016" PRIX64
                    " eflags=0x%016" PRIX64 " err=0x%llX\n",
                    fault_rip, fault_ea,
                    fault_access == GUEST_ACCESS_WRITE ? "WRITE" : "READ",
                    (uint64_t)ctx->uc_mcontext.gregs[REG_R8] + 0x10,
                    (uint64_t)ctx->uc_mcontext.gregs[REG_RAX],
                    (uint64_t)ctx->uc_mcontext.gregs[REG_RCX],
                    (uint64_t)ctx->uc_mcontext.gregs[REG_R8],
                    (uint64_t)ctx->uc_mcontext.gregs[REG_RSP],
                    (uint64_t)ctx->uc_mcontext.gregs[REG_EFL],
                    (unsigned long long)ctx->uc_mcontext.gregs[REG_ERR]);
            fault_tx_dump_code();
            fault_tx_log_mapping("FAULT_TX_CAS_EA",
                                 g_nt_kernel_guest_base +
                                     g_nt_gs_lock_field_rva + 0x18,
                                 4, GUEST_ACCESS_READ);
            fault_tx_log_mapping("FAULT_TX_RAX68", (uint64_t)ctx->uc_mcontext.gregs[REG_RAX] + 0x68,
                                 8, GUEST_ACCESS_READ);
            fault_tx_log_mapping("FAULT_TX_R8_10", (uint64_t)ctx->uc_mcontext.gregs[REG_R8] + 0x10,
                                 8, GUEST_ACCESS_READ);
        }
        uint8_t bytes[16] = {0};
        memcpy(bytes, (const void*)fault_rip, sizeof(bytes));
        if (diagnostic_trace_enabled() && !g_trace_events_stopped) {
            fprintf(stderr,
                    "[GUEST_MEMORY_FAULT] rip=0x%016" PRIXPTR
                    " fault_ea=0x%016" PRIXPTR " bytes=",
                    fault_rip, fault_ea);
            for (unsigned i = 0; i < sizeof(bytes); ++i)
                fprintf(stderr, "%02X%s", bytes[i], i + 1 == sizeof(bytes) ? "" : " ");
            fprintf(stderr, " access=%s region=%s host_ea=%p\n",
                    fault_access == GUEST_ACCESS_WRITE ? "WRITE" : "READ",
                    mapping.region_name ? mapping.region_name : "UNKNOWN",
                    mapping.host_ptr);
        }
        if (diagnostic_trace_enabled()) fprintf(stderr,
                "[GUEST_MEMORY_FAULT_REGS] rax=0x%016" PRIX64
                " rcx=0x%016" PRIX64 " rdx=0x%016" PRIX64
                " r8=0x%016" PRIX64 " r9=0x%016" PRIX64
                " rsp=0x%016" PRIX64 " err=0x%llX\n",
                (uint64_t)ctx->uc_mcontext.gregs[REG_RAX],
                (uint64_t)ctx->uc_mcontext.gregs[REG_RCX],
                (uint64_t)ctx->uc_mcontext.gregs[REG_RDX],
                (uint64_t)ctx->uc_mcontext.gregs[REG_R8],
                (uint64_t)ctx->uc_mcontext.gregs[REG_R9],
                (uint64_t)ctx->uc_mcontext.gregs[REG_RSP],
                (unsigned long long)ctx->uc_mcontext.gregs[REG_ERR]);
        if (mapping.host_ptr) {
            uint64_t value = 0;
            memcpy(&value, mapping.host_ptr, sizeof(value));
            if (diagnostic_trace_enabled()) fprintf(stderr, "[GUEST_MEMORY_VALUE] guest_ea=0x%016" PRIXPTR
                            " host_ea=%p value=0x%016" PRIX64 "\n",
                    fault_ea, mapping.host_ptr, value);
        }
        if (emulate_guest_memory_fault(info, ctx)) {
            uintptr_t resume_rip = (uintptr_t)ctx->uc_mcontext.gregs[REG_RIP];
            /* Linux clears TF while delivering SIGSEGV. Re-arm single-step
             * so an emulated guest instruction remains visible to RKTRACE. */
            int guest_instruction =
                (fault_rip >= g_image_base && fault_rip < g_image_end) ||
                (g_host_image_base &&
                 fault_rip >= g_host_image_base &&
                 fault_rip < g_host_image_base + (g_image_end - g_image_base));
            if (!g_single_step_disabled && g_trace_active && guest_instruction) {
                ctx->uc_mcontext.gregs[REG_EFL] |= (greg_t)0x100;
                tracer_claim_tf();
            }
            if (g_trace_active && guest_instruction) {
                /* A faulted guest instruction has no hardware PRE event. Emit
                 * the resumed instruction here, suppressing the duplicate PRE
                 * when that continuation immediately faults again.
                 *
                 * The resumed instruction can itself be TF-sensitive: a CMP
                 * that faults on an unmapped kernel VA is followed by PUSHFQ
                 * in the target's own flags-save idiom, and resuming straight
                 * into it executes it natively with the tracer's TF set.  The
                 * PUSHFQ then materializes 0x346 (physical flags) instead of
                 * 0x246 into the guest stack, and the packer stores that image
                 * in its spilled VM state.  Route the resume through the same
                 * virtualization the trap path uses. */
                if (g_emulated_resume_rip == fault_rip)
                    g_emulated_resume_rip = 0;
                if (virtualize_resume_sensitive_instruction(ctx)) {
                    g_emulated_resume_rip =
                        (uintptr_t)ctx->uc_mcontext.gregs[REG_RIP];
                } else {
                    GPR_SNAPSHOT resumed;
                    snapshot_regs(ctx->uc_mcontext.gregs, &resumed);
                    rktrace_emit_pre(&resumed);
                    g_emulated_resume_rip = resume_rip;
                    /* The next trap must attribute the retired instruction to
                     * this resume RIP; the learn-on-trap backstop
                     * (scrub_tracer_tf_from_native_pushfq) depends on it. */
                    g_prev_rip = resume_rip;
                }
            }
            if (diagnostic_trace_enabled()) fprintf(stderr,
                    "[GUEST_MEMORY_RESUME] rip_before=0x%016" PRIXPTR
                    " rip_after=0x%016" PRIXPTR " decoded_len=%" PRIuPTR
                    " action=EMULATED post_rax=0x%016" PRIX64
                    " post_rcx=0x%016" PRIX64 " post_rdx=0x%016" PRIX64 "\n",
                    fault_rip, resume_rip, resume_rip - fault_rip,
                    (uint64_t)ctx->uc_mcontext.gregs[REG_RAX],
                    (uint64_t)ctx->uc_mcontext.gregs[REG_RCX],
                    (uint64_t)ctx->uc_mcontext.gregs[REG_RDX]);
            if (fault_tx) {
                fprintf(stderr,
                        "[FAULT_TX_RETURN_TO_GUEST] rip_before=0x%016" PRIXPTR
                        " rip_after=0x%016" PRIXPTR " rax=0x%016" PRIX64
                        " rcx=0x%016" PRIX64 " r8=0x%016" PRIX64
                        " eflags=0x%016" PRIX64 "\n",
                        fault_rip, resume_rip,
                        (uint64_t)ctx->uc_mcontext.gregs[REG_RAX],
                        (uint64_t)ctx->uc_mcontext.gregs[REG_RCX],
                        (uint64_t)ctx->uc_mcontext.gregs[REG_R8],
                        (uint64_t)ctx->uc_mcontext.gregs[REG_EFL]);
            }
            {
                const char* spin_rva = getenv("LWK_SPIN_TRACE_RVA");
                if (spin_rva && *spin_rva && g_image_base &&
                    (uint64_t)(fault_rip - g_image_base) ==
                        strtoull(spin_rva, NULL, 0)) {
                    if (g_spin_trace_done && g_spin_trace_left > 0) {
                        fprintf(stderr,
                                "[SPIN_TRACE_REPEAT] rip=0x%016" PRIXPTR
                                " remaining=%d resume=0x%016" PRIXPTR "\n",
                                fault_rip, (int)g_spin_trace_left, resume_rip);
                        g_spin_trace_left = 0;
                        ctx->uc_mcontext.gregs[REG_EFL] &= ~(greg_t)0x100;
                    } else if (!g_spin_trace_done) {
                        const char* steps = getenv("LWK_SPIN_TRACE_STEPS");
                        int n = (steps && *steps) ? atoi(steps) : 200;
                        if (n > 0) {
                            g_spin_trace_left = n;
                            g_spin_trace_done = 1;
                            g_spin_trace_origin = fault_rip;
                            ctx->uc_mcontext.gregs[REG_EFL] |= (greg_t)0x100;
                            fprintf(stderr,
                                    "[SPIN_TRACE_ARM] rip=0x%016" PRIXPTR
                                    " steps=%d resume=0x%016" PRIXPTR "\n",
                                    fault_rip, n, resume_rip);
                            if (getenv("LWK_SPIN_DUMP")) {
                                uint64_t obj_base =
                                    (uint64_t)ctx->uc_mcontext.gregs[REG_RAX] -
                                    0x68;
                                void* obj_host = lwk_address_space_translate_read(
                                    obj_base, 8);
                                fprintf(stderr,
                                        "[SPIN_OBJ] base=0x%016" PRIX64
                                        " host=%p\n",
                                        obj_base, obj_host);
                                fprintf(stderr,
                                        "[SPIN_REGS] rax=0x%016" PRIX64
                                        " rbx=0x%016" PRIX64
                                        " rcx=0x%016" PRIX64
                                        " rdx=0x%016" PRIX64
                                        " rsi=0x%016" PRIX64
                                        " rdi=0x%016" PRIX64
                                        " rbp=0x%016" PRIX64
                                        " rsp=0x%016" PRIX64
                                        " r8=0x%016" PRIX64
                                        " r9=0x%016" PRIX64
                                        " r10=0x%016" PRIX64
                                        " r11=0x%016" PRIX64
                                        " r12=0x%016" PRIX64
                                        " r13=0x%016" PRIX64
                                        " r14=0x%016" PRIX64
                                        " r15=0x%016" PRIX64
                                        " eflags=0x%016" PRIX64 "\n",
                                        (uint64_t)ctx->uc_mcontext.gregs[REG_RAX],
                                        (uint64_t)ctx->uc_mcontext.gregs[REG_RBX],
                                        (uint64_t)ctx->uc_mcontext.gregs[REG_RCX],
                                        (uint64_t)ctx->uc_mcontext.gregs[REG_RDX],
                                        (uint64_t)ctx->uc_mcontext.gregs[REG_RSI],
                                        (uint64_t)ctx->uc_mcontext.gregs[REG_RDI],
                                        (uint64_t)ctx->uc_mcontext.gregs[REG_RBP],
                                        (uint64_t)ctx->uc_mcontext.gregs[REG_RSP],
                                        (uint64_t)ctx->uc_mcontext.gregs[REG_R8],
                                        (uint64_t)ctx->uc_mcontext.gregs[REG_R9],
                                        (uint64_t)ctx->uc_mcontext.gregs[REG_R10],
                                        (uint64_t)ctx->uc_mcontext.gregs[REG_R11],
                                        (uint64_t)ctx->uc_mcontext.gregs[REG_R12],
                                        (uint64_t)ctx->uc_mcontext.gregs[REG_R13],
                                        (uint64_t)ctx->uc_mcontext.gregs[REG_R14],
                                        (uint64_t)ctx->uc_mcontext.gregs[REG_R15],
                                        (uint64_t)ctx->uc_mcontext.gregs[REG_EFL]);
                                {
                                    uint64_t sp =
                                        (uint64_t)ctx->uc_mcontext.gregs[REG_RSP];
                                    for (unsigned off = 0; off <= 0x240; off += 8) {
                                        void* h = lwk_address_space_translate_read(
                                            sp + off, 8);
                                        uint64_t v = 0;
                                        if (h) memcpy(&v, h, 8);
                                        fprintf(stderr,
                                                "[SPIN_STACK_Q] rsp+0x%03X = "
                                                "0x%016" PRIX64 "%s\n",
                                                off, v, h ? "" : " (unmapped)");
                                    }
                                    for (unsigned off = 0x500; off <= 0x900; off += 8) {
                                        void* h = lwk_address_space_translate_read(
                                            sp + off, 8);
                                        uint64_t v = 0;
                                        if (h) memcpy(&v, h, 8);
                                        if (h && (v || off >= 0x800))
                                            fprintf(stderr,
                                                    "[SPIN_STACK_Q] rsp+0x%03X = "
                                                    "0x%016" PRIX64 "%s\n",
                                                    off, v, h ? "" : " (unmapped)");
                                    }
                                }
                                {
                                    uint64_t buf = 0;
                                    void* bh = lwk_address_space_translate_read(
                                        obj_base, 8);
                                    if (bh) memcpy(&buf, bh, 8);
                                    fprintf(stderr,
                                            "[SPIN_BUF] base=0x%016" PRIX64 "\n",
                                            buf);
                                    for (unsigned off = 0; off < 0x200; off += 8) {
                                        void* h = lwk_address_space_translate_read(
                                            buf + off, 8);
                                        uint64_t v = 0;
                                        if (h) memcpy(&v, h, 8);
                                        fprintf(stderr,
                                                "[SPIN_BUF_Q] +0x%03X = 0x%016"
                                                PRIX64 "%s\n",
                                                off, v, h ? "" : " (unmapped)");
                                    }
                                }
                                for (unsigned off = 0; off < 0x150; off += 8) {
                                    void* h = lwk_address_space_translate_read(
                                        obj_base + off, 8);
                                    uint64_t v = 0;
                                    if (h) memcpy(&v, h, 8);
                                    fprintf(stderr,
                                            "[SPIN_OBJ_Q] +0x%03X = 0x%016"
                                            PRIX64 "%s\n",
                                            off, v, h ? "" : " (unmapped)");
                                }
                                uint64_t rsp_now =
                                    (uint64_t)ctx->uc_mcontext.gregs[REG_RSP];
                                fprintf(stderr,
                                        "[SPIN_STACK] rsp=0x%016" PRIX64 "\n",
                                        rsp_now);
                                for (unsigned off = 0; off < 0x1200; off += 8) {
                                    void* h = lwk_address_space_translate_read(
                                        rsp_now + off, 8);
                                    uint64_t v = 0;
                                    if (h) memcpy(&v, h, 8);
                                    if (h && g_image_base && v >= g_image_base &&
                                        v < g_image_end) {
                                        fprintf(stderr,
                                                "[SPIN_SRVA] off=0x%04X "
                                                "val=0x%016" PRIX64
                                                " rva=0x%08" PRIX64 "\n",
                                                off, v, v - g_image_base);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            {
                const char* sched_rva = getenv("LWK_SCHEDULE_ON_FAULT_RVA");
                if (sched_rva && *sched_rva && g_image_base && guest_instruction &&
                    (uint64_t)(fault_rip - g_image_base) ==
                        strtoull(sched_rva, NULL, 0) &&
                    !lwk_scheduler_in_guest_thread()) {
                    /* Run queued guest threads from a nested signal-safe
                     * context: give nested faults their own altstack and clear
                     * the reentrancy guard so a worker guest fault is emulated
                     * normally rather than aborting the outer handler. */
                    static unsigned char nested_altstack[1 << 20];
                    stack_t old_ss, new_ss;
                    memset(&new_ss, 0, sizeof(new_ss));
                    new_ss.ss_sp = nested_altstack;
                    new_ss.ss_size = sizeof(nested_altstack);
                    new_ss.ss_flags = 0;
                    int switched_altstack =
                        sigaltstack(&new_ss, &old_ss) == 0;
                    CRASH_RESULT saved_crash = g_crash;
                    g_segv_handler_active = 0;
                    lwk_scheduler_tick();
                    g_segv_handler_active = 1;
                    g_crash = saved_crash;
                    if (switched_altstack) {
                        stack_t discard;
                        (void)sigaltstack(&old_ss, &discard);
                    }
                }
            }
            g_fault_tx_active = 0;
            g_segv_handler_active = 0;
            return;
        }
        if (diagnostic_trace_enabled())
            fprintf(stderr, "[GUEST_MEMORY_RESUME] action=NOT_EMULATED\n");
        g_fault_tx_active = 0;
    }
    if (lwk_address_mode_is_strict() && info && ctx &&
        (uintptr_t)info->si_addr != (uintptr_t)ctx->uc_mcontext.gregs[REG_RIP] &&
        lwk_address_space_lookup_guest((uint64_t)(uintptr_t)info->si_addr)) {
        ++g_unsupported_faults_seen;
        ++g_unsupported_faults_fail_closed;
        fprintf(stderr, "[STRICT_UNSUPPORTED_MEMORY_OP] rip=0x%016" PRIXPTR
                        " guest_ea=0x%016" PRIXPTR " action=FAIL_CLOSED\n",
                (uintptr_t)ctx->uc_mcontext.gregs[REG_RIP],
                (uintptr_t)info->si_addr);
        g_crash.signal_number = signal_number;
        g_crash.fault_address = (uintptr_t)info->si_addr;
        g_crash.error_code = (uintptr_t)ctx->uc_mcontext.gregs[REG_ERR];
        snapshot_regs(ctx->uc_mcontext.gregs, &g_crash.regs);
        siglongjmp(g_crash_jump, 1);
    }
    if (redirect_guest_pointer_fault(info, ctx)) {
        if (fault_tx_trace_enabled() && ctx &&
            fault_tx_is_target_rip((uintptr_t)ctx->uc_mcontext.gregs[REG_RIP])) {
            fprintf(stderr,
                    "[FAULT_TX_RETURN_TO_GUEST] mode=POINTER_REDIRECT"
                    " rip=0x%016" PRIX64 " rax=0x%016" PRIX64
                    " rcx=0x%016" PRIX64 " r8=0x%016" PRIX64
                    " eflags=0x%016" PRIX64 "\n",
                    (uint64_t)ctx->uc_mcontext.gregs[REG_RIP],
                    (uint64_t)ctx->uc_mcontext.gregs[REG_RAX],
                    (uint64_t)ctx->uc_mcontext.gregs[REG_RCX],
                    (uint64_t)ctx->uc_mcontext.gregs[REG_R8],
                    (uint64_t)ctx->uc_mcontext.gregs[REG_EFL]);
        }
        g_fault_tx_active = 0;
        lwk_address_space_record_register_rewrite_fallback();
        g_segv_handler_active = 0;
        return;
    }

    g_crash.signal_number = signal_number;
    g_crash.fault_address = info ? (uintptr_t)info->si_addr : 0;
    if (ctx) {
        g_crash.error_code = (uintptr_t)ctx->uc_mcontext.gregs[REG_ERR];
        snapshot_regs(ctx->uc_mcontext.gregs, &g_crash.regs);
    }
    siglongjmp(g_crash_jump, 1);
}

static void run_strict_unsupported_negative_test(void) {
#ifndef _WIN32
    if (!lwk_address_mode_is_strict()) return;

    pid_t child = fork();
    if (child < 0) return;
    if (child == 0) {
        const size_t page = 0x1000;
        const uint64_t code_guest = UINT64_C(0x180000000);
        const uint64_t data_guest = UINT64_C(0x181000000);
        int fd = (int)syscall(SYS_memfd_create, "lwk-negative-code", 1u);
        if (fd < 0 || ftruncate(fd, (off_t)page) != 0) _exit(2);
        uint8_t* host = mmap(NULL, page, PROT_READ | PROT_WRITE | PROT_EXEC,
                             MAP_SHARED, fd, 0);
        uint8_t* guest = mmap((void*)(uintptr_t)code_guest, page,
                              PROT_READ | PROT_WRITE | PROT_EXEC,
                              MAP_SHARED | MAP_FIXED_NOREPLACE, fd, 0);
        close(fd);
        uint8_t* data = mmap(NULL, page, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (host == MAP_FAILED || guest == MAP_FAILED || data == MAP_FAILED)
            _exit(2);

        /* mov rax,data_guest; xchg [rax],rcx; ret. XCHG memory is unsupported. */
        uint8_t code[32] = {0x48, 0xB8};
        memcpy(code + 2, &data_guest, sizeof(data_guest));
        code[10] = 0x48; code[11] = 0x87; code[12] = 0x08; code[13] = 0xC3;
        memcpy(host, code, 14);
        if (lwk_address_space_register(code_guest, host, page,
                                       LWK_REGION_PERM_READ | LWK_REGION_PERM_EXEC,
                                       LWK_REGION_IMAGE_CODE, 0, NULL) != 0 ||
            lwk_address_space_register(data_guest, data, page,
                                       LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
                                       LWK_REGION_OBJECT, 0, NULL) != 0)
            _exit(2);

        g_trace_active = 0;
        if (sigsetjmp(g_crash_jump, 1) == 0) {
            ((void (*)(void))(uintptr_t)code_guest)();
            _exit(1); /* unsupported operation unexpectedly completed */
        }
        _exit(0); /* strict handler failed closed */
    }

    int status = 0;
    if (waitpid(child, &status, 0) == child && WIFEXITED(status) &&
        WEXITSTATUS(status) == 0) {
        g_strict_negative_test_pass = 1;
    }
    fprintf(stderr, "[STRICT_NEGATIVE_UNSUPPORTED] pass=%d\n",
            g_strict_negative_test_pass);
#endif
}

static int install_signal_handlers(struct sigaction* old_segv,
                                   struct sigaction* old_trap) {
    if (lwk_host_signal_stack_install(&g_host_signal_stack) != 0) return -1;

    struct sigaction segv;
    memset(&segv, 0, sizeof(segv));
    segv.sa_sigaction = segv_handler;
    segv.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESTART;
    sigemptyset(&segv.sa_mask);
    if (sigaction(SIGSEGV, &segv, old_segv) != 0) return -1;
    /* Stack interventions can deliberately poison a pointer; classify the
     * resulting bus fault through the same controlled crash path. */
    sigaction(SIGBUS, &segv, NULL);

    struct sigaction trap;
    memset(&trap, 0, sizeof(trap));
    trap.sa_sigaction = trap_handler;
    trap.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESTART;
    sigemptyset(&trap.sa_mask);
    if (sigaction(SIGTRAP, &trap, old_trap) != 0) {
        sigaction(SIGSEGV, old_segv, NULL);
        (void)lwk_host_signal_stack_uninstall(&g_host_signal_stack);
        return -1;
    }
    struct sigaction trace_ignore_signal;
    memset(&trace_ignore_signal, 0, sizeof(trace_ignore_signal));
    trace_ignore_signal.sa_sigaction = trace_ignore_async_handler;
    trace_ignore_signal.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESTART;
    sigemptyset(&trace_ignore_signal.sa_mask);
    if (sigaction(SIGRTMIN + 6, &trace_ignore_signal, NULL) != 0) {
        sigaction(SIGTRAP, old_trap, NULL);
        sigaction(SIGSEGV, old_segv, NULL);
        (void)lwk_host_signal_stack_uninstall(&g_host_signal_stack);
        return -1;
    }
    struct sigaction tf_slot_signal;
    memset(&tf_slot_signal, 0, sizeof(tf_slot_signal));
    tf_slot_signal.sa_sigaction = tf_slot_hwbp_handler;
    tf_slot_signal.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESTART;
    sigemptyset(&tf_slot_signal.sa_mask);
    if (sigaction(SIGRTMIN + 7, &tf_slot_signal, NULL) != 0) {
        sigaction(SIGTRAP, old_trap, NULL);
        sigaction(SIGSEGV, old_segv, NULL);
        (void)lwk_host_signal_stack_uninstall(&g_host_signal_stack);
        return -1;
    }
    struct sigaction hwwrite_signal;
    memset(&hwwrite_signal, 0, sizeof(hwwrite_signal));
    hwwrite_signal.sa_sigaction = hwwrite_hwbp_handler;
    hwwrite_signal.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESTART;
    sigemptyset(&hwwrite_signal.sa_mask);
    if (sigaction(HWWRITE_SIGNAL, &hwwrite_signal, NULL) != 0) {
        sigaction(SIGTRAP, old_trap, NULL);
        sigaction(SIGSEGV, old_segv, NULL);
        (void)lwk_host_signal_stack_uninstall(&g_host_signal_stack);
        return -1;
    }
    struct sigaction anchor_signal;
    memset(&anchor_signal, 0, sizeof(anchor_signal));
    anchor_signal.sa_sigaction = anchor_hwbp_handler;
    anchor_signal.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESTART;
    sigemptyset(&anchor_signal.sa_mask);
    if (sigaction(HWWRITE_ANCHOR_SIGNAL, &anchor_signal, NULL) != 0) {
        fprintf(stderr, "[HWWRITE_ANCHOR] sigaction failed errno=%d\n", errno);
    }
    struct sigaction consumer_signal;
    memset(&consumer_signal, 0, sizeof(consumer_signal));
    consumer_signal.sa_sigaction = consumer_hwbp_handler;
    consumer_signal.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESTART;
    sigemptyset(&consumer_signal.sa_mask);
    if (sigaction(HWWRITE_CONSUMER_SIGNAL, &consumer_signal, NULL) != 0) {
        fprintf(stderr, "[HWWRITE_CONSUMER] sigaction failed errno=%d\n", errno);
    }
    fprintf(stderr, "[SIGNAL_STACK_CONFIG] base=0x%016" PRIXPTR
                    " end=0x%016" PRIXPTR " size=0x%X guard=0x%zX\n",
            (uintptr_t)g_host_signal_stack.base,
            (uintptr_t)g_host_signal_stack.base + g_host_signal_stack.size,
            (unsigned)g_host_signal_stack.size,
            (size_t)((g_host_signal_stack.mapping_size -
                      g_host_signal_stack.size) / 2));
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Clean DriverEntry stack                                                    */
/* ------------------------------------------------------------------------- */

static ucontext_t g_main_context;
static NTSTATUS g_driver_status = STATUS_ACCESS_VIOLATION;

static MEM_DECODE decode_memory_operand(uintptr_t rip,
                                        const uint8_t* bytes,
                                        PREFIX_INFO prefix,
                                        size_t opcode_length,
                                        size_t immediate_length,
                                        const GPR_SNAPSHOT* regs);

static void intervene_gap_load(const GPR_SNAPSHOT* regs) {
    const char* id_text = getenv("LWK_GAP_ID");
    const char* mode = getenv("LWK_GAP_MODE");
    if (!regs || !id_text || !mode || !*mode) return;
    long id = strtol(id_text, NULL, 0);
    if (id < 1 || (size_t)id > g_target_profile.gap_count) return;
    const LWK_TARGET_GAP_PROFILE* gap = &g_target_profile.gaps[id - 1];
    if (regs->rip != g_image_base + gap->rip_rva) return;

    uint8_t bytes[BYTE_SNAPSHOT];
    copy_instruction_bytes(regs->rip, bytes);
    PREFIX_INFO prefix = parse_prefixes(bytes);
    size_t opcode_length = bytes[prefix.length] == 0x0F ? 2 : 1;
    MEM_DECODE mem = decode_memory_operand(regs->rip, bytes, prefix,
                                           opcode_length, 0, regs);
    if (!mem.valid || mem.ea == 0) return;

    uint64_t value = gap->observed_value;
    if (strcmp(mode, "A") == 0)
        value = gap->writer_value;
    else if (strcmp(mode, "MASK") == 0)
        value ^= gap->required_mask;
    else if (strcmp(mode, "FLAG") == 0) {
        const char* bit_text = getenv("LWK_GAP_FLAG_BIT");
        if (!bit_text || !*bit_text) return;
        unsigned bit = (unsigned)strtoul(bit_text, NULL, 0);
        if (bit >= 64) return;
        value ^= UINT64_C(1) << bit;
    }
    else
        return;
    memcpy((void*)mem.ea, &value, sizeof(value));
    fprintf(stderr, "[GAP_INTERVENTION] id=%ld mode=%s rip=0x%016" PRIXPTR
                    " ea=0x%016" PRIXPTR " value=0x%016" PRIX64 "\n",
            id, mode, regs->rip, mem.ea, value);
}

static void intervene_state_bit62(const GPR_SNAPSHOT* regs) {
    static const char* forced = NULL;
    static int latched = 0;
    if (!latched) {
        forced = getenv("LWK_FORCE_STATE_BIT62");
        latched = 1;
    }
    if (!regs || !forced || !*forced ||
        g_prev_rip != g_image_base + UINT64_C(0x2D782C6)) return;
    unsigned bit = (unsigned)strtoul(forced, NULL, 0);
    if (bit > 1) return;
    uintptr_t ea = (uintptr_t)(regs->gpr[2] + regs->gpr[0]);
    uint64_t value = 0;
    memcpy(&value, (const void*)ea, sizeof(value));
    value = bit ? value | (UINT64_C(1) << 62)
                : value & ~(UINT64_C(1) << 62);
    memcpy((void*)ea, &value, sizeof(value));
    fprintf(stderr, "[STATE_SINK_INTERVENTION] ea=0x%016" PRIXPTR
                    " bit62=%u value=0x%016" PRIX64 "\n",
            ea, bit, value);
}

static void intervene_reducer_inputs(const GPR_SNAPSHOT* regs) {
    if (!regs || !g_env_force_reducer_inputs ||
        regs->rip != g_image_base + UINT64_C(0x2F606B2)) return;
    *(uint8_t*)(regs->gpr[4] + 0x08) = 1;
    *(uint8_t*)(regs->gpr[4] + 0x28) = 1;
    *(uint8_t*)(regs->gpr[4] + 0x30) = 1;
    *(uint8_t*)(regs->gpr[4] + 0x48) = 1;
    *(uint8_t*)(regs->gpr[4] + 0x170) = 1;
    fprintf(stderr, "[REDUCER_INPUT_INTERVENTION] rsp08=1 rsp28=1 rsp30=1"
                    " rsp48=1 rsp170=1\n");
}

static void apply_entry_register_mutation(void) {
    static const struct {
        const char* name;
        int reg;
    } registers[] = {
        {"RAX", REG_RAX}, {"RBX", REG_RBX}, {"RCX", REG_RCX},
        {"RDX", REG_RDX}, {"RSI", REG_RSI}, {"RDI", REG_RDI},
        {"RBP", REG_RBP}, {"RSP", REG_RSP}, {"R8", REG_R8},
        {"R9", REG_R9}, {"R10", REG_R10}, {"R11", REG_R11},
        {"R12", REG_R12}, {"R13", REG_R13}, {"R14", REG_R14},
        {"R15", REG_R15},
    };
    for (size_t i = 0; i < sizeof(registers) / sizeof(registers[0]); ++i) {
        char env_name[32];
        snprintf(env_name, sizeof(env_name), "LWK_MUT_ENTRY_%s", registers[i].name);
        const char* value = getenv(env_name);
        if (!value || !*value) continue;
        uint64_t replacement = strtoull(value, NULL, 0);
        g_driver_context.uc_mcontext.gregs[registers[i].reg] = (greg_t)replacement;
        fprintf(stderr, "[ENTRY_MUTATION] reg=%s value=0x%016" PRIX64 "\n",
                registers[i].name, replacement);
    }
}

static void stack_write_trace_enable(void) {
    if (!g_critical_ea) return;
    uintptr_t page = g_critical_ea & ~(uintptr_t)0xFFF;
    int result = mprotect((void*)page, 0x1000, PROT_READ);
    fprintf(stderr, "[STACK_WRITE_ARM] ea=0x%016" PRIXPTR
                    " page=0x%016" PRIXPTR " result=%d errno=%d\n",
            g_critical_ea, page, result, result == 0 ? 0 : errno);
    if (result == 0)
        g_stack_write_trace_enabled = 1;
}

static void stack_write_trace_disable(void) {
    if (g_stack_write_trace_enabled && g_critical_ea) {
        uintptr_t page = g_critical_ea & ~(uintptr_t)0xFFF;
        mprotect((void*)page, 0x1000, PROT_READ | PROT_WRITE);
    }
    g_stack_write_trace_enabled = 0;
    g_stack_write_pending = 0;
}

static int stack_write_address(uintptr_t ea) {
    if (!g_stack_write_trace_enabled) return 0;
    uintptr_t page = g_critical_ea & ~(uintptr_t)0xFFF;
    return ea >= page && ea < page + 0x1000;
}

static void stack_write_trace_print(const STACK_WRITE_EVENT* event) {
    if (!event) return;
    fprintf(stderr, "[STACK_WRITE] seq=%" PRIu64
                    " rip=0x%016" PRIXPTR " ea=0x%016" PRIXPTR
                    " rsp=0x%016" PRIXPTR " old=0x%016" PRIX64
                    " new=0x%016" PRIX64 " width=%u kind=%s\n",
            event->sequence, event->rip, event->ea, event->rsp,
            event->old_value, event->new_value, event->width,
            event->access_kind == 1 ? "STORE" : "RMW_OR_UNKNOWN");
}

static void stack_snapshot_capture(unsigned phase, const char* name) {
    if (phase >= STACK_SNAPSHOT_COUNT || !g_stack_snapshot_base ||
        !g_stack_snapshot_size || !name)
        return;
    if (!g_stack_snapshots[phase]) {
        g_stack_snapshots[phase] = malloc(g_stack_snapshot_size);
        if (!g_stack_snapshots[phase]) return;
    }
    memcpy(g_stack_snapshots[phase], (const void*)g_stack_snapshot_base,
           g_stack_snapshot_size);
    fprintf(stderr, "[STACK_SNAPSHOT] phase=%s base=0x%016" PRIXPTR
                    " size=0x%zX\n",
            name, g_stack_snapshot_base, g_stack_snapshot_size);
}

static int stack_snapshot_value(unsigned phase, uintptr_t ea, uint64_t* value) {
    if (phase >= STACK_SNAPSHOT_COUNT || !value || !g_stack_snapshots[phase] ||
        ea < g_stack_snapshot_base ||
        ea > g_stack_snapshot_base + g_stack_snapshot_size - sizeof(uint64_t))
        return 0;
    memcpy(value, g_stack_snapshots[phase] + (ea - g_stack_snapshot_base),
           sizeof(*value));
    return 1;
}

static void stack_snapshot_print_critical(void) {
    if (!g_critical_ea) return;
    fprintf(stderr, "[STACK_CRITICAL] ea=0x%016" PRIXPTR, g_critical_ea);
    for (unsigned phase = 0; phase < STACK_SNAPSHOT_COUNT; ++phase) {
        uint64_t value;
        if (stack_snapshot_value(phase, g_critical_ea, &value))
            fprintf(stderr, " S%u=0x%016" PRIX64, phase, value);
    }
    fprintf(stderr, " live=0x%016" PRIX64 "\n",
            *(const uint64_t*)g_critical_ea);
}

static void stack_snapshot_destroy(void) {
    for (unsigned i = 0; i < STACK_SNAPSHOT_COUNT; ++i) {
        free(g_stack_snapshots[i]);
        g_stack_snapshots[i] = NULL;
    }
    for (unsigned i = 0; i < EARLY_SNAPSHOT_COUNT; ++i) {
        free(g_early_snapshots[i]);
        g_early_snapshots[i] = NULL;
    }
    g_stack_snapshot_base = 0;
    g_stack_snapshot_size = 0;
}

static __attribute__((noinline)) void apply_slot_160_mutation(uintptr_t slot_160_ea,
                                                              const char* phase) {
    if (!g_slot_160_mutation_enabled) return;
    *(uint64_t*)slot_160_ea = g_slot_160_mutation_value;
    fprintf(stderr, "[STACK_SLOT_160_MUTATION] phase=%s ea=0x%016" PRIXPTR
                    " value=0x%016" PRIX64 "\n",
            phase, slot_160_ea, g_slot_160_mutation_value);
}

static void driver_context_entry(void) {
    /* The first entry instruction is the end of the causal window. */
    uintptr_t actual_rsp = 0;
    __asm__ volatile("mov %%rsp, %0" : "=r"(actual_rsp));
    ucontext_t actual_context;
    memset(&actual_context, 0, sizeof(actual_context));
    actual_context.uc_mcontext.gregs[REG_RIP] =
        (greg_t)(uintptr_t)__builtin_return_address(0);
    actual_context.uc_mcontext.gregs[REG_RSP] = (greg_t)actual_rsp;
    actual_context.uc_mcontext.gregs[REG_RBP] =
        (greg_t)(uintptr_t)__builtin_frame_address(0);
    print_stack_aliases("POST_RESTORE_ENTRY", actual_rsp, g_critical_ea);
    fprintf(stderr, "[CONTEXT_EDGE] phase=B6 actual_rip=0x%016" PRIXPTR
                    " actual_rsp=0x%016" PRIXPTR " critical=0x%016" PRIXPTR
                    " value=0x%016" PRIX64 "\n",
            (uintptr_t)__builtin_return_address(0), actual_rsp,
            g_critical_ea, load_memory_value(g_critical_ea, sizeof(uint64_t)));
    fprintf(stderr, "[STACK_FIRST_ENTRY] rip_return=0x%016" PRIXPTR
                    " rsp=0x%016" PRIXPTR " rbp=0x%016" PRIXPTR
                    " value=0x%016" PRIX64 "\n",
            (uintptr_t)__builtin_return_address(0), actual_rsp,
            (uintptr_t)__builtin_frame_address(0),
            load_memory_value(g_saved_critical_ea, sizeof(uint64_t)));
    stack_write_trace_disable();
    stack_snapshot_capture(STACK_SNAPSHOT_S4, "S4");
    stack_snapshot_capture(STACK_SNAPSHOT_S5, "S5");
    print_stack_page_diff();
    dump_restored_frame("POST_RESTORE", STACK_SNAPSHOT_S4, actual_rsp,
                        &g_driver_context);
    stack_snapshot_print_critical();
    stack_snapshot_capture(STACK_SNAPSHOT_S6, "S6");
    stack_snapshot_capture(STACK_SNAPSHOT_S7, "S7");
    g_driver_status = g_driver_entry(g_driver_object, g_registry_path);
    stack_write_trace_disable();
}


#ifdef LWK_HAVE_UNICORN
#include <pthread.h>
#include <unicorn/unicorn.h>

/* Import stubs are ms_abi host functions; up to four register arguments. */
typedef uint64_t (__attribute__((ms_abi)) *LWK_MS_FN4)(uint64_t, uint64_t,
                                                       uint64_t, uint64_t);

/* Opt-in Unicorn CPU backend (LWK_CPU_BACKEND=unicorn).
 *
 * The native path runs the guest in-process with TF single-step and signals.
 * This backend runs the same image and the same address-space contents inside
 * Unicorn instead: every harness region is mapped into the engine with
 * uc_mem_map_ptr (identity to its host backing), each instruction is offered to
 * the existing RKTRACE/chunk emitter, and import bindings are dispatched as
 * host calls that change only RAX (the Kernemul redirect convention).
 *
 * Native stays the default; this path exists so the comparison can run without
 * single-step and to A/B the two execution models. */
typedef struct _LWK_UC_RUN {
    uc_engine* uc;
    uint64_t gate;
    uint64_t steps;
    uint64_t import_calls;
    uint64_t unmapped_faults;
    int halt_reason; /* 1 gate, 2 step limit, 3 unmapped */
    int redirect;
    int fast_mode;
    uint64_t progress_every;
    uint64_t last_rip;
} LWK_UC_RUN;

static LWK_UC_RUN g_uc_run;
static void uc_read_snapshot(uc_engine* uc, GPR_SNAPSHOT* out);
static void uc_maybe_refresh_kuser(void);
static uint64_t g_uc_dbg_trace_import = UINT64_MAX;
static uint64_t g_uc_dbg_trace_steps = 0;
static uint64_t g_uc_dbg_trace_remaining = 0;
static uint64_t g_uc_dbg_trace_start_rip = 0;
static int g_uc_dbg_trace_started = 1;
static int g_uc_pending_context_valid = 0;
static LWK_AMD64_CONTEXT g_uc_pending_context;
static int g_uc_probe_trace_pending = 0;
static int g_uc_probe_trace_armed = 0;
static uint64_t g_uc_probe_trace_steps = 0;
static int g_uc_native_fast_pending = 0;
static int g_uc_native_fast_used = 0;
static unsigned g_uc_native_fast_count = 0;
#define UC_NATIVE_FAST_MAX_TRIGGERS 8
static uint64_t g_uc_native_fast_trigger_rips[UC_NATIVE_FAST_MAX_TRIGGERS];
static int g_uc_native_fast_trigger_cont[UC_NATIVE_FAST_MAX_TRIGGERS];
static size_t g_uc_native_fast_trigger_count = 0;
static int g_uc_native_fast_cont_hit = 0;
static int g_uc_native_hybrid_active = 0;
static int g_uc_native_hybrid_need_step = 0;
static unsigned g_uc_native_fast_log_count = 0;
static int g_uc_native_fast_verbose = 0;

static int uc_native_fast_trigger_is_cont(uint64_t rip) {
    for (size_t i = 0; i < g_uc_native_fast_trigger_count; ++i)
        if (g_uc_native_fast_trigger_rips[i] == rip)
            return g_uc_native_fast_trigger_cont[i];
    return 0;
}

static void uc_native_fast_add_trigger(uint64_t rip, int continuous) {
    if (!rip || g_uc_native_fast_trigger_count >= UC_NATIVE_FAST_MAX_TRIGGERS)
        return;
    for (size_t i = 0; i < g_uc_native_fast_trigger_count; ++i) {
        if (g_uc_native_fast_trigger_rips[i] == rip) {
            if (continuous) g_uc_native_fast_trigger_cont[i] = 1;
            return;
        }
    }
    size_t i = g_uc_native_fast_trigger_count++;
    g_uc_native_fast_trigger_rips[i] = rip;
    g_uc_native_fast_trigger_cont[i] = continuous;
}

static void uc_native_fast_parse_rips(const char* env_name, int continuous) {
    const char* env = getenv(env_name);
    if (!env || !*env) return;
    char buf[512];
    snprintf(buf, sizeof(buf), "%s", env);
    char* save = NULL;
    for (char* tok = strtok_r(buf, ", ", &save); tok;
         tok = strtok_r(NULL, ", ", &save)) {
        char* end = NULL;
        uint64_t rip = strtoull(tok, &end, 0);
        if (end != tok && rip)
            uc_native_fast_add_trigger(rip, continuous);
    }
}

static int uc_native_fast_site_present(uint64_t rip, const uint8_t* expect,
                                       size_t size) {
    const uint8_t* p =
        (const uint8_t*)lwk_address_space_translate_read(rip, size);
    return p && memcmp(p, expect, size) == 0;
}

static void uc_dbg_trace_hook(uc_engine* uc, uint64_t address, uint32_t size,
                              void* user) {
    (void)size; (void)user;
    if (g_uc_dbg_trace_start_rip && !g_uc_dbg_trace_started) {
        if (address != g_uc_dbg_trace_start_rip) return;
        g_uc_dbg_trace_started = 1;
        g_uc_dbg_trace_remaining = g_uc_dbg_trace_steps;
        fprintf(stderr, "[UNICORN_TRACE_START] rip=0x%016" PRIX64
                        " steps=%llu\n", address,
                (unsigned long long)g_uc_dbg_trace_steps);
    }
    if (!g_uc_dbg_trace_remaining || address < g_image_base ||
        address >= g_image_end)
        return;
    GPR_SNAPSHOT cur;
    uc_read_snapshot(uc, &cur);
    fprintf(stderr, "[UNICORN_TRACE] n=%llu rip=0x%016" PRIX64
                    " rflags=0x%016" PRIX64 " rax=0x%016" PRIX64
                    " rcx=0x%016" PRIX64 " rdx=0x%016" PRIX64
                    " rbx=0x%016" PRIX64 " rsp=0x%016" PRIX64
                    " rbp=0x%016" PRIX64 " rsi=0x%016" PRIX64
                    " rdi=0x%016" PRIX64 " r8=0x%016" PRIX64
                    " r9=0x%016" PRIX64 " r10=0x%016" PRIX64
                    " r11=0x%016" PRIX64 " r12=0x%016" PRIX64
                    " r13=0x%016" PRIX64 " r14=0x%016" PRIX64
                    " r15=0x%016" PRIX64 "\n",
            (unsigned long long)(g_uc_dbg_trace_steps -
                                 g_uc_dbg_trace_remaining),
            address, cur.rflags, cur.gpr[0], cur.gpr[1], cur.gpr[2],
            cur.gpr[3], cur.gpr[4], cur.gpr[5], cur.gpr[6], cur.gpr[7],
            cur.gpr[8], cur.gpr[9], cur.gpr[10], cur.gpr[11], cur.gpr[12],
            cur.gpr[13], cur.gpr[14], cur.gpr[15]);
    --g_uc_dbg_trace_remaining;
}

static const int g_uc_reg_ids[16] = {
    UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX,
    UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI,
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R10, UC_X86_REG_R11,
    UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15,
};

typedef struct _UC_RANGE {
    uint64_t base;
    uint64_t end;
} UC_RANGE;

#define UC_MAX_MAPPED 4096
static UC_RANGE g_uc_mapped[UC_MAX_MAPPED];
static size_t g_uc_mapped_count;

static void uc_read_snapshot(uc_engine* uc, GPR_SNAPSHOT* out) {
    memset(out, 0, sizeof(*out));
    for (unsigned i = 0; i < 16; ++i) {
        uint64_t value = 0;
        if (uc_reg_read(uc, g_uc_reg_ids[i], &value) == UC_ERR_OK)
            out->gpr[i] = value;
    }
    uint64_t rip = 0;
    uint64_t flags = 0;
    (void)uc_reg_read(uc, UC_X86_REG_RIP, &rip);
    (void)uc_reg_read(uc, UC_X86_REG_EFLAGS, &flags);
    out->rip = rip;
    out->rflags = flags;
}

static void uc_range_add(uint64_t base, uint64_t end) {
    if (g_uc_mapped_count < UC_MAX_MAPPED) {
        g_uc_mapped[g_uc_mapped_count].base = base;
        g_uc_mapped[g_uc_mapped_count].end = end;
        ++g_uc_mapped_count;
    }
}

typedef struct _UC_REGION {
    uint64_t base;
    uint64_t end;
    void* host;
    size_t size;
} UC_REGION;

/* Unicorn x86_64 uses TARGET_PHYS_ADDR_SPACE_BITS=52 for linear/physical
 * addresses (paging is off in this backend), so a guest VA above bit 51 is
 * truncated before the RAM lookup.  Map every region at its 52-bit alias and
 * keep guest VA translation in LWK's own tables. */
#define UC_PHYS_MASK UINT64_C(0xFFFFFFFFFFFFF)
static uint64_t uc_phys_addr(uint64_t guest_va) {
    return guest_va & UC_PHYS_MASK;
}

static int uc_region_cmp(const void* a, const void* b) {
    const UC_REGION* x = (const UC_REGION*)a;
    const UC_REGION* y = (const UC_REGION*)b;
    if (x->size < y->size) return -1;
    if (x->size > y->size) return 1;
    return x->base < y->base ? -1 : (x->base > y->base);
}

/* Map every harness region page-rounded, splitting around islands already
 * mapped (aliases and overlapping section rounding are skipped naturally). */
static int uc_map_regions(uc_engine* uc) {
    size_t count = lwk_address_space_region_count();
    size_t mem_count = lwk_mem_region_count();
    if (!count && !mem_count) return -1;
    UC_REGION* regions = calloc(count + mem_count + 1, sizeof(UC_REGION));
    if (!regions) return -1;
    size_t used = 0;
    /* Do not pre-map the whole kernel object arena.  A section view is
     * registered inside the arena VA range but backed by the file data
     * (`lwk_section_map_view`), not by the arena's mmap; mapping the arena
     * wholesale would pin Unicorn's view pages to the stale arena backing.
     * Register the individual regions instead so lazy/pending mapping always
     * uses the current region's host_base. */
    for (size_t i = 0; i < count; ++i) {
        const LwkGuestRegion* r = lwk_address_space_region_at(i);
        if (!r || !r->host_base || !r->size) continue;
        if (r->region_class == LWK_REGION_KERNEL_EXPORT) continue;
        if (r->guest_base & 0xFFFu) continue;
        size_t span = (r->size + 0xFFFu) & ~(size_t)0xFFFu;
        regions[used].base = uc_phys_addr(r->guest_base);
        regions[used].end = regions[used].base + span;
        regions[used].host = r->host_base;
        regions[used].size = span;
        ++used;
    }
    for (size_t i = 0; i < mem_count; ++i) {
        const lwk_memory_region_t* r = lwk_mem_region_at(i);
        if (!r || !r->host_base || !r->size) continue;
        if (r->guest_base & 0xFFFu) continue;
        size_t span = (r->size + 0xFFFu) & ~(size_t)0xFFFu;
        regions[used].base = uc_phys_addr(r->guest_base);
        regions[used].end = regions[used].base + span;
        regions[used].host = r->host_base;
        regions[used].size = span;
        ++used;
    }
    qsort(regions, used, sizeof(UC_REGION), uc_region_cmp);
    int result = 0;
    for (size_t i = 0; i < used && result == 0; ++i) {
        uint64_t cursor = regions[i].base;
        while (cursor < regions[i].end) {
            int covered = 0;
            for (size_t j = 0; j < g_uc_mapped_count; ++j) {
                if (g_uc_mapped[j].base <= cursor &&
                    g_uc_mapped[j].end > cursor) {
                    cursor = g_uc_mapped[j].end;
                    covered = 1;
                    break;
                }
            }
            if (covered) continue;
            uint64_t gap_end = regions[i].end;
            for (size_t j = 0; j < g_uc_mapped_count; ++j) {
                if (g_uc_mapped[j].base > cursor &&
                    g_uc_mapped[j].base < gap_end)
                    gap_end = g_uc_mapped[j].base;
            }
            if (gap_end > cursor) {
                void* host = (uint8_t*)regions[i].host +
                             (cursor - regions[i].base);
                uc_err err = uc_mem_map_ptr(uc, cursor, gap_end - cursor,
                                            UC_PROT_ALL, host);
                if (err != UC_ERR_OK) {
                    fprintf(stderr,
                            "[UNICORN_MAP_FAIL] base=0x%016" PRIX64
                            " size=0x%016" PRIX64 " err=%s\n",
                            cursor, gap_end - cursor, uc_strerror(err));
                    result = -1;
                    break;
                }
                uc_range_add(cursor, gap_end);
                cursor = gap_end;
            }
        }
    }
    free(regions);
    return result;
}

static int uc_map_pool_region(uc_engine* uc) {
    extern int kernel_pool_is_mapped(void);
    extern uint64_t kernel_pool_guest_base(void);
    extern size_t kernel_pool_total_size(void);
    extern void* kernel_pool_backing_ptr(void);
    if (!kernel_pool_is_mapped()) return 0;
    uint64_t base = kernel_pool_guest_base();
    size_t size = kernel_pool_total_size();
    void* backing = kernel_pool_backing_ptr();
    if (!base || !size || !backing || (base & 0xFFFu)) return 0;
    size_t span = (size + 0xFFFu) & ~(size_t)0xFFFu;
    uint64_t phys = uc_phys_addr(base);
    uint64_t end = phys + span;
    uint64_t cursor = phys;
    while (cursor < end) {
        int covered = 0;
        for (size_t j = 0; j < g_uc_mapped_count; ++j) {
            if (g_uc_mapped[j].base <= cursor &&
                g_uc_mapped[j].end > cursor) {
                cursor = g_uc_mapped[j].end;
                covered = 1;
                break;
            }
        }
        if (covered) continue;
        uint64_t gap_end = end;
        for (size_t j = 0; j < g_uc_mapped_count; ++j) {
            if (g_uc_mapped[j].base > cursor &&
                g_uc_mapped[j].base < gap_end)
                gap_end = g_uc_mapped[j].base;
        }
        if (gap_end > cursor) {
            void* host = (uint8_t*)backing + (cursor - phys);
            uc_err err = uc_mem_map_ptr(uc, cursor, gap_end - cursor,
                                        UC_PROT_ALL, host);
            if (err != UC_ERR_OK) {
                fprintf(stderr, "[UNICORN_MAP_POOL_FAIL] base=0x%016" PRIX64
                                " size=0x%016" PRIX64 " err=%s\n",
                        cursor, gap_end - cursor, uc_strerror(err));
                return -1;
            }
            uc_range_add(cursor, gap_end);
            cursor = gap_end;
        }
    }
    return 0;
}

static int uc_map_pending_regions(uc_engine* uc) {
    size_t before = g_uc_mapped_count;
    (void)uc_map_regions(uc);
    (void)uc_map_pool_region(uc);
    return g_uc_mapped_count != before ? 1 : 0;
}

static uint8_t g_uc_host_stack[0x20000] __attribute__((aligned(64)));
extern uint64_t lwk_uc_asm_call_ms(void* fn, uint64_t a1, uint64_t a2,
                                   uint64_t a3, uint64_t a4,
                                   void* host_rsp);
extern void lwk_uc_return_trampoline(void);

typedef struct _UC_NATIVE_CTX {
    uint64_t gpr[16];
    uint64_t rip;
    uint64_t rflags;
    uint8_t xmm[16][16];
    uint32_t mxcsr;
    uint32_t pad;
} UC_NATIVE_CTX;

static void lwk_uc_native_enter(const UC_NATIVE_CTX* ctx);

__asm__(
".text\n"
".globl lwk_uc_asm_call_ms\n"
".type lwk_uc_asm_call_ms,@function\n"
"lwk_uc_asm_call_ms:\n"
"    pushq %r15\n"
"    movq %rsp, %r15\n"
"    movq %r9, %rax\n"
"    movq %r8, %r9\n"
"    movq %rcx, %r8\n"
"    movq %rsi, %rcx\n"
"    movq %rax, %rsp\n"
"    jmp *%rdi\n"
".size lwk_uc_asm_call_ms, .-lwk_uc_asm_call_ms\n"
".globl lwk_uc_return_trampoline\n"
".type lwk_uc_return_trampoline,@function\n"
"lwk_uc_return_trampoline:\n"
"    movq %r15, %rsp\n"
"    popq %r15\n"
"    retq\n"
".size lwk_uc_return_trampoline, .-lwk_uc_return_trampoline\n"
".globl lwk_uc_native_enter\n"
".type lwk_uc_native_enter,@function\n"
"lwk_uc_native_enter:\n"
/* RDI points to UC_NATIVE_CTX: gpr[0..15] (0..120), rip(128), rflags(136),
 * xmm[16] (144..399), mxcsr(400).  Host callee-saved state is already held by
 * the sigsetjmp frame; a signal handler longjmps back to it. */
"    movq 128(%rdi), %rax\n"
"    movq %rax, lwk_uc_native_target_rip(%rip)\n"
"    ldmxcsr 400(%rdi)\n"
"    movdqu 144(%rdi), %xmm0\n"
"    movdqu 160(%rdi), %xmm1\n"
"    movdqu 176(%rdi), %xmm2\n"
"    movdqu 192(%rdi), %xmm3\n"
"    movdqu 208(%rdi), %xmm4\n"
"    movdqu 224(%rdi), %xmm5\n"
"    movdqu 240(%rdi), %xmm6\n"
"    movdqu 256(%rdi), %xmm7\n"
"    movdqu 272(%rdi), %xmm8\n"
"    movdqu 288(%rdi), %xmm9\n"
"    movdqu 304(%rdi), %xmm10\n"
"    movdqu 320(%rdi), %xmm11\n"
"    movdqu 336(%rdi), %xmm12\n"
"    movdqu 352(%rdi), %xmm13\n"
"    movdqu 368(%rdi), %xmm14\n"
"    movdqu 384(%rdi), %xmm15\n"
"    pushq 136(%rdi)\n"
"    popfq\n"
"    movq 0(%rdi), %rax\n"
"    movq 8(%rdi), %rcx\n"
"    movq 16(%rdi), %rdx\n"
"    movq 24(%rdi), %rbx\n"
"    movq 40(%rdi), %rbp\n"
"    movq 48(%rdi), %rsi\n"
"    movq 64(%rdi), %r8\n"
"    movq 72(%rdi), %r9\n"
"    movq 80(%rdi), %r10\n"
"    movq 88(%rdi), %r11\n"
"    movq 96(%rdi), %r12\n"
"    movq 104(%rdi), %r13\n"
"    movq 112(%rdi), %r14\n"
"    movq 120(%rdi), %r15\n"
"    movq 32(%rdi), %rsp\n"
"    movq 56(%rdi), %rdi\n"
"    jmp *lwk_uc_native_target_rip(%rip)\n"
".size lwk_uc_native_enter, .-lwk_uc_native_enter\n"
);
asm(".bss\n"
    ".align 8\n"
    ".globl lwk_uc_native_target_rip\n"
    "lwk_uc_native_target_rip:\n"
    ".zero 8\n"
    ".text\n");

static uint64_t uc_call_host_ms(uc_engine* uc, void* host, uint64_t rcx,
                                uint64_t rdx, uint64_t r8, uint64_t r9,
                                uint64_t guest_rsp) {
    const size_t window = HOST_BINDING_ARG_WINDOW;
    uint8_t args_copy[HOST_BINDING_ARG_WINDOW];
    memset(args_copy, 0, sizeof(args_copy));
    size_t copy_len = window;
    uint64_t src = guest_rsp + 8;
    if (g_guest_stack.registered) {
        uint64_t stack_end = g_guest_stack.guest_base + g_guest_stack.size;
        if (src < g_guest_stack.guest_base || src >= stack_end)
            copy_len = 0;
        else if (stack_end - src < window)
            copy_len = (size_t)(stack_end - src);
    }
    if (copy_len &&
        uc_mem_read(uc, src, args_copy, copy_len) != UC_ERR_OK)
        copy_len = 0;
    uintptr_t top = (uintptr_t)g_uc_host_stack + sizeof(g_uc_host_stack);
    uintptr_t host_rsp = (top - window - 8) & ~(uintptr_t)0xF;
    /* Win64 entry alignment: RSP % 16 == 8. */
    if ((host_rsp & 0xF) != 8) host_rsp -= 8;
    memset((void*)(host_rsp + 8), 0, window);
    memcpy((void*)(host_rsp + 8), args_copy, copy_len);
    *(uint64_t*)host_rsp = (uint64_t)(uintptr_t)&lwk_uc_return_trampoline;
    return lwk_uc_asm_call_ms(host, rcx, rdx, r8, r9, (void*)host_rsp);
}

static const int g_uc_xmm_reg_ids[16] = {
    UC_X86_REG_XMM0, UC_X86_REG_XMM1, UC_X86_REG_XMM2, UC_X86_REG_XMM3,
    UC_X86_REG_XMM4, UC_X86_REG_XMM5, UC_X86_REG_XMM6, UC_X86_REG_XMM7,
    UC_X86_REG_XMM8, UC_X86_REG_XMM9, UC_X86_REG_XMM10, UC_X86_REG_XMM11,
    UC_X86_REG_XMM12, UC_X86_REG_XMM13, UC_X86_REG_XMM14, UC_X86_REG_XMM15,
};

static void uc_read_amd64_context(uc_engine* uc, LWK_AMD64_CONTEXT* out) {
    memset(out, 0, sizeof(*out));
    GPR_SNAPSHOT snap;
    uc_read_snapshot(uc, &snap);
    memcpy(&out->rax, snap.gpr, sizeof(snap.gpr));
    out->rip = snap.rip;
    out->rflags = snap.rflags;
    for (unsigned i = 0; i < 16; ++i)
        (void)uc_reg_read(uc, g_uc_xmm_reg_ids[i], out->xmm[i]);
}

static void uc_write_amd64_context(uc_engine* uc,
                                   const LWK_AMD64_CONTEXT* in) {
    const uint64_t gpr[16] = {
        in->rax, in->rcx, in->rdx, in->rbx, in->rsp, in->rbp, in->rsi,
        in->rdi, in->r8, in->r9, in->r10, in->r11, in->r12, in->r13,
        in->r14, in->r15
    };
    for (unsigned i = 0; i < 16; ++i)
        (void)uc_reg_write(uc, g_uc_reg_ids[i], &gpr[i]);
    (void)uc_reg_write(uc, UC_X86_REG_RIP, &in->rip);
    (void)uc_reg_write(uc, UC_X86_REG_EFLAGS, &in->rflags);
    for (unsigned i = 0; i < 16; ++i)
        (void)uc_reg_write(uc, g_uc_xmm_reg_ids[i], in->xmm[i]);
}

static int uc_dispatch_import(uc_engine* uc, uint64_t address) {
    void* host = lwk_import_host_target((uintptr_t)address);
    if (!host) return 0;
    if ((uintptr_t)host == (uintptr_t)&DbgPrompt) {
        LWK_GUEST_EXCEPTION exc = {
            LWK_EXCEPTION_BREAKPOINT, address, 0, 0, 0, 0
        };
        LWK_AMD64_CONTEXT before, after;
        uint64_t est = 0;
        uc_read_amd64_context(uc, &before);
        before.rip = address;
        before.rflags &= ~(UINT64_C(0x100) | UINT64_C(0x10000));
        LWK_EXCEPTION_DISPATCH_RESULT dr =
            lwk_exception_dispatch(&exc, &before, &after, &est);
        if (dr == LWK_EXCEPTION_DISPATCH_CONTINUE_EXECUTION) {
            fprintf(stderr, "[UNICORN_DBGPROMPT] guest_va=0x%016" PRIX64
                            " dispatch=%d est=0x%016" PRIX64
                            " after_rip=0x%016" PRIX64
                            " after_rsp=0x%016" PRIX64 "\n",
                    address, (int)dr, est, after.rip, after.rsp);
            g_uc_pending_context = after;
            g_uc_pending_context_valid = 1;
            return 1;
        }
    }
    uint64_t rcx = 0, rdx = 0, r8 = 0, r9 = 0;
    (void)uc_reg_read(uc, UC_X86_REG_RCX, &rcx);
    (void)uc_reg_read(uc, UC_X86_REG_RDX, &rdx);
    (void)uc_reg_read(uc, UC_X86_REG_R8, &r8);
    (void)uc_reg_read(uc, UC_X86_REG_R9, &r9);
    uint64_t guest_rsp = 0;
    (void)uc_reg_read(uc, UC_X86_REG_RSP, &guest_rsp);
    uint64_t ret = uc_call_host_ms(uc, host, rcx, rdx, r8, r9, guest_rsp);
    (void)uc_map_pending_regions(uc);
    if (g_uc_run.fast_mode &&
        (getenv("LWK_UC_LOG_ALL_IMPORTS") ||
         g_uc_run.import_calls < 512 ||
         (g_uc_run.import_calls % 100) == 0))
        fprintf(stderr, "[UNICORN_IMPORT] n=%llu step=%llu guest=0x%016" PRIX64
                        " host=%p rcx=0x%016" PRIX64 " rdx=0x%016" PRIX64
                        " r8=0x%016" PRIX64 " r9=0x%016" PRIX64
                        " ret=0x%016" PRIX64 "\n",
                (unsigned long long)(g_uc_run.import_calls + 1),
                (unsigned long long)g_uc_run.steps,
                address, host, rcx, rdx, r8, r9, ret);
    (void)uc_reg_write(uc, UC_X86_REG_RAX, &ret);
    /* Kernemul redirect semantics: only RAX changes.  The other guest
     * registers live in the engine and were never touched by the host call. */
    uint64_t rsp = 0;
    (void)uc_reg_read(uc, UC_X86_REG_RSP, &rsp);
    uint64_t return_address = 0;
    if (uc_mem_read(uc, rsp, &return_address, sizeof(return_address)) != UC_ERR_OK)
        return 0;
    (void)uc_reg_write(uc, UC_X86_REG_RIP, &return_address);
    rsp += sizeof(return_address);
    (void)uc_reg_write(uc, UC_X86_REG_RSP, &rsp);
    uc_maybe_refresh_kuser();
    ++g_uc_run.import_calls;
    if (g_uc_dbg_trace_import != UINT64_MAX &&
        g_uc_run.import_calls == g_uc_dbg_trace_import) {
        g_uc_dbg_trace_remaining = g_uc_dbg_trace_steps;
        fprintf(stderr, "[UNICORN_TRACE_START] import=%llu rip=0x%016" PRIX64
                        " steps=%llu\n",
                (unsigned long long)g_uc_run.import_calls,
                return_address, (unsigned long long)g_uc_dbg_trace_steps);
    }
    return 1;
}

static void uc_code_hook(uc_engine* uc, uint64_t address, uint32_t size,
                         void* user) {
    (void)size;
    (void)user;
    if (address == g_uc_run.gate) {
        uint64_t status = 0;
        (void)uc_reg_read(uc, UC_X86_REG_RAX, &status);
        g_driver_status = (uint32_t)status;
        g_uc_run.halt_reason = 1;
        (void)uc_emu_stop(uc);
        return;
    }
    if (uc_dispatch_import(uc, address)) {
        /* Changing RIP inside a code hook does not redirect the already
         * translated TB; stop and restart at the host-side return address. */
        g_uc_run.redirect = 1;
        (void)uc_emu_stop(uc);
        return;
    }
    if (g_trace_max_steps && g_p33_step >= g_trace_max_steps) {
        g_uc_run.halt_reason = 2;
        (void)uc_emu_stop(uc);
        return;
    }
    GPR_SNAPSHOT current;
    uc_read_snapshot(uc, &current);
    g_prev_rip = (uintptr_t)current.rip;
    g_prev_regs = current;
    g_uc_run.last_rip = current.rip;
    rktrace_emit_pre(&current);
    ++g_p33_step;
    ++g_uc_run.steps;
    if (g_uc_run.progress_every &&
        (g_uc_run.steps % g_uc_run.progress_every) == 0) {
        fprintf(stderr, "[UNICORN_PROGRESS] steps=%llu rip=0x%016" PRIX64
                        " imports=%llu unmapped=%llu\n",
                (unsigned long long)g_uc_run.steps, current.rip,
                (unsigned long long)g_uc_run.import_calls,
                (unsigned long long)g_uc_run.unmapped_faults);
    }
}

static void uc_api_code_hook(uc_engine* uc, uint64_t address, uint32_t size,
                             void* user) {
    (void)size;
    (void)user;
    if (address == g_uc_run.gate) {
        uint64_t status = 0;
        (void)uc_reg_read(uc, UC_X86_REG_RAX, &status);
        g_driver_status = (uint32_t)status;
        g_uc_run.halt_reason = 1;
        (void)uc_emu_stop(uc);
        return;
    }
    if (uc_dispatch_import(uc, address)) {
        g_uc_run.redirect = 1;
        (void)uc_emu_stop(uc);
    }
}

static void uc_msr_exception_dispatch(uc_engine* uc, uint64_t rip,
                                      const char* op, uint32_t msr,
                                      NTSTATUS status) {
    LWK_AMD64_CONTEXT before, after;
    uint64_t est = 0;
    uc_read_amd64_context(uc, &before);
    before.rip = rip;
    before.rflags &= ~(UINT64_C(0x100) | UINT64_C(0x10000));
    LWK_GUEST_EXCEPTION exc = {
        LWK_EXCEPTION_INVALID_MSR, rip, 0, 0, 0, 0
    };
    LWK_EXCEPTION_DISPATCH_RESULT dr =
        lwk_exception_dispatch(&exc, &before, &after, &est);
    fprintf(stderr, "[UNICORN_MSR] op=%s msr=0x%08X status=0x%08X"
                    " rip=0x%016" PRIX64 " dispatch=%d est=0x%016" PRIX64
                    " after_rip=0x%016" PRIX64 " after_rsp=0x%016" PRIX64 "\n",
            op, msr, (unsigned)status, rip, (int)dr, est, after.rip, after.rsp);
    if (dr == LWK_EXCEPTION_DISPATCH_CONTINUE_EXECUTION) {
        g_uc_pending_context = after;
        g_uc_pending_context_valid = 1;
        g_uc_run.redirect = 1;
        (void)uc_emu_stop(uc);
    }
}

static int uc_rdmsr_hook(uc_engine* uc, void* user) {
    (void)user;
    GPR_SNAPSHOT snap;
    uc_read_snapshot(uc, &snap);
    uint64_t rip = snap.rip;
    uint32_t msr = (uint32_t)snap.gpr[1];
    uint64_t value = 0;
    NTSTATUS status = lwk_read_msr(msr, &value);
    if (NT_SUCCESS(status)) {
        static uint64_t logged;
        uint64_t rax = (uint32_t)value;
        uint64_t rdx = (uint32_t)(value >> 32);
        (void)uc_reg_write(uc, UC_X86_REG_RAX, &rax);
        (void)uc_reg_write(uc, UC_X86_REG_RDX, &rdx);
        if (logged++ < 16)
            fprintf(stderr, "[UNICORN_MSR_EMU] op=rdmsr msr=0x%08X"
                            " -> 0x%016" PRIX64 " rip=0x%016" PRIX64 "\n",
                    msr, value, rip);
        return 1;
    }
    uc_msr_exception_dispatch(uc, rip, "rdmsr", msr, status);
    return 1;
}

static int uc_wrmsr_hook(uc_engine* uc, void* user) {
    (void)user;
    GPR_SNAPSHOT snap;
    uc_read_snapshot(uc, &snap);
    uint64_t rip = snap.rip;
    uint32_t msr = (uint32_t)snap.gpr[1];
    uint64_t value = ((snap.gpr[2] & UINT64_C(0xFFFFFFFF)) << 32) |
                     (snap.gpr[0] & UINT64_C(0xFFFFFFFF));
    NTSTATUS status = lwk_write_msr(msr, value);
    if (NT_SUCCESS(status)) {
        static uint64_t logged;
        if (logged++ < 16)
            fprintf(stderr, "[UNICORN_MSR_EMU] op=wrmsr msr=0x%08X"
                            " <- 0x%016" PRIX64 " rip=0x%016" PRIX64 "\n",
                    msr, value, rip);
        return 1;
    }
    uc_msr_exception_dispatch(uc, rip, "wrmsr", msr, status);
    return 1;
}

static void uc_intr_hook(uc_engine* uc, uint32_t intno, void* user) {
    (void)user;
    uint64_t rip = 0;
    (void)uc_reg_read(uc, UC_X86_REG_RIP, &rip);
    if (intno >= 32) {
        /* Windows kernel code executes `int N` as an architectural probe;
         * match the native software-interrupt contract (consume the
         * instruction, no register/flag change). */
        static uint64_t seen;
        if (seen < 16) {
            ++seen;
            fprintf(stderr, "[UNICORN_INTR] intno=0x%X rip=0x%016" PRIX64
                            " ignored\n", intno, rip);
        }
        return;
    }
    fprintf(stderr, "[UNICORN_INTR] intno=0x%X rip=0x%016" PRIX64
                    " unhandled\n", intno, rip);
    g_uc_run.halt_reason = 4;
    (void)uc_emu_stop(uc);
}

static int uc_kuser_memhook_enabled(void) {
    const char* env = getenv("LWK_UC_KUSER_MEMHOOK");
    return env && *env && strcmp(env, "0") != 0;
}

static void uc_maybe_refresh_kuser(void) {
    /* A UC_HOOK_MEM_READ hook anywhere forces this Unicorn build to disable
     * the TCG softmmu TLB fast path for every guest load/store
     * (tcg_uc_has_hookmem in tcg.h).  Refresh the modeled KUSER page at
     * architectural polling points instead and keep the read fast path. */
    if (!uc_kuser_memhook_enabled()) runtime_refresh_kuser_shared_data();
}

static void uc_kuser_read_hook(uc_engine* uc, uc_mem_type type,
                               uint64_t address, int size, int64_t value,
                               void* user) {
    (void)uc; (void)type; (void)address; (void)size; (void)value; (void)user;
    runtime_refresh_kuser_shared_data();
}

static volatile sig_atomic_t g_uc_kuser_thread_stop;
static void* uc_kuser_refresh_thread(void* arg) {
    (void)arg;
    while (!g_uc_kuser_thread_stop) {
        runtime_refresh_kuser_shared_data();
        struct timespec ts = {0, 1000000};
        (void)nanosleep(&ts, NULL);
    }
    return NULL;
}

/* Directed native fast-loop for pure guest-compute regions (v1.19 self-MAC
 * style straight-line SIMD blocks).  The guest image and stack are already
 * identity-mapped in the host address space, so a monitored host context can
 * continue the same guest code until it touches a non-host-mapped guest
 * address (for example the next kernel import stub) or raises an exception.
 * The exact architectural context is copied back into Unicorn at that point,
 * so the rest of the run stays on the Unicorn backend. */
static sigjmp_buf g_uc_native_fast_jmp;
static volatile sig_atomic_t g_uc_native_fast_active = 0;
static LWK_AMD64_CONTEXT g_uc_native_fast_exit_ctx;
static volatile sig_atomic_t g_uc_native_fast_exit_signal = 0;
static volatile uint64_t g_uc_native_fast_exit_si_addr = 0;
static volatile uint32_t g_uc_native_fast_exit_mxcsr = 0x1F80;
static uint64_t g_uc_native_stop_rip = 0;
static uint8_t g_uc_native_stop_orig = 0;
static int g_uc_native_stop_active = 0;

static void uc_native_fast_sighandler(int sig, siginfo_t* info, void* uctx) {
    if (!g_uc_native_fast_active) _exit(128 + sig);
    ucontext_t* u = (ucontext_t*)uctx;
    if (sig == SIGTRAP && g_uc_native_stop_active &&
        (uint64_t)u->uc_mcontext.gregs[REG_RIP] == g_uc_native_stop_rip + 1) {
        *(volatile uint8_t*)(uintptr_t)g_uc_native_stop_rip =
            g_uc_native_stop_orig;
        g_uc_native_stop_active = 0;
        u->uc_mcontext.gregs[REG_RIP] = (greg_t)g_uc_native_stop_rip;
        g_uc_native_fast_exit_signal = SIGTRAP;
        g_uc_native_fast_exit_si_addr = g_uc_native_stop_rip;
        if (u->uc_mcontext.fpregs)
            g_uc_native_fast_exit_mxcsr = u->uc_mcontext.fpregs->mxcsr;
        lwk_amd64_context_from_ucontext(u, &g_uc_native_fast_exit_ctx);
        siglongjmp(g_uc_native_fast_jmp, 1);
    }
    g_uc_native_fast_exit_signal = sig;
    g_uc_native_fast_exit_si_addr =
        info ? (uint64_t)(uintptr_t)info->si_addr : 0;
    if (u->uc_mcontext.fpregs)
        g_uc_native_fast_exit_mxcsr = u->uc_mcontext.fpregs->mxcsr;
    lwk_amd64_context_from_ucontext(u, &g_uc_native_fast_exit_ctx);
    siglongjmp(g_uc_native_fast_jmp, 1);
}

static void uc_native_fast_trigger_hook(uc_engine* uc, uint64_t address,
                                        uint32_t size, void* user) {
    (void)size; (void)user;
    if (g_uc_native_fast_pending) return;
    g_uc_native_fast_pending = 1;
    g_uc_native_fast_used = 1;
    g_uc_native_fast_cont_hit = uc_native_fast_trigger_is_cont(address);
    ++g_uc_native_fast_count;
    g_uc_run.redirect = 1;
    (void)uc_emu_stop(uc);
}

static uint8_t g_uc_native_sigstack[65536] __attribute__((aligned(64)));

static int uc_run_native_fast_until_trap(uc_engine* uc, uint64_t* resume_rip) {
    LWK_AMD64_CONTEXT in;
    uc_read_amd64_context(uc, &in);
    struct sigaction sa, old_segv, old_ill, old_bus, old_fpe, old_trap;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = uc_native_fast_sighandler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    stack_t ss, old_ss;
    memset(&ss, 0, sizeof(ss));
    ss.ss_sp = g_uc_native_sigstack;
    ss.ss_size = sizeof(g_uc_native_sigstack);
    ss.ss_flags = 0;
    (void)sigaltstack(&ss, &old_ss);
    (void)sigaction(SIGSEGV, &sa, &old_segv);
    (void)sigaction(SIGILL, &sa, &old_ill);
    (void)sigaction(SIGBUS, &sa, &old_bus);
    (void)sigaction(SIGFPE, &sa, &old_fpe);
    (void)sigaction(SIGTRAP, &sa, &old_trap);

    g_uc_native_stop_active = 0;
    const char* stop_env = getenv("LWK_UC_NATIVE_FAST_STOP_RIP");
    if (stop_env && *stop_env) {
        uint64_t stop_rip = strtoull(stop_env, NULL, 0);
        if (stop_rip) {
            g_uc_native_stop_rip = stop_rip;
            g_uc_native_stop_orig = *(volatile uint8_t*)(uintptr_t)stop_rip;
            *(volatile uint8_t*)(uintptr_t)stop_rip = 0xCC;
            g_uc_native_stop_active = 1;
        }
    }

    UC_NATIVE_CTX nctx;
    memset(&nctx, 0, sizeof(nctx));
    const uint64_t gpr[16] = {
        in.rax, in.rcx, in.rdx, in.rbx, in.rsp, in.rbp, in.rsi, in.rdi,
        in.r8, in.r9, in.r10, in.r11, in.r12, in.r13, in.r14, in.r15
    };
    memcpy(nctx.gpr, gpr, sizeof(gpr));
    nctx.rip = in.rip;
    nctx.rflags = in.rflags & ~UINT64_C(0x100);
    memcpy(nctx.xmm, in.xmm, sizeof(nctx.xmm));
    uint32_t mxcsr = 0x1F80;
    (void)uc_reg_read(uc, UC_X86_REG_MXCSR, &mxcsr);
    nctx.mxcsr = mxcsr;
    uint32_t host_mxcsr = 0;
    __asm__ volatile("stmxcsr %0" : "=m"(host_mxcsr));

    g_uc_native_fast_exit_signal = 0;
    g_uc_native_fast_exit_si_addr = 0;
    g_uc_native_fast_exit_mxcsr = mxcsr;
    g_uc_native_fast_active = 1;
    if (sigsetjmp(g_uc_native_fast_jmp, 1) == 0) {
        lwk_uc_native_enter(&nctx);
        g_uc_native_fast_exit_signal = SIGSEGV;
        g_uc_native_fast_exit_ctx = in;
    }
    g_uc_native_fast_active = 0;
    __asm__ volatile("ldmxcsr %0" : : "m"(host_mxcsr));

    (void)sigaction(SIGSEGV, &old_segv, NULL);
    (void)sigaction(SIGILL, &old_ill, NULL);
    (void)sigaction(SIGBUS, &old_bus, NULL);
    (void)sigaction(SIGFPE, &old_fpe, NULL);
    (void)sigaction(SIGTRAP, &old_trap, NULL);
    (void)sigaltstack(&old_ss, NULL);
    if (g_uc_native_stop_active) {
        *(volatile uint8_t*)(uintptr_t)g_uc_native_stop_rip =
            g_uc_native_stop_orig;
        g_uc_native_stop_active = 0;
    }

    if (g_uc_native_fast_exit_signal) {
        uc_write_amd64_context(uc, &g_uc_native_fast_exit_ctx);
        uint32_t exit_mxcsr = g_uc_native_fast_exit_mxcsr;
        (void)uc_reg_write(uc, UC_X86_REG_MXCSR, &exit_mxcsr);
        *resume_rip = g_uc_native_fast_exit_ctx.rip;
        if (g_uc_native_fast_verbose || g_uc_native_fast_log_count < 32) {
            fprintf(stderr, "[UNICORN_NATIVE_FAST_END] sig=%d "
                            "fault=0x%016" PRIX64 " rip=0x%016" PRIX64
                            " rsp=0x%016" PRIX64 " rax=0x%016" PRIX64
                            " r12=0x%016" PRIX64 " r15=0x%016" PRIX64
                            " rbp=0x%016" PRIX64 " rbx=0x%016" PRIX64 "\n",
                    (int)g_uc_native_fast_exit_signal,
                    g_uc_native_fast_exit_si_addr,
                    g_uc_native_fast_exit_ctx.rip,
                    g_uc_native_fast_exit_ctx.rsp,
                    g_uc_native_fast_exit_ctx.rax,
                    g_uc_native_fast_exit_ctx.r12,
                    g_uc_native_fast_exit_ctx.r15,
                    g_uc_native_fast_exit_ctx.rbp,
                    g_uc_native_fast_exit_ctx.rbx);
        }
        ++g_uc_native_fast_log_count;
        return 1;
    }
    return 0;
}

static uint64_t g_uc_block_log_every;
static uint64_t g_uc_block_count;

static void uc_block_progress_hook(uc_engine* uc, uint64_t address,
                                   uint32_t size, void* user) {
    (void)uc; (void)size; (void)user;
    ++g_uc_block_count;
    if (g_uc_block_log_every &&
        (g_uc_block_count % g_uc_block_log_every) == 0)
        fprintf(stderr, "[UNICORN_BLOCK] blocks=%llu rip=0x%016" PRIX64 "\n",
                (unsigned long long)g_uc_block_count, address);
}

static void uc_debug_probe_hook(uc_engine* uc, uint64_t address,
                                uint32_t size, void* user) {
    (void)size; (void)user;
    const char* probe_trace = getenv("LWK_UC_PROBE_TRACE_STEPS");
    if (probe_trace && *probe_trace && !g_uc_probe_trace_armed &&
        !g_uc_probe_trace_pending) {
        g_uc_probe_trace_armed = 1;
        g_uc_probe_trace_steps = strtoull(probe_trace, NULL, 0);
        g_uc_probe_trace_pending = 1;
        g_uc_run.redirect = 1;
        (void)uc_emu_stop(uc);
        return;
    }
    static uint64_t probe_hits;
    uint64_t hit = ++probe_hits;
    const char* every_env = getenv("LWK_UC_PROBE_EVERY");
    if (every_env && *every_env) {
        uint64_t every = strtoull(every_env, NULL, 0);
        if (every > 1 && (hit % every) != 0) return;
    }
    GPR_SNAPSHOT cur;
    uc_read_snapshot(uc, &cur);
    static int64_t probe_t0_ns = -1;
    if (probe_t0_ns < 0) {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        probe_t0_ns = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
    }
    struct timespec now_ts;
    clock_gettime(CLOCK_MONOTONIC, &now_ts);
    int64_t now_ns = (int64_t)now_ts.tv_sec * 1000000000LL + now_ts.tv_nsec;
    fprintf(stderr, "[UNICORN_PROBE] hit=%llu t_ms=%lld step=%llu blocks=%llu",
            (unsigned long long)hit,
            (long long)((now_ns - probe_t0_ns) / 1000000),
            (unsigned long long)g_uc_run.steps,
            (unsigned long long)g_uc_block_count);
    const char* ea_env = getenv("LWK_UC_PROBE_EA");
    if (ea_env && *ea_env) {
        char ebuf[512];
        snprintf(ebuf, sizeof(ebuf), "%s", ea_env);
        char* esave = NULL;
        for (char* tok = strtok_r(ebuf, ", ", &esave); tok;
             tok = strtok_r(NULL, ", ", &esave)) {
            char* eend = NULL;
            uint64_t ea = strtoull(tok, &eend, 0);
            if (eend == tok) continue;
            uint64_t v = 0;
            if (uc_mem_read(uc, ea, &v, sizeof(v)) == UC_ERR_OK)
                fprintf(stderr, " [0x%016" PRIX64 "]=0x%016" PRIX64,
                        ea, v);
            else
                fprintf(stderr, " [0x%016" PRIX64 "]=ERR",
                        ea);
        }
    }
    fprintf(stderr, "\n");
    fprintf(stderr,
            "[UNICORN_PROBE] rip=0x%016" PRIX64 " rax=0x%016" PRIX64
            " rcx=0x%016" PRIX64 " rdx=0x%016" PRIX64
            " rbx=0x%016" PRIX64 " rbp=0x%016" PRIX64
            " rsi=0x%016" PRIX64 " rdi=0x%016" PRIX64
            " r8=0x%016" PRIX64 " r9=0x%016" PRIX64
            " r10=0x%016" PRIX64 " r11=0x%016" PRIX64
            " r12=0x%016" PRIX64 " r13=0x%016" PRIX64
            " r14=0x%016" PRIX64 " r15=0x%016" PRIX64
            " rsp=0x%016" PRIX64 " rflags=0x%016" PRIX64 "\n",
            address, cur.gpr[0], cur.gpr[1], cur.gpr[2], cur.gpr[3],
            cur.gpr[5], cur.gpr[6], cur.gpr[7], cur.gpr[8], cur.gpr[9],
            cur.gpr[10], cur.gpr[11], cur.gpr[12], cur.gpr[13],
            cur.gpr[14], cur.gpr[15], cur.gpr[4], cur.rflags);
}

/* Lazy regions: the pool arena is registered at its first allocation, so it
 * does not exist when the engine maps the address space.  Materialize the page
 * from the harness translators and let Unicorn retry the access. */
static int uc_materialize_page(uc_engine* uc, uint64_t address) {
    uint64_t page = uc_phys_addr(address) & ~UINT64_C(0xFFF);
    void* host = NULL;
    size_t count = lwk_address_space_region_count();
    for (size_t i = 0; i < count; ++i) {
        const LwkGuestRegion* r = lwk_address_space_region_at(i);
        if (!r || !r->host_base || !r->size) continue;
        uint64_t base = uc_phys_addr(r->guest_base);
        if (page >= base && page - base < r->size) {
            host = (uint8_t*)r->host_base + (page - base);
            break;
        }
    }
    if (!host) {
        size_t mem_count = lwk_mem_region_count();
        for (size_t i = 0; i < mem_count; ++i) {
            const lwk_memory_region_t* r = lwk_mem_region_at(i);
            if (!r || !r->host_base || !r->size) continue;
            uint64_t base = uc_phys_addr(r->guest_base);
            if (page >= base && page - base < r->size) {
                host = (uint8_t*)r->host_base + (page - base);
                break;
            }
        }
    }
    if (!host) {
        /* The kernel pool can be host-direct-mapped at its guest VA and is
         * not in either registry in that mode; materialize its pages lazily. */
        extern int kernel_pool_is_mapped(void);
        extern uint64_t kernel_pool_guest_base(void);
        extern size_t kernel_pool_total_size(void);
        extern void* kernel_pool_backing_ptr(void);
        if (kernel_pool_is_mapped()) {
            uint64_t base = uc_phys_addr(kernel_pool_guest_base());
            size_t size = kernel_pool_total_size();
            void* backing = kernel_pool_backing_ptr();
            if (backing && size && page >= base && page - base < size)
                host = (uint8_t*)backing + (page - base);
        }
    }
    if (!host) return -1;
    uc_err err = uc_mem_map_ptr(uc, page, 0x1000, UC_PROT_ALL, host);
    return err == UC_ERR_OK ? 0 : -1;
}

#define UC_PT_SELF_MAP_SPAN UINT64_C(0x8000000000)
static int uc_map_page_table_virtual(uc_engine* uc, uint64_t address,
                                     uc_mem_type type, int size,
                                     int64_t value) {
    uint64_t cr3 = lwk_page_table_current_cr3();
    uint64_t base = lwk_page_table_pte_base();
    if (!cr3 || !base) return 0;
    uint64_t base_phys = uc_phys_addr(base);
    uint64_t masked = uc_phys_addr(address);
    uint64_t rel = (masked - base_phys) & UC_PHYS_MASK;
    if (rel >= UC_PT_SELF_MAP_SPAN) return 0;
    uint64_t guest_page = (base + rel) & ~UINT64_C(0xFFF);
    uint64_t phys_page = uc_phys_addr(guest_page);
    uint8_t* buf = (uint8_t*)calloc(1, 0x1000);
    if (!buf) return 0;
    if (lwk_page_table_virtual_read(cr3, guest_page, buf, 0x1000) != 0) {
        free(buf);
        return 0;
    }
    uc_err merr = uc_mem_map_ptr(uc, phys_page, 0x1000, UC_PROT_ALL, buf);
    if (merr != UC_ERR_OK) {
        free(buf);
        return 0;
    }
    if (type == UC_MEM_WRITE_UNMAPPED && size > 0 && size <= 8) {
        size_t off = (size_t)(address & 0xFFF);
        if (off + (size_t)size <= 0x1000)
            (void)lwk_page_table_virtual_write(cr3, guest_page + off,
                                               &value, (size_t)size);
    }
    static uint64_t pt_maps;
    if (pt_maps++ < 32)
        fprintf(stderr, "[UNICORN_PAGE_TABLE_MAP] address=0x%016" PRIX64
                        " page=0x%016" PRIX64 " type=%d size=%d\n",
                address, guest_page, (int)type, size);
    return 1;
}

/* Unicorn x86_64 masks guest linear addresses to 52 bits in the softmmu.
 * Native execution also sees the v1.19 noncanonical low-48 alias
 * 0xFFFF7000_xxxxxxxx for the pool arena (bit 47 clear, top 16 bits set).
 * Map such an alias page onto the real pool backing page. */
static int uc_map_pool_noncanonical_alias(uc_engine* uc, uint64_t address) {
    uint64_t candidate = address & UINT64_C(0x0000FFFFFFFFFFFF);
    if (!candidate || candidate == address) return 0;
    const LwkGuestRegion* region = lwk_address_space_lookup_guest(candidate);
    if (!region || region->region_class != LWK_REGION_POOL ||
        !region->host_base)
        return 0;
    uint64_t pool_page = candidate & ~UINT64_C(0xFFF);
    if (pool_page < region->guest_base ||
        pool_page - region->guest_base >= region->size)
        return 0;
    uint64_t alias_page = uc_phys_addr(address) & ~UINT64_C(0xFFF);
    if (alias_page == pool_page) return 0;
    void* host = (uint8_t*)region->host_base +
                 (pool_page - region->guest_base);
    uc_err merr = uc_mem_map_ptr(uc, alias_page, 0x1000, UC_PROT_ALL, host);
    if (merr != UC_ERR_OK) return merr == UC_ERR_MAP ? 1 : 0;
    uc_range_add(alias_page, alias_page + 0x1000);
    static unsigned alias_logs;
    if (alias_logs++ < 16)
        fprintf(stderr, "[UNICORN_POOL_ALIAS_MAP] address=0x%016" PRIX64
                        " alias_page=0x%016" PRIX64 " pool_page=0x%016" PRIX64
                        " host=%p\n",
                address, alias_page, pool_page, host);
    return 1;
}

static bool uc_unmapped_hook(uc_engine* uc, uc_mem_type type,
                             uint64_t address, int size, int64_t value,
                             void* user) {
    (void)type;
    (void)value;
    (void)user;
    ++g_uc_run.unmapped_faults;
    if (uc_map_page_table_virtual(uc, address, type, size, value)) {
        return true;
    }
    if (uc_map_pool_noncanonical_alias(uc, address)) {
        return true;
    }
    if (uc_materialize_page(uc, address) == 0) {
        if (g_uc_run.fast_mode)
            fprintf(stderr, "[UNICORN_LAZY_MAP] n=%llu addr=0x%016" PRIX64
                            " size=%d type=%d\n",
                    (unsigned long long)g_uc_run.unmapped_faults,
                    address, size, (int)type);
        return true;
    }
    if (g_uc_run.unmapped_faults <= 8) {
        GPR_SNAPSHOT cur;
        uc_read_snapshot(uc, &cur);
        uint8_t insn[16] = {0};
        const uint8_t* code = (const uint8_t*)lwk_address_space_translate_read(
            cur.rip, sizeof(insn));
        if (code) memcpy(insn, code, sizeof(insn));
        fprintf(stderr, "[UNICORN_UNMAPPED] addr=0x%016" PRIX64
                        " size=%d type=%d\n", address, size, (int)type);
        fprintf(stderr,
                "[UNICORN_UNMAPPED_REGS] rip=0x%016" PRIX64
                " rsp=0x%016" PRIX64 " rax=0x%016" PRIX64
                " rcx=0x%016" PRIX64 " rdx=0x%016" PRIX64
                " r8=0x%016" PRIX64 " r9=0x%016" PRIX64
                " insn=%02X%02X%02X%02X%02X%02X%02X%02X"
                "%02X%02X%02X%02X%02X%02X%02X%02X\n",
                cur.rip, cur.gpr[4], cur.gpr[0], cur.gpr[1], cur.gpr[2],
                cur.gpr[8], cur.gpr[9],
                insn[0], insn[1], insn[2], insn[3], insn[4], insn[5],
                insn[6], insn[7], insn[8], insn[9], insn[10], insn[11],
                insn[12], insn[13], insn[14], insn[15]);
    }
    g_uc_run.halt_reason = 3;
    (void)uc_emu_stop(uc);
    return false;
}

static int uc_rdtsc_hook(uc_engine* uc, void* user) {
    (void)user;
    uint64_t value = g_rdtsc_pin_value;
    if (!g_rdtsc_pin_enabled) {
        uint32_t lo = 0, hi = 0;
        __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
        value = ((uint64_t)hi << 32) | lo;
    }
    {
        static uint64_t last_host_tsc;
        if (!last_host_tsc || value - last_host_tsc >= 1000000) {
            last_host_tsc = value;
            runtime_refresh_kuser_shared_data();
        }
    }
    uint64_t eax = (uint32_t)value;
    uint64_t edx = (uint32_t)(value >> 32);
    (void)uc_reg_write(uc, UC_X86_REG_RAX, &eax);
    (void)uc_reg_write(uc, UC_X86_REG_RDX, &edx);
    return 1;
}

/* Match the native CPUID hardware-breakpoint model: the known target sites
 * execute the RaptorLake model instead of the host CPUID leaves. */
static int uc_cpuid_hook(uc_engine* uc, void* user) {
    (void)user;
    uc_maybe_refresh_kuser();
    uint64_t rip = g_uc_run.last_rip;
    uint64_t rax = 0, rcx = 0;
    if (!rip) (void)uc_reg_read(uc, UC_X86_REG_RIP, &rip);
    (void)uc_reg_read(uc, UC_X86_REG_RAX, &rax);
    (void)uc_reg_read(uc, UC_X86_REG_RCX, &rcx);
    if (!g_image_base || rip < g_image_base || rip >= g_image_end)
        return 0;
    int is_site = 0;
    uintptr_t site_rip = 0;
    for (size_t i = 0;
         i < sizeof(g_cpuid_site_rvas) / sizeof(g_cpuid_site_rvas[0]); ++i) {
        uintptr_t candidate = (uintptr_t)(g_image_base + g_cpuid_site_rvas[i]);
        if (rip != candidate && rip != candidate + 2) continue;
        const uint8_t* code =
            (const uint8_t*)lwk_address_space_translate_read(candidate, 2);
        if (!code) code = (const uint8_t*)candidate;
        if (code && code[0] == 0x0F && code[1] == 0xA2) {
            is_site = 1;
            site_rip = candidate;
            break;
        }
    }
    ULONG regs[4] = {0, 0, 0, 0};
    if (!is_site) {
        /* Native default mode only intercepts the known target CPUID sites;
         * any other CPUID executes on the host, so mirror that here instead
         * of letting Unicorn's generic CPU model answer. */
        unsigned a = 0, b = 0, c = 0, d = 0;
        __asm__ volatile("cpuid"
                         : "=a"(a), "=b"(b), "=c"(c), "=d"(d)
                         : "a"((unsigned)rax), "c"((unsigned)rcx));
        regs[0] = (ULONG)a; regs[1] = (ULONG)b;
        regs[2] = (ULONG)c; regs[3] = (ULONG)d;
        uint64_t v[4] = {regs[0], regs[1], regs[2], regs[3]};
        (void)uc_reg_write(uc, UC_X86_REG_RAX, &v[0]);
        (void)uc_reg_write(uc, UC_X86_REG_RBX, &v[1]);
        (void)uc_reg_write(uc, UC_X86_REG_RCX, &v[2]);
        (void)uc_reg_write(uc, UC_X86_REG_RDX, &v[3]);
        static uint64_t host_logged;
        if (host_logged++ < 16)
            fprintf(stderr, "[UNICORN_CPUID_HOST] rip=0x%016" PRIX64
                            " leaf=0x%08X sub=0x%08X -> eax=0x%08X"
                            " ebx=0x%08X ecx=0x%08X edx=0x%08X\n",
                    rip, (ULONG)rax, (ULONG)rcx,
                    regs[0], regs[1], regs[2], regs[3]);
        return 1;
    }
    cpuid_emu_for_rip(site_rip, (ULONG)rax, (ULONG)rcx, regs);
    uint64_t v[4] = {regs[0], regs[1], regs[2], regs[3]};
    (void)uc_reg_write(uc, UC_X86_REG_RAX, &v[0]);
    (void)uc_reg_write(uc, UC_X86_REG_RBX, &v[1]);
    (void)uc_reg_write(uc, UC_X86_REG_RCX, &v[2]);
    (void)uc_reg_write(uc, UC_X86_REG_RDX, &v[3]);
    ++g_cpuid_emu_count;
    cpuid_emu_note(site_rip);
    if (g_cpuid_emu_count <= 16)
        fprintf(stderr, "[CPUID_EMU] unicorn rip=0x%016" PRIXPTR
                        " leaf=0x%08X sub=0x%08X -> eax=0x%08X ebx=0x%08X"
                        " ecx=0x%08X edx=0x%08X\n",
                site_rip, (ULONG)rax, (ULONG)rcx,
                regs[0], regs[1], regs[2], regs[3]);
    return 1;
}

/* Match the native mode's modeled privilege-register file.  The native
 * backend handles MOV CR/DR as user-mode #GP faults and updates these values;
 * Unicorn executes at CPL0, so shadow the same CR/DR register set in the
 * engine instead of exposing Unicorn's internal paging/debug state. */
static void uc_install_shadow_registers(uc_engine* uc) {
    uint64_t cr[16] = {0};
    uint64_t dr[16] = {0};
    cr[0] = UINT64_C(0x80050033);
    cr[3] = UINT64_C(0x100000000);
    cr[4] = UINT64_C(0x000406F0);
    dr[6] = 0;
    dr[7] = 0;
    const char* env = getenv("LWK_CR0_VALUE");
    if (env && *env) cr[0] = strtoull(env, NULL, 0);
    env = getenv("LWK_CR4_VALUE");
    if (env && *env) cr[4] = strtoull(env, NULL, 0);
    env = getenv("LWK_DR6_VALUE");
    if (env && *env) dr[6] = strtoull(env, NULL, 0);
    env = getenv("LWK_DR7_VALUE");
    if (env && *env) dr[7] = strtoull(env, NULL, 0);
    for (unsigned i = 0; i < 16; ++i) {
        (void)uc_x86_set_shadow_register(uc, 0, i, cr[i]);
        (void)uc_x86_set_shadow_register(uc, 1, i, dr[i]);
    }
    fprintf(stderr, "[UNICORN_PRIV_REGS] cr0=0x%016" PRIX64
                    " cr3=0x%016" PRIX64 " cr4=0x%016" PRIX64
                    " dr6=0x%016" PRIX64 " dr7=0x%016" PRIX64 "\n",
            cr[0], cr[3], cr[4], dr[6], dr[7]);
}

static int call_driver_entry_unicorn(PDRIVER_INITIALIZE entry,
                                     PDRIVER_OBJECT driver,
                                     PUNICODE_STRING registry_path) {
    memset(&g_uc_run, 0, sizeof(g_uc_run));
    g_uc_probe_trace_pending = 0;
    g_uc_probe_trace_armed = 0;
    g_uc_probe_trace_steps = 0;
    g_uc_native_fast_pending = 0;
    g_uc_native_fast_used = 0;
    g_uc_native_fast_count = 0;
    g_uc_native_fast_trigger_count = 0;
    g_uc_native_fast_cont_hit = 0;
    g_uc_native_hybrid_active = 0;
    g_uc_native_hybrid_need_step = 0;
    g_uc_native_fast_log_count = 0;
    {
        const char* verbose = getenv("LWK_UC_NATIVE_FAST_VERBOSE");
        g_uc_native_fast_verbose = verbose && *verbose &&
            strcmp(verbose, "0") != 0;
        uc_native_fast_parse_rips("LWK_UC_NATIVE_FAST_RIP", 0);
        uc_native_fast_parse_rips("LWK_UC_NATIVE_FAST_CONT_RIP", 1);
        if (!g_uc_native_fast_trigger_count) {
            const char* nfa = getenv("LWK_UC_NATIVE_FAST");
            if (!nfa || !*nfa || strcmp(nfa, "0") != 0) {
                /* v1.19 self-MAC hot blocks: the initial .riot1 pass and the
                 * post-ExFreePoolWithTag .grfn1 pass entered through the
                 * generated .stub0 return site 0x14020A186.  The second pass
                 * bounces back to Unicorn on every ntoskrnl/KUSER access and
                 * stays in native compute between those accesses until the
                 * next imported call.  Gate the defaults on the v1.19 site
                 * bytes so other driver images keep pure TCG behavior. */
                static const uint8_t riot1_site[] = {
                    0x66, 0x41, 0x0f, 0x67, 0x90, 0xc0, 0x11
                };
                static const uint8_t exfree_ret_site[] = {
                    0x90, 0xe9, 0x00, 0x00, 0x00, 0x00
                };
                if (uc_native_fast_site_present(UINT64_C(0x148D81739),
                                                riot1_site,
                                                sizeof(riot1_site)))
                    uc_native_fast_add_trigger(UINT64_C(0x148D81739), 0);
                if (uc_native_fast_site_present(UINT64_C(0x14020A186),
                                                exfree_ret_site,
                                                sizeof(exfree_ret_site)))
                    uc_native_fast_add_trigger(UINT64_C(0x14020A186), 1);
            }
        }
    }
    g_uc_block_count = 0;
    g_uc_block_log_every = 0;
    {
        const char* progress = getenv("LWK_UC_PROGRESS");
        if (progress && *progress)
            g_uc_run.progress_every = strtoull(progress, NULL, 0);
        const char* slow = getenv("LWK_UC_SLOW");
        int trace_needed = lwk_chunk_active() || g_rktrace_fd >= 0 ||
            g_rktrace_raw_fd >= 0 || g_trace_count_only != 0 ||
            g_stepdump_to != 0 || g_trace_max_steps != 0 ||
            g_pushfq_leak_log != 0 || (slow && *slow && strcmp(slow, "0") != 0);
        g_uc_run.fast_mode = !trace_needed;
    }
    g_uc_mapped_count = 0;
    /* The native path patches the image with INT3 breakpoints (trace start,
     * candidates, sink).  Unicorn executes them as real instructions, so put
     * every original byte back before the engine reads the image. */
    restore_breakpoint(&g_start_bp);
    restore_breakpoint(&g_candidate_bp);
    restore_breakpoint(&g_sgm1_bp);
    restore_breakpoint(&g_sink_bp);
    restore_breakpoint(&g_single_step_after_bp);
    for (unsigned i = 0; i < 4; ++i) restore_breakpoint(&g_host_swap_bp[i]);
    if (lwk_guest_return_gate_create(&g_native_gate, UINT64_C(0x670000000000)) != 0) {
        fprintf(stderr, "[UNICORN] return gate setup failed\n");
        return -1;
    }
    g_uc_run.gate = g_native_gate.guest_base;
    uint64_t initial_rsp = 0;
    if (lwk_guest_stack_prepare_initial(&g_guest_stack, g_native_gate.guest_base,
                                        &initial_rsp) != 0) {
        fprintf(stderr, "[UNICORN] stack prepare failed\n");
        lwk_guest_return_gate_destroy(&g_native_gate);
        return -1;
    }
    uc_engine* uc = NULL;
    uc_err err = uc_open(UC_ARCH_X86, UC_MODE_64, &uc);
    if (err != UC_ERR_OK) {
        fprintf(stderr, "[UNICORN_OPEN] %s\n", uc_strerror(err));
        return -1;
    }
    g_uc_run.uc = uc;
    uc_install_shadow_registers(uc);
    if (uc_map_regions(uc) != 0 || uc_map_pool_region(uc) != 0) {
        fprintf(stderr, "[UNICORN] address-space mapping failed\n");
        uc_close(uc);
        return -1;
    }
    {
        /* KUSER_SHARED_DATA is modeled once and exposed both at its kernel
         * address and at the user-mode low alias 0x7FFE0000. */
        void* kuser = runtime_kuser_shared_data_address();
        if (kuser) {
            uint64_t low = UINT64_C(0x7FFE0000);
            uc_err kerr = uc_mem_map_ptr(uc, low, KUSER_SHARED_DATA_SIZE,
                                         UC_PROT_ALL, kuser);
            if (kerr == UC_ERR_OK) {
                uc_range_add(low, low + KUSER_SHARED_DATA_SIZE);
                fprintf(stderr, "[UNICORN_KUSER_LOW_MAP] guest=0x%016" PRIX64
                                " host=%p size=0x%lX\n",
                        low, kuser, (unsigned long)KUSER_SHARED_DATA_SIZE);
            } else {
                fprintf(stderr, "[UNICORN_KUSER_LOW_MAP_FAIL] err=%s\n",
                        uc_strerror(kerr));
            }
        }
    }
    /* Import code/data namespaces are host calls; give the fetcher zero pages
     * so the code hook can dispatch before any real byte executes. */
    static uint8_t import_zero[0x10000];
    uint64_t import_base = UINT64_C(0xFFFFF8001F000000);
    uint64_t data_base = UINT64_C(0xFFFFF8002F000000);
    (void)uc_mem_map_ptr(uc, uc_phys_addr(import_base), sizeof(import_zero),
                         UC_PROT_ALL, import_zero);
    (void)uc_mem_map_ptr(uc, uc_phys_addr(data_base), sizeof(import_zero),
                         UC_PROT_ALL, import_zero);

    uint64_t value = (uint64_t)(uintptr_t)driver;
    (void)uc_reg_write(uc, UC_X86_REG_RCX, &value);
    value = (uint64_t)(uintptr_t)registry_path;
    (void)uc_reg_write(uc, UC_X86_REG_RDX, &value);
    value = 0;
    (void)uc_reg_write(uc, UC_X86_REG_R8, &value);
    (void)uc_reg_write(uc, UC_X86_REG_R9, &value);
    (void)uc_reg_write(uc, UC_X86_REG_RAX, &value);
    value = initial_rsp;
    (void)uc_reg_write(uc, UC_X86_REG_RSP, &value);
    value = UINT64_C(0x202);
    (void)uc_reg_write(uc, UC_X86_REG_EFLAGS, &value);
    if (g_gs_kpcr_guest) {
        value = g_gs_kpcr_guest;
        (void)uc_reg_write(uc, UC_X86_REG_GS_BASE, &value);
    }
    value = (uint64_t)(uintptr_t)entry;
    (void)uc_reg_write(uc, UC_X86_REG_RIP, &value);

    uc_hook code_hook = 0, api_hook = 0, gate_hook = 0, intr_hook = 0;
    uc_hook unmapped_hook = 0, rdtsc_hook = 0, cpuid_hook = 0, kuser_hook = 0;
    uc_hook rdmsr_hook = 0, wrmsr_hook = 0;
    uc_hook block_progress_hook = 0, dbg_trace_hook = 0;
    uc_hook probe_trace_hook = 0;
    uc_hook native_fast_hooks[UC_NATIVE_FAST_MAX_TRIGGERS] = {0};
    uc_hook debug_probe_hooks[16] = {0};
    unsigned debug_probe_count = 0;
    if (g_uc_run.fast_mode) {
        /* No per-instruction tracing: only intercept the return gate and
         * high kernel code (import/export bindings), so hot driver code runs
         * at native TCG speed. */
        (void)uc_hook_add(uc, &gate_hook, UC_HOOK_CODE,
                          (void*)uc_api_code_hook, NULL,
                          g_native_gate.guest_base, g_native_gate.guest_base);
        (void)uc_hook_add(uc, &api_hook, UC_HOOK_CODE,
                          (void*)uc_api_code_hook, NULL,
                          UINT64_C(0xFFFF800000000000),
                          UINT64_C(0xFFFFFFFFFFFFFFFE));
        fprintf(stderr, "[UNICORN_FAST] code_hook=off api_range=high\n");
        const char* dbg_import = getenv("LWK_UC_TRACE_FROM_IMPORT");
        const char* dbg_rip = getenv("LWK_UC_TRACE_FROM_RIP");
        if ((dbg_import && *dbg_import) || (dbg_rip && *dbg_rip)) {
            if (dbg_import && *dbg_import)
                g_uc_dbg_trace_import = strtoull(dbg_import, NULL, 0);
            if (dbg_rip && *dbg_rip) {
                g_uc_dbg_trace_start_rip = strtoull(dbg_rip, NULL, 0);
                g_uc_dbg_trace_started = 0;
            }
            const char* dbg_steps = getenv("LWK_UC_TRACE_STEPS");
            g_uc_dbg_trace_steps = (dbg_steps && *dbg_steps)
                ? strtoull(dbg_steps, NULL, 0) : 2048;
            (void)uc_hook_add(uc, &dbg_trace_hook, UC_HOOK_CODE,
                              (void*)uc_dbg_trace_hook, NULL,
                              g_image_base, g_image_end);
        }
    } else {
        (void)uc_hook_add(uc, &code_hook, UC_HOOK_CODE, (void*)uc_code_hook,
                          NULL, 1, 0);
    }
    (void)uc_hook_add(uc, &unmapped_hook,
                      UC_HOOK_MEM_READ_UNMAPPED |
                          UC_HOOK_MEM_WRITE_UNMAPPED,
                      (void*)uc_unmapped_hook, NULL, 1, 0);
    (void)uc_hook_add(uc, &intr_hook, UC_HOOK_INTR, (void*)uc_intr_hook, NULL,
                      1, 0);
    (void)uc_hook_add(uc, &rdtsc_hook, UC_HOOK_INSN, (void*)uc_rdtsc_hook, NULL,
                      1, 0, UC_X86_INS_RDTSC);
    (void)uc_hook_add(uc, &cpuid_hook, UC_HOOK_INSN, (void*)uc_cpuid_hook, NULL,
                      1, 0, UC_X86_INS_CPUID);
    (void)uc_hook_add(uc, &rdmsr_hook, UC_HOOK_INSN, (void*)uc_rdmsr_hook, NULL,
                      1, 0, UC_X86_INS_RDMSR);
    (void)uc_hook_add(uc, &wrmsr_hook, UC_HOOK_INSN, (void*)uc_wrmsr_hook, NULL,
                      1, 0, UC_X86_INS_WRMSR);
    {
        uint64_t kuser_phys = uc_phys_addr(KUSER_SHARED_DATA_ADDRESS);
        if (uc_kuser_memhook_enabled()) {
            (void)uc_hook_add(uc, &kuser_hook, UC_HOOK_MEM_READ,
                              (void*)uc_kuser_read_hook, NULL,
                              kuser_phys, kuser_phys + KUSER_SHARED_DATA_SIZE - 1);
            fprintf(stderr, "[UNICORN_KUSER_MEMHOOK] enabled (forces slow"
                            " softmmu path)\n");
        } else {
            uc_maybe_refresh_kuser();
            fprintf(stderr, "[UNICORN_KUSER_MEMHOOK] disabled (fast softmmu"
                            " path)\n");
        }
        const char* block_log = getenv("LWK_UC_BLOCK_PROGRESS");
        const char* block_count_only = getenv("LWK_UC_BLOCK_COUNT_ONLY");
        if ((block_log && *block_log) ||
            (block_count_only && *block_count_only)) {
            if (block_log && *block_log)
                g_uc_block_log_every = strtoull(block_log, NULL, 0);
            (void)uc_hook_add(uc, &block_progress_hook, UC_HOOK_BLOCK,
                              (void*)uc_block_progress_hook, NULL, 1, 0);
        }
        const char* probe_env = getenv("LWK_UC_PROBE_RIP");
        if (probe_env && *probe_env) {
            char buf[512];
            snprintf(buf, sizeof(buf), "%s", probe_env);
            char* save = NULL;
            for (char* tok = strtok_r(buf, ", ", &save);
                 tok && debug_probe_count < 16;
                 tok = strtok_r(NULL, ", ", &save)) {
                char* end = NULL;
                uint64_t rip = strtoull(tok, &end, 0);
                if (end != tok && rip) {
                    (void)uc_hook_add(uc, &debug_probe_hooks[debug_probe_count++],
                                      UC_HOOK_CODE,
                                      (void*)uc_debug_probe_hook, NULL,
                                      rip, rip);
                    fprintf(stderr, "[UNICORN_PROBE_SETUP] rip=0x%016" PRIX64 "\n",
                            rip);
                }
            }
        }
        for (size_t ti = 0; ti < g_uc_native_fast_trigger_count; ++ti) {
            uint64_t trip = g_uc_native_fast_trigger_rips[ti];
            (void)uc_hook_add(uc, &native_fast_hooks[ti], UC_HOOK_CODE,
                              (void*)uc_native_fast_trigger_hook, NULL,
                              trip, trip);
            fprintf(stderr, "[UNICORN_NATIVE_FAST_SETUP] rip=0x%016" PRIX64
                            " cont=%d\n", trip,
                    g_uc_native_fast_trigger_cont[ti]);
        }
    }

    g_trace_active = 1;
    g_prev_rip = (uintptr_t)entry;
    {
        const LwkGuestRegion* er = lwk_address_space_lookup_guest((uint64_t)(uintptr_t)entry);
        uint8_t probe[4] = {0};
        (void)uc_mem_read(uc, (uint64_t)(uintptr_t)entry, probe, sizeof(probe));
        fprintf(stderr, "[UNICORN_ENTRY] rip=0x%016" PRIXPTR
                        " rsp=0x%016" PRIX64
                        " region=%s guest=0x%016" PRIX64 " size=0x%zX"
                        " host=%p bytes=%02X%02X%02X%02X"
                        " mapped_regions=%zu\n",
                (uintptr_t)entry, initial_rsp,
                er ? "mapped" : "UNKNOWN",
                er ? er->guest_base : 0, er ? er->size : 0,
                er ? er->host_base : NULL,
                probe[0], probe[1], probe[2], probe[3], g_uc_mapped_count);
    }
    unsigned long long begin = (unsigned long long)(uintptr_t)entry;
    uint64_t resume_rip = (uint64_t)(uintptr_t)entry;
    int retried_unmapped = 0;
    const char* slice_env = getenv("LWK_UC_SLICE_MS");
    uint64_t slice_us = (slice_env && *slice_env)
        ? strtoull(slice_env, NULL, 0) * UINT64_C(1000) : 0;
    unsigned long long slices = 0;
    pthread_t kuser_thread;
    int kuser_thread_started = 0;
    if (!uc_kuser_memhook_enabled()) {
        g_uc_kuser_thread_stop = 0;
        if (pthread_create(&kuser_thread, NULL, uc_kuser_refresh_thread,
                           NULL) == 0)
            kuser_thread_started = 1;
    }
    for (;;) {
        g_uc_run.redirect = 0;
        if (g_uc_native_hybrid_active) {
            if (!g_uc_native_hybrid_need_step) {
                struct timespec nf0, nf1;
                clock_gettime(CLOCK_MONOTONIC, &nf0);
                if (g_uc_native_fast_verbose ||
                    g_uc_native_fast_log_count < 32)
                    fprintf(stderr,
                            "[UNICORN_NATIVE_FAST_BEGIN] n=%u rip=0x%016"
                            PRIX64 "\n", g_uc_native_fast_count, resume_rip);
                int nfr = uc_run_native_fast_until_trap(uc, &resume_rip);
                clock_gettime(CLOCK_MONOTONIC, &nf1);
                long long nf_ms =
                    (long long)(nf1.tv_sec - nf0.tv_sec) * 1000
                    + (nf1.tv_nsec - nf0.tv_nsec) / 1000000;
                if (g_uc_native_fast_verbose ||
                    g_uc_native_fast_log_count < 32)
                    fprintf(stderr,
                            "[UNICORN_NATIVE_FAST_RESUME] ok=%d"
                            " elapsed_ms=%lld rip=0x%016" PRIX64 "\n",
                            nfr, nf_ms, resume_rip);
                if (!nfr) {
                    g_uc_native_hybrid_active = 0;
                    g_uc_native_hybrid_need_step = 0;
                    continue;
                }
                g_uc_native_hybrid_need_step = 1;
                err = UC_ERR_OK;
            }
            if (g_uc_native_hybrid_need_step) {
                /* The native window stopped on an access/exception that
                 * Unicorn owns (KUSER, object arena, import stub, privileged
                 * instruction).  Execute just that instruction in the engine,
                 * then continue the native window from the new RIP unless an
                 * import boundary or the return gate was reached. */
                uc_maybe_refresh_kuser();
                err = uc_emu_start(uc, resume_rip, g_native_gate.guest_base,
                                   0, 1);
                g_uc_native_hybrid_need_step = 0;
                if (g_uc_pending_context_valid) {
                    uc_write_amd64_context(uc, &g_uc_pending_context);
                    g_uc_pending_context_valid = 0;
                    if (uc_reg_read(uc, UC_X86_REG_RIP, &resume_rip) !=
                        UC_ERR_OK)
                        break;
                    continue;
                }
                if (g_uc_run.redirect) {
                    g_uc_run.redirect = 0;
                    if (uc_reg_read(uc, UC_X86_REG_RIP, &resume_rip) !=
                        UC_ERR_OK)
                        break;
                    if (g_uc_native_fast_pending) {
                        g_uc_native_fast_pending = 0;
                        g_uc_native_fast_used = 1;
                        g_uc_native_fast_cont_hit =
                            uc_native_fast_trigger_is_cont(resume_rip);
                        if (g_uc_native_fast_cont_hit) {
                            g_uc_native_hybrid_active = 1;
                            g_uc_native_hybrid_need_step = 0;
                        } else {
                            g_uc_native_hybrid_active = 0;
                        }
                        continue;
                    }
                    g_uc_native_hybrid_active = 0;
                    continue;
                }
                if (err != UC_ERR_OK) {
                    g_uc_native_hybrid_active = 0;
                    if (uc_reg_read(uc, UC_X86_REG_RIP, &resume_rip) !=
                        UC_ERR_OK)
                        break;
                    continue;
                }
                uint64_t after_rip = 0;
                if (uc_reg_read(uc, UC_X86_REG_RIP, &after_rip) != UC_ERR_OK)
                    break;
                if (g_uc_run.halt_reason == 1 ||
                    after_rip == g_uc_run.gate)
                    break;
                resume_rip = after_rip;
                continue;
            }
        }
        if (slice_us) {
            err = uc_emu_start(uc, resume_rip, g_native_gate.guest_base,
                               slice_us, 0);
            size_t timed_out = 0;
            (void)uc_query(uc, UC_QUERY_TIMEOUT, &timed_out);
            if (timed_out && err == UC_ERR_OK) {
                uint64_t slice_rip = 0;
                (void)uc_reg_read(uc, UC_X86_REG_RIP, &slice_rip);
                ++slices;
                fprintf(stderr, "[UNICORN_SLICE] n=%llu rip=0x%016" PRIX64
                                " imports=%llu unmapped=%llu\n",
                        slices, slice_rip,
                        (unsigned long long)g_uc_run.import_calls,
                        (unsigned long long)g_uc_run.unmapped_faults);
                uc_maybe_refresh_kuser();
                resume_rip = slice_rip;
                continue;
            }
        } else {
            err = uc_emu_start(uc, resume_rip, g_native_gate.guest_base, 0, 0);
        }
        if (g_uc_pending_context_valid) {
            uc_write_amd64_context(uc, &g_uc_pending_context);
            g_uc_pending_context_valid = 0;
            if (uc_reg_read(uc, UC_X86_REG_RIP, &resume_rip) != UC_ERR_OK)
                break;
            continue;
        }
        if (g_uc_run.redirect) {
            g_uc_run.redirect = 0;
            if (uc_reg_read(uc, UC_X86_REG_RIP, &resume_rip) != UC_ERR_OK)
                break;
            if (g_uc_native_fast_pending) {
                g_uc_native_fast_pending = 0;
                int want_cont = g_uc_native_fast_cont_hit;
                g_uc_native_fast_cont_hit = 0;
                struct timespec nf0, nf1;
                clock_gettime(CLOCK_MONOTONIC, &nf0);
                if (g_uc_native_fast_verbose ||
                    g_uc_native_fast_log_count < 32)
                    fprintf(stderr,
                            "[UNICORN_NATIVE_FAST_BEGIN] n=%u rip=0x%016"
                            PRIX64 "\n", g_uc_native_fast_count, resume_rip);
                int nfr = uc_run_native_fast_until_trap(uc, &resume_rip);
                clock_gettime(CLOCK_MONOTONIC, &nf1);
                long long nf_ms = (long long)(nf1.tv_sec - nf0.tv_sec) * 1000
                                + (nf1.tv_nsec - nf0.tv_nsec) / 1000000;
                if (g_uc_native_fast_verbose ||
                    g_uc_native_fast_log_count < 32)
                    fprintf(stderr,
                            "[UNICORN_NATIVE_FAST_RESUME] ok=%d"
                            " elapsed_ms=%lld rip=0x%016" PRIX64 "\n",
                            nfr, nf_ms, resume_rip);
                if (nfr) {
                    if (want_cont) {
                        g_uc_native_hybrid_active = 1;
                        g_uc_native_hybrid_need_step = 1;
                    }
                    continue;
                }
            }
            if (g_uc_probe_trace_pending) {
                g_uc_probe_trace_pending = 0;
                g_uc_dbg_trace_start_rip = 0;
                g_uc_dbg_trace_started = 1;
                g_uc_dbg_trace_steps = g_uc_probe_trace_steps;
                g_uc_dbg_trace_remaining = g_uc_probe_trace_steps;
                uc_err herr = uc_hook_add(
                    uc, &probe_trace_hook, UC_HOOK_CODE,
                    (void*)uc_dbg_trace_hook, NULL,
                    g_image_base, g_image_end);
                (void)uc_ctl(uc, UC_CTL_WRITE(UC_CTL_TB_FLUSH, 0));
                fprintf(stderr,
                        "[UNICORN_PROBE_TRACE_START] rip=0x%016" PRIX64
                        " steps=%llu err=%s\n",
                        resume_rip,
                        (unsigned long long)g_uc_probe_trace_steps,
                        uc_strerror(herr));
            }
            continue;
        }
        if (!retried_unmapped &&
            (err == UC_ERR_READ_UNMAPPED || err == UC_ERR_WRITE_UNMAPPED ||
             err == UC_ERR_FETCH_UNMAPPED) &&
            uc_map_pending_regions(uc)) {
            retried_unmapped = 1;
            if (uc_reg_read(uc, UC_X86_REG_RIP, &resume_rip) != UC_ERR_OK)
                break;
            continue;
        }
        break;
    }
    if (kuser_thread_started) {
        g_uc_kuser_thread_stop = 1;
        (void)pthread_join(kuser_thread, NULL);
    }
    g_trace_active = 0;
    uint64_t exit_rip = 0, exit_rsp = 0, exit_rax = 0, exit_rcx = 0, exit_rdx = 0;
    (void)uc_reg_read(uc, UC_X86_REG_RIP, &exit_rip);
    (void)uc_reg_read(uc, UC_X86_REG_RSP, &exit_rsp);
    (void)uc_reg_read(uc, UC_X86_REG_RAX, &exit_rax);
    (void)uc_reg_read(uc, UC_X86_REG_RCX, &exit_rcx);
    (void)uc_reg_read(uc, UC_X86_REG_RDX, &exit_rdx);
    if (err == UC_ERR_OK && exit_rip == g_native_gate.guest_base) {
        g_driver_status = (uint32_t)exit_rax;
        g_uc_run.halt_reason = 1;
    }
    fprintf(stderr,
            "[UNICORN_EXIT] err=%s halt=%d fast=%d steps=%llu imports=%llu"
            " unmapped=%llu status=0x%08X last_rip=0x%016" PRIX64
            " rip=0x%016" PRIX64 " rsp=0x%016" PRIX64
            " rax=0x%016" PRIX64 " rcx=0x%016" PRIX64
            " rdx=0x%016" PRIX64 "\n",
            uc_strerror(err), g_uc_run.halt_reason,
            g_uc_run.fast_mode, (unsigned long long)g_uc_run.steps,
            (unsigned long long)g_uc_run.import_calls,
            (unsigned long long)g_uc_run.unmapped_faults, g_driver_status,
            g_uc_run.last_rip, exit_rip, exit_rsp, exit_rax, exit_rcx,
            exit_rdx);
    (void)begin;
    uc_close(uc);
    g_uc_run.uc = NULL;
    /* The Unicorn backend is a run-to-completion engine: flush the chunk
     * stream and report the terminal now.  The native path's post-run audits
     * walk the import provenance and are not meaningful for this engine. */
    lwk_chunk_finish();
    fprintf(stderr, "driver_status=0x%08X (unicorn)\n", g_driver_status);
    fprintf(stderr, "crashed=0 steps_captured=%llu\n",
            (unsigned long long)g_uc_run.steps);
    fflush(stderr);
    lwk_guest_return_gate_destroy(&g_native_gate);
    lwk_guest_stack_destroy(&g_guest_stack);
    g_driver_stack = NULL;
    _exit(g_uc_run.halt_reason == 1 ? 0 : 3);
    return 0;
}
#endif /* LWK_HAVE_UNICORN */


static int call_driver_entry_on_clean_stack(PDRIVER_INITIALIZE entry,
                                            PDRIVER_OBJECT driver,
                                            PUNICODE_STRING registry_path) {
    /* Native guest execution requires a deterministic, physically mapped VA. */
    uint64_t requested_stack = UINT64_C(0x600000000000);
    const char* stack_base_env = getenv("LWK_STACK_BASE");
    if (stack_base_env && *stack_base_env) {
        requested_stack = strtoull(stack_base_env, NULL, 0);
    }
    uint64_t execution_id = g_next_execution_id++;
    if (!execution_id) execution_id = g_next_execution_id++;
    if (lwk_guest_stack_create_owned(&g_guest_stack, execution_id,
                                     requested_stack,
                                     DRIVER_STACK_SIZE - 0x2000) != 0) {
        return -1;
    }
    g_driver_stack = (void*)(uintptr_t)g_guest_stack.guest_base;
    g_stack_snapshot_base = (uintptr_t)g_guest_stack.host_base;
    g_stack_snapshot_size = g_guest_stack.size;
    /* The page provider is the lazy exception boundary; keep its stack window
     * synchronized with the address-space resource before DriverEntry. */
    register_guest_stack_window(
        g_guest_stack.guest_base + g_guest_stack.size - LWK_PAGE_SIZE,
        (uint64_t)(uintptr_t)g_guest_stack.host_base + g_guest_stack.size -
            LWK_PAGE_SIZE);
    /* Stable offset of the candidate qword in the clean-stack layout. */
    g_critical_ea = g_stack_snapshot_base + UINT64_C(0x7EEF0);
    early_snapshot_capture(EARLY_SNAPSHOT_A0, "A0");
    stack_snapshot_capture(STACK_SNAPSHOT_S0, "S0");

    const char* pattern_env = getenv("LWK_STACK_PATTERN");
    unsigned pattern = 0;
    if (pattern_env && *pattern_env) {
        char* end = NULL;
        unsigned long parsed = strtoul(pattern_env, &end, 16);
        if (end != pattern_env && *end == '\0' && parsed <= 0xFF)
            pattern = (unsigned)parsed;
    }
    if (pattern != 0)
        memset((void*)g_stack_snapshot_base, (int)pattern, g_stack_snapshot_size);
    early_snapshot_capture(EARLY_SNAPSHOT_A1, "A1");
    stack_snapshot_capture(STACK_SNAPSHOT_S1, "S1");

    g_driver_entry = entry;
    g_driver_object = driver;
    g_registry_path = registry_path;

    /* Opt-in Unicorn CPU backend; native remains the default. */
    {
        const char* cpu_backend = getenv("LWK_CPU_BACKEND");
        if (cpu_backend && strcmp(cpu_backend, "unicorn") == 0) {
#ifdef LWK_HAVE_UNICORN
            return call_driver_entry_unicorn(entry, driver, registry_path);
#else
            fprintf(stderr, "[UNICORN] backend not built"
                            " (configure with -DLWK_WITH_UNICORN=ON)\n");
            lwk_guest_stack_destroy(&g_guest_stack);
            g_driver_stack = NULL;
            return -1;
#endif
        }
    }

    const char* legacy_env = getenv("LWK_LEGACY_ENTRY");
    if (!legacy_env || atoi(legacy_env) == 0) {
#ifndef _WIN32
        if (g_single_step_disabled) {
            const char* arm_at_probe = getenv("LWK_HWWRITE_ARM_AT_PROBE");
            if (g_hwwrite_ea && g_hwwrite_armed == -1 &&
                g_hwwrite_arm_step == 0 && !g_hwwrite_slot_off_enable &&
                !(arm_at_probe && *arm_at_probe && strcmp(arm_at_probe, "0") != 0)) {
                /* Arm after pe_load/guest-stack registration and before the
                 * CPUID execute HWBP slots are handed out.  Taking one slot
                 * first leaves three for the CPUID site queue; the queue still
                 * cycles through every configured site. */
                g_hwwrite_armed =
                    install_hwwrite_watchpoint(g_hwwrite_ea) == 0 ? 1 : 0;
                fprintf(stderr, "[HWWRITE_DEFERRED_ARM] ea=0x%016" PRIXPTR
                                " armed=%d\n", g_hwwrite_ea,
                        g_hwwrite_armed);
            }
            install_cpuid_traps();
            (void)install_cpuid_hwbp();
        } else {
            const char* pre_cpuid = getenv("LWK_PRE_TRACE_CPUID_HWBP");
            if (pre_cpuid && *pre_cpuid && strcmp(pre_cpuid, "0") != 0)
                (void)install_cpuid_hwbp();
        }
#endif
        struct sigaction action;
        struct sigaction old_action;
        uint64_t initial_rsp = 0;
        memset(&g_native_context, 0, sizeof(g_native_context));
        g_native_gate_seen = 0;
        g_native_gate_error = 0;
        if (lwk_guest_return_gate_create(&g_native_gate,
                                         UINT64_C(0x670000000000)) != 0 ||
            lwk_guest_stack_prepare_initial(&g_guest_stack,
                                            g_native_gate.guest_base,
                                            &initial_rsp) != 0) {
            lwk_guest_return_gate_destroy(&g_native_gate);
            lwk_guest_stack_destroy(&g_guest_stack);
            g_driver_stack = NULL;
            return -1;
        }
        memset(&action, 0, sizeof(action));
        sigemptyset(&action.sa_mask);
        action.sa_sigaction = native_return_gate_handler;
        action.sa_flags = SA_SIGINFO | SA_ONSTACK;
        if (sigaction(SIGILL, &action, &old_action) != 0) {
            lwk_guest_return_gate_destroy(&g_native_gate);
            lwk_guest_stack_destroy(&g_guest_stack);
            g_driver_stack = NULL;
            return -1;
        }
        g_native_context.expected_return_gate = g_native_gate.guest_base;
        g_native_context.guest_rsp = initial_rsp;
        g_native_context.guest_rcx = (uint64_t)(uintptr_t)driver;
        g_native_context.guest_rdx = (uint64_t)(uintptr_t)registry_path;
        g_native_context.guest_r8 = 0;
        g_native_context.guest_r9 = 0;
        g_native_context.guest_rax = 0;
        g_native_context.guest_r11 = 0;
        g_native_context.owner_id = g_guest_stack.owner_id;
        g_native_context.generation = g_guest_stack.generation;
        lwk_native_frame_stack_init(&g_native_frames,
                                    g_native_context.owner_id);
        if (lwk_native_frame_push(
                &g_native_frames, g_native_context.generation,
                LWK_RESUME_EXTERNAL_HOST, LWK_CONT_DRIVER_RETURN,
                (uintptr_t)lwk_driver_return_continuation, initial_rsp, 0,
                g_native_gate.guest_base, &g_native_frame) != LWK_FRAME_OK) {
            lwk_guest_return_gate_destroy(&g_native_gate);
            lwk_guest_stack_destroy(&g_guest_stack);
            g_driver_stack = NULL;
            return -1;
        }
        lwk_execution_transition(
            LWK_DOMAIN_BOOTSTRAP, LWK_DOMAIN_GUEST_NATIVE,
            g_native_context.expected_return_gate, 0, 0, initial_rsp,
            g_native_context.owner_id, g_native_context.generation,
            LWK_TRANSITION_DRIVER_ENTRY);
        (void)lwk_observe_guest_rsp(
            LWK_DOMAIN_GUEST_NATIVE, (uint64_t)(uintptr_t)entry, 0,
            initial_rsp, g_native_context.owner_id,
            g_native_context.generation, "DriverEntry");
        int arm_tsc_pin = g_rdtsc_pin_enabled && g_single_step_disabled;
        if (arm_tsc_pin)
            fprintf(stderr, "[RDTSC_PIN_NATIVE] arming source=PR_SET_TSC\n");
        if (arm_tsc_pin && lwk_tsc_pin_arm() != 0) {
            fprintf(stderr, "[RDTSC_PIN_NATIVE] prctl failed errno=%d\n",
                    errno);
            return -1;
        }
        lwk_enter_guest_native(&g_native_context,
                               (LWK_NATIVE_ENTRY)(uintptr_t)entry,
                               initial_rsp, 0, 0);
        if (lwk_tsc_pin_disarm() != 0) {
            fprintf(stderr, "[RDTSC_PIN_NATIVE] failed to disarm after guest return"
                            " errno=%d\n", errno);
            return -1;
        }
        g_native_frame->saved_host_rsp = g_native_context.host_rsp;
        if (lwk_native_frame_begin_resume(
                &g_native_frames, g_native_context.owner_id,
                g_native_context.generation, LWK_RESUME_EXTERNAL_HOST,
                LWK_CONT_DRIVER_RETURN, (uintptr_t)lwk_driver_return_continuation,
                g_native_context.host_rsp) != LWK_FRAME_OK ||
            lwk_native_frame_pop(&g_native_frames, g_native_frame) != LWK_FRAME_OK)
            g_native_gate_error = 1;
        lwk_execution_transition(
            LWK_DOMAIN_GUEST_NATIVE, LWK_DOMAIN_HOST_RESUME,
            g_native_context.expected_return_gate, 0, initial_rsp, 0,
            g_native_context.owner_id, g_native_context.generation,
            LWK_TRANSITION_RETURN_GATE);
        sigaction(SIGILL, &old_action, NULL);
        fprintf(stderr, "[NATIVE_DRIVER_ENTRY] entry=0x%016" PRIXPTR
                        " guest_rsp=0x%016" PRIX64 " gate=0x%016" PRIX64
                        " gate_seen=%d gate_error=%d status=0x%08" PRIX64 "\n",
                (uintptr_t)entry, initial_rsp, g_native_gate.guest_base,
                g_native_gate_seen, g_native_gate_error,
                g_native_context.return_status);
        g_driver_status = (NTSTATUS)(uint32_t)g_native_context.return_status;
        return 0;
    }

    if (getcontext(&g_driver_context) != 0) return -1;
    early_snapshot_capture(EARLY_SNAPSHOT_A2, "A2");
    g_driver_context.uc_stack.ss_sp = (void*)(uintptr_t)g_guest_stack.guest_base;
    g_driver_context.uc_stack.ss_size = g_guest_stack.size;
    g_driver_context.uc_stack.ss_flags = 0;
    g_driver_context.uc_link = &g_main_context;
    sigemptyset(&g_driver_context.uc_sigmask);
    early_snapshot_capture(EARLY_SNAPSHOT_A3, "A3");
    stack_snapshot_capture(STACK_SNAPSHOT_S2, "S2");
    g_context_before_make = g_driver_context;
    g_context_before_make_valid = 1;
    early_snapshot_capture(EARLY_SNAPSHOT_A4, "A4");
    makecontext(&g_driver_context, driver_context_entry, 0);
    early_snapshot_capture(EARLY_SNAPSHOT_A5, "A5");
    if (lwk_guest_stack_preflight(
            &g_guest_stack,
            (uint64_t)(uintptr_t)g_driver_context.uc_mcontext.gregs[REG_RSP],
            "PRE_DRIVERENTRY") != 0) {
        lwk_guest_stack_destroy(&g_guest_stack);
        g_driver_stack = NULL;
        return -1;
    }
    if (lwk_address_space_check_invariants("PRE_DRIVERENTRY") != 0) {
        lwk_guest_stack_destroy(&g_guest_stack);
        g_driver_stack = NULL;
        return -1;
    }
    apply_entry_register_mutation();
    /* The startup glue adjusts RSP before the observed load.  This is the
     * effective clean-stack slot; capture_candidate() confirms the final EA. */
    g_critical_ea = g_stack_snapshot_base + UINT64_C(0x7FDEF0);
    g_saved_critical_ea = g_critical_ea;
    const char* slot_160_env = getenv("LWK_STACK_SLOT_160");
    if (slot_160_env && *slot_160_env) {
        char* end = NULL;
        g_slot_160_mutation_value = strtoull(slot_160_env, &end, 0);
        if (end != slot_160_env && *end == '\0') {
            g_slot_160_mutation_enabled = 1;
        } else {
            fprintf(stderr, "warning: ignoring invalid LWK_STACK_SLOT_160=%s\n",
                    slot_160_env);
        }
    }
    const char* bcd_source_env = getenv("LWK_MUT_BCD_SOURCE");
    if (bcd_source_env && *bcd_source_env) {
        char* end = NULL;
        g_bcd_source_mutation_value = strtoull(bcd_source_env, &end, 0);
        if (end != bcd_source_env && *end == '\0') {
            g_bcd_source_mutation_enabled = 1;
            fprintf(stderr, "[MUTATION_SETUP] BCD05 second-source value=0x%016" PRIX64 "\n",
                    g_bcd_source_mutation_value);
        }
    }
    print_context_registers("PRE_SWAP", &g_driver_context);
    print_context_diff();
    print_stack_aliases("PRE_SWAP", (uintptr_t)g_driver_context.uc_mcontext.gregs[REG_RSP],
                        g_critical_ea);
    dump_restored_frame("PRE_SWAP", STACK_SNAPSHOT_S3,
                        (uintptr_t)g_driver_context.uc_mcontext.gregs[REG_RSP],
                        &g_driver_context);
    fprintf(stderr, "[STACK_WRITE_SLOT] base=0x%016" PRIXPTR
                    " ea=0x%016" PRIXPTR " offset=0x%zX\n",
            g_stack_snapshot_base, g_critical_ea,
            (size_t)(g_critical_ea - g_stack_snapshot_base));
    stack_snapshot_capture(STACK_SNAPSHOT_S3, "S3");
    if (getenv("LWK_STACK_WRITE_TRACE"))
        stack_write_trace_enable();
    early_snapshot_capture(EARLY_SNAPSHOT_A6, "A6");

    uintptr_t b0_rsp = 0;
    __asm__ volatile("mov %%rsp, %0" : "=r"(b0_rsp));
    fprintf(stderr, "[CONTEXT_EDGE] phase=B0 swapcontext=0x%016" PRIXPTR
                    " rsp=0x%016" PRIXPTR " uc_rip=0x%016" PRIXPTR
                    " uc_rsp=0x%016" PRIXPTR " critical=0x%016" PRIXPTR
                    " value=0x%016" PRIX64 "\n",
            (uintptr_t)&swapcontext, b0_rsp,
            (uintptr_t)g_driver_context.uc_mcontext.gregs[REG_RIP],
            (uintptr_t)g_driver_context.uc_mcontext.gregs[REG_RSP],
            g_critical_ea, load_memory_value(g_critical_ea, sizeof(uint64_t)));
    return swapcontext(&g_main_context, &g_driver_context);
}

/* A qword in guest memory that lands inside one of this process's own mappings
 * but resolves to no guest region is a host pointer: the guest cannot
 * dereference it, and its value changes with ASLR.  The entry register state
 * used to leak exactly this way (see docs/lwk_ke_alignment.md §8.11), so the
 * stack the guest ran on is audited too, not only the modeled GS pages. */
static unsigned audit_guest_stack_host_leaks(void) {
    if (!g_guest_stack.registered || !g_guest_stack.host_base ||
        !g_guest_stack.size)
        return 0;
    struct host_range { uint64_t begin, end; };
    struct host_range ranges[64];
    unsigned nranges = 0;
    FILE* maps = fopen("/proc/self/maps", "r");
    if (!maps) return 0;
    char line[256];
    while (nranges < sizeof(ranges) / sizeof(ranges[0]) &&
           fgets(line, sizeof(line), maps)) {
        unsigned long long begin = 0, end = 0;
        if (sscanf(line, "%llx-%llx", &begin, &end) == 2 && end > begin) {
            ranges[nranges].begin = begin;
            ranges[nranges].end = end;
            ++nranges;
        }
    }
    fclose(maps);

    const char* leak_details_env = getenv("LWK_HOST_LEAK_AUDIT_DETAILS");
    int leak_details = diagnostic_trace_enabled() ||
        (leak_details_env && *leak_details_env &&
         strcmp(leak_details_env, "0") != 0);
    unsigned leaks = 0, printed = 0;
    const uint8_t* base = (const uint8_t*)g_guest_stack.host_base;
    for (size_t offset = 0; offset + sizeof(uint64_t) <= g_guest_stack.size;
         offset += sizeof(uint64_t)) {
        uint64_t value = 0;
        memcpy(&value, base + offset, sizeof(value));
        if (value < UINT64_C(0x10000) || value >= UINT64_C(0x0000800000000000))
            continue;                       /* not a user-space host address */
        if (lwk_address_space_lookup_guest(value)) continue;
        unsigned inside = 0;
        for (unsigned i = 0; i < nranges; ++i) {
            if (value >= ranges[i].begin && value < ranges[i].end) {
                inside = 1;
                break;
            }
        }
        if (!inside) continue;
        if (printed < 8 && leak_details) {
            fprintf(stderr, "[HOST_LEAK] region=GUEST_STACK offset=0x%zX"
                            " value=0x%016" PRIX64 " backing=HOST_MAP\n",
                    offset, value);
            ++printed;
        }
        ++leaks;
    }
    /* These are stale host frames left by stub code that ran on the guest
     * stack (upcalls).  They are deterministic, so a change in the count is
     * what matters; the detail lines need LWK_VERBOSE_DIAGNOSTICS=1. */
    fprintf(stderr, "[HOST_LEAK_AUDIT_STACK] bytes=0x%zX leaks=%u"
                    " source=stub_frames\n",
            g_guest_stack.size, leaks);
    return leaks;
}

static void destroy_driver_stack(void) {
    if (!g_driver_stack) return;
    (void)audit_guest_stack_host_leaks();
    stack_write_trace_disable();
    stack_snapshot_destroy();
    (void)lwk_guest_return_gate_destroy(&g_native_gate);
    (void)lwk_guest_stack_destroy(&g_guest_stack);
    g_driver_stack = NULL;
}

static void clear_trace_flag(void) {
#if defined(__x86_64__)
    __asm__ volatile("pushfq\n\t"
                     "andq $~0x100, (%%rsp)\n\t"
                     "popfq"
                     : : : "memory", "cc");
#endif
}

static void cleanup_phase(const char* phase) {
    fprintf(stderr, "cleanup_%s\n", phase);
    fflush(stderr);
}

static void cleanup_runtime(struct sigaction* old_segv,
                            struct sigaction* old_trap) {
    sigset_t blocked;
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGTRAP);

    /* Stop single-step before calling any cleanup function. */
    clear_trace_flag();
    /* perf_event SIGTRAP notifications can remain pending after close(). */
    (void)sigprocmask(SIG_BLOCK, &blocked, NULL);
    cleanup_phase("begin");

    cleanup_phase("trace_stop");
    g_trace_active = 0;
    g_trace_done = 1;
    if (getenv("LWK_DUMP_FINAL_TRACE"))
        trace_ring_dump(1000);

    cleanup_phase("watch_disarm");
    disable_state_watchpoint();

    cleanup_phase("allow_disarm");
    disarm_trace_allow_regions();
    disarm_mut_reg_at_hwbp();
    fprintf(stderr, "[BP_SLOTS] summary used=%d free=%d\n",
            g_bp_slot_used, bp_slot_free());

    cleanup_phase("breakpoint_disarm");
    restore_breakpoint(&g_start_bp);
    restore_breakpoint(&g_candidate_bp);
    restore_breakpoint(&g_sgm1_bp);
    restore_breakpoint(&g_sink_bp);
    restore_breakpoint(&g_single_step_after_bp);
    for (unsigned i = 0; i < 4; ++i) {
        restore_breakpoint(&g_host_swap_bp[i]);
        if (g_host_swap_bp[i].address)
            mprotect((void*)(g_host_swap_bp[i].address & ~(uintptr_t)0xFFF),
                     0x1000, PROT_READ | PROT_EXEC);
    }

    cleanup_phase("signal_handler_restore");
    sigaction(SIGTRAP, old_trap, NULL);
    sigaction(SIGSEGV, old_segv, NULL);
    (void)lwk_host_signal_stack_uninstall(&g_host_signal_stack);

    cleanup_phase("runtime_cleanup");
    if (g_gs_page) {
        syscall(SYS_arch_prctl, ARCH_SET_GS, 0);
        munmap(g_gs_page, g_gs_map_size);
        g_gs_page = NULL;
        g_gs_map_size = 0;
    }
    if (g_gs_object28_page) {
        munmap(g_gs_object28_page, 0x1000);
        g_gs_object28_page = NULL;
    }
    if (g_gs_objectb_page) {
        munmap(g_gs_objectb_page, 0x1000);
        g_gs_objectb_page = NULL;
    }
    if (g_gs_nonpaged_lock_page) {
        munmap(g_gs_nonpaged_lock_page, 0x1000);
        g_gs_nonpaged_lock_page = NULL;
    }
    /* g_gs_prcb is an embedded KIPCR view, not independently allocated. */
    g_gs_prcb = NULL;
    runtime_unregister_irql_guest_field();
    destroy_driver_stack();
    runtime_unmap_kuser_shared_data();

    cleanup_phase("address_space_cleanup");
    cleanup_phase("complete=1");
    fprintf(stderr, "final_signal=none\n");
}

/* ------------------------------------------------------------------------- */
/* Report                                                                    */
/* ------------------------------------------------------------------------- */

static const char* source_kind_name(unsigned kind) {
    switch ((VALUE_SOURCE_KIND)kind) {
        case VALUE_SOURCE_REGISTER: return "register";
        case VALUE_SOURCE_IMMEDIATE: return "immediate";
        case VALUE_SOURCE_MEMORY: return "memory";
        case VALUE_SOURCE_LEA: return "lea";
        case VALUE_SOURCE_ARITHMETIC: return "arithmetic/other";
        default: return "unknown";
    }
}

static const char* branch_kind_name(unsigned kind) {
    switch ((BRANCH_KIND)kind) {
        case BRANCH_DIRECT_CALL: return "CALL";
        case BRANCH_DIRECT_JMP: return "JMP";
        case BRANCH_INDIRECT_CALL: return "CALL*";
        case BRANCH_INDIRECT_JMP: return "JMP*";
        case BRANCH_CONDITIONAL_TAKEN: return "JCC_TAKEN";
        case BRANCH_CONDITIONAL_NOT_TAKEN: return "JCC_NOT_TAKEN";
        case BRANCH_RETURN: return "RET";
        default: return "?";
    }
}

static void print_bytes(const uint8_t bytes[BYTE_SNAPSHOT]) {
    for (unsigned i = 0; i < BYTE_SNAPSHOT; ++i) {
        fprintf(stderr, "%02X%s", bytes[i], i + 1 == BYTE_SNAPSHOT ? "" : " ");
    }
}

static const REG_EVENT* find_previous_reg_event(int reg,
                                                uint64_t before_sequence,
                                                uint64_t value) {
    uint64_t available = g_reg_event_count < REG_EVENT_RING_SIZE
                       ? g_reg_event_count : REG_EVENT_RING_SIZE;
    for (uint64_t back = 0; back < available; ++back) {
        uint64_t absolute_index = g_reg_event_count - 1 - back;
        const REG_EVENT* event =
            &g_reg_events[absolute_index % REG_EVENT_RING_SIZE];
        if (event->sequence >= before_sequence) continue;
        if (event->reg == reg && event->new_value == value) return event;
    }
    return NULL;
}

static const REG_EVENT* find_previous_reg_event_any(int reg,
                                                    uint64_t before_sequence) {
    uint64_t available = g_reg_event_count < REG_EVENT_RING_SIZE
                       ? g_reg_event_count : REG_EVENT_RING_SIZE;
    for (uint64_t back = 0; back < available; ++back) {
        uint64_t absolute_index = g_reg_event_count - 1 - back;
        const REG_EVENT* event =
            &g_reg_events[absolute_index % REG_EVENT_RING_SIZE];
        if (event->sequence < before_sequence && event->reg == reg)
            return event;
    }
    return NULL;
}

static void print_register_provenance(const MEM_WRITE_EVENT* writer) {
    if (writer->source_kind != VALUE_SOURCE_REGISTER || writer->source_reg < 0) {
        fprintf(stderr, "  source provenance: store source is %s\n",
                source_kind_name(writer->source_kind));
        return;
    }

    int reg = writer->source_reg;
    uint64_t value = writer->value;
    uint64_t before = writer->sequence;
    fprintf(stderr, "\n=== SOURCE REGISTER CHAIN ===\n");
    fprintf(stderr, "  store source: %s = 0x%016" PRIX64 "\n",
            g_reg_names[reg], value);

    for (unsigned depth = 0; depth < 12; ++depth) {
        const REG_EVENT* event = find_previous_reg_event(reg, before, value);
        if (!event) {
        fprintf(stderr, "  [%u] no earlier recorded write to %s with this value\n",
                    depth, g_reg_names[reg]);
            break;
        }

        fprintf(stderr,
                "  [%u] image+0x%lX wrote %s: 0x%016" PRIX64
                " -> 0x%016" PRIX64 " source=%s",
                depth,
                (unsigned long)(event->rip - g_image_base),
                g_reg_names[event->reg],
                event->old_value,
                event->new_value,
                source_kind_name(event->source_kind));
        if (event->source_reg >= 0) {
            fprintf(stderr, "(%s)", g_reg_names[event->source_reg]);
        } else if (event->source_kind == VALUE_SOURCE_MEMORY ||
                   event->source_kind == VALUE_SOURCE_LEA) {
            fprintf(stderr, "(ea=0x%lX)", (unsigned long)event->source_ea);
        }
        fprintf(stderr, " bytes=");
        print_bytes(event->bytes);
        fprintf(stderr, "\n");

        before = event->sequence;
        if (event->source_kind == VALUE_SOURCE_REGISTER && event->source_reg >= 0) {
            reg = event->source_reg;
            value = event->source_value;
            continue;
        }
        break;
    }
}

static void print_recent_branches(uint64_t before_sequence) {
    fprintf(stderr, "\n=== LAST CONTROL DECISIONS BEFORE WRITER ===\n");
    uint64_t available = g_branch_count < BRANCH_RING_SIZE
                       ? g_branch_count : BRANCH_RING_SIZE;
    unsigned printed = 0;

    for (uint64_t back = 0; back < available && printed < 32; ++back) {
        uint64_t absolute_index = g_branch_count - 1 - back;
        const BRANCH_EVENT* event =
            &g_branches[absolute_index % BRANCH_RING_SIZE];
        if (event->sequence >= before_sequence) continue;

        fprintf(stderr,
                "  B%02u image+0x%lX %-13s -> image+0x%lX "
                "RFLAGS=0x%016" PRIX64 " bytes=",
                printed,
                (unsigned long)(event->from - g_image_base),
                branch_kind_name(event->kind),
                (unsigned long)(event->to - g_image_base),
                event->rflags);
        print_bytes(event->bytes);
        fprintf(stderr, "\n");
        ++printed;
    }

    if (!printed) fprintf(stderr, "  no branch events recorded\n");
}

static void print_gate_report(void) {
    fprintf(stderr, "\n=== P3.3 ZF -> CMOV -> DISPATCHER ===\n");
    fprintf(stderr, "zf_writes=%" PRIu64 " cmov_occurrences=%u invert_zf=%d\n",
            g_zf_write_count, g_gate_count, g_invert_zf_at_gate);

    for (unsigned i = 0; i < g_gate_count; ++i) {
        const CMOV_GATE_OCCURRENCE* occurrence = &g_gate_occurrences[i];
        const ZF_WRITE_EVENT* writer = &occurrence->zf_writer;
        fprintf(stderr, "\n=== CMOV OCCURRENCE %u ===\n", i + 1);
        fprintf(stderr, "step=%" PRIu64 " ZF=%u RFLAGS=0x%016" PRIX64 "\n",
                occurrence->step,
                (unsigned)((occurrence->before.rflags >> 6) & 1u),
                occurrence->before.rflags);
        fprintf(stderr, "RAX=0x%016" PRIX64 " RCX=0x%016" PRIX64
                        " selected=0x%016" PRIX64 "\n",
                occurrence->before.gpr[0], occurrence->before.gpr[1],
                occurrence->selected);
        if (occurrence->zf_writer_valid) {
            fprintf(stderr,
                    "last_zf_writer=image+0x%lX distance=%" PRIu64
                    " ins_bytes=",
                    (unsigned long)(writer->rip - g_image_base),
                    occurrence->step >= writer->step
                        ? occurrence->step - writer->step : 0);
            print_bytes(writer->bytes);
            fprintf(stderr,
                    " operands=0x%016" PRIX64 ",0x%016" PRIX64
                    " result=0x%016" PRIX64
                    " RFLAGS_before=0x%016" PRIX64
                    " RFLAGS_after=0x%016" PRIX64 " ZF_after=%u\n",
                    writer->operand1, writer->operand2, writer->result,
                    writer->rflags_before, writer->rflags_after,
                    (unsigned)writer->zf_after);
        } else {
            fprintf(stderr, "last_zf_writer=NOT_FOUND\n");
        }
        fprintf(stderr, "slot_638=%s0x%016" PRIX64 "\n",
                occurrence->slot_valid ? "" : "NOT_CAPTURED ",
                occurrence->slot_638);
        fprintf(stderr, "dispatcher_target=%s0x%016" PRIX64 "\n",
                occurrence->dispatcher_valid ? "" : "NOT_CAPTURED ",
                occurrence->dispatcher_target);
    }

    if (g_gate_count >= 2) {
        const CMOV_GATE_OCCURRENCE* a = &g_gate_occurrences[0];
        const CMOV_GATE_OCCURRENCE* b = &g_gate_occurrences[1];
        fprintf(stderr, "\n=== P3.3 DIFF 1 -> 2 ===\n");
        fprintf(stderr, "ZF: %u -> %u\n",
                (unsigned)((a->before.rflags >> 6) & 1u),
                (unsigned)((b->before.rflags >> 6) & 1u));
        fprintf(stderr, "selected: 0x%016" PRIX64 " -> 0x%016" PRIX64 "\n",
                a->selected, b->selected);
        fprintf(stderr, "slot_638: 0x%016" PRIX64 " -> 0x%016" PRIX64 "\n",
                a->slot_638, b->slot_638);
        fprintf(stderr, "dispatcher: 0x%016" PRIX64 " -> 0x%016" PRIX64 "\n",
                a->dispatcher_target, b->dispatcher_target);
    }
}

static void print_state_watch_report(void) {
    fprintf(stderr, "\n=== DR0 STATE[0x140] WATCHPOINT ===\n");
    fprintf(stderr, "ea=0x%016lX hits=%u host_ignored=%" PRIu64 "\n",
            (unsigned long)g_state_watch_ea, g_state_watch_hit_count,
            g_state_watch_host_hits);
    for (unsigned i = 0; i < g_state_watch_hit_count; ++i) {
        const WATCHPOINT_HIT* hit = &g_state_watch_hits[i];
        fprintf(stderr, "hit=%u step=%" PRIu64 " rip=image+0x%lX value=0x%016" PRIX64 "\n",
                i + 1, hit->step,
                (unsigned long)(hit->rip - g_image_base), hit->value);
    }
}

static void print_frame_return_breakpoint_report(void) {
    fprintf(stderr, "\n=== FRAME RETURN HWBP 5->1 ===\n");
    for (unsigned i = 0; i < g_frame_return_bp_count; ++i)
        fprintf(stderr, "frame=%u rip=0x%016" PRIXPTR " hits=%u\n",
                g_frame_return_bps[i].frame_id, g_frame_return_bps[i].address,
                g_frame_return_bps[i].hits);
}

static void print_cmov_sink_probe_report(void) {
    fprintf(stderr, "\n=== CMOV SINK PROBE ===\n");
    for (unsigned i = 0; i < g_cmov_sink_probe_count; ++i) {
        const CMOV_SINK_PROBE* probe = &g_cmov_sink_probes[i];
        fprintf(stderr,
                "rip=0x%016" PRIXPTR " hits=%u captured=%d"
                " rflags=0x%016" PRIX64 " zf=%u"
                " rcx=0x%016" PRIX64 " r13=0x%016" PRIX64
                " rsp=0x%016" PRIX64 " rsp70=0x%016" PRIX64 "\n",
                probe->address, probe->hits, (int)probe->captured,
                probe->rflags, (unsigned)((probe->rflags >> 6) & 1u),
                probe->rcx, probe->r13, probe->rsp, probe->rsp70);
    }
}

static void print_state_snapshot_report(void) {
    fprintf(stderr, "\n=== P3.4 STATE SNAPSHOTS ===\n");
    fprintf(stderr, "snapshots=%u range=0x000..0x1FF\n", g_state_snapshot_count);
    for (unsigned i = 0; i < g_state_snapshot_count; ++i) {
        fprintf(stderr, "snapshot=%u step=%" PRIu64 " state_base=0x%016lX\n",
                i + 1, g_state_snapshots[i].step,
                (unsigned long)g_state_snapshots[i].state_base);
        uint64_t state_140 = 0;
        memcpy(&state_140, g_state_snapshots[i].bytes + 0x140, sizeof(state_140));
        fprintf(stderr, "  state[0x140]=0x%016" PRIX64 "\n", state_140);
        const IMPORT_POINTER_IDENTITY* state_identity =
            find_import_pointer_identity(state_140);
        if (state_identity)
            fprintf(stderr, "  state[0x140] IMPORT_DATA=%s!%s\n",
                    state_identity->DllName, state_identity->SymbolName);
    }
    if (g_state_snapshot_count < 2) return;

    fprintf(stderr, "offset  snapshot1          snapshot2          changed\n");
    for (unsigned off = 0; off < 0x200; off += 8) {
        uint64_t a = 0;
        uint64_t b = 0;
        memcpy(&a, g_state_snapshots[0].bytes + off, sizeof(a));
            memcpy(&b, g_state_snapshots[1].bytes + off, sizeof(b));
            if (a != b) {
                fprintf(stderr, "0x%03X   %016" PRIX64 "   %016" PRIX64 "   yes\n",
                        off, a, b);
                const IMPORT_POINTER_IDENTITY* a_identity =
                    find_import_pointer_identity(a);
                const IMPORT_POINTER_IDENTITY* b_identity =
                    find_import_pointer_identity(b);
                if (a_identity || b_identity)
                    fprintf(stderr, "          import_identity=%s%s%s%s\n",
                            a_identity ? a_identity->SymbolName : "",
                            a_identity && b_identity ? " -> " : "",
                            b_identity ? b_identity->SymbolName : "",
                            (a_identity || b_identity) ? "" : "none");
            }
    }
}

static void print_register_provenance(const MEM_WRITE_EVENT* writer);

static int identity_id(const uint64_t* keys, const int* ids, uint64_t key) {
    if (!key) return -1;
    size_t slot = (size_t)((key >> 4) % 2048);
    for (size_t n = 0; n < 2048 && keys[slot]; n++) {
        if (keys[slot] == key) return ids[slot];
        slot = (slot + 1) % 2048;
    }
    return -1;
}

static void print_import_pointer_uses(void) {
    fprintf(stderr, "\n=== KUSER SINGLE-STEP POINTS ===\n");
    for (unsigned i = 0; i < sizeof(g_kuser_step_points) / sizeof(g_kuser_step_points[0]); ++i) {
        const KUSER_STEP_POINT* point = &g_kuser_step_points[i];
        fprintf(stderr, "  image+0x%lX %s hits=%u last_guest_ea=0x%016" PRIX64 "\n",
                (unsigned long)point->offset, point->name, point->hits, point->last_ea);
    }

    fprintf(stderr, "\n=== IMPORT POINTER USES ===\n");
    enum { IDENTITY_HASH_SIZE = 2048 };
    uint64_t keys[IDENTITY_HASH_SIZE] = {0};
    int ids[IDENTITY_HASH_SIZE];
    unsigned mem_hits[IMPORT_AUDIT_MAX_IDENTITIES] = {0};
    unsigned reg_hits[IMPORT_AUDIT_MAX_IDENTITIES] = {0};
    unsigned branch_hits[IMPORT_AUDIT_MAX_IDENTITIES] = {0};
    MEM_WRITE_EVENT first_mem[IMPORT_AUDIT_MAX_IDENTITIES];
    REG_EVENT first_reg[IMPORT_AUDIT_MAX_IDENTITIES];
    uint8_t have_mem[IMPORT_AUDIT_MAX_IDENTITIES] = {0};
    uint8_t have_reg[IMPORT_AUDIT_MAX_IDENTITIES] = {0};
    for (int i = 0; i < g_identity_report.PointerIdentityCount; i++) {
        uint64_t key = g_identity_report.PointerIdentities[i].HostTarget;
        size_t slot = (size_t)((key >> 4) % IDENTITY_HASH_SIZE);
        while (keys[slot] != 0 && keys[slot] != key)
            slot = (slot + 1) % IDENTITY_HASH_SIZE;
        if (keys[slot] == 0) {
            keys[slot] = key;
            ids[slot] = i;
        }
    }
    uint64_t mem_count = g_mem_write_count < MEM_WRITE_RING_SIZE ? g_mem_write_count : MEM_WRITE_RING_SIZE;
    for (uint64_t n = 0; n < mem_count; n++) {
        uint64_t absolute = g_mem_write_count - mem_count + n;
        const MEM_WRITE_EVENT* event = &g_mem_writes[absolute % MEM_WRITE_RING_SIZE];
        int id = identity_id(keys, ids, event->value);
        if (id >= 0) {
            mem_hits[id]++;
            if (!have_mem[id]) { first_mem[id] = *event; have_mem[id] = 1; }
        }
    }
    uint64_t reg_count = g_reg_event_count < REG_EVENT_RING_SIZE ? g_reg_event_count : REG_EVENT_RING_SIZE;
    for (uint64_t n = 0; n < reg_count; n++) {
        uint64_t absolute = g_reg_event_count - reg_count + n;
        const REG_EVENT* event = &g_reg_events[absolute % REG_EVENT_RING_SIZE];
        int id = identity_id(keys, ids, event->new_value);
        if (id >= 0) {
            reg_hits[id]++;
            if (!have_reg[id]) { first_reg[id] = *event; have_reg[id] = 1; }
        }
        id = identity_id(keys, ids, event->source_value);
        if (id >= 0) {
            reg_hits[id]++;
            if (!have_reg[id]) { first_reg[id] = *event; have_reg[id] = 1; }
        }
    }
    uint64_t branch_count = g_branch_count < BRANCH_RING_SIZE ? g_branch_count : BRANCH_RING_SIZE;
    for (uint64_t n = 0; n < branch_count; n++) {
        uint64_t absolute = g_branch_count - branch_count + n;
        const BRANCH_EVENT* branch = &g_branches[absolute % BRANCH_RING_SIZE];
        int id = identity_id(keys, ids, branch->to);
        if (id >= 0) branch_hits[id]++;
    }
    for (int i = 0; i < g_identity_report.PointerIdentityCount; i++) {
        const IMPORT_POINTER_IDENTITY* item = &g_identity_report.PointerIdentities[i];
        if (mem_hits[i] || reg_hits[i] || branch_hits[i])
            fprintf(stderr, "%s!%s host=0x%lX memory=%u register=%u branch_target=%u\n",
                    item->DllName, item->SymbolName,
                    (unsigned long)item->HostTarget,
                    mem_hits[i], reg_hits[i], branch_hits[i]);
        if (have_mem[i])
            fprintf(stderr, "  first_memory_use=rip=image+0x%lX ea=0x%lX width=%u sequence=%" PRIu64 "\n",
                    (unsigned long)(first_mem[i].rip - g_image_base),
                    (unsigned long)first_mem[i].ea, first_mem[i].width,
                    first_mem[i].sequence);
        if (have_reg[i])
            fprintf(stderr, "  first_register_use=rip=image+0x%lX reg=%s new=0x%016" PRIX64 " source=0x%016" PRIX64 "\n",
                    (unsigned long)(first_reg[i].rip - g_image_base),
                    first_reg[i].reg >= 0 && first_reg[i].reg < 16 ? g_reg_names[first_reg[i].reg] : "?",
                    first_reg[i].new_value, first_reg[i].source_value);
    }
}

static void print_iat_access_report(void) {
    unsigned total = 0, unique = 0;
    for (int i = 0; i < g_identity_report.PointerIdentityCount; i++) {
        if (g_iat_access[i].total_count) {
            unique++;
            total += g_iat_access[i].total_count;
        }
    }
    fprintf(stderr, "\n=== GUEST IAT ACCESS REPORT ===\n");
    fprintf(stderr, "iat_reads_total=%u unique_slots=%u\n", total, unique);
    for (int i = 0; i < g_identity_report.PointerIdentityCount; i++) {
        const IAT_ACCESS_COUNTER* counter = &g_iat_access[i];
        if (!counter->total_count) continue;
        const IMPORT_POINTER_IDENTITY* item = &g_identity_report.PointerIdentities[i];
        fprintf(stderr, "%s!%s rva=0x%lX total=%u call=%u jmp=%u mov=%u compare=%u other=%u\n",
                item->DllName, item->SymbolName,
                (unsigned long)item->IatRva, counter->total_count,
                counter->call_count, counter->jmp_count, counter->mov_count,
                counter->compare_count, counter->other_count);
    }
}

static void print_candidate_value_report(void) {
    fprintf(stderr, "candidate_values=%u\n", g_candidate_value_count);
    for (unsigned i = 0; i < g_candidate_value_count; ++i)
        fprintf(stderr, "candidate_value[%u]=0x%016" PRIX64 "\n",
                i + 1, g_candidate_values[i]);
    if (g_second_state_writer_found) {
        fprintf(stderr, "second_state_writer=rip=image+0x%lX ea=0x%016lX "
                        "value=0x%016" PRIX64 " step_sequence=%" PRIu64 "\n",
                (unsigned long)(g_second_state_writer.rip - g_image_base),
                (unsigned long)g_second_state_writer.ea,
                g_second_state_writer.value,
                g_second_state_writer.sequence);
        fprintf(stderr, "  width=%u source=%s", g_second_state_writer.width,
                source_kind_name(g_second_state_writer.source_kind));
        if (g_second_state_writer.source_reg >= 0)
            fprintf(stderr, "(%s)", g_reg_names[g_second_state_writer.source_reg]);
        fprintf(stderr, " bytes=");
        print_bytes(g_second_state_writer.bytes);
        fprintf(stderr, "\n");
        print_register_provenance(&g_second_state_writer);
        const REG_EVENT* last_rax = find_previous_reg_event_any(
            0, g_second_state_writer.sequence);
        if (last_rax) {
            fprintf(stderr,
                    "last_RAX_write=image+0x%lX "
                    "0x%016" PRIX64 "->0x%016" PRIX64
                    " source=%s bytes=",
                    (unsigned long)(last_rax->rip - g_image_base),
                    last_rax->old_value, last_rax->new_value,
                    source_kind_name(last_rax->source_kind));
            print_bytes(last_rax->bytes);
            fprintf(stderr, "\n");
        }
        fprintf(stderr, "rax_window=%u\n", g_rax_trace_count);
        if (g_rax_trace_count != 0) {
            const RAX_TRACE_EVENT* first = &g_rax_trace[0];
            const RAX_TRACE_EVENT* last = &g_rax_trace[g_rax_trace_count - 1];
            fprintf(stderr, "  first=image+0x%lX RAX=0x%016" PRIX64 "\n",
                    (unsigned long)(first->rip - g_image_base), first->rax);
            fprintf(stderr, "  last=image+0x%lX RAX=0x%016" PRIX64 "\n",
                    (unsigned long)(last->rip - g_image_base), last->rax);
        }
    } else {
        fprintf(stderr, "second_state_writer=NOT_FOUND\n");
    }

    if (g_predicate_writer_found) {
        const MEM_WRITE_EVENT* writer = &g_predicate_writer;
        fprintf(stderr, "predicate_writes=%u\n", g_predicate_writer_count);
        unsigned listed = g_predicate_writer_count;
        if (listed > sizeof(g_predicate_writers) / sizeof(g_predicate_writers[0]))
            listed = sizeof(g_predicate_writers) / sizeof(g_predicate_writers[0]);
        for (unsigned i = 0; i < listed; ++i) {
            const MEM_WRITE_EVENT* item = &g_predicate_writers[i];
            fprintf(stderr, "  predicate_write[%u]=image+0x%lX value=0x%016" PRIX64
                            " source=%s",
                    i, (unsigned long)(item->rip - g_image_base), item->value,
                    source_kind_name(item->source_kind));
            if (item->source_reg >= 0)
                fprintf(stderr, "(%s)", g_reg_names[item->source_reg]);
            fprintf(stderr, "\n");
        }
        fprintf(stderr, "predicate_first_writer=image+0x%lX ea=0x%016lX "
                        "value=0x%016" PRIX64 " width=%u source=%s",
                (unsigned long)(writer->rip - g_image_base),
                (unsigned long)writer->ea, writer->value, writer->width,
                source_kind_name(writer->source_kind));
        if (writer->source_reg >= 0)
            fprintf(stderr, "(%s)", g_reg_names[writer->source_reg]);
        fprintf(stderr, "\n");
        fprintf(stderr, "  pre: RSP=0x%016" PRIX64 " RAX=0x%016" PRIX64
                        " RCX=0x%016" PRIX64 " RDX=0x%016" PRIX64
                        " R8=0x%016" PRIX64 " R9=0x%016" PRIX64 "\n",
                writer->pre.gpr[4], writer->pre.gpr[0], writer->pre.gpr[1],
                writer->pre.gpr[2], writer->pre.gpr[8], writer->pre.gpr[9]);
        writer = &g_predicate_last_writer;
        fprintf(stderr, "predicate_last_writer=image+0x%lX ea=0x%016lX "
                        "value=0x%016" PRIX64 " width=%u source=%s",
                (unsigned long)(writer->rip - g_image_base),
                (unsigned long)writer->ea, writer->value, writer->width,
                source_kind_name(writer->source_kind));
        if (writer->source_reg >= 0)
            fprintf(stderr, "(%s)", g_reg_names[writer->source_reg]);
        fprintf(stderr, "\n");
    } else {
        fprintf(stderr, "predicate_writer=NOT_FOUND\n");
    }
}

static void print_report(NTSTATUS status, int crashed) {
    LwkAddressSpaceMetrics address_metrics;
    lwk_address_space_metrics(&address_metrics);
    fprintf(stderr, "\n=== CLEAN D449 LAST-WRITER REPORT ===\n");
    fprintf(stderr, "image_base=0x%lX\n", (unsigned long)g_image_base);
    fprintf(stderr, "import_pointer_identities=%d\n",
            g_identity_report.PointerIdentityCount);
    for (int i = 0; i < g_identity_report.PointerIdentityCount; i++) {
        const IMPORT_POINTER_IDENTITY* item = &g_identity_report.PointerIdentities[i];
        fprintf(stderr, "  import_pointer=%s!%s iat_rva=0x%lX host=0x%lX\n",
                item->DllName, item->SymbolName,
                (unsigned long)item->IatRva, (unsigned long)item->HostTarget);
    }
    fprintf(stderr, "trace_start=0x%lX\n", (unsigned long)g_trace_start_address);
    fprintf(stderr, "candidate_read=image+0x%lX\n", (unsigned long)CANDIDATE_READ_RVA);
    fprintf(stderr, "driver_status=0x%08X (%s)\n",
            (uint32_t)status, ntstatus_to_string((uint32_t)status));
    fprintf(stderr, "crashed=%d trace_active=%d trace_done=%d trace_lost=%d "
                    "steps_captured=%" PRIu64 "\n",
            crashed, (int)g_trace_active, (int)g_trace_done, (int)g_trace_lost,
            g_p33_step);
    fprintf(stderr, "[SSE_MEMORY_EMULATIONS] count=%" PRIu64 "\n",
            g_sse_memory_emulations);
    fprintf(stderr, "[PRIV_REG_EMULATIONS] count=%" PRIu64 "\n",
            g_priv_reg_emulations);
    fprintf(stderr, "[PRIV_FLAGS_EMULATIONS] count=%" PRIu64 "\n",
            g_priv_flags_emulations);
    fprintf(stderr, "faults: kernel_va=%" PRIu64 " noncanonical=%" PRIu64 "\n",
            g_kernel_va_faults, g_noncanonical_faults);
    fprintf(stderr, "events: writes=%" PRIu64 " reg_changes=%" PRIu64
                     " branches=%" PRIu64 " zf_writes=%" PRIu64
                     " cmov_gates=%u\n",
            g_mem_write_count, g_reg_event_count, g_branch_count,
            g_zf_write_count, g_gate_count);
    fprintf(stderr, "return_address: pushed=%" PRIu64 " read=%" PRIu64
                    " data_reads=%" PRIu64 " data_guest=%" PRIu64
                    " data_host=%" PRIu64
                    " compared=unknown arithmetic=unknown escaped=unknown\n",
            g_return_addr_pushed, g_return_addr_read,
            g_return_addr_data_reads, g_return_addr_data_guest,
            g_return_addr_data_host);
    fprintf(stderr, "image_execution: guest_alias_rips=%" PRIu64
                     " host_backing_rips=%" PRIu64
                     " host_image_pointer_leaks=%" PRIu64
                     " host_object_pointer_leaks=%" PRIu64
                     " host_buffer_pointer_leaks=%" PRIu64
                     " host_backing_leaks_total=%" PRIu64
                     " target_host_backing_leaks=%" PRIu64 "\n",
            g_executed_guest_image_rips, g_executed_host_image_rips,
            g_host_image_pointer_leaks, g_host_object_pointer_leaks,
            g_host_buffer_pointer_leaks, g_host_backing_leaks_total,
            g_target_host_backing_leaks);
    fprintf(stderr, "entry_pointer_provenance: driver_object=%d@0x%016" PRIXPTR
                    " registry_path=%d@0x%016" PRIXPTR
                    " registry_buffer=%d@0x%016" PRIXPTR "\n",
            g_driver_object_observed, g_driver_object_first_rip,
            g_registry_path_observed, g_registry_path_first_rip,
            g_registry_buffer_observed, g_registry_buffer_first_rip);
    fprintf(stderr, "entry_object_accesses: driver_object=%" PRIu64
                    "@0x%016" PRIXPTR " registry_path=%" PRIu64
                    "@0x%016" PRIXPTR "\n",
            g_driver_object_accesses, g_driver_object_first_access_rip,
            g_registry_path_accesses, g_registry_path_first_access_rip);
    fprintf(stderr, "entry_pointer_observations=%d host_entry_backing_leaks=%" PRIu64
                    "\n",
            g_driver_object_observed + g_registry_path_observed +
            g_registry_buffer_observed,
            g_host_object_pointer_leaks + g_host_buffer_pointer_leaks);
    fprintf(stderr, "single_step_memory: reads=%" PRIu64 " writes=%" PRIu64
                    " external_reads=%" PRIu64 " external_writes=%" PRIu64
                    "\n",
            g_single_step_memory_reads, g_single_step_memory_writes,
            g_single_step_external_reads, g_single_step_external_writes);
    fprintf(stderr, "strict_unsupported_faults: seen=%" PRIu64
                    " fail_closed=%" PRIu64 "\n",
            g_unsupported_faults_seen, g_unsupported_faults_fail_closed);
    fprintf(stderr, "guest_faults: read=%" PRIu64 " write=%" PRIu64
                    " exec=%" PRIu64 " unknown_access=%" PRIu64 "\n",
            g_guest_read_faults, g_guest_write_faults,
            g_guest_exec_faults, g_guest_unknown_faults);
    fprintf(stderr, "forced_zero_predicates=%u\n", g_forced_zero_predicate_count);
    fprintf(stderr,
            "address_space: regions=%" PRIu64 " reads=%" PRIu64
            " writes=%" PRIu64 " execs=%" PRIu64
            " raw_reads=%" PRIu64 " raw_writes=%" PRIu64
            " raw_execs=%" PRIu64 " read_faults=%" PRIu64
            " write_faults=%" PRIu64 " exec_faults=%" PRIu64
            " modeled_dispatches=%" PRIu64 " invalid_execs=%" PRIu64 "\n",
            address_metrics.regions_registered,
            address_metrics.guest_to_host_reads,
            address_metrics.guest_to_host_writes,
            address_metrics.guest_to_host_execs,
            address_metrics.raw_fallback_reads,
            address_metrics.raw_fallback_writes,
            address_metrics.raw_fallback_execs,
            address_metrics.guest_read_faults,
            address_metrics.guest_write_faults,
             address_metrics.guest_exec_faults,
             address_metrics.modeled_code_dispatches,
             address_metrics.invalid_guest_execs);
    fprintf(stderr, "legacy_register_rewrite_fallbacks=%" PRIu64 "\n",
            address_metrics.legacy_register_rewrite_fallbacks);
    const LwkGuestPointerEvent* pointer_events = NULL;
    size_t pointer_event_count = lwk_address_space_pointer_events(&pointer_events);
    fprintf(stderr, "guest_pointer_events=%zu\n", pointer_event_count);
    for (size_t i = 0; i < pointer_event_count; ++i) {
        const LwkGuestPointerEvent* event = &pointer_events[i];
        fprintf(stderr, "  guest_pointer producer=%s guest=0x%016" PRIX64
                        " host=%p first_use=%d access=0x%X\n",
                event->producer, event->guest_address, event->host_address,
                event->has_first_use, event->access_kind);
    }
    const LwkGuestPointerLifecycle* lifecycles = NULL;
    size_t lifecycle_count = lwk_address_space_pointer_lifecycles(&lifecycles);
    fprintf(stderr, "guest_pointer_lifecycles=%zu\n", lifecycle_count);
    for (size_t i = 0; i < lifecycle_count; ++i) {
        const LwkGuestPointerLifecycle* lifecycle = &lifecycles[i];
        fprintf(stderr, "  lifecycle producer=%s state=%d escape_rip=0x%016" PRIX64
                        " destination=%s\n",
                lifecycle->event.producer, lifecycle->state,
                lifecycle->escape_rip, lifecycle->escape_destination);
    }
    if (g_trace_raw) {
        fprintf(stderr, "raw_trace_count=%u\n", g_raw_step_count);
        for (unsigned i = 0; i < g_raw_step_count; ++i) {
            const GPR_SNAPSHOT* s = &g_raw_steps[i];
            fprintf(stderr,
                    "RAW step=%u rip=0x%016" PRIX64 " rsp=0x%016" PRIX64
                    " rax=0x%016" PRIX64 " rcx=0x%016" PRIX64
                    " rdx=0x%016" PRIX64 " r8=0x%016" PRIX64
                    " r9=0x%016" PRIX64 " r14=0x%016" PRIX64
                    " r15=0x%016" PRIX64
                    " rflags=0x%016" PRIX64 "\n",
                    i + 1, (uint64_t)s->rip, s->gpr[4], s->gpr[0],
                    s->gpr[1], s->gpr[2], s->gpr[8], s->gpr[9],
                    s->gpr[14], s->gpr[15], s->rflags);
        }
        fprintf(stderr, "raw_predicate_count=%u\n", g_raw_predicate_count);
        for (unsigned i = 0; i < g_raw_predicate_count; ++i) {
            const GPR_SNAPSHOT* s = &g_raw_predicates[i];
            fprintf(stderr,
                    "RAW_PRED step=%u rip=0x%016" PRIX64
                    " rax=0x%016" PRIX64 " rcx=0x%016" PRIX64
                    " rdx=0x%016" PRIX64 " rsi=0x%016" PRIX64
                    " rdi=0x%016" PRIX64 " r8=0x%016" PRIX64
                    " r13=0x%016" PRIX64 " r15=0x%016" PRIX64
                    " rflags=0x%016" PRIX64 "\n",
                    i + 1, (uint64_t)s->rip, s->gpr[0], s->gpr[1],
                    s->gpr[2], s->gpr[6], s->gpr[7], s->gpr[8],
                    s->gpr[13], s->gpr[15], s->rflags);
            fprintf(stderr, "RAW_PRED_SLOTS step=%u rsp30=%02X rsp18=%02X rsp10=%02X "
                            "rsp1c8=%02X rspA0=%02X rsp170=%02X rspC8=%02X\n",
                    i + 1, g_raw_predicate_slots[i][0], g_raw_predicate_slots[i][1],
                    g_raw_predicate_slots[i][2], g_raw_predicate_slots[i][3],
                    g_raw_predicate_slots[i][4], g_raw_predicate_slots[i][5],
                    g_raw_predicate_slots[i][6]);
        }
        fprintf(stderr, "raw_after_predicate_count=%u\n", g_raw_after_predicate_count);
        for (unsigned i = 0; i < g_raw_after_predicate_count; ++i) {
            const GPR_SNAPSHOT* s = &g_raw_after_predicates[i];
            fprintf(stderr,
                    "RAW_POST step=%u rip=0x%016" PRIX64
                    " rsp=0x%016" PRIX64 " rax=0x%016" PRIX64
                    " rdx=0x%016" PRIX64
                    " r8=0x%016" PRIX64 " r11=0x%016" PRIX64
                    " rflags=0x%016" PRIX64 "\n",
                    i + 1, (uint64_t)s->rip, s->gpr[4], s->gpr[0], s->gpr[2],
                    s->gpr[8], s->gpr[11], s->rflags);
            fprintf(stderr, "RAW_POST_SLOTS step=%u rsp30=%02X rsp18=%02X rsp10=%02X "
                            "rsp1c8=%02X rspA0=%02X rsp170=%02X rspC8=%02X\n",
                    i + 1, g_raw_after_predicate_slots[i][0],
                    g_raw_after_predicate_slots[i][1], g_raw_after_predicate_slots[i][2],
                    g_raw_after_predicate_slots[i][3], g_raw_after_predicate_slots[i][4],
                    g_raw_after_predicate_slots[i][5], g_raw_after_predicate_slots[i][6]);
        }
    }

    print_gate_report();

    if (crashed) {
        fprintf(stderr,
                "crash: signal=%d rip=0x%016" PRIX64
                " fault=0x%016lX err=0x%016" PRIXPTR
                " rsp=0x%016" PRIX64 "\n",
                g_crash.signal_number,
                g_crash.regs.rip,
                (unsigned long)g_crash.fault_address,
                g_crash.error_code,
                g_crash.regs.gpr[4]);
        fprintf(stderr,
                "crash_regs: rax=0x%016" PRIX64 " rbx=0x%016" PRIX64
                " rcx=0x%016" PRIX64 " rdx=0x%016" PRIX64
                " rsi=0x%016" PRIX64 " rdi=0x%016" PRIX64
                " rbp=0x%016" PRIX64 " r8=0x%016" PRIX64
                " r9=0x%016" PRIX64 " r10=0x%016" PRIX64
                " r11=0x%016" PRIX64 " r12=0x%016" PRIX64
                " r13=0x%016" PRIX64 " r14=0x%016" PRIX64
                " r15=0x%016" PRIX64 " rflags=0x%016" PRIX64 "\n",
                g_crash.regs.gpr[0], g_crash.regs.gpr[1],
                g_crash.regs.gpr[2], g_crash.regs.gpr[3],
                g_crash.regs.gpr[6], g_crash.regs.gpr[7],
                g_crash.regs.gpr[5], g_crash.regs.gpr[8],
                g_crash.regs.gpr[9], g_crash.regs.gpr[10],
                g_crash.regs.gpr[11], g_crash.regs.gpr[12],
                g_crash.regs.gpr[13], g_crash.regs.gpr[14],
                g_crash.regs.gpr[15], g_crash.regs.rflags);
    }

    if (!g_candidate.captured) {
        fprintf(stderr,
                "candidate: NOT CAPTURED. The run did not reach the read, or TF "
                "was lost before the fallback breakpoint.\n");
        return;
    }

    fprintf(stderr, "\n=== CANDIDATE READ ===\n");
    fprintf(stderr, "rip=image+0x%lX\n",
            (unsigned long)(g_candidate.read_rip - g_image_base));
    fprintf(stderr, "ea=0x%016lX\n", (unsigned long)g_candidate.ea);
    fprintf(stderr, "value=0x%016" PRIX64 " low32=0x%08X%s\n",
            g_candidate.value,
            (uint32_t)g_candidate.value,
            (uint32_t)g_candidate.value == EXPECTED_STATUS_LOW32
                ? "  <-- D4494E49" : "");
    fprintf(stderr,
            "regs: RAX=0x%016" PRIX64 " RSP=0x%016" PRIX64
            " RDX=0x%016" PRIX64 " R8=0x%016" PRIX64 "\n",
            g_candidate.regs.gpr[0], g_candidate.regs.gpr[4],
            g_candidate.regs.gpr[2], g_candidate.regs.gpr[8]);

    if (!g_candidate.writer_found) {
        fprintf(stderr,
                "\nlast_writer: NOT FOUND inside the traced window. "
                "Move TRACE_START_RVA earlier.\n");
        return;
    }

    const MEM_WRITE_EVENT* writer = &g_candidate.writer;
    fprintf(stderr, "\n=== LAST OVERLAPPING WRITE ===\n");
    fprintf(stderr, "rip=image+0x%lX\n",
            (unsigned long)(writer->rip - g_image_base));
    fprintf(stderr, "ea=0x%016lX width=%u value=0x%016" PRIX64 "%s\n",
            (unsigned long)writer->ea,
            writer->width,
            writer->value,
            (uint32_t)writer->value == EXPECTED_STATUS_LOW32
                ? "  <-- D4494E49" : "");
    fprintf(stderr, "source=%s",
            source_kind_name(writer->source_kind));
    if (writer->source_reg >= 0)
        fprintf(stderr, "(%s)", g_reg_names[writer->source_reg]);
    fprintf(stderr, "\nbytes=");
    print_bytes(writer->bytes);
    fprintf(stderr, "\n");
    fprintf(stderr,
            "pre_regs: RAX=0x%016" PRIX64 " RBX=0x%016" PRIX64
            " RCX=0x%016" PRIX64 " RDX=0x%016" PRIX64 "\n",
            writer->pre.gpr[0], writer->pre.gpr[3],
            writer->pre.gpr[1], writer->pre.gpr[2]);
    fprintf(stderr,
            "          R8 =0x%016" PRIX64 " R9 =0x%016" PRIX64
            " R10=0x%016" PRIX64 " R11=0x%016" PRIX64 "\n",
            writer->pre.gpr[8], writer->pre.gpr[9],
            writer->pre.gpr[10], writer->pre.gpr[11]);

    print_register_provenance(writer);
    print_recent_branches(writer->sequence);
}

/* ------------------------------------------------------------------------- */
/* Main                                                                      */
/* ------------------------------------------------------------------------- */

static int print_environment_milestones(void) {
    int gs18_ok = g_env_milestones.gs18 &&
                  g_env_milestones.gs18_branch_seen &&
                  g_env_milestones.gs18_value == g_gs_kpcr_guest;
    int gs28_ok = g_env_milestones.gs28 &&
                  g_env_milestones.gs28_value == g_gs_lock_array_guest;
    int lock_ok = g_env_milestones.lockarray6 &&
                  g_env_milestones.lockarray6_value == g_gs_nonpaged_lock_guest;
    int rtlpc_ok = g_env_milestones.rtlpc_calls > 0 &&
                   g_env_milestones.rtlpc_returned &&
                   g_env_milestones.rtlpc_pc ==
                       g_nt_kernel_guest_base + g_nt_gs_lock_field_rva + 8 &&
                   g_env_milestones.rtlpc_result == g_nt_kernel_guest_base;
    int pe_ok = g_env_milestones.nt_mz && g_env_milestones.nt_e_lfanew &&
                g_env_milestones.nt_pe && g_env_milestones.nt_optional_magic == 0x20B;
    int state_ok = g_env_milestones.nt_state_write_1 &&
                   g_env_milestones.nt_state_write_2;
    int d449_ok = ((uint32_t)g_driver_status == EXPECTED_STATUS_LOW32);
    int all = gs18_ok && gs28_ok && lock_ok && rtlpc_ok && pe_ok && state_ok;
    fprintf(stderr, "[ENV_MILESTONE] GS18 reached=%s value=0x%016" PRIX64
                    " expected=0x%016" PRIX64 " read=%s gate=%s"
                    " branch=%s taken=%s\n",
            gs18_ok ? "YES" : "NO", g_env_milestones.gs18_value,
            (uint64_t)g_gs_kpcr_guest, g_env_milestones.gs18 ? "YES" : "NO",
            g_env_milestones.gs18_gate ? "YES" : "NO",
            g_env_milestones.gs18_branch_seen ? "YES" : "NO",
            g_env_milestones.gs18_branch_taken ? "YES" : "NO");
    fprintf(stderr, "[ENV_MILESTONE] GS28 reached=%s value=0x%016" PRIX64
                    " expected=0x%016" PRIX64 "\n", gs28_ok ? "YES" : "NO",
            g_env_milestones.gs28_value, g_gs_lock_array_guest);
    fprintf(stderr, "[ENV_MILESTONE] LOCKARRAY6 reached=%s value=0x%016" PRIX64
                    " expected=0x%016" PRIX64 "\n", lock_ok ? "YES" : "NO",
            g_env_milestones.lockarray6_value, g_gs_nonpaged_lock_guest);
    fprintf(stderr, "[ENV_MILESTONE] RTL_PC_TO_FILE_HEADER reached=%s calls=%" PRIu64
                    " returned=%s PcValue=0x%016" PRIX64
                    " result=0x%016" PRIX64 "\n",
            rtlpc_ok ? "YES" : "NO", g_env_milestones.rtlpc_calls,
            g_env_milestones.rtlpc_returned ? "YES" : "NO",
            g_env_milestones.rtlpc_pc, g_env_milestones.rtlpc_result);
    fprintf(stderr, "[ENV_MILESTONE] NT_PE reached=%s MZ=%s e_lfanew=%s"
                    "(0x%08" PRIX32 ") PE=%s(0x%08" PRIX32 ") OptionalMagic=0x%04X\n",
            pe_ok ? "YES" : "NO", g_env_milestones.nt_mz ? "YES" : "NO",
            g_env_milestones.nt_e_lfanew ? "YES" : "NO",
            g_env_milestones.nt_e_lfanew_value, g_env_milestones.nt_pe ? "YES" : "NO",
            g_env_milestones.nt_pe_value, g_env_milestones.nt_optional_magic);
    fprintf(stderr, "[ENV_MILESTONE] NT_STATE_WRITES reached=%s write1=%s"
                    "(0x%016" PRIX64 ") write2=%s(0x%016" PRIX64 ")\n",
            state_ok ? "YES" : "NO", g_env_milestones.nt_state_write_1 ? "YES" : "NO",
            g_env_milestones.nt_state_value_1,
            g_env_milestones.nt_state_write_2 ? "YES" : "NO",
            g_env_milestones.nt_state_value_2);
    fprintf(stderr, "[ENV_MILESTONE] D449 reached=%s value=0x%08X\n",
            d449_ok ? "YES" : "NO", (uint32_t)g_driver_status);
    fprintf(stderr, "environment_milestones=%s strict=YES\n",
            all ? "PASS" : "FAIL");
    return all ? 0 : 4;
}

static int print_continuation_contract(void) {
    int valid = g_continuation_base_reads == 0 ||
        (g_continuation_base_last_read != 0 &&
         lwk_guest_module_find_base(g_continuation_target_last) == g_image_base);
    fprintf(stderr, "[CONTINUATION_CONTRACT] reads=%" PRIu64
                    " writes=%" PRIu64
                    " writer_rip=0x%016" PRIXPTR
                    " write_value=0x%016" PRIX64
                    " base=0x%016" PRIX64
                    " target=0x%016" PRIX64
                    " valid=%s\n",
            g_continuation_base_reads, g_continuation_base_writes,
            g_continuation_writer_last_rip, g_continuation_base_last_write,
            g_continuation_base_last_read, g_continuation_target_last,
            valid ? "YES" : "NO");
    return valid ? 0 : 1;
}

static void lwk_runtime_usage(const char* program) {
    fprintf(stderr,
            "usage: %s <driver.sys> [--ipc-socket PATH]\n"
            "\n"
            "Runs a Windows x86_64 kernel driver in the modeled LWK runtime.\n"
            "\n"
            "Defaults: native execution (single-step is opt-in with\n"
            "LWK_SINGLE_STEP=1 or LWK_TRACE_FROM_ENTRY=1), LWK address mode\n"
            "hybrid, real cached ntoskrnl image, Windows minimal GS/KPCR\n"
            "profile, and post-DriverEntry system-thread scheduling.\n"
            "\n"
            "Options:\n"
            "  --driver PATH       driver image (same as positional argument)\n"
            "  --ipc-socket PATH   expose the loaded driver device over AF_UNIX\n"
            "  -h, --help          show this help\n"
            "  --version           print runtime version\n",
            program);
}

static int lwk_runtime_parse_args(int argc, char** argv,
                                  const char** driver_arg,
                                  const char** ipc_socket) {
    *driver_arg = NULL;
    *ipc_socket = NULL;
    for (int i = 1; i < argc; ++i) {
        const char* arg = argv[i];
        if (!arg || !*arg) continue;
        if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
            lwk_runtime_usage(argv[0]);
            return 1;
        }
        if (strcmp(arg, "--version") == 0) {
            printf("lwk-runtime 0.2.0\n");
            return 1;
        }
        if (strcmp(arg, "--driver") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "%s: --driver requires a path\n", argv[0]);
                return -1;
            }
            *driver_arg = argv[++i];
            continue;
        }
        if (strcmp(arg, "--ipc-socket") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "%s: --ipc-socket requires a path\n", argv[0]);
                return -1;
            }
            *ipc_socket = argv[++i];
            continue;
        }
        if (strcmp(arg, "--") == 0) {
            if (i + 1 < argc) *driver_arg = argv[++i];
            break;
        }
        if (arg[0] == '-') {
            fprintf(stderr, "%s: unknown option %s\n", argv[0], arg);
            lwk_runtime_usage(argv[0]);
            return -1;
        }
        if (!*driver_arg) *driver_arg = arg;
        else {
            fprintf(stderr, "%s: unexpected argument %s\n", argv[0], arg);
            lwk_runtime_usage(argv[0]);
            return -1;
        }
    }
    return 0;
}

int main(int argc, char** argv) {
    const char* driver_arg = NULL;
    const char* ipc_socket = NULL;
    int parse_rc = lwk_runtime_parse_args(argc, argv, &driver_arg, &ipc_socket);
    if (parse_rc > 0) return 0;
    if (parse_rc < 0) return 2;
    if (driver_arg) {
        if (setenv("LWK_TARGET_DRIVER_PATH", driver_arg, 1) != 0) {
            fprintf(stderr, "lwk-runtime: failed to set driver path: %s\n",
                    strerror(errno));
            return 1;
        }
    } else {
        const char* env_driver = getenv("LWK_TARGET_DRIVER_PATH");
        if (!env_driver || !*env_driver) {
            lwk_runtime_usage(argv[0]);
            return 2;
        }
    }
    if (ipc_socket && *ipc_socket) {
        if (setenv("LWK_POST_DRIVER_IPC_SOCKET", ipc_socket, 1) != 0) {
            fprintf(stderr, "lwk-runtime: failed to set IPC socket: %s\n",
                    strerror(errno));
            return 1;
        }
    }
    cache_hot_env_flags();
    step_profile_init();
    fprintf(stderr, "[TRAP_AUDIT] enabled=%d (set LWK_TRAP_AUDIT=1 to restore)\n",
            g_trap_audit_enabled);
    int exit_code = 1;
    int crashed = 0;
    NTSTATUS status = STATUS_ACCESS_VIOLATION;
    PE_IMAGE image;
    LWK_KERNEL_RUNTIME kernel_runtime;
    PE_IMAGE* kernel_image = NULL;
    DRIVER_OBJECT driver;
    memset(&image, 0, sizeof(image));
    memset(&kernel_runtime, 0, sizeof(kernel_runtime));
    memset(&driver, 0, sizeof(driver));
    if (initialize_guest_address_profile() != 0) return 1;

    struct sigaction old_segv;
    struct sigaction old_trap;
    if (install_signal_handlers(&old_segv, &old_trap) != 0) {
        fprintf(stderr, "failed to install signal handlers\n");
        return 1;
    }

    lwk_debug_flags_set_tf_audit(guest_tf_transition_audit);
    if (getenv("LWK_TF_SLOT_HWBP")) {
        const char* ea_env = getenv("LWK_TF_SLOT_HWBP_EA");
        const char* st_env = getenv("LWK_TF_SLOT_HWBP_STEP");
        g_tf_slot_watch_ea = ea_env ? (uintptr_t)strtoull(ea_env, NULL, 0) : 0;
        g_tf_slot_watch_arm_step = st_env ? strtoull(st_env, NULL, 0) : 0;
        g_tf_slot_watch_armed = -1; /* pending arm */
    }
    if (getenv("LWK_HWWRITE_EA")) {
        const char* ea_env = getenv("LWK_HWWRITE_EA");
        const char* st_env = getenv("LWK_HWWRITE_STEP");
        const char* dump_env = getenv("LWK_HWWRITE_DUMP_ALL");
        const char* val_env = getenv("LWK_HWWRITE_VALUE");
        const char* max_env = getenv("LWK_HWWRITE_MAX");
        if (max_env && *max_env)
            g_hwwrite_max_lines = strtoull(max_env, NULL, 0);
        g_hwwrite_ea = ea_env ? (uintptr_t)strtoull(ea_env, NULL, 0) : 0;
        g_hwwrite_arm_step = st_env ? strtoull(st_env, NULL, 0) : 0;
        g_hwwrite_dump_all = dump_env && dump_env[0] == '1';
        if (val_env && *val_env) {
            g_hwwrite_filter_value = strtoull(val_env, NULL, 0);
            g_hwwrite_filter_enable = 1;
        }
        fprintf(stderr, "[HWWRITE_REQUEST] ea=0x%016" PRIXPTR " arm_step=%"
                        PRIu64 " dump_all=%d filter=%d value=0x%016" PRIX64 "\n",
                g_hwwrite_ea, g_hwwrite_arm_step, g_hwwrite_dump_all,
                g_hwwrite_filter_enable, g_hwwrite_filter_value);
        if (g_hwwrite_ea && g_hwwrite_arm_step == 0) {
            /* Defer until after pe_load/guest region registration and stack
             * creation (see call_driver_entry_on_clean_stack).  An immediate
             * install here runs before the driver image exists in the address
             * space, so image/data watchpoints always failed translation. */
            g_hwwrite_armed = -1;
        } else {
            g_hwwrite_armed = -1; /* pending arm from trap_handler */
        }
    }
    if (getenv("LWK_HWWRITE_SLOT_OFFSET")) {
        const char* off_env = getenv("LWK_HWWRITE_SLOT_OFFSET");
        const char* at_env = getenv("LWK_HWWRITE_AT_RIP");
        const char* val_env = getenv("LWK_HWWRITE_VALUE");
        const char* dump_env = getenv("LWK_HWWRITE_DUMP_ALL");
        g_hwwrite_slot_offset = strtoull(off_env, NULL, 0);
        g_hwwrite_slot_off_enable = 1;
        g_hwwrite_at_rip = at_env ? (uintptr_t)strtoull(at_env, NULL, 0) : 0;
        g_hwwrite_dump_all = dump_env && dump_env[0] == '1';
        if (val_env && *val_env) {
            g_hwwrite_filter_value = strtoull(val_env, NULL, 0);
            g_hwwrite_filter_enable = 1;
        }
        const char* anchor_env = getenv("LWK_HWWRITE_ANCHOR_RIP");
        g_hwwrite_anchor_rip =
            anchor_env ? (uintptr_t)strtoull(anchor_env, NULL, 0) : 0;
        if (g_hwwrite_anchor_rip) {
            /* Native execute anchor: arm the exec HWBP; the write watch is
             * installed by anchor_hwbp_handler (no TF needed). */
            g_hwwrite_armed = 0;
            if (install_anchor_exec_watchpoint(g_hwwrite_anchor_rip) != 0)
                g_hwwrite_anchor_rip = 0;
        } else {
            g_hwwrite_armed = -1; /* pending relative arm from trap_handler */
        }
        fprintf(stderr, "[HWWRITE_REL_REQUEST] at_rip=0x%016" PRIXPTR
                        " offset=0x%" PRIX64 " anchor=0x%016" PRIXPTR
                        " filter=%d value=0x%016" PRIX64 "\n",
                g_hwwrite_at_rip, g_hwwrite_slot_offset, g_hwwrite_anchor_rip,
                g_hwwrite_filter_enable, g_hwwrite_filter_value);
    }
    if (getenv("LWK_HWWRITE_CONSUMER_RIP")) {
        const char* rip_env = getenv("LWK_HWWRITE_CONSUMER_RIP");
        g_hwwrite_consumer_rip =
            rip_env ? (uintptr_t)strtoull(rip_env, NULL, 0) : 0;
        if (g_hwwrite_consumer_rip &&
            install_consumer_exec_watchpoint(g_hwwrite_consumer_rip) != 0)
            g_hwwrite_consumer_rip = 0;
    }
    log_set_level(LOG_LEVEL_INFO);
    fprintf(stderr, "=== Clean D449 last-writer harness ===\n");
    fprintf(stderr, "target=%s\n", harness_target_driver_path());
    fprintf(stderr, "manual semantic patches=0\n");
    fprintf(stderr, "absolute-reference scanners=0\n");
    fprintf(stderr, "KUSER byte rewriting=0\n");
    fprintf(stderr, "runs=1 clean_driver_stack=1\n");
    const char* trace_from_entry_env = getenv("LWK_TRACE_FROM_ENTRY");
    const char* trace_max_steps_env = getenv("LWK_TRACE_MAX_STEPS");
    const char* trace_count_only_env = getenv("LWK_TRACE_COUNT_ONLY");
    const char* trace_count_progress_env = getenv("LWK_TRACE_COUNT_PROGRESS_EVERY");
    const char* trace_entry_offset_env = getenv("LWK_TRACE_ENTRY_OFFSET");
    const char* trace_raw_env = getenv("LWK_TRACE_RAW");
    const char* rdtsc_pin_env = getenv("LWK_RDTSC_PIN");
    const char* no_single_step_env = getenv("LWK_NO_SINGLE_STEP");
    const char* single_step_env = getenv("LWK_SINGLE_STEP");
    const char* force_predicates_env = getenv("LWK_FORCE_ZERO_PREDICATES");
    const char* force_one_predicates_env = getenv("LWK_FORCE_ONE_PREDICATES");
    const char* mut_sgm_r8_env = getenv("LWK_MUT_SGM_R8");
    const char* mut_sgm_rax_env = getenv("LWK_MUT_SGM_RAX");
    const char* mut_sgm_occurrence_env = getenv("LWK_MUT_SGM_OCCURRENCE");
    const char* mut_sgm1_r8_env = getenv("LWK_MUT_SGM1_R8");
    const char* mut_sgm1_rax_env = getenv("LWK_MUT_SGM1_RAX");
    const char* mut_sgm2_r8_env = getenv("LWK_MUT_SGM2_R8");
    const char* mut_sgm2_rax_env = getenv("LWK_MUT_SGM2_RAX");
    const char* bcd_source_env = getenv("LWK_MUT_BCD_SOURCE");
    const char* cookie_jcc_env = getenv("LWK_MUT_COOKIE_JCC");
    const char* jump_log_path = getenv("LWK_JUMP_LOG");
    const char* single_step_after_env = getenv("LWK_SINGLE_STEP_AFTER_RIP");
    {
        const char* late_rip = getenv("LWK_LATE_SWBP_RIP");
        const char* late_rcx = getenv("LWK_LATE_SWBP_FREE_RCX");
        if (late_rip && *late_rip)
            g_late_bp_after_free_rip = (uintptr_t)strtoull(late_rip, NULL, 0);
        if (late_rcx && *late_rcx)
            g_late_bp_after_free_rcx = strtoull(late_rcx, NULL, 0);
    }
    int trace_from_entry = trace_from_entry_env && trace_from_entry_env[0] != '\0';
    g_trace_raw = trace_raw_env && trace_raw_env[0] != '\0';
    g_rdtsc_pin_enabled = rdtsc_pin_env && rdtsc_pin_env[0] != '\0';
    if (g_rdtsc_pin_enabled) {
        g_rdtsc_pin_value = strtoull(rdtsc_pin_env, NULL, 0);
        fprintf(stderr, "[RDTSC_PIN_CONFIG] source=LWK_RDTSC_PIN"
                        " value=0x%016" PRIX64 "\n",
                g_rdtsc_pin_value);
    }
    /* The stub table also covers instruction-level "stubs" the driver calls
     * and receives a value from, e.g. `rdtsc:0x...`.  It wins over the
     * dedicated variable. */
    {
        uint64_t table_rdtsc = 0;
        if (lwk_stub_override_u64("rdtsc", &table_rdtsc) ||
            lwk_stub_override_u64("RDTSC", &table_rdtsc)) {
            g_rdtsc_pin_enabled = 1;
            g_rdtsc_pin_value = table_rdtsc;
            fprintf(stderr, "[RDTSC_PIN_CONFIG] source=LWK_STUB_OVERRIDE"
                            " value=0x%016" PRIX64 "\n",
                    g_rdtsc_pin_value);
        }
    }
    /* Native execution is the default.  Diagnostic single-step is opt-in via
     * LWK_SINGLE_STEP=1, LWK_TRACE_FROM_ENTRY=1, LWK_RKTRACE or
     * LWK_TRACE_MAX_STEPS.  LWK_NO_SINGLE_STEP=1 is retained as an explicit
     * opt-out/override for old scripts; LWK_SINGLE_STEP=0 also forces native. */
    int trace_requested =
        (single_step_env && *single_step_env && strcmp(single_step_env, "0") != 0) ||
        (trace_from_entry_env && *trace_from_entry_env) ||
        (getenv("LWK_RKTRACE") && *getenv("LWK_RKTRACE")) ||
        (getenv("LWK_TRACE_MAX_STEPS") && *getenv("LWK_TRACE_MAX_STEPS"));
    int no_single_step = !trace_requested;
    if (no_single_step_env && *no_single_step_env &&
        strcmp(no_single_step_env, "0") != 0)
        no_single_step = 1;
    if (single_step_env && strcmp(single_step_env, "0") == 0)
        no_single_step = 1;
    /* allow-pairs default to native execution and enable TF only inside the
     * configured regions, so they force no-step globally. */
    const char* allow_pairs_env = getenv("LWK_TRACE_ALLOW_PAIRS");
    int allow_pairs_configured = allow_pairs_env && *allow_pairs_env;
    if (allow_pairs_configured) no_single_step = 1;
    g_single_step_disabled = no_single_step;
    if (no_single_step) clear_trace_flag();
    g_force_zero_predicates = force_predicates_env && force_predicates_env[0] != '\0';
    g_force_one_predicates = force_one_predicates_env && force_one_predicates_env[0] != '\0';
    if (mut_sgm_r8_env && *mut_sgm_r8_env) {
        g_mut_sgm_r8 = strtoull(mut_sgm_r8_env, NULL, 0);
        g_mut_sgm_r8_enabled = 1;
    }
    if (mut_sgm_rax_env && *mut_sgm_rax_env) {
        g_mut_sgm_rax = strtoull(mut_sgm_rax_env, NULL, 0);
        g_mut_sgm_rax_enabled = 1;
    }
    if (mut_sgm_occurrence_env && *mut_sgm_occurrence_env) {
        unsigned long occurrence = strtoul(mut_sgm_occurrence_env, NULL, 0);
        if (occurrence != 0) g_mut_sgm_target_occurrence = (unsigned)occurrence;
    }
    if (mut_sgm1_r8_env && *mut_sgm1_r8_env) {
        g_mut_sgm1_r8 = strtoull(mut_sgm1_r8_env, NULL, 0);
        g_mut_sgm1_r8_enabled = 1;
    }
    if (mut_sgm1_rax_env && *mut_sgm1_rax_env) {
        g_mut_sgm1_rax = strtoull(mut_sgm1_rax_env, NULL, 0);
        g_mut_sgm1_rax_enabled = 1;
    }
    if (mut_sgm2_r8_env && *mut_sgm2_r8_env) {
        g_mut_sgm2_r8 = strtoull(mut_sgm2_r8_env, NULL, 0);
        g_mut_sgm2_r8_enabled = 1;
    }
    if (mut_sgm2_rax_env && *mut_sgm2_rax_env) {
        g_mut_sgm2_rax = strtoull(mut_sgm2_rax_env, NULL, 0);
        g_mut_sgm2_rax_enabled = 1;
    }
    if (bcd_source_env && *bcd_source_env) {
        char* end = NULL;
        g_bcd_source_mutation_value = strtoull(bcd_source_env, &end, 0);
        if (end != bcd_source_env && *end == '\0') {
            g_bcd_source_mutation_enabled = 1;
            fprintf(stderr, "[MUTATION_SETUP] BCD05 second-source value=0x%016" PRIX64 "\n",
                    g_bcd_source_mutation_value);
        }
    }
    if (cookie_jcc_env && *cookie_jcc_env) {
        char* end = NULL;
        uint64_t offset = strtoull(cookie_jcc_env, &end, 0);
        if (end != cookie_jcc_env && *end == '\0' &&
            (offset == UINT64_C(0x5A525) || offset == UINT64_C(0x5A534))) {
            g_mut_cookie_jcc_offset = offset;
            fprintf(stderr, "[MUTATION_SETUP] security-cookie JCC offset=0x%" PRIX64 "\n",
                    g_mut_cookie_jcc_offset);
        } else {
            fprintf(stderr, "warning: ignoring invalid LWK_MUT_COOKIE_JCC=%s\n",
                    cookie_jcc_env);
        }
    }
    uint64_t trace_entry_offset = 0;
    if (trace_max_steps_env && trace_max_steps_env[0] != '\0')
        g_trace_max_steps = strtoull(trace_max_steps_env, NULL, 0);
    {
        const char* stop_rip_env = getenv("LWK_TRACE_STOP_RIP");
        if (stop_rip_env && *stop_rip_env)
            g_trace_stop_rip = (uintptr_t)strtoull(stop_rip_env, NULL, 0);
    }
    g_trace_count_only = trace_count_only_env &&
                         strcmp(trace_count_only_env, "1") == 0;
    if (trace_count_progress_env && trace_count_progress_env[0] != '\0')
        g_trace_count_progress_every = strtoull(trace_count_progress_env,
                                                NULL, 0);
    else if (g_trace_count_only)
        g_trace_count_progress_every = UINT64_C(1000000);
    g_trace_count_progress_next = g_trace_count_progress_every;
    if (trace_entry_offset_env && trace_entry_offset_env[0] != '\0')
        trace_entry_offset = strtoull(trace_entry_offset_env, NULL, 0);
    if (jump_log_path && jump_log_path[0]) {
        g_jump_log = fopen(jump_log_path, "w");
        if (!g_jump_log) fprintf(stderr, "failed to open jump log %s: %s\n",
                                 jump_log_path, strerror(errno));
        else setvbuf(g_jump_log, NULL, _IOFBF, 1 << 20);
    }
    fprintf(stderr, "trace_from_entry=%d trace_entry_offset=%" PRIu64
                    " trace_max_steps=%" PRIu64 " trace_raw=%d count_only=%d"
                    " count_progress_every=%" PRIu64
                    " debug_flags_virtualized=1 no_single_step=%d"
                    " force_zero_predicates=%d force_one_predicates=%d\n",
            trace_from_entry, trace_entry_offset, g_trace_max_steps, g_trace_raw,
            g_trace_count_only, g_trace_count_progress_every,
            no_single_step, g_force_zero_predicates, g_force_one_predicates);
    fprintf(stderr, "sgm_mutation_r8=%d sgm_mutation_rax=%d occurrence=%u "
                    "sgm1_r8=%d sgm1_rax=%d sgm2_r8=%d sgm2_rax=%d\n",
            g_mut_sgm_r8_enabled, g_mut_sgm_rax_enabled,
            g_mut_sgm_target_occurrence, g_mut_sgm1_r8_enabled,
            g_mut_sgm1_rax_enabled, g_mut_sgm2_r8_enabled,
            g_mut_sgm2_rax_enabled);
    g_invert_zf_at_gate = getenv("LWK_INVERT_ZF_AT_CMOV") != NULL;
    fprintf(stderr, "invert_zf_at_cmov=%d\n", g_invert_zf_at_gate);
    g_mut_route_r15_bit54 = getenv("LWK_MUT_ROUTE_R15_BIT54") != NULL;
    fprintf(stderr, "mut_route_r15_bit54=%d\n", g_mut_route_r15_bit54);
    parse_reg_at_mutation();
    const char* stub_stack_env = getenv("LWK_STUB_STACK_TRACE");
    g_stub_stack_trace =
        stub_stack_env && *stub_stack_env && strcmp(stub_stack_env, "0") != 0;
    if (g_stub_stack_trace)
        fprintf(stderr, "[STUB_STACK_TRACE] window=%d max_words=%d\n",
                STUB_STACK_WINDOW, STUB_STACK_MAX_WORDS);
    const char* stack_watch_env = getenv("LWK_STACK_WATCH_EA");
    if (stack_watch_env && *stack_watch_env) {
        g_stack_watch_ea = (uintptr_t)strtoull(stack_watch_env, NULL, 0);
        const char* watch_from = getenv("LWK_STACK_WATCH_FROM");
        if (watch_from && *watch_from)
            g_stack_watch_from = strtoull(watch_from, NULL, 0);
        if (g_stack_watch_ea)
            fprintf(stderr, "[STACK_WATCH_EA] ea=0x%016" PRIXPTR
                            " from=%" PRIu64 "\n",
                    g_stack_watch_ea, g_stack_watch_from);
    }

    {
        g_pushfq_leak_log = getenv("LWK_PUSHFQ_LEAK_LOG") != NULL;
        const char* sd_from = getenv("LWK_STEPDUMP_FROM");
        const char* sd_to = getenv("LWK_STEPDUMP_TO");
        if (sd_from && *sd_from && sd_to && *sd_to) {
            g_stepdump_from = strtoull(sd_from, NULL, 0);
            g_stepdump_to = strtoull(sd_to, NULL, 0);
            fprintf(stderr, "[STEPDUMP_CONFIG] from=%" PRIu64 " to=%" PRIu64 "\n",
                    g_stepdump_from, g_stepdump_to);
        }
    }
    {
        const char* dump_rva = getenv("LWK_REGDUMP_RVA");
        if (dump_rva && *dump_rva) {
            const char* from = getenv("LWK_REGDUMP_FROM");
            const char* limit = getenv("LWK_REGDUMP_LIMIT");
            g_regdump_rva = (uintptr_t)strtoull(dump_rva, NULL, 0);
            g_regdump_from = from && *from ? strtoull(from, NULL, 0) : 0;
            g_regdump_limit = limit && *limit ? strtoull(limit, NULL, 0) : 4;
            fprintf(stderr, "[REGDUMP_CONFIG] rva=0x%016" PRIXPTR " from=%" PRIu64
                            " limit=%" PRIu64 "\n",
                    g_regdump_rva, g_regdump_from, g_regdump_limit);
        }
    }

    const char* nt_path = getenv("LWK_NTOSKRNL_PATH");
    const char* nt_mode = getenv("LWK_NT_MODE");
    if (nt_mode && *nt_mode && strcmp(nt_mode, "image") != 0 &&
        strcmp(nt_mode, "synthetic") != 0) {
        fprintf(stderr, "[NT_KERNEL_PE] unsupported LWK_NT_MODE=%s\n", nt_mode);
        goto cleanup;
    }
    /* Product default is the real cached/downloaded kernel image.  The
     * synthetic model is an explicit comparison opt-in via
     * LWK_NT_MODE=synthetic. */
    int nt_image_mode = (nt_mode && *nt_mode)
        ? strcmp(nt_mode, "image") == 0 : 1;
    char fetched_nt_path[PATH_MAX];
    if (nt_image_mode && (!nt_path || !*nt_path)) {
        if (lwk_nt_image_fetch(fetched_nt_path, sizeof(fetched_nt_path)) != 0) {
            fprintf(stderr, "[NT_KERNEL_PE] automatic ntoskrnl acquisition failed\n");
            goto cleanup;
        }
        nt_path = fetched_nt_path;
        fprintf(stderr, "[NT_KERNEL_PE] source=cache path=%s\n", nt_path);
    }
    if (nt_image_mode && (!nt_path || !*nt_path)) {
        fprintf(stderr, "[NT_KERNEL_PE] LWK_NT_MODE=image requires "
                        "LWK_NTOSKRNL_PATH\n");
        goto cleanup;
    }
    if (nt_image_mode) {
        char import_base_text[32];
        char import_data_text[32];
        const char* import_base_env = getenv("LWK_IMPORT_GUEST_BASE");
        uint64_t import_base = import_base_env && *import_base_env
            ? strtoull(import_base_env, NULL, 0)
            : g_nt_kernel_guest_base + LWK_IMAGE_IMPORT_NAMESPACE_OFFSET;
        const char* import_data_env = getenv("LWK_IMPORT_DATA_GUEST_BASE");
        uint64_t import_data_base = import_data_env && *import_data_env
            ? strtoull(import_data_env, NULL, 0)
            : import_base + LWK_IMAGE_IMPORT_DATA_OFFSET;
        snprintf(import_base_text, sizeof(import_base_text), "0x%016" PRIX64,
                 import_base);
        snprintf(import_data_text, sizeof(import_data_text), "0x%016" PRIX64,
                 import_data_base);
        if (setenv("LWK_IMPORT_GUEST_BASE", import_base_text, 1) != 0 ||
            setenv("LWK_IMPORT_DATA_GUEST_BASE", import_data_text, 1) != 0) {
            fprintf(stderr, "[NT_KERNEL_PE] failed to select image import namespace: %s\n",
                    strerror(errno));
            goto cleanup;
        }
        fprintf(stderr, "[NT_KERNEL_PE] import_namespace=0x%016" PRIX64
                        " data_namespace=0x%016" PRIX64 "\n",
                import_base, import_data_base);
    }

    image = pe_load(harness_target_driver_path());
    if (!image.base_address) {
        fprintf(stderr, "pe_load failed\n");
        goto cleanup;
    }
    if (load_target_profile(&image) != 0) goto cleanup;

    if (!image.fixed_base && pe_apply_relocations(&image) != 0) {
        fprintf(stderr, "pe_apply_relocations failed\n");
        goto cleanup;
    }

    PE_IMPORT_AUDIT_REPORT audit;
    memset(&audit, 0, sizeof(audit));
    if (pe_resolve_imports_ex(&image, &audit, 0) != 0) {
        fprintf(stderr, "pe_resolve_imports_ex failed\n");
        import_audit_print(&audit);
        goto cleanup;
    }
    g_identity_report = audit;
    if (!find_import_iat_rva("ntoskrnl.exe", "RtlPcToFileHeader",
                             &g_rtl_pc_iat_rva))
        fprintf(stderr, "[NT_KERNEL_PE_BINDING] RtlPcToFileHeader IAT RVA unavailable\n");

    g_host_image_base = (uintptr_t)image.base_address;
    g_image_base = (uintptr_t)image.executable_base;
    g_image_end = g_image_base + image.image_size;
    if (no_single_step && single_step_after_env && *single_step_after_env) {
        g_single_step_after_bp.address =
            (uintptr_t)strtoull(single_step_after_env, NULL, 0);
        if (g_single_step_after_bp.address >= g_image_base &&
            g_single_step_after_bp.address < g_image_end) {
            install_breakpoint(&g_single_step_after_bp,
                               g_single_step_after_bp.address);
            fprintf(stderr,
                    "[SINGLE_STEP_AFTER_SETUP] before_rip=0x%016" PRIXPTR
                    " mode=one_shot\n", g_single_step_after_bp.address);
            {
                const char* loop_trace_env = getenv("LWK_LOOP_TRACE");
                if (loop_trace_env && *loop_trace_env) {
                    const char* path = strchr(loop_trace_env, ':');
                    g_loop_trace_path = path ? path + 1
                                             : "/tmp/opencode/lwk-loop.rvas";
                    if (path) {
                        const uint64_t limit = strtoull(loop_trace_env, NULL, 0);
                        if (limit) g_loop_trace_limit = limit;
                    }
                    g_loop_trace_enabled = 1;
                    fprintf(stderr,
                            "[LOOP_TRACE_ENABLED] path=%s limit=%" PRIu64 "\n",
                            g_loop_trace_path, g_loop_trace_limit);
                }
            }
        } else {
            fprintf(stderr,
                    "[SINGLE_STEP_AFTER_SETUP] ignored_rip=0x%016" PRIXPTR
                    " reason=outside_image\n", g_single_step_after_bp.address);
            g_single_step_after_bp.address = 0;
        }
    }
    lwk_guest_module_registry_reset();
    if (nt_image_mode) {
        LWK_KERNEL_PROFILE kernel_profile;
        LWK_PHYSICAL_RUN physical_run = {0x100000, 0x100000, 0, 0};
        LWK_KERNEL_SYMBOL_TABLE kernel_symbols;
        memset(&kernel_symbols, 0, sizeof(kernel_symbols));
        lwk_kernel_profile_reset();
        lwk_kernel_profile_set_load_context(LWK_LOAD_MODE_BOOT,
                                            LWK_ORACLE_BOOT, "image-bootstrap");
        if (lwk_kernel_profile_set_physical_memory(&physical_run, 1) != 0) {
            fprintf(stderr, "[KERNEL_BOOT_PHYSICAL_MEMORY] physical profile failed\n");
            goto cleanup;
        }
        lwk_page_table_reset();
        if (lwk_page_table_configure_physical_memory(&physical_run, 1) != 0 ||
            lwk_page_table_set_self_map_index(
                LWK_PAGE_TABLE_SELF_MAP_DEFAULT_INDEX) != 0 ||
            lwk_page_table_set_cr3(UINT64_C(0x100000000)) != 0) {
            fprintf(stderr, "[PAGE_TABLE] configuration failed: %s\n",
                    lwk_page_table_last_error());
            goto cleanup;
        }
        {
            uint64_t self_map_pa = 0;
            uint64_t self_map_va = UINT64_C(0xFFFFF6FB7DBED000);
            int self_map_ok = lwk_page_table_translate_current(
                self_map_va, &self_map_pa) == 0 &&
                self_map_pa == UINT64_C(0x100000000);
            fprintf(stderr,
                    "[PAGE_TABLE] cr3=0x%016" PRIX64
                    " self_map_index=0x%X pte_base=0x%016" PRIX64
                    " phys_runs=%u phys_pages=%llu"
                    " self_map_pa=0x%016" PRIX64 " contract=%s\n",
                    lwk_page_table_current_cr3(),
                    lwk_page_table_self_map_index(),
                    lwk_page_table_pte_base(),
                    1u,
                    (unsigned long long)physical_run.page_count,
                    self_map_pa, self_map_ok ? "YES" : "NO");
            if (!self_map_ok) goto cleanup;
        }
        const char* mm_rva_env = getenv("LWK_NT_MM_PHYSICAL_MEMORY_BLOCK_RVA");
        uint64_t mm_rva = mm_rva_env && *mm_rva_env
            ? strtoull(mm_rva_env, NULL, 0)
            : LWK_DEFAULT_NT_MM_PHYSICAL_MEMORY_BLOCK_RVA;
        kernel_symbols.mm_physical_memory_block_rva = mm_rva;
        kernel_symbols.mm_physical_memory_block_valid = 1;
        lwk_kernel_profile_set_mm_physical_memory_block_rva(mm_rva);
        lwk_kernel_profile_get(&kernel_profile);
        NTSTATUS kernel_status = lwk_kernel_runtime_bootstrap(
            &kernel_runtime, nt_path, g_nt_kernel_guest_base,
            &kernel_profile, &kernel_symbols);
        if (!NT_SUCCESS(kernel_status)) {
            fprintf(stderr, "[NT_KERNEL_PE] kernel bootstrap failed: 0x%08X\n",
                    (uint32_t)kernel_status);
            goto cleanup;
        }
        kernel_image = &kernel_runtime.image;
        g_nt_kernel_guest_size = kernel_image->image_size;
        if (kernel_image->host_backing) {
            uint32_t pe_offset = 0;
            memcpy(&pe_offset, (uint8_t*)kernel_image->host_backing + 0x3C,
                   sizeof(pe_offset));
            g_nt_e_lfanew_offset = pe_offset;
        }
        fprintf(stderr, "[KERNEL_BOOT_PHYSICAL_MEMORY] kernel_base=0x%016" PRIX64
                        " symbol_rva=0x%llX symbol_va=0x%016" PRIX64
                        " descriptor_va=0x%016" PRIX64 " runs=%u pages=%" PRIu64
                        " validated=YES\n",
                kernel_runtime.image.guest_base,
                (unsigned long long)kernel_symbols.mm_physical_memory_block_rva,
                kernel_runtime.boot_state.mm_physical_memory_block_symbol_guest,
                kernel_runtime.boot_state.physical_memory_descriptor_guest,
                kernel_runtime.boot_state.physical_memory.run_count,
                kernel_runtime.boot_state.physical_memory.total_pages);
        g_mm_physical_memory_block_slot =
            kernel_runtime.boot_state.mm_physical_memory_block_symbol_guest;
        if (!kernel_image->base_address) {
            fprintf(stderr, "[NT_KERNEL_PE] failed path=%s\n", nt_path);
        } else {
            uint16_t backing_mz = 0;
            uint32_t backing_e_lfanew = 0;
            memcpy(&backing_mz, kernel_image->host_backing, sizeof(backing_mz));
            memcpy(&backing_e_lfanew,
                   (uint8_t*)kernel_image->host_backing + 0x3C,
                   sizeof(backing_e_lfanew));
            fprintf(stderr, "[NT_KERNEL_PE] source=%s guest=0x%016" PRIX64
                            " host=%p SizeOfImage=0x%zX mode=image"
                            " backing_mz=0x%04X backing_e_lfanew=0x%X\n",
                    nt_path, kernel_image->guest_base,
                    kernel_image->host_backing, kernel_image->image_size,
                    backing_mz, backing_e_lfanew);
        }
    } else {
        fprintf(stderr, "[NT_KERNEL_PE] mode=synthetic\n");
    }
    int mock_kernel = nt_image_mode ? 0 : register_mock_nt_kernel();
    if (!mock_kernel && (!kernel_image || !kernel_image->base_address))
        (void)lwk_guest_module_register("ntoskrnl.exe",
                                        g_nt_kernel_guest_base,
                                        g_nt_kernel_guest_size);
    else if (kernel_image && kernel_image->base_address) {
        /* The packer opens and reads its own image after the loader stage.
         * Serve those reads from the loaded image instead of an empty
         * in-memory file.  The backing is clamped to the first registered
         * region so a read can never walk past the mapped bytes. */
        /* The image backing is a capability, not (yet) a proven default: the
         * A/B in docs/lwk_copy_and_loader_contracts.md shows the read content
         * selects the 0x186E691 branch, and the KE currently matches the
         * "no data" variant.  Enable with LWK_FILE_IMAGE_BACKING=1. */
        const char* file_image_backing = getenv("LWK_FILE_IMAGE_BACKING");
        if (!file_image_backing || !*file_image_backing ||
            strcmp(file_image_backing, "0") != 0) {
            /* Prefer the loader's file-backed allocation: the guest image is
             * split into several registered regions, while host_backing spans
             * the whole file. */
            void* host_image = image.host_backing;
            size_t backing_size = image.image_size;
            if (!host_image) {
                const LwkGuestRegion* image_region =
                    lwk_address_space_lookup_guest(image.guest_base);
                host_image = lwk_address_space_translate_read(
                    image.guest_base, 1);
                if (image_region && image_region->size < backing_size)
                    backing_size = image_region->size;
            }
            if (host_image && backing_size &&
                lwk_file_stub_register_image(
                    "\\SystemRoot\\System32\\drivers\\vgk.sys",
                    host_image, backing_size) == 0) {
                fprintf(stderr, "[FILE_IMAGE_BACKING] module=vgk.sys"
                                " guest=0x%016" PRIX64 " size=0x%zX\n",
                        image.guest_base, backing_size);
            }
            void* host_kernel = kernel_image->host_backing;
            size_t kernel_size = kernel_image->image_size;
            if (!host_kernel) {
                const LwkGuestRegion* kernel_region =
                    lwk_address_space_lookup_guest(kernel_image->guest_base);
                host_kernel = lwk_address_space_translate_read(
                    kernel_image->guest_base, 1);
                if (kernel_region && kernel_region->size < kernel_size)
                    kernel_size = kernel_region->size;
            }
            if (host_kernel && kernel_size &&
                lwk_file_stub_register_image(
                    "\\SystemRoot\\system32\\ntoskrnl.exe",
                    host_kernel, kernel_size) == 0) {
                fprintf(stderr, "[FILE_IMAGE_BACKING] module=ntoskrnl.exe"
                                " guest=0x%016" PRIX64 " size=0x%zX\n",
                        kernel_image->guest_base, kernel_size);
            }
        }
        const IMPORT_REGISTRY_ENTRY* rtl_pc = import_registry_lookup(
            "ntoskrnl.exe", "RtlPcToFileHeader");
        if (rtl_pc)
            (void)lwk_guest_module_bind_export("ntoskrnl.exe",
                                               "RtlPcToFileHeader",
                                               rtl_pc->Address);
        /* Dynamically resolved by the driver from the ntoskrnl export table
         * (not a static IAT import), so bind the export VA to the host stub. */
        {
            const IMPORT_REGISTRY_ENTRY* ke_event = import_registry_lookup(
                "ntoskrnl.exe", "KeInitializeEvent");
            if (ke_event)
                (void)lwk_guest_module_bind_export("ntoskrnl.exe",
                                                   "KeInitializeEvent",
                                                   ke_event->Address);
        }
        PE_IMPORT_AUDIT_REPORT image_audit;
        memset(&image_audit, 0, sizeof(image_audit));
        if (pe_resolve_imports_ex(&image, &image_audit, 0) != 0)
            fprintf(stderr, "[NT_KERNEL_PE] real export rebinding incomplete\n");
        {
            uint64_t rtl_guest = 0;
            PE_EXPORT_KIND rtl_kind = PE_EXPORT_NAMED;
            (void)pe_find_export(kernel_image, "RtlPcToFileHeader",
                                 &rtl_guest, &rtl_kind);
            uint64_t rtl_iat = 0;
            if (g_rtl_pc_iat_rva)
                memcpy(&rtl_iat, (uint8_t*)image.base_address + g_rtl_pc_iat_rva,
                       sizeof(rtl_iat));
            else
                fprintf(stderr, "[NT_KERNEL_PE_BINDING] IAT identity missing\n");
            fprintf(stderr, "[NT_KERNEL_PE_BINDING] iat=0x%016" PRIX64
                            " guest_export=0x%016" PRIX64
                            " host_binding=%p kind=%d\n",
                    rtl_iat, rtl_guest,
                    lwk_guest_module_resolve_binding(rtl_guest), rtl_kind);
        }
    }
    /* Windows boot loads system modules before a third-party driver.  The
     * target resolves ci.dll and cng.sys, validates their PE export
     * directories and binds their exports; it also opens an ntdll.dll file
     * image (Wine's open-source ntdll is enough).  Mutation tests with every
     * other boot support module omitted still reach DriverEntry status 0 and
     * IPC listen.  The engine ships generated, non-forwarder PE export shims
     * under share/lwk/system32 so no reference fs_x86_64 tree is needed. */
    if (kernel_image && kernel_image->base_address) {
        static PE_IMAGE ci_image, cng_image;
        char ci_engine[PATH_MAX], cng_engine[PATH_MAX];
        (void)lwk_engine_support_path("ci.dll", ci_engine, sizeof(ci_engine));
        (void)lwk_engine_support_path("drivers/cng.sys", cng_engine,
                                      sizeof(cng_engine));
        const char* ci_candidates[] = {
            getenv("LWK_CI_DLL_PATH"),
            "data/modules/ci.dll",
            ci_engine[0] ? ci_engine : NULL,
            "../kernemul/fs_x86_64/Windows/System32/ci.dll",
            "/root/workplace/kernemul/fs_x86_64/Windows/System32/ci.dll",
            "/tmp/opencode/kernemul/fs_x86_64/Windows/System32/ci.dll",
            NULL
        };
        const char* cng_candidates[] = {
            getenv("LWK_CNG_SYS_PATH"),
            "data/modules/cng.sys",
            cng_engine[0] ? cng_engine : NULL,
            "../kernemul/fs_x86_64/Windows/System32/drivers/cng.sys",
            "/root/workplace/kernemul/fs_x86_64/Windows/System32/drivers/cng.sys",
            "/tmp/opencode/kernemul/fs_x86_64/Windows/System32/drivers/cng.sys",
            NULL
        };
        const char* ci_path = NULL;
        const char* cng_path = NULL;
        const int ci_candidate_count =
            (int)(sizeof(ci_candidates) / sizeof(ci_candidates[0])) - 1;
        const int cng_candidate_count =
            (int)(sizeof(cng_candidates) / sizeof(cng_candidates[0])) - 1;
        for (int i = 0; i < ci_candidate_count; ++i)
            if (ci_candidates[i] && *ci_candidates[i] &&
                access(ci_candidates[i], R_OK) == 0) {
                ci_path = ci_candidates[i];
                break;
            }
        for (int i = 0; i < cng_candidate_count; ++i)
            if (cng_candidates[i] && *cng_candidates[i] &&
                access(cng_candidates[i], R_OK) == 0) {
                cng_path = cng_candidates[i];
                break;
            }
        if (ci_path) {
            ci_image = pe_load_at_guest_base(ci_path,
                                             UINT64_C(0xFFFFF80020000000));
            if (ci_image.base_address) {
                if (!ci_image.fixed_base &&
                    pe_apply_relocations(&ci_image) != 0)
                    fprintf(stderr, "[SUPPORT_MODULE_RELOC] name=ci.dll status=failed\n");
                (void)lwk_file_stub_register_image(
                    "\\SystemRoot\\System32\\ci.dll",
                    ci_image.host_backing, ci_image.image_size);
                fprintf(stderr, "[SUPPORT_MODULE_IMAGE] name=ci.dll path=%s"
                                " guest=0x%016" PRIX64 " size=0x%zX\n",
                        ci_path, ci_image.guest_base, ci_image.image_size);
            }
        }
        if (!ci_path) {
            fprintf(stderr, "[SUPPORT_MODULE_IMAGE] name=ci.dll path=missing\n");
        }
        if (cng_path) {
            cng_image = pe_load_at_guest_base(cng_path,
                                              UINT64_C(0xFFFFF80021000000));
            if (cng_image.base_address) {
                if (!cng_image.fixed_base &&
                    pe_apply_relocations(&cng_image) != 0)
                    fprintf(stderr, "[SUPPORT_MODULE_RELOC] name=cng.sys status=failed\n");
                (void)lwk_file_stub_register_image(
                    "\\SystemRoot\\System32\\drivers\\cng.sys",
                    cng_image.host_backing, cng_image.image_size);
                fprintf(stderr, "[SUPPORT_MODULE_IMAGE] name=cng.sys path=%s"
                                " guest=0x%016" PRIX64 " size=0x%zX\n",
                        cng_path, cng_image.guest_base, cng_image.image_size);
            }
        }
        if (!cng_path) {
            fprintf(stderr, "[SUPPORT_MODULE_IMAGE] name=cng.sys path=missing\n");
        }
        lwk_register_host_system_image("\\SystemRoot\\System32\\ci.dll",
                                       ci_candidates, ci_candidate_count);
        lwk_register_host_system_image("\\SystemRoot\\System32\\drivers\\cng.sys",
                                       cng_candidates, cng_candidate_count);
        if (cng_image.base_address) {
            (void)lwk_guest_module_register_image("cng.sys", &cng_image);
        }
        if (ci_image.base_address) {
            (void)lwk_guest_module_register_image("ci.dll", &ci_image);
        }
        {
            const char* const nt_system_candidates[] = {
                nt_path,
                getenv("LWK_NTOSKRNL_PATH"),
                NULL
            };
            lwk_register_host_system_image(
                "\\SystemRoot\\System32\\ntoskrnl.exe",
                nt_system_candidates,
                sizeof(nt_system_candidates) / sizeof(nt_system_candidates[0]) - 1);
        }
        /* The driver opens \SystemRoot\System32\ntdll.dll while scanning the
         * loaded-module paths.  Wine's open-source ntdll is enough; no other
         * boot support module file is required (mutation: ntdll.dll alone
         * alongside the ci/cng shims reaches DriverEntry status 0). */
        {
            char ntdll_engine[PATH_MAX];
            (void)lwk_engine_support_path("ntdll.dll", ntdll_engine,
                                          sizeof(ntdll_engine));
            const char* const ntdll_candidates[] = {
                getenv("LWK_NTDLL_PATH"),
                ntdll_engine[0] ? ntdll_engine : NULL,
                "../kernemul/run-lwkernel/fs_x86_64/Windows/System32/ntdll.dll",
                "/root/workplace/kernemul/run-lwkernel/fs_x86_64/Windows/System32/ntdll.dll",
                "../kernemul/fs_x86_64/Windows/System32/ntdll.dll",
                "/root/workplace/kernemul/fs_x86_64/Windows/System32/ntdll.dll",
                NULL
            };
            lwk_register_host_system_image(
                "\\SystemRoot\\System32\\ntdll.dll",
                ntdll_candidates,
                sizeof(ntdll_candidates) / sizeof(ntdll_candidates[0]) - 1);
        }
        /* Bind the registry stubs onto the guest export VAs that the target
         * resolves dynamically from these module export directories. */
        import_registry_bind_guest_exports("ntoskrnl.exe");
        import_registry_bind_guest_exports("cng.sys");
        import_registry_bind_guest_exports("ci.dll");
    }
    {
        /* Expose the host disks enumerated from Linux /sys/block as
         * \??\PhysicalDriveN.  The target driver probes these names while
         * scanning the storage stack; their identity and bus type are read
         * from the same host sysfs node by the storage ioctl model. */
        static uint8_t physical_drive_placeholder[4096];
        int physical_drive_count = lwk_file_stub_host_disk_count();
        if (physical_drive_count <= 0) physical_drive_count = 1;
        if (physical_drive_count > 16) physical_drive_count = 16;
        for (int disk = 0; disk < physical_drive_count; ++disk) {
            char disk_path[64];
            snprintf(disk_path, sizeof(disk_path), "\\??\\PhysicalDrive%d", disk);
            int st = lwk_file_stub_register_image(
                disk_path, physical_drive_placeholder,
                sizeof(physical_drive_placeholder));
            fprintf(stderr, "[PHYSICAL_DRIVE_MODEL] path=%s status=%d\n",
                    disk_path, st);
        }
    }
    {
        LWK_MODULE existing;
        if (lwk_guest_module_find("vgk.sys", &existing) != 0)
            (void)lwk_guest_module_register_image("vgk.sys", &image);
    }
    uint64_t arena_lookup = lwk_guest_module_find_base(
        g_gs_kpcr_guest + LWK_DEFAULT_NT_KPCR_ARENA_PROBE_OFFSET);
    uint64_t guest_pc_lookup = lwk_guest_module_find_base(
        g_nt_kernel_guest_base + g_nt_gs_lock_field_rva + 8);
    fprintf(stderr, "[GUEST_MODULE_LOOKUP] kipcr_arena=0x%016" PRIX64
                    " guest_pc=0x%016" PRIX64 "\n",
            arena_lookup, guest_pc_lookup);
    if (arena_lookup != 0 || guest_pc_lookup != g_nt_kernel_guest_base) {
        fprintf(stderr, "guest module provenance probe failed\n");
        goto cleanup;
    }
    if ((kernel_image && kernel_image->base_address) || g_nt_mock_backing) {
        const uint16_t* mz = (const uint16_t*)lwk_address_space_translate_read(
            g_nt_kernel_guest_base, sizeof(uint16_t));
        const uint32_t* e_lfanew = (const uint32_t*)lwk_address_space_translate_read(
            g_nt_kernel_guest_base + 0x3C, sizeof(uint32_t));
        uint32_t pe_sig = 0;
        uint16_t optional_magic = 0;
        if (e_lfanew) {
            const uint32_t* sig = (const uint32_t*)lwk_address_space_translate_read(
                g_nt_kernel_guest_base + *e_lfanew, sizeof(uint32_t));
            const uint16_t* magic = (const uint16_t*)lwk_address_space_translate_read(
                g_nt_kernel_guest_base + *e_lfanew + 24,
                sizeof(uint16_t));
            pe_sig = sig ? *sig : 0;
            optional_magic = magic ? *magic : 0;
        }
        fprintf(stderr, "[NT_KERNEL_PE_PROBE] MZ=0x%04X e_lfanew=0x%X"
                        " PE=0x%08X OptionalMagic=0x%X exact=%d\n",
                mz ? *mz : 0, e_lfanew ? *e_lfanew : 0, pe_sig,
                optional_magic, mz && e_lfanew);
    }
    fprintf(stderr, "[GUEST_MODULES] arena_module_base=none"
                    " import_base=0x%016" PRIX64
                    " vgk_base=0x%016" PRIX64 " vgk_size=0x%zX\n",
            g_nt_kernel_guest_base,
            image.guest_base, image.image_size);
    fprintf(stderr, "[IMAGE_BASES] guest_base=0x%016" PRIX64
                    " host_base=0x%016" PRIXPTR " divergent=%d\n",
            image.guest_base, g_host_image_base,
            image.guest_base != (uint64_t)g_host_image_base);
    fprintf(stderr, "[IMAGE_EXECUTION_BASE] executable=%p entry=%p alias=%d\n",
            image.executable_base, image.entry_point, image.executable_alias);
    {
        uint64_t header_image_base = 0;
        if (image.base_address) {
            const DOS_HEADER* hdos = (const DOS_HEADER*)image.base_address;
            if (hdos->e_magic == IMAGE_DOS_SIGNATURE) {
                const NT_HEADERS64* hnt =
                    (const NT_HEADERS64*)((const uint8_t*)image.base_address +
                                          hdos->e_lfanew);
                header_image_base = hnt->OptionalHeader.ImageBase;
            }
        }
        fprintf(stderr, "[IMAGE_RELOCATION_IDENTITY] guest=0x%016" PRIX64
                        " preferred=0x%016" PRIX64 " delta=%" PRId64
                        " applied=%d header_image_base=0x%016" PRIX64 "\n",
                image.guest_base, image.preferred_base,
                (int64_t)(image.guest_base - image.preferred_base),
                (int)image.relocations_applied, header_image_base);
    }
    rktrace_open(&image);
    print_import_seed_snapshot(&image);

    if (TRACE_START_RVA >= image.image_size ||
        CANDIDATE_READ_RVA >= image.image_size) {
        fprintf(stderr, "trace RVA is outside this image\n");
        goto cleanup;
    }

    dispatch_initialize(&driver);
    driver.DriverStart = (void*)(uintptr_t)image.guest_base;
    driver.DriverSize = (ULONG)image.image_size;
    /* The I/O manager sets DriverInit to the image entry point and
     * DriverName to \Driver\<service>. */
    driver.DriverInit = (PVOID)(uintptr_t)image.guest_entry_point;
    {
        static LWK_GUEST_OBJECT driver_name_object;
        if (lwk_guest_kernel_alloc(32, 2, "DriverEntry.DriverName",
                                   &driver_name_object) == 0) {
            WCHAR* name = (WCHAR*)driver_name_object.host_ptr;
            size_t chars = lwk_utf16_from_ascii(name, 16, "\\Driver\\vgk");
            driver.DriverName.Length = (USHORT)(chars * sizeof(WCHAR));
            driver.DriverName.MaximumLength =
                (USHORT)((chars + 1) * sizeof(WCHAR));
            driver.DriverName.Buffer =
                (WCHAR*)(uintptr_t)driver_name_object.guest_va;
        }
    }
    /* DriverObject->DriverSection is read by the packer at [DriverObject+0x28]
     * (Kernemul chain 0x1658A24..0x16593E9 -> cmovne at 0x165945C).  A NULL
     * section selects the 0xD59863 handler; a loader-provided section selects
     * the 0x30046F handler.  Model the loader object so the guest sees a normal
     * driver load instead of a bare zero field. */
    static LWK_DRIVER_ENTRY_OBJECTS entry_loader_objects;
    static int entry_loader_ready = 0;
    if (!entry_loader_ready &&
        lwk_driver_entry_build_guest_objects("vgk.sys",
                                             &entry_loader_objects) == 0) {
        driver.DriverSection =
            (PVOID)(uintptr_t)entry_loader_objects.driver_section.guest_va;
        driver.DriverExtension =
            (PVOID)(uintptr_t)entry_loader_objects.driver_extension.guest_va;
        entry_loader_ready = 1;
        fprintf(stderr, "[ENTRY_LOADER_PROFILE] section=0x%016" PRIX64
                        " extension=0x%016" PRIX64 "\n",
                entry_loader_objects.driver_section.guest_va,
                entry_loader_objects.driver_extension.guest_va);
    } else if (!entry_loader_ready) {
        fprintf(stderr, "warning: guest driver loader profile unavailable\n");
    }

    static WCHAR registry_buffer[128];
    lwk_utf16_from_ascii(registry_buffer, sizeof(registry_buffer) / sizeof(registry_buffer[0]),
                         "\\Registry\\Machine\\System\\CurrentControlSet\\Services\\vgk");
    UNICODE_STRING registry_path = {
        .Length = (USHORT)(lwk_utf16_len(registry_buffer) * sizeof(WCHAR)),
        .MaximumLength = (USHORT)(lwk_utf16_len(registry_buffer) * sizeof(WCHAR)),
        .Buffer = registry_buffer
    };
    DRIVER_OBJECT* entry_driver = &driver;
    UNICODE_STRING* entry_registry = &registry_path;

    runtime_trap_reset();
    lwk_object_manager_init();
    ptr_classify_init(g_image_base, g_image_end,
                      0x700000000000ULL, 0x708000000000ULL,
                      0, 0);
    runtime_trace_init();
    if (setup_guest_entry_arguments(&driver, &registry_path, registry_buffer,
                                    &entry_driver, &entry_registry) < 0) {
        fprintf(stderr, "guest entry argument setup failed\n");
        goto cleanup;
    }
    if (entry_loader_ready) {
        if (lwk_driver_entry_link_driver_object(&entry_loader_objects,
                                                g_driver_object_guest) != 0) {
            fprintf(stderr,
                    "warning: DriverExtension->DriverObject link failed\n");
        }
    }
    exercise_target_guest_code_map();
    apply_continuation_base_model();

    int kuser_result = runtime_map_kuser_shared_data_low();
    if (kuser_result < 0) {
        fprintf(stderr,
                "warning: KUSER shadow map failed (%d); canonical reads may crash\n",
                kuser_result);
    } else {
        apply_kuser_mutations();
    }

    PDRIVER_INITIALIZE entry;
    memcpy(&entry, &image.entry_point, sizeof(entry));

    g_trace_start_address = trace_from_entry
        ? (uintptr_t)image.entry_point + (uintptr_t)trace_entry_offset
        : g_image_base + TRACE_START_RVA;
    if (!no_single_step) {
        const char* defer_start = getenv("LWK_DEFER_START_BP");
        if (!(defer_start && *defer_start && strcmp(defer_start, "0") != 0))
            install_breakpoint(&g_start_bp, g_trace_start_address);
    }
    {
        const char* exec_probe = getenv("LWK_EXEC_PROBE_RIP");
        const char* exec_probe_defer = getenv("LWK_EXEC_PROBE_DEFER");
        int defer_probe = exec_probe_defer && *exec_probe_defer &&
                          strcmp(exec_probe_defer, "0") != 0;
        if (exec_probe && *exec_probe && !defer_probe)
            (void)install_exec_probe_list(exec_probe);
    }
    deep_search_setup();
    if (g_df_enabled)
        fprintf(stderr, "[DEEP_MODE] trace_ignore_disabled=1\n");
    const int disable_trace_ignore_hwbp =
        getenv("LWK_DISABLE_TRACE_IGNORE_HWBP") != NULL;
    /*
     * Multi step-in/step-out.  LWK_TRACE_IGNORE_PAIRS="0xS1:0xE1,0xS2:0xE2"
     * defines start->exit pairs; when a start retires the tracer arms the
     * execute HWBP at the matching exit and suspends single-step until it
     * fires.  The legacy single LWK_TRACE_IGNORE_START_RIP/EXIT_RIP is one
     * pair.  The trace-ignore machinery is only active when at least one pair
     * is configured; the default stays faithful single-step.
     */
    const int configured_pairs = configure_trace_ignore_pairs();
    if (!no_single_step && configured_pairs > 0 && !disable_trace_ignore_hwbp &&
        !g_df_enabled) {
        g_trace_ignore_signal_hits = 0;
        g_trace_ignore_signal_valid = 0;
        g_trace_ignore_signal_active = 0;
        g_trace_ignore_signal_rip = 0;
        g_trace_ignore_signal_fd = -1;
        memset((void*)&g_trace_ignore_async, 0, sizeof(g_trace_ignore_async));
        g_ignore_dbg_count = 0;
        g_trace_ignore_debug_capture = 0;
        g_trace_ignore_fd = -1;
        g_trace_ignore_active_pair = -1;
        for (unsigned i = 0; i < g_trace_ignore_pair_count; ++i)
            g_trace_ignore_pairs[i].fd = -1;
        g_trace_ignore_configured = g_trace_ignore_pair_count > 0;
        fprintf(stderr, "[TRACE_IGNORE_ARM_MODE] on_demand=1 pairs=%u signal=%d\n",
                g_trace_ignore_pair_count, SIGRTMIN + 6);
    } else if (!no_single_step) {
        fprintf(stderr, "[TRACE_IGNORE_HWBP_DISABLED] enabled=0 reason=%s pairs=%d\n",
                getenv("LWK_CMOV_PROBE") ? "CMOV_PROBE" :
                (configured_pairs == 0 ? "NO_PAIRS" : "EXPLICIT"),
                configured_pairs);
    }
    /*
     * allow-pairs: TF-in by region (design §4).  Only active when
     * LWK_TRACE_ALLOW_PAIRS is set; the default run is unaffected.
     */
    if (allow_pairs_configured) {
        const int allow_regions = configure_trace_allow_pairs();
        if (allow_regions > 0) {
            (void)install_trace_allow_regions();
        } else {
            fprintf(stderr, "[ALLOW_ARM_MODE] regions=0 (parse failed)\n");
        }
    }
    /* LWK_MUT_REG_AT outside single-step (LWK_NO_SINGLE_STEP=1, or an RVA not
     * covered by an allow-pair region) needs its own native execute HWBP. */
    if (g_mut_reg_at_enabled) install_mut_reg_at_hwbp();
    if (getenv("LWK_CMOV_PROBE")) {
        static const uintptr_t probe_offsets[4] = {
            UINT64_C(0x25BD776), UINT64_C(0x25BD77C),
            UINT64_C(0x25BD780), UINT64_C(0x25BD786)
        };
        g_cmov_sink_probe_count = 4;
        g_cmov_sink_probe_next = 0;
        for (unsigned i = 0; i < g_cmov_sink_probe_count; ++i) {
            g_cmov_sink_probes[i].fd = -1;
            uintptr_t address = g_image_base + probe_offsets[i];
            g_cmov_sink_probes[i].address = address;
        }
        if (install_cmov_sink_probe(&g_cmov_sink_probes[0],
                                    g_cmov_sink_probes[0].address) != 0)
            fprintf(stderr, "[CMOV_PROBE_SETUP] rip=0x%016" PRIXPTR
                            " unavailable errno=%d\n",
                    g_cmov_sink_probes[0].address, errno);
        else
            fprintf(stderr, "[CMOV_PROBE_SETUP] sequential=4 first=0x%016"
                            PRIXPTR " enabled=1\n",
                    g_cmov_sink_probes[0].address);
    }
    if (!no_single_step && (g_mut_sgm1_r8_enabled || g_mut_sgm1_rax_enabled)) {
        install_breakpoint(&g_sgm1_bp,
                           TARGET_VA(sgm1_jmp_rva));
    }
    /* Keep the logical address available even when start and candidate share
     * one breakpoint; the single-step trace still sees later occurrences. */
    /* Removed 2026-11-16: the candidate-read software breakpoint patched the
     * guest byte with 0xCC and stayed armed for millions of steps, so the byte
     * leaked into chunk FLOW windows (chunk 153 false mismatch).  Its only job
     * was the D449 [CANDIDATE] capture, which already happens on the trace path
     * below (`current.rip == g_candidate_bp.address`).  The address is kept so
     * the report still knows the site. */
    g_candidate_bp.address = g_image_base + CANDIDATE_READ_RVA;
    const char* sink_rip_env = getenv("LWK_SINK_RIP");
    if (sink_rip_env && *sink_rip_env) {
        uintptr_t sink_rip = (uintptr_t)strtoull(sink_rip_env, NULL, 0);
        if (sink_rip >= g_image_base && sink_rip < g_image_end) {
            g_sink_bp.address = sink_rip;
            if (install_breakpoint(&g_sink_bp, sink_rip) == 0)
                fprintf(stderr, "[SINK_BREAKPOINT] rip=0x%016" PRIXPTR "\n",
                        sink_rip);
        }
    }
    if (!no_single_step && getenv("LWK_HOST_CONTEXT_TRACE")) {
        static const uintptr_t offsets[4] = {0x00, 0xA9, 0xB0, 0xB7};
        uintptr_t swap = (uintptr_t)&swapcontext;
        fprintf(stderr, "[HOST_CONTEXT_BP_SETUP] swapcontext=0x%016" PRIXPTR "\n",
                swap);
        for (unsigned i = 0; i < 4; ++i) {
            uintptr_t page = (swap + offsets[i]) & ~(uintptr_t)0xFFF;
            if (mprotect((void*)page, 0x1000,
                         PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
                fprintf(stderr, "[HOST_CONTEXT_BP_SETUP] mprotect failed page=0x%016" PRIXPTR
                                " errno=%d\n", page, errno);
                break;
            }
            install_breakpoint(&g_host_swap_bp[i], swap + offsets[i]);
            fprintf(stderr, "[HOST_CONTEXT_BP_SETUP] name=%s address=0x%016" PRIXPTR "\n",
                    g_host_swap_bp_names[i], g_host_swap_bp[i].address);
        }
    }
    if (getenv("LWK_ARM_FRAME_RETURNS")) {
        static const uintptr_t return_offsets[5] = {
            UINT64_C(0x2D0B0DD), UINT64_C(0x2D3A900),
            UINT64_C(0x2D444C1), UINT64_C(0x2D43486),
            UINT64_C(0x2CBE156)
        };
        g_frame_return_bp_count = 5;
        for (unsigned i = 0; i < g_frame_return_bp_count; ++i) {
            uintptr_t address = g_image_base + return_offsets[i];
            if (install_frame_return_breakpoint(&g_frame_return_bps[i], address) == 0) {
                ++g_frame_return_bp_count;
                fprintf(stderr, "[FRAME_RETURN_HWBP_SETUP] frame=%u rip=0x%016" PRIXPTR "\n",
                        g_frame_return_bps[i].frame_id, address);
            } else {
                fprintf(stderr, "[FRAME_RETURN_HWBP_SETUP] frame=%u unavailable errno=%d\n",
                        g_frame_return_bps[i].frame_id, errno);
            }
        }
    }

    /* On Linux the user-mode GS base is 0, so driver environment probes such
     * as "cmp qword ptr [gs:0x18], 0" fault at address 0x18.  Point GS at a
     * fake self-referential KPCR (modeled from the reference trace):
     *   - [gs:0x18] = 0            -> "kernel mode" check passes
     *   - [gs:0x30] = P (self)     -> NtTib.SelfPcr, used as a base pointer
     *   - [P+0x60]  = workspace W  -> driver computes P+0x60 + 0xEE0 and
     *                                 writes there (reference: AADE0A2000
     *                                 self, AADE0A1000 workspace).
     *
     * GS_VARIANT=windows_minimal is deliberately opt-in. It uses only the
     * public x64 KPCR fields needed to make Self/CurrentPrcb coherent; it
     * does not preserve the private P+0x60 workspace contract. */
    void* gs_hint = NULL;
    int gs_map_flags = MAP_PRIVATE | MAP_ANONYMOUS;
    const char* gs_fixed_env = getenv("LWK_GS_FIXED_BASE");
    if (gs_fixed_env && *gs_fixed_env) {
        uintptr_t gs_fixed = (uintptr_t)strtoull(gs_fixed_env, NULL, 0);
        if ((gs_fixed & 0xFFFu) == 0 && gs_fixed != 0) {
            gs_hint = (void*)gs_fixed;
            gs_map_flags |= MAP_FIXED_NOREPLACE;
        } else {
            fprintf(stderr,
                    "warning: ignoring unaligned/zero LWK_GS_FIXED_BASE=%s\n",
                    gs_fixed_env);
        }
    }
    const char* gs_variant = getenv("GS_VARIANT");
    int windows_minimal = !gs_variant || !*gs_variant ||
                          strcmp(gs_variant, "windows_minimal") == 0;
    if (!gs_variant || !*gs_variant) gs_variant = "windows_minimal";
    g_gs_page = mmap(gs_hint, 0x10000, PROT_READ | PROT_WRITE,
                     gs_map_flags, -1, 0);
    if (g_gs_page == MAP_FAILED) {
        fprintf(stderr, "warning: GS page mmap failed (%s)\n", strerror(errno));
        g_gs_page = NULL;
    } else {
        g_gs_map_size = 0x10000;
        memset(g_gs_page, 0, g_gs_map_size);
        uintptr_t kpcr = windows_minimal
            ? (uintptr_t)g_gs_page
            : (uintptr_t)g_gs_page + 0x1000;
        uintptr_t workspace = windows_minimal ? 0 : (uintptr_t)g_gs_page;
        g_gs_kpcr = kpcr;
        g_gs_workspace = workspace;
        unsigned long major = 1;
        unsigned long minor = 1;
        unsigned long stall = 0;
        const char* value = NULL;
        value = getenv("LWK_GS_KPCR_MAJOR");
        if (value && *value) major = strtoul(value, NULL, 0);
        value = getenv("LWK_GS_KPCR_MINOR");
        if (value && *value) minor = strtoul(value, NULL, 0);
        value = getenv("LWK_GS_KPCR_STALL");
        if (value && *value) stall = strtoul(value, NULL, 0);
        fprintf(stderr, "[GS_VARIANT] %s P=0x%016" PRIXPTR
                        " W=0x%016" PRIXPTR "\n",
                gs_variant, kpcr, workspace);
        if (gs_fixed_env && *gs_fixed_env)
            fprintf(stderr, "[GS_MUTATION] page=%p P=0x%016" PRIXPTR
                            " W=0x%016" PRIXPTR "\n",
                    g_gs_page, kpcr, workspace);
        if (windows_minimal) {
            g_gs_prcb = (uint8_t*)kpcr + 0x180;
            const char* prcb_offset_value = getenv("LWK_GS_PRCB_OFFSET");
            if (prcb_offset_value && *prcb_offset_value)
                g_gs_prcb_offset = strtoull(prcb_offset_value, NULL, 0);
            const char* lock_queue_offset_value = getenv("LWK_GS_LOCK_QUEUE_OFFSET");
            if (lock_queue_offset_value && *lock_queue_offset_value)
                g_gs_lock_queue_offset = strtoull(lock_queue_offset_value, NULL, 0);
            /* KIPCR owns the storage; PRCB and LockArray are views into it. */
            g_gs_prcb = (uint8_t*)kpcr + g_gs_prcb_offset;
            if (g_gs_prcb_offset + g_gs_lock_queue_offset + 7 * 0x10 + 0x10 > g_gs_map_size) {
                fprintf(stderr, "warning: KPCR profile exceeds KIPCR arena\n");
                g_gs_prcb = NULL;
            }
            const char* guest_value = getenv("LWK_GS_GUEST_BASE");
            if (guest_value && *guest_value)
                g_gs_kpcr_guest = strtoull(guest_value, NULL, 0);
            uint64_t prcb_guest = g_gs_kpcr_guest + g_gs_prcb_offset;
            ((uint64_t*)kpcr)[0x18 / 8] = g_gs_kpcr_guest; /* Self */
            ((uint64_t*)kpcr)[0x20 / 8] = prcb_guest;
            ((uint64_t*)kpcr)[0x30 / 8] = g_gs_kpcr_guest; /* Used_Self */
            ((uint16_t*)kpcr)[0x60 / 2] = (uint16_t)major;
            ((uint16_t*)kpcr)[0x62 / 2] = (uint16_t)minor;
            ((uint32_t*)kpcr)[0x64 / 4] = (uint32_t)stall;
            fprintf(stderr, "[GS_KPCR_MINIMAL] P=0x%016" PRIXPTR
                            " MajorVersion=%lu MinorVersion=%lu"
                            " StallScaleFactor=%lu\n",
                    kpcr, major, minor, stall);
        } else {
            ((uint64_t*)kpcr)[0x30 / 8] = (uint64_t)kpcr;
            ((uint64_t*)kpcr)[0x60 / 8] = (uint64_t)workspace;
        }
        fprintf(stderr, "[GS_CONFIG] base=0x%016" PRIXPTR
                        " backing=%p size=0x%zX variant=%s\n",
                kpcr, g_gs_page, g_gs_map_size, gs_variant);
        /* Keep the guest-visible KPCR IRQL byte synchronized with TLS.
         * In _KPCR the Irql field is at +0x50; +0x24 is inside the
         * CurrentPrcb pointer and must not be overwritten. */
        runtime_register_irql_guest_field((KIRQL*)((uint8_t*)kpcr + 0x50));
        if (g_gs_prcb) {
            uint8_t* prcb = (uint8_t*)g_gs_prcb;
            runtime_register_kprcb_number_guest_fields(
                prcb + 0x4, (uint32_t*)(prcb + 0x24));
        }
        log_gs_backing_snapshot("INIT");
        if (syscall(SYS_arch_prctl, ARCH_SET_GS, kpcr) != 0) {
            fprintf(stderr, "warning: ARCH_SET_GS failed (%s)\n",
                    strerror(errno));
        }
        apply_gs_mutation();
        log_gs_backing_snapshot("POST_MUTATION");
        register_gs_guest_alias();
        {
            /* Bind the GS field consumed as PcValue to a registered module
             * (ntoskrnl.exe) at the observed RVA. See
             * docs/d449_investigation.md, GS-derived PcValue contract. */
            LWK_MODULE_RUNTIME_BINDING binding;
            memset(&binding, 0, sizeof(binding));
            binding.valid = 1;
            snprintf(binding.module_name, sizeof(binding.module_name),
                     "%s", "ntoskrnl.exe");
            binding.field_rva = g_nt_gs_lock_field_rva;
            binding.pc_value_delta = 8;
            binding.writable_size = 0x1000;
            /* A KSPIN_LOCK must start unlocked (0); preserving the mapped
             * ntoskrnl bytes would leave it locked and the driver would spin. */
            binding.initial_source = LWK_MODULE_RUNTIME_INITIAL_ZERO;
            if (lwk_kernel_profile_set_module_runtime(&binding) != 0)
                fprintf(stderr, "[MODULE_RUNTIME] profile binding rejected\n");
        }
        materialize_gs_nonpaged_lock_object();
        materialize_gs_lock_queue();
        register_gs_objectb_alias();
        audit_guest_host_leaks();
    }

    /* Compose the pre-entry environment graph *after* the GS/KPCR contract is
     * established, so the snapshot describes the same objects the guest will
     * use.  Both builders are the runtime's canonical constructors; the
     * harness only supplies the KPCR/KPRCB it already owns. */
    static LWK_LOADED_MODULE_LIST env_module_list;
    static LWK_KERNEL_EXECUTION_CONTEXT env_thread_context;
    int env_module_list_ready = 0;
    int env_thread_ready = 0;
    if (entry_loader_ready) {
        if (lwk_driver_entry_build_module_list(&entry_loader_objects, "vgk.sys",
                                               &env_module_list) == 0) {
            size_t module_count = 0;
            (void)lwk_driver_entry_validate_module_list(&env_module_list,
                                                        &module_count);
            env_module_list_ready = 1;
            if (lwk_driver_entry_publish_module_list(&env_module_list) == 0) {
                fprintf(stderr, "[PS_LOADED_MODULE_LIST_PUBLISH] head=0x%016" PRIX64
                                " modules=%zu nt_export=yes\n",
                        env_module_list.head.guest_va, module_count);
            } else {
                fprintf(stderr, "[PS_LOADED_MODULE_LIST_PUBLISH] failed"
                                " modules=%zu\n", module_count);
            }
            fprintf(stderr, "[PS_LOADED_MODULE_LIST] head=0x%016" PRIX64
                            " modules=%zu links=bidirectional\n",
                    env_module_list.head.guest_va, module_count);
        } else {
            fprintf(stderr, "warning: PsLoadedModuleList build failed\n");
        }
        LWK_KERNEL_PROFILE env_profile;
        lwk_kernel_profile_reset();
        lwk_kernel_profile_get(&env_profile);
        env_profile.version = LWK_KERNEL_PROFILE_VERSION;
        env_profile.load_mode = LWK_LOAD_MODE_ANALYSIS;
        env_profile.cpu.rip = image.guest_entry_point;
        env_profile.cpu.cr[2] = 0x100000000;
        if (lwk_kernel_execution_context_build(&env_profile,
                                              &env_thread_context) == 0 &&
            NT_SUCCESS(lwk_kernel_execution_context_attach(
                &env_thread_context, g_gs_kpcr_guest,
                g_gs_kpcr_guest + g_gs_prcb_offset, g_gs_kpcr_guest))) {
            env_thread_ready = 1;
            fprintf(stderr, "[THREAD_GRAPH] kpcr=0x%016" PRIX64
                            " kprcb=0x%016" PRIX64 " kthread=0x%016" PRIX64
                            " ethread=0x%016" PRIX64 " eprocess=0x%016" PRIX64
                            " current_thread=ok\n",
                    env_thread_context.kpcr_guest_va,
                    env_thread_context.kprcb_guest_va,
                    env_thread_context.kthread_guest_va,
                    env_thread_context.ethread_guest_va,
                    env_thread_context.eprocess_guest_va);
        } else {
            fprintf(stderr, "warning: KPRCB/thread graph attach failed\n");
        }
    }
    {
        const char* env_snapshot = getenv("LWK_ENV_SNAPSHOT");
        if (env_snapshot && *env_snapshot) {
            env_snapshot_write(env_snapshot, &driver, &entry_loader_objects,
                               env_module_list_ready ? &env_module_list : NULL,
                               env_thread_ready ? &env_thread_context : NULL,
                               g_driver_object_guest, image.guest_base,
                               image.image_size);
        }
    }

    {
        const char* preseed_path = getenv("LWK_FS_PRESEED_PATH");
        const char* preseed_src = getenv("LWK_FS_PRESEED_SOURCE");
        if (preseed_path && *preseed_path) {
            uint8_t* owned = NULL;
            const uint8_t* data = NULL;
            size_t psize = 0;
            if (preseed_src && strncmp(preseed_src, "zeros:", 6) == 0) {
                psize = (size_t)strtoull(preseed_src + 6, NULL, 0);
                owned = (uint8_t*)calloc(1, psize ? psize : 1);
                data = owned;
            } else if (preseed_src && *preseed_src) {
                owned = lwk_read_host_file_bytes(preseed_src, &psize);
                data = owned;
            }
            NTSTATUS pst = STATUS_INVALID_PARAMETER;
            if (data || psize == 0)
                pst = lwk_fs_preseed_file_utf8(preseed_path,
                                               data ? data : "", psize);
            fprintf(stderr, "[FS_PRESEED] path=%s source=%s size=0x%zX status=0x%08X\n",
                    preseed_path, preseed_src ? preseed_src : "(null)", psize,
                    (unsigned)pst);
            free(owned);
        }
    }
    if (sigsetjmp(g_crash_jump, 1) == 0) {
        log_mute(1);
        const char* skip_probes_env = getenv("LWK_SKIP_TARGET_FIDELITY_PROBES");
        int skip_target_probes = skip_probes_env && *skip_probes_env &&
                                 strcmp(skip_probes_env, "0") != 0;
        if (!skip_target_probes) {
            exercise_target_guest_code_cpu();
            exercise_target_guest_image_cpu(&image);
            exercise_divergent_rip_relative_identity();
            exercise_shared_image_alias_identity();
            if (exercise_guest_pool_memory() != 0) {
                log_mute(0);
                fprintf(stderr, "guest pool read/write probe failed\n");
                goto cleanup;
            }
        }
        if (lwk_address_mode_is_strict()) {
            LwkAddressSpaceMetrics probe_metrics;
            lwk_address_space_metrics(&probe_metrics);
            if (probe_metrics.legacy_register_rewrite_fallbacks != 0) {
                log_mute(0);
                fprintf(stderr, "strict probe used register rewrite fallback\n");
                goto cleanup;
            }
        }
        /* Exclude the standalone fidelity probes from full-target leak gates. */
        g_executed_host_image_rips = 0;
        g_executed_guest_image_rips = 0;
        g_host_image_pointer_leaks = 0;
        g_host_object_pointer_leaks = 0;
        g_host_buffer_pointer_leaks = 0;
        g_host_backing_leaks_total = 0;
        g_target_host_backing_leaks = 0;
        int call_result = call_driver_entry_on_clean_stack(
            entry, entry_driver, entry_registry);
        log_mute(0);

        if (call_result != 0) {
            fprintf(stderr, "clean-stack DriverEntry trampoline failed\n");
            goto cleanup;
        }
        status = g_driver_status;
        run_post_driver_phase(g_driver_status);
        {
            const char* exec_probe = getenv("LWK_EXEC_PROBE_RIP");
            const char* exec_probe_defer = getenv("LWK_EXEC_PROBE_DEFER");
            int defer_probe = exec_probe_defer && *exec_probe_defer &&
                              strcmp(exec_probe_defer, "0") != 0;
            if (exec_probe && *exec_probe && defer_probe) {
                release_cpuid_hwbp();
                if (install_exec_probe_list(exec_probe) == 0)
                    fprintf(stderr,
                            "[EXEC_PROBE_DEFER] installed after DriverEntry\n");
                else
                    fprintf(stderr,
                            "[EXEC_PROBE_DEFER] install failed\n");
            }
        }
        {
            const char* dump_devices =
                getenv("LWK_POST_DRIVER_DUMP_DEVICE");
            if (dump_devices && *dump_devices)
                post_driver_log_device_namespace("after-driver");
            post_driver_probe_device_ioctl();
            post_driver_probe_lifecycle();
#ifndef _WIN32
            post_driver_ipc_server();
#endif
        }
        g_target_host_backing_leaks = g_host_backing_leaks_total;
        run_strict_unsupported_negative_test();
        if (lwk_address_mode_is_strict() && getenv("LWK_IMAGE_EXEC_ALIAS")) {
            LwkAddressSpaceMetrics strict_metrics;
            lwk_address_space_metrics(&strict_metrics);
            int strict_ok = strict_metrics.raw_fallback_reads == 0 &&
                            strict_metrics.raw_fallback_writes == 0 &&
                            strict_metrics.raw_fallback_execs == 0 &&
                            strict_metrics.legacy_register_rewrite_fallbacks == 0 &&
                            g_executed_host_image_rips == 0 &&
                            g_host_image_pointer_leaks == 0 &&
                            g_host_object_pointer_leaks == 0 &&
                            g_host_buffer_pointer_leaks == 0 &&
                            g_host_backing_leaks_total == 0 &&
                            g_unsupported_faults_seen ==
                                g_unsupported_faults_fail_closed &&
                            g_strict_negative_test_pass;
            fprintf(stderr, "strict_image_runtime_gate=%s raw=(%" PRIu64 ",%" PRIu64
                            ",%" PRIu64 ") rewrites=%" PRIu64
                            " host_rips=%" PRIu64 " host_leaks=(image=%" PRIu64
                            ",object=%" PRIu64 ",buffer=%" PRIu64
                            ",total=%" PRIu64 ") unsupported=(%" PRIu64
                            "/%" PRIu64 ") negative=%d\n",
                    strict_ok ? "PASS" : "FAIL",
                    strict_metrics.raw_fallback_reads,
                    strict_metrics.raw_fallback_writes,
                    strict_metrics.raw_fallback_execs,
                    strict_metrics.legacy_register_rewrite_fallbacks,
                    g_executed_host_image_rips, g_host_image_pointer_leaks,
                    g_host_object_pointer_leaks, g_host_buffer_pointer_leaks,
                    g_host_backing_leaks_total, g_unsupported_faults_seen,
                    g_unsupported_faults_fail_closed,
                    g_strict_negative_test_pass);
            if (!strict_ok) exit_code = 3;
        }
    } else {
        log_mute(0);
        crashed = 1;
        status = STATUS_ACCESS_VIOLATION;
        if (g_loop_trace_active) loop_trace_stop(NULL, "crash");
        fprintf(stderr,
                "[CRASH_CONTEXT] signal=%d fault_address=0x%016" PRIXPTR
                " error_code=0x%016" PRIXPTR
                " rip=0x%016" PRIX64 " rsp=0x%016" PRIX64
                " rflags=0x%016" PRIX64
                " rax=0x%016" PRIX64 " rcx=0x%016" PRIX64
                " rdx=0x%016" PRIX64 " r8=0x%016" PRIX64
                " r9=0x%016" PRIX64 "\n",
                g_crash.signal_number, g_crash.fault_address,
                g_crash.error_code, g_crash.regs.rip,
                g_crash.regs.gpr[4], g_crash.regs.rflags,
                g_crash.regs.gpr[0], g_crash.regs.gpr[1],
                g_crash.regs.gpr[2], g_crash.regs.gpr[8],
                g_crash.regs.gpr[9]);
    }
    /* A fault can siglongjmp out of native guest execution without passing
     * through the return gate.  Drop the thread-scoped trap before any report,
     * logging, or cleanup code re-enters host libc/VDSO. */
    if (lwk_tsc_pin_disarm() != 0) {
        fprintf(stderr, "[RDTSC_PIN_NATIVE] failed to disarm after guest exit"
                        " errno=%d\n", errno);
        crashed = 1;
        status = STATUS_ACCESS_VIOLATION;
    }

    if (getenv("LWK_DUMP_STUB_TRACE"))
        runtime_trace_dump_recent(512);

    print_report(status, crashed);
    print_state_watch_report();
    print_frame_return_breakpoint_report();
    print_cmov_sink_probe_report();
    print_state_snapshot_report();
    print_candidate_value_report();
    stack_snapshot_print_critical();
    early_snapshot_print_candidate(g_critical_ea);
    print_import_pointer_uses();
    print_iat_access_report();
    int milestone_exit = print_environment_milestones();
    int continuation_exit = print_continuation_contract();
    fprintf(stderr, "[STUB_CALL_COUNTS] total=%" PRIu64 " unique=%" PRIu64 "\n",
            runtime_trace_stub_call_count(), runtime_trace_stub_unique_count());
    fprintf(stderr, "[HOST_BINDING_TRAMPOLINE_TOTAL] uses=%" PRIu64 "\n",
            g_host_binding_trampoline_uses);
    if (g_stub_stack_trace) {
        stub_stack_diff_flush();
        fprintf(stderr, "[STUB_STACK_SUMMARY] captures=%" PRIu64
                        " stubs_with_writes=%" PRIu64 " pending=%d\n",
                g_stub_stack_stubs, g_stub_stack_diff_stubs,
                g_stub_stack_pending);
    }
    if (g_hwwrite_ea)
        fprintf(stderr, "[HWWRITE_SUMMARY] ea=0x%016" PRIXPTR " armed=%d hits=%" PRIu64
                        " logged=%" PRIu64 " decoded=%" PRIu64
                        " host_ignored=%" PRIu64 " done=%d\n",
                g_hwwrite_ea, g_hwwrite_armed, g_hwwrite_hits, g_hwwrite_logged,
                g_hwwrite_decoded, g_hwwrite_host_hits,
                g_hwwrite_done);
    {
        uint64_t unique = runtime_trace_stub_unique_count();
        fprintf(stderr, "[STUB_CALL_NAMES]");
        for (uint64_t i = 0; i < unique; ++i) {
            const char* nm = runtime_trace_stub_name_at((size_t)i);
            fprintf(stderr, " %s", nm ? nm : "?");
        }
        fprintf(stderr, "\n");
    }
    step_profile_report();
    if (milestone_exit != 0) exit_code = milestone_exit;
    if (exit_code != 3 && exit_code != 4)
        exit_code = g_candidate.captured ? 0 : 2;
    if (getenv("LWK_REQUIRE_CONTINUATION_CONTRACT") && continuation_exit != 0)
        exit_code = 5;

cleanup:
    /* The trace may leave TF set in the caller context.  Let the trap handler
     * clear it before entering ordinary libc/syscall cleanup code. */
    g_trace_active = 0;
    deep_search_finish();
    disable_exec_probe();
    disable_hwwrite_watchpoint();
    disable_cmov_sink_probes();
    disable_frame_return_breakpoints();
    if (g_jump_log) {
        fclose(g_jump_log);
        g_jump_log = NULL;
    }
    rktrace_close();
    teardown_guest_entry_arguments(&driver);
    cleanup_runtime(&old_segv, &old_trap);
    return exit_code;
}

#endif /* !_WIN32 */

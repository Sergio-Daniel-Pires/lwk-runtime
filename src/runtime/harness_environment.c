#include "runtime/harness_environment.h"
#include "runtime/lwk_runtime_internal.h"
#include "nt/guest_address_profile.h"
#include "nt/kuser_shared_data.h"
#include "nt/processor_control_region.h"
#include "runtime/breakpoints.h"
#include "runtime/diagnostic_hooks.h"
#include "runtime/entry_stack.h"
#include "runtime/exec_probes.h"
#include "runtime/fault_emulation.h"
#include "runtime/guest_leak_audit.h"
#include "runtime/host_binding.h"
#include "runtime/mutations.h"
#include "runtime/native_backend.h"
#include "runtime/predicate_capture.h"
#include "runtime/report.h"
#include "runtime/runtime_state.h"
#include "runtime/snapshots.h"
#include "runtime/step_profile.h"
#include "runtime/target_probes.h"
#include "runtime/trace_control.h"
#include "runtime/trace_state.h"
#include "runtime/watchpoints.h"
#include "trace/deep_search.h"
#include "trace/provenance.h"
#include "trace/rktrace.h"

#ifndef _WIN32

void lwk_harness_configure_environment(LWK_HARNESS_ENVIRONMENT_CONFIG* config) {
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
    if (config) {
        memset(config, 0, sizeof(*config));
        config->trace_from_entry = trace_from_entry;
        config->trace_entry_offset = trace_entry_offset;
        config->no_single_step = no_single_step;
        config->allow_pairs_configured = allow_pairs_configured;
        if (single_step_after_env)
            snprintf(config->single_step_after, sizeof(config->single_step_after),
                     "%s", single_step_after_env);
    }
}

int lwk_harness_load_driver_image(LWK_HARNESS_KERNEL_SELECTION* sel,
                                  PE_IMAGE* image,
                                  int no_single_step,
                                  const char* single_step_after_env) {
    sel->nt_path[0] = '\0';
    const char* nt_path = getenv("LWK_NTOSKRNL_PATH");
    const char* nt_mode = getenv("LWK_NT_MODE");
    if (nt_mode && *nt_mode && strcmp(nt_mode, "image") != 0 &&
        strcmp(nt_mode, "synthetic") != 0) {
        fprintf(stderr, "[NT_KERNEL_PE] unsupported LWK_NT_MODE=%s\n", nt_mode);
        return -1;
    }
    /* Product default is the real cached/downloaded kernel image.  The
     * synthetic model is an explicit comparison opt-in via
     * LWK_NT_MODE=synthetic. */
    int nt_image_mode = (nt_mode && *nt_mode)
        ? strcmp(nt_mode, "image") == 0 : 1;
    sel->nt_image_mode = nt_image_mode;
    char fetched_nt_path[PATH_MAX];
    if (nt_image_mode && (!nt_path || !*nt_path)) {
        if (lwk_nt_image_fetch(fetched_nt_path, sizeof(fetched_nt_path)) != 0) {
            fprintf(stderr, "[NT_KERNEL_PE] automatic ntoskrnl acquisition failed\n");
            return -1;
        }
        nt_path = fetched_nt_path;
        fprintf(stderr, "[NT_KERNEL_PE] source=cache path=%s\n", nt_path);
    }
    if (nt_path && *nt_path) {
        size_t path_len = strlen(nt_path);
        if (path_len >= sizeof(sel->nt_path)) path_len = sizeof(sel->nt_path) - 1;
        memcpy(sel->nt_path, nt_path, path_len);
        sel->nt_path[path_len] = '\0';
        nt_path = sel->nt_path;
    }
    if (nt_image_mode && (!nt_path || !*nt_path)) {
        fprintf(stderr, "[NT_KERNEL_PE] LWK_NT_MODE=image requires "
                        "LWK_NTOSKRNL_PATH\n");
        return -1;
    }
    if (nt_image_mode && nt_path && *nt_path)
        lwk_support_modules_set_kernel_path(nt_path);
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
            return -1;
        }
        fprintf(stderr, "[NT_KERNEL_PE] import_namespace=0x%016" PRIX64
                        " data_namespace=0x%016" PRIX64 "\n",
                import_base, import_data_base);
    }

    *image = pe_load(harness_target_driver_path());
    if (!image->base_address) {
        fprintf(stderr, "pe_load failed\n");
        return -1;
    }
    if (load_target_profile(image) != 0) return -1;

    if (!image->fixed_base && pe_apply_relocations(image) != 0) {
        fprintf(stderr, "pe_apply_relocations failed\n");
        return -1;
    }

    PE_IMPORT_AUDIT_REPORT audit;
    memset(&audit, 0, sizeof(audit));
    if (pe_resolve_imports_ex(image, &audit, 0) != 0) {
        fprintf(stderr, "pe_resolve_imports_ex failed\n");
        import_audit_print(&audit);
        return -1;
    }
    g_identity_report = audit;
    if (!find_import_iat_rva("ntoskrnl.exe", "RtlPcToFileHeader",
                             &g_rtl_pc_iat_rva))
        fprintf(stderr, "[NT_KERNEL_PE_BINDING] RtlPcToFileHeader IAT RVA unavailable\n");

    g_host_image_base = (uintptr_t)image->base_address;
    g_image_base = (uintptr_t)image->executable_base;
    g_image_end = g_image_base + image->image_size;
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
    return 0;
}

int lwk_harness_bootstrap_kernel_environment(
    LWK_HARNESS_KERNEL_SELECTION* sel, PE_IMAGE* driver_image,
    LWK_KERNEL_RUNTIME* kernel_runtime, PE_IMAGE** kernel_image_out) {
    PE_IMAGE* image = driver_image;
    int nt_image_mode = sel->nt_image_mode;
    const char* nt_path = sel->nt_path;
    PE_IMAGE* kernel_image = NULL;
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
            return -1;
        }
        lwk_page_table_reset();
        if (lwk_page_table_configure_physical_memory(&physical_run, 1) != 0 ||
            lwk_page_table_set_self_map_index(
                LWK_PAGE_TABLE_SELF_MAP_DEFAULT_INDEX) != 0 ||
            lwk_page_table_set_cr3(UINT64_C(0x100000000)) != 0) {
            fprintf(stderr, "[PAGE_TABLE] configuration failed: %s\n",
                    lwk_page_table_last_error());
            return -1;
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
            if (!self_map_ok) return -1;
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
            kernel_runtime, nt_path, g_nt_kernel_guest_base,
            &kernel_profile, &kernel_symbols);
        if (!NT_SUCCESS(kernel_status)) {
            fprintf(stderr, "[NT_KERNEL_PE] kernel bootstrap failed: 0x%08X\n",
                    (uint32_t)kernel_status);
            return -1;
        }
        kernel_image = &kernel_runtime->image;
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
                kernel_runtime->image.guest_base,
                (unsigned long long)kernel_symbols.mm_physical_memory_block_rva,
                kernel_runtime->boot_state.mm_physical_memory_block_symbol_guest,
                kernel_runtime->boot_state.physical_memory_descriptor_guest,
                kernel_runtime->boot_state.physical_memory.run_count,
                kernel_runtime->boot_state.physical_memory.total_pages);
        g_mm_physical_memory_block_slot =
            kernel_runtime->boot_state.mm_physical_memory_block_symbol_guest;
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
            void* host_image = image->host_backing;
            size_t backing_size = image->image_size;
            if (!host_image) {
                const LwkGuestRegion* image_region =
                    lwk_address_space_lookup_guest(image->guest_base);
                host_image = lwk_address_space_translate_read(
                    image->guest_base, 1);
                if (image_region && image_region->size < backing_size)
                    backing_size = image_region->size;
            }
            if (host_image && backing_size &&
                lwk_file_stub_register_image(
                    "\\SystemRoot\\System32\\drivers\\vgk.sys",
                    host_image, backing_size) == 0) {
                fprintf(stderr, "[FILE_IMAGE_BACKING] module=vgk.sys"
                                " guest=0x%016" PRIX64 " size=0x%zX\n",
                        image->guest_base, backing_size);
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
        if (pe_resolve_imports_ex(image, &image_audit, 0) != 0)
            fprintf(stderr, "[NT_KERNEL_PE] real export rebinding incomplete\n");
        {
            uint64_t rtl_guest = 0;
            PE_EXPORT_KIND rtl_kind = PE_EXPORT_NAMED;
            (void)pe_find_export(kernel_image, "RtlPcToFileHeader",
                                 &rtl_guest, &rtl_kind);
            uint64_t rtl_iat = 0;
            if (g_rtl_pc_iat_rva)
                memcpy(&rtl_iat, (uint8_t*)image->base_address + g_rtl_pc_iat_rva,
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
    if (kernel_image && kernel_image->base_address)
        lwk_support_modules_load_boot_modules();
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
    if (kernel_image_out) *kernel_image_out = kernel_image;
    return 0;
}

int lwk_harness_register_driver_module_and_probe(PE_IMAGE* image,
                                                 PE_IMAGE* kernel_image) {
    {
        LWK_MODULE existing;
        if (lwk_guest_module_find("vgk.sys", &existing) != 0)
            (void)lwk_guest_module_register_image("vgk.sys", image);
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
        return -1;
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
            image->guest_base, image->image_size);
    fprintf(stderr, "[IMAGE_BASES] guest_base=0x%016" PRIX64
                    " host_base=0x%016" PRIXPTR " divergent=%d\n",
            image->guest_base, g_host_image_base,
            image->guest_base != (uint64_t)g_host_image_base);
    fprintf(stderr, "[IMAGE_EXECUTION_BASE] executable=%p entry=%p alias=%d\n",
            image->executable_base, image->entry_point, image->executable_alias);
    {
        uint64_t header_image_base = 0;
        if (image->base_address) {
            const DOS_HEADER* hdos = (const DOS_HEADER*)image->base_address;
            if (hdos->e_magic == IMAGE_DOS_SIGNATURE) {
                const NT_HEADERS64* hnt =
                    (const NT_HEADERS64*)((const uint8_t*)image->base_address +
                                          hdos->e_lfanew);
                header_image_base = hnt->OptionalHeader.ImageBase;
            }
        }
        fprintf(stderr, "[IMAGE_RELOCATION_IDENTITY] guest=0x%016" PRIX64
                        " preferred=0x%016" PRIX64 " delta=%" PRId64
                        " applied=%d header_image_base=0x%016" PRIX64 "\n",
                image->guest_base, image->preferred_base,
                (int64_t)(image->guest_base - image->preferred_base),
                (int)image->relocations_applied, header_image_base);
    }
    rktrace_open(image);
    print_import_seed_snapshot(image);

    if (TRACE_START_RVA >= image->image_size ||
        CANDIDATE_READ_RVA >= image->image_size) {
        fprintf(stderr, "trace RVA is outside this image\n");
        return -1;
    }
    return 0;
}

void lwk_harness_install_probes(PE_IMAGE* image, int no_single_step,
                                int trace_from_entry,
                                uint64_t trace_entry_offset,
                                int allow_pairs_configured) {
    g_trace_start_address = trace_from_entry
        ? (uintptr_t)image->entry_point + (uintptr_t)trace_entry_offset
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

}

void lwk_harness_setup_kuser(void) {
    int kuser_result = runtime_map_kuser_shared_data_low();
    if (kuser_result < 0) {
        fprintf(stderr,
                "warning: KUSER shadow map failed (%d); canonical reads may crash\n",
                kuser_result);
    } else {
        apply_kuser_mutations();
    }

}

void lwk_harness_setup_gs_kpcr_environment(void) {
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

}

void lwk_harness_publish_environment_graph(
    PE_IMAGE* image, DRIVER_OBJECT* driver,
    LWK_DRIVER_ENTRY_OBJECTS* loader_objects, int loader_ready) {
    /* Compose the pre-entry environment graph *after* the GS/KPCR contract is
     * established, so the snapshot describes the same objects the guest will
     * use.  Both builders are the runtime's canonical constructors; the
     * harness only supplies the KPCR/KPRCB it already owns. */
    static LWK_LOADED_MODULE_LIST env_module_list;
    static LWK_KERNEL_EXECUTION_CONTEXT env_thread_context;
    int env_module_list_ready = 0;
    int env_thread_ready = 0;
    if (loader_ready) {
        if (lwk_driver_entry_build_module_list(loader_objects, "vgk.sys",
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
        env_profile.cpu.rip = image->guest_entry_point;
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
            env_snapshot_write(env_snapshot, driver, loader_objects,
                               env_module_list_ready ? &env_module_list : NULL,
                               env_thread_ready ? &env_thread_context : NULL,
                               g_driver_object_guest, image->guest_base,
                               image->image_size);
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

}

int lwk_harness_run_fidelity_probes(PE_IMAGE* image) {
        const char* skip_probes_env = getenv("LWK_SKIP_TARGET_FIDELITY_PROBES");
        int skip_target_probes = skip_probes_env && *skip_probes_env &&
                                 strcmp(skip_probes_env, "0") != 0;
        if (!skip_target_probes) {
            exercise_target_guest_code_cpu();
            exercise_target_guest_image_cpu(image);
            exercise_divergent_rip_relative_identity();
            exercise_shared_image_alias_identity();
            if (exercise_guest_pool_memory() != 0) {
                fprintf(stderr, "guest pool read/write probe failed\n");
                return -1;
            }
        }
        if (lwk_address_mode_is_strict()) {
            LwkAddressSpaceMetrics probe_metrics;
            lwk_address_space_metrics(&probe_metrics);
            if (probe_metrics.legacy_register_rewrite_fallbacks != 0) {
                fprintf(stderr, "strict probe used register rewrite fallback\n");
                return -1;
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
    return 0;
}

void lwk_harness_print_reports(NTSTATUS status, int crashed) {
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
}

void lwk_harness_cleanup_runtime(struct sigaction* old_segv,
                                 struct sigaction* old_trap,
                                 DRIVER_OBJECT* driver) {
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
    teardown_guest_entry_arguments(driver);
    cleanup_runtime(old_segv, old_trap);

}

#endif /* !_WIN32 */

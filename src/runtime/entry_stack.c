#include "runtime/lwk_runtime_internal.h"
#include "nt/backends/unicorn_backend.h"
#include "nt/cpuid_emulation.h"
#include "nt/processor_control_region.h"
#include "runtime/breakpoints.h"
#include "runtime/diagnostic_hooks.h"
#include "runtime/entry_stack.h"
#include "runtime/mutations.h"
#include "runtime/native_backend.h"
#include "runtime/predicate_capture.h"
#include "runtime/runtime_state.h"
#include "runtime/snapshots.h"
#include "runtime/trace_control.h"
#include "runtime/trace_state.h"
#include "runtime/watchpoints.h"
#include "runtime/x86_decode.h"
#include "trace/rktrace.h"

#ifndef _WIN32

/* ------------------------------------------------------------------------- */
/* Clean DriverEntry stack                                                    */
/* ------------------------------------------------------------------------- */

ucontext_t g_main_context;
NTSTATUS g_driver_status = STATUS_ACCESS_VIOLATION;

MEM_DECODE decode_memory_operand(uintptr_t rip,
                                        const uint8_t* bytes,
                                        PREFIX_INFO prefix,
                                        size_t opcode_length,
                                        size_t immediate_length,
                                        const GPR_SNAPSHOT* regs);

void intervene_gap_load(const GPR_SNAPSHOT* regs) {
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

void intervene_state_bit62(const GPR_SNAPSHOT* regs) {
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

void intervene_reducer_inputs(const GPR_SNAPSHOT* regs) {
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

void stack_write_trace_enable(void) {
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

int stack_write_address(uintptr_t ea) {
    if (!g_stack_write_trace_enabled) return 0;
    uintptr_t page = g_critical_ea & ~(uintptr_t)0xFFF;
    return ea >= page && ea < page + 0x1000;
}

void stack_write_trace_print(const STACK_WRITE_EVENT* event) {
    if (!event) return;
    fprintf(stderr, "[STACK_WRITE] seq=%" PRIu64
                    " rip=0x%016" PRIXPTR " ea=0x%016" PRIXPTR
                    " rsp=0x%016" PRIXPTR " old=0x%016" PRIX64
                    " new=0x%016" PRIX64 " width=%u kind=%s\n",
            event->sequence, event->rip, event->ea, event->rsp,
            event->old_value, event->new_value, event->width,
            event->access_kind == 1 ? "STORE" : "RMW_OR_UNKNOWN");
}

void stack_snapshot_capture(unsigned phase, const char* name) {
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

int stack_snapshot_value(unsigned phase, uintptr_t ea, uint64_t* value) {
    if (phase >= STACK_SNAPSHOT_COUNT || !value || !g_stack_snapshots[phase] ||
        ea < g_stack_snapshot_base ||
        ea > g_stack_snapshot_base + g_stack_snapshot_size - sizeof(uint64_t))
        return 0;
    memcpy(value, g_stack_snapshots[phase] + (ea - g_stack_snapshot_base),
           sizeof(*value));
    return 1;
}

void stack_snapshot_print_critical(void) {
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

__attribute__((noinline)) void apply_slot_160_mutation(uintptr_t slot_160_ea,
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



int call_driver_entry_on_clean_stack(PDRIVER_INITIALIZE entry,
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

void destroy_driver_stack(void) {
    if (!g_driver_stack) return;
    (void)lwk_guest_stack_audit_host_leaks(&g_guest_stack);
    stack_write_trace_disable();
    stack_snapshot_destroy();
    (void)lwk_guest_return_gate_destroy(&g_native_gate);
    (void)lwk_guest_stack_destroy(&g_guest_stack);
    g_driver_stack = NULL;
}

void clear_trace_flag(void) {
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

void cleanup_runtime(struct sigaction* old_segv,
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
#ifdef LWK_HAVE_UNICORN
    lwk_unicorn_backend_cleanup();
#endif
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



#ifndef _WIN32

uint64_t g_last_binding_guest_va;

int g_last_binding_rax_reported;


int setup_guest_entry_arguments(DRIVER_OBJECT* host_driver,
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


void teardown_guest_entry_arguments(DRIVER_OBJECT* host_driver) {
#ifndef _WIN32
    if (!g_entry_argument_host_map) return;
    memcpy(host_driver, g_entry_argument_host_map, sizeof(*host_driver));
    lwk_driver_entry_free_object(&g_entry_argument_object);
    g_entry_argument_host_map = NULL;
#else
    (void)host_driver;
#endif
}

#endif /* !_WIN32 */

#endif /* !_WIN32 */

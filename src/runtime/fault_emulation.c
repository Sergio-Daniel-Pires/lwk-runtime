#include "runtime/lwk_runtime_internal.h"
#include "nt/guest_address_profile.h"
#include "nt/processor_control_region.h"
#include "runtime/fault_emulation.h"
#include "runtime/runtime_state.h"
#include "runtime/trace_state.h"

#ifndef _WIN32

/* ------------------------------------------------------------------------- */
/* Fault redirection                                                         */
/* ------------------------------------------------------------------------- */

int redirect_legacy_image_fault(siginfo_t* info, ucontext_t* ctx) {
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


int fault_tx_trace_enabled(void) {
    return getenv("LWK_FAULT_TX_TRACE") != NULL;
}


volatile sig_atomic_t g_fault_tx_active;

volatile sig_atomic_t g_fault_tx_count;


int fault_tx_is_target_rip(uintptr_t rip);


int fault_tx_begin(uintptr_t rip) {
    if (!fault_tx_trace_enabled() || !fault_tx_is_target_rip(rip)) return 0;
    if (g_fault_tx_count >= 16) return 0;
    ++g_fault_tx_count;
    g_fault_tx_active = 1;
    return 1;
}


int fault_tx_is_target_rip(uintptr_t rip) {
    return rip == g_image_base + UINT64_C(0x2D00088) ||
           rip == g_image_base + UINT64_C(0x2D2A0A9) ||
           rip == g_image_base + UINT64_C(0x2D2A0B1);
}


void fault_tx_dump_code(void) {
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


void fault_tx_log_mapping(const char* phase, uint64_t guest, size_t width,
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


uint64_t g_priv_reg_emulations;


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
    if (lwk_diagnostic_trace_enabled() && g_priv_reg_emulations <= 8)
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


uint64_t g_priv_io_emulations;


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


uint64_t g_priv_flags_emulations;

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
    if (lwk_diagnostic_trace_enabled() && g_priv_flags_emulations <= 8)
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


int emulate_guest_memory_fault(siginfo_t* info, ucontext_t* ctx) {
    greg_t* regs = ctx->uc_mcontext.gregs;
    if (emulate_guest_software_interrupt(info, ctx)) return 1;
    if (emulate_privileged_register(ctx)) return 1;
    if (emulate_privileged_io_instruction(info, ctx)) return 1;
    if (emulate_privileged_flags_instruction(info, ctx)) return 1;
    if (emulate_guest_msr(info, ctx)) return 1;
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
        if (lwk_diagnostic_trace_enabled() && g_sse_memory_emulations <= 8)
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



GUEST_REGISTER_RESTORE g_guest_register_restores[16];

volatile sig_atomic_t g_guest_register_restore_count = 0;

volatile uintptr_t g_guest_register_restore_origin_rip = 0;

volatile sig_atomic_t g_guest_register_restore_generation = 0;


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


void restore_redirected_guest_registers(greg_t* raw,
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


int redirect_guest_pointer_fault(siginfo_t* info, ucontext_t* ctx) {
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


int exercise_guest_pool_memory(void) {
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

#endif /* !_WIN32 */

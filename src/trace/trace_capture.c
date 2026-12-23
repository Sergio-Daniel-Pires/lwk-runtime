#include "runtime/lwk_runtime_internal.h"

#ifndef _WIN32

/* ------------------------------------------------------------------------- */
/* Small x86-64 decoder                                                       */
/* ------------------------------------------------------------------------- */

void intervene_gap_load(const GPR_SNAPSHOT* regs);
void intervene_state_bit62(const GPR_SNAPSHOT* regs);
void intervene_reducer_inputs(const GPR_SNAPSHOT* regs);

int trace_rip_is_plausible(uintptr_t rip) {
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


/* Scope for the retired-instruction decode: set for the duration of the
 * per-step audit block, NULL everywhere else. */
const uint8_t* g_step_instruction_bytes = NULL;
uintptr_t g_step_instruction_rip = 0;

void copy_instruction_bytes(uintptr_t rip, uint8_t out[BYTE_SNAPSHOT]) {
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

PREFIX_INFO parse_prefixes(const uint8_t* p) {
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

int32_t load_i32(const uint8_t* p) {
    int32_t value;
    memcpy(&value, p, sizeof(value));
    return value;
}

uint32_t load_u32(const uint8_t* p) {
    uint32_t value;
    memcpy(&value, p, sizeof(value));
    return value;
}

MEM_DECODE decode_memory_operand(uintptr_t rip,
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

unsigned operand_width(PREFIX_INFO prefix, unsigned default_width) {
    if (prefix.operand_16) return 2;
    if (prefix.rex & 0x08u) return 8;
    return default_width;
}

int decode_memory_store(uintptr_t rip,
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

void audit_single_step_memory_operand(const GPR_SNAPSHOT* regs) {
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

int d49_rip_log_enabled(void) {
    /* Consulted once per retired instruction; latch the env result. */
    static int enabled = -1;
    if (enabled < 0) {
        const char* value = getenv("LWK_D49_RIP_LOG");
        enabled = value && value[0] && strcmp(value, "0") != 0;
    }
    return enabled;
}

int stack_snapshot_value(unsigned phase, uintptr_t ea, uint64_t* value);
int d49_root_rip(uintptr_t rip, uintptr_t* offset_out) {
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

void log_d49_root_rip(const GPR_SNAPSHOT* regs) {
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

unsigned gs_audit_width(const uint8_t* bytes, PREFIX_INFO prefix,
                               uint8_t opcode) {
    if (opcode == 0x8A || opcode == 0x88) return 1;
    if (opcode == 0x0F && (bytes[prefix.length + 1] == 0xB6 ||
                           bytes[prefix.length + 1] == 0xBE)) return 1;
    if (opcode == 0x0F && (bytes[prefix.length + 1] == 0xB7 ||
                           bytes[prefix.length + 1] == 0xBF)) return 2;
    return operand_width(prefix, 4);
}

void record_gs_access(const GPR_SNAPSHOT* regs) {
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

void record_gs_derived_access(const GPR_SNAPSHOT* regs,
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

int decode_mov_memory_read(uintptr_t rip,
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

void audit_iat_access(uintptr_t rip, const GPR_SNAPSHOT* regs) {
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

REG_WRITE_DECODE decode_register_writer(uintptr_t rip,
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

void append_mem_write(MEM_WRITE_EVENT event) {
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

void append_reg_event(REG_EVENT event) {
    event.sequence = ++g_sequence;
    g_reg_events[g_reg_event_count % REG_EVENT_RING_SIZE] = event;
    ++g_reg_event_count;
}

void append_branch(BRANCH_EVENT event) {
    event.sequence = ++g_sequence;
    g_branches[g_branch_count % BRANCH_RING_SIZE] = event;
    ++g_branch_count;
}

void append_zf_write(ZF_WRITE_EVENT event) {
    event.sequence = ++g_sequence;
    event.step = g_p33_step;
    g_zf_writes[g_zf_write_count % ZF_WRITE_RING_SIZE] = event;
    ++g_zf_write_count;
}

int opcode_writes_zf(const uint8_t* bytes) {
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

void decode_zf_operands(uintptr_t rip,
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

void record_zf_writer(uintptr_t rip,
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

const ZF_WRITE_EVENT* last_zf_writer(void) {
    if (!g_zf_write_count) return NULL;
    return &g_zf_writes[(g_zf_write_count - 1) % ZF_WRITE_RING_SIZE];
}

void capture_gate_before(const GPR_SNAPSHOT* current) {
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

void capture_gate_slot(const GPR_SNAPSHOT* current) {
    if (!g_pending_gate) return;
    g_pending_gate->after = *current;
    g_pending_gate->slot_638 = g_pending_gate->after.gpr[1];
    g_pending_gate->slot_valid = 1;
}

void capture_gate_dispatcher(const GPR_SNAPSHOT* current) {
    if (!g_pending_gate) return;
    g_pending_gate->dispatcher_target = current->gpr[9];
    g_pending_gate->dispatcher_valid = 1;
    g_pending_gate = NULL;
}

int intervals_overlap(uintptr_t a, size_t a_size,
                             uintptr_t b, size_t b_size) {
    uintptr_t a_end = a + a_size;
    uintptr_t b_end = b + b_size;
    return a < b_end && b < a_end;
}

int find_last_writer(uintptr_t ea, size_t width, MEM_WRITE_EVENT* out) {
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

void record_register_changes(uintptr_t writer_rip,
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

void record_control_transfer(uintptr_t from,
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

void observe_return_address_data(const GPR_SNAPSHOT* regs) {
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

void observe_entry_pointer_provenance(const GPR_SNAPSHOT* regs) {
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

void observe_entry_memory_access(const GPR_SNAPSHOT* regs) {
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

int instruction_materializes_pointer(uintptr_t rip) {
    uint64_t prof = STEP_PROFILE_BEGIN();
    uint8_t bytes[BYTE_SNAPSHOT];
    copy_instruction_bytes(rip, bytes);
    PREFIX_INFO prefix = parse_prefixes(bytes);
    uint8_t opcode = bytes[prefix.length];
    STEP_PROFILE_END(STEP_PROFILE_MATERIALIZE_PART, prof);
    return opcode == 0x8D || opcode == 0x8A || opcode == 0x8B ||
           opcode == 0xFF || opcode == 0xE8;
}


#endif /* !_WIN32 */

#include "runtime/lwk_runtime_internal.h"
#include "nt/processor_control_region.h"
#include "runtime/predicate_capture.h"
#include "runtime/runtime_state.h"
#include "runtime/snapshots.h"
#include "runtime/trace_state.h"
#include "runtime/x86_decode.h"

#ifndef _WIN32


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


static int32_t load_i32(const uint8_t* p) {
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

#endif /* !_WIN32 */

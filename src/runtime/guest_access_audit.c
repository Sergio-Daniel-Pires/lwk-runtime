#include "runtime/lwk_runtime_internal.h"
#include "runtime/diagnostic_hooks.h"
#include "runtime/entry_stack.h"
#include "runtime/guest_access_audit.h"
#include "runtime/predicate_capture.h"
#include "runtime/runtime_state.h"
#include "runtime/trace_state.h"
#include "runtime/x86_decode.h"
#include "trace/provenance.h"

#ifndef _WIN32

/* ------------------------------------------------------------------------- */
/* Small x86-64 decoder                                                       */
/* ------------------------------------------------------------------------- */

void intervene_gap_load(const GPR_SNAPSHOT* regs);

void intervene_state_bit62(const GPR_SNAPSHOT* regs);

void intervene_reducer_inputs(const GPR_SNAPSHOT* regs);


static int d49_rip_log_enabled(void) {
    /* Consulted once per retired instruction; latch the env result. */
    static int enabled = -1;
    if (enabled < 0) {
        const char* value = getenv("LWK_D49_RIP_LOG");
        enabled = value && value[0] && strcmp(value, "0") != 0;
    }
    return enabled;
}


int stack_snapshot_value(unsigned phase, uintptr_t ea, uint64_t* value);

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


static unsigned gs_audit_width(const uint8_t* bytes, PREFIX_INFO prefix,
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

#endif /* !_WIN32 */

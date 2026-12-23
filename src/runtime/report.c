#include "runtime/lwk_runtime_internal.h"
#include "nt/kuser_shared_data.h"
#include "runtime/diagnostic_hooks.h"
#include "runtime/fault_emulation.h"
#include "runtime/predicate_capture.h"
#include "runtime/report.h"
#include "runtime/runtime_state.h"
#include "runtime/trace_state.h"
#include "trace/provenance.h"
#include "trace/rktrace.h"

#ifndef _WIN32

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

void print_state_watch_report(void) {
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

void print_frame_return_breakpoint_report(void) {
    fprintf(stderr, "\n=== FRAME RETURN HWBP 5->1 ===\n");
    for (unsigned i = 0; i < g_frame_return_bp_count; ++i)
        fprintf(stderr, "frame=%u rip=0x%016" PRIXPTR " hits=%u\n",
                g_frame_return_bps[i].frame_id, g_frame_return_bps[i].address,
                g_frame_return_bps[i].hits);
}

void print_cmov_sink_probe_report(void) {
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

void print_state_snapshot_report(void) {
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

void print_register_provenance(const MEM_WRITE_EVENT* writer);

static int identity_id(const uint64_t* keys, const int* ids, uint64_t key) {
    if (!key) return -1;
    size_t slot = (size_t)((key >> 4) % 2048);
    for (size_t n = 0; n < 2048 && keys[slot]; n++) {
        if (keys[slot] == key) return ids[slot];
        slot = (slot + 1) % 2048;
    }
    return -1;
}

void print_import_pointer_uses(void) {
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

void print_iat_access_report(void) {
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

void print_candidate_value_report(void) {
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

void print_report(NTSTATUS status, int crashed) {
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


#endif /* !_WIN32 */

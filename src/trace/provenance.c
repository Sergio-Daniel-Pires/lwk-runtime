#include "runtime/lwk_runtime_internal.h"
#include "runtime/runtime_state.h"
#include "runtime/trace_state.h"
#include "runtime/x86_decode.h"
#include "trace/provenance.h"
#include "trace/rktrace.h"

#ifndef _WIN32


void rktrace_open(const PE_IMAGE* image) {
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


PE_IMPORT_AUDIT_REPORT g_identity_report;

uint64_t g_rtl_pc_iat_rva;



IAT_ACCESS_COUNTER g_iat_access[IMPORT_AUDIT_MAX_IDENTITIES];


const IMPORT_POINTER_IDENTITY* find_import_pointer_identity(uint64_t value) {
    for (int i = 0; i < g_identity_report.PointerIdentityCount; i++) {
        const IMPORT_POINTER_IDENTITY* item = &g_identity_report.PointerIdentities[i];
        if ((uintptr_t)value == item->HostTarget)
            return item;
    }
    return NULL;
}


int find_import_iat_rva(const char* dll_name, const char* symbol_name,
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


int find_iat_slot(uintptr_t ea) {
    for (int i = 0; i < g_identity_report.PointerIdentityCount; i++) {
        uintptr_t slot = g_image_base + g_identity_report.PointerIdentities[i].IatRva;
        if (ea >= slot && ea < slot + sizeof(uint64_t)) return i;
    }
    return -1;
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


static int intervals_overlap(uintptr_t a, size_t a_size,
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

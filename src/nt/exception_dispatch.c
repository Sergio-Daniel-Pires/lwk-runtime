#include "nt/exception_dispatch.h"
#include "nt/c_specific_handler.h"
#include "nt/guest_module_registry.h"
#include "driver/log.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static void unwind_frame_diagnostic(unsigned depth, const LWK_AMD64_CONTEXT* c,
                                    const LWK_RUNTIME_FUNCTION* f,
                                    LWK_UNWIND_RESULT result) {
    if (!lwk_unwind_diagnostic_enabled()) return;
    LWK_MODULE module;
    memset(&module, 0, sizeof(module));
    (void)lwk_guest_module_get(0, &module);
    for (size_t i = 0; i < lwk_guest_module_count(); ++i) {
        LWK_MODULE candidate;
        if (lwk_guest_module_get(i, &candidate) == 0 &&
            c->rip >= candidate.guest_base && c->rip - candidate.guest_base < candidate.guest_size) {
            module = candidate;
            break;
        }
    }
    uint64_t rva = module.guest_base && c->rip >= module.guest_base ? c->rip - module.guest_base : 0;
    uint8_t bytes[32] = {0};
    (void)lwk_guest_read(c->rip, bytes, sizeof(bytes));
    uint8_t unwind_header[4] = {0};
    unsigned version = 0, flags = 0, prolog = 0, count = 0;
    if (f->unwind_info_address &&
        lwk_guest_read(f->module_base + f->unwind_info_address, unwind_header, 4) == STATUS_SUCCESS) {
        version = unwind_header[0] & 7u;
        flags = unwind_header[0] >> 3;
        prolog = unwind_header[1];
        count = unwind_header[2];
    }
    fprintf(stderr, "[UNWIND_FRAME] depth=%u pc=0x%016" PRIx64 " rsp=0x%016" PRIx64
             " module=%s rva=0x%llx result=%d reason=%s begin=0x%x end=0x%x"
             " unwind=0x%x version=%u flags=0x%x prolog=%u count=%u code_offset=0x%x",
             depth, c->rip, c->rsp, module.name[0] ? module.name : "<none>",
             (unsigned long long)rva, result, lwk_unwind_failure_reason_string(lwk_unwind_failure_reason(result)),
             f->begin_address, f->end_address, f->unwind_info_address,
             version, flags, prolog, count,
             f->begin_address && rva >= f->begin_address ? (unsigned)(rva - f->begin_address) : 0u);
    fprintf(stderr, "[UNWIND_BYTES] pc=0x%016" PRIx64 " bytes=%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x",
             c->rip, bytes[0],bytes[1],bytes[2],bytes[3],bytes[4],bytes[5],bytes[6],bytes[7],
             bytes[8],bytes[9],bytes[10],bytes[11],bytes[12],bytes[13],bytes[14],bytes[15],
             bytes[16],bytes[17],bytes[18],bytes[19],bytes[20],bytes[21],bytes[22],bytes[23],
             bytes[24],bytes[25],bytes[26],bytes[27],bytes[28],bytes[29],bytes[30],bytes[31]);
    for (unsigned i = 0; i < 8; ++i) {
        uint64_t value = 0;
        if (!lwk_guest_read_u64(c->rsp + i * 8, &value)) value = UINT64_MAX;
        fprintf(stderr, "[UNWIND_STACK] depth=%u slot=%u address=0x%016" PRIx64 " value=0x%016" PRIx64,
                 depth, i, c->rsp + i * 8, value);
    }
    if (f->unwind_info_address) {
        uint8_t header[4] = {0};
        if (lwk_guest_read(f->module_base + f->unwind_info_address, header, sizeof(header)) == STATUS_SUCCESS) {
            unsigned count = header[2];
            for (unsigned slot = 0; slot < count; ++slot) {
                uint8_t code[2] = {0};
                if (lwk_guest_read(f->module_base + f->unwind_info_address + 4 + slot * 2, code, 2) != STATUS_SUCCESS) break;
                fprintf(stderr, "[UNWIND_CODE] depth=%u slot=%u offset=0x%x op=%u info=%u",
                         depth, slot, code[0], code[1] & 0xf, code[1] >> 4);
            }
        }
    }
}

static int caller_is_sane(const LWK_AMD64_CONTEXT* current, const LWK_AMD64_CONTEXT* next) {
    uint64_t ignored;
    if (!next->rip || !lwk_guest_module_find_base(next->rip)) return 0;
    if (!next->rsp || next->rsp < current->rsp || (next->rsp & 7u) != 0) return 0;
    return lwk_guest_read_u64(next->rsp, &ignored);
}
LWK_EXCEPTION_DISPATCH_RESULT lwk_exception_dispatch(const LWK_GUEST_EXCEPTION* e,
                                                      const LWK_AMD64_CONTEXT* c,
                                                      LWK_AMD64_CONTEXT* u, uint64_t* frame) {
    if (!e || !c || !u) return LWK_EXCEPTION_DISPATCH_SEARCH;
    LWK_AMD64_CONTEXT current = *c;
    *u = *c;
    LWK_UNWIND_FAILURE_REASON first_failure = LWK_UNWIND_FAILURE_NONE;
    for (unsigned depth = 0; depth < 128; ++depth) {
        if (!current.rip) break;
        LWK_RUNTIME_FUNCTION f;
        LWK_UNWIND_RESULT lookup = lwk_amd64_lookup_function_entry(current.rip, &f);
        unwind_frame_diagnostic(depth, &current, &f, lookup);
        if (lookup != LWK_UNWIND_OK && lookup != LWK_UNWIND_NOT_FOUND) {
            first_failure = lwk_unwind_failure_reason(lookup);
            if (lwk_unwind_diagnostic_enabled())
                fprintf(stderr, "[UNWIND_FAIL] stage=lookup depth=%u rip=0x%016" PRIx64 " result=%d reason=%s\n",
                        depth, current.rip, lookup, lwk_unwind_failure_reason_string(first_failure));
            LOG_WARN("guest exception frame=%u lookup failed rip=0x%llx result=%d",
                     depth, (unsigned long long)current.rip, lookup);
            LOG_WARN("[UNWIND_FIRST_FAILURE] depth=%u reason=%s result=%d",
                     depth, lwk_unwind_failure_reason_string(first_failure), lookup);
            return lookup == LWK_UNWIND_UNSUPPORTED ? LWK_EXCEPTION_DISPATCH_UNSUPPORTED : LWK_EXCEPTION_DISPATCH_SEARCH;
        }
        LWK_AMD64_CONTEXT next;
        uint64_t next_frame = 0;
        LWK_UNWIND_RESULT unwound = lwk_amd64_unwind_guest(current.rip, &current, &next,
                                                            &f, &next_frame);
        unwind_frame_diagnostic(depth, &current, &f, unwound);
        if (unwound != LWK_UNWIND_OK) {
            LOG_WARN("guest exception frame=%u unwind failed rip=0x%llx result=%d",
                     depth, (unsigned long long)current.rip, unwound);
            first_failure = lwk_unwind_failure_reason(unwound);
            if (lwk_unwind_diagnostic_enabled())
                fprintf(stderr, "[UNWIND_FAIL] stage=unwind depth=%u rip=0x%016" PRIx64 " result=%d reason=%s\n",
                        depth, current.rip, unwound, lwk_unwind_failure_reason_string(first_failure));
            LOG_WARN("[UNWIND_FIRST_FAILURE] depth=%u reason=%s result=%d",
                     depth, lwk_unwind_failure_reason_string(first_failure), unwound);
            return unwound == LWK_UNWIND_UNSUPPORTED ? LWK_EXCEPTION_DISPATCH_UNSUPPORTED : LWK_EXCEPTION_DISPATCH_SEARCH;
        }
        LOG_DEBUG("guest exception frame=%u rip=0x%llx function=%s establisher=0x%llx",
                  depth, (unsigned long long)current.rip,
                  lookup == LWK_UNWIND_NOT_FOUND ? "leaf" : "pdata",
                  (unsigned long long)next_frame);
        if (lwk_unwind_diagnostic_enabled())
            fprintf(stderr, "[UNWIND_STEP] depth=%u from=0x%016" PRIx64 "/0x%016" PRIx64
                    " to=0x%016" PRIx64 "/0x%016" PRIx64 " kind=%s flags=0x%x\n",
                    depth, current.rip, current.rsp, next.rip, next.rsp,
                    lookup == LWK_UNWIND_NOT_FOUND ? "leaf" : "pdata",
                    f.unwind_flags);
        if (lookup == LWK_UNWIND_OK && !f.epilog_unwound && (f.unwind_flags & 3u)) {
            LOG_INFO("guest exception handler frame=%u unwind_rva=0x%x flags=0x%x",
                     depth, f.unwind_info_address, f.unwind_flags);
            LWK_AMD64_CONTEXT handler_live = *c;
            LWK_C_HANDLER_RESULT h = lwk_c_specific_handler_dispatch(
                &f, c, &current, &next, next_frame, e, &handler_live);
            if (h == LWK_C_HANDLER_UNSUPPORTED) {
                if (lwk_unwind_diagnostic_enabled())
                    fprintf(stderr, "[UNWIND_FAIL] stage=c-handler depth=%u rip=0x%016" PRIx64 " reason=unsupported\n",
                            depth, current.rip);
                return LWK_EXCEPTION_DISPATCH_UNSUPPORTED;
            }
            if (h == LWK_C_HANDLER_CONTINUE_EXECUTION || h == LWK_C_HANDLER_EXECUTE_HANDLER) {
                *u = handler_live;
                if (frame) *frame = next_frame;
                return LWK_EXCEPTION_DISPATCH_CONTINUE_EXECUTION;
            }
        }
        if (!caller_is_sane(&current, &next)) {
            first_failure = LWK_UNWIND_FAILURE_CALLER_RIP;
            if (lwk_unwind_diagnostic_enabled())
                fprintf(stderr, "[UNWIND_FAIL] stage=caller-sane depth=%u caller_rip=0x%016" PRIx64
                        " caller_rsp=0x%016" PRIx64 "\n", depth, next.rip, next.rsp);
            LOG_WARN("[UNWIND_FIRST_FAILURE] depth=%u reason=%s caller_rip=0x%016" PRIx64
                     " caller_rsp=0x%016" PRIx64, depth,
                     lwk_unwind_failure_reason_string(first_failure), next.rip, next.rsp);
            return LWK_EXCEPTION_DISPATCH_UNSUPPORTED;
        }
        if (next.rip == current.rip) break;
        current = next;
    }
    return LWK_EXCEPTION_DISPATCH_SEARCH;
}

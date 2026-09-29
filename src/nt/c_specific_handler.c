#include "nt/c_specific_handler.h"
#include "nt/guest_module_registry.h"
#include "nt/page_provider.h"
#include "runtime/address_space.h"
#include "driver/log.h"
#include "pe/pe_format.h"
#include "pe/pe_loader.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <sys/mman.h>
#endif

static uint64_t g_scratch_next = UINT64_C(0x00007fff00000000);
static volatile LWK_HANDLER_DIAGNOSTIC g_handler_diag;

int lwk_handler_diagnostic_snapshot(LWK_HANDLER_DIAGNOSTIC* out) {
    if (!out) return -1;
    *out = g_handler_diag;
    return out->active ? 1 : 0;
}

static const char* handler_section(const LWK_MODULE* module, uint64_t guest_va) {
    static char name[9];
    if (!module || !module->image || !module->image->base_address || guest_va < module->guest_base)
        return "<none>";
    const PE_IMAGE* image = module->image;
    const DOS_HEADER* dos = (const DOS_HEADER*)image->base_address;
    if (dos->e_lfanew < 0 || (uint64_t)dos->e_lfanew + sizeof(NT_HEADERS64) > image->image_size)
        return "<bad-image>";
    const NT_HEADERS64* nt = (const NT_HEADERS64*)((const uint8_t*)image->base_address + dos->e_lfanew);
    const SECTION_HEADER* sections = (const SECTION_HEADER*)((const uint8_t*)nt + sizeof(uint32_t) +
        sizeof(FILE_HEADER) + nt->FileHeader.SizeOfOptionalHeader);
    uint64_t rva = guest_va - module->guest_base;
    for (unsigned i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        uint32_t size = sections[i].VirtualSize > sections[i].SizeOfRawData ?
            sections[i].VirtualSize : sections[i].SizeOfRawData;
        if (rva >= sections[i].VirtualAddress && rva - sections[i].VirtualAddress < size) {
            memcpy(name, sections[i].Name, 8);
            name[8] = 0;
            return name;
        }
    }
    return "<no-section>";
}

static void log_handler_bytes(uint64_t handler, const LWK_MODULE* module) {
    uint8_t bytes[48] = {0};
    uint64_t start = handler >= 16 ? handler - 16 : 0;
    int readable = lwk_guest_read(start, bytes, sizeof(bytes)) == STATUS_SUCCESS;
    char text[sizeof(bytes) * 2 + 1];
    for (unsigned i = 0; i < sizeof(bytes); ++i)
        snprintf(text + i * 2, 3, "%02x", bytes[i]);
    text[sizeof(bytes) * 2] = 0;
    fprintf(stderr, "[HANDLER_BYTES] va=0x%016" PRIx64 " start=0x%016" PRIx64
            " readable=%d bytes=%s\n", handler, start, readable, text);
    if (!readable) return;
    if (bytes[16] == 0xff && bytes[17] == 0x25) {
        int32_t disp;
        uint64_t slot, target = 0;
        memcpy(&disp, bytes + 18, sizeof(disp));
        slot = handler + 6 + (int64_t)disp;
        int ok = lwk_guest_read_u64(slot, &target);
        fprintf(stderr, "[HANDLER_THUNK] kind=FF25 va=0x%016" PRIx64
                " slot=0x%016" PRIx64 " target=0x%016" PRIx64
                " read=%d section=%s\n", handler, slot, target, ok,
                handler_section(module, target));
    } else if (bytes[16] == 0xe9) {
        int32_t disp;
        memcpy(&disp, bytes + 17, sizeof(disp));
        uint64_t target = handler + 5 + (int64_t)disp;
        fprintf(stderr, "[HANDLER_THUNK] kind=E9 va=0x%016" PRIx64
                " target=0x%016" PRIx64 " section=%s\n", handler, target,
                handler_section(module, target));
    }
}

static int scratch_alloc(size_t size, uint64_t* guest, void** host) {
    size = (size + 0xfff) & ~((size_t)0xfff);
    if (!size || g_scratch_next > UINT64_MAX - size) return -1;
    void* p;
#ifndef _WIN32
    p = mmap((void*)(uintptr_t)g_scratch_next, size, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (p == MAP_FAILED) p = NULL;
#else
    p = calloc(1, size);
#endif
    if (!p || lwk_address_space_register(g_scratch_next, p, size,
            LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE, LWK_REGION_BUFFER, 0, NULL) != 0) {
        if (p) {
#ifndef _WIN32
            munmap(p, size);
#else
            free(p);
#endif
        }
        return -1;
    }
    for (size_t offset = 0; offset < size; offset += LWK_PAGE_SIZE) {
        LWK_PAGE_INFO page = { g_scratch_next + offset, g_scratch_next + offset,
            LWK_PAGE_PRESENT | LWK_PAGE_WRITE, LWK_PAGE_MODELED, (uint8_t*)p + offset };
        (void)lwk_page_provider_register(&page);
    }
    *guest = g_scratch_next;
    *host = p;
    g_scratch_next += size;
    return 0;
}

static void wire_from_cpu(const LWK_AMD64_CONTEXT* c, LWK_WIN64_CONTEXT* w) {
    memset(w, 0, sizeof(*w));
    w->context_flags = 0x10000f;
    w->eflags = (uint32_t)c->rflags;
    w->dr[0] = c->dr0; w->dr[1] = c->dr1; w->dr[2] = c->dr2; w->dr[3] = c->dr3;
    w->dr[5] = c->dr6; w->dr[4] = c->dr7;
    w->registers.named.rax = c->rax; w->registers.named.rcx = c->rcx;
    w->registers.named.rdx = c->rdx; w->registers.named.rbx = c->rbx;
    w->registers.named.rsp = c->rsp; w->registers.named.rbp = c->rbp;
    w->registers.named.rsi = c->rsi; w->registers.named.rdi = c->rdi;
    w->registers.named.r8 = c->r8; w->registers.named.r9 = c->r9;
    w->registers.named.r10 = c->r10; w->registers.named.r11 = c->r11;
    w->registers.named.r12 = c->r12; w->registers.named.r13 = c->r13;
    w->registers.named.r14 = c->r14; w->registers.named.r15 = c->r15;
    w->rip = c->rip;
    memcpy(w->vector, c->xmm, sizeof(c->xmm));
}

static void cpu_from_wire(const LWK_WIN64_CONTEXT* w, LWK_AMD64_CONTEXT* c) {
    c->rflags = (uint32_t)w->eflags;
    c->dr0 = w->dr[0]; c->dr1 = w->dr[1]; c->dr2 = w->dr[2]; c->dr3 = w->dr[3];
    c->dr6 = w->dr[5]; c->dr7 = w->dr[4];
    c->rax = w->registers.named.rax; c->rcx = w->registers.named.rcx;
    c->rdx = w->registers.named.rdx; c->rbx = w->registers.named.rbx;
    c->rsp = w->registers.named.rsp; c->rbp = w->registers.named.rbp;
    c->rsi = w->registers.named.rsi; c->rdi = w->registers.named.rdi;
    c->r8 = w->registers.named.r8; c->r9 = w->registers.named.r9;
    c->r10 = w->registers.named.r10; c->r11 = w->registers.named.r11;
    c->r12 = w->registers.named.r12; c->r13 = w->registers.named.r13;
    c->r14 = w->registers.named.r14; c->r15 = w->registers.named.r15;
    c->rip = w->rip;
    memcpy(c->xmm, w->vector, sizeof(c->xmm));
}

LWK_C_HANDLER_RESULT lwk_c_specific_handler_dispatch(const LWK_RUNTIME_FUNCTION* f,
        const LWK_AMD64_CONTEXT* exception_context, const LWK_AMD64_CONTEXT* unwind_context,
        uint64_t establisher_frame, const LWK_GUEST_EXCEPTION* e,
        LWK_AMD64_CONTEXT* handler_live_context) {
    if (!f || !(f->unwind_flags & 1u) || !exception_context || !unwind_context || !e || !handler_live_context)
        return LWK_C_HANDLER_CONTINUE_SEARCH;
    void* host_handler = NULL;
    LWK_MODULE module;
    if (lwk_exec_translate(f->handler_guest_va, &host_handler, &module) != 0 || !host_handler)
        return LWK_C_HANDLER_UNSUPPORTED;
    uint64_t handler_data = 0;
    int data_ok = lwk_guest_read_u64(f->handler_data_guest_va, &handler_data) == STATUS_SUCCESS;
    if (lwk_unwind_diagnostic_enabled()) {
        uint8_t field_bytes[4] = {0};
        int field_ok = lwk_guest_read(f->handler_field_guest_va, field_bytes, sizeof(field_bytes)) == STATUS_SUCCESS;
        fprintf(stderr, "[HANDLER_META] frame=0x%016" PRIx64 " image_base=0x%016" PRIx64
                " unwind_info=0x%x count=%u aligned_slots=%u handler_field_va=0x%016" PRIx64
                " raw_handler_rva=0x%08x handler_rva=0x%08x handler_va=0x%016" PRIx64
                " handler_data=0x%016" PRIx64 " data_read=%d field_bytes=%02x%02x%02x%02x field_read=%d section=%s\n",
                establisher_frame, module.guest_base, f->unwind_info_address, f->handler_slots,
                (unsigned)((f->handler_slots + 1) & ~1u), f->handler_field_guest_va,
                f->handler_rva, f->handler_rva, f->handler_guest_va, handler_data, data_ok,
                field_bytes[0], field_bytes[1], field_bytes[2], field_bytes[3], field_ok,
                handler_section(&module, f->handler_guest_va));
        log_handler_bytes(f->handler_guest_va, &module);
    }
    uint64_t er_guest, ctx_guest, dc_guest;
    void *er_host, *ctx_host, *dc_host;
    if (scratch_alloc(sizeof(LWK_WIN64_EXCEPTION_RECORD), &er_guest, &er_host) != 0 ||
        scratch_alloc(sizeof(LWK_WIN64_CONTEXT), &ctx_guest, &ctx_host) != 0 ||
        scratch_alloc(sizeof(LWK_WIN64_DISPATCHER_CONTEXT), &dc_guest, &dc_host) != 0)
        return LWK_C_HANDLER_UNSUPPORTED;
    LWK_WIN64_EXCEPTION_RECORD* er = er_host;
    er->exception_code = e->code == LWK_EXCEPTION_INVALID_ACCESS
        ? (uint32_t)STATUS_ACCESS_VIOLATION : (uint32_t)e->code;
    er->exception_address = e->rip;
    er->number_parameters = e->code == LWK_EXCEPTION_INVALID_ACCESS ? 2 : (e->address ? 1 : 0);
    er->exception_information[0] = e->is_write ? 1 : 0;
    er->exception_information[1] = e->address;
    LWK_WIN64_CONTEXT* wc = ctx_host;
    wire_from_cpu(exception_context, wc);
    LWK_WIN64_DISPATCHER_CONTEXT* dc = dc_host;
    dc->control_pc = exception_context->rip; dc->image_base = module.guest_base;
    dc->function_entry = module.guest_base + f->begin_address;
    dc->establisher_frame = establisher_frame; dc->target_ip = unwind_context->rip;
    dc->context_record = ctx_guest; dc->language_handler = f->handler_guest_va;
    dc->handler_data = f->handler_data_guest_va;
    LWK_GUEST_CALL call = { f->handler_guest_va, er_guest, establisher_frame,
                            ctx_guest, dc_guest, 0, 0, 0 };
    g_handler_diag.handler_guest_va = f->handler_guest_va;
    g_handler_diag.handler_host_va = (uint64_t)(uintptr_t)host_handler;
    g_handler_diag.rcx = call.rcx; g_handler_diag.rdx = call.rdx;
    g_handler_diag.r8 = call.r8; g_handler_diag.r9 = call.r9; g_handler_diag.rsp = call.rsp;
    g_handler_diag.exception_guest = er_guest; g_handler_diag.context_guest = ctx_guest;
    g_handler_diag.dispatcher_guest = dc_guest; g_handler_diag.active = 1;
    fprintf(stderr, "[HANDLER_CALL] guest=0x%016" PRIx64 " host=0x%016" PRIx64
            " rcx=0x%016" PRIx64 " rdx=0x%016" PRIx64 " r8=0x%016" PRIx64
            " r9=0x%016" PRIx64 " rsp=0x%016" PRIx64 " er=0x%016" PRIx64
            " ctx=0x%016" PRIx64 " dc=0x%016" PRIx64 "\n",
            g_handler_diag.handler_guest_va, g_handler_diag.handler_host_va,
            call.rcx, call.rdx, call.r8, call.r9, call.rsp, er_guest, ctx_guest, dc_guest);
    if (lwk_guest_call_msabi(&call) != 0) {
        g_handler_diag.active = 0;
        return LWK_C_HANDLER_UNSUPPORTED;
    }
    g_handler_diag.active = 0;
    if (call.result_rax == 0) {
        cpu_from_wire(wc, handler_live_context);
        return LWK_C_HANDLER_CONTINUE_EXECUTION;
    }
    if (call.result_rax == 1) return LWK_C_HANDLER_CONTINUE_SEARCH;
    LOG_WARN("guest handler returned unsupported disposition=%llu", (unsigned long long)call.result_rax);
    return LWK_C_HANDLER_UNSUPPORTED;
}

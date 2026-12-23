#include "nt/amd64_unwind.h"
#include "nt/guest_module_registry.h"
#include "nt/page_provider.h"
#include "pe/pe_format.h"
#include "pe/pe_loader.h"
#include "driver/log.h"
#include "runtime/address_space.h"
#include "runtime/tsc_control.h"
#ifdef LWK_HAVE_UNICORN
#include "nt/backends/unicorn_backend.h"
#endif
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <signal.h>
#include <ucontext.h>
#endif

static int host_executing_on_signal_stack(void) {
#if defined(__linux__)
    stack_t ss;
    if (sigaltstack(NULL, &ss) != 0) return 0;
    return (ss.ss_flags & SS_ONSTACK) != 0;
#else
    return 0;
#endif
}

static int add_ok(uint64_t a, uint64_t b, uint64_t* out) {
    if (a > UINT64_MAX - b) return 0;
    *out = a + b;
    return 1;
}

int lwk_unwind_diagnostic_enabled(void) {
    const char* value = getenv("LWK_UNWIND_DIAGNOSTIC");
    return value && *value && strcmp(value, "0") != 0;
}

const char* lwk_unwind_failure_reason_string(LWK_UNWIND_FAILURE_REASON reason) {
    switch (reason) {
    case LWK_UNWIND_FAILURE_NONE: return "none";
    case LWK_UNWIND_FAILURE_LOOKUP: return "lookup";
    case LWK_UNWIND_FAILURE_VERSION: return "version";
    case LWK_UNWIND_FAILURE_OPCODE_6: return "opcode-6";
    case LWK_UNWIND_FAILURE_OPCODE_11: return "opcode-11";
    case LWK_UNWIND_FAILURE_OPCODE: return "opcode";
    case LWK_UNWIND_FAILURE_EPILOG_UNSUPPORTED: return "epilog-unsupported";
    case LWK_UNWIND_FAILURE_STACK: return "stack";
    case LWK_UNWIND_FAILURE_CALLER_RIP: return "caller-rip";
    case LWK_UNWIND_FAILURE_CALLER_RSP: return "caller-rsp";
    case LWK_UNWIND_FAILURE_BAD_INFO: return "bad-info";
    }
    return "unknown";
}

LWK_UNWIND_FAILURE_REASON lwk_unwind_failure_reason(LWK_UNWIND_RESULT result) {
    switch (result) {
    case LWK_UNWIND_OK: return LWK_UNWIND_FAILURE_NONE;
    case LWK_UNWIND_NOT_FOUND: return LWK_UNWIND_FAILURE_LOOKUP;
    case LWK_UNWIND_STACK_READ: return LWK_UNWIND_FAILURE_STACK;
    case LWK_UNWIND_UNSUPPORTED: return LWK_UNWIND_FAILURE_OPCODE;
    default: return LWK_UNWIND_FAILURE_BAD_INFO;
    }
}

int lwk_guest_read(uint64_t address, void* out, size_t size) {
    NTSTATUS s = lwk_page_provider_read(address, out, size);
    if (NT_SUCCESS(s)) return s;
    for (size_t i = 0; i < lwk_guest_module_count(); ++i) {
        LWK_MODULE m;
        if (lwk_guest_module_get(i, &m) != 0 || !m.image) continue;
        if (address < m.guest_base || address - m.guest_base >= m.guest_size) continue;
        if (size > m.guest_size - (address - m.guest_base)) return STATUS_ACCESS_VIOLATION;
        const PE_IMAGE* image = m.image;
        if (!image->host_backing || address - m.guest_base >= image->image_size) return STATUS_ACCESS_VIOLATION;
        memcpy(out, (const uint8_t*)image->host_backing + (address - m.guest_base), size);
        return STATUS_SUCCESS;
    }
    /* Kernel stacks and other dynamic guest regions are authoritative in the
     * address-space registry even when they are not mirrored into the modeled
     * page-provider cache (thread stacks are one example).  Unwind and
     * exception dispatch must be able to read them. */
    const void* mapped = lwk_address_space_translate_read(address, size);
    if (mapped) {
        memcpy(out, mapped, size);
        return STATUS_SUCCESS;
    }
    return STATUS_ACCESS_VIOLATION;
}

int lwk_guest_read_u16(uint64_t address, uint16_t* value) {
    return value && lwk_guest_read(address, value, sizeof(*value)) == STATUS_SUCCESS;
}

int lwk_guest_read_u32(uint64_t address, uint32_t* value) {
    return value && lwk_guest_read(address, value, sizeof(*value)) == STATUS_SUCCESS;
}

int lwk_guest_read_u64(uint64_t address, uint64_t* value) {
    return value && lwk_guest_read(address, value, sizeof(*value)) == STATUS_SUCCESS;
}

int lwk_exec_translate(uint64_t guest_pc, void** host_pc, LWK_MODULE* module) {
    if (!host_pc) return -1;
    *host_pc = NULL;
    for (size_t n = 0; n < lwk_guest_module_count(); ++n) {
        LWK_MODULE m;
        if (lwk_guest_module_get(n, &m) != 0 || !m.image || !m.image->host_backing)
            continue;
        const PE_IMAGE* image = m.image;
        if (guest_pc < m.guest_base || guest_pc - m.guest_base >= image->image_size)
            continue;
        const DOS_HEADER* dos = (const DOS_HEADER*)image->base_address;
        if (!dos || dos->e_lfanew < 0 ||
            (uint64_t)dos->e_lfanew + sizeof(NT_HEADERS64) > image->image_size)
            return -1;
        const NT_HEADERS64* nt = (const NT_HEADERS64*)((const uint8_t*)image->base_address + dos->e_lfanew);
        const SECTION_HEADER* sections = (const SECTION_HEADER*)((const uint8_t*)nt + sizeof(uint32_t) +
            sizeof(FILE_HEADER) + nt->FileHeader.SizeOfOptionalHeader);
        uint64_t rva = guest_pc - m.guest_base;
        for (unsigned i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
            uint64_t size = sections[i].VirtualSize > sections[i].SizeOfRawData ?
                sections[i].VirtualSize : sections[i].SizeOfRawData;
            if (!(sections[i].Characteristics & 0x20000000u) || !size ||
                rva < sections[i].VirtualAddress ||
                rva - sections[i].VirtualAddress >= size)
                continue;
            if (rva >= image->image_size) return -1;
            *host_pc = (uint8_t*)image->executable_base + rva;
            if (module) *module = m;
            lwk_address_space_record_code_dispatch(1);
            return 0;
        }
        lwk_address_space_record_code_dispatch(0);
        return -1;
    }
    lwk_address_space_record_code_dispatch(0);
    return -1;
}

typedef uint64_t (*LWK_MS_CALL)(uint64_t, uint64_t, uint64_t, uint64_t)
#if defined(__GNUC__) && !defined(_WIN32)
    __attribute__((ms_abi))
#endif
    ;

#if defined(__x86_64__) && defined(__GNUC__) && !defined(_WIN32)
__attribute__((naked))
static void lwk_msabi_return_gate_entry(void) {
    __asm__ volatile(
        "movq %%rbp, %%rsp\n\t"
        "popq %%rbp\n\t"
        "retq\n\t"
        : : : "memory", "cc");
}

__attribute__((naked))
static uint64_t lwk_msabi_call_with_return_gate(void* fn, uint64_t guest_rsp,
                                                uint64_t a1, uint64_t a2,
                                                uint64_t a3, uint64_t a4,
                                                uint64_t kernel_return_gate) {
    /* SysV entry: rdi=fn, rsi=guest_rsp, rdx=a1, rcx=a2, r8=a3, r9=a4;
     * kernel_return_gate is the 7th argument at 8(%rsp).  The return
     * address left on the guest stack must identify the modeled kernel caller
     * (inside ntoskrnl) rather than the host binding trampoline.  Returning to
     * that gate faults and lwk_guest_call_return_gate_fault() redirects the
     * thread to lwk_msabi_return_gate_entry(), which restores the host frame
     * through rbp. */
    __asm__ volatile(
        "movq 8(%%rsp), %%r11\n\t"
        "pushq %%rbp\n\t"
        "movq %%rsp, %%rbp\n\t"
        "movq %%rdi, %%r10\n\t"
        "movq %%rdx, %%rax\n\t"
        "movq %%rcx, %%rdx\n\t"
        "movq %%rax, %%rcx\n\t"
        "testq %%rsi, %%rsi\n\t"
        "jz 2f\n\t"
        "movq %%rsi, %%rsp\n\t"
        "subq $8, %%rsp\n\t"
        "jmp 3f\n\t"
        "2:\n\t"
        "leaq -0x108(%%rbp), %%rsp\n\t"
        "3:\n\t"
        "movq %%r11, (%%rsp)\n\t"
        "jmp *%%r10\n\t"
        : : : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11",
            "memory", "cc");
}

__attribute__((naked))
static uint64_t lwk_msabi_call_on_stack(void* fn, uint64_t guest_rsp,
                                        uint64_t a1, uint64_t a2,
                                        uint64_t a3, uint64_t a4) {
    /* System V entry: rdi=fn, rsi=guest_rsp, rdx=a1, rcx=a2, r8=a3, r9=a4.
     * Convert the first four arguments to the Windows x64 ABI and run the
     * guest call on the supplied guest stack, restoring the host stack
     * through rbp afterwards. */
    __asm__ volatile(
        "pushq %%rbp\n\t"
        "movq %%rsp, %%rbp\n\t"
        "movq %%rdi, %%r10\n\t"
        "movq %%rdx, %%rax\n\t"
        "movq %%rcx, %%rdx\n\t"
        "movq %%rax, %%rcx\n\t"
        "movq %%rsi, %%rsp\n\t"
        "call *%%r10\n\t"
        "movq %%rbp, %%rsp\n\t"
        "popq %%rbp\n\t"
        "retq\n\t"
        : : : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11",
            "memory", "cc");
}
#endif

static int kernel_return_gate_rva(const PE_IMAGE* image, uint64_t* rva_out) {
    if (!image || !rva_out || !image->base_address ||
        image->image_size < sizeof(DOS_HEADER)) return -1;
    const uint8_t* base = (const uint8_t*)image->base_address;
    const DOS_HEADER* dos = (const DOS_HEADER*)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0 ||
        (size_t)dos->e_lfanew > image->image_size - sizeof(NT_HEADERS64))
        return -1;
    const NT_HEADERS64* nt = (const NT_HEADERS64*)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return -1;
    uint64_t limit = image->image_size;
    if (nt->OptionalHeader.SizeOfImage < limit)
        limit = nt->OptionalHeader.SizeOfImage;
    const SECTION_HEADER* sections = (const SECTION_HEADER*)(
        (const uint8_t*)nt + sizeof(uint32_t) + sizeof(FILE_HEADER) +
        nt->FileHeader.SizeOfOptionalHeader);
    if (getenv("LWK_RETURN_GATE_LOG")) {
        static int cfgdump;
        if (!cfgdump) {
            cfgdump = 1;
            fprintf(stderr, "[LWK_RETURN_GATE_SECS] base=%p e_lfanew=%d nsections=%u"
                            " opt=%u sizeofimg=0x%X limit=0x%llX sec=%p\n",
                    (void*)base, (int)dos->e_lfanew,
                    (unsigned)nt->FileHeader.NumberOfSections,
                    (unsigned)nt->FileHeader.SizeOfOptionalHeader,
                    (unsigned)nt->OptionalHeader.SizeOfImage,
                    (unsigned long long)limit, (void*)sections);
            for (unsigned di = 0; di < nt->FileHeader.NumberOfSections && di < 8; ++di) {
                const SECTION_HEADER* ds = &sections[di];
                fprintf(stderr, "[LWK_RETURN_GATE_SEC] i=%u name=%.8s va=0x%X vs=0x%X rs=0x%X\n",
                        di, ds->Name, (unsigned)ds->VirtualAddress,
                        (unsigned)ds->VirtualSize, (unsigned)ds->SizeOfRawData);
            }
        }
    }
    /* Prefer a page-aligned, unbacked padding section (SizeOfRawData == 0).
     * Such sections are part of the loaded image's SizeOfImage contract but
     * carry no kernel code/data, so a synthetic return gate can live there
     * without changing any image byte. */
    for (unsigned i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        const SECTION_HEADER* section = &sections[i];
        if (section->SizeOfRawData != 0 || section->VirtualSize < 0x1000)
            continue;
        uint64_t rva = section->VirtualAddress;
        if ((rva & 0xFFF) != 0 || rva > limit || limit - rva < 0x1000)
            continue;
        *rva_out = rva;
        return 0;
    }
    /* Fallback: any page inside the executable image is still covered by the
     * module range.  Use the final page so it is unlikely to alias a hot
     * exported entry point. */
    if (limit < 0x2000) return -1;
    *rva_out = (limit - 0x1000) & ~UINT64_C(0xFFF);
    return 0;
}

uint64_t lwk_kernel_return_gate_guest_va(void) {
    LWK_MODULE nt;
    if (lwk_guest_module_find("ntoskrnl.exe", &nt) != 0 || !nt.image ||
        !nt.guest_base)
        return 0;
    uint64_t rva = 0;
    if (kernel_return_gate_rva(nt.image, &rva) != 0) return 0;
    if (getenv("LWK_RETURN_GATE_LOG")) {
        static int logged;
        if (!logged) {
            logged = 1;
            fprintf(stderr, "[LWK_RETURN_GATE_CFG] base=0x%llX guest=0x%016llX"
                            " image_size=0x%zX rva=0x%llX host_base=%p\n",
                    (unsigned long long)nt.guest_base,
                    (unsigned long long)nt.guest_base,
                    nt.image->image_size, (unsigned long long)rva,
                    nt.image->base_address);
        }
    }
    return nt.guest_base + rva;
}

int lwk_guest_call_return_gate_fault(uint64_t guest_rip, uintptr_t* host_rip) {
    if (!guest_rip || !host_rip) return 0;
    uint64_t gate = lwk_kernel_return_gate_guest_va();
    if (!gate || guest_rip != gate) return 0;
#if defined(__x86_64__) && defined(__GNUC__) && !defined(_WIN32)
    *host_rip = (uintptr_t)lwk_msabi_return_gate_entry;
    return 1;
#else
    (void)host_rip;
    return 0;
#endif
}

static int lwk_guest_call_msabi_impl(LWK_GUEST_CALL* call, int allow_unicorn) {
    if (!call) return -1;
    uint8_t opcode[3] = {0};
    if (lwk_guest_read(call->entry, opcode, sizeof(opcode)) == STATUS_SUCCESS) {
        unsigned vector = 0;
        if (opcode[0] == 0xCD) vector = opcode[1];
        else if (opcode[0] == 0x67 && opcode[1] == 0xCD) vector = opcode[2];
        if (vector) {
            LOG_WARN("guest software interrupt intercepted entry=0x%llx vector=0x%x",
                     (unsigned long long)call->entry, vector);
            return -2;
        }
        if (opcode[0] == 0xE4 || opcode[0] == 0xE5 ||
            opcode[0] == 0xE6 || opcode[0] == 0xE7 ||
            opcode[0] == 0xEC || opcode[0] == 0xED ||
            opcode[0] == 0xEE || opcode[0] == 0xEF) {
            LOG_WARN("guest privileged I/O intercepted entry=0x%llx opcode=0x%02x",
                     (unsigned long long)call->entry, opcode[0]);
            return -3;
        }
    }
    void* host_pc = NULL;
    if (lwk_exec_translate(call->entry, &host_pc, NULL) != 0 || !host_pc)
        return -1;
#ifdef LWK_HAVE_UNICORN
    if (allow_unicorn && lwk_unicorn_backend_is_active())
        return lwk_unicorn_guest_call_msabi(call);
#endif
#if defined(__x86_64__) && defined(__GNUC__) && !defined(_WIN32)
    /* A fault-based return gate needs a nested synchronous signal while the
     * guest runs.  Calls issued from inside the LWK signal/exception handler
     * already execute on the alternate stack with SIGSEGV blocked, so a
     * gate fault there would terminate the process instead of reaching the
     * handler.  Keep the direct modeled call for that nested context; the
     * registered guest callbacks (which validate the return address) run in
     * normal thread context and use the kernel-range return gate. */
    uint64_t kernel_gate = host_executing_on_signal_stack()
        ? 0 : lwk_kernel_return_gate_guest_va();
    if (kernel_gate) {
        LWK_TSC_SCOPE tsc_scope;
        if (lwk_tsc_scope_enter(LWK_TSC_DOMAIN_GUEST, &tsc_scope) < 0)
            return -1;
        call->result_rax = lwk_msabi_call_with_return_gate(
            host_pc, call->rsp, call->rcx, call->rdx, call->r8, call->r9,
            kernel_gate);
        if (lwk_tsc_scope_leave(&tsc_scope) != 0) return -1;
        call->return_gate = kernel_gate;
        return 0;
    }
    if (call->rsp) {
        LWK_TSC_SCOPE tsc_scope;
        if (lwk_tsc_scope_enter(LWK_TSC_DOMAIN_GUEST, &tsc_scope) < 0)
            return -1;
        call->result_rax = lwk_msabi_call_on_stack(
            host_pc, call->rsp, call->rcx, call->rdx, call->r8, call->r9);
        if (lwk_tsc_scope_leave(&tsc_scope) != 0) return -1;
        call->return_gate = 0;
        return 0;
    }
#endif
    LWK_MS_CALL fn;
    memcpy(&fn, &host_pc, sizeof(fn));
    /* The compiler creates the Microsoft shadow space on the host stack. */
    if (getenv("LWK_STEP_HOST_CALLOUTS") &&
        strcmp(getenv("LWK_STEP_HOST_CALLOUTS"), "0") == 0) {
#if defined(__x86_64__) && defined(__GNUC__) && !defined(_WIN32)
        LWK_TSC_SCOPE tsc_scope;
        if (lwk_tsc_scope_enter(LWK_TSC_DOMAIN_GUEST, &tsc_scope) < 0)
            return -1;
        uint64_t saved_flags;
        uint64_t atomic_flags;
        __asm__ volatile("pushfq\n\tpopq %0" : "=r"(saved_flags)
                         : : "cc", "memory");
        atomic_flags = saved_flags & ~UINT64_C(0x100);
        __asm__ volatile("pushq %0\n\tpopfq" : : "r"(atomic_flags)
                         : "cc", "memory");
        call->result_rax = fn(call->rcx, call->rdx, call->r8, call->r9);
        __asm__ volatile("pushq %0\n\tpopfq" : : "r"(saved_flags)
                         : "cc", "memory");
        if (lwk_tsc_scope_leave(&tsc_scope) != 0) return -1;
#else
        call->result_rax = fn(call->rcx, call->rdx, call->r8, call->r9);
#endif
    } else {
        LWK_TSC_SCOPE tsc_scope;
        if (lwk_tsc_scope_enter(LWK_TSC_DOMAIN_GUEST, &tsc_scope) < 0)
            return -1;
        call->result_rax = fn(call->rcx, call->rdx, call->r8, call->r9);
        if (lwk_tsc_scope_leave(&tsc_scope) != 0) return -1;
    }
    call->return_gate = 0;
    return 0;
}

int lwk_guest_call_msabi(LWK_GUEST_CALL* call) {
    return lwk_guest_call_msabi_impl(call, 1);
}

int lwk_guest_call_msabi_native(LWK_GUEST_CALL* call) {
    return lwk_guest_call_msabi_impl(call, 0);
}

/* Resolve the effective handler metadata for an UNWIND_INFO.  A fragment
 * with UNW_FLAG_CHAININFO (bit 2) is a secondary descriptor: its own codes
 * apply to the fragment, while the exception/unwind handler flags and the
 * HandlerData pointer live in the chained (primary) descriptor, exactly as
 * RtlVirtualUnwind resolves them.  The current fragment lookup only saw the
 * secondary flags (0x4), so handlers on chained primary entries were lost. */
static LWK_UNWIND_RESULT resolve_unwind_handler(uint64_t module_base,
                                                uint32_t unwind_rva,
                                                LWK_RUNTIME_FUNCTION* out,
                                                unsigned depth) {
    if (depth > 32) return LWK_UNWIND_LOOP;
    uint8_t header[4];
    if (!NT_SUCCESS(lwk_guest_read(module_base + unwind_rva, header, sizeof(header))))
        return LWK_UNWIND_BAD_INFO;
    unsigned flags = header[0] >> 3;
    unsigned count = header[2];
    uint64_t info = module_base + unwind_rva;
    uint64_t field = info + 4 + (((uint64_t)count + 1) & ~1u) * 2;
    if (flags & 4u) {
        uint8_t raw[12];
        if (!NT_SUCCESS(lwk_guest_read(field, raw, sizeof(raw))))
            return LWK_UNWIND_BAD_INFO;
        uint32_t chain_unwind = 0;
        memcpy(&chain_unwind, raw + 8, 4);
        return resolve_unwind_handler(module_base, chain_unwind, out, depth + 1);
    }
    out->unwind_flags = (uint8_t)flags;
    out->handler_guest_va = 0;
    out->handler_data_guest_va = 0;
    out->handler_field_guest_va = 0;
    out->handler_rva = 0;
    out->handler_slots = 0;
    if (!(flags & 3u)) return LWK_UNWIND_OK;
    uint32_t handler_rva = 0;
    if (!lwk_guest_read_u32(field, &handler_rva)) return LWK_UNWIND_BAD_INFO;
    out->handler_guest_va = module_base + handler_rva;
    out->handler_data_guest_va = field + 4;
    out->handler_field_guest_va = field;
    out->handler_rva = handler_rva;
    out->handler_slots = (uint8_t)count;
    return LWK_UNWIND_OK;
}

LWK_UNWIND_RESULT lwk_amd64_lookup_function_entry(uint64_t pc, LWK_RUNTIME_FUNCTION* out) {
    if (!out) return LWK_UNWIND_BAD_INFO;
    memset(out, 0, sizeof(*out));
    for (size_t n = 0; n < lwk_guest_module_count(); ++n) {
        LWK_MODULE m;
        uint32_t rva, size;
        if (lwk_guest_module_get(n, &m) != 0 || !m.image ||
            pc < m.guest_base || pc - m.guest_base >= m.guest_size ||
            pe_resolve_exception_directory(m.image, &rva, &size) != 0) continue;
        uint64_t count = size / 12, low = 0, high = count;
        uint64_t rel = pc - m.guest_base;
        /* IMAGE_RUNTIME_FUNCTION entries are sorted by BeginAddress. */
        while (low < high) {
            uint64_t i = low + (high - low) / 2;
            uint8_t raw[12];
            uint64_t at;
            uint64_t entry_rva;
            if (i > (UINT64_MAX - rva) / 12) return LWK_UNWIND_BAD_IMAGE;
            entry_rva = rva + i * 12;
            if (!add_ok(m.guest_base, entry_rva, &at) || !NT_SUCCESS(lwk_guest_read(at, raw, sizeof(raw))))
                return LWK_UNWIND_BAD_IMAGE;
            uint32_t begin, end, unwind;
            memcpy(&begin, raw, 4); memcpy(&end, raw + 4, 4); memcpy(&unwind, raw + 8, 4);
            if (rel < begin) {
                high = i;
            } else if (rel >= end) {
                low = i + 1;
            } else {
                out->begin_address = begin; out->end_address = end;
                out->unwind_info_address = unwind; out->module_base = m.guest_base;
                out->runtime_function_guest_va = at;
                {
                    LWK_UNWIND_RESULT hr = resolve_unwind_handler(
                        m.guest_base, unwind, out, 0);
                    if (hr != LWK_UNWIND_OK) return hr;
                }
                return LWK_UNWIND_OK;
            }
        }
    }
    return LWK_UNWIND_NOT_FOUND;
}

static int reg_get(LWK_AMD64_CONTEXT* c, unsigned r, uint64_t** p) {
    uint64_t* v[] = {&c->rax,&c->rcx,&c->rdx,&c->rbx,&c->rsp,&c->rbp,&c->rsi,&c->rdi,
                     &c->r8,&c->r9,&c->r10,&c->r11,&c->r12,&c->r13,&c->r14,&c->r15};
    if (r >= 16) return -1;
    *p = v[r];
    return 0;
}
static LWK_UNWIND_RESULT pop64(LWK_AMD64_CONTEXT* c, uint64_t* value) {
    if (!NT_SUCCESS(lwk_guest_read(c->rsp, value, 8))) return LWK_UNWIND_STACK_READ;
    if (!add_ok(c->rsp, 8, &c->rsp)) return LWK_UNWIND_BAD_INFO;
    return LWK_UNWIND_OK;
}

static int epilog_byte(uint64_t pc, unsigned offset, uint8_t* value) {
    return lwk_guest_read(pc + offset, value, 1) == STATUS_SUCCESS;
}

LWK_EPILOG_RESULT lwk_try_unwind_epilog(uint64_t pc,
                                        const LWK_AMD64_CONTEXT* input,
                                        LWK_AMD64_CONTEXT* output) {
    if (!input || !output) return LWK_EPILOG_NOT_EPILOG;
    LWK_AMD64_CONTEXT c = *input;
    unsigned at = 0;
    int recognized = 0;
    for (unsigned instruction = 0; instruction < 32; ++instruction) {
        uint8_t b0, b1, b2, b3, modrm, sib;
        if (!epilog_byte(pc, at, &b0)) return LWK_EPILOG_NOT_EPILOG;
        if (b0 == 0xc3) {
            if (pop64(&c, &c.rip) != LWK_UNWIND_OK) return LWK_EPILOG_RECOGNIZED_UNSUPPORTED;
            *output = c; return LWK_EPILOG_UNWOUND;
        }
        if (b0 == 0xc2) {
            uint16_t adjust;
            if (!epilog_byte(pc, at + 1, &b1) || !epilog_byte(pc, at + 2, &b2))
                return LWK_EPILOG_RECOGNIZED_UNSUPPORTED;
            adjust = (uint16_t)b1 | ((uint16_t)b2 << 8);
            if (pop64(&c, &c.rip) != LWK_UNWIND_OK || !add_ok(c.rsp, adjust, &c.rsp))
                return LWK_EPILOG_RECOGNIZED_UNSUPPORTED;
            *output = c; return LWK_EPILOG_UNWOUND;
        }
        if ((b0 & 0xf8) == 0x58 || (b0 == 0x41 && epilog_byte(pc, at + 1, &b1) &&
                                    (b1 & 0xf8) == 0x58)) {
            unsigned reg = (b0 == 0x41 ? b1 : b0) & 7;
            if (b0 == 0x41) reg += 8;
            uint64_t* dst;
            if (reg_get(&c, reg, &dst) != 0 || pop64(&c, dst) != LWK_UNWIND_OK)
                return LWK_EPILOG_RECOGNIZED_UNSUPPORTED;
            at += b0 == 0x41 ? 2 : 1; recognized = 1; continue;
        }
        if ((b0 == 0x48 || b0 == 0x49) && epilog_byte(pc, at + 1, &b1) &&
            b1 == 0x83 && epilog_byte(pc, at + 2, &b2) && b2 == 0xc4) {
            if (!epilog_byte(pc, at + 3, &b3) || !add_ok(c.rsp, b3, &c.rsp))
                return LWK_EPILOG_RECOGNIZED_UNSUPPORTED;
            at += 4; recognized = 1; continue;
        }
        if ((b0 == 0x48 || b0 == 0x49) && epilog_byte(pc, at + 1, &b1) &&
            b1 == 0x81 && epilog_byte(pc, at + 2, &b2) && b2 == 0xc4) {
            uint32_t amount;
            if (!lwk_guest_read_u32(pc + at + 3, &amount) || !add_ok(c.rsp, amount, &c.rsp))
                return LWK_EPILOG_RECOGNIZED_UNSUPPORTED;
            at += 7; recognized = 1; continue;
        }
        if ((b0 == 0x48 || b0 == 0x49) && epilog_byte(pc, at + 1, &b1) &&
            b1 == 0x8d && epilog_byte(pc, at + 2, &modrm) &&
            ((modrm >> 3) & 7) == 4 && (modrm >> 6) != 3) {
            unsigned mod = modrm >> 6, rm = (modrm & 7) | ((b0 & 1) ? 8 : 0);
            unsigned length = 3; int32_t disp = 0;
            if ((modrm & 7) == 4) {
                if (!epilog_byte(pc, at + length, &sib)) return LWK_EPILOG_NOT_EPILOG;
                if ((sib & 7) == 5 && mod == 0) return LWK_EPILOG_NOT_EPILOG;
                rm = (sib & 7) | ((b0 & 1) ? 8 : 0); ++length;
            }
            if (mod == 1) { if (!epilog_byte(pc, at + length, &b3)) return LWK_EPILOG_NOT_EPILOG; disp = (int8_t)b3; ++length; }
            else if (mod == 2) { if (!lwk_guest_read(pc + at + length, &disp, 4)) return LWK_EPILOG_NOT_EPILOG; length += 4; }
            uint64_t* base;
            if (reg_get(&c, rm, &base) != 0 || (disp < 0 && *base < (uint64_t)-(int64_t)disp) ||
                (disp >= 0 && !add_ok(*base, (uint64_t)disp, &c.rsp)))
                return LWK_EPILOG_RECOGNIZED_UNSUPPORTED;
            if (disp < 0) c.rsp = *base - (uint64_t)(-(int64_t)disp);
            at += length; recognized = 1; continue;
        }
        if (b0 == 0xeb || b0 == 0xe9 || b0 == 0xea || b0 == 0xff || b0 == 0xcf)
            return recognized ? LWK_EPILOG_RECOGNIZED_UNSUPPORTED : LWK_EPILOG_NOT_EPILOG;
        return LWK_EPILOG_NOT_EPILOG;
    }
    return LWK_EPILOG_RECOGNIZED_UNSUPPORTED;
}

typedef struct _UNWIND_OP {
    uint8_t offset, op, info, slots;
    uint32_t operand;
} UNWIND_OP;

static LWK_UNWIND_RESULT unwind_one(const LWK_RUNTIME_FUNCTION* f, uint64_t pc,
                                    LWK_AMD64_CONTEXT* c, uint64_t* frame, unsigned depth) {
    if (depth > 8) return LWK_UNWIND_LOOP;
    uint64_t info = f->module_base + f->unwind_info_address;
    uint8_t head[4];
    if (!NT_SUCCESS(lwk_guest_read(info, head, sizeof(head)))) return LWK_UNWIND_BAD_INFO;
    unsigned version = head[0] & 7, flags = head[0] >> 3, count = head[2], fp = head[3] & 0xf;
    unsigned frame_offset = head[3] >> 4;
    if (version == 0 || count > 255) return LWK_UNWIND_BAD_INFO;
    /* Windows 8.1+ / Windows 11 use version 2/3 unwind info. Version 2 adds
     * UWOP_EPILOG (opcode 6) metadata entries, which are informational for
     * normal unwinding; the prologue unwind operations remain the same. */
    if (version > 3) return LWK_UNWIND_UNSUPPORTED;
    uint64_t rel = pc >= f->module_base ? pc - f->module_base : 0;
    uint32_t code_offset = rel >= f->begin_address ?
        (uint32_t)(rel - f->begin_address) : 0;
    if (count && code_offset > head[1]) {
        LWK_AMD64_CONTEXT epilog_context = *c;
        LWK_EPILOG_RESULT epilog = lwk_try_unwind_epilog(pc, c, &epilog_context);
        if (epilog == LWK_EPILOG_UNWOUND) {
            *c = epilog_context;
            ((LWK_RUNTIME_FUNCTION*)f)->epilog_unwound = 1;
            if (frame) *frame = c->rsp;
            return LWK_UNWIND_OK;
        }
        if (epilog == LWK_EPILOG_RECOGNIZED_UNSUPPORTED)
            return LWK_UNWIND_UNSUPPORTED;
    }
    /* EstablisherFrame is the RSP value of this frame after its prologue
     * (or the frame-register derived RSP), before the unwind codes restore
     * the caller frame.  Microsoft RtlVirtualUnwind and Kernemul both define
     * it this way; handlers use it as the frame base for GS cookies/locals. */
    if (fp && code_offset > head[1]) {
        uint64_t* base = NULL;
        if (reg_get(c, fp, &base) == 0 && base)
            c->rsp = *base - (uint64_t)frame_offset * 16;
    }
    if (frame) *frame = c->rsp;
    unsigned limit = code_offset;
    uint8_t codes[256 * 2];
    if (count && !NT_SUCCESS(lwk_guest_read(info + 4, codes, count * 2))) return LWK_UNWIND_BAD_INFO;
    UNWIND_OP ops[256]; unsigned op_count = 0, slot = 0;
    while (slot < count) {
        uint8_t op = codes[slot * 2 + 1] & 0xf, oi = codes[slot * 2 + 1] >> 4;
        unsigned slots = (op == 1 && oi == 1) || op == 9 ? 3 :
                         (op == 1 || op == 4 || op == 5 || op == 8 ? 2 : 1);
        if (slot + slots > count || op_count >= 256) return LWK_UNWIND_BAD_INFO;
        UNWIND_OP* decoded = &ops[op_count++];
        decoded->offset = codes[slot * 2]; decoded->op = op; decoded->info = oi;
        decoded->slots = (uint8_t)slots; decoded->operand = 0;
        if (slots == 2) {
            uint16_t x; memcpy(&x, codes + (slot + 1) * 2, 2); decoded->operand = x;
        } else if (slots == 3) {
            uint32_t x; memcpy(&x, codes + (slot + 1) * 2, 4); decoded->operand = x;
        }
        slot += slots;
    }
    /* The PE format stores codes in descending CodeOffset order. Sorting makes
     * the reverse-prologue order explicit and also accepts hand-built fixtures
     * that use ascending order. */
    for (unsigned i = 1; i < op_count; ++i) {
        UNWIND_OP x = ops[i]; unsigned j = i;
        while (j && ops[j - 1].offset < x.offset) { ops[j] = ops[j - 1]; --j; }
        ops[j] = x;
    }
    for (unsigned n = 0; n < op_count; ++n) {
        UNWIND_OP* decoded = &ops[n];
        uint8_t op = decoded->op, oi = decoded->info;
        if (decoded->offset > limit) continue;
        uint64_t value, amount;
        switch (op) {
        case 0: { uint64_t* dst; if (reg_get(c, oi, &dst) != 0) return LWK_UNWIND_BAD_INFO;
                  LWK_UNWIND_RESULT r = pop64(c, &value); if (r) return r; *dst = value; break; }
        case 1: /* ALLOC_LARGE */
            if (oi == 0) amount = (uint64_t)decoded->operand * 8;
            else if (oi == 1) amount = decoded->operand;
            else return LWK_UNWIND_BAD_INFO;
            if (!add_ok(c->rsp, amount, &c->rsp)) return LWK_UNWIND_BAD_INFO;
            break;
        case 2: amount = (uint64_t)oi * 8 + 8; if (!add_ok(c->rsp, amount, &c->rsp)) return LWK_UNWIND_BAD_INFO; break;
        case 3: /* SET_FPREG: frame register was already applied above. */
            break;
        case 4: case 5: { uint64_t* dst; uint32_t disp = op == 4 ? decoded->operand * 8 : decoded->operand;
             if (reg_get(c, oi, &dst) != 0 || !NT_SUCCESS(lwk_guest_read(c->rsp + disp, dst, 8))) return LWK_UNWIND_STACK_READ;
            break; }
        case 8: case 9: {
            uint32_t disp = op == 8 ? decoded->operand * 16u : decoded->operand;
            if (oi >= 16 || c->rsp > UINT64_MAX - disp ||
                !NT_SUCCESS(lwk_guest_read(c->rsp + disp, c->xmm[oi], 16)))
                return LWK_UNWIND_STACK_READ;
            break;
        }
        case 10: if (!add_ok(c->rsp, oi ? 48 : 40, &c->rsp)) return LWK_UNWIND_BAD_INFO; break;
        case 6:
            if (version >= 2) break; /* UWOP_EPILOG metadata: not a prolog op */
            LOG_WARN("AMD64 unwind rejects opcode=6 info=%u", oi);
            return LWK_UNWIND_UNSUPPORTED;
        case 11:
            LOG_WARN("AMD64 unwind rejects opcode=11 info=%u", oi);
            return LWK_UNWIND_UNSUPPORTED;
        case 7: case 12: case 13: case 14: case 15:
            return LWK_UNWIND_UNSUPPORTED;
        default: return LWK_UNWIND_BAD_INFO;
        }
    }
    if (flags & 4) { /* chained runtime function follows the unwind codes. */
        LWK_RUNTIME_FUNCTION chain; uint64_t at = info + 4 + ((count + 1) & ~1u) * 2;
        if (!NT_SUCCESS(lwk_guest_read(at, &chain, 12))) return LWK_UNWIND_BAD_INFO;
        chain.module_base = f->module_base;
        /* Preserve EstablisherFrame from the original fragment context: the
         * chained primary descriptor only supplies shared codes/handler
         * metadata; it must not overwrite the frame pointer reported to the
         * exception handler. */
        return unwind_one(&chain, pc, c, NULL, depth + 1);
    }
    return pop64(c, &c->rip);
}

LWK_UNWIND_RESULT lwk_amd64_unwind(const LWK_RUNTIME_FUNCTION* function, uint64_t control_pc,
                                   const LWK_AMD64_CONTEXT* input, LWK_AMD64_CONTEXT* output,
                                   uint64_t* establisher_frame) {
    if (!function || !input || !output) return LWK_UNWIND_BAD_INFO;
    *output = *input;
    ((LWK_RUNTIME_FUNCTION*)function)->epilog_unwound = 0;
    LWK_UNWIND_RESULT r = unwind_one(function, control_pc, output, establisher_frame, 0);
    if (r != LWK_UNWIND_OK) LOG_WARN("AMD64 unwind failed result=%d pc=0x%llx", r, (unsigned long long)control_pc);
    return r;
}

LWK_UNWIND_RESULT lwk_amd64_unwind_guest(uint64_t pc, const LWK_AMD64_CONTEXT* input,
                                         LWK_AMD64_CONTEXT* output, LWK_RUNTIME_FUNCTION* f,
                                         uint64_t* frame) {
    LWK_UNWIND_RESULT r = lwk_amd64_lookup_function_entry(pc, f);
    if (r == LWK_UNWIND_NOT_FOUND) { if (!input || !output) return LWK_UNWIND_BAD_INFO; *output = *input; return pop64(output, &output->rip); }
    if (r != LWK_UNWIND_OK) return r;
    return lwk_amd64_unwind(f, pc, input, output, frame);
}

#ifndef _WIN32
int lwk_amd64_context_from_ucontext(const ucontext_t* host, LWK_AMD64_CONTEXT* g) {
    if (!host || !g) return -1;
    memset(g, 0, sizeof(*g));
    const ucontext_t* u = host; const greg_t* x = u->uc_mcontext.gregs;
    g->rax=x[REG_RAX]; g->rcx=x[REG_RCX]; g->rdx=x[REG_RDX]; g->rbx=x[REG_RBX]; g->rsp=x[REG_RSP]; g->rbp=x[REG_RBP]; g->rsi=x[REG_RSI]; g->rdi=x[REG_RDI]; g->r8=x[REG_R8]; g->r9=x[REG_R9]; g->r10=x[REG_R10]; g->r11=x[REG_R11]; g->r12=x[REG_R12]; g->r13=x[REG_R13]; g->r14=x[REG_R14]; g->r15=x[REG_R15]; g->rip=x[REG_RIP]; g->rflags=x[REG_EFL];
    if (u->uc_mcontext.fpregs) memcpy(g->xmm, u->uc_mcontext.fpregs->_xmm, sizeof(g->xmm));
    return 0;
}
int lwk_amd64_context_to_ucontext(const LWK_AMD64_CONTEXT* g, ucontext_t* host) {
    if (!host || !g) return -1;
    ucontext_t* u=host; greg_t* x=u->uc_mcontext.gregs;
    x[REG_RAX]=g->rax; x[REG_RCX]=g->rcx; x[REG_RDX]=g->rdx; x[REG_RBX]=g->rbx; x[REG_RSP]=g->rsp; x[REG_RBP]=g->rbp; x[REG_RSI]=g->rsi; x[REG_RDI]=g->rdi; x[REG_R8]=g->r8; x[REG_R9]=g->r9; x[REG_R10]=g->r10; x[REG_R11]=g->r11; x[REG_R12]=g->r12; x[REG_R13]=g->r13; x[REG_R14]=g->r14; x[REG_R15]=g->r15; x[REG_RIP]=g->rip; x[REG_EFL]=g->rflags;
    if (u->uc_mcontext.fpregs) memcpy(u->uc_mcontext.fpregs->_xmm, g->xmm, sizeof(g->xmm));
    return 0;
}
#endif

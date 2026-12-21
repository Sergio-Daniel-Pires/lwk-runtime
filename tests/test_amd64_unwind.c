#include "nt/amd64_unwind.h"
#include "nt/guest_module_registry.h"
#include "pe/pe_format.h"
#include "pe/pe_loader.h"
#include "nt/page_provider.h"
#include "nt/c_specific_handler.h"
#include "nt/exception_dispatch.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <sys/mman.h>
#endif

int main(void) {
    uint8_t page[0x1000]; memset(page, 0, sizeof(page));
    uint64_t stack[8] = { UINT64_C(0x1122334455667788), 0 };
    LWK_PAGE_INFO pi = { UINT64_C(0x70000000), 0, LWK_PAGE_PRESENT|LWK_PAGE_WRITE, LWK_PAGE_MODELED, page };
    /* The public page flags intentionally use WRITE only; make the fixture stack guest-addressable. */
    memcpy(page + 0x200, stack, sizeof(stack));
    *(uint64_t*)(page + 0x650) = UINT64_C(0x1122334455667788);
    assert(lwk_page_provider_register(&pi) == 0);
    /* version 1, no flags, prolog 1, two slots: ALLOC_LARGE 0x228 then push RBX */
    uint8_t info[] = { 1, 1, 2, 0, 1, 0x01, 0x45, 0x00, 0, 0 };
    memcpy(page + 0x100, info, sizeof(info));
    uint32_t pdata[] = { 0x1000, 0x1100, 0x100 }; memcpy(page + 0x20, pdata, sizeof(pdata));
    DOS_HEADER* dos = (DOS_HEADER*)page;
    NT_HEADERS64* nt = (NT_HEADERS64*)(page + 0x40);
    dos->e_magic = IMAGE_DOS_SIGNATURE; dos->e_lfanew = 0x40;
    nt->Signature = IMAGE_NT_SIGNATURE; nt->OptionalHeader.NumberOfRvaAndSizes = 16;
    nt->OptionalHeader.DataDirectory[3].VirtualAddress = 0x20;
    nt->OptionalHeader.DataDirectory[3].Size = sizeof(pdata);
    PE_IMAGE image = {0}; image.base_address = page; image.host_backing = page;
    image.guest_base = UINT64_C(0x70000000); image.image_size = 0x2000;
    lwk_guest_module_registry_reset();
    assert(lwk_guest_module_register_image("fixture", &image) == 0);
    LWK_RUNTIME_FUNCTION found;
    assert(lwk_amd64_lookup_function_entry(UINT64_C(0x70001010), &found) == LWK_UNWIND_OK);
    assert(found.begin_address == 0x1000 && found.unwind_info_address == 0x100);
    LWK_AMD64_CONTEXT in = {0}, out; in.rsp = UINT64_C(0x70000200) + 0x228; /* allocation already active */
    LWK_RUNTIME_FUNCTION f = {
        .begin_address = 0x1000, .end_address = 0x1100,
        .unwind_info_address = 0x100, .module_base = UINT64_C(0x70000000)
    };
    (void)f; /* direct opcode validation is covered by the encoded fixture bytes above. */
    assert(lwk_amd64_unwind(&f, UINT64_C(0x70001010), &in, &out, NULL) == LWK_UNWIND_OK);
    assert(out.rsp == in.rsp + 0x230 && out.rip == UINT64_C(0x1122334455667788));

    /* PUSH_NONVOL RBX followed by UWOP_ALLOC_SMALL (0x28 bytes). */
    uint8_t classic[] = { 1, 2, 2, 0, 0, 0x30, 1, 0x42 };
    memcpy(page + 0x120, classic, sizeof(classic));
    *(uint64_t*)(page + 0x728) = UINT64_C(0xAABBCCDDEEFF0011); /* saved RBX */
    *(uint64_t*)(page + 0x730) = UINT64_C(0x8877665544332211); /* return RIP */
    LWK_RUNTIME_FUNCTION classic_f = {
        .begin_address = 0x1200, .end_address = 0x1300,
        .unwind_info_address = 0x120, .module_base = UINT64_C(0x70000000)
    };
    memset(&in, 0, sizeof(in));
    in.rsp = UINT64_C(0x70000700);
    /* The saved register is at the current RSP after reversing allocation. */
    assert(lwk_amd64_unwind(&classic_f, UINT64_C(0x70001210), &in, &out, NULL) == LWK_UNWIND_OK);
    assert(out.rbx == UINT64_C(0xAABBCCDDEEFF0011));
    assert(out.rip == UINT64_C(0x8877665544332211));

    /* SAVE_XMM128 restores the nonvolatile XMM register from guest stack. */
    uint8_t xmm_info[] = { 1, 2, 2, 0, 0, 0x68, 2, 0 };
    memcpy(page + 0x140, xmm_info, sizeof(xmm_info));
    memset(page + 0x720, 0x5a, 16);
    *(uint64_t*)(page + 0x700) = UINT64_C(0x9988776655443322);
    LWK_RUNTIME_FUNCTION xmm_f = {
        .begin_address = 0x1400, .end_address = 0x1500,
        .unwind_info_address = 0x140, .module_base = UINT64_C(0x70000000)
    };
    memset(&in, 0, sizeof(in)); in.rsp = UINT64_C(0x70000700);
    assert(lwk_amd64_unwind(&xmm_f, UINT64_C(0x70001410), &in, &out, NULL) == LWK_UNWIND_OK);
    assert(out.rip == UINT64_C(0x9988776655443322) && out.xmm[6][0] == 0x5a);
    uint8_t xmm_far_info[] = { 1, 2, 3, 0, 0, 0x69, 0x20, 0, 0, 0 };
    memcpy(page + 0x160, xmm_far_info, sizeof(xmm_far_info));
    LWK_RUNTIME_FUNCTION xmm_far_f = {
        .begin_address = 0x1600, .end_address = 0x1700,
        .unwind_info_address = 0x160, .module_base = UINT64_C(0x70000000)
    };
    assert(lwk_amd64_unwind(&xmm_far_f, UINT64_C(0x70001610), &in, &out, NULL) == LWK_UNWIND_OK);
    assert(out.xmm[6][15] == 0x5a);

    /* Epilog decoding uses guest bytes and a copied context, not UWOPs. */
    page[0x300] = 0x48; page[0x301] = 0x83; page[0x302] = 0xc4; page[0x303] = 0x20;
    page[0x304] = 0x5b; page[0x305] = 0xc3;
    *(uint64_t*)(page + 0x720) = UINT64_C(0xAABBCCDDEEFF0011);
    *(uint64_t*)(page + 0x728) = UINT64_C(0x70001210);
    memset(&in, 0, sizeof(in)); in.rsp = UINT64_C(0x70000700);
    assert(lwk_try_unwind_epilog(UINT64_C(0x70000300), &in, &out) == LWK_EPILOG_UNWOUND);
    assert(out.rbx == UINT64_C(0xAABBCCDDEEFF0011) && out.rip == UINT64_C(0x70001210));
    assert(out.rsp == UINT64_C(0x70000730) && in.rsp == UINT64_C(0x70000700));

    /* Encodings reserved for newer/epilog forms must not yield partial state. */
    uint8_t unsupported_info[] = { 1, 1, 1, 0, 0, 0x06 };
    memcpy(page + 0x150, unsupported_info, sizeof(unsupported_info));
    LWK_RUNTIME_FUNCTION unsupported_f = {
        .begin_address = 0x1500, .end_address = 0x1600,
        .unwind_info_address = 0x150, .module_base = UINT64_C(0x70000000)
    };
    assert(lwk_amd64_unwind(&unsupported_f, UINT64_C(0x70001510), &in, &out, NULL) == LWK_UNWIND_UNSUPPORTED);

    /* A translated executable backing is the only callable handler target. */
    nt->FileHeader.NumberOfSections = 1;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(OPTIONAL_HEADER64);
    SECTION_HEADER* section = (SECTION_HEADER*)((uint8_t*)nt + sizeof(uint32_t) +
        sizeof(FILE_HEADER) + nt->FileHeader.SizeOfOptionalHeader);
    section->VirtualAddress = 0x200; section->VirtualSize = 0x200;
    section->Characteristics = 0x20000000u;
#ifdef _WIN32
    void* executable_page = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT,
                                          PAGE_EXECUTE_READWRITE);
    assert(executable_page != NULL);
#else
    void* executable_page = mmap(NULL, 0x1000, PROT_READ | PROT_WRITE | PROT_EXEC,
                                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(executable_page != MAP_FAILED);
#endif
    memcpy(executable_page, page, sizeof(page));
    image.base_address = executable_page; image.host_backing = executable_page;
    image.executable_base = executable_page; image.executable = 1;
    *(uint8_t*)((uint8_t*)executable_page + 0x300) = 0xb8; /* return zero */
    memset((uint8_t*)executable_page + 0x301, 0, 4);
    *(uint8_t*)((uint8_t*)executable_page + 0x305) = 0xc3;
    lwk_guest_module_registry_reset();
    assert(lwk_guest_module_register_image("fixture", &image) == 0);
    LWK_RUNTIME_FUNCTION handler_f = {
        .module_base = UINT64_C(0x70000000), .unwind_flags = 1,
        .handler_guest_va = UINT64_C(0x70000300)
    };
    LWK_GUEST_EXCEPTION exception = { LWK_EXCEPTION_DB, 0x70001010, 0, 0, 0, 0 };
    LWK_AMD64_CONTEXT live = in;
    assert(lwk_c_specific_handler_dispatch(&handler_f, &in, &in, &in, in.rsp,
                                           &exception, &live) == LWK_C_HANDLER_CONTINUE_EXECUTION);

    /* The same guest code path returning one means ContinueSearch. */
    *(uint8_t*)((uint8_t*)executable_page + 0x301) = 1;
    live = in;
    assert(lwk_c_specific_handler_dispatch(&handler_f, &in, &in, &in, in.rsp,
                                           &exception, &live) == LWK_C_HANDLER_CONTINUE_SEARCH);

    /* The same gate is reached through the real frame walker. */
    uint32_t dispatch_pdata[] = { 0x1200, 0x1300, 0x180 };
    memcpy(page + 0x20, dispatch_pdata, sizeof(dispatch_pdata));
    memcpy((uint8_t*)executable_page + 0x20, dispatch_pdata, sizeof(dispatch_pdata));
    memcpy(page + 0x180, (uint8_t*)executable_page + 0x180, 4);
    *(uint8_t*)((uint8_t*)executable_page + 0x180) = 0x09; /* version 1, EHANDLER, no unwind codes */
    *(uint8_t*)((uint8_t*)executable_page + 0x181) = 0;
    *(uint8_t*)((uint8_t*)executable_page + 0x182) = 0;
    *(uint8_t*)((uint8_t*)executable_page + 0x183) = 0;
    *(uint32_t*)((uint8_t*)executable_page + 0x184) = 0x300;
    memcpy(page + 0x180, (uint8_t*)executable_page + 0x180, 8);
    *(uint8_t*)((uint8_t*)executable_page + 0x301) = 0;
    nt = (NT_HEADERS64*)((uint8_t*)executable_page + 0x40);
    nt->OptionalHeader.DataDirectory[3].VirtualAddress = 0x20;
    nt->OptionalHeader.DataDirectory[3].Size = sizeof(dispatch_pdata);
    in.rsp = UINT64_C(0x70000700);
    LWK_RUNTIME_FUNCTION dispatch_found;
    assert(lwk_amd64_lookup_function_entry(UINT64_C(0x70001210), &dispatch_found) == LWK_UNWIND_OK);
    assert(dispatch_found.unwind_flags == 1 && dispatch_found.handler_guest_va == UINT64_C(0x70000300));
    assert(dispatch_found.handler_rva == 0x300 && dispatch_found.handler_slots == 0 &&
           dispatch_found.handler_field_guest_va == UINT64_C(0x70000184) &&
           dispatch_found.handler_data_guest_va == UINT64_C(0x70000188));
    in.rip = UINT64_C(0x70001210);
    LWK_EXCEPTION_DISPATCH_RESULT dispatch_result = lwk_exception_dispatch(&exception, &in, &live, NULL);
    assert(dispatch_result == LWK_EXCEPTION_DISPATCH_CONTINUE_EXECUTION);
#ifndef _WIN32
    munmap(executable_page, 0x1000);
#else
    assert(VirtualFree(executable_page, 0, MEM_RELEASE) != 0);
#endif
    /* Invalid header exception directory: recover the valid table from a
     * non-executable section instead of using the corrupt header directory. */
    {
        static uint8_t recovered_page[0x2000];
        memset(recovered_page, 0, sizeof(recovered_page));
        DOS_HEADER* rdos = (DOS_HEADER*)recovered_page;
        NT_HEADERS64* rnt = (NT_HEADERS64*)(recovered_page + 0x40);
        rdos->e_magic = IMAGE_DOS_SIGNATURE;
        rdos->e_lfanew = 0x40;
        rnt->Signature = IMAGE_NT_SIGNATURE;
        rnt->FileHeader.NumberOfSections = 1;
        rnt->FileHeader.SizeOfOptionalHeader = sizeof(OPTIONAL_HEADER64);
        rnt->OptionalHeader.NumberOfRvaAndSizes = 16;
        rnt->OptionalHeader.DataDirectory[3].VirtualAddress = 0x20;
        rnt->OptionalHeader.DataDirectory[3].Size = 12;
        uint32_t invalid_entry[3] = {0, 0x100, 0};
        memcpy(recovered_page + 0x20, invalid_entry, sizeof(invalid_entry));
        SECTION_HEADER* rs = (SECTION_HEADER*)((uint8_t*)rnt +
            sizeof(uint32_t) + sizeof(FILE_HEADER) +
            rnt->FileHeader.SizeOfOptionalHeader);
        rs->VirtualAddress = 0x1000;
        rs->VirtualSize = 0x1000;
        rs->SizeOfRawData = 0x1000;
        rs->Characteristics = 0x40000040u; /* read/initialized-data, no exec */
        uint32_t recovered_table[2 * 3] = {
            0x1200, 0x1300, 0x1050,
            0x1400, 0x1500, 0x1060,
        };
        memcpy(recovered_page + 0x1100, recovered_table,
               sizeof(recovered_table));
        uint8_t unwind_a[4] = {1, 0, 0, 0};
        memcpy(recovered_page + 0x1050, unwind_a, sizeof(unwind_a));
        memcpy(recovered_page + 0x1060, unwind_a, sizeof(unwind_a));

        PE_IMAGE rimage = {0};
        rimage.base_address = recovered_page;
        rimage.host_backing = recovered_page;
        rimage.guest_base = UINT64_C(0x70002000);
        rimage.image_size = sizeof(recovered_page);
        lwk_guest_module_registry_reset();
        assert(lwk_guest_module_register_image("recovered", &rimage) == 0);
        uint32_t resolved_rva = 0, resolved_size = 0;
        assert(pe_resolve_exception_directory(&rimage, &resolved_rva,
                                              &resolved_size) == 0);
        assert(resolved_rva == 0x1100 && resolved_size == 24);
        LWK_RUNTIME_FUNCTION recovered;
        assert(lwk_amd64_lookup_function_entry(
            UINT64_C(0x70002000) + 0x1250, &recovered) == LWK_UNWIND_OK);
        assert(recovered.begin_address == 0x1200 &&
               recovered.end_address == 0x1300 &&
               recovered.unwind_info_address == 0x1050);
    }

    puts("test_amd64_unwind: passed"); return 0;
}

#define _GNU_SOURCE
#include "pe/pe_delay_import.h"
#include "pe/pe_format.h"
#include "pe/import_registry.h"
#include "nt/ntdef.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#define PAGE_SIZE 4096
#define MAX_BUF_SIZE (PAGE_SIZE * 4)

static uint8_t g_test_buffer[MAX_BUF_SIZE];
static PE_IMAGE g_test_image;

static void setup_test_pe(void) {
    memset(g_test_buffer, 0, sizeof(g_test_buffer));
    memset(&g_test_image, 0, sizeof(g_test_image));

    uint32_t e_lfanew = 0x80;

    DOS_HEADER* dos = (DOS_HEADER*)g_test_buffer;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = e_lfanew;

    NT_HEADERS64* nt = (NT_HEADERS64*)(g_test_buffer + e_lfanew);
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(OPTIONAL_HEADER64);
    nt->OptionalHeader.Magic = 0x20B;
    nt->OptionalHeader.SizeOfImage = MAX_BUF_SIZE;
    nt->OptionalHeader.NumberOfRvaAndSizes = 16;

    g_test_image.base_address = g_test_buffer;
    g_test_image.image_size = MAX_BUF_SIZE;
}

static uint32_t write_import_by_name(uint32_t rva, const char* name) {
    IMAGE_IMPORT_BY_NAME* ibn = (IMAGE_IMPORT_BY_NAME*)(g_test_buffer + rva);
    ibn->Hint = 0;
    size_t name_len = strlen(name);
    memcpy(ibn->Name, name, name_len + 1);
    return rva + 2 + (uint32_t)name_len + 1;
}

static uint32_t write_zero_terminated(uint32_t rva) {
    uint64_t* slot = (uint64_t*)(g_test_buffer + rva);
    *slot = 0;
    return rva + 8;
}

static void setup_delay_directory(uint32_t* out_dir_rva, uint32_t* out_dir_size) {
    uint32_t rva = 0x200;
    uint32_t base = rva;

    // DLL name string
    uint32_t dll_name_rva = rva;
    const char* dll_name = "ntoskrnl.exe";
    memcpy(g_test_buffer + rva, dll_name, strlen(dll_name) + 1);
    rva += (uint32_t)strlen(dll_name) + 1;
    rva = (rva + 3) & ~3u; // align

    // INT entries (2: one valid, one terminator)
    uint32_t int_rva = rva;

    // IMAGE_IMPORT_BY_NAME for "ZwOpenDirectoryObject"
    uint32_t name_rva = rva + 16 + 8; // 2 INT entries (8 bytes each) + padding
    name_rva = (name_rva + 7) & ~7u;
    uint32_t next_rva = write_import_by_name(name_rva, "ZwOpenDirectoryObject");

    // Write INT[0] = name_rva
    uint64_t* int_entry = (uint64_t*)(g_test_buffer + int_rva);
    int_entry[0] = name_rva;
    int_entry[1] = 0; // terminator

    // IAT entries (same count as INT)
    uint32_t iat_rva = next_rva;
    iat_rva = (iat_rva + 7) & ~7u;
    uint64_t* iat_entry = (uint64_t*)(g_test_buffer + iat_rva);
    iat_entry[0] = name_rva; // unresolved: contains RVA instead of function pointer
    iat_entry[1] = 0;

    rva = iat_rva + 16;

    // Delay descriptor
    uint32_t desc_rva = rva;
    desc_rva = (desc_rva + 7) & ~7u;
    IMG_DELAY_DESCRIPTOR* desc = (IMG_DELAY_DESCRIPTOR*)(g_test_buffer + desc_rva);
    desc->grAttrs = 1;
    desc->rvaDLLName = dll_name_rva;
    desc->rvaHmod = 0;
    desc->rvaIAT = iat_rva;
    desc->rvaINT = int_rva;
    desc->rvaBoundIAT = 0;
    desc->rvaUnloadIAT = 0;
    desc->dwTimeStamp = 0;

    // Second zero descriptor (terminator)
    IMG_DELAY_DESCRIPTOR* term = (IMG_DELAY_DESCRIPTOR*)(g_test_buffer + desc_rva + sizeof(IMG_DELAY_DESCRIPTOR));
    memset(term, 0, sizeof(*term));

    *out_dir_rva = desc_rva;
    *out_dir_size = sizeof(IMG_DELAY_DESCRIPTOR) * 2;
}

int main(void) {
    setup_test_pe();

    uint32_t dir_rva = 0, dir_size = 0;
    setup_delay_directory(&dir_rva, &dir_size);

    // Set DataDirectory[13]
    DOS_HEADER* dos = (DOS_HEADER*)g_test_buffer;
    NT_HEADERS64* nt = (NT_HEADERS64*)(g_test_buffer + dos->e_lfanew);
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT].VirtualAddress = dir_rva;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT].Size = dir_size;

    // Verify IAT slot contains an RVA (not a valid address) before resolution
    uint32_t iat_rva = 0;
    {
        IMG_DELAY_DESCRIPTOR* desc = (IMG_DELAY_DESCRIPTOR*)(g_test_buffer + dir_rva);
        iat_rva = desc->rvaIAT;
    }
    uint64_t* iat_slot = (uint64_t*)(g_test_buffer + iat_rva);
    uint64_t before = *iat_slot;

    printf("Before delay resolve: IAT[0]=0x%016lx (should be < 0x10000, looks like RVA)\n",
           (unsigned long)before);
    assert(before < 0x10000);

    // Resolve delay imports
    PE_IMPORT_AUDIT_REPORT report;
    int result = pe_resolve_delay_imports_ex(&g_test_image, &report);
    assert(result == 0);
    assert(report.TotalImports == 1);
    assert(report.StubImplemented == 1);

    uint64_t after = *iat_slot;
    printf("After delay resolve:  IAT[0]=0x%016lx (should be kernel address > 0xFFFFFFFF)\n",
           (unsigned long)after);
    assert(after > 0xFFFFFFFFULL);

    printf("\n=== test_pe_delay_imports_resolve_basic: PASSED ===\n");
    return 0;
}

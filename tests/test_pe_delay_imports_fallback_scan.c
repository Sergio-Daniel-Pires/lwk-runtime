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

int main(void) {
    setup_test_pe();

    // Place a valid IMAGE_IMPORT_BY_NAME at rva 0x300
    const char* sym_name = "ZwQueryDirectoryObject";
    uint32_t name_rva = 0x300;
    IMAGE_IMPORT_BY_NAME* ibn = (IMAGE_IMPORT_BY_NAME*)(g_test_buffer + name_rva);
    ibn->Hint = 0;
    memcpy(ibn->Name, sym_name, strlen(sym_name) + 1);

    // Create a range for DataDirectory[13] that spans 0x400-0x500
    uint32_t dir_rva = 0x400;
    uint32_t dir_size = 0x100;

    // Place corrupted/invalid delay descriptors at the start
    // First descriptor: all zeros (terminates standard pass immediately)
    IMG_DELAY_DESCRIPTOR* desc = (IMG_DELAY_DESCRIPTOR*)(g_test_buffer + dir_rva);
    memset(desc, 0, sizeof(*desc));

    // But place an unresolved slot at 0x440 that contains RVA to our IMAGE_IMPORT_BY_NAME
    uint32_t slot_rva = 0x440;
    uint64_t* slot = (uint64_t*)(g_test_buffer + slot_rva);
    *slot = name_rva; // looks like unresolved RVA

    DOS_HEADER* dos = (DOS_HEADER*)g_test_buffer;
    NT_HEADERS64* nt = (NT_HEADERS64*)(g_test_buffer + dos->e_lfanew);
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT].VirtualAddress = dir_rva;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT].Size = dir_size;

    uint64_t before = *slot;
    printf("Before fallback resolve: slot[0x%x]=0x%016lx (should be RVA in image)\n",
           slot_rva, (unsigned long)before);
    assert(before < 0x10000);

    PE_IMPORT_AUDIT_REPORT report;
    int result = pe_resolve_delay_imports_ex(&g_test_image, &report);
    assert(result == 0);

    // Should have been resolved by fallback path
    assert(report.TotalImports == 1);
    assert(report.StubImplemented == 1);

    uint64_t after = *slot;
    printf("After fallback resolve:  slot[0x%x]=0x%016lx (should be kernel address)\n",
           slot_rva, (unsigned long)after);
    assert(after > 0xFFFFFFFFULL);

    printf("\n=== test_pe_delay_imports_fallback_scan: PASSED ===\n");
    return 0;
}

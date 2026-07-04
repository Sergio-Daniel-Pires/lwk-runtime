#define _GNU_SOURCE
#include "pe/pe_loader.h"
#include "pe/pe_format.h"
#include "pe/import_audit.h"
#include "pe/pe_delay_import.h"
#include "driver/log.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include <assert.h>

static const char* directory_name(int idx) {
    switch (idx) {
        case 0:  return "EXPORT";
        case 1:  return "IMPORT";
        case 2:  return "RESOURCE";
        case 3:  return "EXCEPTION";
        case 4:  return "SECURITY";
        case 5:  return "BASERELOC";
        case 6:  return "DEBUG";
        case 7:  return "ARCHITECTURE";
        case 8:  return "GLOBALPTR";
        case 9:  return "TLS";
        case 10: return "LOAD_CONFIG";
        case 11: return "BOUND_IMPORT";
        case 12: return "IAT";
        case 13: return "DELAY_IMPORT";
        case 14: return "COM_DESCRIPTOR";
        case 15: return "(reserved)";
        default: return "?";
    }
}

static void dump_slot(const uint8_t* base, uint32_t rva, const char* label) {
    const uint64_t* slot = (const uint64_t*)(base + rva);
    uint64_t value = *slot;
    size_t image_sz = 0x2945000;

    const char* classification = "?";
    const char* symbol_hint = "?";
    int is_known_stub = 0;

    if (value == 0) {
        classification = "ZERO";
    } else if (value < 0x10000) {
        classification = "RAW_RVA";
        // Try to decode IMAGE_IMPORT_BY_NAME
        if (value < image_sz) {
            IMAGE_IMPORT_BY_NAME* ibn = (IMAGE_IMPORT_BY_NAME*)(base + (uint32_t)value);
            int printable = 1;
            for (int i = 0; i < 128 && ibn->Name[i]; i++) {
                if ((unsigned char)ibn->Name[i] < 32 || (unsigned char)ibn->Name[i] > 126) {
                    printable = 0; break;
                }
            }
            if (printable) {
                symbol_hint = ibn->Name;
            }
        }
    } else if (value > 0xFFFFFFFFULL) {
        // Could be a kernel address or our stub
        classification = "KERNEL_OR_STUB";
        // Check if it matches a known stub
        const IMPORT_REGISTRY_ENTRY* reg = import_registry_lookup("ntoskrnl.exe", label + 10); // hacky
        (void)reg;
    } else if (value > image_sz) {
        classification = "HEAP_OR_GARBAGE";
    } else {
        classification = "IN_IMAGE";
    }

    // Check if value matches a known stub by iterating the common imports
    static const char* check_syms[] = {
        "ZwOpenDirectoryObject", "ZwQueryDirectoryObject",
        "BCryptVerifySignature", "BCryptImportKeyPair", NULL
    };
    static const char* check_dlls[] = {"ntoskrnl.exe", "cng.sys", NULL};

    for (int d = 0; check_dlls[d]; d++) {
        for (int s = 0; check_syms[s]; s++) {
            const IMPORT_REGISTRY_ENTRY* reg = import_registry_lookup(check_dlls[d], check_syms[s]);
            if (reg && reg->Address && (uint64_t)reg->Address == value) {
                classification = "STUB_ADDRESS";
                symbol_hint = check_syms[s];
                is_known_stub = 1;
                goto found;
            }
        }
    }

    // Check known symbols
    {
        const IMPORT_REGISTRY_ENTRY* reg;
        // Check common ntoskrnl stubs that have known addresses
        if ((reg = import_registry_lookup("ntoskrnl.exe", "swprintf_s")) && (uint64_t)reg->Address == value) { classification="STUB_ADDRESS"; symbol_hint="swprintf_s"; is_known_stub=1; }
        else if ((reg = import_registry_lookup("ntoskrnl.exe", "ExAllocatePoolWithTag")) && (uint64_t)reg->Address == value) { classification="STUB_ADDRESS"; symbol_hint="ExAllocatePoolWithTag"; is_known_stub=1; }
        else if ((reg = import_registry_lookup("HAL.dll", "KeQueryPerformanceCounter")) && (uint64_t)reg->Address == value) { classification="STUB_ADDRESS"; symbol_hint="KeQueryPerformanceCounter"; is_known_stub=1; }
        else if ((reg = import_registry_lookup("ntoskrnl.exe", "KeInitializeApc")) && (uint64_t)reg->Address == value) { classification="STUB_ADDRESS"; symbol_hint="KeInitializeApc"; is_known_stub=1; }
    }

found:
    printf("  %-10s rva=0x%05x value=0x%016"PRIx64"  classification=%-16s symbol=%-32s known_stub=%d\n",
           label, rva, value, classification, symbol_hint, is_known_stub);
}

int main(void) {
    log_set_level(LOG_LEVEL_WARN);

    const char* path = "data/drivers/target_driver.sys";
    PE_IMAGE img = pe_load(path);
    if (!img.base_address) {
        fprintf(stderr, "Failed to load PE\n");
        return 1;
    }

    uint8_t* base = (uint8_t*)img.base_address;
    size_t image_sz = img.image_size;
    DOS_HEADER* dos = (DOS_HEADER*)base;
    NT_HEADERS64* nt = (NT_HEADERS64*)(base + dos->e_lfanew);

    printf("=== DIRECTORY SNAPSHOT ===\n");
    printf("e_lfanew=0x%x  OptionalHeader_offset=0x%lx  NumberOfRvaAndSizes=%u\n",
           dos->e_lfanew,
           (unsigned long)((uint8_t*)&nt->OptionalHeader - base),
           (unsigned)nt->OptionalHeader.NumberOfRvaAndSizes);

    for (int i = 0; i < 16; i++) {
        uint32_t va = nt->OptionalHeader.DataDirectory[i].VirtualAddress;
        uint32_t sz = nt->OptionalHeader.DataDirectory[i].Size;
        printf("  DataDirectory[%2d] %-13s  RVA=0x%08x  Size=0x%x%s\n",
               i, directory_name(i), va, sz,
               (va == 0 && sz == 0) ? " (empty)" : "");
    }

    printf("\n=== OPTIONAL HEADER RAW AT OFFSET ===\n");
    uint8_t* opt_start = (uint8_t*)&nt->OptionalHeader;
    printf("OptionalHeader @ image+0x%lx\n", (unsigned long)(opt_start - base));
    printf("Magic=0x%04x (expected PE32+=0x20b)\n", nt->OptionalHeader.Magic);
    printf("sizeof(OPTIONAL_HEADER64)=%zu\n", sizeof(OPTIONAL_HEADER64));
    printf("sizeof(NT_HEADERS64)=%zu\n", sizeof(NT_HEADERS64));
    printf("sizeof(FILE_HEADER)=%zu\n", sizeof(FILE_HEADER));

    // Direct byte access to verify DataDirectory[13] at expected offset
    uint32_t dd13_va_direct, dd13_sz_direct;
    memcpy(&dd13_va_direct, opt_start + 0xD8, 4);
    memcpy(&dd13_sz_direct, opt_start + 0xDC, 4);
    printf("DataDirectory[13] via direct offset +0xD8: RVA=0x%08x Size=0x%x\n",
           dd13_va_direct, dd13_sz_direct);

    // Hex dump of the DataDirectory area
    printf("DataDirectory raw hex (offset 0x70..0xF0 from OptionalHeader):\n  ");
    for (int i = 0; i < 128; i++) {
        printf("%02x", opt_start[0x70 + i]);
        if ((i & 7) == 7) printf(" ");
    }
    printf("\n");

    pe_apply_relocations(&img);
    PE_IMPORT_AUDIT_REPORT report;
    pe_resolve_imports_ex(&img, &report, 0);

    printf("\n=== CRITICAL SLOT POST-RESOLVE ===\n");
    uint32_t slots[] = {0x99028, 0x99040, 0x99198, 0x991a0, 0x99000};
    const char* labels[] = {"BCryptVerifySignature", "BCryptImportKeyPair",
                            "ZwOpenDirectoryObject", "ZwQueryDirectoryObject",
                            "KeQueryPerformanceCounter"};
    for (int i = 0; i < 5; i++) {
        dump_slot(base, slots[i], labels[i]);
    }

    // Scan all slots in the IAT/image region for any that still look unresolved
    printf("\n=== UNRESOLVED SLOT SCAN (range 0x99000-0x992b0) ===\n");
    int unresolved = 0;
    for (uint32_t rva = 0x99000; rva <= 0x992b0; rva += 8) {
        uint64_t value = *(uint64_t*)(base + rva);
        if (value > 0 && value < 0x10000) {
            unresolved++;
            const char* sym = "?";
            if (value < image_sz) {
                IMAGE_IMPORT_BY_NAME* ibn = (IMAGE_IMPORT_BY_NAME*)(base + (uint32_t)value);
                int ok = 1;
                for (int i = 0; i < 100 && ibn->Name[i]; i++) {
                    if ((unsigned char)ibn->Name[i] < 32 || (unsigned char)ibn->Name[i] > 126) {ok=0;break;}
                }
                if (ok) sym = ibn->Name;
            }
            printf("  UNRESOLVED slot 0x%05x value=0x%05x sym=%s\n", rva, (uint32_t)value, sym);
        }
    }
    printf("  Total unresolved slots in range: %d\n", unresolved);

    // Analyze FF25 at 0x8634e
    printf("\n=== FF25_8634E ANALYSIS ===\n");
    printf("Bytes at image+0x8634e: ");
    for (int i = 0; i < 16; i++) printf("%02x", base[0x8634e + i]);
    printf("\n");

    // FF 25 xx xx xx xx => JMP qword [rip+disp32]
    if (base[0x8634e] == 0xFF && base[0x8634f] == 0x25) {
        int32_t disp;
        memcpy(&disp, base + 0x86350, 4);
        uint64_t target_rva = 0x8634e + 6 + disp;
        uint32_t slot_rva = (uint32_t)target_rva;
        uint64_t slot_value = *(uint64_t*)(base + slot_rva);

        printf("FF25 confirmed: disp=0x%x target_rva=0x%"PRIx64" slot_rva=0x%x\n", disp, target_rva, slot_rva);
        printf("slot_value=0x%016"PRIx64"\n", slot_value);

        dump_slot(base, slot_rva, "FF25_TARGET");
    } else {
        printf("NOT an FF25 instruction!\n");
    }

    // Also check the crash step: step 20598 image+0x08634e
    // The crash was at rip=0x00007f5d578cc947 outside image
    // Let's check which slot the FF25 at 0x8634e points to
    // And where that address really lives

    return 0;
}

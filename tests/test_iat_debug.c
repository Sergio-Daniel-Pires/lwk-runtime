#include "pe/pe_loader.h"
#include "nt/utf16.h"
#include "pe/pe_format.h"
#include "driver/log.h"
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <signal.h>

#define DRIVER_PATH "data/drivers/sioctl.sys"

// Simple function to dump memory
void dump_memory(const char* label, void* addr, size_t size) {
    printf("\n=== %s (addr: %p, size: %zu) ===\n", label, addr, size);
    
    uint8_t* bytes = (uint8_t*)addr;
    for (size_t i = 0; i < size && i < 64; i += 8) {
        printf("%04zx: ", i);
        for (size_t j = 0; j < 8 && (i + j) < size; j++) {
            printf("%02x ", bytes[i + j]);
        }
        printf("\n");
    }
}

int main() {
    LOG_INFO("=== IAT Debug Test ===");

    PE_IMAGE img = pe_load(DRIVER_PATH);
    if (!img.base_address) {
        LOG_ERROR("Failed to load PE image");
        return 1;
    }

    uint8_t* base = (uint8_t*)img.base_address;
    
    // Parse headers
    DOS_HEADER* dos = (DOS_HEADER*)base;
    NT_HEADERS64* nt = (NT_HEADERS64*)(base + dos->e_lfanew);
    
    LOG_INFO("Image base: %p", base);
    LOG_INFO("Image size: 0x%lx", img.image_size);
    LOG_INFO("Entry point: %p", img.entry_point);
    
    // Apply relocations first
    if (pe_apply_relocations(&img) != 0) {
        LOG_ERROR("Failed to apply relocations");
        return 1;
    }
    
    // Locate import directory
    IMAGE_DATA_DIRECTORY import_dir =
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    
    LOG_INFO("Import Directory RVA: 0x%X, Size: 0x%X", 
             import_dir.VirtualAddress, import_dir.Size);
    
    if (import_dir.VirtualAddress == 0 || import_dir.Size == 0) {
        LOG_ERROR("No import table found");
        return 1;
    }
    
    // Pointer to first import descriptor
    IMAGE_IMPORT_DESCRIPTOR* desc =
        (IMAGE_IMPORT_DESCRIPTOR*)(base + import_dir.VirtualAddress);
    
    LOG_INFO("First import descriptor at: %p", desc);
    
    // Iterate over each imported DLL
    while (desc->Name != 0) {
        char* dll_name = (char*)(base + desc->Name);
        LOG_INFO("DLL: %s", dll_name);
        
        LOG_INFO("  OriginalFirstThunk: 0x%X", desc->OriginalFirstThunk);
        LOG_INFO("  FirstThunk (IAT): 0x%X", desc->FirstThunk);
        
        // Dump the IAT before resolution
        if (desc->FirstThunk) {
            uint64_t* iat = (uint64_t*)(base + desc->FirstThunk);
            dump_memory("IAT BEFORE resolution", iat, 8 * 16); // First 16 entries
        }
        
        // Dump the OriginalFirstThunk (import names/ordinals)
        if (desc->OriginalFirstThunk) {
            uint64_t* thunk = (uint64_t*)(base + desc->OriginalFirstThunk);
            dump_memory("Import thunks", thunk, 8 * 16);
        }
        
        desc++;
    }
    
    // Now resolve imports
    LOG_INFO("\n=== Resolving imports ===");
    if (pe_resolve_imports(&img) != 0) {
        LOG_ERROR("Failed to resolve imports");
        return 1;
    }
    
    // Dump IAT after resolution
    desc = (IMAGE_IMPORT_DESCRIPTOR*)(base + import_dir.VirtualAddress);
    while (desc->Name != 0) {
        if (desc->FirstThunk) {
            uint64_t* iat = (uint64_t*)(base + desc->FirstThunk);
            dump_memory("IAT AFTER resolution", iat, 8 * 16);
            
            // Print what each IAT entry contains
            LOG_INFO("IAT entries for %s:", (char*)(base + desc->Name));
            for (int i = 0; i < 16; i++) {
                if (iat[i] == 0) break;
                LOG_INFO("  [%d] = 0x%lx", i, iat[i]);
            }
        }
        desc++;
    }
    
    // Try to call DriverEntry
    LOG_INFO("\n=== Attempting to call DriverEntry ===");
    
    typedef int (*DriverEntry_t)(void* DriverObject, void* RegistryPath);
    DriverEntry_t driver_entry;
    memcpy(&driver_entry, &img.entry_point, sizeof(driver_entry));
    
    LOG_INFO("DriverEntry address: %p", driver_entry);
    
    // Create minimal minimal modeled structures
    typedef struct {
        unsigned short Type;
        unsigned short Size;
    } RUNTIME_DRIVER_OBJECT;
    
    typedef struct {
        unsigned short Length;
        unsigned short MaximumLength;
        uint16_t* Buffer;
    } RUNTIME_UNICODE_STRING;
    
    static uint16_t registry_path[128];
    lwk_utf16_from_ascii(registry_path, 128,
                         "\\Registry\\Machine\\System\\CurrentControlSet\\Services\\TestDriver");
    RUNTIME_UNICODE_STRING runtime_registry_path = {
        .Length = (unsigned short)(lwk_utf16_len(registry_path) * sizeof(uint16_t)),
        .MaximumLength = (unsigned short)(lwk_utf16_len(registry_path) * sizeof(uint16_t)),
        .Buffer = registry_path
    };
    
    RUNTIME_DRIVER_OBJECT runtime_driver_obj = {
        .Type = 4,
        .Size = sizeof(RUNTIME_DRIVER_OBJECT)
    };
    
    LOG_INFO("Calling DriverEntry(%p, %p)...", &runtime_driver_obj, &runtime_registry_path);
    
    // Install signal handler for segfault
    signal(SIGSEGV, SIG_DFL);
    
    int result = driver_entry(&runtime_driver_obj, &runtime_registry_path);
    
    LOG_INFO("DriverEntry returned: %d", result);
    
    return 0;
}

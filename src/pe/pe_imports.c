#include "pe/pe_loader.h"
#include "pe/pe_format.h"
#include "driver/log.h"

#include <stdio.h>
#include <stdint.h>
#include <string.h>

// Forward declarations for ntoskrnl stubs
int DbgPrint(const char* fmt, ...);
void RtlInitUnicodeString(void* dst, const wchar_t* src);
int KeGetCurrentIrql();
int IoCreateDevice(void* DriverObject, unsigned long DeviceExtensionSize, void* DeviceName,
                   unsigned long DeviceType, unsigned long DeviceCharacteristics,
                   int Exclusive, void** DeviceObject);
int IoCreateSymbolicLink(void* SymbolicLinkName, void* DeviceName);
void IofCompleteRequest(void* Irp, unsigned char PriorityBoost);
int IoDeleteDevice(void* DeviceObject);
int IoDeleteSymbolicLink(void* SymbolicLinkName);
void ProbeForRead(const void* Address, unsigned long Length, unsigned long Alignment);
int __C_specific_handler(void* ExceptionRecord, void* EstablisherFrame, 
                         void* ContextRecord, void* DispatcherContext);
void* IoAllocateMdl(void* VirtualAddress, unsigned long Length, int SecondaryBuffer,
                    int ChargeQuota, void* Irp);
void IoFreeMdl(void* Mdl);
int MmProbeAndLockPages(void* Mdl, int AccessMode, int Operation);
void MmUnlockPages(void* Mdl);
void* MmMapLockedPagesSpecifyCache(void* Mdl, int AccessMode, void* MemoryType,
                                   int CacheType, void* RequestedAddress,
                                   unsigned long BugCheckOnFailure, unsigned long Priority);

// Resolve ntoskrnl symbols by name
static void* resolve_ntoskrnl(const char* name) {
    if (strcmp(name, "DbgPrint") == 0)
        return &DbgPrint;

    if (strcmp(name, "RtlInitUnicodeString") == 0)
        return &RtlInitUnicodeString;

    if (strcmp(name, "KeGetCurrentIrql") == 0)
        return &KeGetCurrentIrql;

    if (strcmp(name, "IoCreateDevice") == 0)
        return &IoCreateDevice;

    if (strcmp(name, "IoCreateSymbolicLink") == 0)
        return &IoCreateSymbolicLink;

    if (strcmp(name, "IofCompleteRequest") == 0)
        return &IofCompleteRequest;

    if (strcmp(name, "IoDeleteDevice") == 0)
        return &IoDeleteDevice;

    if (strcmp(name, "IoDeleteSymbolicLink") == 0)
        return &IoDeleteSymbolicLink;

    if (strcmp(name, "ProbeForRead") == 0)
        return &ProbeForRead;

    if (strcmp(name, "__C_specific_handler") == 0)
        return &__C_specific_handler;

    if (strcmp(name, "IoAllocateMdl") == 0)
        return &IoAllocateMdl;

    if (strcmp(name, "IoFreeMdl") == 0)
        return &IoFreeMdl;

    if (strcmp(name, "MmProbeAndLockPages") == 0)
        return &MmProbeAndLockPages;

    if (strcmp(name, "MmUnlockPages") == 0)
        return &MmUnlockPages;

    if (strcmp(name, "MmMapLockedPagesSpecifyCache") == 0)
        return &MmMapLockedPagesSpecifyCache;

    printf("[WARN] Unresolved import: %s\n", name);
    return NULL;
}

int pe_resolve_imports(PE_IMAGE* image) {
    // Validate input image
    if (!image || !image->base_address) {
        LOG_ERROR("Invalid PE image");
        return -1;
    }

    uint8_t* base = (uint8_t*)image->base_address;

    // Parse headers
    DOS_HEADER* dos = (DOS_HEADER*)base;
    NT_HEADERS64* nt = (NT_HEADERS64*)(base + dos->e_lfanew);

    // Locate import directory
    IMAGE_DATA_DIRECTORY import_dir =
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];

    // No imports present
    if (import_dir.VirtualAddress == 0 || import_dir.Size == 0) {
        LOG_INFO("No import table found.");
        return 0;
    }

    LOG_INFO("Import table found (RVA: 0x%X, Size: 0x%X)",
             import_dir.VirtualAddress, import_dir.Size);

    // Ensure import table is within mapped image bounds
    if (import_dir.VirtualAddress + import_dir.Size > image->image_size) {
        LOG_ERROR("Import table out of bounds");
        return -1;
    }

    // Pointer to first import descriptor
    IMAGE_IMPORT_DESCRIPTOR* desc =
        (IMAGE_IMPORT_DESCRIPTOR*)(base + import_dir.VirtualAddress);

    // Iterate over each imported DLL
    while (desc->Name != 0) {

        char* dll_name = (char*)(base + desc->Name);

        printf("DLL: %s\n", dll_name);

        // Use OriginalFirstThunk for names when available
        uint64_t* thunk = NULL;

        if (desc->OriginalFirstThunk) {
            thunk = (uint64_t*)(base + desc->OriginalFirstThunk);
        } else {
            // Fallback: sometimes only FirstThunk is present
            thunk = (uint64_t*)(base + desc->FirstThunk);
        }

        if (!thunk) {
            LOG_WARN("Thunk is NULL for %s", dll_name);
            desc++;
            continue;
        }

        // IAT (Import Address Table) where we write resolved function pointers
        uint64_t* iat = (uint64_t*)(base + desc->FirstThunk);

        // Iterate imported functions
        while (*thunk) {

            uint64_t entry = *thunk;

            // Check if import is by ordinal (highest bit set)
            if (entry & (1ULL << 63)) {

                uint16_t ordinal = entry & 0xFFFF;
                printf("  -> ordinal: %u\n", ordinal);

            } else {

                // Import by name
                IMAGE_IMPORT_BY_NAME* import =
                    (IMAGE_IMPORT_BY_NAME*)(base + entry);

                // Validate pointer bounds
                if ((uint8_t*)import < base ||
                    (uint8_t*)import >= base + image->image_size) {
                    LOG_WARN("Import name out of bounds");
                    break;
                }

                // Resolve function
                void* fn = resolve_ntoskrnl(import->Name);

                printf("  -> %s (%p)\n", import->Name, fn);

                // Write resolved function pointer into IAT
                if (fn) {
                    *iat = (uint64_t)fn;
                }
            }

            thunk++;
            iat++;
        }

        desc++;
    }

    LOG_INFO("Import resolution completed.");
    return 0;
}

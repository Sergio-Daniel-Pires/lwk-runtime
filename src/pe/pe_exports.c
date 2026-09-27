#include "pe/pe_loader.h"
#include "pe/pe_format.h"

#include <string.h>

static int image_rva_ok(const PE_IMAGE* image, uint32_t rva, size_t size) {
    return image && image->base_address &&
           (uint64_t)rva + size <= image->image_size;
}

static int export_directory(const PE_IMAGE* image,
                            const LWK_IMAGE_EXPORT_DIRECTORY** out) {
    DOS_HEADER* dos;
    NT_HEADERS64* nt;
    IMAGE_DATA_DIRECTORY dir;

    if (!image || !image->base_address || image->image_size < sizeof(DOS_HEADER))
        return -1;
    dos = (DOS_HEADER*)image->base_address;
    if (!image_rva_ok(image, (uint32_t)dos->e_lfanew, sizeof(NT_HEADERS64)))
        return -1;
    nt = (NT_HEADERS64*)((uint8_t*)image->base_address + dos->e_lfanew);
    dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dir.VirtualAddress || dir.Size < sizeof(LWK_IMAGE_EXPORT_DIRECTORY) ||
        !image_rva_ok(image, dir.VirtualAddress, dir.Size))
        return -1;
    *out = (const LWK_IMAGE_EXPORT_DIRECTORY*)
        ((const uint8_t*)image->base_address + dir.VirtualAddress);
    return 0;
}

static int export_rva(const PE_IMAGE* image,
                      const LWK_IMAGE_EXPORT_DIRECTORY* directory,
                      uint32_t function_rva, uint64_t* guest_va,
                      PE_EXPORT_KIND* kind) {
    DOS_HEADER* dos = (DOS_HEADER*)image->base_address;
    NT_HEADERS64* nt = (NT_HEADERS64*)((uint8_t*)image->base_address + dos->e_lfanew);
    IMAGE_DATA_DIRECTORY dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (function_rva >= dir.VirtualAddress &&
        function_rva < dir.VirtualAddress + dir.Size) {
        if (kind) *kind = PE_EXPORT_FORWARDER;
        if (guest_va) *guest_va = 0;
        return 0;
    }
    if (!image_rva_ok(image, function_rva, 1)) return -1;
    if (kind) *kind = PE_EXPORT_NAMED;
    if (guest_va) *guest_va = image->guest_base + function_rva;
    (void)directory;
    return 0;
}

int pe_find_export_ordinal(const PE_IMAGE* image, uint16_t ordinal,
                           uint64_t* guest_va, PE_EXPORT_KIND* kind) {
    const LWK_IMAGE_EXPORT_DIRECTORY* d;
    const uint32_t* functions;
    uint32_t index;
    if (export_directory(image, &d) != 0 || ordinal < d->Base)
        return -1;
    index = ordinal - d->Base;
    if (index >= d->NumberOfFunctions ||
        !image_rva_ok(image, d->AddressOfFunctions,
                      (size_t)d->NumberOfFunctions * sizeof(uint32_t)))
        return -1;
    functions = (const uint32_t*)image->base_address + d->AddressOfFunctions / sizeof(uint32_t);
    int result = export_rva(image, d, functions[index], guest_va, kind);
    if (result == 0 && kind && *kind != PE_EXPORT_FORWARDER)
        *kind = PE_EXPORT_ORDINAL;
    return result;
}

int pe_find_export(const PE_IMAGE* image, const char* name,
                   uint64_t* guest_va, PE_EXPORT_KIND* kind) {
    const LWK_IMAGE_EXPORT_DIRECTORY* d;
    const uint32_t* names;
    const uint16_t* ordinals;
    uint32_t i;
    if (!name || export_directory(image, &d) != 0 ||
        !image_rva_ok(image, d->AddressOfNames,
                      (size_t)d->NumberOfNames * sizeof(uint32_t)) ||
        !image_rva_ok(image, d->AddressOfNameOrdinals,
                      (size_t)d->NumberOfNames * sizeof(uint16_t)))
        return -1;
    names = (const uint32_t*)((const uint8_t*)image->base_address + d->AddressOfNames);
    ordinals = (const uint16_t*)((const uint8_t*)image->base_address + d->AddressOfNameOrdinals);
    for (i = 0; i < d->NumberOfNames; ++i) {
        if (!image_rva_ok(image, names[i], 1)) continue;
        if (strcmp((const char*)image->base_address + names[i], name) == 0) {
            int result = pe_find_export_ordinal(
                image, (uint16_t)(d->Base + ordinals[i]), guest_va, kind);
            if (result == 0 && kind && *kind != PE_EXPORT_FORWARDER)
                *kind = PE_EXPORT_NAMED;
            return result;
        }
    }
    return -1;
}

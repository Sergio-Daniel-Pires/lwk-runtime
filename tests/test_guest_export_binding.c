#include "nt/guest_module_registry.h"
#include "pe/pe_format.h"
#include "pe/pe_loader.h"
#include "pe/import_address_space.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int host_export_marker;

static int set_environment(const char* name, const char* value) {
#ifdef _WIN32
    return _putenv_s(name, value);
#else
    return setenv(name, value, 1);
#endif
}

int main(void) {
    const size_t image_size = 0x4000;
    const uint64_t guest_base = UINT64_C(0xFFFFF80030000000);
    uint8_t* backing = calloc(1, image_size);
    if (!backing) return 1;

    DOS_HEADER* dos = (DOS_HEADER*)backing;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x100;
    NT_HEADERS64* nt = (NT_HEADERS64*)(backing + dos->e_lfanew);
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->OptionalHeader.Magic = 0x20B;
    nt->OptionalHeader.ImageBase = guest_base;
    nt->OptionalHeader.SizeOfImage = (uint32_t)image_size;
    nt->OptionalHeader.NumberOfRvaAndSizes = 16;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT] =
        (IMAGE_DATA_DIRECTORY){0x400, 0x100};

    LWK_IMAGE_EXPORT_DIRECTORY* exports =
        (LWK_IMAGE_EXPORT_DIRECTORY*)(backing + 0x400);
    exports->Base = 1;
    exports->NumberOfFunctions = 1;
    exports->NumberOfNames = 1;
    exports->AddressOfFunctions = 0x500;
    exports->AddressOfNames = 0x504;
    exports->AddressOfNameOrdinals = 0x508;
    *(uint32_t*)(backing + 0x500) = 0x800;
    *(uint32_t*)(backing + 0x504) = 0x510;
    *(uint16_t*)(backing + 0x508) = 0;
    memcpy(backing + 0x510, "RtlPcToFileHeader", 18);

    PE_IMAGE image = {
        .base_address = backing,
        .guest_base = guest_base,
        .host_backing = backing,
        .image_size = image_size,
    };
    uint64_t export_guest = 0;
    PE_EXPORT_KIND kind = PE_EXPORT_FORWARDER;
    assert(pe_find_export(&image, "RtlPcToFileHeader", &export_guest, &kind) == 0);
    assert(export_guest == guest_base + 0x800);
    assert(kind == PE_EXPORT_NAMED);

    lwk_guest_module_registry_reset();
    assert(lwk_guest_module_register_image("ntoskrnl.exe", &image) == 0);
    assert(lwk_guest_module_find_base(export_guest) == guest_base);
    assert(lwk_guest_module_bind_export("ntoskrnl.exe",
                                       "RtlPcToFileHeader",
                                       &host_export_marker) == 0);
    assert(lwk_guest_module_resolve_binding(export_guest) == &host_export_marker);

    assert(set_environment("LWK_ADDRESS_MODE", "hybrid") == 0);
    assert(lwk_import_host_target((uintptr_t)export_guest) == &host_export_marker);
    assert(lwk_import_host_target((uintptr_t)(export_guest + 1)) == NULL);

    puts("guest export binding: guest VA -> host target -> module identity OK");
    puts("hint: if this fails, inspect the thunk IAT value and binding before trace divergence");
    free(backing);
    return 0;
}

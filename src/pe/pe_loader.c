#include "pe/pe_loader.h"
#include "pe/pe_format.h"
#include "driver/log.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

PE_IMAGE pe_load(const char* file_path) {
    PE_IMAGE image = {0};
    FILE* file = fopen(file_path, "rb");
    if (!file) {
        LOG_ERROR("Failed to open file: %s", file_path);
        return image;
    }

    DOS_HEADER dos;
    if (fread(&dos, sizeof(dos), 1, file) != 1 || dos.e_magic != IMAGE_DOS_SIGNATURE) {
        LOG_ERROR("Invalid DOS signature or file too small");
        fclose(file);
        return image;
    }

    fseek(file, dos.e_lfanew, SEEK_SET);
    NT_HEADERS64 nt;
    if (fread(&nt, sizeof(nt), 1, file) != 1 || nt.Signature != IMAGE_NT_SIGNATURE) {
        LOG_ERROR("Invalid NT signature");
        fclose(file);
        return image;
    }

    LOG_INFO("Loading PE image: %s (SizeOfImage: 0x%X)", file_path, nt.OptionalHeader.SizeOfImage);

    size_t page_size = 0x1000;
    size_t guard_pages = 2048;
    size_t total_size = nt.OptionalHeader.SizeOfImage + (2 * guard_pages * page_size);

    void* raw = mmap(NULL, total_size,
                     PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

    if (raw == MAP_FAILED) {
        LOG_ERROR("Failed to allocate memory for image+guards");
        fclose(file);
        return image;
    }

    void* guard_before = raw;
    void* image_start = (uint8_t*)raw + guard_pages * page_size;
    void* guard_after = (uint8_t*)image_start + nt.OptionalHeader.SizeOfImage;

    mprotect(guard_before, guard_pages * page_size, PROT_NONE);
    mprotect(guard_after, guard_pages * page_size, PROT_NONE);

    void* base = mmap(image_start, nt.OptionalHeader.SizeOfImage,
                      PROT_READ | PROT_WRITE | PROT_EXEC,
                      MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);

    if (base == MAP_FAILED) {
        LOG_ERROR("Failed to map image region");
        munmap(raw, total_size);
        fclose(file);
        return image;
    }

    LOG_INFO("PE mapped with guards: image=%p size=0x%X guards=%zupages [%p-%p] [%p-%p]",
             base, nt.OptionalHeader.SizeOfImage, guard_pages,
             guard_before, image_start, guard_after,
             (uint8_t*)guard_after + guard_pages * page_size);

    // Map headers
    fseek(file, 0, SEEK_SET);
    if (fread(base, nt.OptionalHeader.SizeOfHeaders, 1, file) != 1) {
        LOG_ERROR("Failed to read headers");
        fclose(file);
        return image;
    }

    // Re-locate sections based on headers in mapped memory
    DOS_HEADER* mapped_dos = (DOS_HEADER*)base;
    NT_HEADERS64* mapped_nt = (NT_HEADERS64*)((uint8_t*)base + mapped_dos->e_lfanew);
    SECTION_HEADER* sections = (SECTION_HEADER*)((uint8_t*)mapped_nt + sizeof(uint32_t) +
                               sizeof(FILE_HEADER) + mapped_nt->FileHeader.SizeOfOptionalHeader);

    for (int i = 0; i < mapped_nt->FileHeader.NumberOfSections; i++) {
        SECTION_HEADER* s = &sections[i];
        if (s->SizeOfRawData > 0) {
            fseek(file, s->PointerToRawData, SEEK_SET);
            uint8_t* dest = (uint8_t*)base + s->VirtualAddress;

            fseek(file, s->PointerToRawData, SEEK_SET);

            if (fread(dest, s->SizeOfRawData, 1, file) != 1) {
                LOG_ERROR("Failed to read section");
                fclose(file);
                return image;
            }

            if (s->VirtualSize > s->SizeOfRawData) {
                memset(dest + s->SizeOfRawData, 0,
                    s->VirtualSize - s->SizeOfRawData);
            }
            LOG_DEBUG("Mapped section %-8.8s to RVA 0x%X (Size: 0x%X)",
                      s->Name, s->VirtualAddress, s->SizeOfRawData);
        }
    }

    image.base_address = base;
    image.image_size = mapped_nt->OptionalHeader.SizeOfImage;
    image.guard_before = guard_before;
    image.guard_after  = guard_after;
    image.guard_size   = guard_pages * page_size;
    image.entry_point = (uint8_t*)base + mapped_nt->OptionalHeader.AddressOfEntryPoint;

    LOG_INFO("PE loaded successfully. Entry point: %p", image.entry_point);
    
    // Patch security cookie to avoid int 0x29 call
    // The driver checks a value at offset 0x3000 (in .data section)
    // If it's 0 or equals magic value 0x2b992ddfa232, it calls int 0x29
    // We set it to a random value to satisfy the check
    uint64_t* security_cookie = (uint64_t*)((uint8_t*)base + 0x3000);
    uint64_t original_value = *security_cookie;
    
    // Set to a value that's not 0 and not the magic value
    // Using 0x123456789ABCDEF0 as a safe value
    uint64_t safe_value = 0x123456789ABCDEF0;
    if (original_value == 0 || original_value == 0x2b992ddfa232) {
        *security_cookie = safe_value;
        LOG_DEBUG("Patched security cookie at %p: 0x%lx -> 0x%lx", 
                  security_cookie, original_value, safe_value);
    }

    fclose(file);
    return image;
}

int pe_map_sections(PE_IMAGE* image, const void* buffer) {
    // Stub or specialized implementation
    return 0;
}

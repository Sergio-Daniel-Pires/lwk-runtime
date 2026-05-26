#include "pe/pe_loader.h"
#include "pe/pe_format.h"
#include "driver/log.h"
#include "nt/runtime_event_trace.h" // g_bp_image_base/end for crash classification
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <sys/mman.h>
#include <unistd.h>
#endif
#include "nt/platform/platform.h"

static int map_pe_sections(FILE* file, void* base) {
    DOS_HEADER* mdos = (DOS_HEADER*)base;
    NT_HEADERS64* mnt = (NT_HEADERS64*)((uint8_t*)base + mdos->e_lfanew);
    SECTION_HEADER* secs = (SECTION_HEADER*)((uint8_t*)mnt + sizeof(uint32_t) +
                            sizeof(FILE_HEADER) + mnt->FileHeader.SizeOfOptionalHeader);

    for (int i = 0; i < mnt->FileHeader.NumberOfSections; i++) {
        SECTION_HEADER* s = &secs[i];
        if (s->SizeOfRawData > 0) {
            uint8_t* dest = (uint8_t*)base + s->VirtualAddress;
            fseek(file, s->PointerToRawData, SEEK_SET);
            if (fread(dest, s->SizeOfRawData, 1, file) != 1) {
                LOG_ERROR("Failed to read section %d", i);
                return -1;
            }
            if (s->VirtualSize > s->SizeOfRawData)
                memset(dest + s->SizeOfRawData, 0, s->VirtualSize - s->SizeOfRawData);
        }
    }
    return 0;
}

static void patch_security_cookie(void* base) {
    uint64_t* cookie = (uint64_t*)((uint8_t*)base + 0x3000);
    if (*cookie == 0 || *cookie == 0x2b992ddfa232)
        *cookie = 0x123456789ABCDEF0;
}

PE_IMAGE pe_load(const char* file_path) {
    PE_IMAGE image = {0};
#ifdef _WIN32
    wchar_t wpath[1024];
    MultiByteToWideChar(CP_UTF8, 0, file_path, -1, wpath, 1024);
    wchar_t wmode[] = L"rb";
    FILE* file = _wfopen(wpath, wmode);
#else
    FILE* file = fopen(file_path, "rb");
#endif
    if (!file) { LOG_ERROR("Failed to open file: %s", file_path); return image; }

    DOS_HEADER dos;
    if (fread(&dos, sizeof(dos), 1, file) != 1 || dos.e_magic != IMAGE_DOS_SIGNATURE) {
        LOG_ERROR("Invalid DOS signature"); fclose(file); return image;
    }

    fseek(file, dos.e_lfanew, SEEK_SET);
    NT_HEADERS64 nt;
    if (fread(&nt, sizeof(nt), 1, file) != 1 || nt.Signature != IMAGE_NT_SIGNATURE) {
        LOG_ERROR("Invalid NT signature"); fclose(file); return image;
    }

    size_t img_size = nt.OptionalHeader.SizeOfImage;
    uint64_t preferred_base = nt.OptionalHeader.ImageBase;
    LOG_INFO("Loading PE: %s SizeOfImage=0x%X ImageBase=0x%lx", file_path, img_size, (unsigned long)preferred_base);

    // Try loading at preferred ImageBase
    void* base = mmap((void*)(uintptr_t)preferred_base, img_size,
                      PROT_READ | PROT_WRITE | PROT_EXEC,
                      MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);

    if (base == MAP_FAILED) {
        base = mmap((void*)(uintptr_t)preferred_base, img_size,
                    PROT_READ | PROT_WRITE | PROT_EXEC,
                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    }

    if (base != MAP_FAILED && (uintptr_t)base == preferred_base) {
        LOG_INFO("Loaded at preferred ImageBase 0x%lx (delta=0)", (unsigned long)preferred_base);
        image.fixed_base = 1;
    } else {
        if (base != MAP_FAILED) munmap(base, img_size);
        LOG_INFO("Preferred base 0x%lx unavailable, loading at random address", (unsigned long)preferred_base);

        // Fallback: randomized base with guard pages
        size_t page_size = 0x1000, guard_pages = 8192;
        size_t total = img_size + 2 * guard_pages * page_size;
        void* raw = mmap(NULL, total, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (raw == MAP_FAILED) { LOG_ERROR("Failed to allocate image+guards"); fclose(file); return image; }

        void* gb = raw;
        void* is = (uint8_t*)raw + guard_pages * page_size;
        void* ga = (uint8_t*)is + img_size;
        mprotect(gb, guard_pages * page_size, PROT_NONE);
        mprotect(ga, guard_pages * page_size, PROT_NONE);

        base = mmap(is, img_size, PROT_READ | PROT_WRITE | PROT_EXEC,
                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (base == MAP_FAILED) { LOG_ERROR("Failed to map image region"); munmap(raw, total); fclose(file); return image; }

        image.guard_before = gb;
        image.guard_after = ga;
        image.guard_size = guard_pages * page_size;
        image.fixed_base = 0;
        LOG_INFO("PE mapped with guards at %p (size 0x%X)", base, img_size);
    }

    // Read headers
    fseek(file, 0, SEEK_SET);
    if (fread(base, nt.OptionalHeader.SizeOfHeaders, 1, file) != 1) {
        LOG_ERROR("Failed to read headers"); fclose(file); return image;
    }

    if (map_pe_sections(file, base) != 0) { fclose(file); return image; }

    DOS_HEADER* mdos = (DOS_HEADER*)base;
    NT_HEADERS64* mnt = (NT_HEADERS64*)((uint8_t*)base + mdos->e_lfanew);

    image.base_address = base;
    image.image_size = img_size;
    image.entry_point = (uint8_t*)base + mnt->OptionalHeader.AddressOfEntryPoint;

    // Make guest image bounds available globally (used by Windows crash capture)
    g_bp_image_base = (uintptr_t)base;
    g_bp_image_end  = (uintptr_t)base + img_size;

    patch_security_cookie(base);

    LOG_INFO("PE load complete. Entry: %p fixed_base=%d", image.entry_point, image.fixed_base);
    fclose(file);
    return image;
}

// Deprecated thin wrapper — kept for compatibility
PE_IMAGE pe_load_fixed(const char* file_path, uintptr_t target_base) {
    (void)target_base; // pe_load now tries preferred base automatically
    return pe_load(file_path);
}

int pe_map_sections(PE_IMAGE* image, const void* buffer) {
    (void)image; (void)buffer;
    return 0;
}

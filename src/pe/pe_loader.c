#include "pe/pe_loader.h"
#include "pe/pe_format.h"
#include "runtime/address_space.h"
#include "nt/page_provider.h"
#include "driver/log.h"
#include "nt/runtime_event_trace.h" // g_bp_image_base/end for crash classification
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif
#endif
#include "nt/platform/platform.h"

#define IMAGE_SCN_MEM_EXECUTE 0x20000000u
#define IMAGE_SCN_MEM_READ    0x40000000u
#define IMAGE_SCN_MEM_WRITE   0x80000000u
#define IMAGE_LOAD_CONFIG_SECURITY_COOKIE_OFFSET 0x58u

static int map_pe_sections(FILE* file, void* base, long file_size) {
    DOS_HEADER* mdos = (DOS_HEADER*)base;
    NT_HEADERS64* mnt = (NT_HEADERS64*)((uint8_t*)base + mdos->e_lfanew);
    SECTION_HEADER* secs = (SECTION_HEADER*)((uint8_t*)mnt + sizeof(uint32_t) +
                            sizeof(FILE_HEADER) + mnt->FileHeader.SizeOfOptionalHeader);

    for (int i = 0; i < mnt->FileHeader.NumberOfSections; i++) {
        SECTION_HEADER* s = &secs[i];
        size_t mapped_size = s->VirtualSize > s->SizeOfRawData ? s->VirtualSize : s->SizeOfRawData;
        if (s->VirtualAddress >= mnt->OptionalHeader.SizeOfImage ||
            mapped_size > mnt->OptionalHeader.SizeOfImage - s->VirtualAddress ||
            (s->SizeOfRawData > 0 &&
                (uint64_t)s->PointerToRawData + s->SizeOfRawData > (uint64_t)file_size)) {
            LOG_ERROR("PE section %d exceeds file/image bounds", i);
            return -1;
        }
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

static void patch_security_cookie(void* base, const NT_HEADERS64* nt,
                                  const SECTION_HEADER* sections) {
    const IMAGE_DATA_DIRECTORY* directory =
        &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG];
    if (!directory->VirtualAddress ||
        directory->Size < IMAGE_LOAD_CONFIG_SECURITY_COOKIE_OFFSET + sizeof(uint64_t) ||
        directory->VirtualAddress > nt->OptionalHeader.SizeOfImage ||
        directory->Size > nt->OptionalHeader.SizeOfImage - directory->VirtualAddress) {
        LOG_DEBUG("PE has no usable Load Config SecurityCookie directory");
        return;
    }

    const uint8_t* load_config = (const uint8_t*)base + directory->VirtualAddress;
    uint64_t cookie_va = 0;
    memcpy(&cookie_va, load_config + IMAGE_LOAD_CONFIG_SECURITY_COOKIE_OFFSET,
           sizeof(cookie_va));
    uint64_t image_base = nt->OptionalHeader.ImageBase;
    if (cookie_va < image_base ||
        cookie_va - image_base >= nt->OptionalHeader.SizeOfImage ||
        cookie_va - image_base > UINT32_MAX) {
        LOG_WARN("PE Load Config SecurityCookie VA is outside the image: 0x%llX",
                 (unsigned long long)cookie_va);
        return;
    }

    uint32_t cookie_rva = (uint32_t)(cookie_va - image_base);
    const SECTION_HEADER* cookie_section = NULL;
    for (int i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        const SECTION_HEADER* section = &sections[i];
        size_t section_size = section->VirtualSize;
        if (section_size < section->SizeOfRawData)
            section_size = section->SizeOfRawData;
        if (cookie_rva >= section->VirtualAddress &&
            (size_t)(cookie_rva - section->VirtualAddress) + sizeof(uint64_t) <= section_size) {
            cookie_section = section;
            break;
        }
    }
    if (!cookie_section ||
        !(cookie_section->Characteristics & IMAGE_SCN_MEM_WRITE)) {
        LOG_WARN("PE SecurityCookie RVA 0x%X is not in writable image data",
                 cookie_rva);
        return;
    }

    uint64_t* cookie = (uint64_t*)((uint8_t*)base + cookie_rva);
    const uint64_t default_cookie = UINT64_C(0x2B992DDFA232);
    if (*cookie == 0 || *cookie == default_cookie) {
        /* Windows' loader initializes the default /GS cookie before DriverEntry.
         * Some drivers call __security_init_cookie(), which fastfails if the
         * image still carries the compile-time default value. */
        uint64_t new_cookie = default_cookie ^ (uint64_t)(uintptr_t)base;
        if (new_cookie == 0 || new_cookie == default_cookie)
            new_cookie = default_cookie + 1;
        *cookie = new_cookie;
    }
    LOG_INFO("[SECURITY_COOKIE] rva=0x%X value=0x%016llX section=%.8s",
             cookie_rva, (unsigned long long)*cookie, cookie_section->Name);
}

static uint32_t section_permissions(uint32_t characteristics) {
    uint32_t permissions = 0;
    if (characteristics & IMAGE_SCN_MEM_READ) permissions |= LWK_REGION_PERM_READ;
    if (characteristics & IMAGE_SCN_MEM_WRITE) permissions |= LWK_REGION_PERM_WRITE;
    if (characteristics & IMAGE_SCN_MEM_EXECUTE) permissions |= LWK_REGION_PERM_EXEC;
    return permissions ? permissions : LWK_REGION_PERM_READ;
}

static void register_guest_image(const PE_IMAGE* image, const NT_HEADERS64* nt,
                                 const SECTION_HEADER* sections) {
    if (!lwk_address_mode_is_hybrid() && !lwk_address_mode_is_strict() &&
        !lwk_address_mode_is_windows_profile()) return;

    uint64_t generation = 0;
    (void)lwk_address_space_register(
        image->guest_base, image->host_backing, nt->OptionalHeader.SizeOfHeaders,
        LWK_REGION_PERM_READ, LWK_REGION_IMAGE_DATA, 0, &generation);

    for (int i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        size_t size = sections[i].VirtualSize;
        if (size < sections[i].SizeOfRawData) size = sections[i].SizeOfRawData;
        if (!size) continue;
        LwkRegionClass kind =
            (image->executable && (sections[i].Characteristics & IMAGE_SCN_MEM_EXECUTE))
                ? LWK_REGION_IMAGE_CODE : LWK_REGION_IMAGE_DATA;
        uint32_t permissions = section_permissions(sections[i].Characteristics);
        if (!image->executable) {
            permissions &= ~LWK_REGION_PERM_EXEC;
            /* Guest-backed NT data is a modeled writable kernel state surface;
             * keep code non-executable but allow state writes through it. */
            permissions |= LWK_REGION_PERM_WRITE;
        }
        if (!permissions) permissions = LWK_REGION_PERM_READ;
        if (lwk_address_space_register(
                image->guest_base + sections[i].VirtualAddress,
                (uint8_t*)image->host_backing + sections[i].VirtualAddress,
                size, permissions, kind,
                0, &generation) != 0) {
            LOG_WARN("guest IMAGE region overlap at RVA 0x%X",
                     sections[i].VirtualAddress);
        }
    }
    for (size_t offset = 0; offset < image->image_size; offset += LWK_PAGE_SIZE) {
        LWK_PAGE_INFO page = {
            image->guest_base + offset, image->guest_base + offset,
            LWK_PAGE_PRESENT | LWK_PAGE_WRITE, LWK_PAGE_IMAGE,
            (uint8_t*)image->host_backing + offset
        };
        (void)lwk_page_provider_register(&page);
    }
}

static PE_IMAGE pe_load_internal(const char* file_path,
                                 int has_guest_base,
                                 uint64_t requested_guest_base) {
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

    if (fseek(file, 0, SEEK_END) != 0) { fclose(file); return image; }
    long file_size = ftell(file);
    if (file_size < 0) { fclose(file); return image; }
    rewind(file);

    DOS_HEADER dos;
    if (fread(&dos, sizeof(dos), 1, file) != 1 || dos.e_magic != IMAGE_DOS_SIGNATURE) {
        LOG_ERROR("Invalid DOS signature"); fclose(file); return image;
    }

    if (dos.e_lfanew < (long)sizeof(dos) || dos.e_lfanew > file_size - (long)sizeof(NT_HEADERS64)) {
        LOG_ERROR("Invalid PE e_lfanew bounds"); fclose(file); return image;
    }
    fseek(file, dos.e_lfanew, SEEK_SET);
    NT_HEADERS64 nt;
    if (fread(&nt, sizeof(nt), 1, file) != 1 || nt.Signature != IMAGE_NT_SIGNATURE) {
        LOG_ERROR("Invalid NT signature"); fclose(file); return image;
    }

    size_t img_size = nt.OptionalHeader.SizeOfImage;
    uint64_t preferred_base = nt.OptionalHeader.ImageBase;
    LOG_INFO("Loading PE: %s SizeOfImage=0x%X ImageBase=0x%lx", file_path, img_size, (unsigned long)preferred_base);

    // Test mode deliberately separates guest identity from executable backing.
    int force_divergent_base = getenv("LWK_FORCE_IMAGE_DIVERGENT_BASE") != NULL;
    /* LWK_IMAGE_BASE=<va>: load and identify the image at an explicit base,
     * i.e. reproduce a relocated kernel module (delta != 0). */
    uint64_t requested_image_base = 0;
    {
        const char* image_base_env = getenv("LWK_IMAGE_BASE");
        if (image_base_env && *image_base_env)
            requested_image_base = strtoull(image_base_env, NULL, 0);
        if (requested_image_base && requested_image_base == preferred_base)
            requested_image_base = 0;
    }
    int forced_image_base = 0;
    int executable_alias = getenv("LWK_IMAGE_EXEC_ALIAS") != NULL &&
                           (lwk_address_mode_is_hybrid() || lwk_address_mode_is_strict());
    void* base = NULL;
    void* executable_base = NULL;
#ifndef _WIN32
    int shared_fd = -1;
    if (executable_alias) {
        shared_fd = (int)syscall(SYS_memfd_create, "lwk-pe-image", MFD_CLOEXEC);
        if (shared_fd >= 0 && ftruncate(shared_fd, (off_t)img_size) == 0) {
            base = mmap(NULL, img_size, PROT_READ | PROT_WRITE | PROT_EXEC,
                        MAP_SHARED, shared_fd, 0);
            executable_base = mmap((void*)(uintptr_t)preferred_base, img_size,
                                   PROT_READ | PROT_WRITE | PROT_EXEC,
                                   MAP_SHARED | MAP_FIXED_NOREPLACE, shared_fd, 0);
            if (base == MAP_FAILED || executable_base == MAP_FAILED ||
                (uintptr_t)executable_base != preferred_base) {
                if (base != MAP_FAILED && base) munmap(base, img_size);
                if (executable_base != MAP_FAILED && executable_base)
                    munmap(executable_base, img_size);
                base = NULL;
                executable_base = NULL;
            }
        }
        if (shared_fd >= 0) close(shared_fd);
        if (!base) {
            LOG_ERROR("Failed to create shared guest IMAGE alias at 0x%lx",
                      (unsigned long)preferred_base);
            fclose(file);
            return image;
        }
        LOG_INFO("IMAGE executable alias: host=%p guest=%p size=0x%X",
                 base, executable_base, (unsigned)img_size);
    }
#endif

    /* LWK_IMAGE_BASE: map the image at an explicit address so a relocated
     * module can be reproduced (relocations then see delta != 0). */
    if (requested_image_base && !executable_alias && !has_guest_base) {
        base = lwk_vm_map((void*)(uintptr_t)requested_image_base, img_size,
                          LWK_VM_PROT_RWX,
                          LWK_VM_MAP_PRIVATE | LWK_VM_MAP_ANON | LWK_VM_MAP_FIXED_NOREPLACE);
        if (!base || (uintptr_t)base != requested_image_base) {
            LOG_ERROR("LWK_IMAGE_BASE=0x%llx unavailable (base=%p)",
                      (unsigned long long)requested_image_base, base);
            if (base) lwk_vm_unmap(base, img_size);
            fclose(file);
            return image;
        }
        forced_image_base = 1;
        LOG_INFO("[IMAGE_BASE] preferred=0x%llx requested=0x%llx delta=0x%llx",
                 (unsigned long long)preferred_base,
                 (unsigned long long)requested_image_base,
                 (unsigned long long)(requested_image_base - preferred_base));
    }

    /* A guest-backed image must never claim its preferred host VA: that VA
     * may already be occupied by another loaded image. */
    if (!has_guest_base && !executable_alias && !force_divergent_base &&
        !forced_image_base) {
        base = lwk_vm_map((void*)(uintptr_t)preferred_base, img_size,
                          LWK_VM_PROT_RWX,
                          LWK_VM_MAP_PRIVATE | LWK_VM_MAP_ANON | LWK_VM_MAP_FIXED_NOREPLACE);
    }

    if (executable_alias) {
        image.fixed_base = 1;
        image.executable_alias = 1;
    } else if (base && (uintptr_t)base == preferred_base) {
        LOG_INFO("Loaded at preferred ImageBase 0x%lx (delta=0)", (unsigned long)preferred_base);
        image.fixed_base = 1;
    } else if (forced_image_base) {
        image.fixed_base = 0;
        LOG_INFO("Loaded at LWK_IMAGE_BASE 0x%llx (delta=0x%llx)",
                 (unsigned long long)requested_image_base,
                 (unsigned long long)(requested_image_base - preferred_base));
    } else {
        if (base) lwk_vm_unmap(base, img_size);
        LOG_INFO("Preferred base 0x%lx unavailable, loading at random address", (unsigned long)preferred_base);

        // Windows: simple allocation (MAP_FIXED inside committed region fails on Win32)
#ifdef _WIN32
        base = lwk_vm_map(NULL, img_size,
                          LWK_VM_PROT_RWX,
                          LWK_VM_MAP_PRIVATE | LWK_VM_MAP_ANON);
        if (!base) { LOG_ERROR("Failed to map image region"); fclose(file); return image; }
        image.guard_before = NULL;
        image.guard_after = NULL;
        image.guard_size = 0;
        image.fixed_base = 0;
        LOG_INFO("PE mapped at %p (size 0x%X)", base, img_size);
#else
        // Linux: randomized base with guard pages
        size_t page_size = 0x1000, guard_pages = 8192;
        size_t total = img_size + 2 * guard_pages * page_size;
        void* raw = lwk_vm_map(NULL, total,
                               LWK_VM_PROT_RW,
                               LWK_VM_MAP_PRIVATE | LWK_VM_MAP_ANON);
        if (!raw) { LOG_ERROR("Failed to allocate image+guards"); fclose(file); return image; }

        void* gb = raw;
        void* is = (uint8_t*)raw + guard_pages * page_size;
        void* ga = (uint8_t*)is + img_size;
        lwk_vm_protect(gb, guard_pages * page_size, LWK_VM_PROT_NONE);
        lwk_vm_protect(ga, guard_pages * page_size, LWK_VM_PROT_NONE);

        base = lwk_vm_map(is, img_size,
                          LWK_VM_PROT_RWX,
                          LWK_VM_MAP_PRIVATE | LWK_VM_MAP_ANON | LWK_VM_MAP_FIXED);
        if (!base) { LOG_ERROR("Failed to map image region"); lwk_vm_unmap(raw, total); fclose(file); return image; }

        image.guard_before = gb;
        image.guard_after = ga;
        image.guard_size = guard_pages * page_size;
        image.fixed_base = 0;
        LOG_INFO("PE mapped with guards at %p (size 0x%X)", base, img_size);
#endif
    }

    // Read headers
    fseek(file, 0, SEEK_SET);
    if (fread(base, nt.OptionalHeader.SizeOfHeaders, 1, file) != 1) {
        LOG_ERROR("Failed to read headers"); fclose(file); return image;
    }

    if (map_pe_sections(file, base, file_size) != 0) { fclose(file); return image; }

    DOS_HEADER* mdos = (DOS_HEADER*)base;
    NT_HEADERS64* mnt = (NT_HEADERS64*)((uint8_t*)base + mdos->e_lfanew);

    image.base_address = base;
    image.host_backing = base;
    image.executable_base = executable_base ? executable_base : base;
    image.preferred_base = preferred_base;
    image.guest_base = (lwk_address_mode_is_hybrid() || lwk_address_mode_is_strict())
        ? preferred_base : (uintptr_t)base;
    /* A forced base is the guest base too: the module really is relocated,
     * so its identity and its code must agree (relocations add delta). */
    if (forced_image_base)
        image.guest_base = (uintptr_t)base;
    if (has_guest_base) {
        image.guest_base = requested_guest_base;
    } else if (lwk_address_mode_is_windows_profile()) {
        const char* profile_base = getenv("LWK_WINDOWS_IMAGE_BASE");
        if (profile_base && *profile_base)
            image.guest_base = (uintptr_t)strtoull(profile_base, NULL, 0);
    }
    image.image_size = img_size;
    image.executable = has_guest_base ? 0 : 1;
    image.entry_point = (uint8_t*)image.executable_base +
                         mnt->OptionalHeader.AddressOfEntryPoint;
    image.guest_entry_point = image.guest_base +
                              mnt->OptionalHeader.AddressOfEntryPoint;

    SECTION_HEADER* loaded_sections = (SECTION_HEADER*)
        ((uint8_t*)mnt + sizeof(uint32_t) + sizeof(FILE_HEADER) +
         mnt->FileHeader.SizeOfOptionalHeader);
    register_guest_image(&image, mnt, loaded_sections);

    // Make guest image bounds available globally (used by Windows crash capture)
    g_bp_image_base = (uintptr_t)image.executable_base;
    g_bp_image_end  = (uintptr_t)image.executable_base + img_size;

    /* Kernel image backing must remain byte-faithful to the supplied PE. */
    if (!has_guest_base)
        patch_security_cookie(base, mnt, loaded_sections);

    LOG_INFO("PE load complete. Entry: %p fixed_base=%d", image.entry_point, image.fixed_base);
    fclose(file);
    return image;
}


#define PE_EXCEPTION_CACHE_MAX 8
typedef struct {
    const void* host_backing;
    size_t image_size;
    uint32_t header_rva;
    uint32_t header_size;
    uint32_t resolved_rva;
    uint32_t resolved_size;
    int valid;
} PE_EXCEPTION_CACHE_ENTRY;

static PE_EXCEPTION_CACHE_ENTRY g_exception_cache[PE_EXCEPTION_CACHE_MAX];
static unsigned g_exception_cache_next;

static int pe_image_header(const PE_IMAGE* image, const NT_HEADERS64** nt_out,
                           const SECTION_HEADER** sections_out) {
    if (!image || !image->host_backing || image->image_size < sizeof(DOS_HEADER))
        return -1;
    const uint8_t* bytes = (const uint8_t*)image->host_backing;
    const DOS_HEADER* dos = (const DOS_HEADER*)bytes;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0 ||
        (uint64_t)dos->e_lfanew + sizeof(NT_HEADERS64) > image->image_size)
        return -1;
    const NT_HEADERS64* nt = (const NT_HEADERS64*)(bytes + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.NumberOfRvaAndSizes < 4 ||
        nt->FileHeader.NumberOfSections > 96)
        return -1;
    uint64_t sections_offset = (uint64_t)dos->e_lfanew +
        sizeof(uint32_t) + sizeof(FILE_HEADER) +
        nt->FileHeader.SizeOfOptionalHeader;
    uint64_t sections_size = (uint64_t)nt->FileHeader.NumberOfSections *
        sizeof(SECTION_HEADER);
    if (sections_offset > image->image_size ||
        sections_size > image->image_size - sections_offset)
        return -1;
    if (nt_out) *nt_out = nt;
    if (sections_out)
        *sections_out = (const SECTION_HEADER*)(bytes + sections_offset);
    return 0;
}

static int pe_runtime_function_entry_valid(const PE_IMAGE* image,
                                           uint32_t entry_rva,
                                           uint32_t* begin_out) {
    const uint8_t* bytes = (const uint8_t*)image->host_backing;
    if ((uint64_t)entry_rva + 12 > image->image_size) return 0;
    uint32_t begin, end, unwind_rva;
    memcpy(&begin, bytes + entry_rva, sizeof(begin));
    memcpy(&end, bytes + entry_rva + 4, sizeof(end));
    memcpy(&unwind_rva, bytes + entry_rva + 8, sizeof(unwind_rva));
    if (!begin || begin >= end || end > image->image_size ||
        unwind_rva < 4 || unwind_rva >= image->image_size - 4)
        return 0;
    const uint8_t* unwind = bytes + unwind_rva;
    unsigned version = unwind[0] & 7u;
    if (version < 1u || version > 3u) return 0;
    unsigned slots = unwind[2];
    if ((uint64_t)unwind_rva + 4 + (uint64_t)slots * 2 > image->image_size)
        return 0;
    if (begin_out) *begin_out = begin;
    return 1;
}

int pe_validate_exception_directory(const PE_IMAGE* image, uint32_t rva,
                                    uint32_t size) {
    if (!image || !image->host_backing || !rva || size < 12 || size % 12 ||
        (uint64_t)rva + size > image->image_size)
        return 0;
    uint32_t count = size / 12;
    uint32_t previous_begin = 0;
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t begin = 0;
        if (!pe_runtime_function_entry_valid(image,
                rva + i * 12, &begin))
            return 0;
        if (i && begin <= previous_begin) return 0;
        previous_begin = begin;
    }
    return 1;
}

static int pe_scan_exception_directory(const PE_IMAGE* image,
                                       uint32_t* rva_out, uint32_t* size_out) {
    const NT_HEADERS64* nt = NULL;
    const SECTION_HEADER* sections = NULL;
    if (pe_image_header(image, &nt, &sections) != 0 ||
        !nt->FileHeader.SizeOfOptionalHeader)
        return -1;
    uint32_t best_count = 0, best_rva = 0;
    for (unsigned i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        const SECTION_HEADER* section = &sections[i];
        if (section->Characteristics & IMAGE_SCN_MEM_EXECUTE) continue;
        uint32_t available = section->VirtualSize > section->SizeOfRawData
            ? section->VirtualSize : section->SizeOfRawData;
        if (!available || available < 12 || section->VirtualAddress >= image->image_size ||
            available > image->image_size - section->VirtualAddress)
            continue;
        uint32_t pos = section->VirtualAddress;
        uint32_t limit = section->VirtualAddress + available;
        while (pos < limit && limit - pos >= 12) {
            uint32_t first_begin = 0;
            if (!pe_runtime_function_entry_valid(image, pos, &first_begin)) {
                pos += 4;
                continue;
            }
            uint32_t count = 1;
            uint32_t previous = first_begin;
            uint32_t cursor = pos + 12;
            while (cursor < limit && limit - cursor >= 12) {
                uint32_t begin = 0;
                if (!pe_runtime_function_entry_valid(image, cursor, &begin) ||
                    begin <= previous)
                    break;
                ++count;
                previous = begin;
                cursor += 12;
            }
            if (count > best_count) {
                best_count = count;
                best_rva = pos;
            }
            pos = count > 1 ? cursor : pos + 4;
        }
    }
    if (best_count < 2) return -1;
    *rva_out = best_rva;
    *size_out = best_count * 12;
    return 0;
}

int pe_resolve_exception_directory(const PE_IMAGE* image, uint32_t* rva,
                                   uint32_t* size) {
    if (!image || !rva || !size) return -1;
    const NT_HEADERS64* nt = NULL;
    if (pe_image_header(image, &nt, NULL) != 0) return -1;
    uint32_t header_rva = nt->OptionalHeader.DataDirectory[3].VirtualAddress;
    uint32_t header_size = nt->OptionalHeader.DataDirectory[3].Size;

    for (unsigned i = 0; i < g_exception_cache_next &&
                         i < PE_EXCEPTION_CACHE_MAX; ++i) {
        PE_EXCEPTION_CACHE_ENTRY* e = &g_exception_cache[i];
        if (e->host_backing == image->host_backing &&
            e->image_size == image->image_size &&
            e->header_rva == header_rva &&
            e->header_size == header_size) {
            if (!e->valid) return -1;
            *rva = e->resolved_rva;
            *size = e->resolved_size;
            return 0;
        }
    }

    uint32_t resolved_rva = 0, resolved_size = 0;
    int valid = 0;
    if (pe_validate_exception_directory(image, header_rva, header_size)) {
        resolved_rva = header_rva;
        resolved_size = header_size;
        valid = 1;
    } else if (pe_scan_exception_directory(image, &resolved_rva,
                                          &resolved_size) == 0) {
        fprintf(stderr,
                "[PE_EXCEPTION_DIRECTORY] recovered rva=0x%X size=0x%X "
                "header_rva=0x%X header_size=0x%X\n",
                resolved_rva, resolved_size, header_rva, header_size);
        valid = 1;
    }

    PE_EXCEPTION_CACHE_ENTRY* slot;
    if (g_exception_cache_next < PE_EXCEPTION_CACHE_MAX) {
        slot = &g_exception_cache[g_exception_cache_next++];
    } else {
        slot = &g_exception_cache[0];
        for (unsigned i = 1; i < PE_EXCEPTION_CACHE_MAX; ++i) {
            if (g_exception_cache[i].image_size < slot->image_size)
                slot = &g_exception_cache[i];
        }
    }
    slot->host_backing = image->host_backing;
    slot->image_size = image->image_size;
    slot->header_rva = header_rva;
    slot->header_size = header_size;
    slot->resolved_rva = resolved_rva;
    slot->resolved_size = resolved_size;
    slot->valid = valid;
    if (!valid) return -1;
    *rva = resolved_rva;
    *size = resolved_size;
    return 0;
}

PE_IMAGE pe_load(const char* file_path) {
    return pe_load_internal(file_path, 0, 0);
}

PE_IMAGE pe_load_at_guest_base(const char* file_path, uint64_t guest_base) {
    return pe_load_internal(file_path, 1, guest_base);
}

// Deprecated thin wrapper — kept for compatibility
PE_IMAGE pe_load_fixed(const char* file_path, uintptr_t target_base) {
    return pe_load_at_guest_base(file_path, target_base);
}

int pe_map_sections(PE_IMAGE* image, const void* buffer) {
    (void)image; (void)buffer;
    return 0;
}

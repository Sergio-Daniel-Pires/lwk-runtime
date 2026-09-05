#include "pe/pe_loader.h"
#include "pe/pe_format.h"
#include "runtime/address_space.h"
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
            (sections[i].Characteristics & IMAGE_SCN_MEM_EXECUTE)
                ? LWK_REGION_IMAGE_CODE : LWK_REGION_IMAGE_DATA;
        if (lwk_address_space_register(
                image->guest_base + sections[i].VirtualAddress,
                (uint8_t*)image->host_backing + sections[i].VirtualAddress,
                size, section_permissions(sections[i].Characteristics), kind,
                0, &generation) != 0) {
            LOG_WARN("guest IMAGE region overlap at RVA 0x%X",
                     sections[i].VirtualAddress);
        }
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

    // Test mode deliberately separates guest identity from executable backing.
    int force_divergent_base = getenv("LWK_FORCE_IMAGE_DIVERGENT_BASE") != NULL;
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

    if (!executable_alias && !force_divergent_base) {
        base = lwk_vm_map((void*)(uintptr_t)preferred_base, img_size,
                          LWK_VM_PROT_RWX,
                          LWK_VM_MAP_PRIVATE | LWK_VM_MAP_ANON | LWK_VM_MAP_FIXED_NOREPLACE);
    }

    if (!executable_alias && !base && !force_divergent_base) {
        base = lwk_vm_map((void*)(uintptr_t)preferred_base, img_size,
                          LWK_VM_PROT_RWX,
                          LWK_VM_MAP_PRIVATE | LWK_VM_MAP_ANON | LWK_VM_MAP_FIXED);
    }

    if (executable_alias) {
        image.fixed_base = 1;
        image.executable_alias = 1;
    } else if (base && (uintptr_t)base == preferred_base) {
        LOG_INFO("Loaded at preferred ImageBase 0x%lx (delta=0)", (unsigned long)preferred_base);
        image.fixed_base = 1;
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

    if (map_pe_sections(file, base) != 0) { fclose(file); return image; }

    DOS_HEADER* mdos = (DOS_HEADER*)base;
    NT_HEADERS64* mnt = (NT_HEADERS64*)((uint8_t*)base + mdos->e_lfanew);

    image.base_address = base;
    image.host_backing = base;
    image.executable_base = executable_base ? executable_base : base;
    image.preferred_base = preferred_base;
    image.guest_base = (lwk_address_mode_is_hybrid() || lwk_address_mode_is_strict())
        ? preferred_base : (uintptr_t)base;
    if (has_guest_base) {
        image.guest_base = requested_guest_base;
    } else if (lwk_address_mode_is_windows_profile()) {
        const char* profile_base = getenv("LWK_WINDOWS_IMAGE_BASE");
        if (profile_base && *profile_base)
            image.guest_base = (uintptr_t)strtoull(profile_base, NULL, 0);
    }
    image.image_size = img_size;
    image.entry_point = (uint8_t*)image.executable_base +
                        mnt->OptionalHeader.AddressOfEntryPoint;

    SECTION_HEADER* loaded_sections = (SECTION_HEADER*)
        ((uint8_t*)mnt + sizeof(uint32_t) + sizeof(FILE_HEADER) +
         mnt->FileHeader.SizeOfOptionalHeader);
    register_guest_image(&image, mnt, loaded_sections);

    // Make guest image bounds available globally (used by Windows crash capture)
    g_bp_image_base = (uintptr_t)image.executable_base;
    g_bp_image_end  = (uintptr_t)image.executable_base + img_size;

    patch_security_cookie(base);

    LOG_INFO("PE load complete. Entry: %p fixed_base=%d", image.entry_point, image.fixed_base);
    fclose(file);
    return image;
}

PE_IMAGE pe_load(const char* file_path) {
    return pe_load_internal(file_path, 0, 0);
}

PE_IMAGE pe_load_at_guest_base(const char* file_path, uint64_t guest_base) {
    return pe_load_internal(file_path, 1, guest_base);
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

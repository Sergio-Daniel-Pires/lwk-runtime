#include "nt/kernel_runtime.h"
#include "nt/nt_image_fetch.h"
#include "nt/page_provider.h"
#include "nt/guest_module_registry.h"
#include "pe/pe_format.h"
#include "runtime/address_space.h"

#include <assert.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define DEFAULT_PINNED_NTOSKRNL \
    "/root/workplace/kernemul/run-lwkernel/fs_x86_64/Windows/System32/ntoskrnl.exe"
#define LWK_IMAGE_SCN_MEM_WRITE 0x80000000u

static uint64_t find_writable_rva(const char* path) {
    FILE* f = fopen(path, "rb");
    assert(f);
    DOS_HEADER dos;
    NT_HEADERS64 nt;
    assert(fread(&dos, sizeof(dos), 1, f) == 1);
    assert(dos.e_magic == IMAGE_DOS_SIGNATURE);
    assert(fseek(f, dos.e_lfanew, SEEK_SET) == 0);
    assert(fread(&nt, sizeof(nt), 1, f) == 1);
    assert(nt.Signature == IMAGE_NT_SIGNATURE);
    const uint8_t* sec_base = (const uint8_t*)&nt.OptionalHeader +
                              nt.FileHeader.SizeOfOptionalHeader;
    long sec_offset = (long)(sec_base - (const uint8_t*)&nt) + dos.e_lfanew;
    uint64_t chosen = 0;
    for (uint16_t i = 0; i < nt.FileHeader.NumberOfSections; ++i) {
        SECTION_HEADER sec;
        assert(fseek(f, sec_offset + (long)i * (long)sizeof(sec), SEEK_SET) == 0);
        assert(fread(&sec, sizeof(sec), 1, f) == 1);
        if ((sec.Characteristics & LWK_IMAGE_SCN_MEM_WRITE) &&
            sec.VirtualSize > 0x2000 && sec.VirtualAddress) {
            chosen = sec.VirtualAddress + 0x1000;
            break;
        }
    }
    fclose(f);
    assert(chosen != 0);
    return chosen;
}

static void check_object_type(const PE_IMAGE* image, const char* global_name,
                              const char* type_name) {
    uint64_t global_va = 0;
    PE_EXPORT_KIND kind = PE_EXPORT_NAMED;
    assert(pe_find_export(image, global_name, &global_va, &kind) == 0);
    void* global_slot = lwk_address_space_translate_read(global_va,
                                                          sizeof(uint64_t));
    assert(global_slot);
    uint64_t type_va = 0;
    memcpy(&type_va, global_slot, sizeof(type_va));
    assert(type_va != 0);

    uint8_t* type = (uint8_t*)lwk_address_space_translate_read(type_va, 0x100);
    assert(type);
    uint32_t total_objects = 0;
    memcpy(&total_objects, type + 0x2c, sizeof(total_objects));
    assert(total_objects == 0);
    uint16_t length = 0;
    uint64_t buffer_va = 0;
    memcpy(&length, type + 0x10, sizeof(length));
    memcpy(&buffer_va, type + 0x18, sizeof(buffer_va));
    assert(length == strlen(type_name) * 2u);
    void* name_slot = lwk_address_space_translate_read(buffer_va, length);
    assert(name_slot);
    for (size_t i = 0; i < strlen(type_name); ++i) {
        uint16_t ch = 0;
        memcpy(&ch, (uint8_t*)name_slot + i * 2u, sizeof(ch));
        assert(ch == (uint8_t)type_name[i]);
    }
    /* TypeList and CallbackList are empty self-linked list heads. */
    uint64_t flink = 0, blink = 0;
    memcpy(&flink, type, 8);
    memcpy(&blink, type + 8, 8);
    assert(flink == type_va && blink == type_va);
    memcpy(&flink, type + 0xc8, 8);
    memcpy(&blink, type + 0xd0, 8);
    assert(flink == type_va + 0xc8 && blink == type_va + 0xc8);
}

int main(void) {
    setenv("LWK_ADDRESS_MODE", "hybrid", 1);
    char path[PATH_MAX];
    const char* configured = getenv("LWK_NTOSKRNTL_PATH");
    if (configured && *configured) {
        snprintf(path, sizeof(path), "%s", configured);
    } else if (access(DEFAULT_PINNED_NTOSKRNL, R_OK) == 0) {
        snprintf(path, sizeof(path), "%s", DEFAULT_PINNED_NTOSKRNL);
    } else if (lwk_nt_image_fetch(path, sizeof(path)) != 0) {
        puts("SKIP: no ntoskrnl image available");
        return 0;
    }

    lwk_address_space_reset();
    lwk_page_provider_reset();
    lwk_guest_module_registry_reset();
    lwk_kernel_profile_reset();

    LWK_KERNEL_PROFILE profile;
    memset(&profile, 0, sizeof(profile));
    profile.version = LWK_KERNEL_PROFILE_VERSION;
    profile.load_mode = LWK_LOAD_MODE_ANALYSIS;
    profile.default_oracle = LWK_ORACLE_MODELED;
    profile.physical_memory_valid = 1;
    profile.physical_run_count = 1;
    profile.physical_runs[0] = (LWK_PHYSICAL_RUN){0x100, 0x20, 0, 0};
    profile.mm_physical_memory_block_rva_valid = 1;
    profile.mm_physical_memory_block_rva = find_writable_rva(path);

    LWK_KERNEL_SYMBOL_TABLE symbols;
    memset(&symbols, 0, sizeof(symbols));
    symbols.mm_physical_memory_block_rva = profile.mm_physical_memory_block_rva;
    symbols.mm_physical_memory_block_valid = 1;

    LWK_KERNEL_RUNTIME runtime;
    assert(lwk_kernel_runtime_bootstrap(&runtime, path,
                                        UINT64_C(0xFFFFF80000000000),
                                        &profile, &symbols) == STATUS_SUCCESS);
    assert(runtime.object_type_count == 5);

    check_object_type(&runtime.image, "PsProcessType", "Process");
    check_object_type(&runtime.image, "PsThreadType", "Thread");
    check_object_type(&runtime.image, "IoFileObjectType", "File");
    check_object_type(&runtime.image, "MmSectionObjectType", "Section");
    check_object_type(&runtime.image, "ExEventObjectType", "Event");

    if (runtime.image.image_size == 0x1459000u) {
        uint64_t base = runtime.image.guest_base;
        uint64_t ntbuild_va = 0;
        PE_EXPORT_KIND ntbuild_kind = PE_EXPORT_NAMED;
        int rev_f231 = 0;
        if (pe_find_export(&runtime.image, "NtBuildNumber", &ntbuild_va,
                           &ntbuild_kind) == 0 &&
            ntbuild_va >= base && ntbuild_va - base == UINT64_C(0xE0A840))
            rev_f231 = 1;
        uint64_t value = 0;
        void* slot = lwk_address_space_translate_read(base + 0xfc1c40, 8);
        assert(slot);
        memcpy(&value, slot, 8);
        assert(value == base);
        uint32_t increment = 0;
        uint64_t time_rva = rev_f231 ? 0xfc1c8cu : 0xfc1c88u;
        slot = lwk_address_space_translate_read(base + time_rva, 4);
        assert(slot);
        memcpy(&increment, slot, 4);
        assert(increment == 156250u);
        uint32_t multiplier = 0;
        uint64_t exp_rva = rev_f231 ? 0xf03a20u : 0xf03824u;
        slot = lwk_address_space_translate_read(base + exp_rva, 4);
        assert(slot);
        memcpy(&multiplier, slot, 4);
        assert(multiplier == 0x0fa00000u);
        if (rev_f231) {
            uint32_t ipt_msr_mask = 0xdeadbeefu;
            slot = lwk_address_space_translate_read(base + 0xfc1c88, 4);
            assert(slot);
            memcpy(&ipt_msr_mask, slot, 4);
            assert(ipt_msr_mask == 0);
            uint32_t max_increment = 0;
            slot = lwk_address_space_translate_read(base + 0xfc1ba0, 4);
            assert(slot);
            memcpy(&max_increment, slot, 4);
            assert(max_increment == 156250u);
            uint32_t kdbg_size = 0;
            slot = lwk_address_space_translate_read(base + 0xe01070 + 0x14, 4);
            assert(slot);
            memcpy(&kdbg_size, slot, 4);
            assert(kdbg_size == 0x3a8u);
        }
    }

    lwk_kernel_runtime_destroy(&runtime);
    puts("PASS");
    return 0;
}

#include "pe/pe_loader.h"
#include "pe/pe_format.h"
#include "driver/log.h"
#include <stdlib.h>

int pe_apply_relocations(PE_IMAGE* image) {
    if (!image || !image->base_address || image->image_size < sizeof(DOS_HEADER)) {
        LOG_ERROR("Imagem inválida para realocação.");
        return -1;
    }

    uint8_t* base = (uint8_t*)image->base_address;
    DOS_HEADER* dos = (DOS_HEADER*)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0 ||
        (uint64_t)dos->e_lfanew + sizeof(NT_HEADERS64) > image->image_size) {
        LOG_ERROR("PE reloc: DOS/NT header out of bounds");
        return -1;
    }
    NT_HEADERS64* nt = (NT_HEADERS64*)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        LOG_ERROR("PE reloc: invalid NT signature");
        return -1;
    }

    uint64_t guest_base = image->guest_base
        ? image->guest_base : (uint64_t)(uintptr_t)base;
    int64_t signed_delta = (int64_t)(guest_base - nt->OptionalHeader.ImageBase);
    uint64_t delta = (uint64_t)signed_delta;
    LOG_INFO("PE relocation identity: guest=0x%lX preferred=0x%lX delta=%lld",
             (unsigned long)guest_base,
             (unsigned long)nt->OptionalHeader.ImageBase,
             (long long)signed_delta);

    if (delta == 0) {
        LOG_INFO("Delta é zero (carregado no ImageBase preferido). Pulando realocações.");
        return 0;
    }

    if (image->relocations_applied) {
        if (image->relocation_delta != delta) {
            LOG_ERROR("PE reloc: image already relocated with a different delta");
            return -1;
        }
        return 0;
    }

    if (nt->FileHeader.Characteristics & IMAGE_FILE_RELOCS_STRIPPED) {
        LOG_ERROR("PE reloc: image has RELOCS_STRIPPED but delta=0x%llX",
                  (unsigned long long)delta);
        return -1;
    }

    IMAGE_DATA_DIRECTORY reloc_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (reloc_dir.VirtualAddress == 0 || reloc_dir.Size == 0) {
        LOG_ERROR("PE reloc: no relocation table but delta=0x%llX",
                  (unsigned long long)delta);
        return -1;
    }
    if (reloc_dir.VirtualAddress > image->image_size ||
        reloc_dir.Size > image->image_size - reloc_dir.VirtualAddress) {
        LOG_ERROR("PE reloc: relocation table out of bounds");
        return -1;
    }

    uint8_t* table = base + reloc_dir.VirtualAddress;
    const uint64_t table_size = reloc_dir.Size;
    const size_t seen_capacity = (size_t)(table_size / sizeof(uint16_t)) + 1;
    uint32_t* seen = (uint32_t*)calloc(seen_capacity, sizeof(uint32_t));
    if (!seen) {
        LOG_ERROR("PE reloc: out of memory");
        return -1;
    }

    /* Pass 1: validate the complete table and collect every DIR64 target.
     * No image bytes are changed until the whole table is proven valid. */
    size_t seen_count = 0;
    uint64_t cursor = 0;
    while (cursor < table_size) {
        if (table_size - cursor < sizeof(IMAGE_BASE_RELOCATION)) {
            LOG_ERROR("PE reloc: truncated block header at table+0x%llX",
                      (unsigned long long)cursor);
            free(seen);
            return -1;
        }
        const IMAGE_BASE_RELOCATION* block =
            (const IMAGE_BASE_RELOCATION*)(table + cursor);
        const uint32_t block_size = block->SizeOfBlock;
        if (block_size == 0) {
            /* The directory is section-padded; the first zero block marks the
             * end, but any trailing non-zero byte means the table is malformed. */
            for (uint64_t k = cursor; k < table_size; ++k) {
                if (table[k] != 0) {
                    LOG_ERROR("PE reloc: non-zero trailing data after terminal block");
                    free(seen);
                    return -1;
                }
            }
            break;
        }
        if (block_size < sizeof(IMAGE_BASE_RELOCATION) ||
            block_size > table_size - cursor) {
            LOG_ERROR("PE reloc: invalid block size 0x%X at table+0x%llX",
                      block_size, (unsigned long long)cursor);
            free(seen);
            return -1;
        }
        const uint32_t entries_count =
            (block_size - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(uint16_t);
        if (sizeof(IMAGE_BASE_RELOCATION) +
            (uint64_t)entries_count * sizeof(uint16_t) > block_size) {
            LOG_ERROR("PE reloc: block entry count exceeds block size");
            free(seen);
            return -1;
        }
        const uint16_t* entries =
            (const uint16_t*)(table + cursor + sizeof(IMAGE_BASE_RELOCATION));
        for (uint32_t i = 0; i < entries_count; ++i) {
            const uint16_t type = entries[i] >> 12;
            const uint16_t offset = entries[i] & 0xFFF;
            if (type == IMAGE_REL_BASED_ABSOLUTE)
                continue;
            if (type != IMAGE_REL_BASED_DIR64) {
                LOG_ERROR("PE reloc: unsupported type %u at RVA 0x%X",
                          (unsigned)type, block->VirtualAddress + offset);
                free(seen);
                return -1;
            }
            const uint64_t target_rva =
                (uint64_t)block->VirtualAddress + offset;
            if (target_rva > image->image_size ||
                sizeof(uint64_t) > image->image_size - target_rva) {
                LOG_ERROR("PE reloc: target RVA 0x%llX out of image",
                          (unsigned long long)target_rva);
                free(seen);
                return -1;
            }
            for (size_t j = 0; j < seen_count; ++j) {
                if (seen[j] == (uint32_t)target_rva) {
                    LOG_ERROR("PE reloc: duplicate target RVA 0x%llX",
                              (unsigned long long)target_rva);
                    free(seen);
                    return -1;
                }
            }
            if (seen_count >= seen_capacity) {
                LOG_ERROR("PE reloc: too many entries");
                free(seen);
                return -1;
            }
            seen[seen_count++] = (uint32_t)target_rva;
        }
        cursor += block_size;
    }

    /* Pass 2: apply exactly the validated entries. */
    cursor = 0;
    size_t applied = 0;
    while (cursor < table_size) {
        const IMAGE_BASE_RELOCATION* block =
            (const IMAGE_BASE_RELOCATION*)(table + cursor);
        if (block->SizeOfBlock == 0)
            break;
        const uint32_t entries_count =
            (block->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(uint16_t);
        const uint16_t* entries =
            (const uint16_t*)(table + cursor + sizeof(IMAGE_BASE_RELOCATION));
        for (uint32_t i = 0; i < entries_count; ++i) {
            const uint16_t type = entries[i] >> 12;
            const uint16_t offset = entries[i] & 0xFFF;
            if (type != IMAGE_REL_BASED_DIR64)
                continue;
            /* The relocation target is only 4-byte aligned in the mapped
             * image.  A plain uint64_t* access is UB (and UBSan flags it), so
             * move the value through memcpy. */
            uint8_t* target = base + block->VirtualAddress + offset;
            uint64_t value = 0;
            memcpy(&value, target, sizeof(value));
            value += delta;
            memcpy(target, &value, sizeof(value));
            applied++;
        }
        cursor += block->SizeOfBlock;
    }

    image->relocations_applied = 1;
    image->relocation_delta = delta;
    free(seen);

    /* Windows rewrites the mapped header's ImageBase when it relocates the
     * image, so a guest that parses its own PE header computes delta = 0 and
     * agrees with where it really is.  Kernemul does the same.  Without this,
     * a relocated LWK image reports the preferred base while code/data live
     * elsewhere, and the packer's rebasing arithmetic diverges (observed as a
     * different .grfn1 dispatch at chunk 165 of the F4-skip comparison). */
    if (guest_base != nt->OptionalHeader.ImageBase) {
        nt->OptionalHeader.ImageBase = guest_base;
        LOG_INFO("PE header ImageBase rewritten to 0x%lX (delta was 0x%llX)",
                 (unsigned long)guest_base, (unsigned long long)delta);
    }

    LOG_INFO("Realocações aplicadas: %zu fixups DIR64, delta=0x%llX",
             applied, (unsigned long long)delta);
    return 0;
}

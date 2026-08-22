#include "pe/pe_loader.h"
#include "pe/pe_format.h"
#include "driver/log.h"

int pe_apply_relocations(PE_IMAGE* image) {
    if (!image || !image->base_address) {
        LOG_ERROR("Imagem inválida para realocação.");
        return -1;
    }

    uint8_t* base = (uint8_t*)image->base_address;
    DOS_HEADER* dos = (DOS_HEADER*)base;
    NT_HEADERS64* nt = (NT_HEADERS64*)(base + dos->e_lfanew);

    uint64_t guest_base = image->guest_base
        ? image->guest_base : (uint64_t)(uintptr_t)base;
    int64_t signed_delta = (int64_t)(guest_base - nt->OptionalHeader.ImageBase);
    uint64_t delta = (uint64_t)signed_delta;
    LOG_INFO("PE relocation identity: guest=0x%lX preferred=0x%lX delta=%ld",
             (unsigned long)guest_base,
             (unsigned long)nt->OptionalHeader.ImageBase,
             (long)signed_delta);

    if (delta == 0) {
        LOG_INFO("Delta é zero (carregado no ImageBase preferido). Pulando realocações.");
        return 0;
    }

    IMAGE_DATA_DIRECTORY reloc_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];

    if (reloc_dir.VirtualAddress == 0 || reloc_dir.Size == 0) {
        LOG_INFO("Tabela de realocação não encontrada ou vazia.");
        return 0;
    }

    if (reloc_dir.VirtualAddress + reloc_dir.Size > image->image_size) {
        LOG_ERROR("Reloc table out of bounds");
        return -1;
    }

    uint8_t* reloc_base = base + reloc_dir.VirtualAddress;
    uint8_t* reloc_end  = reloc_base + reloc_dir.Size;

    LOG_DEBUG("Aplicando realocações (Host: %p, Guest: 0x%lX, Pref: 0x%lX, Delta: 0x%lX)...",
              base, (unsigned long)guest_base, nt->OptionalHeader.ImageBase, delta);

    while (reloc_base < reloc_end) {
        IMAGE_BASE_RELOCATION* block = (IMAGE_BASE_RELOCATION*)reloc_base;

        if (block->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION))
            break;

        uint32_t entries_count = (block->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(uint16_t);
        uint16_t* entries = (uint16_t*)(reloc_base + sizeof(IMAGE_BASE_RELOCATION));

        for (uint32_t i = 0; i < entries_count; i++) {
            uint16_t type   = entries[i] >> 12;
            uint16_t offset = entries[i] & 0xFFF;

            // Para x64, o tipo mais comum e importante é DIR64 (10)
            if (type == IMAGE_REL_BASED_DIR64) {
                uint64_t* addr = (uint64_t*)(base + block->VirtualAddress + offset);

                if ((uint8_t*)addr < base ||
                    (uint8_t*)addr + sizeof(uint64_t) > base + image->image_size) {
                    LOG_WARN("Reloc address out of bounds");
                    continue;
                }

                *addr += delta;
            } else if (type != IMAGE_REL_BASED_ABSOLUTE) {
                LOG_WARN("Tipo de realocação não suportado: %d no RVA 0x%X",
                            type, block->VirtualAddress + offset);
            }
        }

        reloc_base += block->SizeOfBlock;
    }

    LOG_INFO("Realocações aplicadas com sucesso.");
    return 0;
}

#include "pe/pe_loader.h"
#include "pe/pe_format.h"
#include "driver/log.h"
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define ABSREF_PAGE_SIZE      0x1000
#define ABSREF_MAX_PAGES      256

typedef struct {
    uint64_t original_addr;
    void* fake_page;
} ABSREF_MAPPING;

static ABSREF_MAPPING g_absref_mappings[ABSREF_MAX_PAGES];
static int g_absref_count = 0;

static void* alloc_fake_page(void) {
    void* p = mmap(NULL, ABSREF_PAGE_SIZE,
                   PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS,
                   -1, 0);
    if (p == MAP_FAILED) return NULL;
    memset(p, 0, ABSREF_PAGE_SIZE);
    return p;
}

static void* get_or_create_fake_page(uint64_t original_addr) {
    uint64_t page_base = original_addr & ~(uint64_t)(ABSREF_PAGE_SIZE - 1);

    for (int i = 0; i < g_absref_count; i++) {
        if (g_absref_mappings[i].original_addr == page_base)
            return g_absref_mappings[i].fake_page;
    }

    if (g_absref_count >= ABSREF_MAX_PAGES) {
        return NULL;
    }

    void* fake = alloc_fake_page();
    if (!fake) return NULL;

    g_absref_mappings[g_absref_count].original_addr = page_base;
    g_absref_mappings[g_absref_count].fake_page = fake;
    g_absref_count++;

    LOG_INFO("[ABSREF] mapped fake page %p for Windows VA 0x%012lx",
             fake, page_base);

    return fake;
}

static int looks_like_windows_kernel_va(uint64_t val) {
    if (val < 0x10000) return 0;

    uint16_t top = (uint16_t)(val >> 48);

    if (top == 0xFFFF && (val & 0xFFFF000000000000) == 0xFFFF000000000000) {
        uint64_t low48 = val & 0x0000FFFFFFFFFFFF;
        if (low48 >= 0xFFFFF80000000000) return 1;
        return 1;
    }

    if ((val >> 48) == 0 && val > 0x10000) {
        if (val >= 0x40000000 && val <= 0xBFFFFFFF)
            return 1;
    }

    return 0;
}

static int looks_like_image_relative(uint64_t val, uint64_t image_base, uint64_t image_size) {
    return (val >= image_base && val < image_base + image_size);
}

void pe_scan_and_remap_absolute_refs(PE_IMAGE* image) {
    fprintf(stderr, "[ABSREF] starting scan...\n");
    if (!image || !image->base_address) {
        fprintf(stderr, "[ABSREF] invalid image\n");
        return;
    }

    uint8_t* base = (uint8_t*)image->base_address;
    DOS_HEADER* dos = (DOS_HEADER*)base;
    NT_HEADERS64* nt = (NT_HEADERS64*)(base + dos->e_lfanew);
    uint64_t orig_image_base = nt->OptionalHeader.ImageBase;
    uint64_t delta = (uint64_t)base - orig_image_base;

    FILE_HEADER* fh = &nt->FileHeader;
    SECTION_HEADER* sections = (SECTION_HEADER*)((uint8_t*)&nt->OptionalHeader + fh->SizeOfOptionalHeader);

    int total_found = 0;
    int total_remapped = 0;

    for (int s = 0; s < fh->NumberOfSections; s++) {
        SECTION_HEADER* sec = &sections[s];
        uint32_t sec_size = sec->VirtualSize > 0 ? sec->VirtualSize : sec->SizeOfRawData;
        uint32_t scan_start = sec->VirtualAddress;

        if (sec_size == 0 || scan_start + sec_size > image->image_size) continue;

        uint8_t* scan_ptr = base + scan_start;
        uint8_t* scan_end = scan_ptr + (sec_size & ~7ULL);

        for (uint8_t* p = scan_ptr; p < scan_end; p += 8) {
            uint64_t val;
            memcpy(&val, p, sizeof(val));

            if (val == 0) continue;

            if (looks_like_image_relative(val, orig_image_base, nt->OptionalHeader.SizeOfImage)) {
                val += delta;
                memcpy(p, &val, sizeof(val));
                total_found++;
                continue;
            }

            if (looks_like_windows_kernel_va(val)) {
                void* fake = get_or_create_fake_page(val);
                if (fake) {
                    uint64_t offset_in_page = val & (ABSREF_PAGE_SIZE - 1);
                    val = (uint64_t)fake + offset_in_page;
                    memcpy(p, &val, sizeof(val));
                    total_found++;
                    total_remapped++;
                }
            }
        }
    }

    LOG_INFO("[ABSREF] scanned %d sections: %d refs found, %d remapped to fake pages",
             fh->NumberOfSections, total_found, total_remapped);
    fprintf(stderr, "[ABSREF] done: %d refs found, %d remapped\n", total_found, total_remapped);
}

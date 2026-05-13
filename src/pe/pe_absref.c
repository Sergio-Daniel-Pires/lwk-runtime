#include "pe/pe_loader.h"
#include "pe/pe_format.h"
#include "driver/log.h"
#include <stdio.h>
#include <stdlib.h>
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
static int g_absref_aggressive = 0;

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

    if (g_absref_count >= ABSREF_MAX_PAGES)
        return NULL;

    void* fake = alloc_fake_page();
    if (!fake) return NULL;

    g_absref_mappings[g_absref_count].original_addr = page_base;
    g_absref_mappings[g_absref_count].fake_page = fake;
    g_absref_count++;

    LOG_INFO("[ABSREF] mapped fake page %p for Windows VA 0x%012lx",
             fake, page_base);

    return fake;
}

static int is_kuser_range(uint64_t val) {
    return val >= 0xFFFFF78000000000ULL && val < 0xFFFFF78000001000ULL;
}

static int is_canonical_kernel_va(uint64_t val) {
    if (val < 0x10000) return 0;

    if ((val >> 48) != 0xFFFF)
        return 0;

    return 1;
}

static int is_plausible_user_va(uint64_t val) {
    if (val < 0x00010000) return 0;
    if ((val >> 48) != 0) return 0;
    if (val > 0x00007FFFFFFFFFFFULL) return 0;
    return 1;
}

static int looks_like_image_relative(uint64_t val, uint64_t image_base, uint64_t image_size) {
    return (val >= image_base && val < image_base + image_size);
}

static int should_scan_section(const char* name) {
    if (!g_absref_aggressive) {
        if (strncmp(name, ".text", 5) == 0) return 0;
        if (strncmp(name, "PAGE", 4) == 0) return 0;
        if (strncmp(name, "INIT", 4) == 0) return 0;
    }

    int match = 0;
    match |= (strncmp(name, ".data", 5) == 0);
    match |= (strncmp(name, ".rdata", 6) == 0);
    match |= (strncmp(name, ".pdata", 6) == 0);

    if (g_absref_aggressive) {
        match |= (strncmp(name, ".text", 5) == 0);
        match |= (strncmp(name, "PAGE", 4) == 0);
        match |= (strncmp(name, "INIT", 4) == 0);
    }

    return match;
}

void pe_scan_and_remap_absolute_refs(PE_IMAGE* image) {
    fprintf(stderr, "[ABSREF] starting scan...\n");
    if (!image || !image->base_address) {
        fprintf(stderr, "[ABSREF] invalid image\n");
        return;
    }

    g_absref_aggressive = (getenv("LWK_ABSREF_AGGRESSIVE") != NULL);

    uint8_t* base = (uint8_t*)image->base_address;
    DOS_HEADER* dos = (DOS_HEADER*)base;
    NT_HEADERS64* nt = (NT_HEADERS64*)(base + dos->e_lfanew);
    uint64_t orig_image_base = nt->OptionalHeader.ImageBase;
    uint64_t delta = (uint64_t)base - orig_image_base;

    FILE_HEADER* fh = &nt->FileHeader;
    SECTION_HEADER* sections = (SECTION_HEADER*)((uint8_t*)&nt->OptionalHeader + fh->SizeOfOptionalHeader);

    int total_found = 0;
    int total_remapped = 0;
    int sections_scanned = 0;

    for (int s = 0; s < fh->NumberOfSections; s++) {
        SECTION_HEADER* sec = &sections[s];

        char sec_name[9] = {0};
        memcpy(sec_name, sec->Name, 8);

        if (!should_scan_section(sec_name)) {
            LOG_INFO("[ABSREF] skipping section %s", sec_name);
            continue;
        }

        uint32_t sec_size = sec->VirtualSize > 0 ? sec->VirtualSize : sec->SizeOfRawData;
        uint32_t scan_start = sec->VirtualAddress;

        if (sec_size == 0 || scan_start + sec_size > image->image_size) continue;

        sections_scanned++;

        uint8_t* scan_ptr = base + scan_start;
        uint8_t* scan_end = scan_ptr + (sec_size & ~7ULL);

        for (uint8_t* p = scan_ptr; p < scan_end; p += 8) {
            uint64_t val;
            memcpy(&val, p, sizeof(val));

            if (val == 0) continue;

            if (is_kuser_range(val)) {
                LOG_INFO("[ABSREF] skipping KUSER ref at %s+0x%lx (delegated to kuser module)",
                         sec_name, (unsigned long)(p - (base + scan_start)));
                continue;
            }

            if (looks_like_image_relative(val, orig_image_base, nt->OptionalHeader.SizeOfImage)) {
                val += delta;
                memcpy(p, &val, sizeof(val));
                total_found++;
                continue;
            }

            if (is_canonical_kernel_va(val)) {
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

    LOG_INFO("[ABSREF] scanned %d sections: %d refs found, %d remapped to fake pages (aggressive=%d)",
             sections_scanned, total_found, total_remapped, g_absref_aggressive);
    fprintf(stderr, "[ABSREF] done: %d refs found, %d remapped (aggressive=%d)\n",
            total_found, total_remapped, g_absref_aggressive);
}

void pe_absref_diag_scan_text(PE_IMAGE* image, uintptr_t crash_fault_addr, uintptr_t crash_rip) {
    if (!image || !image->base_address) return;

    uint8_t* base = (uint8_t*)image->base_address;
    DOS_HEADER* dos = (DOS_HEADER*)base;
    NT_HEADERS64* nt = (NT_HEADERS64*)(base + dos->e_lfanew);

    FILE_HEADER* fh = &nt->FileHeader;
    SECTION_HEADER* sections = (SECTION_HEADER*)((uint8_t*)&nt->OptionalHeader + fh->SizeOfOptionalHeader);

    LOG_ERROR("=== ABSREF DIAG: scanning .text for Windows kernel VAs (no patching) ===");
    LOG_ERROR("  crash fault_addr:  0x%016lx", crash_fault_addr);
    LOG_ERROR("  crash rip:         0x%016lx", crash_rip);

    uint64_t orig_image_base = nt->OptionalHeader.ImageBase;
    uintptr_t delta = (uintptr_t)base - orig_image_base;
    int candidates = 0;
    int near_fault = 0;
    int near_rip = 0;

    for (int s = 0; s < fh->NumberOfSections; s++) {
        SECTION_HEADER* sec = &sections[s];
        char sec_name[9] = {0};
        memcpy(sec_name, sec->Name, 8);

        int is_text = (strncmp(sec_name, ".text", 5) == 0);
        int is_page = (strncmp(sec_name, "PAGE", 4) == 0);

        if (!is_text && !is_page) continue;

        uint32_t sec_size = sec->VirtualSize > 0 ? sec->VirtualSize : sec->SizeOfRawData;
        uint32_t scan_start = sec->VirtualAddress;
        if (sec_size == 0 || scan_start + sec_size > image->image_size) continue;

        uint8_t* scan_ptr = base + scan_start;
        uint8_t* scan_end = scan_ptr + (sec_size & ~7ULL);

        for (uint8_t* p = scan_ptr; p < scan_end; p += 8) {
            uint64_t val;
            memcpy(&val, p, sizeof(val));

            if (val == 0) continue;
            if (is_kuser_range(val)) continue;
            if (looks_like_image_relative(val, orig_image_base, nt->OptionalHeader.SizeOfImage)) continue;

            if (!is_canonical_kernel_va(val) && !is_plausible_user_va(val)) continue;

            candidates++;
            uintptr_t pos = (uintptr_t)(p - base);

            uintptr_t relocated = val + delta;

            int near_f = 0, near_r = 0;
            if (crash_fault_addr > 0) {
                ptrdiff_t diff = (ptrdiff_t)(relocated - crash_fault_addr);
                if (llabs(diff) < 0x100000) near_f = 1;
            }
            if (crash_rip > 0) {
                ptrdiff_t diff = (ptrdiff_t)(pos - (crash_rip - (uintptr_t)base));
                if (llabs(diff) < 0x1000) near_r = 1;
            }

            if (near_f) near_fault++;
            if (near_r) near_rip++;

            if (candidates <= 20 || near_f || near_r) {
                LOG_ERROR("  [%s] image+0x%06lx val=0x%012lx relocated=%p %s%s",
                         sec_name, (unsigned long)pos, val,
                         (void*)relocated,
                         near_f ? "[NEAR FAULT]" : "",
                         near_r ? "[NEAR RIP]" : "");
            }
        }
    }

    LOG_ERROR("  total .text candidates: %d (near_fault=%d near_rip=%d)",
             candidates, near_fault, near_rip);
}

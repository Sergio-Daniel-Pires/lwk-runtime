#include "pe/pe_loader.h"
#include "pe/pe_format.h"
#include "driver/log.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <sys/mman.h>
#include <unistd.h>
#endif
#include "nt/platform/platform.h"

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
    void* p = lwk_vm_map(NULL, ABSREF_PAGE_SIZE,
                         LWK_VM_PROT_READ | LWK_VM_PROT_WRITE,
                         LWK_VM_MAP_PRIVATE | LWK_VM_MAP_ANON);
    if (!p) return NULL;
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

    if (log_dev_enabled())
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
    if (!image || !image->base_address) return;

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
            if (log_dev_enabled()) LOG_INFO("[ABSREF] skipping section %s", sec_name);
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
                if (log_dev_enabled())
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

    if (log_dev_enabled())
        LOG_INFO("[ABSREF] scanned %d sections: %d refs found, %d remapped to fake pages (aggressive=%d)",
             sections_scanned, total_found, total_remapped, g_absref_aggressive);
}

void pe_absref_diag_scan_text(PE_IMAGE* image, uintptr_t crash_fault_addr, uintptr_t crash_rip) {
    if (!getenv("LWK_DIAG")) return;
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

            // if (candidates <= 20 || near_f || near_r) {
            //     LOG_ERROR("  [%s] image+0x%06lx val=0x%012lx relocated=%p %s%s",
            //              sec_name, (unsigned long)pos, val,
            //              (void*)relocated,
            //              near_f ? "[NEAR FAULT]" : "",
            //              near_r ? "[NEAR RIP]" : "");
            // }
        }
    }

    LOG_ERROR("  total .text candidates: %d (near_fault=%d near_rip=%d)",
             candidates, near_fault, near_rip);
}

void pe_scan_external_branches(PE_IMAGE* image, uintptr_t focus_offset) {
    if (!getenv("LWK_DIAG")) return;
    if (!image || !image->base_address) return;
    uint8_t* base = (uint8_t*)image->base_address;
    size_t sz = image->image_size;

    LOG_ERROR("=== BRANCH SCAN: E8/E9 relative branches ===");
    LOG_ERROR("  image:      [%p, %p+0x%zx)", base, base, sz);
    LOG_ERROR("  focus:      image+0x%lx", (unsigned long)focus_offset);

    int total_e8 = 0, total_e9 = 0;
    int in_img = 0, before_img = 0, after_img = 0;

    #define MAX_EXTERNAL 200
    uintptr_t ext_offsets[MAX_EXTERNAL];
    int64_t   ext_deltas[MAX_EXTERNAL];
    char      ext_ops[MAX_EXTERNAL];
    int ext_count = 0;

    int64_t largest_neg = 0, largest_pos = 0;

    for (size_t i = 0; i + 5 <= sz; i++) {
        uint8_t b = base[i];
        if (b != 0xE8 && b != 0xE9) continue;

        int32_t rel32;
        memcpy(&rel32, base + i + 1, 4);
        int64_t target = (int64_t)(uintptr_t)(base + i + 5) + rel32;
        int64_t toff = target - (int64_t)(uintptr_t)base;

        if (b == 0xE8) total_e8++; else total_e9++;

        if (toff >= 0 && (uint64_t)toff < (int64_t)sz) {
            in_img++;
        } else {
            if (toff < 0) { before_img++; if (toff < largest_neg) largest_neg = toff; }
            else { after_img++; if (toff > largest_pos) largest_pos = toff; }

            if (ext_count < MAX_EXTERNAL) {
                ext_offsets[ext_count] = i;
                ext_deltas[ext_count] = toff;
                ext_ops[ext_count] = (b == 0xE8) ? 'C' : 'J';
                ext_count++;
            }
        }
    }

    LOG_ERROR("  total E8: %d  total E9: %d", total_e8, total_e9);
    LOG_ERROR("  IN_IMAGE: %d  BEFORE: %d  AFTER: %d", in_img, before_img, after_img);
    LOG_ERROR("  largest_neg: %ld (0x%lx)  largest_pos: %ld (0x%lx)",
             (long)largest_neg, (unsigned long)largest_neg,
             (long)largest_pos, (unsigned long)largest_pos);

    LOG_ERROR("  === Top 30 external branches (by abs distance) ===");
    for (int n = 0; n < ext_count && n < 30; n++) {
        int best = -1;
        int64_t best_dist = -1;
        for (int j = 0; j < ext_count; j++) {
            int64_t d = ext_deltas[j] < 0 ? -ext_deltas[j] : ext_deltas[j];
            if (d > best_dist) { best_dist = d; best = j; }
        }
        if (best < 0) break;
        uint32_t rel32;
        memcpy(&rel32, base + ext_offsets[best] + 1, 4);
        // LOG_ERROR("    image+0x%06lx  %s  rel32=%+d (0x%08x)  off=%+ld  %s",
        //          (unsigned long)ext_offsets[best],
        //          ext_ops[best] == 'C' ? "E8" : "E9",
        //          (int)rel32, rel32,
        //          (long)ext_deltas[best],
        //          ext_deltas[best] < 0 ? "BEFORE" : "AFTER");
        ext_deltas[best] = 0;
    }
}

void pe_scan_callers_of(PE_IMAGE* image, const uintptr_t* targets, int ntargets) {
    if (!getenv("LWK_DIAG")) return;
    if (!image || !image->base_address || !targets || ntargets <= 0) return;
    uint8_t* base = (uint8_t*)image->base_address;
    size_t sz = image->image_size;

    LOG_ERROR("=== CALLER SCAN: direct branches to %d target(s) ===", ntargets);
    for (int t = 0; t < ntargets; t++)
        LOG_ERROR("  target: image+0x%lx", (unsigned long)targets[t]);

    int found = 0;
    for (size_t i = 0; i + 2 <= sz; i++) {
        uint8_t b = base[i];
        int insn_len = 0;
        int32_t rel32 = 0;
        const char* kind = "?";

        if (b == 0xE8) { if (i+5>sz) continue; rel32 = *(int32_t*)(base+i+1); insn_len = 5; kind = "CALL"; }
        else if (b == 0xE9) { if (i+5>sz) continue; rel32 = *(int32_t*)(base+i+1); insn_len = 5; kind = "JMP"; }
        else if (b == 0xEB) { if (i+2>sz) continue; rel32 = (int8_t)base[i+1]; insn_len = 2; kind = "JMP8"; }
        else if (0x70 <= b && b <= 0x7F) { if (i+2>sz) continue; rel32 = (int8_t)base[i+1]; insn_len = 2; kind = "Jcc8"; }
        else if (b == 0x0F && i+1 < sz) {
            uint8_t b2 = base[i+1];
            if (0x80 <= b2 && b2 <= 0x8F) { if (i+6>sz) continue; rel32 = *(int32_t*)(base+i+2); insn_len = 6; kind = "Jcc32"; }
        }
        if (!insn_len) continue;

        uintptr_t target_va = (uintptr_t)(base + i) + insn_len + (intptr_t)rel32;
        uintptr_t target_off = target_va - (uintptr_t)base;

        // for (int t = 0; t < ntargets; t++) {
        //     if (target_off == targets[t]) {
        //         found++;
        //         LOG_ERROR("  [%s] image+0x%06lx -> image+0x%06lx  rel=%+d",
        //                  kind, (unsigned long)i, (unsigned long)target_off, (int)rel32);
        //         // dump before bytes
        //         char hex[80]; int p = 0;
        //         size_t s0 = i >= 16 ? i - 16 : 0;
        //         for (size_t j = s0; j < i; j++)
        //             p += snprintf(hex+p, sizeof(hex)-p, "%02x ", base[j]);
        //         LOG_ERROR("    before: %s", hex);
        //         p = 0;
        //         for (size_t j = i + insn_len; j < i + insn_len + 16 && j < sz; j++)
        //             p += snprintf(hex+p, sizeof(hex)-p, "%02x ", base[j]);
        //         LOG_ERROR("    after:  %s", hex);
        //         break;
        //     }
        // }
    }
    LOG_ERROR("  total callers found: %d", found);
}


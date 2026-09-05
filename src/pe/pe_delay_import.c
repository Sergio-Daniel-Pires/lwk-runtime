#include "pe/pe_delay_import.h"
#include "pe/import_address_space.h"
#include "pe/pe_format.h"
#include "runtime/address_space.h"
#include "driver/log.h"
#include <string.h>
#include <ctype.h>
#include <stdlib.h>

static int is_printable_ascii_name(const char* s, size_t max_len) {
    if (!s) return 0;
    for (size_t i = 0; i < max_len; i++) {
        if (s[i] == '\0') return 1;
        if ((unsigned char)s[i] < 32 || (unsigned char)s[i] > 126) return 0;
    }
    return 0;
}

static int is_valid_import_by_name(const uint8_t* base, size_t image_sz, uint32_t rva) {
    if (rva == 0 || rva >= image_sz) return 0;
    if (rva + sizeof(uint16_t) + 1 > image_sz) return 0;

    IMAGE_IMPORT_BY_NAME* ibn = (IMAGE_IMPORT_BY_NAME*)(base + rva);
    return is_printable_ascii_name(ibn->Name, image_sz - rva - sizeof(uint16_t));
}

static int validate_dll_name(const uint8_t* base, size_t image_sz, uint32_t rva) {
    if (rva == 0 || rva >= image_sz) return 0;
    return is_printable_ascii_name((const char*)(base + rva), image_sz - rva);
}

static int try_lookup_any_dll(const char* symbol_name,
                               const IMPORT_REGISTRY_ENTRY** out_reg,
                               const char** out_dll) {
    static const char* search_dlls[] = {"ntoskrnl.exe", "cng.sys", "HAL.dll", NULL};
    for (int i = 0; search_dlls[i]; i++) {
        const IMPORT_REGISTRY_ENTRY* reg = import_registry_lookup(search_dlls[i], symbol_name);
        if (reg && reg->Address) {
            *out_reg = reg;
            if (out_dll) *out_dll = search_dlls[i];
            return 1;
        }
    }
    return 0;
}

static void update_audit(PE_IMPORT_AUDIT_REPORT* report,
                         const IMPORT_REGISTRY_ENTRY* reg,
                         const char* dll_name, const char* symbol_name) {
    if (!report) return;
    report->TotalImports++;
    if (!reg) {
        report->Unresolved++;
        return;
    }
    switch (reg->Kind) {
        case IMPORT_RESOLVED_REAL:     report->ResolvedReal++; break;
        case IMPORT_STUB_IMPLEMENTED:  report->StubImplemented++; break;
        case IMPORT_STUB_NOOP:         report->StubNoop++; break;
        case IMPORT_STUB_FAILURE:      report->StubFailure++; break;
        case IMPORT_STUB_INSTRUMENTED: report->StubInstrumented++; break;
        case IMPORT_STUB_SAFETY_TRAP:  report->SafetyTraps++; break;
        case IMPORT_BLOCKER:           report->Blockers++; break;
        case IMPORT_UNRESOLVED:        report->Unresolved++; break;
    }
}

typedef enum {
    DELAY_MODE_UNRESOLVED,
    DELAY_MODE_STANDARD,
    DELAY_MODE_FALLBACK
} DELAY_RESOLUTION_MODE;

static const char* delay_mode_str(DELAY_RESOLUTION_MODE mode) {
    switch (mode) {
        case DELAY_MODE_STANDARD:   return "standard";
        case DELAY_MODE_FALLBACK:   return "fallback";
        case DELAY_MODE_UNRESOLVED: return "unresolved";
        default:                    return "unknown";
    }
}

static _Bool g_delay_slot_resolved[65536];

static int slot_index_for_rva(uint32_t rva, uint32_t range_start) {
    int64_t diff = (int64_t)rva - (int64_t)range_start;
    if (diff < 0) return -1;
    int idx = (int)(diff / 8);
    if (idx >= 65536) return -1;
    return idx;
}

int pe_resolve_delay_imports_ex(PE_IMAGE* image, PE_IMPORT_AUDIT_REPORT* report) {
    if (report) import_audit_init(report);

    if (!image || !image->base_address) {
        LOG_ERROR("Invalid PE image for delay import resolution");
        return -1;
    }

    uint8_t* base = (uint8_t*)image->base_address;
    size_t image_sz = image->image_size;

    DOS_HEADER* dos = (DOS_HEADER*)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        LOG_ERROR("Invalid DOS signature in delay import resolver");
        return -1;
    }

    NT_HEADERS64* nt = (NT_HEADERS64*)(base + dos->e_lfanew);
    IMAGE_DATA_DIRECTORY delay_dir =
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT];

    LOG_INFO("=== Delay Import: DataDirectory[13] ===");
    LOG_INFO("  RVA=0x%lx Size=0x%lx",
             (unsigned long)delay_dir.VirtualAddress,
             (unsigned long)delay_dir.Size);

    if (delay_dir.VirtualAddress == 0 || delay_dir.Size == 0) {
        LOG_INFO("No delay import table found.");
        return 0;
    }

    if (delay_dir.VirtualAddress + delay_dir.Size > image_sz) {
        LOG_ERROR("Delay import table out of bounds");
        return -1;
    }

    memset(g_delay_slot_resolved, 0, sizeof(g_delay_slot_resolved));

    uint32_t range_start = delay_dir.VirtualAddress;
    uint32_t range_end = delay_dir.VirtualAddress + (uint32_t)delay_dir.Size;

    // === PASS 1: Standard descriptor iteration ===
    IMG_DELAY_DESCRIPTOR* desc = (IMG_DELAY_DESCRIPTOR*)(base + delay_dir.VirtualAddress);
    int desc_idx = 0;
    int descriptors_processed = 0;

    while (1) {
        // Termination: all-zero descriptor
        if (desc->grAttrs == 0 && desc->rvaDLLName == 0 && desc->rvaIAT == 0) {
            break;
        }

        // Safety: watch for infinite loop on garbage data
        if (desc_idx >= 256) {
            LOG_WARN("Too many delay descriptors, stopping iteration");
            break;
        }

        int valid_desc = 1;
        char* dll_name = NULL;

        // Validate rvaDLLName
        if (!validate_dll_name(base, image_sz, desc->rvaDLLName)) {
            LOG_WARN("[DELAY-IMPORT-DEBUG] desc[%d] invalid rvaDLLName=0x%lx",
                     desc_idx, (unsigned long)desc->rvaDLLName);
            valid_desc = 0;
        } else {
            dll_name = (char*)(base + desc->rvaDLLName);
        }

        // Validate rvaIAT and rvaINT
        uint32_t iat_rva = desc->rvaIAT;
        uint32_t int_rva = desc->rvaINT;

        if (iat_rva == 0 || iat_rva >= image_sz) {
            LOG_WARN("[DELAY-IMPORT-DEBUG] desc[%d] invalid rvaIAT=0x%lx",
                     desc_idx, (unsigned long)iat_rva);
            valid_desc = 0;
        }

        uint32_t lookup_rva = (int_rva != 0 && int_rva < image_sz) ? int_rva : iat_rva;

        if (!valid_desc) {
            desc++;
            desc_idx++;
            continue;
        }

        LOG_INFO("[DELAY-IMPORT] desc[%d] DLL=%s IAT=0x%lx INT=0x%lx grAttrs=0x%lx",
                 desc_idx, dll_name,
                 (unsigned long)iat_rva, (unsigned long)int_rva,
                 (unsigned long)desc->grAttrs);

        descriptors_processed++;

        // Resolve each thunk entry
        uint64_t* lookup = (uint64_t*)(base + lookup_rva);
        uint64_t* iat = (uint64_t*)(base + iat_rva);
        int thunk_idx = 0;

        while (*lookup != 0) {
            uint64_t entry = *lookup;

            if (!(entry & (1ULL << 63))) {
                // Validate entry RVA
                if (entry >= image_sz) {
                    LOG_WARN("[DELAY-IMPORT-DEBUG] desc[%d] thunk[%d] invalid RVA 0x%lx",
                             desc_idx, thunk_idx, (unsigned long)entry);
                    break;
                }

                IMAGE_IMPORT_BY_NAME* ibn = (IMAGE_IMPORT_BY_NAME*)(base + entry);

                if (!is_valid_import_by_name(base, image_sz, (uint32_t)entry)) {
                    LOG_WARN("[DELAY-IMPORT-DEBUG] desc[%d] thunk[%d] invalid import name at RVA 0x%lx",
                             desc_idx, thunk_idx, (unsigned long)entry);
                    lookup++;
                    iat++;
                    thunk_idx++;
                    continue;
                }

                uint64_t iat_before = *iat;
                uintptr_t slot_rva = (uintptr_t)iat - (uintptr_t)base;

                const IMPORT_REGISTRY_ENTRY* reg =
                    import_registry_lookup(dll_name, ibn->Name);

                DELAY_RESOLUTION_MODE mode = DELAY_MODE_UNRESOLVED;

                if (reg && reg->Address) {
                    *iat = (uint64_t)lwk_import_resolve_address(
                        reg, dll_name, ibn->Name);
                    import_audit_record_pointer_identity(
                        report, dll_name, ibn->Name, slot_rva,
                        (uintptr_t)*iat,
                        (uintptr_t)reg->Address, 1);
                    mode = DELAY_MODE_STANDARD;

                    int si = slot_index_for_rva((uint32_t)slot_rva, range_start);
                    if (si >= 0) g_delay_slot_resolved[si] = 1;
                }

                LOG_INFO("=== DELAY_IMPORT_RESOLVE === dll=%s symbol=%s slot_rva=0x%lx raw_rva=0x%lx resolved_stub=%p thunk_index=%d resolution_mode=%s",
                         dll_name, ibn->Name,
                         (unsigned long)slot_rva,
                         (unsigned long)entry,
                          reg && reg->Address ? (void*)*iat : NULL,
                         thunk_idx,
                         delay_mode_str(mode));

                update_audit(report, reg, dll_name, ibn->Name);
            }

            lookup++;
            iat++;
            thunk_idx++;
        }

        desc++;
        desc_idx++;
    }

    LOG_INFO("Delay import standard pass: %d descriptors processed", descriptors_processed);

    // === PASS 2: Fallback scan over the delay directory range ===
    int fallback_resolved = 0;
    const char* fallback_policy = getenv("LWK_DELAY_IMPORT_FALLBACK_SCAN");
    int fallback_enabled = !lwk_address_mode_is_strict() ||
                            (fallback_policy && strcmp(fallback_policy, "1") == 0);

    if (!fallback_enabled) {
        LOG_INFO("Delay import fallback pass disabled by strict guest policy");
    }

    for (uint32_t scan_rva = range_start;
         fallback_enabled && scan_rva + 8 <= range_end; scan_rva += 8) {
        int si = slot_index_for_rva(scan_rva, range_start);
        if (si >= 0 && g_delay_slot_resolved[si]) continue;

        uint64_t* slot = (uint64_t*)(base + scan_rva);
        uint64_t value = *slot;

        // Skip already-resolved (looks like a kernel address, i.e. high bits set)
        if (value > 0xFFFFFFFFULL) continue;

        // Must be a valid RVA within the image
        uint32_t rva = (uint32_t)value;
        if (rva == 0 || rva >= image_sz) continue;

        // Must look like IMAGE_IMPORT_BY_NAME
        if (!is_valid_import_by_name(base, image_sz, rva)) continue;

        IMAGE_IMPORT_BY_NAME* ibn = (IMAGE_IMPORT_BY_NAME*)(base + rva);

        const IMPORT_REGISTRY_ENTRY* reg = NULL;
        const char* found_dll = NULL;

        // Try known DLLs only when the fallback policy explicitly permits it.
        if (!try_lookup_any_dll(ibn->Name, &reg, &found_dll)) {
            // Not found in any known DLL
            continue;
        }

        if (!reg->Address) continue;

        // Found! Patch it
        uint64_t slot_before = *slot;
        *slot = (uint64_t)lwk_import_resolve_address(
            reg, found_dll, ibn->Name);
        import_audit_record_pointer_identity(
            report, found_dll, ibn->Name, scan_rva,
            (uintptr_t)*slot,
            (uintptr_t)reg->Address, 1);

        fallback_resolved++;
        if (si >= 0) g_delay_slot_resolved[si] = 1;

        LOG_INFO("=== DELAY_IMPORT_RESOLVE === dll=%s symbol=%s slot_rva=0x%lx raw_rva=0x%lx resolved_stub=%p resolution_mode=fallback",
                 found_dll, ibn->Name,
                 (unsigned long)scan_rva,
                 (unsigned long)rva,
                 (void*)*slot);

        update_audit(report, reg, found_dll, ibn->Name);
    }

    if (report) report->SafeToCallDriverEntry = 1;

    LOG_INFO("Delay import fallback pass: %d slots resolved", fallback_resolved);

    {
        int total_resolved = 0;
        int total_scanned = 0;
        for (uint32_t rva = range_start; rva + 8 <= range_end; rva += 8) {
            total_scanned++;
            int si = slot_index_for_rva(rva, range_start);
            if (si >= 0 && g_delay_slot_resolved[si]) total_resolved++;
        }
        LOG_INFO("=== Delay Import Summary ===");
        LOG_INFO("  range: 0x%lx-0x%lx", (unsigned long)range_start, (unsigned long)range_end);
        LOG_INFO("  total_slots: %d", total_scanned);
        LOG_INFO("  resolved: %d", total_resolved);
        LOG_INFO("  unresolved: %d", total_scanned - total_resolved);
    }

    return 0;
}

int pe_resolve_delay_imports(PE_IMAGE* image) {
    PE_IMPORT_AUDIT_REPORT report;
    return pe_resolve_delay_imports_ex(image, &report);
}

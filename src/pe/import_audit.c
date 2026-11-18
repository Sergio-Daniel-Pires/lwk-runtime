#include "pe/import_audit.h"
#include "pe/import_address_space.h"
#include "pe/pe_format.h"
#include "driver/log.h"
#include "nt/trap_stubs.h"
#include <stdio.h>
#include <string.h>

void import_audit_init(PE_IMPORT_AUDIT_REPORT* report) {
    if (!report) return;
    memset(report, 0, sizeof(*report));
}

void import_audit_print(const PE_IMPORT_AUDIT_REPORT* report) {
    if (!report) return;

    LOG_INFO("=== Import Audit ===");
    LOG_INFO("  total:             %d", report->TotalImports);
    LOG_INFO("  resolved_real:     %d", report->ResolvedReal);
    LOG_INFO("  stub_implemented:  %d", report->StubImplemented);
    LOG_INFO("  stub_noop:         %d", report->StubNoop);
    LOG_INFO("  stub_failure:      %d", report->StubFailure);
    LOG_INFO("  stub_instrumented: %d", report->StubInstrumented);
    LOG_INFO("  safety_traps:      %d", report->SafetyTraps);
    LOG_INFO("  blockers:          %d", report->Blockers);
    LOG_INFO("  unresolved:        %d", report->Unresolved);
    LOG_INFO("  ordinal_imports:   %d", report->OrdinalImports);
    LOG_INFO("  missing_modules:   %d", report->MissingModules);
    LOG_INFO("  safe_to_call_driverentry: %s",
             report->SafeToCallDriverEntry ? "true" : "false");

    if (report->BlockerItemCount > 0) {
        LOG_WARN("Blockers:");
        for (int i = 0; i < report->BlockerItemCount; i++) {
            LOG_WARN("  %s!%s",
                     report->BlockerItems[i].DllName,
                     report->BlockerItems[i].SymbolName);
        }
    }

    if (report->UnresolvedItemCount > 0) {
        LOG_WARN("Unresolved:");
        for (int i = 0; i < report->UnresolvedItemCount; i++) {
            LOG_WARN("  %s!%s",
                     report->UnresolvedItems[i].DllName,
                     report->UnresolvedItems[i].SymbolName);
        }
    }

    if (report->SafetyTrapItemCount > 0) {
        LOG_WARN("Safety traps:");
        for (int i = 0; i < report->SafetyTrapItemCount; i++) {
            LOG_WARN("  %s!%s",
                     report->SafetyTrapItems[i].DllName,
                     report->SafetyTrapItems[i].SymbolName);
        }
    }

    if (report->UnresolvedItemCount > 0 || report->BlockerItemCount > 0 ||
        report->SafetyTrapItemCount > 0) {
        import_audit_print_detailed(report);
    }
}

static int starts_with(const char* s, const char* prefix) {
    if (!s || !prefix) return 0;
    return strncmp(s, prefix, strlen(prefix)) == 0;
}

const char* import_audit_suggest_category(
    const char* dll_name,
    const char* symbol_name
) {
    if (!dll_name || !symbol_name) {
        return "UNKNOWN";
    }

    if (strcmp(dll_name, "cng.sys") == 0) {
        if (starts_with(symbol_name, "BCrypt")) {
            return "CNG";
        }
    }

    if (strcmp(dll_name, "HAL.dll") == 0 || strcmp(dll_name, "hal.dll") == 0) {
        return "HAL_TIME";
    }

    if (strcmp(dll_name, "ntoskrnl.exe") == 0) {
        if (starts_with(symbol_name, "ExAllocatePool") ||
            starts_with(symbol_name, "ExFreePool")) {
            return "POOL";
        }

        if (starts_with(symbol_name, "Zw")) {
            return "ZW_FILE_OBJECT";
        }

        if (starts_with(symbol_name, "Io")) {
            return "IO_MANAGER";
        }

        if (starts_with(symbol_name, "Ob")) {
            return "OBJECT_MANAGER";
        }

        if (starts_with(symbol_name, "KeInitializeSpinLock") ||
            starts_with(symbol_name, "KeAcquireSpinLock") ||
            starts_with(symbol_name, "KeReleaseSpinLock") ||
            starts_with(symbol_name, "KeLowerIrql") ||
            starts_with(symbol_name, "KfRaiseIrql") ||
            starts_with(symbol_name, "KeAreAllApcsDisabled")) {
            return "IRQL_LOCKS";
        }

        if (starts_with(symbol_name, "KeInitializeMutex") ||
            starts_with(symbol_name, "KeReleaseMutex") ||
            starts_with(symbol_name, "KeInitializeMutant")) {
            return "SYNC";
        }

        if (starts_with(symbol_name, "KeInitializeApc") ||
            starts_with(symbol_name, "KeInsertQueueApc")) {
            return "APC";
        }

        if (starts_with(symbol_name, "KeInitializeDpc")) {
            return "DPC";
        }

        if (starts_with(symbol_name, "KeInitializeTimer") ||
            starts_with(symbol_name, "KeSetTimer")) {
            return "TIMER";
        }

        if (starts_with(symbol_name, "IoAllocateWorkItem") ||
            starts_with(symbol_name, "IoQueueWorkItem") ||
            starts_with(symbol_name, "IoInitializeWorkItem")) {
            return "WORK_ITEM";
        }

        if (starts_with(symbol_name, "Mm")) {
            return "MEMORY_MANAGER";
        }

        if (starts_with(symbol_name, "Rtl")) {
            return "RTL";
        }

        if (strstr(symbol_name, "printf") ||
            strstr(symbol_name, "sprintf") ||
            strstr(symbol_name, "snprintf") ||
            starts_with(symbol_name, "str") ||
            starts_with(symbol_name, "wcs")) {
            return "CRT_STRING";
        }

        if (starts_with(symbol_name, "KeQuerySystemTime") ||
            starts_with(symbol_name, "ExSystemTimeToLocalTime") ||
            starts_with(symbol_name, "RtlTimeToTimeFields")) {
            return "TIME";
        }

        if (starts_with(symbol_name, "KeBugCheck") ||
            starts_with(symbol_name, "KeDeregisterBugCheck") ||
            starts_with(symbol_name, "KeRegisterBugCheck")) {
            return "SAFETY_TRAP";
        }
    }

    return "UNCATEGORIZED";
}

static int same_string(const char* a, const char* b) {
    if (!a || !b) return 0;
    return strcmp(a, b) == 0;
}

void import_audit_print_detailed(
    const PE_IMPORT_AUDIT_REPORT* report
) {
    if (!report) return;

    if (report->UnresolvedItemCount > 0) {
        LOG_INFO("=== Import Audit: unresolved by DLL ===");

        for (int i = 0; i < report->UnresolvedItemCount; i++) {
            const char* dll = report->UnresolvedItems[i].DllName;

            int already_printed = 0;
            for (int j = 0; j < i; j++) {
                if (same_string(report->UnresolvedItems[j].DllName, dll)) {
                    already_printed = 1;
                    break;
                }
            }

            if (already_printed) {
                continue;
            }

            int count = 0;
            for (int k = 0; k < report->UnresolvedItemCount; k++) {
                if (same_string(report->UnresolvedItems[k].DllName, dll)) {
                    count++;
                }
            }

            LOG_WARN("[%s] unresolved: %d", dll, count);

            for (int k = 0; k < report->UnresolvedItemCount; k++) {
                if (!same_string(report->UnresolvedItems[k].DllName, dll)) {
                    continue;
                }

                const char* symbol = report->UnresolvedItems[k].SymbolName;
                const char* category = import_audit_suggest_category(dll, symbol);

                LOG_WARN("  - %-45s suggested: %s", symbol, category);
            }
        }
    }

    if (report->BlockerItemCount > 0) {
        LOG_WARN("=== Import Audit: blocker details ===");

        for (int i = 0; i < report->BlockerItemCount; i++) {
            const char* dll = report->BlockerItems[i].DllName;
            const char* symbol = report->BlockerItems[i].SymbolName;
            const char* category = import_audit_suggest_category(dll, symbol);

            LOG_WARN("  - %s!%s suggested: %s", dll, symbol, category);
        }
    }

    if (report->SafetyTrapItemCount > 0) {
        LOG_WARN("=== Import Audit: safety trap details ===");

        for (int i = 0; i < report->SafetyTrapItemCount; i++) {
            const char* dll = report->SafetyTrapItems[i].DllName;
            const char* symbol = report->SafetyTrapItems[i].SymbolName;
            const char* category = import_audit_suggest_category(dll, symbol);

            LOG_WARN("  - %s!%s suggested: %s", dll, symbol, category);
        }
    }
}

void import_audit_record_pointer_identity(
    PE_IMPORT_AUDIT_REPORT* report,
    const char* dll_name,
    const char* symbol_name,
    uintptr_t iat_rva,
    uintptr_t visible_value,
    uintptr_t host_target,
    int is_delay_import
) {
    if (!report || !dll_name || !symbol_name ||
        report->PointerIdentityCount >= IMPORT_AUDIT_MAX_IDENTITIES)
        return;

    IMPORT_POINTER_IDENTITY* item =
        &report->PointerIdentities[report->PointerIdentityCount++];
    snprintf(item->DllName, sizeof(item->DllName), "%s", dll_name);
    snprintf(item->SymbolName, sizeof(item->SymbolName), "%s", symbol_name);
    item->IatRva = iat_rva;
    item->VisibleValue = visible_value;
    item->HostTarget = host_target;
    item->IsDelayImport = is_delay_import;
}

static void add_safety_trap_item(
    PE_IMPORT_AUDIT_REPORT* report,
    const char* dll,
    const char* sym,
    IMPORT_RESOLUTION_KIND kind
) {
    if (!report) return;
    if (report->SafetyTrapItemCount >= IMPORT_AUDIT_MAX_SAFETY_TRAPS) return;

    IMPORT_AUDIT_ITEM* item =
        &report->SafetyTrapItems[report->SafetyTrapItemCount];

    snprintf(item->DllName, sizeof(item->DllName), "%s", dll);
    snprintf(item->SymbolName, sizeof(item->SymbolName), "%s", sym);
    item->Kind = kind;

    report->SafetyTrapItemCount++;
}

static void add_audit_item(PE_IMPORT_AUDIT_REPORT* report,
                           const char* dll, const char* sym,
                           IMPORT_RESOLUTION_KIND kind,
                           int is_blocker
) {
    IMPORT_AUDIT_ITEM* item = NULL;
    int* count = NULL;

    if (is_blocker && report->BlockerItemCount < IMPORT_AUDIT_MAX_BLOCKERS) {
        item = &report->BlockerItems[report->BlockerItemCount];
        count = &report->BlockerItemCount;
    } else if (!is_blocker && kind == IMPORT_UNRESOLVED &&
               report->UnresolvedItemCount < IMPORT_AUDIT_MAX_UNRESOLVED) {
        item = &report->UnresolvedItems[report->UnresolvedItemCount];
        count = &report->UnresolvedItemCount;
    }

    if (item && count) {
        snprintf(item->DllName, sizeof(item->DllName), "%s", dll);
        snprintf(item->SymbolName, sizeof(item->SymbolName), "%s", sym);
        item->Kind = kind;
        (*count)++;
    }
}

int pe_resolve_imports_ex(
    PE_IMAGE* image,
    PE_IMPORT_AUDIT_REPORT* report,
    int fail_on_unresolved
) {
    if (report) import_audit_init(report);

    if (!image || !image->base_address) {
        LOG_ERROR("Invalid PE image");
        return -1;
    }

    uint8_t* base = (uint8_t*)image->base_address;
    DOS_HEADER* dos = (DOS_HEADER*)base;
    size_t image_sz = image->image_size;

    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        LOG_ERROR("Invalid DOS signature");
        return -1;
    }

    NT_HEADERS64* nt = (NT_HEADERS64*)(base + dos->e_lfanew);
    IMAGE_DATA_DIRECTORY import_dir =
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];

    LOG_DEBUG("Import dir: RVA=0x%lx Size=0x%lx (image_sz=0x%zx)",
             (unsigned long)import_dir.VirtualAddress,
             (unsigned long)import_dir.Size, image_sz);

    if (import_dir.VirtualAddress == 0 || import_dir.Size == 0) {
        if (log_dev_enabled()) LOG_INFO("No import table found.");
        if (report) report->SafeToCallDriverEntry = 1;
        return 0;
    }

    if (import_dir.VirtualAddress + import_dir.Size > image_sz) {
        LOG_ERROR("Import table out of bounds");
        return -1;
    }

    // Check if slot 0x99168 exists in image range for debug logging
    int trace_slot = log_dev_enabled() && (0x99168 < image_sz);
    uint64_t pre_val = 0;
    if (trace_slot) {
        memcpy(&pre_val, base + 0x99168, sizeof(pre_val));
        LOG_INFO("[IMPORT-DEBUG] slot 0x99168 before processing: 0x%016lx", (unsigned long)pre_val);
    }

    IMAGE_IMPORT_DESCRIPTOR* desc =
        (IMAGE_IMPORT_DESCRIPTOR*)(base + import_dir.VirtualAddress);

    int has_unsafe = 0;
    int desc_idx = 0;

    while (desc->Name != 0) {
        char* dll_name = (char*)(base + desc->Name);

        // Validate DLL name
        int name_valid = 1;
        if ((uintptr_t)dll_name < (uintptr_t)base || 
            (uintptr_t)dll_name >= (uintptr_t)base + image_sz) {
            LOG_ERROR("[IMPORT-INVALID] desc[%d] Name RVA 0x%lx out of bounds", desc_idx, (unsigned long)desc->Name);
            name_valid = 0;
        }

        if (log_dev_enabled())
            LOG_INFO("[IMPORT] desc[%d] Name=0x%lx DLL=%s FirstThunk=0x%lx OrigFirstThunk=0x%lx",
                     desc_idx, (unsigned long)desc->Name, name_valid ? dll_name : "INVALID",
                     (unsigned long)desc->FirstThunk, (unsigned long)desc->OriginalFirstThunk);

        uint64_t* thunk = NULL;
        if (desc->OriginalFirstThunk) {
            thunk = (uint64_t*)(base + desc->OriginalFirstThunk);
        } else {
            thunk = (uint64_t*)(base + desc->FirstThunk);
        }

        // Validate thunk table pointer
        if (!thunk || (uintptr_t)thunk < (uintptr_t)base || 
            (uintptr_t)thunk >= (uintptr_t)base + image_sz) {
            LOG_ERROR("[IMPORT-INVALID] desc[%d] thunk pointer out of bounds", desc_idx);
            desc++; desc_idx++; continue;
        }

        uint64_t* iat = (uint64_t*)(base + desc->FirstThunk);

        // Validate IAT pointer
        if ((uintptr_t)iat < (uintptr_t)base || 
            (uintptr_t)iat >= (uintptr_t)base + image_sz) {
            LOG_ERROR("[IMPORT-INVALID] desc[%d] IAT FirstThunk RVA 0x%lx out of bounds", 
                     desc_idx, (unsigned long)desc->FirstThunk);
            desc++; desc_idx++; continue;
        }

        int thunk_idx = 0;
        int module_known = import_registry_has_module(dll_name);
        if (!module_known && report) report->MissingModules++;
        while ((uintptr_t)thunk < (uintptr_t)base + image_sz && *thunk) {
            uint64_t entry = *thunk;

            /* The IAT walk must not leave the image: the old loop only
             * validated the first slot. */
            if ((uintptr_t)iat < (uintptr_t)base ||
                (uintptr_t)iat + sizeof(uint64_t) > (uintptr_t)base + image_sz) {
                LOG_ERROR("[IMPORT-INVALID] desc[%d] thunk[%d] IAT slot out of bounds",
                          desc_idx, thunk_idx);
                break;
            }

            if (entry & (1ULL << 63)) {
                /* Import by ordinal.  The stub registry is keyed by symbol
                 * name, so this cannot be looked up; count it, report it and
                 * put the trap in the slot instead of leaving the raw
                 * IMAGE_ORDINAL64 value (which the CPU would jump to). */
                uint16_t ordinal = (uint16_t)(entry & 0xFFFF);
                char symbol[32];
                snprintf(symbol, sizeof(symbol), "#%u", (unsigned)ordinal);
                if (report) {
                    report->TotalImports++;
                    report->OrdinalImports++;
                    report->Unresolved++;
                    add_audit_item(report, dll_name, symbol, IMPORT_UNRESOLVED, 0);
                }
                LOG_WARN("[IMPORT-ORDINAL] %s!%s: ordinal imports are not "
                         "name-resolvable; trapping the IAT slot",
                         dll_name, symbol);
                *iat = (uint64_t)&runtime_unresolved_import_trap;
                has_unsafe = 1;
                thunk++;
                iat++;
                ++thunk_idx;
                continue;
            }

            {
                IMAGE_IMPORT_BY_NAME* import =
                    (IMAGE_IMPORT_BY_NAME*)(base + entry);

                // Validate import by name pointer
                if ((uintptr_t)import < (uintptr_t)base ||
                    (uintptr_t)import >= (uintptr_t)base + image_sz) {
                    LOG_ERROR("[IMPORT-INVALID] desc[%d] thunk[%d] RVA 0x%lx out of bounds",
                             desc_idx, thunk_idx, (unsigned long)entry);
                    break;
                }

                // Log IAT slot before writing
                if (log_dev_enabled() && iat && (uintptr_t)iat >= (uintptr_t)base &&
                    (uintptr_t)iat < (uintptr_t)base + image_sz) {
                    uintptr_t iat_rva = (uintptr_t)iat - (uintptr_t)base;
                    uint64_t iat_before = *iat;
                    LOG_INFO("[IMPORT-WRITE] desc[%d] thunk[%d] %s!%s IAT slot=image+0x%lx value_before=0x%016lx",
                             desc_idx, thunk_idx, name_valid ? dll_name : "?",
                             import->Name, (unsigned long)iat_rva, (unsigned long)iat_before);
                }

                if (report) report->TotalImports++;

                const IMPORT_REGISTRY_ENTRY* reg =
                    import_registry_lookup(dll_name, import->Name);

                if (reg && reg->Address) {
                    *iat = (uint64_t)lwk_import_resolve_address(
                        reg, dll_name, import->Name);
                    import_audit_record_pointer_identity(
                        report, dll_name, import->Name,
                        (uintptr_t)iat - (uintptr_t)base,
                        (uintptr_t)*iat,
                        (uintptr_t)reg->Address, 0);
                    if (reg->SymbolKind == IMPORT_SYMBOL_DATA) {
                        /* Data exports have no recorded width: KeNumberProcessors
                         * is a single byte, so dereferencing it as void* read
                         * past the object (ASan global-buffer-overflow).  Report
                         * the identity only, never the value. */
                        LOG_INFO("[IAT-DATA] %s!%s: IAT slot=%p symbol=%p",
                                 dll_name, import->Name,
                                 (void*)iat, (void*)reg->Address);
                    }
                }

                if (report) {
                    if (reg) {
                        switch (reg->Kind) {
                            case IMPORT_RESOLVED_REAL:
                                report->ResolvedReal++;
                                break;
                            case IMPORT_STUB_IMPLEMENTED:
                                report->StubImplemented++;
                                break;
                            case IMPORT_STUB_NOOP:
                                report->StubNoop++;
                                break;
                            case IMPORT_STUB_FAILURE:
                                report->StubFailure++;
                                break;
                            case IMPORT_STUB_INSTRUMENTED:
                                report->StubInstrumented++;
                                break;
                            case IMPORT_STUB_SAFETY_TRAP:
                                report->SafetyTraps++;
                                add_safety_trap_item(report, dll_name, import->Name, reg->Kind);
                                break;
                            case IMPORT_BLOCKER:
                                report->Blockers++;
                                has_unsafe = 1;
                                add_audit_item(report, dll_name, import->Name,
                                               reg->Kind, 1);
                                break;
                            case IMPORT_UNRESOLVED:
                                report->Unresolved++;
                                has_unsafe = 1;
                                add_audit_item(report, dll_name, import->Name,
                                               IMPORT_UNRESOLVED, 0);
                                break;
                        }
                    } else {
                        report->Unresolved++;
                        has_unsafe = 1;
                        add_audit_item(report, dll_name, import->Name,
                                       IMPORT_UNRESOLVED, 0);
                        if (!module_known)
                            LOG_WARN("[IMPORT-MISSING-MODULE] %s!%s: DLL is not "
                                     "in the stub registry",
                                     dll_name, import->Name);
                    }
                }

                if (!reg || reg->Kind == IMPORT_UNRESOLVED) {
                    *iat = (uint64_t)&runtime_unresolved_import_trap;
                }
            }

            thunk++;
            iat++;
        }

        desc++;
        desc_idx++;
    }

    if (report) report->SafeToCallDriverEntry = !has_unsafe;

    if (trace_slot) {
        uint64_t post_val;
        memcpy(&post_val, base + 0x99168, sizeof(post_val));
        LOG_INFO("[IMPORT-DEBUG] slot 0x99168 after processing: 0x%016lx (%schanged)",
                 (unsigned long)post_val,
                 post_val != pre_val ? "" : "un");
    }

    if (log_dev_enabled()) LOG_INFO("Import resolution completed (%d descriptors processed).", desc_idx);

    if (fail_on_unresolved && has_unsafe) {
        LOG_ERROR("Unresolved or blocker imports detected");
        return -1;
    }

    return 0;
}

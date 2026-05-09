#include "pe/import_audit.h"
#include "pe/pe_format.h"
#include "driver/log.h"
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
    LOG_INFO("  blockers:          %d", report->Blockers);
    LOG_INFO("  unresolved:        %d", report->Unresolved);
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

    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        LOG_ERROR("Invalid DOS signature");
        return -1;
    }

    NT_HEADERS64* nt = (NT_HEADERS64*)(base + dos->e_lfanew);
    IMAGE_DATA_DIRECTORY import_dir =
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];

    if (import_dir.VirtualAddress == 0 || import_dir.Size == 0) {
        LOG_INFO("No import table found.");
        if (report) report->SafeToCallDriverEntry = 1;
        return 0;
    }

    if (import_dir.VirtualAddress + import_dir.Size > image->image_size) {
        LOG_ERROR("Import table out of bounds");
        return -1;
    }

    IMAGE_IMPORT_DESCRIPTOR* desc =
        (IMAGE_IMPORT_DESCRIPTOR*)(base + import_dir.VirtualAddress);

    int has_unsafe = 0;

    while (desc->Name != 0) {
        char* dll_name = (char*)(base + desc->Name);

        uint64_t* thunk = NULL;
        if (desc->OriginalFirstThunk) {
            thunk = (uint64_t*)(base + desc->OriginalFirstThunk);
        } else {
            thunk = (uint64_t*)(base + desc->FirstThunk);
        }

        if (!thunk) { desc++; continue; }

        uint64_t* iat = (uint64_t*)(base + desc->FirstThunk);

        while (*thunk) {
            uint64_t entry = *thunk;

            if (!(entry & (1ULL << 63))) {
                IMAGE_IMPORT_BY_NAME* import =
                    (IMAGE_IMPORT_BY_NAME*)(base + entry);

                if ((uint8_t*)import < base ||
                    (uint8_t*)import >= base + image->image_size) {
                    break;
                }

                if (report) report->TotalImports++;

                const IMPORT_REGISTRY_ENTRY* reg =
                    import_registry_lookup(dll_name, import->Name);

                if (reg && reg->Address) {
                    *iat = (uint64_t)reg->Address;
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
                            case IMPORT_BLOCKER:
                                report->Blockers++;
                                has_unsafe = 1;
                                add_audit_item(report, dll_name, import->Name,
                                               reg->Kind, 1);
                                break;
                            case IMPORT_UNRESOLVED:
                                report->Unresolved++;
                                has_unsafe = 1;
                                break;
                        }
                    } else {
                        report->Unresolved++;
                        has_unsafe = 1;
                        add_audit_item(report, dll_name, import->Name,
                                       IMPORT_UNRESOLVED, 0);
                    }
                }
            }

            thunk++;
            iat++;
        }

        desc++;
    }

    if (report) report->SafeToCallDriverEntry = !has_unsafe;

    LOG_INFO("Import resolution completed.");

    if (fail_on_unresolved && has_unsafe) {
        LOG_ERROR("Unresolved or blocker imports detected");
        return -1;
    }

    return 0;
}

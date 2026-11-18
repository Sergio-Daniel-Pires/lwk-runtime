#ifndef PE_IMPORT_AUDIT_H
#define PE_IMPORT_AUDIT_H

#include "pe/pe_loader.h"
#include "pe/import_registry.h"

#define IMPORT_AUDIT_MAX_UNRESOLVED 256
#define IMPORT_AUDIT_MAX_BLOCKERS   256
#define IMPORT_AUDIT_MAX_SAFETY_TRAPS 128
#define IMPORT_AUDIT_MAX_IDENTITIES 1024

typedef struct _IMPORT_AUDIT_ITEM {
    char DllName[64];
    char SymbolName[128];
    IMPORT_RESOLUTION_KIND Kind;
} IMPORT_AUDIT_ITEM;

typedef struct _IMPORT_POINTER_IDENTITY {
    char DllName[64];
    char SymbolName[128];
    uintptr_t IatRva;
    uintptr_t VisibleValue;
    uintptr_t HostTarget;
    int IsDelayImport;
} IMPORT_POINTER_IDENTITY;

typedef struct _PE_IMPORT_AUDIT_REPORT {
    int TotalImports;
    int ResolvedReal;
    int StubImplemented;
    int StubNoop;
    int StubFailure;
    int StubInstrumented;
    int SafetyTraps;
    int Unresolved;
    int Blockers;

    /* Ordinal-imported symbols: the host stub registry is name-keyed, so an
     * ordinal import can never be looked up there.  It is counted and trapped
     * instead of being skipped silently (which used to leave the raw ordinal
     * value in the IAT). */
    int OrdinalImports;
    /* Distinct DLL names that have no registry entry at all.  A symbol missing
     * from a known DLL and a DLL the model does not know are different
     * failures and are counted separately. */
    int MissingModules;

    int SafeToCallDriverEntry;

    IMPORT_AUDIT_ITEM UnresolvedItems[IMPORT_AUDIT_MAX_UNRESOLVED];
    int UnresolvedItemCount;

    IMPORT_AUDIT_ITEM BlockerItems[IMPORT_AUDIT_MAX_BLOCKERS];
    int BlockerItemCount;

    IMPORT_AUDIT_ITEM SafetyTrapItems[IMPORT_AUDIT_MAX_SAFETY_TRAPS];
    int SafetyTrapItemCount;

    IMPORT_POINTER_IDENTITY PointerIdentities[IMPORT_AUDIT_MAX_IDENTITIES];
    int PointerIdentityCount;
} PE_IMPORT_AUDIT_REPORT;

void import_audit_init(PE_IMPORT_AUDIT_REPORT* report);
void import_audit_print(const PE_IMPORT_AUDIT_REPORT* report);

const char* import_audit_suggest_category(
    const char* dll_name,
    const char* symbol_name
);

void import_audit_print_detailed(
    const PE_IMPORT_AUDIT_REPORT* report
);

void import_audit_record_pointer_identity(
    PE_IMPORT_AUDIT_REPORT* report,
    const char* dll_name,
    const char* symbol_name,
    uintptr_t iat_rva,
    uintptr_t visible_value,
    uintptr_t host_target,
    int is_delay_import
);

int pe_resolve_imports_ex(
    PE_IMAGE* image,
    PE_IMPORT_AUDIT_REPORT* report,
    int fail_on_unresolved
);

#endif

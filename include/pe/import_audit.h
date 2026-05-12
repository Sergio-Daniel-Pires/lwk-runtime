#ifndef PE_IMPORT_AUDIT_H
#define PE_IMPORT_AUDIT_H

#include "pe/pe_loader.h"
#include "pe/import_registry.h"

#define IMPORT_AUDIT_MAX_UNRESOLVED 256
#define IMPORT_AUDIT_MAX_BLOCKERS   256
#define IMPORT_AUDIT_MAX_SAFETY_TRAPS 128

typedef struct _IMPORT_AUDIT_ITEM {
    char DllName[64];
    char SymbolName[128];
    IMPORT_RESOLUTION_KIND Kind;
} IMPORT_AUDIT_ITEM;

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

    int SafeToCallDriverEntry;

    IMPORT_AUDIT_ITEM UnresolvedItems[IMPORT_AUDIT_MAX_UNRESOLVED];
    int UnresolvedItemCount;

    IMPORT_AUDIT_ITEM BlockerItems[IMPORT_AUDIT_MAX_BLOCKERS];
    int BlockerItemCount;

    IMPORT_AUDIT_ITEM SafetyTrapItems[IMPORT_AUDIT_MAX_SAFETY_TRAPS];
    int SafetyTrapItemCount;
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

int pe_resolve_imports_ex(
    PE_IMAGE* image,
    PE_IMPORT_AUDIT_REPORT* report,
    int fail_on_unresolved
);

#endif

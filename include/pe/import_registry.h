#ifndef PE_IMPORT_REGISTRY_H
#define PE_IMPORT_REGISTRY_H

#include <stddef.h>

typedef enum _IMPORT_RESOLUTION_KIND {
    IMPORT_RESOLVED_REAL,
    IMPORT_STUB_IMPLEMENTED,
    IMPORT_STUB_NOOP,
    IMPORT_STUB_FAILURE,
    IMPORT_STUB_INSTRUMENTED,
    IMPORT_STUB_SAFETY_TRAP,
    IMPORT_UNRESOLVED,
    IMPORT_BLOCKER
} IMPORT_RESOLUTION_KIND;

typedef enum _IMPORT_BACKEND_KIND {
    IMPORT_BACKEND_EMULATED,
    IMPORT_BACKEND_NATIVE_NT,
    IMPORT_BACKEND_DUAL_COMPARE
} IMPORT_BACKEND_KIND;

extern IMPORT_BACKEND_KIND g_import_backend;

typedef enum _IMPORT_SYMBOL_KIND {
    IMPORT_SYMBOL_FUNCTION,
    IMPORT_SYMBOL_DATA
} IMPORT_SYMBOL_KIND;

typedef struct _IMPORT_REGISTRY_ENTRY {
    const char* DllName;
    const char* SymbolName;
    void* Address;
    IMPORT_RESOLUTION_KIND Kind;
    IMPORT_SYMBOL_KIND SymbolKind;
} IMPORT_REGISTRY_ENTRY;

const IMPORT_REGISTRY_ENTRY* import_registry_lookup(
    const char* dll_name,
    const char* symbol_name
);

/* 1 when the model knows the DLL at all (any symbol), 0 otherwise.  Used to
 * separate "unknown module" from "known module, missing symbol". */
int import_registry_has_module(const char* dll_name);

/* Bind every implemented registry entry for dll_name to its matching export
 * VA in the loaded guest module image.  This covers exports that the target
 * resolves dynamically by walking the PE export directory instead of through
 * a static IAT slot. */
void import_registry_bind_guest_exports(const char* dll_name);

const char* import_resolution_kind_to_string(IMPORT_RESOLUTION_KIND kind);

#endif

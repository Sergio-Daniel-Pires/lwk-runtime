#ifndef PE_LOADER_H
#define PE_LOADER_H

#include <stdint.h>
#include <stddef.h>

typedef struct _PE_IMAGE {
    void* base_address;
    uint64_t guest_base;
    void* host_backing;
    void* executable_base;
    uint64_t preferred_base;
    size_t image_size;
    void* guard_before;
    void* guard_after;
    size_t guard_size;
    void* entry_point;
    uint64_t guest_entry_point;
    int fixed_base;
    int executable_alias;
    int executable;
    int relocations_applied;
    uint64_t relocation_delta;
} PE_IMAGE;

typedef enum {
    PE_EXPORT_NAMED = 0,
    PE_EXPORT_ORDINAL,
    PE_EXPORT_FORWARDER,
} PE_EXPORT_KIND;

/* Outcome of an export lookup.  The three failure modes are distinct on
 * purpose: a missing image/export directory, a missing name/ordinal (including
 * a free ordinal slot) and a forwarder are different Windows behaviours and
 * must not collapse into a single NULL. */
typedef enum {
    PE_EXPORT_FOUND = 0,
    PE_EXPORT_NOT_FOUND,
    PE_EXPORT_IS_FORWARDER,
    PE_EXPORT_INVALID_IMAGE,
} PE_EXPORT_STATUS;

#define PE_FORWARDER_MAX 256

typedef struct {
    PE_EXPORT_STATUS status;
    PE_EXPORT_KIND kind;     /* NAMED / ORDINAL when found, FORWARDER otherwise */
    uint64_t guest_va;       /* only meaningful when status == PE_EXPORT_FOUND */
    char forwarder[PE_FORWARDER_MAX];  /* "NTDLL.RtlFoo" when forwarded */
} PE_EXPORT_RESULT;

const char* pe_export_status_name(PE_EXPORT_STATUS status);

/* Single entry point used by the registry and the tests.  by_ordinal selects
 * `ordinal`; otherwise `name` is looked up.  Writes a fully classified result. */
int pe_lookup_export(const PE_IMAGE* image, const char* name,
                     uint16_t ordinal, int by_ordinal,
                     PE_EXPORT_RESULT* out);

/**
 * @brief Carrega o arquivo PE (.sys) e mapeia seções em memória virtual.
 *        NÃO aplica realocações nem resolve imports.
 * @param file_path Caminho para o driver.
 * @return PE_IMAGE Estrutura populada ou com base_address = NULL em caso de erro.
 */
PE_IMAGE pe_load(const char* file_path);
PE_IMAGE pe_load_fixed(const char* file_path, uintptr_t target_base);
PE_IMAGE pe_load_at_guest_base(const char* file_path, uint64_t guest_base);

/**
 * @brief Aplica as realocações baseando-se no base_address real vs ImageBase do cabeçalho.
 */
int pe_apply_relocations(PE_IMAGE* image);
int pe_find_export(const PE_IMAGE* image, const char* name,
                   uint64_t* guest_va, PE_EXPORT_KIND* kind);
int pe_find_export_ordinal(const PE_IMAGE* image, uint16_t ordinal,
                           uint64_t* guest_va, PE_EXPORT_KIND* kind);

/**
 * @brief Resolve a IAT (Import Address Table).
 */
int pe_resolve_imports(PE_IMAGE* image);
int pe_resolve_delay_imports(PE_IMAGE* image);

/* Validate the PE exception directory, or recover a valid RUNTIME_FUNCTION
 * table from a non-executable section when the header directory is corrupt. */
int pe_validate_exception_directory(const PE_IMAGE* image, uint32_t rva,
                                    uint32_t size);
int pe_resolve_exception_directory(const PE_IMAGE* image, uint32_t* rva,
                                   uint32_t* size);

void pe_scan_and_remap_absolute_refs(PE_IMAGE* image);
void pe_absref_diag_scan_text(PE_IMAGE* image, uintptr_t crash_fault_addr, uintptr_t crash_rip);
void pe_scan_external_branches(PE_IMAGE* image, uintptr_t focus_offset);
void pe_scan_callers_of(PE_IMAGE* image, const uintptr_t* targets, int ntargets);

#endif

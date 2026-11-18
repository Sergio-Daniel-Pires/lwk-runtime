#ifndef LWK_FILE_NAMES_H
#define LWK_FILE_NAMES_H

#include "nt/nt_file_defs.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* A counted UTF-16 NT path plus the OBJECT_ATTRIBUTES fields that affect
 * lookup.  The units are always owned by this structure. */
typedef struct {
    uint16_t* units;
    size_t chars;
    uint32_t attributes;
    uint64_t root_directory;
} LWK_NT_PATH;

/* Result of namespace resolution: a normalized, alias-expanded absolute path. */
typedef struct {
    uint16_t* units;
    size_t chars;
    int used_root_directory;
} LWK_RESOLVED_PATH;

/* Read OBJECT_ATTRIBUTES + UNICODE_STRING from guest memory and copy exactly
 * Length bytes.  No NUL scan, no wide-string bound, no character substitution. */
NTSTATUS lwk_nt_path_from_guest(uint64_t object_attributes_guest,
                                LWK_NT_PATH* out);

/* Copy caller-provided units (used by tests and host-side registrations). */
NTSTATUS lwk_nt_path_from_units(const uint16_t* units, size_t chars,
                                uint32_t attributes, uint64_t root_directory,
                                LWK_NT_PATH* out);
NTSTATUS lwk_nt_path_from_utf8(const char* text, LWK_NT_PATH* out);

void lwk_nt_path_free(LWK_NT_PATH* path);
void lwk_nt_resolved_free(LWK_RESOLVED_PATH* path);

/* Normalize a path and expand declared namespace aliases.  When the input is
 * relative, root_prefix (a directory path owned by the filesystem) is required;
 * otherwise STATUS_OBJECT_NAME_INVALID.  ".." above the root is rejected
 * instead of being clamped: a path must not escape its namespace. */
NTSTATUS lwk_nt_path_resolve(const LWK_NT_PATH* path,
                             const uint16_t* root_prefix, size_t root_chars,
                             LWK_RESOLVED_PATH* out);

int lwk_nt_path_equals_ci(const uint16_t* a, size_t a_chars,
                          const uint16_t* b, size_t b_chars);
int lwk_nt_path_equals_cs(const uint16_t* a, size_t a_chars,
                          const uint16_t* b, size_t b_chars);

/* Diagnostics only (never used to build an identity). */
int lwk_nt_path_to_utf8(const uint16_t* units, size_t chars,
                        char* out, size_t capacity);
int lwk_nt_path_hex(const uint16_t* units, size_t chars,
                    char* out, size_t capacity);

/* Alias table inspection for tests. */
size_t lwk_nt_path_alias_count(void);
int lwk_nt_path_alias_at(size_t index, const char** from_utf8,
                         const char** to_utf8);

#ifdef __cplusplus
}
#endif

#endif

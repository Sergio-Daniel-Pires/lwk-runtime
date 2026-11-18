#include "nt/file_names.h"
#include "nt/guest_ptr.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    const char* from;
    const char* to;
} path_alias;

/* Explicit namespace aliases.  A path only changes shape if it matches one of
 * these declared prefixes; there is no implicit textual rewriting and no
 * host-filesystem path conversion. */
static const path_alias g_aliases[] = {
    { "\\SystemRoot", "\\??\\C:\\Windows" },
    { "\\DosDevices\\C:", "\\??\\C:" },
    { "\\??\\C:", "\\??\\C:" },
};

static uint16_t fold_ascii(uint16_t c) {
    return (c >= 'A' && c <= 'Z') ? (uint16_t)(c + 32) : c;
}

static uint16_t* copy_units(const uint16_t* units, size_t chars) {
    if (!units || !chars) return NULL;
    uint16_t* copy = (uint16_t*)malloc(chars * sizeof(uint16_t));
    if (!copy) return NULL;
    memcpy(copy, units, chars * sizeof(uint16_t));
    return copy;
}

void lwk_nt_path_free(LWK_NT_PATH* path) {
    if (!path) return;
    free(path->units);
    memset(path, 0, sizeof(*path));
}

void lwk_nt_resolved_free(LWK_RESOLVED_PATH* path) {
    if (!path) return;
    free(path->units);
    memset(path, 0, sizeof(*path));
}

int lwk_nt_path_equals_ci(const uint16_t* a, size_t a_chars,
                          const uint16_t* b, size_t b_chars) {
    if (!a || !b || a_chars != b_chars) return 0;
    for (size_t i = 0; i < a_chars; ++i)
        if (fold_ascii(a[i]) != fold_ascii(b[i])) return 0;
    return 1;
}

int lwk_nt_path_equals_cs(const uint16_t* a, size_t a_chars,
                          const uint16_t* b, size_t b_chars) {
    if (!a || !b || a_chars != b_chars) return 0;
    for (size_t i = 0; i < a_chars; ++i)
        if (a[i] != b[i]) return 0;
    return 1;
}

size_t lwk_nt_path_alias_count(void) {
    return sizeof(g_aliases) / sizeof(g_aliases[0]);
}

int lwk_nt_path_alias_at(size_t index, const char** from_utf8,
                         const char** to_utf8) {
    if (index >= lwk_nt_path_alias_count()) return -1;
    if (from_utf8) *from_utf8 = g_aliases[index].from;
    if (to_utf8) *to_utf8 = g_aliases[index].to;
    return 0;
}

int lwk_nt_path_to_utf8(const uint16_t* units, size_t chars,
                        char* out, size_t capacity) {
    if (!out || capacity == 0) return -1;
    size_t at = 0;
    for (size_t i = 0; i < chars && at + 1 < capacity; ++i) {
        uint16_t c = units[i];
        if (c >= 0x20 && c < 0x7F)
            out[at++] = (char)c;
        else
            out[at++] = '?';
    }
    out[at] = 0;
    return (int)at;
}

int lwk_nt_path_hex(const uint16_t* units, size_t chars,
                    char* out, size_t capacity) {
    if (!out || capacity < 5) return -1;
    size_t at = 0;
    for (size_t i = 0; i < chars && at + 5 < capacity; ++i) {
        int written = snprintf(out + at, capacity - at, "%04x ", units[i]);
        if (written <= 0) break;
        at += (size_t)written;
    }
    out[at] = 0;
    return (int)at;
}

NTSTATUS lwk_nt_path_from_units(const uint16_t* units, size_t chars,
                                uint32_t attributes, uint64_t root_directory,
                                LWK_NT_PATH* out) {
    if (!out || (chars && !units)) return STATUS_INVALID_PARAMETER;
    if (chars > LWK_NT_PATH_MAX_CHARS) return STATUS_OBJECT_NAME_INVALID;
    memset(out, 0, sizeof(*out));
    if (chars) {
        out->units = copy_units(units, chars);
        if (!out->units) return STATUS_INSUFFICIENT_RESOURCES;
    }
    out->chars = chars;
    out->attributes = attributes;
    out->root_directory = root_directory;
    return STATUS_SUCCESS;
}

NTSTATUS lwk_nt_path_from_utf8(const char* text, LWK_NT_PATH* out) {
    if (!text || !out) return STATUS_INVALID_PARAMETER;
    size_t chars = strlen(text);
    if (!chars) return STATUS_OBJECT_NAME_INVALID;
    uint16_t* units = (uint16_t*)malloc(chars * sizeof(uint16_t));
    if (!units) return STATUS_INSUFFICIENT_RESOURCES;
    for (size_t i = 0; i < chars; ++i)
        units[i] = (uint16_t)(unsigned char)text[i];
    NTSTATUS status = lwk_nt_path_from_units(units, chars, 0, 0, out);
    free(units);
    return status;
}

/* Read OBJECT_ATTRIBUTES{Length, RootDirectory, ObjectName, Attributes} and the
 * counted UNICODE_STRING it points to.  The exact Length is copied. */
NTSTATUS lwk_nt_path_from_guest(uint64_t object_attributes_guest,
                                LWK_NT_PATH* out) {
    if (!object_attributes_guest || !out) return STATUS_INVALID_PARAMETER;
    guest_ptr_result_t oa = runtime_guest_to_host(object_attributes_guest, 0x20,
                                                  GUEST_ACCESS_READ);
    if (!oa.host_ptr || oa.status != LWK_TRANSLATE_OK) {
        /* A 0x18-byte OBJECT_ATTRIBUTES is still readable for the fields that
         * matter; only reject when the header itself is unavailable. */
        oa = runtime_guest_to_host(object_attributes_guest, 0x18,
                                   GUEST_ACCESS_READ);
        if (!oa.host_ptr || oa.status != LWK_TRANSLATE_OK)
            return STATUS_INVALID_PARAMETER;
    }
    const uint8_t* oa_host = (const uint8_t*)oa.host_ptr;
    uint16_t length = *(const uint16_t*)(oa_host + 0);
    uint64_t root_directory = *(const uint64_t*)(oa_host + 0x08);
    uint64_t object_name = *(const uint64_t*)(oa_host + 0x10);
    uint32_t attributes = *(const uint32_t*)(oa_host + 0x18);
    if (length != 0 && length < 0x18) return STATUS_INVALID_PARAMETER;
    if (!object_name) return STATUS_OBJECT_NAME_INVALID;

    guest_ptr_result_t us = runtime_guest_to_host(object_name, 0x10,
                                                  GUEST_ACCESS_READ);
    if (!us.host_ptr || us.status != LWK_TRANSLATE_OK)
        return STATUS_OBJECT_NAME_INVALID;
    const uint8_t* us_host = (const uint8_t*)us.host_ptr;
    uint16_t units_bytes = *(const uint16_t*)(us_host + 0);
    uint16_t maximum_bytes = *(const uint16_t*)(us_host + 2);
    uint64_t buffer = *(const uint64_t*)(us_host + 8);
    if (units_bytes == 0 || (units_bytes & 1)) return STATUS_OBJECT_NAME_INVALID;
    if (units_bytes > maximum_bytes) return STATUS_OBJECT_NAME_INVALID;
    if (!buffer) return STATUS_OBJECT_NAME_INVALID;

    guest_ptr_result_t data = runtime_guest_to_host(buffer, units_bytes,
                                                    GUEST_ACCESS_READ);
    if (!data.host_ptr || data.status != LWK_TRANSLATE_OK)
        return STATUS_OBJECT_NAME_INVALID;
    NTSTATUS status = lwk_nt_path_from_units(
        (const uint16_t*)data.host_ptr, units_bytes / sizeof(uint16_t),
        attributes, root_directory, out);
    return status;
}

/* Expand one declared alias prefix.  Returns 1 when it matched. */
static int expand_alias(const uint16_t* units, size_t chars,
                        uint16_t** out_units, size_t* out_chars) {
    for (size_t i = 0; i < lwk_nt_path_alias_count(); ++i) {
        const char* from = g_aliases[i].from;
        const char* to = g_aliases[i].to;
        size_t from_chars = strlen(from);
        if (chars < from_chars) continue;
        int match = 1;
        for (size_t k = 0; k < from_chars; ++k) {
            uint16_t a = fold_ascii(units[k]);
            uint16_t b = fold_ascii((uint16_t)(unsigned char)from[k]);
            if (a != b) { match = 0; break; }
        }
        if (!match) continue;
        if (chars > from_chars && units[from_chars] != '\\') continue;
        size_t to_chars = strlen(to);
        size_t rest = chars - from_chars;
        size_t total = to_chars + rest;
        if (total > LWK_NT_PATH_MAX_CHARS) continue;
        uint16_t* expanded = (uint16_t*)malloc(total * sizeof(uint16_t));
        if (!expanded) return -1;
        for (size_t k = 0; k < to_chars; ++k)
            expanded[k] = (uint16_t)(unsigned char)to[k];
        memcpy(expanded + to_chars, units + from_chars,
               rest * sizeof(uint16_t));
        *out_units = expanded;
        *out_chars = total;
        return 1;
    }
    return 0;
}

/* Collapse repeated separators, drop "." and resolve "..". */
static NTSTATUS normalize_absolute(const uint16_t* units, size_t chars,
                                   LWK_RESOLVED_PATH* out) {
    if (!chars || units[0] != '\\') return STATUS_OBJECT_NAME_INVALID;
    /* Worst case keeps every unit. */
    uint16_t* normalized = (uint16_t*)malloc((chars + 1) * sizeof(uint16_t));
    size_t* starts = (size_t*)malloc((chars + 2) * sizeof(size_t));
    if (!normalized || !starts) {
        free(normalized);
        free(starts);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    size_t segments = 0;
    size_t cursor = 0;
    while (cursor < chars) {
        while (cursor < chars && units[cursor] == '\\') ++cursor;
        size_t begin = cursor;
        while (cursor < chars && units[cursor] != '\\') ++cursor;
        size_t length = cursor - begin;
        if (length == 0) continue;
        if (length == 1 && units[begin] == '.') continue;
        if (length == 2 && units[begin] == '.' && units[begin + 1] == '.') {
            if (segments == 0) {
                free(normalized);
                free(starts);
                return STATUS_OBJECT_NAME_INVALID;   /* escape */
            }
            --segments;
            continue;
        }
        starts[segments++] = begin;
    }
    /* Rebuild from the segments (each segment is stored in starts[]). */
    size_t write = 0;
    for (size_t s = 0; s < segments; ++s) {
        size_t begin = starts[s];
        size_t end = begin;
        while (end < chars && units[end] != '\\') ++end;
        normalized[write++] = '\\';
        memcpy(normalized + write, units + begin,
               (end - begin) * sizeof(uint16_t));
        write += end - begin;
    }
    if (write == 0) {
        normalized[write++] = '\\';
    }
    free(starts);
    out->units = normalized;
    out->chars = write;
    return STATUS_SUCCESS;
}

NTSTATUS lwk_nt_path_resolve(const LWK_NT_PATH* path,
                             const uint16_t* root_prefix, size_t root_chars,
                             LWK_RESOLVED_PATH* out) {
    if (!path || !out) return STATUS_INVALID_PARAMETER;
    memset(out, 0, sizeof(*out));
    if (!path->chars || !path->units) return STATUS_OBJECT_NAME_INVALID;

    uint16_t* combined = NULL;
    size_t combined_chars = 0;
    if (path->units[0] == '\\') {
        combined = copy_units(path->units, path->chars);
        combined_chars = path->chars;
        if (!combined) return STATUS_INSUFFICIENT_RESOURCES;
    } else {
        if (!root_prefix || !root_chars || !path->root_directory)
            return STATUS_OBJECT_NAME_INVALID;
        combined_chars = root_chars + 1 + path->chars;
        if (combined_chars > LWK_NT_PATH_MAX_CHARS)
            return STATUS_OBJECT_NAME_INVALID;
        combined = (uint16_t*)malloc(combined_chars * sizeof(uint16_t));
        if (!combined) return STATUS_INSUFFICIENT_RESOURCES;
        memcpy(combined, root_prefix, root_chars * sizeof(uint16_t));
        combined[root_chars] = '\\';
        memcpy(combined + root_chars + 1, path->units,
               path->chars * sizeof(uint16_t));
        out->used_root_directory = 1;
    }

    uint16_t* expanded = NULL;
    size_t expanded_chars = 0;
    int alias = expand_alias(combined, combined_chars, &expanded,
                             &expanded_chars);
    if (alias < 0) {
        free(combined);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    const uint16_t* source = alias ? expanded : combined;
    size_t source_chars = alias ? expanded_chars : combined_chars;

    NTSTATUS status = normalize_absolute(source, source_chars, out);
    free(expanded);
    free(combined);
    return status;
}

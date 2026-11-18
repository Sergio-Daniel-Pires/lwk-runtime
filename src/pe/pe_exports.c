#include "pe/pe_loader.h"
#include "pe/pe_format.h"

#include <string.h>

static int image_rva_ok(const PE_IMAGE* image, uint32_t rva, size_t size) {
    return image && image->base_address &&
           (uint64_t)rva + size <= image->image_size;
}

static int export_directory_range(const PE_IMAGE* image,
                                  const LWK_IMAGE_EXPORT_DIRECTORY** out,
                                  uint32_t* directory_rva,
                                  uint32_t* directory_size) {
    DOS_HEADER* dos;
    NT_HEADERS64* nt;
    IMAGE_DATA_DIRECTORY dir;

    if (!image || !image->base_address || image->image_size < sizeof(DOS_HEADER))
        return -1;
    dos = (DOS_HEADER*)image->base_address;
    if (!image_rva_ok(image, (uint32_t)dos->e_lfanew, sizeof(NT_HEADERS64)))
        return -1;
    nt = (NT_HEADERS64*)((uint8_t*)image->base_address + dos->e_lfanew);
    dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dir.VirtualAddress || dir.Size < sizeof(LWK_IMAGE_EXPORT_DIRECTORY) ||
        !image_rva_ok(image, dir.VirtualAddress, dir.Size))
        return -1;
    if (out)
        *out = (const LWK_IMAGE_EXPORT_DIRECTORY*)
            ((const uint8_t*)image->base_address + dir.VirtualAddress);
    if (directory_rva) *directory_rva = dir.VirtualAddress;
    if (directory_size) *directory_size = dir.Size;
    return 0;
}

const char* pe_export_status_name(PE_EXPORT_STATUS status) {
    switch (status) {
        case PE_EXPORT_FOUND: return "FOUND";
        case PE_EXPORT_NOT_FOUND: return "NOT_FOUND";
        case PE_EXPORT_IS_FORWARDER: return "FORWARDER";
        case PE_EXPORT_INVALID_IMAGE: return "INVALID_IMAGE";
        default: return "UNKNOWN";
    }
}

/* Copy a bounded, NUL-terminated string out of the image.  Returns 0 when the
 * string does not terminate inside the image: a truncated export name or
 * forwarder is a malformed image, not a match. */
static int read_image_string(const PE_IMAGE* image, uint32_t rva,
                             char* out, size_t capacity) {
    if (!out || capacity == 0 || !image_rva_ok(image, rva, 1)) return -1;
    const char* start = (const char*)image->base_address + rva;
    size_t available = image->image_size - rva;
    for (size_t i = 0; i < available && i + 1 < capacity; ++i) {
        out[i] = start[i];
        if (start[i] == 0) return 0;
    }
    out[0] = 0;
    return -1;
}

/* Resolve one AddressOfFunctions slot.  RVA 0 is a free slot, not an export.
 * An RVA inside the export directory is a forwarder string, not code. */
static int resolve_function_rva(const PE_IMAGE* image, uint32_t function_rva,
                                PE_EXPORT_KIND kind, PE_EXPORT_RESULT* out) {
    uint32_t directory_rva = 0;
    uint32_t directory_size = 0;
    if (export_directory_range(image, NULL, &directory_rva, &directory_size) != 0)
        return PE_EXPORT_INVALID_IMAGE;

    out->kind = kind;
    out->guest_va = 0;
    out->forwarder[0] = 0;
    if (function_rva == 0) return PE_EXPORT_NOT_FOUND;   /* free ordinal slot */

    if (function_rva >= directory_rva &&
        function_rva < directory_rva + directory_size) {
        out->kind = PE_EXPORT_FORWARDER;
        if (read_image_string(image, function_rva, out->forwarder,
                              sizeof(out->forwarder)) != 0)
            return PE_EXPORT_INVALID_IMAGE;
        return PE_EXPORT_IS_FORWARDER;
    }

    if (!image_rva_ok(image, function_rva, 1)) return PE_EXPORT_NOT_FOUND;
    out->guest_va = image->guest_base + function_rva;
    return PE_EXPORT_FOUND;
}

int pe_lookup_export(const PE_IMAGE* image, const char* name,
                     uint16_t ordinal, int by_ordinal,
                     PE_EXPORT_RESULT* out) {
    const LWK_IMAGE_EXPORT_DIRECTORY* d;
    if (!out) return -1;
    memset(out, 0, sizeof(*out));

    if (export_directory_range(image, &d, NULL, NULL) != 0) {
        out->status = PE_EXPORT_INVALID_IMAGE;
        return -1;
    }

    if (by_ordinal) {
        if (ordinal < d->Base) {
            out->status = PE_EXPORT_NOT_FOUND;
            return 0;
        }
        uint32_t index = (uint32_t)ordinal - d->Base;
        if (index >= d->NumberOfFunctions ||
            !image_rva_ok(image, d->AddressOfFunctions,
                          (size_t)d->NumberOfFunctions * sizeof(uint32_t))) {
            out->status = PE_EXPORT_NOT_FOUND;
            return 0;
        }
        const uint32_t* functions =
            (const uint32_t*)((const uint8_t*)image->base_address +
                              d->AddressOfFunctions);
        out->status = (PE_EXPORT_STATUS)resolve_function_rva(
            image, functions[index], PE_EXPORT_ORDINAL, out);
        return 0;
    }

    if (!name) {
        out->status = PE_EXPORT_NOT_FOUND;
        return 0;
    }
    if (d->NumberOfNames == 0) {
        out->status = PE_EXPORT_NOT_FOUND;
        return 0;
    }
    if (!image_rva_ok(image, d->AddressOfNames,
                      (size_t)d->NumberOfNames * sizeof(uint32_t)) ||
        !image_rva_ok(image, d->AddressOfNameOrdinals,
                      (size_t)d->NumberOfNames * sizeof(uint16_t))) {
        out->status = PE_EXPORT_INVALID_IMAGE;
        return 0;
    }
    const uint32_t* names =
        (const uint32_t*)((const uint8_t*)image->base_address +
                          d->AddressOfNames);
    const uint16_t* name_ordinals =
        (const uint16_t*)((const uint8_t*)image->base_address +
                          d->AddressOfNameOrdinals);

    for (uint32_t i = 0; i < d->NumberOfNames; ++i) {
        char candidate[PE_FORWARDER_MAX];
        if (read_image_string(image, names[i], candidate,
                              sizeof(candidate)) != 0)
            continue;   /* truncated name: cannot match, keep scanning */
        if (strcmp(candidate, name) != 0) continue;
        uint16_t index = name_ordinals[i];
        if (index >= d->NumberOfFunctions) {
            out->status = PE_EXPORT_NOT_FOUND;
            return 0;
        }
        const uint32_t* functions =
            (const uint32_t*)((const uint8_t*)image->base_address +
                              d->AddressOfFunctions);
        out->status = (PE_EXPORT_STATUS)resolve_function_rva(
            image, functions[index], PE_EXPORT_NAMED, out);
        return 0;
    }

    out->status = PE_EXPORT_NOT_FOUND;
    return 0;
}

int pe_find_export_ordinal(const PE_IMAGE* image, uint16_t ordinal,
                           uint64_t* guest_va, PE_EXPORT_KIND* kind) {
    PE_EXPORT_RESULT result;
    if (pe_lookup_export(image, NULL, ordinal, 1, &result) != 0)
        return -1;
    if (result.status == PE_EXPORT_NOT_FOUND ||
        result.status == PE_EXPORT_INVALID_IMAGE)
        return -1;
    if (guest_va) *guest_va = result.guest_va;
    if (kind) *kind = result.kind;
    return 0;
}

int pe_find_export(const PE_IMAGE* image, const char* name,
                   uint64_t* guest_va, PE_EXPORT_KIND* kind) {
    PE_EXPORT_RESULT result;
    if (pe_lookup_export(image, name, 0, 0, &result) != 0)
        return -1;
    if (result.status == PE_EXPORT_NOT_FOUND ||
        result.status == PE_EXPORT_INVALID_IMAGE)
        return -1;
    if (guest_va) *guest_va = result.guest_va;
    if (kind) *kind = result.kind;
    return 0;
}

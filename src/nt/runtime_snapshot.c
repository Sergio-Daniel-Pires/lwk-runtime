#define _GNU_SOURCE
#include "nt/runtime_snapshot.h"
#include "runtime/address_space.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define LWK_SNAPSHOT_MAX_INLINE_CONTENT (1024u * 1024u)

static const char* region_class_name(LwkRegionClass value) {
    switch (value) {
        case LWK_REGION_IMAGE_CODE: return "IMAGE_CODE";
        case LWK_REGION_IMAGE_DATA: return "IMAGE_DATA";
        case LWK_REGION_KERNEL_EXPORT: return "KERNEL_EXPORT";
        case LWK_REGION_KUSER: return "KUSER";
        case LWK_REGION_POOL: return "POOL";
        case LWK_REGION_OBJECT: return "OBJECT";
        case LWK_REGION_STACK: return "STACK";
        case LWK_REGION_BUFFER: return "BUFFER";
        case LWK_REGION_RETURN_GATE: return "RETURN_GATE";
        default: return "UNKNOWN";
    }
}

static void write_json_string(FILE* out, const char* text) {
    fputc('"', out);
    if (text) {
        for (const unsigned char* p = (const unsigned char*)text; *p; ++p) {
            if (*p == '"' || *p == '\\') {
                fputc('\\', out);
                fputc(*p, out);
            } else if (*p >= 0x20 && *p < 0x7F) {
                fputc(*p, out);
            } else {
                fprintf(out, "\\u%04x", *p);
            }
        }
    }
    fputc('"', out);
}

static void write_hex(FILE* out, const uint8_t* bytes, size_t size) {
    for (size_t i = 0; i < size; ++i) fprintf(out, "%02x", bytes[i]);
}

static void write_permissions(FILE* out, uint32_t permissions) {
    fputc('"', out);
    if (permissions & LWK_REGION_PERM_READ) fputc('r', out);
    if (permissions & LWK_REGION_PERM_WRITE) fputc('w', out);
    if (permissions & LWK_REGION_PERM_EXEC) fputc('x', out);
    fputc('"', out);
}

int lwk_snapshot_capture(const lwk_snapshot_context_t* context,
                         const uint64_t* region_ids,
                         size_t region_count,
                         const char* output_path) {
    if (!context || !output_path || !*output_path) return -1;

    bool complete = context->capture_complete;
    bool* found = NULL;
    if (region_ids && region_count) {
        found = (bool*)calloc(region_count, sizeof(bool));
        if (!found) return -1;
    }

    char* body = NULL;
    size_t body_size = 0;
    FILE* out = open_memstream(&body, &body_size);
    if (!out) {
        free(found);
        return -1;
    }

    fprintf(out, "\"regions\":[\n");
    bool first = true;
    for (size_t i = 0; i < lwk_address_space_region_count(); ++i) {
        const LwkGuestRegion* region = lwk_address_space_region_at(i);
        if (!region) continue;
        if (region_ids && region_count) {
            size_t match = region_count;
            for (size_t k = 0; k < region_count; ++k) {
                if (region_ids[k] == region->generation) {
                    match = k;
                    break;
                }
            }
            if (match == region_count) continue;
            found[match] = true;
        }

        uint64_t generation_before = region->generation;
        size_t size = region->size;
        uint8_t* content = NULL;
        bool consistent = true;
        bool omitted = false;
        if (size && size <= LWK_SNAPSHOT_MAX_INLINE_CONTENT &&
            region->host_base) {
            content = (uint8_t*)malloc(size);
            if (!content) {
                complete = false;
                consistent = false;
            } else {
                memcpy(content, region->host_base, size);
                if (region->generation != generation_before) {
                    consistent = false;
                    complete = false;
                }
                const LwkGuestRegion* again =
                    lwk_address_space_lookup_guest(region->guest_base);
                if (again != region && again != NULL) {
                    consistent = false;
                    complete = false;
                }
            }
        } else if (size) {
            omitted = true;
            complete = false;
        }

        fprintf(out, "%s{\"id\":\"%" PRIu64 "\",\"generation\":%" PRIu64
                     ",\"guest_base\":\"0x%016" PRIX64 "\","
                     "\"host_base\":\"0x%016" PRIXPTR "\","
                     "\"size\":%zu,\"permissions\":",
                first ? "" : ",\n", generation_before, generation_before,
                region->guest_base, (uintptr_t)region->host_base, size);
        write_permissions(out, region->permissions);
        fprintf(out, ",\"region_class\":\"%s\",\"consistent\":%s",
                region_class_name(region->region_class),
                consistent ? "true" : "false");
        if (omitted) {
            fprintf(out, ",\"content_omitted\":true");
        } else if (content) {
            fprintf(out, ",\"content\":\"");
            write_hex(out, content, size);
            fprintf(out, "\"");
        } else {
            fprintf(out, ",\"content\":null");
        }
        fprintf(out, "}");
        free(content);
        first = false;
    }

    fprintf(out, "\n],\n\"objects\":[],\n\"unknown\":[");
    bool first_unknown = true;
    if (found) {
        for (size_t k = 0; k < region_count; ++k) {
            if (found[k]) continue;
            fprintf(out, "%s{\"id\":\"%" PRIu64
                         "\",\"reason\":\"region_not_registered\"}",
                    first_unknown ? "" : ",", region_ids[k]);
            first_unknown = false;
            complete = false;
        }
    }
    fprintf(out, "]\n");
    free(found);
    if (fclose(out) != 0) {
        free(body);
        return -1;
    }

    char temporary[1024];
    int written = snprintf(temporary, sizeof(temporary), "%s.tmp.%ld",
                           output_path, (long)getpid());
    if (written <= 0 || (size_t)written >= sizeof(temporary)) {
        free(body);
        return -1;
    }
    FILE* file = fopen(temporary, "w");
    if (!file) {
        free(body);
        return -1;
    }
    fprintf(file, "{\n\"schema_version\":1,\n\"run_id\":");
    write_json_string(file, context->run_id ? context->run_id : "unknown");
    fprintf(file, ",\n\"phase\":");
    write_json_string(file, context->phase ? context->phase : "unknown");
    fprintf(file, ",\n\"sequence\":%" PRIu64 ",\n", context->sequence);
    fprintf(file, "\"capture\":{\"complete\":%s,"
                  "\"memory_observation\":\"registered_regions_only\"},\n",
            complete ? "true" : "false");
    fwrite(body, 1, body_size, file);
    free(body);
    if (fflush(file) != 0 || fsync(fileno(file)) != 0) complete = false;
    if (fclose(file) != 0) complete = false;
    if (rename(temporary, output_path) != 0) {
        remove(temporary);
        return -1;
    }
    return 0;
}

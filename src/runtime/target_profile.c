#include "runtime/target_profile.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

uint64_t g_image_preferred_base = 0;

LWK_TARGET_PROFILE g_target_profile = {
    .trace_start_rva = UINT64_C(0x02E7D29D),
    .candidate_read_rva = UINT64_C(0x02E7E50A),
    .cmov_gate_rva = UINT64_C(0x02E7D64D),
    .route_r15_bt_rva = UINT64_C(0x02E7D5F9),
    .selector_store_rva = UINT64_C(0x02E7D651),
    .dispatcher_rva = UINT64_C(0x02E81693),
    .continuation_context_rva = UINT64_C(0x02C29000),
    .continuation_base_rva = UINT64_C(0x02C29010),
    .continuation_read_rva = UINT64_C(0x02CBE173),
    .continuation_writer_rva = UINT64_C(0x02CCC351),
    .pool_decode_rva = UINT64_C(0x02D229AC),
    .state_selector_offset = UINT64_C(0x140),
    .state_base_offset = UINT64_C(0x688),
    .gap_count = 11,
    .gaps = {
        {UINT64_C(0x031E3384), UINT64_C(0x18), UINT64_C(0x246), UINT64_MAX},
        {UINT64_C(0x031A1740), UINT64_C(0x142C8A000), UINT64_C(0x246), UINT64_MAX},
        {UINT64_C(0x030A8F56), UINT64_C(0x873FFE0F70), UINT64_C(0x206), UINT64_MAX},
        {UINT64_C(0x02FB1F3F), UINT64_C(0x142CBE0C0), UINT64_C(0x246), UINT64_MAX},
        {UINT64_C(0x031E85E4), UINT64_C(0), UINT64_C(0x202), UINT64_MAX},
        {UINT64_C(0x02D4D2B2), UINT64_C(0), UINT64_C(0x246), UINT64_MAX},
        {UINT64_C(0x03227D7A), UINT64_C(0x873FFE0F70), UINT64_C(0x246), UINT64_MAX},
        {UINT64_C(0x02CCED1A), UINT64_C(0xFFFFFFFFFFFFFFE7), UINT64_C(0x246), UINT64_MAX},
        {UINT64_C(0x02FDE4CA), UINT64_C(1), UINT64_C(0x246), UINT64_MAX},
        {UINT64_C(0x02CF3749), UINT64_C(0), UINT64_C(0x246), UINT64_MAX},
        {UINT64_C(0x0319B244), UINT64_C(0x199530349B0), UINT64_C(0x246), UINT64_MAX},
    }
};

static int set_target_profile_value(const char* key, uint64_t value) {
#define PROFILE_FIELD(name) if (strcmp(key, #name) == 0) { g_target_profile.name = value; return 1; }
    PROFILE_FIELD(trace_start_rva)
    PROFILE_FIELD(candidate_read_rva)
    PROFILE_FIELD(cmov_gate_rva)
    PROFILE_FIELD(route_r15_bt_rva)
    PROFILE_FIELD(selector_store_rva)
    PROFILE_FIELD(dispatcher_rva)
    PROFILE_FIELD(continuation_context_rva)
    PROFILE_FIELD(continuation_base_rva)
    PROFILE_FIELD(continuation_read_rva)
    PROFILE_FIELD(continuation_writer_rva)
    PROFILE_FIELD(pool_decode_rva)
    PROFILE_FIELD(state_selector_offset)
    PROFILE_FIELD(state_base_offset)
#undef PROFILE_FIELD
    if (strcmp(key, "gap_count") == 0) {
        if (value > LWK_TARGET_PROFILE_MAX_GAPS) return -1;
        g_target_profile.gap_count = (size_t)value;
        return 1;
    }
    unsigned index = 0;
    char field[32] = {0};
    if (sscanf(key, "gap.%u.%31s", &index, field) == 2) {
        if (index >= LWK_TARGET_PROFILE_MAX_GAPS) return -1;
        LWK_TARGET_GAP_PROFILE* gap = &g_target_profile.gaps[index];
        if (strcmp(field, "rip_rva") == 0) gap->rip_rva = value;
        else if (strcmp(field, "writer_value") == 0) gap->writer_value = value;
        else if (strcmp(field, "observed_value") == 0) gap->observed_value = value;
        else if (strcmp(field, "required_mask") == 0) gap->required_mask = value;
        else return -1;
        if (g_target_profile.gap_count <= index)
            g_target_profile.gap_count = (size_t)index + 1;
        return 1;
    }
    return -1;
}

static char* trim_profile_text(char* text) {
    while (*text == ' ' || *text == '\t' || *text == '\r' || *text == '\n') ++text;
    size_t length = strlen(text);
    while (length && (text[length - 1] == ' ' || text[length - 1] == '\t' ||
                      text[length - 1] == '\r' || text[length - 1] == '\n'))
        text[--length] = 0;
    return text;
}

int load_target_profile(const PE_IMAGE* image) {
    const char* path = getenv("LWK_TARGET_PROFILE_PATH");
    if (!image || !image->image_size) return -1;
    g_image_preferred_base = image->preferred_base;
    if (!path || !*path) {
        fprintf(stderr, "[TARGET_PROFILE] source=embedded-reference"
                        " preferred_base=0x%016" PRIX64 " gaps=%zu\n",
                g_image_preferred_base, g_target_profile.gap_count);
    } else {
        FILE* file = fopen(path, "r");
        if (!file) {
            fprintf(stderr, "[TARGET_PROFILE] open failed path=%s error=%s\n",
                    path, strerror(errno));
            return -1;
        }
        char line[256];
        unsigned line_number = 0;
        int failed = 0;
        while (fgets(line, sizeof(line), file)) {
            ++line_number;
            char* item = trim_profile_text(line);
            if (!*item || *item == '#') continue;
            char* equals = strchr(item, '=');
            if (!equals) { failed = 1; break; }
            *equals++ = 0;
            char* key = trim_profile_text(item);
            char* value_text = trim_profile_text(equals);
            char* end = NULL;
            errno = 0;
            uint64_t value = strtoull(value_text, &end, 0);
            if (errno || end == value_text || *trim_profile_text(end) ||
                set_target_profile_value(key, value) < 0) {
                fprintf(stderr, "[TARGET_PROFILE] invalid line=%u key=%s\n",
                        line_number, key);
                failed = 1;
                break;
            }
        }
        fclose(file);
        if (failed) return -1;
        fprintf(stderr, "[TARGET_PROFILE] source=%s preferred_base=0x%016" PRIX64
                        " gaps=%zu\n", path, g_image_preferred_base,
                g_target_profile.gap_count);
    }

    const uint64_t required[] = {
        g_target_profile.trace_start_rva,
        g_target_profile.candidate_read_rva,
        g_target_profile.cmov_gate_rva,
        g_target_profile.route_r15_bt_rva,
        g_target_profile.selector_store_rva,
        g_target_profile.dispatcher_rva,
        g_target_profile.continuation_context_rva,
        g_target_profile.continuation_base_rva,
        g_target_profile.continuation_read_rva,
        g_target_profile.continuation_writer_rva,
    };
    for (size_t i = 0; i < sizeof(required) / sizeof(required[0]); ++i)
        if (required[i] >= image->image_size) {
            fprintf(stderr, "[TARGET_PROFILE] RVA outside target image rva=0x%" PRIX64
                            " image_size=0x%zX\n", required[i], image->image_size);
            return -1;
        }
    for (size_t i = 0; i < g_target_profile.gap_count; ++i)
        if (g_target_profile.gaps[i].rip_rva >= image->image_size) {
            fprintf(stderr, "[TARGET_PROFILE] gap RVA outside image index=%zu\n", i);
            return -1;
        }
    return 0;
}

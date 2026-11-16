#include "nt/stub_override.h"

#include "driver/log.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    char name[LWK_STUB_OVERRIDE_NAME_MAX];
    uint64_t value;
} LWK_STUB_OVERRIDE_ENTRY;

static LWK_STUB_OVERRIDE_ENTRY g_overrides[LWK_STUB_OVERRIDE_MAX];
static size_t g_override_count;
static int g_configured;

static char* trim(char* text) {
    while (*text == ' ' || *text == '\t') ++text;
    char* end = text + strlen(text);
    while (end > text && (end[-1] == ' ' || end[-1] == '\t'))
        *--end = '\0';
    return text;
}

static void add_entry(const char* name, uint64_t value) {
    for (size_t i = 0; i < g_override_count; ++i) {
        if (strcmp(g_overrides[i].name, name) == 0) {
            g_overrides[i].value = value;
            LOG_INFO("[STUB_OVERRIDE] %s = 0x%llX (replaced)", name,
                     (unsigned long long)value);
            return;
        }
    }
    if (g_override_count >= LWK_STUB_OVERRIDE_MAX) {
        LOG_WARN("[STUB_OVERRIDE] table full (%d), ignoring %s",
                 LWK_STUB_OVERRIDE_MAX, name);
        return;
    }
    LWK_STUB_OVERRIDE_ENTRY* entry = &g_overrides[g_override_count++];
    snprintf(entry->name, sizeof(entry->name), "%s", name);
    entry->value = value;
    LOG_INFO("[STUB_OVERRIDE] %s = 0x%llX", entry->name,
             (unsigned long long)value);
}

void lwk_stub_override_reset(void) {
    memset(g_overrides, 0, sizeof(g_overrides));
    g_override_count = 0;
    g_configured = 1;
}

void lwk_stub_override_configure(const char* spec) {
    if (!spec)
        spec = getenv("LWK_STUB_OVERRIDE");
    lwk_stub_override_reset();
    if (!spec || !*spec)
        return;

    /* `name:value;name:value`; the whole spec is copied so the parser can
     * split it in place (the environment string stays untouched). */
    /* strdup is POSIX; allocate explicitly so the Windows (mingw) build and
     * the MSVC _strdup spelling never matter here. */
    size_t spec_len = strlen(spec);
    char* copy = (char*)malloc(spec_len + 1);
    if (!copy)
        return;
    memcpy(copy, spec, spec_len + 1);
    char* cursor = copy;
    while (cursor && *cursor) {
        char* segment = cursor;
        char* separator = strchr(segment, ';');
        if (separator)
            *separator = '\0';
        cursor = separator ? separator + 1 : NULL;

        char* colon = strchr(segment, ':');
        if (!colon) {
            LOG_WARN("[STUB_OVERRIDE] entry without ':' ignored: %s", segment);
            continue;
        }
        *colon = '\0';
        char* name = trim(segment);
        char* text = trim(colon + 1);
        if (!*name || !*text) {
            LOG_WARN("[STUB_OVERRIDE] empty name/value ignored: name='%s' value='%s'",
                     name, text);
            continue;
        }
        if (strlen(name) >= LWK_STUB_OVERRIDE_NAME_MAX) {
            LOG_WARN("[STUB_OVERRIDE] name too long ignored: %s", name);
            continue;
        }
        char* end = NULL;
        unsigned long long value = strtoull(text, &end, 0);
        if (end == text || (end && *trim(end))) {
            LOG_WARN("[STUB_OVERRIDE] bad value ignored: %s=%s", name, text);
            continue;
        }
        add_entry(name, (uint64_t)value);
    }
    free(copy);
}

static void ensure_configured(void) {
    if (!g_configured)
        lwk_stub_override_configure(NULL);
}

int lwk_stub_override_u64(const char* name, uint64_t* value) {
    if (!name)
        return 0;
    ensure_configured();
    for (size_t i = 0; i < g_override_count; ++i) {
        if (strcmp(g_overrides[i].name, name) == 0) {
            if (value)
                *value = g_overrides[i].value;
            return 1;
        }
    }
    return 0;
}

NTSTATUS lwk_stub_override_status(const char* name, NTSTATUS fallback) {
    uint64_t value;
    if (lwk_stub_override_u64(name, &value))
        return (NTSTATUS)(uint32_t)value;
    return fallback;
}

size_t lwk_stub_override_count(void) {
    ensure_configured();
    return g_override_count;
}

const char* lwk_stub_override_name_at(size_t index) {
    ensure_configured();
    return index < g_override_count ? g_overrides[index].name : NULL;
}

uint64_t lwk_stub_override_value_at(size_t index) {
    ensure_configured();
    return index < g_override_count ? g_overrides[index].value : 0;
}

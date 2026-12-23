#include "runtime/engine_files.h"

#include "nt/file_stubs.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef _WIN32
#include <unistd.h>
#else
#include <io.h>
#endif

#ifndef TARGET_DRIVER_PATH
#define TARGET_DRIVER_PATH "data/drivers/target_driver_newest.sys"
#endif

/* diagnostic_trace_enabled keeps its historical name; other runtime modules
 * only need the boolean contract. */
int lwk_diagnostic_trace_enabled(void) {
    static int enabled = -1;
    if (enabled < 0) enabled = getenv("LWK_VERBOSE_DIAGNOSTICS") != NULL;
    return enabled;
}

#define diagnostic_trace_enabled lwk_diagnostic_trace_enabled

int lwk_fault_entry_log_enabled(void) {
    static int enabled = -1;
    if (enabled < 0) {
        const char* verbose = getenv("LWK_VERBOSE_DIAGNOSTICS");
        const char* explicit_log = getenv("LWK_FAULT_ENTRY_LOG");
        enabled = (verbose && *verbose && strcmp(verbose, "0") != 0) ||
                  (explicit_log && *explicit_log &&
                   strcmp(explicit_log, "0") != 0);
    }
    return enabled;
}

#define fault_entry_log_enabled lwk_fault_entry_log_enabled

/* Serve real Windows system files from the reference host fs_x86_64 tree.
 * The driver opens these paths during its module-integrity scan; on Windows
 * they always exist, so the guest FS must not report NOT_FOUND for them.
 * The image backend does not own its backing bytes; the allocation lives for
 * the rest of the harness process. */
uint8_t* lwk_read_host_file_bytes(const char* path, size_t* size_out) {
    if (!path || !*path || !size_out) return NULL;
    FILE* file = fopen(path, "rb");
    if (!file) return NULL;
    if (fseek(file, 0, SEEK_END) != 0) { fclose(file); return NULL; }
    long length = ftell(file);
    if (length <= 0) { fclose(file); return NULL; }
    if (fseek(file, 0, SEEK_SET) != 0) { fclose(file); return NULL; }
    uint8_t* data = (uint8_t*)malloc((size_t)length);
    if (!data) { fclose(file); return NULL; }
    if (fread(data, 1, (size_t)length, file) != (size_t)length) {
        free(data);
        fclose(file);
        return NULL;
    }
    fclose(file);
    *size_out = (size_t)length;
    return data;
}

void lwk_register_host_system_image(const char* guest_path,
                                    const char* const* candidates,
                                    size_t candidate_count) {
    if (!guest_path || !candidates) return;
    const char* chosen = NULL;
    for (size_t i = 0; i < candidate_count; ++i) {
        const char* path = candidates[i];
        if (path && *path && access(path, R_OK) == 0) {
            chosen = path;
            break;
        }
    }
    if (!chosen) {
        fprintf(stderr, "[SYSTEM_FILE_IMAGE] path=%s source=missing\n",
                guest_path);
        return;
    }
    size_t size = 0;
    uint8_t* data = lwk_read_host_file_bytes(chosen, &size);
    if (!data) {
        fprintf(stderr, "[SYSTEM_FILE_IMAGE] path=%s source=%s read=failed\n",
                guest_path, chosen);
        return;
    }
    int status = lwk_file_stub_register_image(guest_path, data, size);
    fprintf(stderr, "[SYSTEM_FILE_IMAGE] path=%s source=%s size=0x%zX status=%d\n",
            guest_path, chosen, size, status);
    if (status != 0) free(data);
}

const char* lwk_engine_root_dir(void) {
    static char root[PATH_MAX];
    static int initialized;
    if (!initialized) {
        initialized = 1;
#ifndef _WIN32
        char exe[PATH_MAX];
        ssize_t n = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
        if (n > 0) {
            exe[n] = 0;
            char* slash = strrchr(exe, '/');
            if (slash) {
                *slash = 0; /* .../libexec */
                slash = strrchr(exe, '/');
                if (slash) *slash = 0; /* engine root */
                snprintf(root, sizeof(root), "%s", exe);
            }
        }
#endif
    }
    return root[0] ? root : NULL;
}

#define LWK_SUPPORT_NAME_VARIANTS 8
static int lwk_support_name_variants(const char* rel,
                                     char names[LWK_SUPPORT_NAME_VARIANTS][PATH_MAX]) {
    if (!rel || !*rel) return 0;
    int count = 0;
    const char* base = strrchr(rel, '/');
    base = base ? base + 1 : rel;
    const char* seeds[2] = { base, rel };
    for (size_t s = 0; s < 2; ++s) {
        const char* seed = seeds[s];
        if (!seed || !*seed) continue;
        char forms[2][PATH_MAX];
        snprintf(forms[0], sizeof(forms[0]), "%s", seed);
        snprintf(forms[1], sizeof(forms[1]), "%s", seed);
        for (char* p = forms[1]; *p; ++p)
            if (*p >= 'A' && *p <= 'Z') *p = (char)(*p - 'A' + 'a');
        for (size_t f = 0; f < 2; ++f) {
            const char* form = forms[f];
            int duplicate = 0;
            for (int old = 0; old < count; ++old)
                if (strcmp(names[old], form) == 0) duplicate = 1;
            if (!duplicate && count < LWK_SUPPORT_NAME_VARIANTS)
                snprintf(names[count++], PATH_MAX, "%s", form);
            size_t len = strlen(form);
            if (len > 4 && (strcmp(form + len - 4, ".sys") == 0)) {
                char alias[PATH_MAX];
                snprintf(alias, sizeof(alias), "%.*s.dll", (int)(len - 4), form);
                duplicate = 0;
                for (int old = 0; old < count; ++old)
                    if (strcmp(names[old], alias) == 0) duplicate = 1;
                if (!duplicate && count < LWK_SUPPORT_NAME_VARIANTS)
                    snprintf(names[count++], PATH_MAX, "%s", alias);
            }
        }
    }
    return count;
}

/* Resolve a support image from an engine-local location (Wine's open-source
 * builtin PE files and/or a user-supplied system32 directory), without
 * requiring the build-host kernemul tree.  rel may contain a subdirectory
 * (e.g. drivers/cng.sys); Wine builtins are flat under
 * lib/wine/x86_64-windows so basename is tried there too. */
int lwk_engine_support_path(const char* rel, char* out, size_t out_size) {
    if (!rel || !*rel || !out || out_size < 2) return 0;
    out[0] = 0;
    char names[LWK_SUPPORT_NAME_VARIANTS][PATH_MAX];
    int name_count = lwk_support_name_variants(rel, names);
    if (name_count <= 0) return 0;
    char candidate[PATH_MAX];
    const char* env_dirs[2] = { getenv("LWK_SYSTEM32_DIR"),
                                getenv("LWK_FS_SYSTEM32_DIR") };
    for (size_t i = 0; i < 2; ++i) {
        if (!env_dirs[i] || !*env_dirs[i]) continue;
        for (int k = 0; k < name_count; ++k) {
            int n = snprintf(candidate, sizeof(candidate), "%s/%s",
                             env_dirs[i], names[k]);
            if (n > 0 && (size_t)n < sizeof(candidate) &&
                access(candidate, R_OK) == 0) {
                snprintf(out, out_size, "%s", candidate);
                return 1;
            }
        }
    }
    const char* root = lwk_engine_root_dir();
    if (!root) return 0;
    const char* engine_dirs[3] = { "share/lwk/system32",
                                   "lib/wine/x86_64-windows",
                                   "lib/lwk/wine/x86_64-windows" };
    for (size_t d = 0; d < 3; ++d) {
        for (int k = 0; k < name_count; ++k) {
            int n = snprintf(candidate, sizeof(candidate), "%s/%s/%s",
                             root, engine_dirs[d], names[k]);
            if (n > 0 && (size_t)n < sizeof(candidate) &&
                access(candidate, R_OK) == 0) {
                snprintf(out, out_size, "%s", candidate);
                return 1;
            }
        }
    }
    return 0;
}

const char* harness_target_driver_path(void) {
    static const char* cached = NULL;
    if (!cached) {
        const char* env = getenv("LWK_TARGET_DRIVER_PATH");
        cached = (env && *env) ? env : TARGET_DRIVER_PATH;
    }
    return cached;
}

#include "runtime/support_modules.h"

#include "runtime/engine_files.h"
#include "nt/file_stubs.h"
#include "nt/guest_module_registry.h"
#include "nt/nt_image_fetch.h"
#include "pe/import_registry.h"
#include "pe/pe_loader.h"

#include <inttypes.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef _WIN32
#include <unistd.h>
#else
#include <io.h>
#endif

typedef struct _LWK_SUPPORT_MODULE {
    const char* name;          /* guest module / basename */
    const char* guest_path;    /* canonical \SystemRoot\... path */
    const char* resolver_rel;  /* relative name for support dir lookup */
    const char* env_override;
    uint64_t guest_base;       /* nonzero for fixed-base PE module */
    int load_pe_module;
    int kernel_image;
    int file_registered;
    int resolve_attempted;
    char resolved_path[PATH_MAX];
    PE_IMAGE image;
    int image_loaded;
    const uint8_t* owned_file;
} LWK_SUPPORT_MODULE;

static LWK_SUPPORT_MODULE g_modules[] = {
    {
        .name = "ci.dll",
        .guest_path = "\\SystemRoot\\System32\\ci.dll",
        .resolver_rel = "ci.dll",
        .env_override = "LWK_CI_DLL_PATH",
        .guest_base = UINT64_C(0xFFFFF80020000000),
        .load_pe_module = 1,
    },
    {
        .name = "cng.sys",
        .guest_path = "\\SystemRoot\\System32\\drivers\\cng.sys",
        .resolver_rel = "drivers/cng.sys",
        .env_override = "LWK_CNG_SYS_PATH",
        .guest_base = UINT64_C(0xFFFFF80021000000),
        .load_pe_module = 1,
    },
    {
        .name = "ntdll.dll",
        .guest_path = "\\SystemRoot\\System32\\ntdll.dll",
        .resolver_rel = "ntdll.dll",
        .env_override = "LWK_NTDLL_PATH",
    },
    {
        .name = "ntoskrnl.exe",
        .guest_path = "\\SystemRoot\\System32\\ntoskrnl.exe",
        .resolver_rel = "ntoskrnl.exe",
        .env_override = "LWK_NTOSKRNL_PATH",
        .kernel_image = 1,
    },
};

static char g_kernel_path[PATH_MAX];

void lwk_support_modules_set_kernel_path(const char* path) {
    if (!path || !*path) {
        g_kernel_path[0] = '\0';
        return;
    }
    snprintf(g_kernel_path, sizeof(g_kernel_path), "%s", path);
}

static int path_readable(const char* path) {
    return path && *path && access(path, R_OK) == 0;
}

static int resolve_module_path(LWK_SUPPORT_MODULE* mod, char* out,
                               size_t out_size) {
    if (!mod || !out || out_size < 2) return 0;
    out[0] = '\0';
    /* 1. Explicit per-module override. */
    const char* explicit_path = getenv(mod->env_override);
    if (path_readable(explicit_path)) {
        snprintf(out, out_size, "%s", explicit_path);
        return 1;
    }
    /* The kernel image selected by the main harness is authoritative. */
    if (mod->kernel_image && path_readable(g_kernel_path)) {
        snprintf(out, out_size, "%s", g_kernel_path);
        return 1;
    }
    /* 2-4. system32 env dirs, engine share/lwk/system32, engine Wine dirs. */
    if (lwk_engine_support_path(mod->resolver_rel, out, out_size) &&
        path_readable(out))
        return 1;
    /* 5. ntoskrnl from cache/image resolver only (never a parallel list). */
    if (mod->kernel_image) {
        char fetched[PATH_MAX];
        if (lwk_nt_image_fetch(fetched, sizeof(fetched)) == 0 &&
            path_readable(fetched)) {
            snprintf(out, out_size, "%s", fetched);
            return 1;
        }
    }
    return 0;
}

static int ensure_resolved(LWK_SUPPORT_MODULE* mod) {
    if (!mod) return 0;
    if (mod->resolved_path[0]) return 1;
    if (mod->resolve_attempted) return 0;
    mod->resolve_attempted = 1;
    return resolve_module_path(mod, mod->resolved_path,
                               sizeof(mod->resolved_path));
}

static int register_file_image(LWK_SUPPORT_MODULE* mod) {
    if (!mod || mod->file_registered) return 1;
    if (!ensure_resolved(mod)) {
        fprintf(stderr, "[SUPPORT_MODULE_MISSING] guest=%s name=%s\n",
                mod->guest_path, mod->name);
        return 0;
    }
    if (mod->load_pe_module) {
        if (!mod->image_loaded) return 0;
        if (lwk_file_stub_register_image(mod->guest_path,
                                         mod->image.host_backing,
                                         mod->image.image_size) != 0)
            return 0;
        mod->file_registered = 1;
        return 1;
    }
    size_t size = 0;
    uint8_t* bytes = lwk_read_host_file_bytes(mod->resolved_path, &size);
    if (!bytes) {
        fprintf(stderr, "[SYSTEM_FILE_IMAGE] path=%s source=%s read=failed\n",
                mod->guest_path, mod->resolved_path);
        return 0;
    }
    int status = lwk_file_stub_register_image(mod->guest_path, bytes, size);
    fprintf(stderr,
            "[SYSTEM_FILE_IMAGE] path=%s source=%s size=0x%zX status=%d\n",
            mod->guest_path, mod->resolved_path, size, status);
    if (status != 0) {
        free(bytes);
        return 0;
    }
    mod->owned_file = bytes;
    mod->file_registered = 1;
    return 1;
}

static int load_pe_module(LWK_SUPPORT_MODULE* mod) {
    if (!mod || !mod->load_pe_module) return 0;
    if (!ensure_resolved(mod)) {
        fprintf(stderr, "[SUPPORT_MODULE_IMAGE] name=%s path=missing\n",
                mod->name);
        return 0;
    }
    if (!mod->image_loaded) {
        mod->image = pe_load_at_guest_base(mod->resolved_path, mod->guest_base);
        if (!mod->image.base_address)
            return 0;
        if (!mod->image.fixed_base && pe_apply_relocations(&mod->image) != 0)
            fprintf(stderr, "[SUPPORT_MODULE_RELOC] name=%s status=failed\n",
                    mod->name);
        mod->image_loaded = 1;
    }
    if (!register_file_image(mod)) return 0;
    fprintf(stderr,
            "[SUPPORT_MODULE_IMAGE] name=%s path=%s guest=0x%016" PRIX64
            " size=0x%zX\n",
            mod->name, mod->resolved_path, mod->image.guest_base,
            mod->image.image_size);
    (void)lwk_guest_module_register_image(mod->name, &mod->image);
    return 1;
}

static int same_name(const char* a, const char* b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        unsigned char ca = (unsigned char)*a++;
        unsigned char cb = (unsigned char)*b++;
        if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb - 'A' + 'a');
        if (ca != cb) return 0;
    }
    return *a == '\0' && *b == '\0';
}

static const char* guest_basename(const char* path) {
    if (!path) return "";
    const char* base = path;
    for (const char* p = path; *p; ++p)
        if (*p == '\\' || *p == '/') base = p + 1;
    return base;
}

static LWK_SUPPORT_MODULE* find_guest_module(const char* guest_path) {
    const char* base = guest_basename(guest_path);
    for (size_t i = 0; i < sizeof(g_modules) / sizeof(g_modules[0]); ++i) {
        if (same_name(base, g_modules[i].name) ||
            same_name(base, guest_basename(g_modules[i].guest_path)))
            return &g_modules[i];
    }
    return NULL;
}

void lwk_support_modules_load_boot_modules(void) {
    for (size_t i = 0; i < sizeof(g_modules) / sizeof(g_modules[0]); ++i) {
        LWK_SUPPORT_MODULE* mod = &g_modules[i];
        if (mod->load_pe_module) (void)load_pe_module(mod);
    }
    import_registry_bind_guest_exports("ntoskrnl.exe");
    import_registry_bind_guest_exports("cng.sys");
    import_registry_bind_guest_exports("ci.dll");
}

int lwk_support_modules_resolve_guest_file(const char* guest_path) {
    if (!guest_path || !*guest_path) return 0;
    LWK_SUPPORT_MODULE* mod = find_guest_module(guest_path);
    if (!mod) return 0;
    if (mod->file_registered) return 1;
    if (mod->load_pe_module && !mod->image_loaded)
        return load_pe_module(mod) ? 1 : 0;
    return register_file_image(mod);
}

#ifndef LWK_RUNTIME_SUPPORT_MODULES_H
#define LWK_RUNTIME_SUPPORT_MODULES_H

/* Declarative Windows boot-support module registry.
 *
 * Path resolution order:
 *   1. module-specific explicit env var;
 *   2. LWK_SYSTEM32_DIR / LWK_FS_SYSTEM32_DIR;
 *   3. engine share/lwk/system32;
 *   4. engine Wine directories;
 *   5. for ntoskrnl only: the cached/acquired kernel image resolver.
 *
 * Guest file opens consult this registry on demand.  A missing module is
 * never fabricated; it is logged and left absent (fail-closed). */

void lwk_support_modules_set_kernel_path(const char* path);
void lwk_support_modules_load_boot_modules(void);
int lwk_support_modules_resolve_guest_file(const char* guest_path);

#endif /* LWK_RUNTIME_SUPPORT_MODULES_H */

#ifndef LWK_RUNTIME_HARNESS_ENVIRONMENT_H
#define LWK_RUNTIME_HARNESS_ENVIRONMENT_H

#include "pe/pe_loader.h"
#include "nt/kernel_runtime.h"
#include "nt/ntdef.h"
#include "driver/driver_entry_env.h"

#include <limits.h>
#include <signal.h>
#include <stdint.h>

/* Kernel selection captured while loading the driver image; the image-mode
 * bootstrap needs the resolved ntoskrnl path after the caller has selected
 * the driver image. */
typedef struct {
    int nt_image_mode;
    char nt_path[PATH_MAX];
} LWK_HARNESS_KERNEL_SELECTION;

/* Environment selections resolved once from the process environment. */
typedef struct {
    int trace_from_entry;
    uint64_t trace_entry_offset;
    int no_single_step;
    int allow_pairs_configured;
    char single_step_after[128];
} LWK_HARNESS_ENVIRONMENT_CONFIG;

/* Runtime-owned orchestration helpers used by src/tools/lwk_runtime.c.  The
 * CLI keeps argument parsing and the top-level phase order; environment,
 * kernel-bootstrap, probe-installation and reporting details live in
 * src/runtime/harness_environment.c. */
void lwk_harness_configure_environment(LWK_HARNESS_ENVIRONMENT_CONFIG* config);
int lwk_harness_load_driver_image(LWK_HARNESS_KERNEL_SELECTION* selection,
                                  PE_IMAGE* image,
                                  int no_single_step,
                                  const char* single_step_after);
int lwk_harness_bootstrap_kernel_environment(
    LWK_HARNESS_KERNEL_SELECTION* selection, PE_IMAGE* driver_image,
    LWK_KERNEL_RUNTIME* kernel_runtime, PE_IMAGE** kernel_image);
int lwk_harness_register_driver_module_and_probe(PE_IMAGE* image,
                                                 PE_IMAGE* kernel_image);
void lwk_harness_install_probes(PE_IMAGE* image, int no_single_step,
                                int trace_from_entry,
                                uint64_t trace_entry_offset,
                                int allow_pairs_configured);
void lwk_harness_setup_kuser(void);
void lwk_harness_setup_gs_kpcr_environment(void);
void lwk_harness_publish_environment_graph(
    PE_IMAGE* image, DRIVER_OBJECT* driver,
    LWK_DRIVER_ENTRY_OBJECTS* loader_objects, int loader_ready);
int lwk_harness_run_fidelity_probes(PE_IMAGE* image);
void lwk_harness_print_reports(NTSTATUS status, int crashed);
void lwk_harness_cleanup_runtime(struct sigaction* old_segv,
                                 struct sigaction* old_trap,
                                 DRIVER_OBJECT* driver);

#endif /* LWK_RUNTIME_HARNESS_ENVIRONMENT_H */

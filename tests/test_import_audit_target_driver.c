#include "pe/pe_loader.h"
#include "pe/import_audit.h"
#include "driver/log.h"
#include <stdio.h>

#ifndef TARGET_DRIVER_PATH
#define TARGET_DRIVER_PATH "data/drivers/target_driver.sys"
#endif

int main(void) {
    log_set_level(LOG_LEVEL_INFO);

    LOG_INFO("=== Import Audit: target_driver.sys ===");

    PE_IMAGE img = pe_load(TARGET_DRIVER_PATH);
    if (!img.base_address) {
        LOG_ERROR("Failed to load PE image");
        return 1;
    }

    if (pe_apply_relocations(&img) != 0) {
        LOG_ERROR("Failed to apply relocations");
        return 1;
    }

    PE_IMPORT_AUDIT_REPORT report;
    if (pe_resolve_imports_ex(&img, &report, 1) == 0) {
        import_audit_print(&report);
        LOG_ERROR("target_driver.sys should fail strict import audit");
        return 1;
    }

    import_audit_print(&report);

    if (report.TotalImports == 0) {
        LOG_ERROR("TotalImports is 0");
        return 1;
    }

    if (!report.SafeToCallDriverEntry) {
        LOG_INFO("PASS: SafeToCallDriverEntry is false for target_driver.sys");
        LOG_INFO("Blockers: %d, Unresolved: %d",
                 report.Blockers, report.Unresolved);
        return 0;
    }

    LOG_ERROR("SafeToCallDriverEntry should be false for target_driver.sys");
    return 1;
}

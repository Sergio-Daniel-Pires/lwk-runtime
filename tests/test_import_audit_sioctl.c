#include "pe/pe_loader.h"
#include "pe/import_audit.h"
#include "driver/log.h"
#include <stdio.h>

#define DRIVER_PATH "data/drivers/sioctl.sys"

int main(void) {
    log_set_level(LOG_LEVEL_INFO);

    LOG_INFO("=== Import Audit: sioctl.sys ===");

    PE_IMAGE img = pe_load(DRIVER_PATH);
    if (!img.base_address) {
        LOG_ERROR("Failed to load PE image");
        return 1;
    }

    if (pe_apply_relocations(&img) != 0) {
        LOG_ERROR("Failed to apply relocations");
        return 1;
    }

    PE_IMPORT_AUDIT_REPORT report;
    if (pe_resolve_imports_ex(&img, &report, 1) != 0) {
        import_audit_print(&report);
        LOG_ERROR("sioctl.sys has unresolved/blocker imports in strict mode");
        return 1;
    }

    import_audit_print(&report);

    if (report.TotalImports == 0) {
        LOG_ERROR("TotalImports is 0");
        return 1;
    }

    if (report.Unresolved != 0) {
        LOG_ERROR("Unresolved != 0 in strict mode");
        return 1;
    }

    if (report.Blockers != 0) {
        LOG_ERROR("Blockers != 0 in strict mode");
        return 1;
    }

    if (!report.SafeToCallDriverEntry) {
        LOG_ERROR("SafeToCallDriverEntry should be true for sioctl.sys");
        return 1;
    }

    LOG_INFO("PASS: sioctl.sys passes strict import audit");
    return 0;
}

#include "pe/pe_loader.h"
#include "pe/import_audit.h"
#include "driver/log.h"

int pe_resolve_imports(PE_IMAGE* image) {
    PE_IMPORT_AUDIT_REPORT report;
    return pe_resolve_imports_ex(image, &report, 0);
}

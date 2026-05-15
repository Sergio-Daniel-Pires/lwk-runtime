#ifndef PE_DELAY_IMPORT_H
#define PE_DELAY_IMPORT_H

#include "pe/pe_loader.h"
#include "pe/import_audit.h"

int pe_resolve_delay_imports(PE_IMAGE* image);
int pe_resolve_delay_imports_ex(PE_IMAGE* image, PE_IMPORT_AUDIT_REPORT* report);

#endif

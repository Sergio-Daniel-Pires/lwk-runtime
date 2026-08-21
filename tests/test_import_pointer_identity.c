#include "pe/pe_loader.h"
#include "pe/import_audit.h"
#include "pe/pe_delay_import.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static void print_identities(const char* phase, const PE_IMPORT_AUDIT_REPORT* report) {
    printf("=== IMPORT POINTER IDENTITY: %s ===\n", phase);
    for (int i = 0; i < report->PointerIdentityCount; i++) {
        const IMPORT_POINTER_IDENTITY* item = &report->PointerIdentities[i];
        printf("%s!%s iat_rva=0x%" PRIxPTR " visible=0x%" PRIxPTR
               " host_target=0x%" PRIxPTR "\n",
               item->DllName, item->SymbolName, item->IatRva,
               item->VisibleValue, item->HostTarget);
    }
    printf("count=%d\n", report->PointerIdentityCount);
}

int main(int argc, char** argv) {
    const char* path = argc > 1 ? argv[1] : "data/drivers/target_driver.sys";
    PE_IMAGE image = pe_load(path);
    if (!image.base_address) {
        fprintf(stderr, "pe_load failed: %s\n", path);
        return 1;
    }
    if (!image.fixed_base && pe_apply_relocations(&image) != 0) {
        fprintf(stderr, "pe_apply_relocations failed\n");
        return 1;
    }

    PE_IMPORT_AUDIT_REPORT normal;
    memset(&normal, 0, sizeof(normal));
    if (pe_resolve_imports_ex(&image, &normal, 0) != 0) {
        fprintf(stderr, "normal import resolution failed\n");
        return 1;
    }
    print_identities("normal", &normal);

    PE_IMPORT_AUDIT_REPORT delay;
    memset(&delay, 0, sizeof(delay));
    if (pe_resolve_delay_imports_ex(&image, &delay) != 0) {
        fprintf(stderr, "delay import resolution failed\n");
        return 1;
    }
    print_identities("delay", &delay);
    return 0;
}

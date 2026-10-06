#include "pe/pe_loader.h"
#include "pe/import_audit.h"
#include "pe/pe_delay_import.h"
#include "pe/import_address_space.h"
#include "runtime/address_space.h"
#include "nt/guest_module_registry.h"
#include "nt/guest_address_profile.h"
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

    unsigned explicit_iat_reads = 0;
    for (int i = 0; i < normal.PointerIdentityCount; i++) {
        const IMPORT_POINTER_IDENTITY* item = &normal.PointerIdentities[i];
        volatile uint64_t* slot =
            (volatile uint64_t*)((uint8_t*)image.base_address + item->IatRva);
        uint64_t observed = *slot;
        if (observed != item->VisibleValue) {
            fprintf(stderr,
                    "IAT read mismatch for %s!%s: got=0x%016" PRIx64
                    " expected=0x%016" PRIxPTR "\n",
                    item->DllName, item->SymbolName, observed,
                    item->VisibleValue);
            return 1;
        }
        explicit_iat_reads++;
    }
    printf("explicit_iat_reads=%u\n", explicit_iat_reads);

    if (lwk_import_guest_lazy_enabled()) {
        uintptr_t guest_target = normal.PointerIdentities[0].VisibleValue;
        LwkAddressSpaceMetrics before;
        LwkAddressSpaceMetrics after;
        lwk_address_space_metrics(&before);
        if (!lwk_import_host_target(guest_target) ||
            lwk_import_host_target((uintptr_t)(
                LWK_DEFAULT_NT_GUEST_BASE + UINT64_C(0x0007FF00))) != NULL) {
            fprintf(stderr, "guest code map lookup failed\n");
            return 1;
        }
        lwk_address_space_metrics(&after);
        if (after.guest_to_host_execs != before.guest_to_host_execs + 1 ||
            after.modeled_code_dispatches != before.modeled_code_dispatches + 1 ||
            after.invalid_guest_execs != before.invalid_guest_execs + 1) {
            fprintf(stderr, "guest code map metrics mismatch\n");
            return 1;
        }
        printf("guest_code_map=ok\n");

        lwk_guest_module_registry_reset();
        if (lwk_guest_module_register("ntoskrnl.exe",
                                      LWK_DEFAULT_NT_GUEST_BASE,
                                      LWK_SYNTHETIC_NT_IMAGE_SIZE) != 0) {
            fprintf(stderr, "guest module registration failed\n");
            return 1;
        }
    }

    PE_IMPORT_AUDIT_REPORT delay;
    memset(&delay, 0, sizeof(delay));
    if (pe_resolve_delay_imports_ex(&image, &delay) != 0) {
        fprintf(stderr, "delay import resolution failed\n");
        return 1;
    }
    print_identities("delay", &delay);
    return 0;
}

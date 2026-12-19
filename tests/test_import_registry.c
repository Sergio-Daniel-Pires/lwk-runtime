#include "pe/import_registry.h"
#include "driver/log.h"
#include <stdio.h>

int main(void) {
    log_set_level(LOG_LEVEL_WARN);

    const IMPORT_REGISTRY_ENTRY* e;

    e = import_registry_lookup("ntoskrnl.exe", "DbgPrint");
    if (!e) { printf("FAIL: DbgPrint not found\n"); return 1; }
    if (!e->Address) { printf("FAIL: DbgPrint has NULL address\n"); return 1; }
    if (e->Kind != IMPORT_STUB_IMPLEMENTED) {
        printf("FAIL: DbgPrint kind not stub_implemented\n"); return 1;
    }

    e = import_registry_lookup("ntoskrnl.exe", "IoCreateDevice");
    if (!e) { printf("FAIL: IoCreateDevice not found\n"); return 1; }
    if (!e->Address) { printf("FAIL: IoCreateDevice has NULL address\n"); return 1; }

    e = import_registry_lookup("ntoskrnl.exe", "MmMapLockedPagesSpecifyCache");
    if (!e) { printf("FAIL: MmMapLockedPagesSpecifyCache not found\n"); return 1; }
    if (!e->Address) {
        printf("FAIL: MmMapLockedPagesSpecifyCache has NULL address\n"); return 1;
    }

    e = import_registry_lookup("ntoskrnl.exe", "strcmp");
    if (!e) { printf("FAIL: strcmp not found\n"); return 1; }
    if (!e->Address) { printf("FAIL: strcmp has NULL address\n"); return 1; }
    if (e->Kind != IMPORT_STUB_IMPLEMENTED) {
        printf("FAIL: strcmp kind not stub_implemented (got %d)\n", e->Kind); return 1;
    }

    e = import_registry_lookup("ntoskrnl.exe", "KeBugCheckEx");
    if (!e) { printf("FAIL: KeBugCheckEx not found\n"); return 1; }
    if (e->Kind != IMPORT_STUB_SAFETY_TRAP) {
        printf("FAIL: KeBugCheckEx kind not safety_trap\n"); return 1;
    }
    if (!e->Address) {
        printf("FAIL: KeBugCheckEx has NULL address\n"); return 1;
    }

    e = import_registry_lookup("ntoskrnl.exe", "ZwTerminateProcess");
    if (!e) { printf("FAIL: ZwTerminateProcess not found\n"); return 1; }
    if (e->Kind != IMPORT_STUB_SAFETY_TRAP) {
        printf("FAIL: ZwTerminateProcess kind not safety_trap\n"); return 1;
    }
    if (!e->Address) {
        printf("FAIL: ZwTerminateProcess has NULL address\n"); return 1;
    }

    e = import_registry_lookup("ntoskrnl.exe", "ZwOpenKey");
    if (!e) { printf("FAIL: ZwOpenKey not found\n"); return 1; }
    if (!e->Address) { printf("FAIL: ZwOpenKey has NULL address\n"); return 1; }

    e = import_registry_lookup("ntoskrnl.exe", "NtClose");
    if (!e || !e->Address) { printf("FAIL: NtClose binding missing\n"); return 1; }
    {
        const IMPORT_REGISTRY_ENTRY* z = import_registry_lookup("ntoskrnl.exe", "ZwClose");
        if (!z || z->Address != e->Address) {
            printf("FAIL: NtClose alias does not share ZwClose binding\n"); return 1;
        }
    }
    e = import_registry_lookup("ntoskrnl.exe", "RtlInitAnsiString");
    if (!e || !e->Address) { printf("FAIL: RtlInitAnsiString binding missing\n"); return 1; }
    {
        const IMPORT_REGISTRY_ENTRY* alias =
            import_registry_lookup("ntoskrnl.exe", "RtlInitString");
        if (!alias || alias->Address != e->Address) {
            printf("FAIL: RtlInitString alias does not share RtlInitAnsiString binding\n");
            return 1;
        }
    }

    e = import_registry_lookup("ntoskrnl.exe", "ZwQueryValueKey");
    if (!e) { printf("FAIL: ZwQueryValueKey not found\n"); return 1; }
    if (!e->Address) { printf("FAIL: ZwQueryValueKey has NULL address\n"); return 1; }

    e = import_registry_lookup("ntoskrnl.exe", "ZwMakeTemporaryObject");
    if (!e) { printf("FAIL: ZwMakeTemporaryObject not found\n"); return 1; }
    if (!e->Address || e->Kind != IMPORT_STUB_IMPLEMENTED) {
        printf("FAIL: ZwMakeTemporaryObject binding missing\n"); return 1;
    }

    e = import_registry_lookup("ntoskrnl.exe", "DefinitelyMissing999");
    if (e) { printf("FAIL: missing symbol should return NULL\n"); return 1; }

    e = import_registry_lookup("nonexistent.dll", "DbgPrint");
    if (e) { printf("FAIL: wrong DLL should return NULL\n"); return 1; }

    printf("PASS\n");
    return 0;
}

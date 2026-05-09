#include "pe/import_audit.h"
#include "driver/log.h"
#include <stdio.h>
#include <string.h>

int main(void) {
    log_set_level(LOG_LEVEL_WARN);

    const char* cat;
    int failures = 0;

    cat = import_audit_suggest_category("cng.sys", "BCryptVerifySignature");
    if (strcmp(cat, "CNG") != 0) {
        printf("FAIL: cng.sys BCryptVerifySignature -> %s (expected CNG)\n", cat);
        failures++;
    }

    cat = import_audit_suggest_category("cng.sys", "BCryptOpenAlgorithmProvider");
    if (strcmp(cat, "CNG") != 0) {
        printf("FAIL: cng.sys BCryptOpenAlgorithmProvider -> %s (expected CNG)\n", cat);
        failures++;
    }

    cat = import_audit_suggest_category("ntoskrnl.exe", "ExFreePoolWithTag");
    if (strcmp(cat, "POOL") != 0) {
        printf("FAIL: ExFreePoolWithTag -> %s (expected POOL)\n", cat);
        failures++;
    }

    cat = import_audit_suggest_category("ntoskrnl.exe", "ExAllocatePoolWithTag");
    if (strcmp(cat, "POOL") != 0) {
        printf("FAIL: ExAllocatePoolWithTag -> %s (expected POOL)\n", cat);
        failures++;
    }

    cat = import_audit_suggest_category("ntoskrnl.exe", "ZwReadFile");
    if (strcmp(cat, "ZW_FILE_OBJECT") != 0) {
        printf("FAIL: ZwReadFile -> %s (expected ZW_FILE_OBJECT)\n", cat);
        failures++;
    }

    cat = import_audit_suggest_category("ntoskrnl.exe", "ZwClose");
    if (strcmp(cat, "ZW_FILE_OBJECT") != 0) {
        printf("FAIL: ZwClose -> %s (expected ZW_FILE_OBJECT)\n", cat);
        failures++;
    }

    cat = import_audit_suggest_category("ntoskrnl.exe", "KeInitializeSpinLock");
    if (strcmp(cat, "IRQL_LOCKS") != 0) {
        printf("FAIL: KeInitializeSpinLock -> %s (expected IRQL_LOCKS)\n", cat);
        failures++;
    }

    cat = import_audit_suggest_category("ntoskrnl.exe", "KeAcquireSpinLockRaiseToDpc");
    if (strcmp(cat, "IRQL_LOCKS") != 0) {
        printf("FAIL: KeAcquireSpinLockRaiseToDpc -> %s (expected IRQL_LOCKS)\n", cat);
        failures++;
    }

    cat = import_audit_suggest_category("ntoskrnl.exe", "KeReleaseSpinLock");
    if (strcmp(cat, "IRQL_LOCKS") != 0) {
        printf("FAIL: KeReleaseSpinLock -> %s (expected IRQL_LOCKS)\n", cat);
        failures++;
    }

    cat = import_audit_suggest_category("HAL.dll", "KeQueryPerformanceCounter");
    if (strcmp(cat, "HAL_TIME") != 0) {
        printf("FAIL: HAL.dll -> %s (expected HAL_TIME)\n", cat);
        failures++;
    }

    cat = import_audit_suggest_category("ntoskrnl.exe", "IoCreateDevice");
    if (strcmp(cat, "IO_MANAGER") != 0) {
        printf("FAIL: IoCreateDevice -> %s (expected IO_MANAGER)\n", cat);
        failures++;
    }

    cat = import_audit_suggest_category("ntoskrnl.exe", "vsprintf_s");
    if (strcmp(cat, "CRT_STRING") != 0) {
        printf("FAIL: vsprintf_s -> %s (expected CRT_STRING)\n", cat);
        failures++;
    }

    cat = import_audit_suggest_category("ntoskrnl.exe", "KeBugCheckEx");
    if (strcmp(cat, "SAFETY_TRAP") != 0) {
        printf("FAIL: KeBugCheckEx -> %s (expected SAFETY_TRAP)\n", cat);
        failures++;
    }

    cat = import_audit_suggest_category("ntoskrnl.exe", "MmUnmapLockedPages");
    if (strcmp(cat, "MEMORY_MANAGER") != 0) {
        printf("FAIL: MmUnmapLockedPages -> %s (expected MEMORY_MANAGER)\n", cat);
        failures++;
    }

    cat = import_audit_suggest_category("ntoskrnl.exe", "KeWaitForSingleObject");
    if (strcmp(cat, "UNCATEGORIZED") != 0) {
        printf("FAIL: KeWaitForSingleObject -> %s (expected UNCATEGORIZED)\n", cat);
        failures++;
    }

    cat = import_audit_suggest_category(NULL, "test");
    if (strcmp(cat, "UNKNOWN") != 0) {
        printf("FAIL: NULL dll -> %s (expected UNKNOWN)\n", cat);
        failures++;
    }

    if (failures > 0) {
        printf("FAIL: %d failure(s)\n", failures);
        return 1;
    }

    printf("PASS\n");
    return 0;
}

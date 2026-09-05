#include "nt/sync_stubs.h"
#include "driver/log.h"
#include <stdio.h>
#include <stdint.h>

int main(void) {
    log_set_level(LOG_LEVEL_WARN);

    runtime_reset_irql();
    KIRQL guest_irql = 0xFF;
    runtime_register_irql_guest_field(&guest_irql);
    if (runtime_get_current_irql() != PASSIVE_LEVEL) {
        printf("FAIL: reset did not set PASSIVE_LEVEL\n");
        return 1;
    }
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        printf("FAIL: KeGetCurrentIrql did not report PASSIVE_LEVEL after reset\n");
        return 1;
    }
    if (guest_irql != PASSIVE_LEVEL) {
        printf("FAIL: guest IRQL field was not initialized\n");
        return 1;
    }

    {
        KIRQL old = KfRaiseIrql(DISPATCH_LEVEL);
        if (old != PASSIVE_LEVEL) {
            printf("FAIL: KfRaiseIrql returned wrong old IRQL\n");
            return 1;
        }
        if (runtime_get_current_irql() != DISPATCH_LEVEL) {
            printf("FAIL: KfRaiseIrql did not change IRQL\n");
            return 1;
        }
        if (KeGetCurrentIrql() != DISPATCH_LEVEL) {
            printf("FAIL: KeGetCurrentIrql did not report raised IRQL\n");
            return 1;
        }
        if (guest_irql != DISPATCH_LEVEL) {
            printf("FAIL: guest IRQL field was not raised\n");
            return 1;
        }
    }

    {
        runtime_set_current_irql(DISPATCH_LEVEL);
        KIRQL old = KfRaiseIrql(DISPATCH_LEVEL);
        if (old != DISPATCH_LEVEL) {
            printf("FAIL: KfRaiseIrql from DISPATCH_LEVEL returned wrong old\n");
            return 1;
        }
    }

    {
        runtime_set_current_irql(DISPATCH_LEVEL);
        KeLowerIrql(PASSIVE_LEVEL);
        if (runtime_get_current_irql() != PASSIVE_LEVEL) {
            printf("FAIL: KeLowerIrql did not reduce IRQL\n");
            return 1;
        }
        if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
            printf("FAIL: KeGetCurrentIrql did not report lowered IRQL\n");
            return 1;
        }
        if (guest_irql != PASSIVE_LEVEL) {
            printf("FAIL: guest IRQL field was not lowered\n");
            return 1;
        }
    }

    {
        runtime_unregister_irql_guest_field();
        runtime_reset_irql();
        KSPIN_LOCK lock = 0xDEADBEEF;
        KeInitializeSpinLock(&lock);
        if (lock != 0) {
            printf("FAIL: KeInitializeSpinLock did not zero lock\n");
            return 1;
        }
    }

    {
        runtime_reset_irql();
        KSPIN_LOCK lock = 0xDEADBEEF;
        KIRQL old = KeAcquireSpinLockRaiseToDpc(&lock);
        if (old != PASSIVE_LEVEL) {
            printf("FAIL: KeAcquireSpinLockRaiseToDpc returned wrong old IRQL\n");
            return 1;
        }
        if (runtime_get_current_irql() != DISPATCH_LEVEL) {
            printf("FAIL: KeAcquireSpinLockRaiseToDpc did not raise IRQL\n");
            return 1;
        }
        if (KeGetCurrentIrql() != DISPATCH_LEVEL) {
            printf("FAIL: KeGetCurrentIrql did not report spinlock IRQL\n");
            return 1;
        }
        if (lock != 1) {
            printf("FAIL: KeAcquireSpinLockRaiseToDpc did not mark lock\n");
            return 1;
        }
    }

    {
        runtime_set_current_irql(DISPATCH_LEVEL);
        KSPIN_LOCK lock = 1;
        KeReleaseSpinLock(&lock, PASSIVE_LEVEL);
        if (lock != 0) {
            printf("FAIL: KeReleaseSpinLock did not free lock\n");
            return 1;
        }
        if (runtime_get_current_irql() != PASSIVE_LEVEL) {
            printf("FAIL: KeReleaseSpinLock did not restore IRQL\n");
            return 1;
        }
        if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
            printf("FAIL: KeGetCurrentIrql did not report restored IRQL\n");
            return 1;
        }
    }

    {
        runtime_set_current_irql(DISPATCH_LEVEL);
        KSPIN_LOCK lock = 0xDEADBEEF;
        KeAcquireSpinLockAtDpcLevel(&lock);
        if (lock != 1) {
            printf("FAIL: KeAcquireSpinLockAtDpcLevel did not mark lock\n");
            return 1;
        }
        if (runtime_get_current_irql() != DISPATCH_LEVEL) {
            printf("FAIL: KeAcquireSpinLockAtDpcLevel changed IRQL\n");
            return 1;
        }
    }

    {
        runtime_set_current_irql(DISPATCH_LEVEL);
        KSPIN_LOCK lock = 1;
        KeReleaseSpinLockFromDpcLevel(&lock);
        if (lock != 0) {
            printf("FAIL: KeReleaseSpinLockFromDpcLevel did not free lock\n");
            return 1;
        }
        if (runtime_get_current_irql() != DISPATCH_LEVEL) {
            printf("FAIL: KeReleaseSpinLockFromDpcLevel changed IRQL\n");
            return 1;
        }
    }

    {
        runtime_reset_irql();
        if (KeAreAllApcsDisabled() != 0) {
            printf("FAIL: KeAreAllApcsDisabled true at PASSIVE_LEVEL\n");
            return 1;
        }
    }

    {
        runtime_set_current_irql(APC_LEVEL);
        if (KeAreAllApcsDisabled() == 0) {
            printf("FAIL: KeAreAllApcsDisabled false at APC_LEVEL\n");
            return 1;
        }
    }

    {
        runtime_set_current_irql(DISPATCH_LEVEL);
        if (KeAreAllApcsDisabled() == 0) {
            printf("FAIL: KeAreAllApcsDisabled false at DISPATCH_LEVEL\n");
            return 1;
        }
    }

    {
        runtime_reset_irql();
        KeInitializeSpinLock(NULL);
        KeAcquireSpinLockRaiseToDpc(NULL);
        KeReleaseSpinLock(NULL, PASSIVE_LEVEL);
        KeAcquireSpinLockAtDpcLevel(NULL);
        KeReleaseSpinLockFromDpcLevel(NULL);
    }

    printf("PASS\n");
    return 0;
}

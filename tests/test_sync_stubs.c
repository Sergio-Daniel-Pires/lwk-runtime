#include "nt/sync_stubs.h"
#include "nt/timer_stubs.h"
#include "nt/guest_ptr.h"
#include "runtime/address_space.h"
#include "driver/log.h"
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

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

    {
        uint8_t event[0x18];
        memset(event, 0xAA, sizeof(event));
        lwk_address_space_reset();
        if (lwk_address_space_register((uint64_t)(uintptr_t)event, event,
                                       sizeof(event),
                                       LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
                                       LWK_REGION_STACK, 1, NULL) != 0) {
            printf("FAIL: KeInitializeEvent test region registration failed\n");
            return 1;
        }
        KeInitializeEvent(event, 1, 1);
        int32_t signal_state = 0;
        uint64_t flink = 0, blink = 0;
        memcpy(&signal_state, event + 4, sizeof(signal_state));
        memcpy(&flink, event + 8, sizeof(flink));
        memcpy(&blink, event + 16, sizeof(blink));
        const uint64_t expected_self = (uint64_t)(uintptr_t)event + 8;
        if (event[0] != 1 || event[1] != 0 || event[2] != 6 || event[3] != 0 ||
            signal_state != 1 || flink != expected_self || blink != expected_self) {
            printf("FAIL: KeInitializeEvent synchronization layout mismatch\n");
            return 1;
        }
        memset(event, 0xAA, sizeof(event));
        KeInitializeEvent(event, 0, 0);
        memcpy(&signal_state, event + 4, sizeof(signal_state));
        if (event[0] != 0 || event[1] != 0 || event[2] != 6 || event[3] != 0 ||
            signal_state != 0) {
            printf("FAIL: KeInitializeEvent notification layout mismatch\n");
            return 1;
        }
        int32_t previous = KeSetEvent(event, 0, 0);
        memcpy(&signal_state, event + 4, sizeof(signal_state));
        if (previous != 0 || signal_state != 1 || KeReadStateEvent(event) != 1) {
            printf("FAIL: KeSetEvent/KeReadStateEvent mismatch\n");
            return 1;
        }
        previous = KeClearEvent(event);
        memcpy(&signal_state, event + 4, sizeof(signal_state));
        if (previous != 1 || signal_state != 0 || KeReadStateEvent(event) != 0) {
            printf("FAIL: KeClearEvent mismatch\n");
            return 1;
        }
        (void)KeSetEvent(event, 0, 0);
        previous = KeResetEvent(event);
        memcpy(&signal_state, event + 4, sizeof(signal_state));
        if (previous != 1 || signal_state != 0) {
            printf("FAIL: KeResetEvent mismatch\n");
            return 1;
        }
        lwk_address_space_reset();
    }

    {
        uint8_t timer[0x40];
        memset(timer, 0xAA, sizeof(timer));
        lwk_address_space_reset();
        if (lwk_address_space_register((uint64_t)(uintptr_t)timer, timer,
                                       sizeof(timer),
                                       LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
                                       LWK_REGION_STACK, 1, NULL) != 0) {
            printf("FAIL: timer region registration failed\n");
            return 1;
        }
        KeInitializeTimer(timer);
        if (KeSetTimer(timer, -500000, NULL) != 0) { /* 50 ms relative */
            printf("FAIL: KeSetTimer was-set result mismatch\n");
            return 1;
        }
        if (lwk_timer_next_deadline_ns() == 0) {
            printf("FAIL: active timer deadline missing\n");
            return 1;
        }
        struct timespec ts = {0, 80 * 1000 * 1000};
        nanosleep(&ts, NULL);
        lwk_timer_poll_due();
        if (KeReadStateTimer(timer) != 1 || lwk_timer_next_deadline_ns() != 0) {
            printf("FAIL: one-shot timer did not signal at deadline\n");
            return 1;
        }
        if (KeCancelTimer(timer) != 0) {
            printf("FAIL: fired one-shot timer still reported set\n");
            return 1;
        }
        if (KeSetTimer(timer, -1000000000, NULL) != 0) {
            printf("FAIL: second KeSetTimer was-set result mismatch\n");
            return 1;
        }
        if (KeCancelTimer(timer) != 1 || KeCancelTimer(timer) != 0) {
            printf("FAIL: KeCancelTimer was-set result mismatch\n");
            return 1;
        }
        lwk_address_space_reset();
    }

    printf("PASS\n");
    return 0;
}

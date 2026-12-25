#include "nt/sync_stubs.h"
#include "nt/timer_stubs.h"
#include "nt/system_stubs.h"
#include "nt/guest_ptr.h"
#include "nt/guest_module_registry.h"
#include "nt/amd64_unwind.h"
#include "pe/pe_format.h"
#include "pe/pe_loader.h"
#include "runtime/address_space.h"
#include "runtime/guest_resources.h"
#include "runtime/scheduler.h"
#include "driver/log.h"
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifndef _WIN32
#include <sys/mman.h>
#include <unistd.h>
#else
#include <windows.h>
#endif

#define TEST_QUEUE_DPC_CONTEXT UINT64_C(0x1111111111111111)
#define TEST_QUEUE_DPC_ARG1 UINT64_C(0x2222222222222222)
#define TEST_QUEUE_DPC_ARG2 UINT64_C(0x3333333333333333)
#define TEST_QUEUE_APC_CONTEXT UINT64_C(0x4444444444444444)
#define TEST_QUEUE_APC_ARG1 UINT64_C(0x5555555555555555)
#define TEST_QUEUE_APC_ARG2 UINT64_C(0x6666666666666666)
#define TEST_QUEUE_WORK_DEVICE UINT64_C(0x7777777777777777)
#define TEST_QUEUE_WORK_CONTEXT UINT64_C(0x8888888888888888)
#define TEST_QUEUE_WORK_DEVICE2 UINT64_C(0x9999999999999999)

static int g_host_dpc_hits;
static int g_host_dpc_args_ok;
static int g_host_apc_hits;
static int g_host_apc_args_ok;
static int g_host_work_hits;
static int g_host_work_args_ok;

static void __attribute__((ms_abi))
test_host_dpc_callback(void* dpc, void* context, void* arg1, void* arg2) {
    (void)dpc;
    ++g_host_dpc_hits;
    if ((uint64_t)(uintptr_t)context == TEST_QUEUE_DPC_CONTEXT &&
        (uint64_t)(uintptr_t)arg1 == TEST_QUEUE_DPC_ARG1 &&
        (uint64_t)(uintptr_t)arg2 == TEST_QUEUE_DPC_ARG2)
        ++g_host_dpc_args_ok;
}

static void __attribute__((ms_abi))
test_host_apc_callback(void* context, void* arg1, void* arg2) {
    ++g_host_apc_hits;
    if ((uint64_t)(uintptr_t)context == TEST_QUEUE_APC_CONTEXT &&
        (uint64_t)(uintptr_t)arg1 == TEST_QUEUE_APC_ARG1 &&
        (uint64_t)(uintptr_t)arg2 == TEST_QUEUE_APC_ARG2)
        ++g_host_apc_args_ok;
}

static void __attribute__((ms_abi))
test_host_work_callback(void* device, void* context) {
    ++g_host_work_hits;
    if ((uint64_t)(uintptr_t)device == TEST_QUEUE_WORK_DEVICE &&
        (uint64_t)(uintptr_t)context == TEST_QUEUE_WORK_CONTEXT)
        ++g_host_work_args_ok;
}

static uint8_t* g_queue_fixture_page;
static uint8_t* g_queue_fixture_flag;
static uint64_t g_queue_fixture_routine;

static int queue_fixture_setup(void) {
#ifdef _WIN32
    uint8_t* page = (uint8_t*)VirtualAlloc(NULL, 0x2000,
                                           MEM_COMMIT | MEM_RESERVE,
                                           PAGE_EXECUTE_READWRITE);
    if (!page) return -1;
#else
    uint8_t* page = (uint8_t*)mmap(NULL, 0x2000, PROT_READ | PROT_WRITE | PROT_EXEC,
                                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) return -1;
#endif
    memset(page, 0, 0x2000);
    DOS_HEADER* dos = (DOS_HEADER*)page;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x40;
    NT_HEADERS64* nt = (NT_HEADERS64*)(page + 0x40);
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.NumberOfSections = 1;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(OPTIONAL_HEADER64);
    nt->OptionalHeader.Magic = 0x20B;
    nt->OptionalHeader.ImageBase = UINT64_C(0x70000000);
    nt->OptionalHeader.SizeOfImage = 0x2000;
    nt->OptionalHeader.NumberOfRvaAndSizes = 16;
    SECTION_HEADER* section = (SECTION_HEADER*)(
        (uint8_t*)nt + sizeof(uint32_t) + sizeof(FILE_HEADER) +
        sizeof(OPTIONAL_HEADER64));
    section->VirtualAddress = 0;
    section->VirtualSize = 0x2000;
    section->SizeOfRawData = 0x2000;
    section->Characteristics = 0x60000020u; /* CODE | EXECUTE | READ */
    static const uint8_t code[] = {
        0xC6, 0x05, 0x79, 0x00, 0x00, 0x00, 0x01, /* mov byte [rip+0x79],1 */
        0xB8, 0x34, 0x12, 0x00, 0x00,             /* mov eax,0x1234 */
        0xC3                                      /* ret */
    };
    memcpy(page + 0x200, code, sizeof(code));
    PE_IMAGE image;
    memset(&image, 0, sizeof(image));
    image.base_address = page;
    image.guest_base = UINT64_C(0x70000000);
    image.host_backing = page;
    image.image_size = 0x2000;
    image.executable_base = page;
    image.executable = 1;
    lwk_guest_module_registry_reset();
    if (lwk_guest_module_register_image("queue_fixture", &image) != 0) return -1;
    g_queue_fixture_page = page;
    g_queue_fixture_flag = page + 0x280;
    g_queue_fixture_routine = UINT64_C(0x70000200);
    return 0;
}

static void queue_fixture_teardown(void) {
    lwk_guest_module_registry_reset();
    if (!g_queue_fixture_page) return;
#ifdef _WIN32
    VirtualFree(g_queue_fixture_page, 0, MEM_RELEASE);
#else
    munmap(g_queue_fixture_page, 0x2000);
#endif
    g_queue_fixture_page = NULL;
    g_queue_fixture_flag = NULL;
    g_queue_fixture_routine = 0;
}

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
        memset(event, 0xAA, sizeof(event));
        KeInitializeMutex(event, 0);
        memcpy(&signal_state, event + 4, sizeof(signal_state));
        memcpy(&flink, event + 8, sizeof(flink));
        memcpy(&blink, event + 16, sizeof(blink));
        if (event[0] != 2 || event[2] != 6 || signal_state != 1 ||
            flink != expected_self || blink != expected_self) {
            printf("FAIL: KeInitializeMutex layout mismatch\n");
            return 1;
        }
        if (KeWaitForSingleObject(event, 0, 0, 0, NULL) !=
            STATUS_SUCCESS) {
            printf("FAIL: KeWaitForSingleObject on initialized mutex\n");
            return 1;
        }
        if (KeReleaseMutex(event, 0) != 1) {
            printf("FAIL: KeReleaseMutex previous state mismatch\n");
            return 1;
        }
        lwk_address_space_reset();
    }

    {
        /* Trace path for one of the target Monitor KEVENT addresses: the
         * opt-in trace must preserve KeSetEvent semantics. */
        uint8_t monitor_event[0x18];
        memset(monitor_event, 0, sizeof(monitor_event));
        lwk_address_space_reset();
        if (lwk_address_space_register(UINT64_C(0x1400B4058), monitor_event,
                                       sizeof(monitor_event),
                                       LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
                                       LWK_REGION_OBJECT, 1, NULL) != 0) {
            printf("FAIL: monitor event region registration failed\n");
            return 1;
        }
        setenv("LWK_EVENT_SIGNAL_TRACE", "1", 1);
        KeInitializeEvent((void*)(uintptr_t)UINT64_C(0x1400B4058), 0, 0);
        int32_t previous =
            KeSetEvent((void*)(uintptr_t)UINT64_C(0x1400B4058), 1, 0);
        int32_t state = KeReadStateEvent(
            (void*)(uintptr_t)UINT64_C(0x1400B4058));
        unsetenv("LWK_EVENT_SIGNAL_TRACE");
        if (previous != 0 || state != 1) {
            printf("FAIL: traced KeSetEvent changed event semantics\n");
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

    {
        lwk_address_space_reset();
        lwk_scheduler_reset();
        uint8_t dpc[0x40];
        uint8_t apc[0x40];
        uint8_t work2[0x40];
        memset(dpc, 0, sizeof(dpc));
        memset(apc, 0, sizeof(apc));
        memset(work2, 0, sizeof(work2));
        g_host_dpc_hits = g_host_dpc_args_ok = 0;
        g_host_apc_hits = g_host_apc_args_ok = 0;
        g_host_work_hits = g_host_work_args_ok = 0;

        KeInitializeDpc(dpc, (void*)test_host_dpc_callback,
                        (void*)(uintptr_t)TEST_QUEUE_DPC_CONTEXT);
        if (KeInsertQueueDpc(dpc, (void*)(uintptr_t)TEST_QUEUE_DPC_ARG1,
                             (void*)(uintptr_t)TEST_QUEUE_DPC_ARG2) != 1 ||
            KeInsertQueueDpc(dpc, NULL, NULL) != 0 ||
            lwk_scheduler_pending() < 1) {
            printf("FAIL: KeInsertQueueDpc host queue/duplicate contract\n");
            return 1;
        }
        (void)lwk_scheduler_run();
        if (g_host_dpc_hits != 1 || g_host_dpc_args_ok != 1 ||
            lwk_scheduler_pending() != 0) {
            printf("FAIL: DPC host callback execution hits=%d ok=%d pending=%zu\n",
                   g_host_dpc_hits, g_host_dpc_args_ok, lwk_scheduler_pending());
            return 1;
        }
        if (KeInsertQueueDpc(dpc, (void*)(uintptr_t)TEST_QUEUE_DPC_ARG1,
                             (void*)(uintptr_t)TEST_QUEUE_DPC_ARG2) != 1) {
            printf("FAIL: DPC requeue after execution\n");
            return 1;
        }
        (void)lwk_scheduler_run();
        if (g_host_dpc_hits != 2) {
            printf("FAIL: DPC second execution hits=%d\n", g_host_dpc_hits);
            return 1;
        }

        KeInitializeApc(apc, NULL, 0, NULL, NULL,
                        (void*)test_host_apc_callback, 0,
                        (void*)(uintptr_t)TEST_QUEUE_APC_CONTEXT);
        if (KeInsertQueueApc(apc, (void*)(uintptr_t)TEST_QUEUE_APC_ARG1,
                             (void*)(uintptr_t)TEST_QUEUE_APC_ARG2, 0) != 1 ||
            KeInsertQueueApc(apc, NULL, NULL, 0) != 0) {
            printf("FAIL: KeInsertQueueApc host queue/duplicate contract\n");
            return 1;
        }
        (void)lwk_scheduler_run();
        if (g_host_apc_hits != 1 || g_host_apc_args_ok != 1 ||
            lwk_scheduler_pending() != 0) {
            printf("FAIL: APC host callback execution hits=%d ok=%d pending=%zu\n",
                   g_host_apc_hits, g_host_apc_args_ok, lwk_scheduler_pending());
            return 1;
        }

        void* work = IoAllocateWorkItem(
            (void*)(uintptr_t)TEST_QUEUE_WORK_DEVICE);
        if (!work) {
            printf("FAIL: IoAllocateWorkItem returned NULL\n");
            return 1;
        }
        IoQueueWorkItem(work, (void*)test_host_work_callback, 0,
                        (void*)(uintptr_t)TEST_QUEUE_WORK_CONTEXT);
        if (lwk_scheduler_pending() < 1) {
            printf("FAIL: IoQueueWorkItem did not enqueue\n");
            return 1;
        }
        (void)lwk_scheduler_run();
        if (g_host_work_hits != 1 || g_host_work_args_ok != 1 ||
            lwk_scheduler_pending() != 0) {
            printf("FAIL: work item host callback execution hits=%d ok=%d pending=%zu\n",
                   g_host_work_hits, g_host_work_args_ok, lwk_scheduler_pending());
            return 1;
        }

        if (queue_fixture_setup() != 0) {
            printf("FAIL: queue guest fixture setup\n");
            return 1;
        }
        *g_queue_fixture_flag = 0;
        KeInitializeDpc(dpc, (void*)(uintptr_t)g_queue_fixture_routine, NULL);
        if (KeInsertQueueDpc(dpc, NULL, NULL) != 1) {
            printf("FAIL: guest DPC enqueue\n");
            return 1;
        }
        (void)lwk_scheduler_run();
        if (*g_queue_fixture_flag != 1) {
            printf("FAIL: DPC guest callback did not execute\n");
            return 1;
        }
        *g_queue_fixture_flag = 0;
        KeInitializeApc(apc, NULL, 0, NULL, NULL,
                        (void*)(uintptr_t)g_queue_fixture_routine, 0, NULL);
        if (KeInsertQueueApc(apc, NULL, NULL, 0) != 1) {
            printf("FAIL: guest APC enqueue\n");
            return 1;
        }
        (void)lwk_scheduler_run();
        if (*g_queue_fixture_flag != 1) {
            printf("FAIL: APC guest callback did not execute\n");
            return 1;
        }
        *g_queue_fixture_flag = 0;
        IoInitializeWorkItem(
            (void*)(uintptr_t)TEST_QUEUE_WORK_DEVICE2, work2);
        IoQueueWorkItem(work2, (void*)(uintptr_t)g_queue_fixture_routine, 0,
                        NULL);
        (void)lwk_scheduler_run();
        if (*g_queue_fixture_flag != 1) {
            printf("FAIL: work item guest callback did not execute\n");
            return 1;
        }
        queue_fixture_teardown();
        lwk_scheduler_reset();
        lwk_address_space_reset();
    }

    {
        /* With no live guest threads and no host work, an unrelated pending
         * timer must not make lwk_scheduler_run sleep until its deadline. */
        uint8_t timer[0x40];
        memset(timer, 0xAA, sizeof(timer));
        lwk_scheduler_reset();
        lwk_address_space_reset();
        if (lwk_address_space_register((uint64_t)(uintptr_t)timer, timer,
                                       sizeof(timer),
                                       LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
                                       LWK_REGION_STACK, 1, NULL) != 0) {
            printf("FAIL: idle-timer region registration failed\n");
            return 1;
        }
        KeInitializeTimer(timer);
        if (KeSetTimer(timer, -5000000, NULL) != 0) { /* 500 ms */
            printf("FAIL: idle-timer KeSetTimer result mismatch\n");
            return 1;
        }
        struct timespec start, end;
        clock_gettime(CLOCK_MONOTONIC, &start);
        (void)lwk_scheduler_run();
        clock_gettime(CLOCK_MONOTONIC, &end);
        long long elapsed_ms =
            (long long)(end.tv_sec - start.tv_sec) * 1000LL +
            (long long)(end.tv_nsec - start.tv_nsec) / 1000000LL;
        if (elapsed_ms >= 100) {
            printf("FAIL: idle scheduler_run slept %lld ms on timer\n",
                   elapsed_ms);
            return 1;
        }
        (void)KeCancelTimer(timer);
        lwk_scheduler_reset();
        lwk_address_space_reset();
    }

    printf("PASS\n");
    return 0;
}

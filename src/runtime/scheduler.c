#include "runtime/scheduler.h"
#include <stdlib.h>

typedef struct _LWK_SCHED_ITEM {
    LWK_SCHEDULER_ROUTINE routine;
    void* context;
    struct _LWK_SCHED_ITEM* next;
} LWK_SCHED_ITEM;

static LWK_SCHED_ITEM* g_head;
static LWK_SCHED_ITEM* g_tail;
static int g_current_terminated;
static NTSTATUS g_current_status;

void lwk_scheduler_reset(void) {
    while (g_head) {
        LWK_SCHED_ITEM* item = g_head;
        g_head = item->next;
        free(item);
    }
    g_tail = NULL;
    g_current_terminated = 0;
    g_current_status = STATUS_SUCCESS;
}

NTSTATUS lwk_scheduler_enqueue(LWK_SCHEDULER_ROUTINE routine, void* context) {
    if (!routine) return STATUS_INVALID_PARAMETER;
    LWK_SCHED_ITEM* item = calloc(1, sizeof(*item));
    if (!item) return STATUS_INSUFFICIENT_RESOURCES;
    item->routine = routine;
    item->context = context;
    if (g_tail) g_tail->next = item; else g_head = item;
    g_tail = item;
    return STATUS_SUCCESS;
}

size_t lwk_scheduler_run(void) {
    size_t ran = 0;
    while (g_head) {
        LWK_SCHED_ITEM* item = g_head;
        g_head = item->next;
        if (!g_head) g_tail = NULL;
        g_current_terminated = 0;
        g_current_status = STATUS_SUCCESS;
        item->routine(item->context);
        free(item);
        ++ran;
    }
    return ran;
}

size_t lwk_scheduler_pending(void) {
    size_t count = 0;
    for (LWK_SCHED_ITEM* item = g_head; item; item = item->next) ++count;
    return count;
}

void lwk_scheduler_terminate_current(NTSTATUS status) {
    g_current_terminated = 1;
    g_current_status = status;
}

int lwk_scheduler_current_terminated(void) { return g_current_terminated; }

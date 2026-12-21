#include "nt/process_registry.h"
#include <string.h>

#define LWK_MAX_THREADS 256
static LWK_THREAD_RECORD g_threads[LWK_MAX_THREADS];
static size_t g_thread_count;
static uint64_t g_next_thread_id = 0x1000;

void lwk_process_registry_reset(void) {
    memset(g_threads, 0, sizeof(g_threads));
    g_thread_count = 0;
    g_next_thread_id = 0x1000;
}

int lwk_process_registry_add_thread(const LWK_THREAD_RECORD* thread) {
    if (!thread || !thread->start_routine || g_thread_count >= LWK_MAX_THREADS)
        return -1;
    LWK_THREAD_RECORD copy = *thread;
    if (!copy.pid) copy.pid = 4;
    if (!copy.tid) copy.tid = g_next_thread_id++;
    if (!copy.guest_kthread) copy.guest_kthread = UINT64_C(0xFFFF900000100000) + copy.tid * 0x1000;
    if (!copy.guest_ethread) copy.guest_ethread = copy.guest_kthread + 0x800;
    copy.state = LWK_THREAD_CREATED;
    g_threads[g_thread_count++] = copy;
    return 0;
}

int lwk_process_registry_get_thread(uint64_t tid, LWK_THREAD_RECORD* out) {
    if (!tid || !out) return -1;
    for (size_t i = 0; i < g_thread_count; ++i)
        if (g_threads[i].tid == tid) { *out = g_threads[i]; return 0; }
    return -1;
}

size_t lwk_process_registry_thread_count(void) { return g_thread_count; }

int lwk_process_registry_get_thread_at(size_t index, LWK_THREAD_RECORD* out) {
    if (!out || index >= g_thread_count) return -1;
    *out = g_threads[index];
    return 0;
}

int lwk_process_registry_find_thread_by_guest(uint64_t guest_ethread,
                                              uint64_t guest_kthread,
                                              LWK_THREAD_RECORD* out) {
    if (!out || (!guest_ethread && !guest_kthread)) return -1;
    for (size_t i = 0; i < g_thread_count; ++i)
        if ((guest_ethread && g_threads[i].guest_ethread == guest_ethread) ||
            (guest_kthread && g_threads[i].guest_kthread == guest_kthread)) {
            *out = g_threads[i];
            return 0;
        }
    return -1;
}

int lwk_process_registry_set_thread_state(uint64_t guest_ethread,
                                          LWK_THREAD_STATE state) {
    if (!guest_ethread) return -1;
    for (size_t i = 0; i < g_thread_count; ++i)
        if (g_threads[i].guest_ethread == guest_ethread) {
            g_threads[i].state = state;
            return 0;
        }
    return -1;
}

__attribute__((constructor)) static void lwk_process_registry_ctor(void) {
    lwk_process_registry_reset();
}

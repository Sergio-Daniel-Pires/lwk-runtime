#include "nt/process_registry.h"
#include <assert.h>
#include <stdio.h>

static void thread_start(void* context) { (void)context; }

int main(void) {
    LWK_THREAD_RECORD in = {.start_routine = thread_start, .pid = 4};
    LWK_THREAD_RECORD out;
    lwk_process_registry_reset();
    assert(lwk_process_registry_add_thread(&in) == 0);
    assert(lwk_process_registry_thread_count() == 1);
    assert(lwk_process_registry_get_thread_at(0, &out) == 0);
    assert(out.pid == 4 && out.tid != 0 && out.guest_kthread != 0);
    assert(lwk_process_registry_get_thread(out.tid, &out) == 0);
    puts("PASS");
    return 0;
}

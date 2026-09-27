#include "nt/system_stubs.h"
#include "nt/runtime_trace.h"
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int dummy_callback(void) {
    return 0;
}

int main(void) {
    uint8_t callback_record[128];
    memset(callback_record, 0, sizeof(callback_record));

    const unsigned char component[] = "LWK";

    union {
        int (*function)(void);
        void* object;
    } callback = { .function = dummy_callback };

    unsigned ok = KeRegisterBugCheckReasonCallback(
        callback_record,
        callback.object,
        0,
        component
    );

    if (!ok) {
        fprintf(stderr, "KeRegisterBugCheckReasonCallback returned FALSE\n");
        return 1;
    }

    if (strcmp(runtime_trace_last_stub(), "KeRegisterBugCheckReasonCallback") != 0) {
        fprintf(stderr, "unexpected last stub after register: %s\n",
                runtime_trace_last_stub());
        return 1;
    }

    ok = KeDeregisterBugCheckReasonCallback(callback_record);

    if (!ok) {
        fprintf(stderr, "KeDeregisterBugCheckReasonCallback returned FALSE\n");
        return 1;
    }

    if (strcmp(runtime_trace_last_stub(), "KeDeregisterBugCheckReasonCallback") != 0) {
        fprintf(stderr, "unexpected last stub after deregister: %s\n",
                runtime_trace_last_stub());
        return 1;
    }

    printf("test_runtime_callback_pipeline PASSED\n");
    return 0;
}

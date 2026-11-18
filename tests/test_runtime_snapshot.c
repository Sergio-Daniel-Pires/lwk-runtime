#include "nt/runtime_snapshot.h"
#include "runtime/address_space.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define BASE_A UINT64_C(0xFFFF900000500000)
#define BASE_B UINT64_C(0xFFFF900000501000)

static char* read_file(const char* path) {
    FILE* f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    char* buffer = (char*)malloc((size_t)n + 1);
    if (!buffer) { fclose(f); return NULL; }
    size_t got = fread(buffer, 1, (size_t)n, f);
    buffer[got] = 0;
    fclose(f);
    return buffer;
}

int main(void) {
    uint8_t region_a[16] = {0x11, 0x22, 0x33, 0x44};
    uint8_t region_b[16] = {0xAA, 0xBB, 0xCC, 0xDD};
    uint64_t gen_a = 0, gen_b = 0;
    char path1[256], path2[256], path3[256];

    lwk_address_space_reset();
    if (lwk_address_space_register(BASE_A, region_a, sizeof(region_a),
                                   LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
                                   LWK_REGION_OBJECT, 1, &gen_a) != 0 ||
        lwk_address_space_register(BASE_B, region_b, sizeof(region_b),
                                   LWK_REGION_PERM_READ,
                                   LWK_REGION_BUFFER, 2, &gen_b) != 0) {
        fprintf(stderr, "register failed\n");
        return 1;
    }
    snprintf(path1, sizeof(path1), "/tmp/lwk-snapshot-1-%ld.json", (long)getpid());
    snprintf(path2, sizeof(path2), "/tmp/lwk-snapshot-2-%ld.json", (long)getpid());
    snprintf(path3, sizeof(path3), "/tmp/lwk-snapshot-3-%ld.json", (long)getpid());

    lwk_snapshot_context_t context = {
        .run_id = "test-run", .phase = "pre", .sequence = 7,
        .capture_complete = true,
    };
    uint64_t ids[2] = {gen_a, gen_b};
    if (lwk_snapshot_capture(&context, ids, 2, path1) != 0) {
        fprintf(stderr, "capture 1 failed\n");
        return 1;
    }
    char* first = read_file(path1);
    if (!first || !strstr(first, "\"schema_version\":1") ||
        !strstr(first, "\"run_id\":\"test-run\"") ||
        !strstr(first, "\"phase\":\"pre\"") ||
        !strstr(first, "\"complete\":true") ||
        !strstr(first, "\"guest_base\":\"0xFFFF900000500000\"") ||
        !strstr(first, "\"guest_base\":\"0xFFFF900000501000\"") ||
        !strstr(first, "\"content\":\"112233440000")) {
        fprintf(stderr, "capture 1 content mismatch\n");
        return 1;
    }
    free(first);

    region_a[0] = 0x99;
    if (lwk_snapshot_capture(&context, ids, 2, path2) != 0) {
        fprintf(stderr, "capture 2 failed\n");
        return 1;
    }
    char* second = read_file(path2);
    if (!second || !strstr(second, "\"content\":\"992233440000")) {
        fprintf(stderr, "capture 2 did not observe the change\n");
        return 1;
    }
    free(second);

    uint64_t unknown[1] = {999999};
    lwk_snapshot_context_t incomplete = {
        .run_id = "test-run", .phase = "post", .sequence = 8,
        .capture_complete = true,
    };
    if (lwk_snapshot_capture(&incomplete, unknown, 1, path3) != 0) {
        fprintf(stderr, "capture 3 failed\n");
        return 1;
    }
    char* third = read_file(path3);
    if (!third || !strstr(third, "\"complete\":false") ||
        !strstr(third, "region_not_registered")) {
        fprintf(stderr, "unknown region was not marked incomplete\n");
        return 1;
    }
    free(third);

    char temp[300];
    snprintf(temp, sizeof(temp), "%s.tmp.%ld", path1, (long)getpid());
    if (access(temp, F_OK) == 0) {
        fprintf(stderr, "temporary snapshot file left behind\n");
        return 1;
    }
    unlink(path1);
    unlink(path2);
    unlink(path3);
    printf("runtime-snapshot=ok gen=%llu/%llu\n",
           (unsigned long long)gen_a, (unsigned long long)gen_b);
    return 0;
}

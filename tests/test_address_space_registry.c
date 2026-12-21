#include "runtime/address_space.h"
#include "nt/guest_ptr.h"
#include "nt/ntcrt_stubs.h"
#include "nt/pointer_provenance.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    uint8_t backing[32] = {0};
    uint64_t generation = 0;
    LwkAddressSpaceMetrics metrics;

    lwk_address_space_reset();
    if (lwk_address_space_register(0xFFFF000000100000ULL, backing,
                                   sizeof(backing),
                                   LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
                                   LWK_REGION_BUFFER, 7, &generation) != 0 ||
        generation == 0) {
        fprintf(stderr, "register failed\n");
        return 1;
    }
    if (lwk_address_space_record_producer(0xFFFF000000100000ULL, backing,
                                          sizeof(backing), LWK_REGION_BUFFER,
                                          "registry-test") != 0) {
        fprintf(stderr, "producer record failed\n");
        return 1;
    }
    if (lwk_address_space_record_escape(0xFFFF000000100004ULL,
                                        0x12345678, "RAX") != 0) {
        fprintf(stderr, "escape record failed\n");
        return 1;
    }
    if (lwk_address_space_register(0xFFFF000000100010ULL, backing + 8, 8,
                                   LWK_REGION_PERM_READ, LWK_REGION_UNKNOWN,
                                   8, NULL) == 0) {
        fprintf(stderr, "overlap accepted\n");
        return 1;
    }
    if (lwk_address_space_translate_read(0xFFFF000000100004ULL, 4) != backing + 4 ||
        lwk_address_space_translate_write(0xFFFF000000100004ULL, 4) != backing + 4 ||
        lwk_address_space_translate_exec(0xFFFF000000100004ULL, 1) != NULL) {
        fprintf(stderr, "translation or permission check failed\n");
        return 1;
    }
    if (lwk_address_space_lookup_guest(0xFFFF00000010001FULL) == NULL ||
        lwk_address_space_lookup_host(backing + 20) == NULL) {
        fprintf(stderr, "lookup failed\n");
        return 1;
    }
    const LwkGuestPointerEvent* events = NULL;
    if (lwk_address_space_pointer_events(&events) != 1 ||
        !events[0].has_first_use ||
        events[0].access_kind != LWK_REGION_PERM_READ ||
        strcmp(events[0].producer, "registry-test") != 0) {
        fprintf(stderr, "producer/first-use event failed\n");
        return 1;
    }
    if (lwk_address_space_unregister(0xFFFF000000100000ULL) != 0 ||
        lwk_address_space_lookup_guest(0xFFFF000000100004ULL) != NULL ||
        lwk_address_space_translate_read(0xFFFF000000100004ULL, 1) != NULL) {
        fprintf(stderr, "unregister/use-after-unregister check failed\n");
        return 1;
    }
    if (lwk_address_space_pointer_events(&events) != 1 || events[0].active) {
        fprintf(stderr, "producer lifetime event failed\n");
        return 1;
    }
    const LwkGuestPointerLifecycle* lifecycles = NULL;
    if (lwk_address_space_pointer_lifecycles(&lifecycles) != 1 ||
        lifecycles[0].state != LWK_POINTER_RELEASED ||
        lifecycles[0].escape_rip != 0x12345678 ||
        strcmp(lifecycles[0].escape_destination, "RAX") != 0) {
        fprintf(stderr, "pointer lifecycle failed\n");
        return 1;
    }

    lwk_address_space_metrics(&metrics);
    if (metrics.regions_registered != 1 ||
        metrics.guest_to_host_reads != 1 ||
        metrics.guest_to_host_writes != 1 ||
        metrics.guest_to_host_execs != 0 ||
        metrics.guest_exec_faults != 1 ||
        metrics.guest_read_faults != 1) {
        fprintf(stderr, "unexpected metrics\n");
        return 1;
    }
    if (lwk_address_space_register(UINT64_C(0x140000000), backing,
                                   sizeof(backing),
                                   LWK_REGION_PERM_READ |
                                       LWK_REGION_PERM_EXEC,
                                   LWK_REGION_IMAGE_CODE, 11, NULL) != 0 ||
        lwk_address_space_register(UINT64_C(0x600000000000), backing,
                                   sizeof(backing),
                                   LWK_REGION_PERM_READ |
                                       LWK_REGION_PERM_WRITE,
                                   LWK_REGION_STACK, 12, NULL) != 0 ||
        !lwk_address_space_is_guest_exec(UINT64_C(0x140000004)) ||
        lwk_address_space_is_guest_exec(UINT64_C(0x600000000008)) ||
        lwk_address_space_is_guest_exec(UINT64_C(0x700000000000))) {
        fprintf(stderr, "guest executable RIP classification failed\n");
        return 1;
    }

    /* Guest pointer classification follows the registered region class rather
     * than a hardcoded VA range. */
    uint8_t object_backing[32] = {0};
    lwk_address_space_reset();
    if (lwk_address_space_register(UINT64_C(0xFFFF900000123000),
                                   object_backing, sizeof(object_backing),
                                   LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
                                   LWK_REGION_OBJECT, 9, NULL) != 0 ||
        ptr_classify(UINT64_C(0xFFFF900000123008)) != PTR_CLASS_OBJECT ||
        ptr_is_host_addressable(UINT64_C(0xFFFF900000123008))) {
        fprintf(stderr, "registered object pointer classification failed\n");
        return 1;
    }
    guest_ptr_result_t translated = runtime_guest_to_host(
        UINT64_C(0xFFFF900000123008), 8, GUEST_ACCESS_READ);
    if (!translated.host_ptr || translated.region != GUEST_REGION_OBJECT ||
        translated.host_ptr != object_backing + 8) {
        fprintf(stderr, "registered object translation failed\n");
        return 1;
    }
    /* An identity-mapped guest stack address is also a valid host address
     * (registration metadata only; this test does not dereference it). */
    uint8_t* identity_host = (uint8_t*)(uintptr_t)UINT64_C(0x600000001000);
    lwk_address_space_reset();
    if (lwk_address_space_register(UINT64_C(0x600000001000),
                                   identity_host, 64,
                                   LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
                                   LWK_REGION_STACK, 5, NULL) != 0 ||
        ptr_classify(UINT64_C(0x600000001010)) != PTR_CLASS_STACK ||
        !ptr_is_host_addressable(UINT64_C(0x600000001010))) {
        fprintf(stderr, "identity-mapped stack host alias failed\n");
        return 1;
    }
    /* A guest string near the end of a small region has less than the 16 KiB
     * maximum bound left; span-based CRT translation must still accept it. */
    {
        char small_buffer[32];
        memset(small_buffer, 0, sizeof(small_buffer));
        memcpy(small_buffer + 24, "ci.dll", 7);
        const uint64_t base = UINT64_C(0xFFFF900000124000);
        lwk_address_space_reset();
        if (lwk_address_space_register(base, small_buffer, sizeof(small_buffer),
                                       LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
                                       LWK_REGION_BUFFER, 6, NULL) != 0) {
            fprintf(stderr, "small string region registration failed\n");
            return 1;
        }
        const char* text = NULL;
        size_t span = 0;
        if (runtime_guest_string_span(base + 24, &text, &span) != 0 ||
            span != 6 || strcmp(text, "ci.dll") != 0 ||
            runtime_strcmp((const char*)(uintptr_t)(base + 24), "ci.dll") != 0) {
            fprintf(stderr, "small-region guest string translation failed\n");
            return 1;
        }
    }
    /* A modeled address space must not impose an artificial 256-region cap:
     * object/pool/section backing grows with normal driver initialization. */
    {
        lwk_address_space_reset();
        for (size_t i = 0; i < 300; ++i) {
            const uint64_t base = UINT64_C(0xFFFF100000000000) +
                                  i * UINT64_C(0x1000);
            if (lwk_address_space_register(base, &backing[0], 1,
                                           LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
                                           LWK_REGION_BUFFER, i, NULL) != 0) {
                fprintf(stderr, "region %zu rejected\n", i);
                return 1;
            }
        }
        if (lwk_address_space_region_count() != 300) {
            fprintf(stderr, "region count=%zu expected 300\n",
                    lwk_address_space_region_count());
            return 1;
        }
    }
    printf("address-space-registry=ok generation=%llu\n",
           (unsigned long long)generation);
    return 0;
}

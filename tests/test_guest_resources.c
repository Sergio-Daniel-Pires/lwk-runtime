#include "runtime/address_space.h"
#include "runtime/guest_resources.h"
#include "nt/guest_module_registry.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef _WIN32
__attribute__((ms_abi))
#endif
void* RtlPcToFileHeader(void* PcValue, void** BaseOfImage);

static int fail(const char* message) {
    fprintf(stderr, "guest-resources: %s\n", message);
    return 1;
}

static int set_environment(const char* name, const char* value) {
#ifdef _WIN32
    return _putenv_s(name, value);
#else
    return setenv(name, value, 1);
#endif
}

int main(void) {
    const uint64_t requested = UINT64_C(0x600000001000);
    const size_t size = 0x4000;
    uint64_t generation = 0;
    uint8_t backing[32] = {0};
    LWK_GUEST_STACK stack = {0};

    if (set_environment("LWK_ADDRESS_MODE", "hybrid") != 0)
        return fail("environment setup failed");
    lwk_address_space_reset();
    if (lwk_guest_stack_create(&stack, requested, size) != 0)
        return fail("stack create failed");
    if (stack.guest_base != requested ||
        stack.reservation_base != requested - 0x1000 || !stack.host_base ||
        stack.size != size || !stack.generation || !stack.registered)
        return fail("stack metadata invalid");

    uint64_t initial_rsp = stack.guest_base + stack.size - 0x100;
    if (lwk_guest_stack_preflight(&stack, initial_rsp, "PRE_DRIVERENTRY") != 0)
        return fail("stack preflight failed");
    uint64_t prepared_rsp = 0;
    LWK_GUEST_RETURN_GATE gate = {0};
    if (lwk_guest_return_gate_create(&gate, UINT64_C(0x620000000000)) != 0 ||
        lwk_guest_stack_prepare_initial(&stack, gate.guest_base,
                                        &prepared_rsp) != 0 ||
        prepared_rsp != stack.initial_rsp || (prepared_rsp & 0xF) != 8 ||
        *(uint64_t*)(uintptr_t)prepared_rsp != gate.guest_base ||
        *(uint16_t*)gate.mapping != UINT16_C(0x0B0F))
        return fail("initial guest frame invalid");
    if (lwk_address_space_check_invariants("PRE_DRIVERENTRY") != 0)
        return fail("address-space invariant check failed");
    if (lwk_address_space_translate_read(stack.guest_base, 1) != stack.host_base ||
        lwk_address_space_translate_read(stack.guest_base + stack.size - 1, 1) !=
            (uint8_t*)stack.host_base + stack.size - 1 ||
        lwk_address_space_translate_read(stack.guest_base + stack.size, 1) != NULL ||
        lwk_address_space_translate_read(stack.guest_base + stack.size - 4, 8) != NULL ||
        lwk_address_space_translate_write(stack.guest_base + stack.size - 8, 8) !=
            (uint8_t*)stack.host_base + stack.size - 8 ||
        lwk_address_space_translate_write(UINT64_MAX - 3, 8) != NULL)
        return fail("stack bounds or overflow translation failed");

    const uint64_t module_bases[] = {
        UINT64_C(0x140000000), UINT64_C(0x180000000),
    };
    const uint64_t continuation_offset = UINT64_C(0x4BE84);
    if (lwk_guest_module_register("test-module-a", module_bases[0], 0x200000) != 0 ||
        lwk_guest_module_register("test-module-b", module_bases[1], 0x200000) != 0)
        return fail("module registration failed");
    void** output = (void**)((uint8_t*)stack.host_base + 0x200);
    for (size_t i = 0; i < sizeof(module_bases) / sizeof(module_bases[0]); ++i) {
        uint64_t base = module_bases[i];
        uint64_t target = base + continuation_offset;
        *output = NULL;
        void* result = RtlPcToFileHeader((void*)(uintptr_t)(base + 0x1000),
                                         (void**)(stack.guest_base + 0x200));
        if ((uint64_t)(uintptr_t)result != base ||
            (uint64_t)(uintptr_t)*output != base ||
            lwk_guest_module_find_base(target) != base)
            return fail("RtlPcToFileHeader or continuation target contract failed");
    }

    if (lwk_address_space_register(UINT64_C(0x700000000000), backing,
                                   sizeof(backing), LWK_REGION_PERM_READ,
                                   LWK_REGION_BUFFER, 1, &generation) != 0)
        return fail("buffer registration failed");
    if (lwk_address_space_translate_read(UINT64_C(0x700000000000), 1) != backing ||
        lwk_address_space_translate_read(UINT64_C(0x70000000001F), 1) != backing + 31 ||
        lwk_address_space_translate_read(UINT64_C(0x700000000020), 1) != NULL ||
        lwk_address_space_translate_read(UINT64_C(0x70000000001C), 8) != NULL ||
        lwk_address_space_translate_write(UINT64_C(0x700000000000), 1) != NULL)
        return fail("generic boundary or permission checks failed");
    if (lwk_address_space_register(UINT64_MAX - 3, backing, 8,
                                   LWK_REGION_PERM_READ, LWK_REGION_BUFFER,
                                   2, NULL) == 0)
        return fail("overflow registration accepted");

    uint8_t* separate_host = malloc(16);
    if (!separate_host) return fail("host backing allocation failed");
    memset(separate_host, 0, 16);
    if (lwk_address_space_register(UINT64_C(0x610000000000), separate_host, 16,
                                   LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
                                   LWK_REGION_BUFFER, 3, NULL) != 0 ||
        lwk_address_space_translate_write(UINT64_C(0x610000000008), 8) !=
            separate_host + 8 ||
        lwk_address_space_check_invariants("SEPARATE_BACKING") != 0) {
        free(separate_host);
        return fail("separate guest/host backing check failed");
    }
    if (lwk_address_space_unregister(UINT64_C(0x610000000000)) != 0 ||
        lwk_address_space_translate_read(UINT64_C(0x610000000000), 1) != NULL) {
        free(separate_host);
        return fail("separate backing lifetime check failed");
    }
    free(separate_host);

    if (lwk_guest_return_gate_destroy(&gate) != 0 ||
        lwk_guest_stack_destroy(&stack) != 0 || stack.registered ||
        lwk_address_space_translate_read(requested, 1) != NULL)
        return fail("stack lifetime cleanup failed");
    printf("guest-resources=ok\n");
    return 0;
}

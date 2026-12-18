#include "nt/cng_stubs.h"
#include "nt/guest_ptr.h"
#include "runtime/address_space.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int test_guest_memory_hash(void) {
    setenv("LWK_ADDRESS_MODE", "hybrid", 1);
    lwk_address_space_reset();
    uint8_t backing[0x1000];
    memset(backing, 0, sizeof(backing));
    const uint64_t guest = UINT64_C(0xFFFF900000200000);
    if (lwk_address_space_register(guest, backing, sizeof(backing),
                                   LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
                                   LWK_REGION_BUFFER, 1, NULL) != 0) {
        printf("FAIL: register guest buffer\n");
        return 1;
    }

    const uint16_t alg[] = {'S', 'H', 'A', '2', '5', '6', 0};
    const uint16_t prop[] = {'H', 'a', 's', 'h', 'D', 'i', 'g', 'e', 's',
                             't', 'L', 'e', 'n', 'g', 't', 'h', 0};
    const uint8_t input[] = {'a', 'b', 'c'};
    memcpy(backing + 0x00, alg, sizeof(alg));
    memcpy(backing + 0x80, prop, sizeof(prop));
    memcpy(backing + 0xd0, input, sizeof(input));

    BCRYPT_ALG_HANDLE alg_handle = NULL;
    NTSTATUS status = BCryptOpenAlgorithmProvider(
        (BCRYPT_ALG_HANDLE*)(uintptr_t)(guest + 0x40),
        (const uint16_t*)(uintptr_t)(guest + 0x00), NULL, 0);
    memcpy(&alg_handle, backing + 0x40, sizeof(alg_handle));
    if (status != STATUS_SUCCESS || !alg_handle) {
        printf("FAIL: guest alg open status=%x\n", (unsigned)status);
        return 1;
    }

    status = BCryptGetProperty(
        (BCRYPT_HANDLE)alg_handle,
        (const uint16_t*)(uintptr_t)(guest + 0x80),
        (unsigned char*)(uintptr_t)(guest + 0xc0),
        4, (ULONG*)(uintptr_t)(guest + 0xc4), 0);
    uint32_t digest_length = 0, result_length = 0;
    memcpy(&digest_length, backing + 0xc0, sizeof(digest_length));
    memcpy(&result_length, backing + 0xc4, sizeof(result_length));
    if (status != STATUS_SUCCESS || digest_length != 32 || result_length != 4) {
        printf("FAIL: guest property status=%x len=%u result=%u\n",
               (unsigned)status, digest_length, result_length);
        return 1;
    }

    BCRYPT_HASH_HANDLE hash_handle = NULL;
    status = BCryptCreateHash(
        alg_handle, (BCRYPT_HASH_HANDLE*)(uintptr_t)(guest + 0x48),
        (unsigned char*)(uintptr_t)(guest + 0x300), 0x100, NULL, 0, 0);
    memcpy(&hash_handle, backing + 0x48, sizeof(hash_handle));
    if (status != STATUS_SUCCESS || !hash_handle) {
        printf("FAIL: guest hash create status=%x\n", (unsigned)status);
        return 1;
    }
    status = BCryptHashData(hash_handle,
                            (unsigned char*)(uintptr_t)(guest + 0xd0),
                            sizeof(input), 0);
    if (status != STATUS_SUCCESS) {
        printf("FAIL: guest hash data status=%x\n", (unsigned)status);
        return 1;
    }
    status = BCryptFinishHash(hash_handle,
                              (unsigned char*)(uintptr_t)(guest + 0x100),
                              32, 0);
    static const uint8_t expected[32] = {
        0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,
        0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
        0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,
        0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad
    };
    if (status != STATUS_SUCCESS ||
        memcmp(backing + 0x100, expected, sizeof(expected)) != 0) {
        printf("FAIL: guest hash finish status=%x\n", (unsigned)status);
        return 1;
    }
    (void)BCryptDestroyHash(hash_handle);
    (void)BCryptCloseAlgorithmProvider(alg_handle, 0);
    return 0;
}

int main(void) {
    unsigned char hash[32] = {0};
    unsigned char signature[64] = {0};
    int failures = 0;
    NTSTATUS status;

    lwk_cng_reset_verify_mode();
    status = BCryptVerifySignature((void*)1, NULL, hash, sizeof(hash),
                                   signature, sizeof(signature), 0);
    if (status != (NTSTATUS)STATUS_NOT_SUPPORTED) failures++;

    lwk_cng_set_verify_mode(LWK_CNG_VERIFY_VALID, STATUS_SUCCESS);
    status = BCryptVerifySignature((void*)1, NULL, hash, sizeof(hash),
                                   signature, sizeof(signature), 0);
    if (status != (NTSTATUS)STATUS_NOT_SUPPORTED) failures++;

    lwk_cng_set_verify_mode(LWK_CNG_VERIFY_INVALID, STATUS_UNSUCCESSFUL);
    status = BCryptVerifySignature((void*)1, NULL, hash, sizeof(hash),
                                   signature, sizeof(signature), 0);
    if (status != (NTSTATUS)STATUS_UNSUCCESSFUL) failures++;

    lwk_cng_set_verify_mode(LWK_CNG_VERIFY_CONFIGURED, STATUS_ACCESS_DENIED);
    status = BCryptVerifySignature((void*)1, NULL, hash, sizeof(hash),
                                   signature, sizeof(signature), 0);
    if (status != (NTSTATUS)STATUS_ACCESS_DENIED) failures++;

    if (failures) {
        printf("FAIL: %d failure(s)\n", failures);
        return 1;
    }
    if (test_guest_memory_hash() != 0) return 1;
    printf("PASS\n");
    return 0;
}

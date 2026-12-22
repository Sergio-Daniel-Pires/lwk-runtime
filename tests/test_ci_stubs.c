#include "nt/ci_stubs.h"
#include "nt/cng_stubs.h"
#include "nt/fs_core.h"
#include "nt/nt_file_defs.h"
#include "nt/object_manager.h"
#include "pe/import_registry.h"
#include "nt/stub_override.h"
#include "runtime/address_space.h"
#include "fixtures/vgc_chain_fixture.h"
#include <openssl/asn1.h>
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pkcs7.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int check_guest_string(uint64_t guest_va, int16_t name_len,
                              const char* expected) {
    if (!guest_va || name_len < 0 ||
        (size_t)name_len != strlen(expected))
        return 0;
    const char* text = lwk_address_space_translate_read(
        guest_va, (size_t)name_len + 1);
    if (!text || memcmp(text, expected, (size_t)name_len + 1) != 0)
        return 0;
    return 1;
}

static int check_member(const LWK_CI_CERT_CHAIN_MEMBER* member,
                        const char* subject, const char* issuer,
                        const unsigned char* der, size_t der_size) {
    if (member->DigestIdentifier != LWK_CI_CALG_SHA256 ||
        member->DigestSize != 32)
        return 0;
    unsigned char digest[32];
    unsigned int digest_len = 0;
    if (EVP_Digest(der, der_size, digest, &digest_len, EVP_sha256(),
                   NULL) != 1 ||
        digest_len != 32)
        return 0;
    if (memcmp(member->DigestBuffer, digest, 32) != 0)
        return 0;
    if (member->Certificate.Size != (int32_t)der_size ||
        !member->Certificate.Data)
        return 0;
    const unsigned char* cert = lwk_address_space_translate_read(
        member->Certificate.Data, der_size);
    if (!cert || memcmp(cert, der, der_size) != 0)
        return 0;
    if (!check_guest_string(member->SubjectName.Name,
                            member->SubjectName.NameLen, subject))
        return 0;
    if (!check_guest_string(member->IssuerName.Name,
                            member->IssuerName.NameLen, issuer))
        return 0;
    return 1;
}

static int test_signed_fixture_chain(const LWK_CI_POLICY_INFO* policy,
                                     const LWK_CI_POLICY_INFO* timestamp) {
    if (policy->StructureSize != sizeof(*policy) ||
        sizeof(*policy) != 48 ||
        policy->VerificationStatus != 0 ||
        policy->Flags != LWK_CI_POLICY_BIT_TRUSTED_ROOT ||
        policy->CertChainInfo == 0 || policy->RevocationTime != 0 ||
        policy->NotBeforeTime != LWK_VGC_CHAIN_NOT_BEFORE ||
        policy->NotAfterTime != LWK_VGC_CHAIN_NOT_AFTER)
        return 0;
    if (timestamp->StructureSize != sizeof(*timestamp) ||
        timestamp->CertChainInfo != 0)
        return 0;

    const LWK_CI_CERT_CHAIN_HEADER* header =
        lwk_address_space_translate_read(policy->CertChainInfo,
                                         sizeof(*header));
    if (!header ||
        header->BufferSize != (int32_t)LWK_CI_CERT_CHAIN_BUFFER_SIZE ||
        header->NumberOfCertChainMembers != 2 ||
        !header->CertChainMembers)
        return 0;
    const LWK_CI_CERT_CHAIN_MEMBER* members =
        lwk_address_space_translate_read(
            header->CertChainMembers,
            2u * sizeof(LWK_CI_CERT_CHAIN_MEMBER));
    if (!members)
        return 0;
    if (!check_member(&members[0], LWK_VGC_CHAIN_LEAF_NAME,
                      LWK_VGC_CHAIN_CA1_NAME, LWK_VGC_CHAIN_LEAF_DER,
                      LWK_VGC_CHAIN_LEAF_DER_SIZE))
        return 0;
    if (!check_member(&members[1], LWK_VGC_CHAIN_CA1_NAME,
                      LWK_VGC_CHAIN_ROOT_NAME,
                      LWK_VGC_CHAIN_INTERMEDIATE_DER,
                      LWK_VGC_CHAIN_INTERMEDIATE_DER_SIZE))
        return 0;
    return 1;
}

static int test_cng_rsa(void) {
    int failures = 0;
    setenv("LWK_ADDRESS_MODE", "hybrid", 1);
    static uint8_t backing[0x4000];
    memset(backing, 0, sizeof(backing));
    const uint64_t guest = UINT64_C(0xFFFF900000800000);
    if (lwk_address_space_register(
            guest, backing, sizeof(backing),
            LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
            LWK_REGION_OBJECT, 1, NULL) != 0)
        return 1;

    static const uint16_t alg_name[] = {'R', 'S', 'A', 0};
    static const uint16_t provider[] = {
        'M', 'i', 'c', 'r', 'o', 's', 'o', 'f', 't', ' ',
        'P', 'r', 'i', 'm', 'i', 't', 'i', 'v', 'e', ' ',
        'P', 'r', 'o', 'v', 'i', 'd', 'e', 'r', 0
    };
    static const uint16_t blob_type[] = {
        'R', 'S', 'A', 'P', 'U', 'B', 'L', 'I', 'C',
        'B', 'L', 'O', 'B', 0
    };
    static const uint16_t prop_name[] = {
        'O', 'b', 'j', 'e', 'c', 't', 'L', 'e', 'n', 'g', 't', 'h', 0
    };
    memcpy(backing + 0x00, alg_name, sizeof(alg_name));
    memcpy(backing + 0x20, provider, sizeof(provider));
    memcpy(backing + 0x80, blob_type, sizeof(blob_type));
    memcpy(backing + 0x120, prop_name, sizeof(prop_name));
    memcpy(backing + 0x600, "test rsa payload", 16);

    BCRYPT_ALG_HANDLE alg_handle = NULL;
    NTSTATUS status = BCryptOpenAlgorithmProvider(
        (BCRYPT_ALG_HANDLE*)(uintptr_t)(guest + 0x100),
        (const uint16_t*)(uintptr_t)(guest + 0x00),
        (const uint16_t*)(uintptr_t)(guest + 0x20), 0);
    memcpy(&alg_handle, backing + 0x100, sizeof(alg_handle));
    if (status != STATUS_SUCCESS || !alg_handle) {
        fprintf(stderr, "[TEST_DIAG] BCryptOpenAlgorithmProvider status=0x%x handle=%p\n", (unsigned)status, alg_handle);
        failures++;
    }

    uint32_t object_length = 0;
    uint32_t result_length = 0;
    if (status == STATUS_SUCCESS) {
        status = BCryptGetProperty(
            (BCRYPT_HANDLE)alg_handle,
            (const uint16_t*)(uintptr_t)(guest + 0x120),
            (unsigned char*)(uintptr_t)(guest + 0x140),
            4, (ULONG*)(uintptr_t)(guest + 0x144), 0);
        memcpy(&object_length, backing + 0x140, sizeof(object_length));
        memcpy(&result_length, backing + 0x144, sizeof(result_length));
        if (status != STATUS_SUCCESS || object_length == 0 ||
            result_length != 4) {
            fprintf(stderr, "[TEST_DIAG] CNG GetProperty status=0x%x len=%u result=%u\n",
                    (unsigned)status, object_length, result_length);
            failures++;
        }
    }

    RSA* rsa = RSA_new();
    BIGNUM* e = BN_new();
    if (!rsa || !e || BN_set_word(e, RSA_F4) != 1 ||
        RSA_generate_key_ex(rsa, 1024, e, NULL) != 1) {
        fprintf(stderr, "[TEST_DIAG] RSA key generation failed rsa=%p e=%p\n", (void*)rsa, (void*)e);
        failures++;
    } else {
        const BIGNUM* n = NULL;
        const BIGNUM* exp = NULL;
        RSA_get0_key(rsa, &n, &exp, NULL);
        int exp_len = BN_num_bytes(exp);
        int mod_len = BN_num_bytes(n);
        size_t blob_len = 24u + (size_t)exp_len + (size_t)mod_len;
        uint8_t* blob = (uint8_t*)calloc(1, blob_len);
        if (!blob || blob_len > 0x400) {
            fprintf(stderr, "[TEST_DIAG] CNG blob alloc len=%zu\n", blob_len);
            failures++;
        } else {
            uint32_t magic = 0x31415352u;
            uint32_t bit_length = 1024u;
            uint32_t cb_exp = (uint32_t)exp_len;
            uint32_t cb_mod = (uint32_t)mod_len;
            uint32_t zero = 0;
            memcpy(blob + 0x00, &magic, 4);
            memcpy(blob + 0x04, &bit_length, 4);
            memcpy(blob + 0x08, &cb_exp, 4);
            memcpy(blob + 0x0C, &cb_mod, 4);
            memcpy(blob + 0x10, &zero, 4);
            memcpy(blob + 0x14, &zero, 4);
            BN_bn2bin(exp, blob + 24);
            BN_bn2bin(n, blob + 24 + exp_len);
            memcpy(backing + 0x200, blob, blob_len);

            unsigned char hash[32];
            unsigned int hash_len = 0;
            unsigned char signature[256];
            unsigned int sig_len = sizeof(signature);
            if (EVP_Digest("test rsa payload", 16, hash, &hash_len,
                           EVP_sha256(), NULL) != 1 ||
                hash_len != 32 ||
                RSA_sign(NID_sha256, hash, (unsigned int)hash_len,
                         signature, &sig_len, rsa) != 1 ||
                sig_len > sizeof(signature) ||
                sig_len > 0x200) {
                fprintf(stderr, "[TEST_DIAG] CNG sign failed hash_len=%u sig_len=%u\n", hash_len, sig_len);
                failures++;
            } else {
                memcpy(backing + 0x700, hash, sizeof(hash));
                memcpy(backing + 0x800, signature, sig_len);

                BCRYPT_KEY_HANDLE key_handle = NULL;
                status = BCryptImportKeyPair(
                    alg_handle, NULL,
                    (const uint16_t*)(uintptr_t)(guest + 0x80),
                    (BCRYPT_KEY_HANDLE*)(uintptr_t)(guest + 0x108),
                    (unsigned char*)(uintptr_t)(guest + 0x200),
                    (ULONG)blob_len, 0);
                memcpy(&key_handle, backing + 0x108, sizeof(key_handle));
                if (status != STATUS_SUCCESS || !key_handle) {
                    fprintf(stderr, "[TEST_DIAG] CNG ImportKeyPair status=0x%x handle=%p\n",
                            (unsigned)status, key_handle);
                    failures++;
                }
                if (status == STATUS_SUCCESS) {
                    status = BCryptVerifySignature(
                        key_handle, NULL,
                        (unsigned char*)(uintptr_t)(guest + 0x700),
                        (ULONG)hash_len,
                        (unsigned char*)(uintptr_t)(guest + 0x800),
                        (ULONG)sig_len, 0);
                    if (status != STATUS_SUCCESS) {
                        fprintf(stderr, "[TEST_DIAG] CNG Verify valid status=0x%x\n", (unsigned)status);
                        failures++;
                    }

                    backing[0x800] ^= 0x01;
                    status = BCryptVerifySignature(
                        key_handle, NULL,
                        (unsigned char*)(uintptr_t)(guest + 0x700),
                        (ULONG)hash_len,
                        (unsigned char*)(uintptr_t)(guest + 0x800),
                        (ULONG)sig_len, 0);
                    if (status != STATUS_UNSUCCESSFUL) {
                        fprintf(stderr, "[TEST_DIAG] CNG Verify flipped status=0x%x\n", (unsigned)status);
                        failures++;
                    }

                    uint8_t bad_magic = 0;
                    memcpy(&bad_magic, backing + 0x200, 1);
                    bad_magic ^= 0x01;
                    memcpy(backing + 0x200, &bad_magic, 1);
                    BCRYPT_KEY_HANDLE bad_key = NULL;
                    status = BCryptImportKeyPair(
                        alg_handle, NULL,
                        (const uint16_t*)(uintptr_t)(guest + 0x80),
                        (BCRYPT_KEY_HANDLE*)(uintptr_t)(guest + 0x110),
                        (unsigned char*)(uintptr_t)(guest + 0x200),
                        (ULONG)blob_len, 0);
                    memcpy(&bad_key, backing + 0x110, sizeof(bad_key));
                    if (status == STATUS_SUCCESS && bad_key) {
                        status = BCryptVerifySignature(
                            bad_key, NULL,
                            (unsigned char*)(uintptr_t)(guest + 0x700),
                            (ULONG)hash_len,
                            (unsigned char*)(uintptr_t)(guest + 0x800),
                            (ULONG)sig_len, 0);
                        if (status == STATUS_SUCCESS) {
                            fprintf(stderr, "[TEST_DIAG] CNG Verify badmagic unexpectedly success\n");
                            failures++;
                        }
                    } else {
                        fprintf(stderr, "[TEST_DIAG] CNG Import badmagic status=0x%x handle=%p\n",
                                (unsigned)status, bad_key);
                        failures++;
                    }
                }
            }
        }
        free(blob);
    }
    if (rsa) RSA_free(rsa);
    if (e) BN_free(e);
    if (alg_handle)
        (void)BCryptCloseAlgorithmProvider(alg_handle, 0);
    (void)lwk_address_space_unregister(guest);
    return failures;
}

static void test_write_u16(uint8_t* p, uint16_t value) {
    p[0] = (uint8_t)(value & 0xFFu);
    p[1] = (uint8_t)((value >> 8) & 0xFFu);
}

static void test_write_u32(uint8_t* p, uint32_t value) {
    p[0] = (uint8_t)(value & 0xFFu);
    p[1] = (uint8_t)((value >> 8) & 0xFFu);
    p[2] = (uint8_t)((value >> 16) & 0xFFu);
    p[3] = (uint8_t)((value >> 24) & 0xFFu);
}

static void test_write_u64(uint8_t* p, uint64_t value) {
    test_write_u32(p, (uint32_t)value);
    test_write_u32(p + 4, (uint32_t)(value >> 32));
}

/* Build a compact PKCS#7 SignedData container around real X.509 DER certs
 * (the OpenSSL degenerate form used by crl2pkcs7; no private key needed). */
static uint8_t* test_build_compact_pkcs7(const uint8_t* const* ders,
                                         const size_t* sizes, size_t count,
                                         size_t* out_size) {
    if (!ders || !sizes || !count || !out_size) return NULL;
    PKCS7* p7 = PKCS7_new();
    if (!p7) return NULL;
    if (PKCS7_set_type(p7, NID_pkcs7_signed) != 1 ||
        PKCS7_content_new(p7, NID_pkcs7_data) != 1) {
        PKCS7_free(p7);
        return NULL;
    }
    for (size_t i = 0; i < count; ++i) {
        const unsigned char* cursor = ders[i];
        X509* cert = d2i_X509(NULL, &cursor, (long)sizes[i]);
        if (!cert) {
            PKCS7_free(p7);
            return NULL;
        }
        if (PKCS7_add_certificate(p7, cert) != 1) {
            X509_free(cert);
            PKCS7_free(p7);
            return NULL;
        }
    }
    unsigned char* der = NULL;
    const int length = i2d_PKCS7(p7, &der);
    PKCS7_free(p7);
    if (length <= 0 || !der) return NULL;
    uint8_t* copy = (uint8_t*)malloc((size_t)length);
    if (copy) {
        memcpy(copy, der, (size_t)length);
        *out_size = (size_t)length;
    }
    OPENSSL_free(der);
    return copy;
}

/* Build a minimal PE32+ image with one raw section and a WIN_CERTIFICATE
 * PKCS#7 table in the Security data directory. */
static uint8_t* test_build_signed_pe(const uint8_t* pkcs7,
                                     size_t pkcs7_size, size_t* out_size) {
    if (!pkcs7 || !pkcs7_size || !out_size ||
        pkcs7_size > (size_t)UINT32_MAX - 32u)
        return NULL;
    const size_t cert_length = 8u + pkcs7_size;
    const size_t cert_aligned = (cert_length + 7u) & ~(size_t)7u;
    const size_t cert_offset = 0x400u;
    const size_t total_size = cert_offset + cert_aligned;
    uint8_t* image = (uint8_t*)calloc(1, total_size);
    if (!image) return NULL;

    image[0] = 'M';
    image[1] = 'Z';
    const uint32_t pe_offset = 0x80u;
    test_write_u32(image + 0x3c, pe_offset);
    memcpy(image + pe_offset, "PE\0\0", 4);
    test_write_u16(image + pe_offset + 4, 0x8664u); /* AMD64 */
    test_write_u16(image + pe_offset + 6, 1u);       /* sections */
    test_write_u32(image + pe_offset + 8, 0x66112233u);
    test_write_u16(image + pe_offset + 20, 0xf0u);   /* optional size */
    test_write_u16(image + pe_offset + 22, 0x0022u);

    const size_t optional = pe_offset + 24u;
    test_write_u16(image + optional, 0x20bu);        /* PE32+ */
    test_write_u32(image + optional + 0x10, 0x1000u); /* entry point */
    test_write_u64(image + optional + 0x18, UINT64_C(0x140000000));
    test_write_u32(image + optional + 0x20, 0x1000u);
    test_write_u32(image + optional + 0x24, 0x200u);
    test_write_u32(image + optional + 0x38, 0x2000u);
    test_write_u32(image + optional + 0x3c, 0x200u); /* headers */
    test_write_u32(image + optional + 0x40, 0x11223344u); /* checksum */
    test_write_u32(image + optional + 0x6c, 16u);    /* rva count */

    const size_t directories = optional + 0x70u;
    test_write_u32(image + directories + 0x20u, (uint32_t)cert_offset);
    test_write_u32(image + directories + 0x24u, (uint32_t)cert_aligned);

    const size_t section_header = optional + 0xf0u;
    memcpy(image + section_header, ".text\0\0\0", 8);
    test_write_u32(image + section_header + 8, 0x200u);
    test_write_u32(image + section_header + 12, 0x1000u);
    test_write_u32(image + section_header + 16, 0x200u);
    test_write_u32(image + section_header + 20, 0x200u);
    test_write_u32(image + section_header + 36, 0x60000020u);
    for (size_t i = 0; i < 0x200u; ++i)
        image[0x200u + i] = (uint8_t)(i * 37u + 11u);

    uint8_t* cert = image + cert_offset;
    test_write_u32(cert, (uint32_t)cert_length);
    test_write_u16(cert + 4, 0x0200u);
    test_write_u16(cert + 6, 0x0002u);
    memcpy(cert + 8, pkcs7, pkcs7_size);
    *out_size = total_size;
    return image;
}

static int test_expected_pe_authentihash(const uint8_t* image,
                                         uint8_t expected[32]) {
    /* Layout of test_build_signed_pe: checksum at 0xd8, security directory
     * entry at 0x128, SizeOfHeaders 0x200, one raw section 0x200..0x400. */
    static const size_t segments[3][2] = {
        { 0x000u, 0x0d8u }, { 0x0dcu, 0x128u }, { 0x130u, 0x400u }
    };
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) return 0;
    int ok = EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1;
    for (size_t i = 0; ok && i < 3; ++i)
        ok = EVP_DigestUpdate(ctx, image + segments[i][0],
                              segments[i][1] - segments[i][0]) == 1;
    unsigned int length = 0;
    if (ok) ok = EVP_DigestFinal_ex(ctx, expected, &length) == 1 &&
                 length == 32;
    EVP_MD_CTX_free(ctx);
    return ok;
}

static int test_validate_image(const char* path, const uint8_t* image,
                               size_t image_size,
                               LWK_CI_POLICY_INFO* policy,
                               LWK_CI_POLICY_INFO* timestamp_policy,
                               uint8_t digest_out[64],
                               uint32_t* digest_size_out,
                               uint32_t* digest_identifier_out,
                               uint64_t* signing_time_out) {
    if (lwk_fs_register_image_utf8(path, image, image_size) != STATUS_SUCCESS)
        return 0;
    if (lwk_fs_set_signature_valid_utf8(path, 1) != STATUS_SUCCESS)
        return 0;
    LWK_NT_PATH nt_path;
    if (lwk_nt_path_from_utf8(path, &nt_path) != STATUS_SUCCESS) return 0;
    LWK_RESOLVED_PATH resolved;
    memset(&resolved, 0, sizeof(resolved));
    if (lwk_nt_path_resolve(&nt_path, NULL, 0, &resolved) != STATUS_SUCCESS) {
        lwk_nt_path_free(&nt_path);
        return 0;
    }
    lwk_nt_path_free(&nt_path);
    LWK_FS_OPEN_REQUEST request;
    memset(&request, 0, sizeof(request));
    request.path = &resolved;
    request.desired_access = LWK_GENERIC_READ;
    request.share_access = LWK_FILE_SHARE_READ;
    request.disposition = LWK_DISP_OPEN;
    request.case_insensitive = 1;
    LWK_FS_OPEN_RESULT result;
    memset(&result, 0, sizeof(result));
    NTSTATUS status = lwk_fs_open(&request, &result);
    lwk_nt_resolved_free(&resolved);
    if (status != STATUS_SUCCESS || !result.open) return 0;

    uint64_t signing_time_value = 0xDEADBEEFDEADBEEFULL;
    const uint64_t signing_time_guest = UINT64_C(0xFFFF900000710000);
    if (lwk_address_space_register(
            signing_time_guest, &signing_time_value,
            sizeof(signing_time_value),
            LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
            LWK_REGION_OBJECT, 0, NULL) != 0) {
        lwk_fs_close(result.open);
        lwk_fs_release(result.open);
        return 0;
    }
    memset(policy, 0xCC, sizeof(*policy));
    memset(timestamp_policy, 0xCC, sizeof(*timestamp_policy));
    memset(digest_out, 0xA5, 64);
    *digest_size_out = 64;
    *digest_identifier_out = 0;
    status = CiValidateFileObject(
        (void*)(uintptr_t)result.open->guest_object_va,
        0x20, 0, policy, timestamp_policy, signing_time_guest,
        digest_out, digest_size_out, digest_identifier_out);
    *signing_time_out = signing_time_value;
    (void)lwk_address_space_unregister(signing_time_guest);
    lwk_fs_close(result.open);
    lwk_fs_release(result.open);
    (void)status;
    return NT_SUCCESS(status);
}

static int test_real_authenticode(void) {
    int failures = 0;
    setenv("LWK_ADDRESS_MODE", "hybrid", 1);
    lwk_ci_set_authenticode_pkcs7(NULL, 0);

    const uint8_t* ders[2] = {
        LWK_VGC_CHAIN_LEAF_DER, LWK_VGC_CHAIN_INTERMEDIATE_DER
    };
    const size_t der_sizes[2] = {
        LWK_VGC_CHAIN_LEAF_DER_SIZE,
        LWK_VGC_CHAIN_INTERMEDIATE_DER_SIZE
    };
    size_t compact_size = 0;
    uint8_t* compact = test_build_compact_pkcs7(
        ders, der_sizes, 2, &compact_size);
    if (!compact) {
        fprintf(stderr, "[TEST_DIAG] compact PKCS7 build failed\n");
        return 1;
    }
    size_t pe_size = 0;
    uint8_t* pe = test_build_signed_pe(compact, compact_size, &pe_size);
    if (!pe) {
        fprintf(stderr, "[TEST_DIAG] synthetic signed PE build failed\n");
        free(compact);
        return 1;
    }

    LWK_CI_POLICY_INFO policy, timestamp_policy;
    uint8_t digest[64];
    uint32_t digest_size = 0, digest_identifier = 0;
    uint64_t signing_time = 0;
    const char* pe_path = "\\SystemRoot\\System32\\auth_pe_compact.exe";
    int ok = test_validate_image(pe_path, pe, pe_size, &policy,
                                 &timestamp_policy, digest, &digest_size,
                                 &digest_identifier, &signing_time);
    if (!ok || digest_size != 32 ||
        digest_identifier != LWK_CI_CALG_SHA256 ||
        signing_time != LWK_VGC_CHAIN_NOT_BEFORE ||
        !test_signed_fixture_chain(&policy, &timestamp_policy)) {
        fprintf(stderr,
                "[TEST_DIAG] compact signed PE validation failed ok=%d"
                " ds=%u id=0x%x st=0x%llx\n",
                ok, digest_size, digest_identifier,
                (unsigned long long)signing_time);
        failures++;
    }
    uint8_t expected_digest[32];
    if (!test_expected_pe_authentihash(pe, expected_digest) ||
        memcmp(digest, expected_digest, 32) != 0) {
        fprintf(stderr, "[TEST_DIAG] PE Authenticode digest mismatch\n");
        failures++;
    }
    lwk_fs_reset();

    /* Explicit PKCS#7 override drives a signed image without a PE table. */
    static const uint8_t synth_image[] = "RIOT-OVERRIDE-SYNTHETIC";
    if (lwk_ci_set_authenticode_pkcs7(compact, compact_size) != 0) {
        fprintf(stderr, "[TEST_DIAG] set override rejected valid PKCS7\n");
        failures++;
    }
    const char* synth_path = "\\SystemRoot\\System32\\auth_override.exe";
    ok = test_validate_image(synth_path, synth_image, sizeof(synth_image) - 1,
                             &policy, &timestamp_policy, digest,
                             &digest_size, &digest_identifier, &signing_time);
    uint8_t expected_raw[32];
    unsigned int expected_raw_len = 0;
    if (!ok || digest_size != 32 ||
        digest_identifier != LWK_CI_CALG_SHA256 ||
        signing_time != LWK_VGC_CHAIN_NOT_BEFORE ||
        !test_signed_fixture_chain(&policy, &timestamp_policy) ||
        EVP_Digest(synth_image, sizeof(synth_image) - 1, expected_raw,
                   &expected_raw_len, EVP_sha256(), NULL) != 1 ||
        expected_raw_len != 32 ||
        memcmp(digest, expected_raw, 32) != 0) {
        fprintf(stderr, "[TEST_DIAG] override PKCS7 validation failed\n");
        failures++;
    }
    lwk_fs_reset();

    /* One-cert override on synth image, while PE cert table still wins. */
    size_t leaf_p7_size = 0;
    uint8_t* leaf_p7 = test_build_compact_pkcs7(
        ders, der_sizes, 1, &leaf_p7_size);
    if (!leaf_p7 ||
        lwk_ci_set_authenticode_pkcs7(leaf_p7, leaf_p7_size) != 0) {
        fprintf(stderr, "[TEST_DIAG] leaf-only PKCS7 override failed\n");
        failures++;
    } else {
        ok = test_validate_image(synth_path, synth_image,
                                 sizeof(synth_image) - 1, &policy,
                                 &timestamp_policy, digest, &digest_size,
                                 &digest_identifier, &signing_time);
        const LWK_CI_CERT_CHAIN_HEADER* header = ok
            ? (const LWK_CI_CERT_CHAIN_HEADER*)
                  lwk_address_space_translate_read(
                      policy.CertChainInfo,
                      sizeof(LWK_CI_CERT_CHAIN_HEADER))
            : NULL;
        if (!ok || !header ||
            header->NumberOfCertChainMembers != 1 ||
            header->BufferSize !=
                (int32_t)LWK_CI_CERT_CHAIN_BUFFER_SIZE) {
            fprintf(stderr, "[TEST_DIAG] leaf-only override chain mismatch\n");
            failures++;
        } else {
            const LWK_CI_CERT_CHAIN_MEMBER* member =
                (const LWK_CI_CERT_CHAIN_MEMBER*)
                    lwk_address_space_translate_read(
                        header->CertChainMembers,
                        sizeof(LWK_CI_CERT_CHAIN_MEMBER));
            if (!member ||
                !check_member(member, LWK_VGC_CHAIN_LEAF_NAME,
                              LWK_VGC_CHAIN_CA1_NAME,
                              LWK_VGC_CHAIN_LEAF_DER,
                              LWK_VGC_CHAIN_LEAF_DER_SIZE)) {
                fprintf(stderr, "[TEST_DIAG] leaf-only override member bad\n");
                failures++;
            }
        }
        lwk_fs_reset();

        /* Real PE certificate table (2 certs) must take precedence. */
        ok = test_validate_image(pe_path, pe, pe_size, &policy,
                                 &timestamp_policy, digest, &digest_size,
                                 &digest_identifier, &signing_time);
        if (!ok || !test_signed_fixture_chain(&policy, &timestamp_policy)) {
            fprintf(stderr, "[TEST_DIAG] PE table did not override PKCS7\n");
            failures++;
        }
        lwk_fs_reset();
    }
    free(leaf_p7);

    uint8_t invalid_p7[16];
    memset(invalid_p7, 0x5A, sizeof(invalid_p7));
    if (lwk_ci_set_authenticode_pkcs7(invalid_p7, sizeof(invalid_p7)) == 0) {
        fprintf(stderr, "[TEST_DIAG] invalid PKCS7 was accepted\n");
        failures++;
    }
    if (lwk_ci_set_authenticode_pkcs7(NULL, 0) != 0) {
        fprintf(stderr, "[TEST_DIAG] clearing PKCS7 override failed\n");
        failures++;
    }
    /* Without override, a table-less synthetic image falls back to fixture. */
    ok = test_validate_image(synth_path, synth_image, sizeof(synth_image) - 1,
                             &policy, &timestamp_policy, digest, &digest_size,
                             &digest_identifier, &signing_time);
    if (!ok || !test_signed_fixture_chain(&policy, &timestamp_policy)) {
        fprintf(stderr, "[TEST_DIAG] fixture fallback failed\n");
        failures++;
    }
    lwk_fs_reset();

    /* Optional: exercise the full real vgc.exe PKCS#7 extracted container. */
    const char* real_path = getenv("LWK_VGC_PKCS7");
    if (!real_path || !*real_path)
        real_path = "/tmp/opencode/sa_classifier/vgc_pkcs7.der";
    FILE* real_file = fopen(real_path, "rb");
    if (real_file) {
        if (fseek(real_file, 0, SEEK_END) == 0) {
            long real_size = ftell(real_file);
            if (real_size > 0 && fseek(real_file, 0, SEEK_SET) == 0) {
                uint8_t* real_p7 = (uint8_t*)malloc((size_t)real_size);
                if (real_p7 &&
                    fread(real_p7, 1, (size_t)real_size, real_file) ==
                        (size_t)real_size) {
                    if (lwk_ci_set_authenticode_pkcs7(
                            real_p7, (size_t)real_size) != 0) {
                        fprintf(stderr,
                                "[TEST_DIAG] real vgc PKCS7 parse failed\n");
                        failures++;
                    } else {
                        size_t real_pe_size = 0;
                        uint8_t* real_pe = test_build_signed_pe(
                            real_p7, (size_t)real_size, &real_pe_size);
                        if (!real_pe) {
                            fprintf(stderr,
                                    "[TEST_DIAG] real vgc signed PE build failed\n");
                            failures++;
                        } else {
                            ok = test_validate_image(
                                pe_path, real_pe, real_pe_size, &policy,
                                &timestamp_policy, digest, &digest_size,
                                &digest_identifier, &signing_time);
                            uint8_t real_expected[32];
                            if (!ok || digest_size != 32 ||
                                digest_identifier != LWK_CI_CALG_SHA256 ||
                                !test_signed_fixture_chain(
                                    &policy, &timestamp_policy) ||
                                !test_expected_pe_authentihash(
                                    real_pe, real_expected) ||
                                memcmp(digest, real_expected, 32) != 0) {
                                fprintf(stderr,
                                        "[TEST_DIAG] real vgc PKCS7 PE validation failed\n");
                                failures++;
                            }
                            lwk_fs_reset();
                            free(real_pe);
                        }
                    }
                    lwk_ci_set_authenticode_pkcs7(NULL, 0);
                }
                free(real_p7);
            }
        }
        fclose(real_file);
        printf("real_vgc_pkcs7=checked\n");
    } else {
        printf("real_vgc_pkcs7=skipped (compact real-cert PKCS7 used)\n");
    }
    lwk_ci_set_authenticode_pkcs7(NULL, 0);

    free(pe);
    free(compact);
    return failures;
}

int main(void) {
    int failures = 0;
    unsigned char digest[32] = {0};
    unsigned char cert[8] = {0};
    LWK_CI_POLICY_INFO policy;
    LWK_CI_POLICY_INFO timestamp_policy;
    uint32_t signer_size = 0xDEADBEEF;

    memset(&policy, 0xCC, sizeof(policy));
    memset(&timestamp_policy, 0xCC, sizeof(timestamp_policy));
    lwk_stub_override_reset();

    NTSTATUS status = CiCheckSignedFile(
        digest, sizeof(digest), 0x800C, cert, sizeof(cert),
        &policy, 0, &timestamp_policy);
    if (status != STATUS_INVALID_IMAGE_HASH) failures++;
    if (policy.StructureSize != sizeof(policy)) failures++;
    if (policy.VerificationStatus != 0 || policy.CertChainInfo != 0) failures++;
    if (timestamp_policy.StructureSize != sizeof(timestamp_policy)) failures++;
    (void)signer_size;

    CiFreePolicyInfo(&policy);
    static const LWK_CI_POLICY_INFO zero = {0};
    if (memcmp(&policy, &zero, sizeof(policy)) != 0) failures++;

    uint64_t handle = 0xDEADBEEF;
    memset(&policy, 0xCC, sizeof(policy));
    status = CiVerifyHashInCatalog(digest, sizeof(digest), 0x800C, 0, 0, 0,
                                   &handle, NULL, 0, &policy);
    if (status != STATUS_INVALID_IMAGE_HASH) failures++;
    if (handle != 0) failures++;
    if (policy.StructureSize != sizeof(policy)) failures++;
    if (policy.VerificationStatus != 0) failures++;

    uint32_t digest_size = 0xDEADBEEF;
    uint32_t digest_identifier = 0xDEADBEEF;
    memset(&policy, 0xCC, sizeof(policy));
    memset(&timestamp_policy, 0xCC, sizeof(timestamp_policy));
    status = CiValidateFileObject(NULL, 0, 0, &policy, &timestamp_policy, 0,
                                  digest, &digest_size, &digest_identifier);
    if (status != STATUS_INVALID_IMAGE_HASH) failures++;
    if (policy.StructureSize != sizeof(policy)) failures++;
    if (timestamp_policy.StructureSize != sizeof(timestamp_policy)) failures++;
    if (policy.CertChainInfo != 0) failures++;
    if (digest_size != 0 || digest_identifier != 0) failures++;

    const IMPORT_REGISTRY_ENTRY* e =
        import_registry_lookup("ci.dll", "CiCheckSignedFile");
    if (!e || !e->Address || e->Kind != IMPORT_STUB_IMPLEMENTED) failures++;
    if (!import_registry_has_module("ci.dll")) failures++;

    /* A file whose modeled Authenticode signature validates is accepted and
     * yields the SHA-256 digest outputs expected by modeled callers. */
    setenv("LWK_ADDRESS_MODE", "hybrid", 1);
    lwk_address_space_reset();
    lwk_object_manager_init();
    lwk_fs_reset();
    static const uint8_t signed_image[] = "RIOTTEST-SIGNED-IMAGE";
    status = lwk_fs_register_image_utf8(
        "\\SystemRoot\\System32\\vgc.exe", signed_image,
        sizeof(signed_image) - 1);
    if (status != STATUS_SUCCESS) failures++;
    status = lwk_fs_set_signature_valid_utf8(
        "\\SystemRoot\\System32\\vgc.exe", 1);
    if (status != STATUS_SUCCESS) failures++;
    LWK_NT_PATH path;
    if (lwk_nt_path_from_utf8("\\SystemRoot\\System32\\vgc.exe",
                              &path) != STATUS_SUCCESS)
        failures++;
    LWK_RESOLVED_PATH resolved;
    memset(&resolved, 0, sizeof(resolved));
    if (lwk_nt_path_resolve(&path, NULL, 0, &resolved) != STATUS_SUCCESS)
        failures++;
    lwk_nt_path_free(&path);
    LWK_FS_OPEN_REQUEST request;
    memset(&request, 0, sizeof(request));
    request.path = &resolved;
    request.desired_access = LWK_GENERIC_READ;
    request.share_access = LWK_FILE_SHARE_READ;
    request.disposition = LWK_DISP_OPEN;
    request.case_insensitive = 1;
    LWK_FS_OPEN_RESULT result;
    memset(&result, 0, sizeof(result));
    status = lwk_fs_open(&request, &result);
    lwk_nt_resolved_free(&resolved);
    if (status != STATUS_SUCCESS || !result.open ||
        !result.open->guest_object_va)
        failures++;

    uint64_t signing_time_value = 0xDEADBEEF;
    const uint64_t signing_time_guest = UINT64_C(0xFFFF900000700000);
    if (lwk_address_space_register(
            signing_time_guest, &signing_time_value,
            sizeof(signing_time_value),
            LWK_REGION_PERM_READ | LWK_REGION_PERM_WRITE,
            LWK_REGION_OBJECT, 0, NULL) != 0)
        failures++;

    uint8_t digest_out[64];
    memset(digest_out, 0xA5, sizeof(digest_out));
    memset(&policy, 0xCC, sizeof(policy));
    memset(&timestamp_policy, 0xCC, sizeof(timestamp_policy));
    uint32_t signed_digest_size = 64;
    uint32_t signed_digest_identifier = 0;
    status = CiValidateFileObject(
        (void*)(uintptr_t)(result.open ? result.open->guest_object_va : 0),
        0x20, 0, &policy, &timestamp_policy, signing_time_guest, digest_out,
        &signed_digest_size, &signed_digest_identifier);
    if (status != STATUS_SUCCESS) failures++;
    if (signed_digest_size != 32 ||
        signed_digest_identifier != LWK_CI_CALG_SHA256)
        failures++;
    if (signing_time_value != LWK_VGC_CHAIN_NOT_BEFORE) failures++;
    unsigned expected_size = 0;
    uint8_t expected_digest[32];
    EVP_Digest(signed_image, sizeof(signed_image) - 1, expected_digest,
               &expected_size, EVP_sha256(), NULL);
    if (expected_size != 32 ||
        memcmp(digest_out, expected_digest, 32) != 0)
        failures++;
    if (policy.StructureSize != sizeof(policy) ||
        timestamp_policy.StructureSize != sizeof(timestamp_policy))
        failures++;
    if (!test_signed_fixture_chain(&policy, &timestamp_policy)) {
        fprintf(stderr, "[TEST_DIAG] signed fixture chain check failed\n");
        failures++;
    }

    /* Same file without the modeled valid signature remains rejected. */
    status = lwk_fs_set_signature_valid_utf8(
        "\\SystemRoot\\System32\\vgc.exe", 0);
    if (status != STATUS_SUCCESS) failures++;
    memset(digest_out, 0xA5, sizeof(digest_out));
    signed_digest_size = 64;
    signed_digest_identifier = 0xDEADBEEF;
    status = CiValidateFileObject(
        (void*)(uintptr_t)(result.open ? result.open->guest_object_va : 0),
        0x20, 0, &policy, &timestamp_policy, 0, digest_out,
        &signed_digest_size, &signed_digest_identifier);
    if (status != STATUS_INVALID_IMAGE_HASH) failures++;
    if (signed_digest_size != 0 || signed_digest_identifier != 0) failures++;
    if (policy.StructureSize != sizeof(policy) ||
        policy.CertChainInfo != 0) failures++;
    if (lwk_fs_set_signature_valid_utf8("\\missing.sys", 1) !=
        STATUS_OBJECT_NAME_NOT_FOUND)
        failures++;
    if (result.open) {
        lwk_fs_close(result.open);
        lwk_fs_release(result.open);
    }
    lwk_fs_reset();
    (void)lwk_address_space_unregister(signing_time_guest);

    failures += test_real_authenticode();
    failures += test_cng_rsa();

    if (failures) {
        printf("FAIL: %d failure(s)\n", failures);
        return 1;
    }
    printf("PASS\n");
    return 0;
}

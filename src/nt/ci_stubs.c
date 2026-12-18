#include "nt/ci_stubs.h"
#include "nt/fs_core.h"
#include "nt/guest_ptr.h"
#include "nt/runtime_trace.h"
#include "nt/runtime_event_trace.h"
#include "nt/stub_override.h"
#include "driver/driver_entry_env.h"
#include "driver/log.h"
#include "runtime/address_space.h"
#include "../../tests/fixtures/vgc_chain_fixture.h"
#include <inttypes.h>
#include <openssl/evp.h>
#include <stdlib.h>
#include <string.h>

_Static_assert(sizeof(LWK_CI_POLICY_INFO) == 48,
               "ci policy_info must match Windows PolicyInfo layout");
_Static_assert(LWK_VGC_CHAIN_LEAF_DER_SIZE <= 0x800u,
               "leaf DER must fit before intermediate DER offset");
_Static_assert(LWK_VGC_CHAIN_INTERMEDIATE_DER_SIZE <= 0x1000u,
               "intermediate DER must fit in chain buffer");

static LWK_GUEST_OBJECT g_vgc_chain;
static int g_vgc_chain_ready;

static void ci_write_optional(void* guest, const void* src, size_t size) {
    if (guest && size)
        (void)guest_ptr_write((uint64_t)(uintptr_t)guest, src, size);
}

static void ci_write_policy_info(void* guest) {
    if (!guest) return;
    LWK_CI_POLICY_INFO info;
    memset(&info, 0, sizeof(info));
    info.StructureSize = sizeof(info);
    ci_write_optional(guest, &info, sizeof(info));
}

static void ci_write_signed_policy_info(void* guest, uint64_t chain_va) {
    if (!guest) return;
    LWK_CI_POLICY_INFO info;
    memset(&info, 0, sizeof(info));
    info.StructureSize = sizeof(info);
    info.CertChainInfo = chain_va;
    info.RevocationTime = 0;
    info.NotBeforeTime = LWK_VGC_CHAIN_NOT_BEFORE;
    info.NotAfterTime = LWK_VGC_CHAIN_NOT_AFTER;
    ci_write_optional(guest, &info, sizeof(info));
}

static int ci_vgc_chain_region_valid(void) {
    if (!g_vgc_chain_ready || !g_vgc_chain.guest_va ||
        !g_vgc_chain.host_ptr)
        return 0;
    const LwkGuestRegion* region =
        lwk_address_space_lookup_guest(g_vgc_chain.guest_va);
    return region && region->host_base == g_vgc_chain.host_ptr &&
           region->size >= LWK_CI_CERT_CHAIN_BUFFER_SIZE;
}

static int ci_digest_sha256(const void* data, size_t len, uint8_t out[32]) {
    unsigned int digest_len = 0;
    return EVP_Digest(data, len, out, &digest_len, EVP_sha256(), NULL) == 1 &&
           digest_len == 32;
}

/* Modeled signed-vgc chain fixture pending real Authenticode PE parsing.
 * Allocate once and keep the chain guest-visible for target and tests. */
static uint64_t ci_ensure_vgc_chain(void) {
    if (ci_vgc_chain_region_valid()) return g_vgc_chain.guest_va;
    if (g_vgc_chain.host_ptr) {
        if (g_vgc_chain.guest_va)
            (void)lwk_address_space_unregister(g_vgc_chain.guest_va);
        free(g_vgc_chain.host_ptr);
        memset(&g_vgc_chain, 0, sizeof(g_vgc_chain));
        g_vgc_chain_ready = 0;
    }
    if (lwk_guest_kernel_alloc(LWK_CI_CERT_CHAIN_BUFFER_SIZE, 0x10,
                               "CiValidate.VgcChain", &g_vgc_chain) != 0)
        return 0;

    uint8_t* buf = (uint8_t*)g_vgc_chain.host_ptr;
    memset(buf, 0, LWK_CI_CERT_CHAIN_BUFFER_SIZE);
    uint64_t base = g_vgc_chain.guest_va;
    uint64_t public_keys = base + 0x40;
    uint64_t ekus = base + 0x60;
    uint64_t members = base + 0x100;
    uint64_t leaf_subject = base + 0x300;
    uint64_t leaf_issuer = base + 0x340;
    uint64_t intermediate_subject = base + 0x380;
    uint64_t intermediate_issuer = base + 0x3C0;
    uint64_t leaf_der = base + 0x800;
    uint64_t intermediate_der = base + 0x1000;

    uint8_t leaf_hash[32];
    uint8_t intermediate_hash[32];
    if (!ci_digest_sha256(LWK_VGC_CHAIN_LEAF_DER,
                          LWK_VGC_CHAIN_LEAF_DER_SIZE, leaf_hash) ||
        !ci_digest_sha256(LWK_VGC_CHAIN_INTERMEDIATE_DER,
                          LWK_VGC_CHAIN_INTERMEDIATE_DER_SIZE,
                          intermediate_hash)) {
        lwk_driver_entry_free_object(&g_vgc_chain);
        return 0;
    }

    LWK_CI_CERT_CHAIN_HEADER header;
    memset(&header, 0, sizeof(header));
    header.BufferSize = (int32_t)LWK_CI_CERT_CHAIN_BUFFER_SIZE;
    header.PublicKeys = public_keys;
    header.NumberOfPublicKeys = 0;
    header.Ekus = ekus;
    header.NumberOfEkus = 0;
    header.CertChainMembers = members;
    header.NumberOfCertChainMembers = 2;
    header.Unknown = 0;
    memcpy(buf, &header, sizeof(header));

    LWK_CI_CERT_CHAIN_MEMBER member;
    memset(&member, 0, sizeof(member));
    member.DigestIdentifier = LWK_CI_CALG_SHA256;
    member.DigestSize = 32;
    memcpy(member.DigestBuffer, leaf_hash, sizeof(leaf_hash));
    member.SubjectName.Name = leaf_subject;
    member.SubjectName.NameLen =
        (int16_t)strlen(LWK_VGC_CHAIN_LEAF_NAME);
    member.IssuerName.Name = leaf_issuer;
    member.IssuerName.NameLen =
        (int16_t)strlen(LWK_VGC_CHAIN_CA1_NAME);
    member.Certificate.Size = (int32_t)LWK_VGC_CHAIN_LEAF_DER_SIZE;
    member.Certificate.Data = leaf_der;
    memcpy(buf + 0x100, &member, sizeof(member));

    memset(&member, 0, sizeof(member));
    member.DigestIdentifier = LWK_CI_CALG_SHA256;
    member.DigestSize = 32;
    memcpy(member.DigestBuffer, intermediate_hash,
           sizeof(intermediate_hash));
    member.SubjectName.Name = intermediate_subject;
    member.SubjectName.NameLen =
        (int16_t)strlen(LWK_VGC_CHAIN_CA1_NAME);
    member.IssuerName.Name = intermediate_issuer;
    member.IssuerName.NameLen =
        (int16_t)strlen(LWK_VGC_CHAIN_ROOT_NAME);
    member.Certificate.Size =
        (int32_t)LWK_VGC_CHAIN_INTERMEDIATE_DER_SIZE;
    member.Certificate.Data = intermediate_der;
    memcpy(buf + 0x178, &member, sizeof(member));

    memcpy(buf + 0x300, LWK_VGC_CHAIN_LEAF_NAME,
           sizeof(LWK_VGC_CHAIN_LEAF_NAME));
    memcpy(buf + 0x340, LWK_VGC_CHAIN_CA1_NAME,
           sizeof(LWK_VGC_CHAIN_CA1_NAME));
    memcpy(buf + 0x380, LWK_VGC_CHAIN_CA1_NAME,
           sizeof(LWK_VGC_CHAIN_CA1_NAME));
    memcpy(buf + 0x3C0, LWK_VGC_CHAIN_ROOT_NAME,
           sizeof(LWK_VGC_CHAIN_ROOT_NAME));
    memcpy(buf + 0x800, LWK_VGC_CHAIN_LEAF_DER,
           LWK_VGC_CHAIN_LEAF_DER_SIZE);
    memcpy(buf + 0x1000, LWK_VGC_CHAIN_INTERMEDIATE_DER,
           LWK_VGC_CHAIN_INTERMEDIATE_DER_SIZE);

    g_vgc_chain_ready = 1;
    return g_vgc_chain.guest_va;
}

__attribute__((ms_abi))
NTSTATUS CiCheckSignedFile(
    const void* digest,
    uint32_t digest_size,
    uint32_t digest_identifier,
    const void* win_certificate,
    uint32_t certificate_size,
    void* policy_info,
    uint64_t signing_time,
    void* signer_digest,
    uint32_t* signer_digest_size)
{
    runtime_trace_stub_call("CiCheckSignedFile");
    runtime_trace_event("CI_CheckSignedFile",
        (uintptr_t)digest, (uintptr_t)digest_size,
        (uintptr_t)win_certificate, (uintptr_t)certificate_size,
        (uintptr_t)policy_info, (uintptr_t)signing_time, NULL);

    ci_write_policy_info(policy_info);
    if (signer_digest_size) {
        uint32_t zero = 0;
        ci_write_optional(signer_digest_size, &zero, sizeof(zero));
    }
    (void)digest;
    (void)digest_identifier;
    (void)signer_digest;

    /* Kernemul ci.cpp: no catalogue or certificate store is loaded. */
    LOG_WARN("[CI] CiCheckSignedFile digest=%p/%u id=%u cert=%p/%u -> "
             "STATUS_INVALID_IMAGE_HASH",
             digest, digest_size, digest_identifier,
             win_certificate, certificate_size);
    return lwk_stub_override_status("CiCheckSignedFile",
                                    STATUS_INVALID_IMAGE_HASH);
}

__attribute__((ms_abi))
void CiFreePolicyInfo(void* policy_info)
{
    runtime_trace_stub_call("CiFreePolicyInfo");
    runtime_trace_event("CI_FreePolicyInfo",
        (uintptr_t)policy_info, 0, 0, 0, 0, 0, NULL);

    if (!policy_info) return;
    LWK_CI_POLICY_INFO zero;
    memset(&zero, 0, sizeof(zero));
    ci_write_optional(policy_info, &zero, sizeof(zero));
}

__attribute__((ms_abi))
NTSTATUS CiVerifyHashInCatalog(
    const void* hash,
    uint32_t hash_size,
    uint32_t hash_algorithm,
    uint32_t is_reload_catalogs,
    uint32_t secure_process,
    uint32_t acceptable_policy,
    void* catalog_handle,
    void* catalog_name,
    uint64_t timestamp,
    void* policy_info)
{
    runtime_trace_stub_call("CiVerifyHashInCatalog");
    runtime_trace_event("CI_VerifyHashInCatalog",
        (uintptr_t)hash, (uintptr_t)hash_size,
        (uintptr_t)hash_algorithm, (uintptr_t)is_reload_catalogs,
        (uintptr_t)catalog_handle, (uintptr_t)policy_info, NULL);

    if (catalog_handle) {
        uint64_t zero = 0;
        ci_write_optional(catalog_handle, &zero, sizeof(zero));
    }
    ci_write_policy_info(policy_info);
    (void)hash;
    (void)secure_process;
    (void)acceptable_policy;
    (void)catalog_name;
    (void)timestamp;

    /* Kernemul ci.cpp: no catalogue is loaded. */
    LOG_WARN("[CI] CiVerifyHashInCatalog size=%u alg=%u -> "
             "STATUS_INVALID_IMAGE_HASH",
             hash_size, hash_algorithm);
    return lwk_stub_override_status("CiVerifyHashInCatalog",
                                    STATUS_INVALID_IMAGE_HASH);
}

__attribute__((ms_abi))
NTSTATUS CiValidateFileObject(
    void* file_object,
    uint32_t unknown1,
    uint32_t unknown2,
    void* policy_info,
    void* timestamp_policy_info,
    uint64_t signing_time,
    void* digest,
    uint32_t* digest_size,
    uint32_t* digest_identifier)
{
    runtime_trace_stub_call("CiValidateFileObject");
    runtime_trace_event("CI_ValidateFileObject",
        (uintptr_t)file_object, (uintptr_t)unknown1,
        (uintptr_t)unknown2, (uintptr_t)policy_info,
        (uintptr_t)timestamp_policy_info, (uintptr_t)signing_time, NULL);

    ci_write_policy_info(policy_info);
    ci_write_policy_info(timestamp_policy_info);
    if (getenv("LWK_STUB_ARG_DIAG") && *getenv("LWK_STUB_ARG_DIAG"))
        fprintf(stderr,
                "[CI_VALIDATE_ARGS] file_object=%p unknown1=0x%X unknown2=0x%X"
                " policy=%p timestamp_policy=%p signing_time=0x%" PRIX64
                " digest=%p digest_size=%p(%u) digest_identifier=%p(%u)\n",
                file_object, unknown1, unknown2, policy_info,
                timestamp_policy_info, signing_time, digest, (void*)digest_size,
                digest_size ? *digest_size : 0, (void*)digest_identifier,
                digest_identifier ? *digest_identifier : 0);
    const int signature_valid =
        lwk_fs_object_signature_valid(file_object);
    if (signature_valid) {
        uint64_t chain_va = ci_ensure_vgc_chain();
        if (chain_va)
            ci_write_signed_policy_info(policy_info, chain_va);
        if (signing_time) {
            uint64_t signing_time_value = LWK_VGC_CHAIN_NOT_BEFORE;
            ci_write_optional((void*)(uintptr_t)signing_time,
                              &signing_time_value,
                              sizeof(signing_time_value));
        }
    }
    if (signature_valid && digest && digest_size) {
        LWK_FILE_OPEN* open = lwk_fs_open_from_object(file_object);
        uint64_t size = open ? lwk_fs_node_size(open->node) : 0;
        uint8_t* bytes = size ? (uint8_t*)malloc((size_t)size) : NULL;
        size_t actual = 0;
        uint8_t hash[32];
        unsigned hash_size = 0;
        int have_hash = 0;
        if (bytes &&
            NT_SUCCESS(lwk_fs_read(open, 0, bytes, (size_t)size, &actual)) &&
            EVP_Digest(bytes, actual, hash, &hash_size, EVP_sha256(),
                       NULL) == 1) {
            if (*digest_size >= hash_size)
                ci_write_optional(digest, hash, hash_size);
            have_hash = 1;
        }
        free(bytes);
        if (have_hash) {
            uint32_t out_size = 32;
            uint32_t out_identifier = LWK_CI_CALG_SHA256;
            ci_write_optional(digest_size, &out_size, sizeof(out_size));
            if (digest_identifier)
                ci_write_optional(digest_identifier, &out_identifier,
                                  sizeof(out_identifier));
        }
    } else if (digest_size) {
        uint32_t zero = 0;
        ci_write_optional(digest_size, &zero, sizeof(zero));
    }
    if (digest_identifier && !signature_valid) {
        uint32_t zero = 0;
        ci_write_optional(digest_identifier, &zero, sizeof(zero));
    }
    (void)unknown1;
    (void)unknown2;
    (void)digest;

    if (signature_valid) {
        LOG_INFO("[CI] CiValidateFileObject file_object=%p signature=valid"
                 " -> STATUS_SUCCESS\n", file_object);
        return lwk_stub_override_status("CiValidateFileObject",
                                        STATUS_SUCCESS);
    }

    LOG_WARN("[CI] CiValidateFileObject file_object=%p -> "
             "STATUS_INVALID_IMAGE_HASH",
             file_object);
    return lwk_stub_override_status("CiValidateFileObject",
                                    STATUS_INVALID_IMAGE_HASH);
}

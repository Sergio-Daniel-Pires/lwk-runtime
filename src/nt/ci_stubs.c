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
#include <limits.h>
#include <openssl/asn1.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pkcs7.h>
#include <openssl/x509.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

_Static_assert(sizeof(LWK_CI_POLICY_INFO) == 48,
               "ci policy_info must match Windows PolicyInfo layout");
_Static_assert(LWK_VGC_CHAIN_LEAF_DER_SIZE <= 0x800u,
               "leaf DER must fit before intermediate DER offset");
_Static_assert(LWK_VGC_CHAIN_INTERMEDIATE_DER_SIZE <= 0x1000u,
               "intermediate DER must fit in chain buffer");

#define LWK_CI_MAX_CHAIN_CERTS 16u
#define LWK_CI_CALG_SHA1 0x8004u
#define LWK_CI_CALG_SHA384 0x800Du
#define LWK_CI_CALG_SHA512 0x800Eu

typedef struct {
    uint8_t* der;
    size_t der_size;
    char subject[256];
    char issuer[256];
    uint8_t sha256[32];
    uint64_t not_before;
    uint64_t not_after;
} LWK_CI_PARSED_CERT;

typedef struct {
    LWK_CI_PARSED_CERT certs[LWK_CI_MAX_CHAIN_CERTS];
    size_t count;
    uint32_t digest_algorithm;
    int has_signer_digest_algorithm;
    int signer_count;
} LWK_CI_PARSED_CHAIN;

typedef struct {
    uint32_t optional_offset;
    uint16_t optional_magic;
    uint16_t number_of_sections;
    uint16_t optional_size;
    uint32_t size_of_headers;
    uint32_t checksum_offset;
    uint32_t security_entry_offset;
    size_t cert_offset;
    size_t cert_size;
    int has_cert_table;
} LWK_CI_PE_LAYOUT;

static LWK_GUEST_OBJECT g_vgc_chain;
static int g_vgc_chain_ready;

/* Explicit PKCS#7 override installed by tests/diagnostics.  The environment
 * variable LWK_CI_AUTHENTICODE_PKCS7=<path> is a diagnostic convenience for
 * the bounded harness probe (same precedence as the API). */
static LWK_CI_PARSED_CHAIN g_override_chain;
static int g_override_active;
static int g_override_env_checked;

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

static void ci_write_signed_policy_info(void* guest, uint64_t chain_va,
                                        uint64_t not_before,
                                        uint64_t not_after) {
    if (!guest) return;
    LWK_CI_POLICY_INFO info;
    memset(&info, 0, sizeof(info));
    info.StructureSize = sizeof(info);
    info.Flags = LWK_CI_POLICY_BIT_TRUSTED_ROOT;
    info.CertChainInfo = chain_va;
    info.RevocationTime = 0;
    info.NotBeforeTime = not_before;
    info.NotAfterTime = not_after;
    ci_write_optional(guest, &info, sizeof(info));
}

static int ci_vgc_chain_region_valid(size_t required) {
    if (!g_vgc_chain_ready || !g_vgc_chain.guest_va ||
        !g_vgc_chain.host_ptr || g_vgc_chain.size != required)
        return 0;
    const LwkGuestRegion* region =
        lwk_address_space_lookup_guest(g_vgc_chain.guest_va);
    return region && region->host_base == g_vgc_chain.host_ptr &&
           region->size >= required;
}

static void ci_release_vgc_chain(void) {
    if (g_vgc_chain.host_ptr) {
        if (g_vgc_chain.guest_va)
            (void)lwk_address_space_unregister(g_vgc_chain.guest_va);
        lwk_guest_kernel_free(g_vgc_chain.host_ptr);
    }
    memset(&g_vgc_chain, 0, sizeof(g_vgc_chain));
    g_vgc_chain_ready = 0;
}

static int ci_digest_sha256(const void* data, size_t len, uint8_t out[32]) {
    unsigned int digest_len = 0;
    return EVP_Digest(data, len, out, &digest_len, EVP_sha256(), NULL) == 1 &&
           digest_len == 32;
}

static void ci_parsed_chain_free(LWK_CI_PARSED_CHAIN* chain) {
    if (!chain) return;
    for (size_t i = 0; i < chain->count; ++i)
        free(chain->certs[i].der);
    memset(chain, 0, sizeof(*chain));
}

static uint16_t ci_le16(const uint8_t* p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t ci_le32(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int64_t ci_days_from_civil(int y, unsigned m, unsigned d) {
    y -= m <= 2;
    const int era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = (unsigned)(y - era * 400);
    const unsigned doy = (153u * (m + (m > 2 ? -3 : 9)) + 2u) / 5u + d - 1u;
    const unsigned doe = yoe * 365u + yoe / 4u - yoe / 100u + doy;
    return (int64_t)era * 146097 + (int64_t)doe - 719468;
}

static int ci_asn1_time_to_filetime(const ASN1_TIME* time, uint64_t* out) {
    if (!time || !out) return 0;
    struct tm tm_value;
    memset(&tm_value, 0, sizeof(tm_value));
    if (ASN1_TIME_to_tm(time, &tm_value) != 1) return 0;
    const int year = tm_value.tm_year + 1900;
    const unsigned month = (unsigned)tm_value.tm_mon + 1u;
    const unsigned day = (unsigned)tm_value.tm_mday;
    if (year < 1601 || month < 1 || month > 12 || day < 1 || day > 31)
        return 0;
    const int64_t days = ci_days_from_civil(year, month, day);
    const int64_t secs = days * 86400 +
                         (int64_t)tm_value.tm_hour * 3600 +
                         (int64_t)tm_value.tm_min * 60 +
                         (int64_t)tm_value.tm_sec;
    /* FILETIME counts 100ns ticks since 1601-01-01 UTC. */
    const int64_t since_1601 = secs + INT64_C(11644473600);
    if (since_1601 < 0) return 0;
    *out = (uint64_t)since_1601 * UINT64_C(10000000);
    return 1;
}

static void ci_x509_common_name(X509_NAME* name, char out[256]) {
    if (!out) return;
    out[0] = '\0';
    if (!name) return;
    int len = X509_NAME_get_text_by_NID(name, NID_commonName, out, 256);
    if (len > 0) return;
    char* line = X509_NAME_oneline(name, NULL, 0);
    if (line) {
        snprintf(out, 256, "%s", line);
        OPENSSL_free(line);
    }
}

static int ci_nid_to_calg(int nid, uint32_t* out) {
    switch (nid) {
        case NID_sha1: *out = LWK_CI_CALG_SHA1; return 1;
        case NID_sha256: *out = LWK_CI_CALG_SHA256; return 1;
        case NID_sha384: *out = LWK_CI_CALG_SHA384; return 1;
        case NID_sha512: *out = LWK_CI_CALG_SHA512; return 1;
        default: return 0;
    }
}

static const EVP_MD* ci_calg_to_md(uint32_t calg) {
    switch (calg) {
        case LWK_CI_CALG_SHA1: return EVP_sha1();
        case LWK_CI_CALG_SHA256: return EVP_sha256();
        case LWK_CI_CALG_SHA384: return EVP_sha384();
        case LWK_CI_CALG_SHA512: return EVP_sha512();
        default: return NULL;
    }
}

static int ci_chain_add_x509(LWK_CI_PARSED_CHAIN* chain, X509* cert) {
    if (!chain || !cert || chain->count >= LWK_CI_MAX_CHAIN_CERTS) return 0;
    LWK_CI_PARSED_CERT* dst = &chain->certs[chain->count];
    memset(dst, 0, sizeof(*dst));
    unsigned char* der = NULL;
    const int der_len = i2d_X509(cert, &der);
    if (der_len <= 0 || !der) return 0;
    dst->der = (uint8_t*)malloc((size_t)der_len);
    if (!dst->der) {
        OPENSSL_free(der);
        return 0;
    }
    memcpy(dst->der, der, (size_t)der_len);
    dst->der_size = (size_t)der_len;
    OPENSSL_free(der);
    if (!ci_digest_sha256(dst->der, dst->der_size, dst->sha256)) {
        free(dst->der);
        memset(dst, 0, sizeof(*dst));
        return 0;
    }
    ci_x509_common_name(X509_get_subject_name(cert), dst->subject);
    ci_x509_common_name(X509_get_issuer_name(cert), dst->issuer);
    if (!ci_asn1_time_to_filetime(X509_get0_notBefore(cert),
                                  &dst->not_before))
        dst->not_before = 0;
    if (!ci_asn1_time_to_filetime(X509_get0_notAfter(cert),
                                  &dst->not_after))
        dst->not_after = 0;
    chain->count++;
    return 1;
}

static int ci_x509_in_list(X509* const* list, size_t count, X509* candidate) {
    for (size_t i = 0; i < count; ++i) {
        if (list[i] == candidate || X509_cmp(list[i], candidate) == 0)
            return 1;
    }
    return 0;
}

static int ci_cert_matches_signer(X509* cert, PKCS7_SIGNER_INFO* info) {
    if (!cert || !info || !info->issuer_and_serial) return 0;
    X509_NAME* issuer = X509_get_issuer_name(cert);
    ASN1_INTEGER* serial = X509_get_serialNumber(cert);
    return issuer && serial && info->issuer_and_serial->issuer &&
           info->issuer_and_serial->serial &&
           X509_NAME_cmp(issuer, info->issuer_and_serial->issuer) == 0 &&
           ASN1_INTEGER_cmp(serial,
                            info->issuer_and_serial->serial) == 0;
}

static uint32_t ci_x509_algor_calg(const X509_ALGOR* alg) {
    if (!alg) return 0;
    const ASN1_OBJECT* obj = NULL;
    X509_ALGOR_get0(&obj, NULL, NULL, alg);
    if (!obj) return 0;
    uint32_t calg = 0;
    return ci_nid_to_calg(OBJ_obj2nid(obj), &calg) ? calg : 0;
}

/* Extract the signer chain, subjects/issuers, DER bytes, certificate digests
 * and signer digest algorithm from a PKCS#7 SignedData DER blob. */
static int ci_parse_pkcs7_der(const uint8_t* data, size_t size,
                              LWK_CI_PARSED_CHAIN* out) {
    if (!data || !size || !out || size > (size_t)LONG_MAX) return 0;
    memset(out, 0, sizeof(*out));
    const unsigned char* cursor = data;
    PKCS7* p7 = d2i_PKCS7(NULL, &cursor, (long)size);
    if (!p7) return 0;
    if (cursor > data + size || !PKCS7_type_is_signed(p7) ||
        !p7->d.sign) {
        PKCS7_free(p7);
        return 0;
    }
    /* WIN_CERTIFICATE entries are 8-byte aligned and may carry zero padding
     * after the DER SignedData. */
    for (const unsigned char* tail = cursor; tail < data + size; ++tail) {
        if (*tail != 0) {
            PKCS7_free(p7);
            return 0;
        }
    }

    STACK_OF(X509)* all = p7->d.sign->cert;
    STACK_OF(PKCS7_SIGNER_INFO)* signers = p7->d.sign->signer_info;
    const int signer_count =
        signers ? sk_PKCS7_SIGNER_INFO_num(signers) : 0;
    out->signer_count = signer_count;

    uint32_t digest_alg = 0;
    if (signer_count > 0) {
        PKCS7_SIGNER_INFO* first =
            sk_PKCS7_SIGNER_INFO_value(signers, 0);
        digest_alg = first ? ci_x509_algor_calg(first->digest_alg) : 0;
    }
    if (!digest_alg && p7->d.sign->md_algs) {
        const int md_count = sk_X509_ALGOR_num(p7->d.sign->md_algs);
        if (md_count > 0)
            digest_alg = ci_x509_algor_calg(
                sk_X509_ALGOR_value(p7->d.sign->md_algs, 0));
    }
    out->digest_algorithm =
        digest_alg ? digest_alg : LWK_CI_CALG_SHA256;
    out->has_signer_digest_algorithm = digest_alg != 0;

    X509* ordered[LWK_CI_MAX_CHAIN_CERTS];
    size_t ordered_count = 0;
    const int all_count = all ? sk_X509_num(all) : 0;
    if (all_count <= 0) {
        PKCS7_free(p7);
        return 0;
    }

    /* Prefer certificates referenced by SignerInfo (issuer + serial). */
    for (int s = 0; s < signer_count; ++s) {
        PKCS7_SIGNER_INFO* info =
            sk_PKCS7_SIGNER_INFO_value(signers, s);
        for (int i = 0; i < all_count; ++i) {
            X509* cert = sk_X509_value(all, i);
            if (!ci_cert_matches_signer(cert, info) ||
                ci_x509_in_list(ordered, ordered_count, cert))
                continue;
            if (ordered_count < LWK_CI_MAX_CHAIN_CERTS)
                ordered[ordered_count++] = cert;
        }
    }

    /* Degenerate PKCS#7 without SignerInfo (or unmatched signer): pick the
     * certificate that does not issue any other certificate in the bag. */
    if (ordered_count == 0) {
        int leaf = -1;
        for (int i = 0; i < all_count && leaf < 0; ++i) {
            X509* candidate = sk_X509_value(all, i);
            X509_NAME* subject = X509_get_subject_name(candidate);
            int issues_other = 0;
            for (int j = 0; j < all_count; ++j) {
                if (i == j) continue;
                X509* other = sk_X509_value(all, j);
                if (subject && X509_NAME_cmp(
                        subject, X509_get_issuer_name(other)) == 0) {
                    issues_other = 1;
                    break;
                }
            }
            if (!issues_other) leaf = i;
        }
        if (leaf < 0) leaf = 0;
        ordered[ordered_count++] = sk_X509_value(all, leaf);
    }

    /* Follow issuer(subject) links from each known cert into the chain. */
    for (size_t chain_index = 0;
         chain_index < ordered_count &&
         ordered_count < LWK_CI_MAX_CHAIN_CERTS;
         ++chain_index) {
        X509* current = ordered[chain_index];
        X509_NAME* issuer = X509_get_issuer_name(current);
        if (!issuer) continue;
        for (int i = 0; i < all_count; ++i) {
            X509* candidate = sk_X509_value(all, i);
            if (X509_NAME_cmp(X509_get_subject_name(candidate), issuer) != 0)
                continue;
            if (ci_x509_in_list(ordered, ordered_count, candidate))
                continue;
            ordered[ordered_count++] = candidate;
            break;
        }
    }

    /* Retain any remaining bag certificates (duplicate/unlinked roots). */
    for (int i = 0;
         i < all_count && ordered_count < LWK_CI_MAX_CHAIN_CERTS; ++i) {
        X509* cert = sk_X509_value(all, i);
        if (!ci_x509_in_list(ordered, ordered_count, cert))
            ordered[ordered_count++] = cert;
    }

    int ok = 1;
    for (size_t i = 0; i < ordered_count; ++i) {
        if (!ci_chain_add_x509(out, ordered[i])) {
            ok = 0;
            break;
        }
    }
    PKCS7_free(p7);
    if (!ok || out->count == 0) {
        ci_parsed_chain_free(out);
        return 0;
    }
    return 1;
}

static int ci_parse_pe_layout(const uint8_t* image, size_t size,
                              LWK_CI_PE_LAYOUT* layout) {
    if (!image || !layout || size < 0x40) return 0;
    memset(layout, 0, sizeof(*layout));
    if (image[0] != 'M' || image[1] != 'Z') return 0;
    const uint32_t pe_offset = ci_le32(image + 0x3c);
    if (pe_offset < 4 || (size_t)pe_offset + 24 > size) return 0;
    if (memcmp(image + pe_offset, "PE\0\0", 4) != 0) return 0;
    const uint16_t number_of_sections = ci_le16(image + pe_offset + 6);
    const uint16_t optional_size = ci_le16(image + pe_offset + 20);
    const size_t optional_offset = (size_t)pe_offset + 24;
    if (optional_size < 0x60 ||
        optional_offset + (size_t)optional_size > size)
        return 0;
    const uint16_t magic = ci_le16(image + optional_offset);
    size_t directories_offset = 0;
    size_t number_of_directories_offset = 0;
    if (magic == 0x10b) {
        directories_offset = optional_offset + 0x60;
        number_of_directories_offset = optional_offset + 0x5c;
    } else if (magic == 0x20b) {
        directories_offset = optional_offset + 0x70;
        number_of_directories_offset = optional_offset + 0x6c;
    } else {
        return 0;
    }
    if (directories_offset + 5u * 8u >
        optional_offset + (size_t)optional_size)
        return 0;
    const uint32_t number_of_directories =
        ci_le32(image + number_of_directories_offset);
    if (number_of_directories <= 4) return 0;

    layout->optional_offset = (uint32_t)optional_offset;
    layout->optional_magic = magic;
    layout->number_of_sections = number_of_sections;
    layout->optional_size = optional_size;
    layout->size_of_headers = ci_le32(image + optional_offset + 0x3c);
    layout->checksum_offset = (uint32_t)(optional_offset + 0x40);
    layout->security_entry_offset =
        (uint32_t)(directories_offset + 4u * 8u);

    const uint32_t cert_offset =
        ci_le32(image + layout->security_entry_offset);
    const uint32_t cert_size =
        ci_le32(image + layout->security_entry_offset + 4);
    if (cert_size >= 8 && cert_offset < size &&
        (size_t)cert_size <= size - (size_t)cert_offset) {
        layout->cert_offset = (size_t)cert_offset;
        layout->cert_size = (size_t)cert_size;
        layout->has_cert_table = 1;
    }
    return 1;
}

static int ci_parse_pe_authenticode(const uint8_t* image, size_t size,
                                    LWK_CI_PARSED_CHAIN* out,
                                    int* had_cert_table) {
    if (had_cert_table) *had_cert_table = 0;
    LWK_CI_PE_LAYOUT layout;
    if (!ci_parse_pe_layout(image, size, &layout) ||
        !layout.has_cert_table)
        return 0;
    if (had_cert_table) *had_cert_table = 1;
    size_t offset = layout.cert_offset;
    size_t remaining = layout.cert_size;
    while (remaining >= 8) {
        const uint8_t* p = image + offset;
        const uint32_t dw_length = ci_le32(p);
        const uint16_t revision = ci_le16(p + 4);
        const uint16_t cert_type = ci_le16(p + 6);
        if (dw_length < 8 || (size_t)dw_length > remaining) break;
        if (cert_type == 0x0002 &&
            (revision == 0x0200 || revision == 0x0100)) {
            if (ci_parse_pkcs7_der(p + 8, (size_t)dw_length - 8, out))
                return 1;
        }
        const size_t step = ((size_t)dw_length + 7u) & ~(size_t)7u;
        if (step < 8 || step > remaining) break;
        offset += step;
        remaining -= step;
    }
    return 0;
}

static int ci_parse_fixture_chain(LWK_CI_PARSED_CHAIN* out) {
    if (!out) return 0;
    memset(out, 0, sizeof(*out));
    out->digest_algorithm = LWK_CI_CALG_SHA256;
    const uint8_t* ders[2] = {
        LWK_VGC_CHAIN_LEAF_DER, LWK_VGC_CHAIN_INTERMEDIATE_DER
    };
    const size_t sizes[2] = {
        LWK_VGC_CHAIN_LEAF_DER_SIZE,
        LWK_VGC_CHAIN_INTERMEDIATE_DER_SIZE
    };
    for (size_t i = 0; i < 2; ++i) {
        const unsigned char* cursor = ders[i];
        X509* cert = d2i_X509(NULL, &cursor, (long)sizes[i]);
        if (!cert || !ci_chain_add_x509(out, cert)) {
            if (cert) X509_free(cert);
            ci_parsed_chain_free(out);
            return 0;
        }
        X509_free(cert);
    }
    return out->count == 2;
}

int lwk_ci_set_authenticode_pkcs7(const void* pkcs7_der, size_t size) {
    if (!pkcs7_der || !size) {
        ci_parsed_chain_free(&g_override_chain);
        g_override_active = 0;
        return 0;
    }
    LWK_CI_PARSED_CHAIN parsed;
    if (!ci_parse_pkcs7_der((const uint8_t*)pkcs7_der, size, &parsed))
        return -1;
    ci_parsed_chain_free(&g_override_chain);
    g_override_chain = parsed;
    g_override_active = 1;
    return 0;
}

static const LWK_CI_PARSED_CHAIN* ci_get_override_chain(void) {
    if (!g_override_active && !g_override_env_checked) {
        g_override_env_checked = 1;
        const char* path = getenv("LWK_CI_AUTHENTICODE_PKCS7");
        if (path && *path) {
            FILE* fp = fopen(path, "rb");
            if (fp) {
                if (fseek(fp, 0, SEEK_END) == 0) {
                    long length = ftell(fp);
                    if (length > 0 && length < (long)(64 * 1024 * 1024) &&
                        fseek(fp, 0, SEEK_SET) == 0) {
                        uint8_t* data = (uint8_t*)malloc((size_t)length);
                        if (data &&
                            fread(data, 1, (size_t)length, fp) ==
                                (size_t)length) {
                            LWK_CI_PARSED_CHAIN parsed;
                            if (ci_parse_pkcs7_der(data, (size_t)length,
                                                   &parsed)) {
                                ci_parsed_chain_free(&g_override_chain);
                                g_override_chain = parsed;
                                g_override_active = 1;
                            }
                        }
                        free(data);
                    }
                }
                fclose(fp);
            }
        }
    }
    return g_override_active ? &g_override_chain : NULL;
}

static size_t ci_align_up(size_t value, size_t alignment) {
    return (value + alignment - 1u) & ~(alignment - 1u);
}

static uint64_t ci_ensure_chain_from_info(
    const LWK_CI_PARSED_CHAIN* chain, uint64_t* leaf_not_before,
    uint64_t* leaf_not_after) {
    if (!chain || chain->count == 0 ||
        chain->count > LWK_CI_MAX_CHAIN_CERTS)
        return 0;
    const size_t n = chain->count;
    const size_t members_offset = 0x100;
    size_t names_cursor = ci_align_up(
        members_offset + n * sizeof(LWK_CI_CERT_CHAIN_MEMBER), 0x40);
    if (names_cursor < 0x300) names_cursor = 0x300;

    size_t subject_offset[LWK_CI_MAX_CHAIN_CERTS];
    size_t issuer_offset[LWK_CI_MAX_CHAIN_CERTS];
    size_t der_offset[LWK_CI_MAX_CHAIN_CERTS];
    for (size_t i = 0; i < n; ++i) {
        subject_offset[i] = names_cursor;
        names_cursor += strlen(chain->certs[i].subject) + 1;
        issuer_offset[i] = names_cursor;
        names_cursor += strlen(chain->certs[i].issuer) + 1;
    }
    size_t der_cursor = ci_align_up(names_cursor, 0x100);
    if (der_cursor < 0x800) der_cursor = 0x800;
    for (size_t i = 0; i < n; ++i) {
        der_offset[i] = der_cursor;
        if (chain->certs[i].der_size >
            (size_t)INT32_MAX - der_cursor)
            return 0;
        der_cursor += chain->certs[i].der_size;
        der_cursor = ci_align_up(der_cursor, 0x100);
    }
    size_t total = ci_align_up(der_cursor, 0x1000);
    if (total < LWK_CI_CERT_CHAIN_BUFFER_SIZE)
        total = LWK_CI_CERT_CHAIN_BUFFER_SIZE;
    if (total > (size_t)INT32_MAX) return 0;

    if (!ci_vgc_chain_region_valid(total)) {
        ci_release_vgc_chain();
        if (lwk_guest_kernel_alloc(total, 0x10, "CiValidate.VgcChain",
                                   &g_vgc_chain) != 0)
            return 0;
        g_vgc_chain_ready = 1;
    }

    uint8_t* buf = (uint8_t*)g_vgc_chain.host_ptr;
    memset(buf, 0, total);
    const uint64_t base = g_vgc_chain.guest_va;
    const uint64_t public_keys = base + 0x40;
    const uint64_t ekus = base + 0x60;
    const uint64_t members = base + members_offset;

    LWK_CI_CERT_CHAIN_HEADER header;
    memset(&header, 0, sizeof(header));
    header.BufferSize = (int32_t)total;
    header.PublicKeys = public_keys;
    header.NumberOfPublicKeys = 0;
    header.Ekus = ekus;
    header.NumberOfEkus = 0;
    header.CertChainMembers = members;
    header.NumberOfCertChainMembers = (uint32_t)n;
    header.Unknown = 0;
    memcpy(buf, &header, sizeof(header));

    for (size_t i = 0; i < n; ++i) {
        const LWK_CI_PARSED_CERT* cert = &chain->certs[i];
        LWK_CI_CERT_CHAIN_MEMBER member;
        memset(&member, 0, sizeof(member));
        member.DigestIdentifier = LWK_CI_CALG_SHA256;
        member.DigestSize = 32;
        memcpy(member.DigestBuffer, cert->sha256, sizeof(cert->sha256));
        member.SubjectName.Name = base + subject_offset[i];
        member.SubjectName.NameLen = (int16_t)strlen(cert->subject);
        member.IssuerName.Name = base + issuer_offset[i];
        member.IssuerName.NameLen = (int16_t)strlen(cert->issuer);
        member.Certificate.Size = (int32_t)cert->der_size;
        member.Certificate.Data = base + der_offset[i];
        memcpy(buf + members_offset + i * sizeof(member),
               &member, sizeof(member));
        memcpy(buf + subject_offset[i], cert->subject,
               strlen(cert->subject) + 1);
        memcpy(buf + issuer_offset[i], cert->issuer,
               strlen(cert->issuer) + 1);
        memcpy(buf + der_offset[i], cert->der, cert->der_size);
    }

    if (leaf_not_before)
        *leaf_not_before = chain->certs[0].not_before;
    if (leaf_not_after)
        *leaf_not_after = chain->certs[0].not_after;
    return g_vgc_chain.guest_va;
}

static int ci_calg_supported(uint32_t calg) {
    return calg == LWK_CI_CALG_SHA1 || calg == LWK_CI_CALG_SHA256 ||
           calg == LWK_CI_CALG_SHA384 || calg == LWK_CI_CALG_SHA512;
}

typedef struct {
    uint32_t raw_ptr;
    uint32_t raw_size;
} LWK_CI_SECTION_RAW;

static int ci_section_raw_cmp(const void* left, const void* right) {
    const LWK_CI_SECTION_RAW* a = (const LWK_CI_SECTION_RAW*)left;
    const LWK_CI_SECTION_RAW* b = (const LWK_CI_SECTION_RAW*)right;
    if (a->raw_ptr < b->raw_ptr) return -1;
    if (a->raw_ptr > b->raw_ptr) return 1;
    return 0;
}

/* Authenticode PE digest: hash headers skipping CheckSum and the security
 * data-directory entry, then raw section data in file order and any overlay
 * before the certificate table (the certificate table itself is excluded). */
static int ci_authenticode_pe_digest(const uint8_t* image, size_t size,
                                     const LWK_CI_PE_LAYOUT* layout,
                                     uint32_t calg, uint8_t* out,
                                     size_t* out_size) {
    if (!image || !layout || !layout->has_cert_table || !out ||
        !out_size || !ci_calg_supported(calg))
        return 0;
    const EVP_MD* md = ci_calg_to_md(calg);
    if (!md || size > LONG_MAX) return 0;
    const size_t checksum = layout->checksum_offset;
    const size_t security = layout->security_entry_offset;
    const size_t headers = layout->size_of_headers;
    if (checksum + 4 > size || security + 8 > size || headers > size ||
        security < checksum + 4 || headers < security + 8)
        return 0;

    const size_t section_table =
        (size_t)layout->optional_offset + layout->optional_size;
    const size_t section_count = layout->number_of_sections;
    if (section_count > 512 ||
        section_table + section_count * 40u > size)
        return 0;
    LWK_CI_SECTION_RAW* sections = (LWK_CI_SECTION_RAW*)calloc(
        section_count ? section_count : 1, sizeof(*sections));
    if (!sections) return 0;
    size_t raw_count = 0;
    uint64_t sum_hashed = headers;
    for (size_t i = 0; i < section_count; ++i) {
        const uint8_t* sh = image + section_table + i * 40u;
        const uint32_t raw_size = ci_le32(sh + 16);
        const uint32_t raw_ptr = ci_le32(sh + 20);
        if (!raw_size) continue;
        if ((size_t)raw_ptr > size ||
            (size_t)raw_size > size - (size_t)raw_ptr) {
            free(sections);
            return 0;
        }
        sections[raw_count].raw_ptr = raw_ptr;
        sections[raw_count].raw_size = raw_size;
        ++raw_count;
        sum_hashed += raw_size;
    }
    if (raw_count > 1)
        qsort(sections, raw_count, sizeof(*sections),
              ci_section_raw_cmp);

    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) {
        free(sections);
        return 0;
    }
    int ok = 0;
    if (EVP_DigestInit_ex(ctx, md, NULL) != 1) goto done;
    if (EVP_DigestUpdate(ctx, image, checksum) != 1 ||
        EVP_DigestUpdate(ctx, image + checksum + 4,
                         security - (checksum + 4)) != 1 ||
        EVP_DigestUpdate(ctx, image + security + 8,
                         headers - (security + 8)) != 1)
        goto done;
    for (size_t i = 0; i < raw_count; ++i) {
        if (EVP_DigestUpdate(ctx, image + sections[i].raw_ptr,
                             sections[i].raw_size) != 1)
            goto done;
    }
    if (size > layout->cert_size) {
        const uint64_t file_end = (uint64_t)size - layout->cert_size;
        if (sum_hashed < file_end) {
            if (file_end - sum_hashed > (uint64_t)SIZE_MAX ||
                EVP_DigestUpdate(ctx,
                                 image + (size_t)sum_hashed,
                                 (size_t)(file_end - sum_hashed)) != 1)
                goto done;
        }
    }
    unsigned int final_size = 0;
    if (EVP_DigestFinal_ex(ctx, out, &final_size) != 1 ||
        final_size > EVP_MAX_MD_SIZE)
        goto done;
    *out_size = (size_t)final_size;
    ok = 1;

done:
    EVP_MD_CTX_free(ctx);
    free(sections);
    return ok;
}

static void ci_auth_diag(const char* source,
                         const LWK_CI_PARSED_CHAIN* chain,
                         const uint8_t* file_digest, size_t file_digest_size,
                         uint32_t file_calg) {
    if (!getenv("LWK_CI_AUTHENTICODE_DIAG") || !chain) return;
    fprintf(stderr,
            "[CI_AUTHENTICODE] source=%s certs=%zu signer_alg=0x%x"
            " file_alg=0x%x file_digest_size=%zu file_digest=",
            source, chain->count, chain->digest_algorithm, file_calg,
            file_digest_size);
    for (size_t i = 0; i < file_digest_size; ++i)
        fprintf(stderr, "%02x", file_digest[i]);
    fprintf(stderr, "\n");
    for (size_t i = 0; i < chain->count; ++i) {
        const LWK_CI_PARSED_CERT* cert = &chain->certs[i];
        fprintf(stderr,
                "[CI_AUTHENTICODE_MEMBER] idx=%zu subject=\"%s\""
                " issuer=\"%s\" der_size=%zu sha256=",
                i, cert->subject, cert->issuer, cert->der_size);
        for (size_t j = 0; j < sizeof(cert->sha256); ++j)
            fprintf(stderr, "%02x", cert->sha256[j]);
        fprintf(stderr, " not_before=0x%016" PRIX64
                        " not_after=0x%016" PRIX64 "\n",
                cert->not_before, cert->not_after);
    }
}

static int ci_read_guest_all(uint64_t va, void* out, size_t size) {
    if (!out || !size) return 0;
    uint8_t* dst = (uint8_t*)out;
    size_t remaining = size;
    while (remaining) {
        guest_ptr_result_t tr = runtime_guest_to_host(
            va, remaining, GUEST_ACCESS_READ);
        if (!tr.host_ptr) return 0;
        size_t chunk = tr.available_bytes ? tr.available_bytes : remaining;
        if (chunk > remaining) chunk = remaining;
        memcpy(dst, tr.host_ptr, chunk);
        va += chunk;
        dst += chunk;
        remaining -= chunk;
    }
    return 1;
}

typedef struct { uint8_t tag; const uint8_t* val; size_t len; const uint8_t* next; } CI_DER_TLV;
static int ci_der_tlv(const uint8_t* p, const uint8_t* end, CI_DER_TLV* out) {
    if (!p || !end || !out || p >= end) return 0;
    out->tag = *p++;
    if (p >= end) return 0;
    size_t len = 0;
    if ((*p & 0x80u) == 0) {
        len = *p++;
    } else {
        unsigned n = *p++ & 0x7fu;
        if (n == 0 || n > 4 || (size_t)(end - p) < n) return 0;
        for (unsigned i = 0; i < n; ++i) len = (len << 8) | *p++;
    }
    if (len > (size_t)(end - p)) return 0;
    out->val = p;
    out->len = len;
    out->next = p + len;
    return 1;
}

/* Extract the file digest from Authenticode SpcIndirectDataContent inside a
 * PKCS#7 SignedData DER blob.  Returns 1 and a borrowed pointer on success. */
static int ci_extract_spc_file_digest(const uint8_t* der, size_t size,
                                      const uint8_t** digest_out,
                                      size_t* digest_len_out) {
    static const uint8_t spc_oid[] = {
        0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01,
        0x82, 0x37, 0x02, 0x01, 0x04
    };
    if (!der || !digest_out || !digest_len_out || size < sizeof(spc_oid))
        return 0;
    const uint8_t* pos = NULL;
    for (size_t i = 0; i + sizeof(spc_oid) <= size; ++i) {
        if (memcmp(der + i, spc_oid, sizeof(spc_oid)) == 0) {
            pos = der + i + sizeof(spc_oid);
            break;
        }
    }
    if (!pos) return 0;
    const uint8_t* end = der + size;
    CI_DER_TLV t;
    if (!ci_der_tlv(pos, end, &t) || t.tag != 0xA0) return 0;
    pos = t.val; end = t.val + t.len;
    if (!ci_der_tlv(pos, end, &t) || t.tag != 0x30) return 0;
    pos = t.val; end = t.val + t.len;
    /* SpcAttributeTypeAndOptionalValue */
    if (!ci_der_tlv(pos, end, &t)) return 0;
    pos = t.next;
    /* DigestInfo */
    if (!ci_der_tlv(pos, end, &t) || t.tag != 0x30) return 0;
    pos = t.val; end = t.val + t.len;
    /* AlgorithmIdentifier */
    if (!ci_der_tlv(pos, end, &t) || t.tag != 0x30) return 0;
    pos = t.next;
    if (!ci_der_tlv(pos, end, &t) || t.tag != 0x04) return 0;
    *digest_out = t.val;
    *digest_len_out = t.len;
    return 1;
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
    void* timestamp_policy_info)
{
    runtime_trace_stub_call("CiCheckSignedFile");
    runtime_trace_event("CI_CheckSignedFile",
        (uintptr_t)digest, (uintptr_t)digest_size,
        (uintptr_t)win_certificate, (uintptr_t)certificate_size,
        (uintptr_t)policy_info, (uintptr_t)signing_time, NULL);

    ci_write_policy_info(policy_info);
    ci_write_policy_info(timestamp_policy_info);

    int validated = 0;
    uint8_t* cert_copy = NULL;
    size_t cert_copy_size = 0;
    const uint8_t* p7 = NULL;
    size_t p7_size = 0;
    uint8_t header[8];
    uint8_t digest_copy[64];
    uint32_t digest_bytes = 0;

    if (getenv("LWK_CI_TRACE")) {
        fprintf(stderr,
                "[CI_TRACE] CiCheckSignedFile digest=%p size=%u id=0x%X"
                " cert=%p csize=%u policy=%p signing_time=0x%" PRIX64
                " timestamp_policy=%p\n",
                digest, digest_size, digest_identifier, win_certificate,
                certificate_size, policy_info, signing_time,
                timestamp_policy_info);
    }

    if (!digest || !digest_size || digest_size > sizeof(digest_copy) ||
        !win_certificate || certificate_size < 8)
        goto check_done;
    if (!ci_read_guest_all((uint64_t)(uintptr_t)digest, digest_copy,
                           digest_size))
        goto check_done;
    digest_bytes = digest_size;
    if (!ci_read_guest_all((uint64_t)(uintptr_t)win_certificate, header,
                           sizeof(header)))
        goto check_done;
    if (getenv("LWK_CI_TRACE")) {
        fprintf(stderr,
                "[CI_TRACE] cert_header=%02X%02X%02X%02X rev=%02X%02X type=%02X%02X\n",
                header[0], header[1], header[2], header[3], header[4],
                header[5], header[6], header[7]);
    }
    if (header[0] == 0x30) {
        p7 = (const uint8_t*)win_certificate;
        p7_size = certificate_size;
    } else {
        uint32_t dw_length = ci_le32(header);
        uint16_t revision = ci_le16(header + 4);
        uint16_t cert_type = ci_le16(header + 6);
        if ((revision != 0x0200 && revision != 0x0100) ||
            cert_type != 0x0002 || dw_length < 8 ||
            dw_length > certificate_size || dw_length > (8u << 20))
            goto check_done;
        p7 = (const uint8_t*)win_certificate + 8;
        p7_size = (size_t)dw_length - 8;
    }
    if (!p7_size || p7_size > (8u << 20)) goto check_done;
    cert_copy_size = p7_size;
    cert_copy = (uint8_t*)malloc(cert_copy_size);
    if (!cert_copy) goto check_done;
    if (!ci_read_guest_all((uint64_t)(uintptr_t)p7, cert_copy, cert_copy_size))
        goto check_done;

    LWK_CI_PARSED_CHAIN parsed;
    memset(&parsed, 0, sizeof(parsed));
    if (!ci_parse_pkcs7_der(cert_copy, cert_copy_size, &parsed)) {
        if (getenv("LWK_CI_TRACE"))
            fprintf(stderr, "[CI_TRACE] PKCS7 parse failed\n");
        goto check_done;
    }

    const uint8_t* embedded = NULL;
    size_t embedded_len = 0;
    if (!ci_extract_spc_file_digest(cert_copy, cert_copy_size,
                                    &embedded, &embedded_len)) {
        if (getenv("LWK_CI_TRACE"))
            fprintf(stderr, "[CI_TRACE] SpcIndirectData digest not found\n");
        ci_parsed_chain_free(&parsed);
        goto check_done;
    }
    int digest_match = embedded_len == digest_bytes &&
                       memcmp(embedded, digest_copy, digest_bytes) == 0;
    if (getenv("LWK_CI_TRACE")) {
        fprintf(stderr, "[CI_TRACE] embedded_len=%zu digest_match=%d chain=%zu\n",
                embedded_len, digest_match, parsed.count);
    }
    if (!digest_match) {
        ci_parsed_chain_free(&parsed);
        goto check_done;
    }

    uint64_t not_before = 0, not_after = 0;
    uint64_t chain_va = ci_ensure_chain_from_info(
        &parsed, &not_before, &not_after);
    if (chain_va) {
        ci_write_signed_policy_info(policy_info, chain_va,
                                    not_before, not_after);
        if (signing_time) {
            uint64_t t = not_before;
            ci_write_optional((void*)(uintptr_t)signing_time, &t,
                              sizeof(t));
        }
        validated = 1;
    }
    ci_parsed_chain_free(&parsed);

check_done:
    free(cert_copy);
    if (validated) {
        LOG_INFO("[CI] CiCheckSignedFile -> STATUS_SUCCESS\n");
        return lwk_stub_override_status("CiCheckSignedFile", STATUS_SUCCESS);
    }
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
        LWK_FILE_OPEN* open = lwk_fs_open_from_object(file_object);
        const uint64_t file_size = open ? lwk_fs_node_size(open->node) : 0;
        uint8_t* bytes = NULL;
        size_t actual = 0;
        int read_ok = 0;
        if (file_size && file_size <= (uint64_t)SIZE_MAX) {
            bytes = (uint8_t*)malloc((size_t)file_size);
            if (bytes &&
                NT_SUCCESS(lwk_fs_read(open, 0, bytes, (size_t)file_size,
                                       &actual)))
                read_ok = 1;
        }

        LWK_CI_PARSED_CHAIN parsed;
        memset(&parsed, 0, sizeof(parsed));
        const LWK_CI_PARSED_CHAIN* chain = NULL;
        const char* source = "none";
        int chain_from_pe = 0;
        LWK_CI_PE_LAYOUT pe_layout;
        memset(&pe_layout, 0, sizeof(pe_layout));
        int had_cert_table = 0;
        if (read_ok && actual &&
            ci_parse_pe_authenticode(bytes, actual, &parsed,
                                     &had_cert_table)) {
            chain = &parsed;
            source = "pe_cert_table";
            chain_from_pe = 1;
        }
        if (!chain) {
            const LWK_CI_PARSED_CHAIN* override = ci_get_override_chain();
            if (override) {
                chain = override;
                source = "override_pkcs7";
            }
        }
        if (!chain && ci_parse_fixture_chain(&parsed)) {
            chain = &parsed;
            source = "vgc_fixture";
        }

        uint64_t leaf_not_before = 0;
        uint64_t leaf_not_after = 0;
        uint64_t chain_va = ci_ensure_chain_from_info(
            chain, &leaf_not_before, &leaf_not_after);
        if (chain_va) {
            if (!leaf_not_before)
                leaf_not_before = LWK_VGC_CHAIN_NOT_BEFORE;
            if (!leaf_not_after)
                leaf_not_after = LWK_VGC_CHAIN_NOT_AFTER;
            ci_write_signed_policy_info(policy_info, chain_va,
                                        leaf_not_before, leaf_not_after);
            if (signing_time) {
                uint64_t signing_time_value = leaf_not_before;
                ci_write_optional((void*)(uintptr_t)signing_time,
                                  &signing_time_value,
                                  sizeof(signing_time_value));
            }
        }

        uint8_t file_hash[EVP_MAX_MD_SIZE];
        memset(file_hash, 0, sizeof(file_hash));
        unsigned int hash_size = 0;
        uint32_t hash_calg = LWK_CI_CALG_SHA256;
        int have_hash = 0;
        if (read_ok && actual) {
            if (chain_from_pe &&
                ci_parse_pe_layout(bytes, actual, &pe_layout) &&
                pe_layout.has_cert_table && chain) {
                const uint32_t calg = chain->digest_algorithm;
                if (ci_calg_supported(calg)) {
                    size_t digest_len = 0;
                    if (ci_authenticode_pe_digest(
                            bytes, actual, &pe_layout, calg, file_hash,
                            &digest_len) &&
                        digest_len <= sizeof(file_hash)) {
                        hash_size = (unsigned int)digest_len;
                        hash_calg = calg;
                        have_hash = 1;
                    }
                }
            }
            if (!have_hash) {
                unsigned int len = 0;
                if (EVP_Digest(bytes, actual, file_hash, &len,
                               EVP_sha256(), NULL) == 1 &&
                    len <= sizeof(file_hash)) {
                    hash_size = len;
                    hash_calg = LWK_CI_CALG_SHA256;
                    have_hash = 1;
                }
            }
        }
        ci_auth_diag(source, chain, file_hash, hash_size, hash_calg);
        (void)had_cert_table;

        if (digest && digest_size) {
            if (have_hash) {
                if (*digest_size >= hash_size)
                    ci_write_optional(digest, file_hash, hash_size);
                const uint32_t out_size = (uint32_t)hash_size;
                ci_write_optional(digest_size, &out_size, sizeof(out_size));
                if (digest_identifier)
                    ci_write_optional(digest_identifier, &hash_calg,
                                      sizeof(hash_calg));
            } else {
                const uint32_t zero = 0;
                ci_write_optional(digest_size, &zero, sizeof(zero));
                if (digest_identifier)
                    ci_write_optional(digest_identifier, &zero, sizeof(zero));
            }
        } else if (digest_size) {
            const uint32_t zero = 0;
            ci_write_optional(digest_size, &zero, sizeof(zero));
        }
        ci_parsed_chain_free(&parsed);
        free(bytes);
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

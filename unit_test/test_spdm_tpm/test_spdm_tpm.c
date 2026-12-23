/**
 *  Copyright Notice:
 *  Copyright 2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "spdm_unit_test.h"
#include "library/spdm_common_lib.h"
#include "library/spdm_crypt_lib.h"
#include "library/spdm_crypt_ext_lib.h"
#include "internal/libspdm_device_secret_lib.h"
#include "internal/libspdm_common_lib.h"
#include "hal/library/responder/measlib.h"
#include "hal/library/responder/key_pair_info.h"
#include "industry_standard/spdm_secured_message.h"
#include "keys.h"
#include "library/spdm_tpm_quote_opaque.h"
#include "library/spdm_tpm_pcr.h"

#include <pthread.h>
#include <tss2/tss2_mu.h>
#include <openssl/x509.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/param_build.h>
#include "cryptlib_openssl/key_context.h"

/* Offline tests use a synthetic slot even in a signing-only build. */
#if LIBSPDM_TPM_IAK_SLOT_ID == LIBSPDM_TPM_IAK_SLOT_NONE
#define TEST_IAK_SLOT 5
#else
#define TEST_IAK_SLOT LIBSPDM_TPM_IAK_SLOT_ID
#endif

static const uint8_t m_test_pcr_profile[] = LIBSPDM_TPM_PCR_MEASUREMENT_INDICES;
#define TEST_PCR_PROFILE m_test_pcr_profile, LIBSPDM_ARRAY_SIZE(m_test_pcr_profile)

static bool is_tpm_available(void)
{
    return (getenv("TPM2TOOLS_TCTI") != NULL);
}

/* --------------------------------------------------------------------------
 * Offline / Parameter Validation & Invariant Tests
 * -------------------------------------------------------------------------- */

static void test_tpm_device_init(void **state)
{
    bool status;

    if (!is_tpm_available()) {
        skip();
    }

    status = libspdm_tpm_device_init();
    assert_true(status);

    /* Test idempotency */
    status = libspdm_tpm_device_init();
    assert_true(status);
}

static void test_tpm_key_handle_null_params(void **state)
{
    void *context = NULL;
    bool status;

    status = libspdm_tpm_get_pvt_key_handle(NULL, &context);
    assert_false(status);
    assert_null(context);

    status = libspdm_tpm_get_pvt_key_handle("handle:0x81000021", NULL);
    assert_false(status);

    status = libspdm_tpm_get_pub_key_handle(NULL, &context);
    assert_false(status);
    assert_null(context);

    status = libspdm_tpm_get_pub_key_handle("handle:0x81000021", NULL);
    assert_false(status);
}

/* Offline CERT_CAP slot-0 policy (no TPM / key-pair discovery required). */
static void test_spdm_tpm_cert_cap_preserves_slot0(void **state)
{
    const bool quote_only_id_iak[] = { false, true };
    const uint8_t slots_id_iak[] = { 0x1, (uint8_t)(1u << TEST_IAK_SLOT) };
    const bool quote_only_two_signers[] = { false, false };
    const uint8_t slots_two_signers[] = { 0x1, 0x11 };

    (void)state;

    /* Clearing the only signing slot-0 association must fail. */
    assert_false(libspdm_tpm_cert_cap_preserves_slot0(quote_only_id_iak, slots_id_iak, 2, 0, 0));
    /* IAK-only slot bits do not satisfy CERT_CAP. */
    assert_false(libspdm_tpm_cert_cap_preserves_slot0(quote_only_id_iak, slots_id_iak, 2, 0,
                                                      (uint8_t)(1u << TEST_IAK_SLOT)));
    /* quote_only keys that still hold slot 0 must not satisfy CERT_CAP. */
    {
        const bool quote_only_slot0[] = { false, true };
        const uint8_t slots_quote_holds_slot0[] = { 0x1, 0x1 };

        assert_false(libspdm_tpm_cert_cap_preserves_slot0(quote_only_slot0,
                                                          slots_quote_holds_slot0, 2, 0, 0));
    }
    /* A second signing key that keeps slot 0 allows clearing the first. */
    assert_true(libspdm_tpm_cert_cap_preserves_slot0(quote_only_two_signers, slots_two_signers,
                                                     2, 0, 0));
    assert_false(libspdm_tpm_cert_cap_preserves_slot0(NULL, slots_id_iak, 2, 0, 0));
    assert_false(libspdm_tpm_cert_cap_preserves_slot0(quote_only_id_iak, NULL, 2, 0, 0));
    assert_false(libspdm_tpm_cert_cap_preserves_slot0(quote_only_id_iak, slots_id_iak, 2, 2, 0));
}

static void test_tpm_read_pcr_validation(void **state)
{
    uint8_t buffer[64];
    size_t size;
    bool status;

    size = sizeof(buffer);

    /* NULL buffer */
    status = libspdm_tpm_read_pcr(
        SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_256, 0, NULL, &size);
    assert_false(status);

    /* NULL size */
    status = libspdm_tpm_read_pcr(
        SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_256, 0, buffer, NULL);
    assert_false(status);

    /* Unsupported algorithm */
    size = sizeof(buffer);
    status = libspdm_tpm_read_pcr(0xFFFFFFFF, 0, buffer, &size);
    assert_false(status);

    /* Invalid index (>= 24) */
    size = sizeof(buffer);
    status = libspdm_tpm_read_pcr(
        SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_256, 24, buffer, &size);
    assert_false(status);

    status = libspdm_tpm_read_pcr(
        SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_256, 100, buffer, &size);
    assert_false(status);

    /* Buffer undersize check: should return required size (32 for SHA256) */
    size = 16;
    status = libspdm_tpm_read_pcr(
        SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_256, 0, buffer, &size);
    assert_false(status);
    assert_int_equal(size, 32);

    /* Buffer undersize check: SHA384 requires 48 bytes */
    size = 16;
    status = libspdm_tpm_read_pcr(
        SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_384, 0, buffer, &size);
    assert_false(status);
    assert_int_equal(size, 48);
}

static void test_tpm_read_nv_validation(void **state)
{
    void *buffer = NULL;
    size_t size = 0;
    bool status;

    status = libspdm_tpm_read_nv(0x1500021, NULL, &size);
    assert_false(status);

    status = libspdm_tpm_read_nv(0x1500021, &buffer, NULL);
    assert_false(status);
    assert_null(buffer);
}

static void test_spdm_tpm_security_stubs(void **state)
{
    void *data = NULL;
    size_t size = 0;
    void *context = NULL;
    bool status;

    /* Raw private keys must never be readable from the TPM stub */
    status = libspdm_read_responder_private_key(
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256, &data, &size);
    assert_false(status);

    status = libspdm_get_responder_private_key_from_raw_data(
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256, &context);
    assert_false(status);

#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) || (LIBSPDM_ENABLE_CAPABILITY_ENDPOINT_INFO_CAP)
    status = libspdm_read_requester_private_key(
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256, &data, &size);
    assert_false(status);

    status = libspdm_get_requester_private_key_from_raw_data(
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256, &context);
    assert_false(status);
#endif

    status = libspdm_read_responder_public_key(
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256, &data, &size);
    assert_false(status);

    status = libspdm_read_requester_public_key(
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256, &data, &size);
    assert_false(status);
}

#if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP
/* Measurement index of the lowest PCR of LIBSPDM_TPM_PCRS, any non-empty subset of 0-14. */
static uint8_t first_reported_pcr_measurement_index(void)
{
    uint8_t pcr;

    for (pcr = 0; !libspdm_tpm_is_pcr_reported(pcr); pcr++) {
    }
    return libspdm_tpm_pcr_measurement_index(pcr);
}

static void test_spdm_tpm_meas_validation(void **state)
{
    libspdm_context_t context;
    uint8_t record[512];
    size_t record_size;
    uint8_t changed;
    uint8_t count;
    spdm_version_number_t version;

    libspdm_zero_mem(&context, sizeof(context));
    version = SPDM_MESSAGE_VERSION_12 << SPDM_VERSION_NUMBER_SHIFT_BIT;

    /* raw bit stream is not supported for TPM PCR blocks */
    record_size = sizeof(record);
    assert_int_equal(
        libspdm_measurement_collection(
            &context, NULL, version, SPDM_MEASUREMENT_SPECIFICATION_DMTF,
            SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_256,
            first_reported_pcr_measurement_index(),
            SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_RAW_BIT_STREAM_REQUESTED,
            NULL, 0, 0, NULL, &changed, &count, record, &record_size),
        LIBSPDM_STATUS_MEAS_INTERNAL_ERROR);

    /* An unused measurement index is rejected. */
    record_size = sizeof(record);
    assert_int_equal(
        libspdm_measurement_collection(
            &context, NULL, version, SPDM_MEASUREMENT_SPECIFICATION_DMTF,
            SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_256, 0x20,
            0, NULL, 0, 0, NULL, &changed, &count, record, &record_size),
        LIBSPDM_STATUS_MEAS_INVALID_INDEX);

    /* A raw-only connection still answers the total number of measurements: no PCR digest. */
    record_size = sizeof(record);
    assert_int_equal(
        libspdm_measurement_collection(
            &context, NULL, version, SPDM_MEASUREMENT_SPECIFICATION_DMTF,
            SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_RAW_BIT_STREAM_ONLY,
            SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_TOTAL_NUMBER_OF_MEASUREMENTS,
            0, NULL, 0, 0, NULL, &changed, &count, record, &record_size),
        LIBSPDM_STATUS_SUCCESS);
    assert_int_not_equal(count, 0);
}

#if LIBSPDM_MAX_HASH_SIZE < LIBSPDM_SHA512_DIGEST_SIZE
static void test_spdm_tpm_meas_digest_capacity(void **state)
{
    libspdm_context_t context;
    uint8_t record[512];
    size_t record_size = sizeof(record);
    uint8_t changed;
    uint8_t count;
    const spdm_version_number_t version = SPDM_MESSAGE_VERSION_12 << SPDM_VERSION_NUMBER_SHIFT_BIT;

    libspdm_zero_mem(&context, sizeof(context));
    /* A digest larger than this build's PCR snapshot entries is rejected before any TPM read. */
    assert_int_equal(
        libspdm_measurement_collection(
            &context, NULL, version, SPDM_MEASUREMENT_SPECIFICATION_DMTF,
            SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_512,
            SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_ALL_MEASUREMENTS,
            0, NULL, 0, 0, NULL, &changed, &count, record, &record_size),
        LIBSPDM_STATUS_UNSUPPORTED_CAP);
}
#endif

#endif

static void test_spdm_tpm_cert_slot_validation(void **state)
{
    void *data = NULL;
    size_t size = 0;
    void *hash = NULL;
    size_t hash_size = 0;
    bool status;
    uint8_t unconfigured_slot;

    /* Highest slot holding neither a signing chain nor the IAK chain; slot 0 is always signing. */
    for (unconfigured_slot = SPDM_MAX_SLOT_COUNT - 1;
         (unconfigured_slot != 0) &&
         (((LIBSPDM_TPM_RESPONDER_SUPPORTED_SLOT_MASK & (1u << unconfigured_slot)) != 0) ||
          (unconfigured_slot == LIBSPDM_TPM_IAK_SLOT_ID));
         unconfigured_slot--) {
    }

    if (unconfigured_slot != 0) {
        status = libspdm_read_responder_root_public_certificate_slot(
            unconfigured_slot, SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256,
            SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256,
            &data, &size, &hash, &hash_size);
        assert_false(status);

        status = libspdm_read_responder_public_certificate_chain_per_slot(
            unconfigured_slot, SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256,
            SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256,
            &data, &size, &hash, &hash_size);
        assert_false(status);

        /* PQC responder root certificate slot test with invalid slot */
        status = libspdm_read_pqc_responder_root_public_certificate_slot(
            unconfigured_slot, SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256,
            SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256,
            &data, &size, &hash, &hash_size);
        assert_false(status);
    }

    /* Out of range slot (>= SPDM_MAX_SLOT_COUNT) */
    status = libspdm_read_responder_root_public_certificate_slot(
        8, SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256,
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256,
        &data, &size, &hash, &hash_size);
    assert_false(status);

    /* Algorithm 0 is invalid */
    status = libspdm_read_responder_certificate(0, &data, &size);
    assert_false(status);
}

void test_spdm_tpm_quote_validation(void **state)
{
    uint8_t buffer[512];
    size_t size = sizeof(buffer);
    bool status;

    /* libspdm_tpm_quote with NULL quote_buffer_size */
    status = libspdm_tpm_quote(
        LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_0,
        SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_256,
        NULL, 0, NULL, 0, buffer, NULL);
    assert_false(status);

    /* libspdm_tpm_quote with invalid hash algorithm */
    size = sizeof(buffer);
    status = libspdm_tpm_quote(
        LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_0,
        0xFFFFFFFF, NULL, 0, NULL, 0, buffer, &size);
    assert_false(status);

    /* libspdm_tpm_quote with invalid key handle string */
    size = sizeof(buffer);
    status = libspdm_tpm_quote(
        "invalid_handle",
        SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_256,
        NULL, 0, NULL, 0, buffer, &size);
    assert_false(status);

    /* libspdm_tpm_verify_quote with NULL parameters */
    status = libspdm_tpm_verify_quote(
        NULL,
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256,
        SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256,
        buffer, sizeof(buffer), NULL, 0);
    assert_false(status);

    status = libspdm_tpm_verify_quote(
        (void *)1,
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256,
        SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256,
        NULL, sizeof(buffer), NULL, 0);
    assert_false(status);

    status = libspdm_tpm_verify_quote(
        (void *)1,
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256,
        SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256,
        buffer, 0, NULL, 0);
    assert_false(status);
}

/* --------------------------------------------------------------------------
 * TPM Quote OpaqueData and PCR Quote verification (offline, software-signed Quotes)
 * -------------------------------------------------------------------------- */

#define TEST_QUOTE_MAX 1024

static void test_spdm_tpm_read_pcrs_validation(void **state)
{
    uint8_t pcrs[] = {0, 7, 15};
    uint8_t unordered[] = {7, 0};
    uint8_t duplicate[] = {7, 7};
    uint8_t out_of_range[] = {24};
    uint8_t values[3 * 32];
    size_t size;

    /* Size query does not touch the TPM. */
    size = 0;
    assert_false(libspdm_tpm_read_pcrs(SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_256,
                                       pcrs, 3, NULL, &size));
    assert_int_equal(size, 3 * 32);
    size = 0;
    assert_false(libspdm_tpm_read_pcrs(SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_384,
                                       pcrs, 3, NULL, &size));
    assert_int_equal(size, 3 * 48);
    /* Too small: required size returned. */
    size = sizeof(values) - 1;
    assert_false(libspdm_tpm_read_pcrs(SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_256,
                                       pcrs, 3, values, &size));
    assert_int_equal(size, 3 * 32);

    size = sizeof(values);
    assert_false(libspdm_tpm_read_pcrs(SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_256,
                                       NULL, 1, values, &size));
    assert_false(libspdm_tpm_read_pcrs(SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_256,
                                       pcrs, 0, values, &size));
    assert_false(libspdm_tpm_read_pcrs(SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_256,
                                       unordered, 2, values, &size));
    assert_false(libspdm_tpm_read_pcrs(SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_256,
                                       duplicate, 2, values, &size));
    assert_false(libspdm_tpm_read_pcrs(SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_256,
                                       out_of_range, 1, values, &size));
    assert_false(libspdm_tpm_read_pcrs(0xFFFFFFFF, pcrs, 3, values, &size));
    assert_false(libspdm_tpm_read_pcrs(SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_256,
                                       pcrs, 3, values, NULL));
}

typedef struct {
    size_t curve_nid;
    size_t hash_nid;
    TPMI_ALG_HASH sig_hash;
    uint32_t base_hash;
    size_t half_size;
    TPMI_ALG_HASH bank;
    TPM2_ST type;
    TPM2_GENERATED magic;
} test_quote_profile_t;

/* A Quote as libspdm_tpm_quote() returns it: MU(TPM2B_ATTEST) || MU(TPMT_SIGNATURE), signed
 * with a software ECDSA key. pcrDigest = H_sign(PCR values). */
static size_t test_make_quote(void *key, const test_quote_profile_t *profile,
                              const uint8_t *nonce, size_t nonce_size,
                              const uint8_t *pcr_indices, size_t pcr_count,
                              const uint8_t *pcr_values, size_t pcr_values_size,
                              uint8_t *quote)
{
    TPM2B_ATTEST attest;
    TPMS_ATTEST body;
    TPMT_SIGNATURE signature;
    TPMS_PCR_SELECTION *selection;
    uint8_t hash[LIBSPDM_MAX_HASH_SIZE];
    uint8_t raw[132];
    size_t raw_size = sizeof(raw);
    size_t body_size = 0;
    size_t offset = 0;
    size_t i;

    libspdm_zero_mem(&attest, sizeof(attest));
    libspdm_zero_mem(&body, sizeof(body));
    libspdm_zero_mem(&signature, sizeof(signature));
    body.magic = profile->magic;
    body.type = profile->type;
    body.extraData.size = (UINT16)nonce_size;
    libspdm_copy_mem(body.extraData.buffer, sizeof(body.extraData.buffer), nonce, nonce_size);
    body.attested.quote.pcrSelect.count = 1;
    selection = &body.attested.quote.pcrSelect.pcrSelections[0];
    selection->hash = profile->bank;
    selection->sizeofSelect = 3;
    for (i = 0; i < pcr_count; i++) {
        selection->pcrSelect[pcr_indices[i] / 8] |= (uint8_t)(1 << (pcr_indices[i] % 8));
    }
    body.attested.quote.pcrDigest.size = (UINT16)libspdm_get_hash_size(profile->base_hash);
    assert_true(libspdm_hash_all(profile->base_hash, pcr_values, pcr_values_size,
                                 body.attested.quote.pcrDigest.buffer));
    assert_int_equal(Tss2_MU_TPMS_ATTEST_Marshal(&body, attest.attestationData,
                                                 sizeof(attest.attestationData), &body_size),
                     TSS2_RC_SUCCESS);
    attest.size = (UINT16)body_size;

    assert_true(libspdm_hash_all(profile->base_hash, attest.attestationData, body_size, hash));
    assert_true(libspdm_ecdsa_sign(key, profile->hash_nid, hash,
                                   libspdm_get_hash_size(profile->base_hash), raw, &raw_size));
    assert_int_equal(raw_size, profile->half_size * 2);
    signature.sigAlg = TPM2_ALG_ECDSA;
    signature.signature.ecdsa.hash = profile->sig_hash;
    signature.signature.ecdsa.signatureR.size = (UINT16)profile->half_size;
    signature.signature.ecdsa.signatureS.size = (UINT16)profile->half_size;
    libspdm_copy_mem(signature.signature.ecdsa.signatureR.buffer,
                     sizeof(signature.signature.ecdsa.signatureR.buffer), raw,
                     profile->half_size);
    libspdm_copy_mem(signature.signature.ecdsa.signatureS.buffer,
                     sizeof(signature.signature.ecdsa.signatureS.buffer),
                     raw + profile->half_size, profile->half_size);

    assert_int_equal(Tss2_MU_TPM2B_ATTEST_Marshal(&attest, quote, TEST_QUOTE_MAX, &offset),
                     TSS2_RC_SUCCESS);
    assert_int_equal(Tss2_MU_TPMT_SIGNATURE_Marshal(&signature, quote, TEST_QUOTE_MAX, &offset),
                     TSS2_RC_SUCCESS);
    return offset;
}

static void *test_new_ec_key(size_t nid, void **public_key)
{
    uint8_t point[132];
    size_t point_size = sizeof(point);
    void *key;

    key = libspdm_ec_new_by_nid(nid);
    assert_non_null(key);
    assert_true(libspdm_ec_generate_key(key, point, &point_size));
    *public_key = libspdm_ec_new_by_nid(nid);
    assert_non_null(*public_key);
    assert_true(libspdm_ec_set_pub_key(*public_key, point, point_size));
    return key;
}

static void test_spdm_tpm_quote_opaque_encode_parse(void **state)
{
    /* MU(TPM2B_ATTEST) with a 3-byte body, then a 6-byte signature. */
    static const uint8_t quote[] = {
        0x00, 0x03, 0xA1, 0xA2, 0xA3, 0x00, 0x18, 0x00, 0x0B, 0x00, 0x01
    };
    /* Table header (2 elements), then a DMTF element with a 4-byte body. */
    static const uint8_t other_element[] = {
        2, 0, 0, 0, SPDM_REGISTRY_ID_DMTF, 0, 4, 0, 0xDE, 0xAD, 0xBE, 0xEF
    };
    uint8_t opaque[64];
    uint8_t bad[sizeof(opaque) + 4];
    uint8_t multi[2 * sizeof(opaque)];
    size_t multi_size;
    size_t opaque_size;
    size_t required;
    uint8_t slot;
    const void *decoded;
    size_t decoded_size;

    /* Size query and too-small buffer return the required size. */
    required = 0;
    assert_false(libspdm_tpm_quote_opaque_encode(TEST_IAK_SLOT, quote, sizeof(quote),
                                                 NULL, &required));
    assert_int_equal(required, (LIBSPDM_TPM_QUOTE_ELEMENT_OFFSET +
                                LIBSPDM_TPM_QUOTE_ELEMENT_HEADER_SIZE + sizeof(quote) + 3) &
                     ~(size_t)3);
    opaque_size = required - 1;
    assert_false(libspdm_tpm_quote_opaque_encode(TEST_IAK_SLOT, quote, sizeof(quote),
                                                 opaque, &opaque_size));
    assert_int_equal(opaque_size, required);

    opaque_size = sizeof(opaque);
    assert_true(libspdm_tpm_quote_opaque_encode(TEST_IAK_SLOT, quote, sizeof(quote),
                                                opaque, &opaque_size));
    assert_int_equal(opaque_size, required);
    assert_int_equal(opaque_size % 4, 0);
    /* OpaqueDataFmt1 general opaque data table with one TCG element */
    assert_int_equal(opaque[0], 1);
    assert_int_equal(opaque[4], SPDM_REGISTRY_ID_TCG);
    assert_int_equal(opaque[5], LIBSPDM_TPM_QUOTE_VENDOR_ID_LEN);
    assert_int_equal(libspdm_read_uint16(opaque + 6), LIBSPDM_TPM_QUOTE_TCG_VENDOR_ID);
    assert_int_equal(libspdm_read_uint16(opaque + 8),
                     LIBSPDM_TPM_QUOTE_ELEMENT_HEADER_SIZE + sizeof(quote));
    assert_int_equal(opaque[LIBSPDM_TPM_QUOTE_ELEMENT_OFFSET], LIBSPDM_TPM_QUOTE_ELEMENT_VERSION);
    assert_int_equal(opaque[LIBSPDM_TPM_QUOTE_ELEMENT_OFFSET + 1], TEST_IAK_SLOT);
    assert_int_equal(libspdm_read_uint16(opaque + LIBSPDM_TPM_QUOTE_ELEMENT_OFFSET + 2), 5);
    assert_int_equal(libspdm_read_uint16(opaque + LIBSPDM_TPM_QUOTE_ELEMENT_OFFSET + 4), 6);

    assert_int_equal(libspdm_tpm_quote_opaque_parse(opaque, opaque_size, &slot, &decoded,
                                                    &decoded_size),
                     LIBSPDM_TPM_QUOTE_OPAQUE_VALID);
    assert_int_equal(slot, TEST_IAK_SLOT);
    assert_int_equal(decoded_size, sizeof(quote));
    assert_memory_equal(decoded, quote, sizeof(quote));
    assert_int_equal(libspdm_tpm_quote_opaque_parse(NULL, 0, &slot, &decoded, &decoded_size),
                     LIBSPDM_TPM_QUOTE_OPAQUE_ABSENT);

    /* Encode rejects an invalid slot and a Quote without a signature. */
    opaque_size = sizeof(opaque);
    assert_false(libspdm_tpm_quote_opaque_encode(SPDM_MAX_SLOT_COUNT, quote, sizeof(quote),
                                                 opaque, &opaque_size));
    opaque_size = sizeof(opaque);
    assert_false(libspdm_tpm_quote_opaque_encode(TEST_IAK_SLOT, quote, 5,
                                                 bad, &opaque_size));

    /* Check how the parser classifies each change to a valid table. */
    opaque_size = sizeof(opaque);
    assert_true(libspdm_tpm_quote_opaque_encode(TEST_IAK_SLOT, quote, sizeof(quote),
                                                opaque, &opaque_size));
#define ASSERT_QUOTE_PARSE_STATUS(offset, value, expected) \
    do { \
        libspdm_copy_mem(bad, sizeof(bad), opaque, opaque_size); \
        bad[(offset)] = (uint8_t)(value); \
        assert_int_equal(libspdm_tpm_quote_opaque_parse(bad, opaque_size, &slot, &decoded, \
                                                        &decoded_size), (expected)); \
    } while (0)
    /* TotalElements disagrees with the buffer after a Quote header was seen. */
    ASSERT_QUOTE_PARSE_STATUS(0, 2, LIBSPDM_TPM_QUOTE_OPAQUE_MALFORMED);
    ASSERT_QUOTE_PARSE_STATUS(1, 1, LIBSPDM_TPM_QUOTE_OPAQUE_MALFORMED); /* reserved */
    ASSERT_QUOTE_PARSE_STATUS(0, 0, LIBSPDM_TPM_QUOTE_OPAQUE_MALFORMED); /* empty table */
    ASSERT_QUOTE_PARSE_STATUS(4, SPDM_REGISTRY_ID_DMTF, LIBSPDM_TPM_QUOTE_OPAQUE_ABSENT);
    /* Wrong VendorIDLen breaks the element layout before a Quote body is accepted. */
    ASSERT_QUOTE_PARSE_STATUS(5, 1, LIBSPDM_TPM_QUOTE_OPAQUE_MALFORMED); /* VendorIDLen */
    ASSERT_QUOTE_PARSE_STATUS(6, opaque[6] ^ 1, LIBSPDM_TPM_QUOTE_OPAQUE_ABSENT); /* vendor ID */
    /* A TCG element whose body is not a well-formed version-1 Quote is another element, not a
     * malformed Quote: OpaqueElementDataLen (still within the padding), version, IAK slot,
     * attest_size, signature_size and TPM2B_ATTEST.size. The Quote policy catches a peer that
     * garbles its Quote this way. */
    ASSERT_QUOTE_PARSE_STATUS(8, opaque[8] + 1, LIBSPDM_TPM_QUOTE_OPAQUE_ABSENT);
    ASSERT_QUOTE_PARSE_STATUS(LIBSPDM_TPM_QUOTE_ELEMENT_OFFSET, LIBSPDM_TPM_QUOTE_ELEMENT_VERSION + 1,
                              LIBSPDM_TPM_QUOTE_OPAQUE_ABSENT);
    ASSERT_QUOTE_PARSE_STATUS(LIBSPDM_TPM_QUOTE_ELEMENT_OFFSET + 1, SPDM_MAX_SLOT_COUNT,
                              LIBSPDM_TPM_QUOTE_OPAQUE_ABSENT);
    ASSERT_QUOTE_PARSE_STATUS(LIBSPDM_TPM_QUOTE_ELEMENT_OFFSET + 2, 4,
                              LIBSPDM_TPM_QUOTE_OPAQUE_ABSENT); /* attest_size */
    ASSERT_QUOTE_PARSE_STATUS(LIBSPDM_TPM_QUOTE_ELEMENT_OFFSET + 4, 4,
                              LIBSPDM_TPM_QUOTE_OPAQUE_ABSENT); /* signature_size */
    ASSERT_QUOTE_PARSE_STATUS(LIBSPDM_TPM_QUOTE_ELEMENT_OFFSET +
                              LIBSPDM_TPM_QUOTE_ELEMENT_HEADER_SIZE + 1, 4,
                              LIBSPDM_TPM_QUOTE_OPAQUE_ABSENT); /* TPM2B_ATTEST.size */
    /* OpaqueElementDataLen past the element padding breaks the table layout. */
    ASSERT_QUOTE_PARSE_STATUS(8, opaque[8] + 4, LIBSPDM_TPM_QUOTE_OPAQUE_MALFORMED);
    ASSERT_QUOTE_PARSE_STATUS(opaque_size - 1, 1, LIBSPDM_TPM_QUOTE_OPAQUE_MALFORMED); /* padding */
#undef ASSERT_QUOTE_PARSE_STATUS
    /* Truncated, trailing data, empty. */
    assert_int_equal(libspdm_tpm_quote_opaque_parse(opaque, opaque_size - 4, &slot, &decoded,
                                                    &decoded_size),
                     LIBSPDM_TPM_QUOTE_OPAQUE_MALFORMED);
    assert_int_equal(libspdm_tpm_quote_opaque_parse(opaque, LIBSPDM_TPM_QUOTE_ELEMENT_OFFSET - 2,
                                                    &slot, &decoded, &decoded_size),
                     LIBSPDM_TPM_QUOTE_OPAQUE_MALFORMED);
    libspdm_copy_mem(bad, sizeof(bad), opaque, opaque_size);
    libspdm_zero_mem(bad + opaque_size, 4);
    assert_int_equal(libspdm_tpm_quote_opaque_parse(bad, opaque_size + 4, &slot, &decoded,
                                                    &decoded_size),
                     LIBSPDM_TPM_QUOTE_OPAQUE_MALFORMED);
    assert_int_equal(libspdm_tpm_quote_opaque_parse(opaque, 0, &slot, &decoded,
                                                    &decoded_size),
                     LIBSPDM_TPM_QUOTE_OPAQUE_ABSENT);
    assert_int_equal(libspdm_tpm_quote_opaque_parse(NULL, opaque_size, &slot, &decoded,
                                                    &decoded_size),
                     LIBSPDM_TPM_QUOTE_OPAQUE_MALFORMED);

    /* Other elements are skipped; a second Quote element is ambiguous. */
    multi_size = sizeof(other_element);
    libspdm_copy_mem(multi, sizeof(multi), other_element, sizeof(other_element));
    libspdm_copy_mem(multi + multi_size, sizeof(multi) - multi_size, opaque + 4,
                     opaque_size - 4);
    multi_size += opaque_size - 4;
    assert_int_equal(libspdm_tpm_quote_opaque_parse(multi, multi_size, &slot, &decoded,
                                                    &decoded_size),
                     LIBSPDM_TPM_QUOTE_OPAQUE_VALID);
    assert_int_equal(decoded_size, sizeof(quote));
    assert_memory_equal(decoded, quote, sizeof(quote));
    libspdm_copy_mem(multi + 4, sizeof(multi) - 4, opaque + 4, opaque_size - 4);
    libspdm_copy_mem(multi + opaque_size, sizeof(multi) - opaque_size, opaque + 4,
                     opaque_size - 4);
    assert_int_equal(libspdm_tpm_quote_opaque_parse(multi, 2 * opaque_size - 4, &slot, &decoded,
                                                    &decoded_size),
                     LIBSPDM_TPM_QUOTE_OPAQUE_MALFORMED);

    /* Another TCG element that shares the Quote vendor ID is skipped, before or after the
     * Quote; on its own it leaves the Quote absent. */
    {
        static const uint8_t foreign_tcg[] = {
            SPDM_REGISTRY_ID_TCG, LIBSPDM_TPM_QUOTE_VENDOR_ID_LEN,
            (uint8_t)LIBSPDM_TPM_QUOTE_TCG_VENDOR_ID,
            (uint8_t)(LIBSPDM_TPM_QUOTE_TCG_VENDOR_ID >> 8),
            4, 0, LIBSPDM_TPM_QUOTE_ELEMENT_VERSION + 1, 0, 0, 0
        };
        size_t foreign_size;

        foreign_size = (sizeof(foreign_tcg) + 3) & ~(size_t)3;
        libspdm_zero_mem(multi, sizeof(multi));
        multi[0] = 2;
        libspdm_copy_mem(multi + 4, sizeof(multi) - 4, foreign_tcg, sizeof(foreign_tcg));
        libspdm_copy_mem(multi + 4 + foreign_size, sizeof(multi) - 4 - foreign_size,
                         opaque + 4, opaque_size - 4);
        multi_size = foreign_size + opaque_size;
        assert_int_equal(libspdm_tpm_quote_opaque_parse(multi, multi_size, &slot, &decoded,
                                                        &decoded_size),
                         LIBSPDM_TPM_QUOTE_OPAQUE_VALID);
        assert_int_equal(decoded_size, sizeof(quote));
        assert_memory_equal(decoded, quote, sizeof(quote));

        libspdm_zero_mem(multi, sizeof(multi));
        multi[0] = 2;
        libspdm_copy_mem(multi + 4, sizeof(multi) - 4, opaque + 4, opaque_size - 4);
        libspdm_copy_mem(multi + opaque_size, sizeof(multi) - opaque_size, foreign_tcg,
                         sizeof(foreign_tcg));
        assert_int_equal(libspdm_tpm_quote_opaque_parse(multi, multi_size, &slot, &decoded,
                                                        &decoded_size),
                         LIBSPDM_TPM_QUOTE_OPAQUE_VALID);

        libspdm_zero_mem(multi, sizeof(multi));
        multi[0] = 1;
        libspdm_copy_mem(multi + 4, sizeof(multi) - 4, foreign_tcg, sizeof(foreign_tcg));
        assert_int_equal(libspdm_tpm_quote_opaque_parse(multi, 4 + foreign_size, &slot, &decoded,
                                                        &decoded_size),
                         LIBSPDM_TPM_QUOTE_OPAQUE_ABSENT);
    }

    /* In-place encoding of a Quote already at LIBSPDM_TPM_QUOTE_OPAQUE_QUOTE_OFFSET gives the
     * same bytes as encoding a separate Quote, including the zero padding. */
    {
        uint8_t in_place[sizeof(opaque)];
        size_t in_place_size;

        libspdm_set_mem(in_place, sizeof(in_place), 0xCC);
        libspdm_copy_mem(in_place + LIBSPDM_TPM_QUOTE_OPAQUE_QUOTE_OFFSET,
                         sizeof(in_place) - LIBSPDM_TPM_QUOTE_OPAQUE_QUOTE_OFFSET,
                         quote, sizeof(quote));
        in_place_size = sizeof(in_place);
        assert_true(libspdm_tpm_quote_opaque_encode(
                        TEST_IAK_SLOT, in_place + LIBSPDM_TPM_QUOTE_OPAQUE_QUOTE_OFFSET,
                        sizeof(quote), in_place, &in_place_size));
        assert_int_equal(in_place_size, opaque_size);
        assert_memory_equal(in_place, opaque, opaque_size);

        /* A Quote at any other offset inside the output buffer is rejected, not overwritten. */
        libspdm_copy_mem(in_place + LIBSPDM_TPM_QUOTE_OPAQUE_QUOTE_OFFSET + 4,
                         sizeof(in_place) - LIBSPDM_TPM_QUOTE_OPAQUE_QUOTE_OFFSET - 4,
                         quote, sizeof(quote));
        in_place_size = sizeof(in_place);
        assert_false(libspdm_tpm_quote_opaque_encode(
                         TEST_IAK_SLOT, in_place + LIBSPDM_TPM_QUOTE_OPAQUE_QUOTE_OFFSET + 4,
                         sizeof(quote), in_place, &in_place_size));
    }

    /* Responder merge order: Quote table first, then callback element bodies. */
    multi_size = opaque_size + sizeof(other_element) - sizeof(spdm_general_opaque_data_table_header_t);
    libspdm_copy_mem(multi, sizeof(multi), opaque, opaque_size);
    libspdm_copy_mem(multi + opaque_size, sizeof(multi) - opaque_size,
                     other_element + sizeof(spdm_general_opaque_data_table_header_t),
                     sizeof(other_element) - sizeof(spdm_general_opaque_data_table_header_t));
    multi[0] = (uint8_t)(opaque[0] + 1);
    assert_int_equal(libspdm_tpm_quote_opaque_parse(multi, multi_size, &slot, &decoded,
                                                    &decoded_size),
                     LIBSPDM_TPM_QUOTE_OPAQUE_VALID);
    assert_int_equal(slot, TEST_IAK_SLOT);
    assert_int_equal(decoded_size, sizeof(quote));
    assert_memory_equal(decoded, quote, sizeof(quote));
}

/* A curve of the size of a NIST curve but not one of them (secp256k1) does not verify a Quote. */
static void test_spdm_tpm_verify_quote_curve(void **state)
{
    static const test_quote_profile_t p256 = {
        LIBSPDM_CRYPTO_NID_SECP256R1, LIBSPDM_CRYPTO_NID_SHA256, TPM2_ALG_SHA256,
        SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256, 32, TPM2_ALG_SHA256,
        TPM2_ST_ATTEST_QUOTE, TPM2_GENERATED_VALUE
    };
    const uint32_t bank = SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_256;
    uint8_t pcrs[] = {0, 7, 15};
    uint8_t values[3 * 32];
    uint8_t nonce[SPDM_NONCE_SIZE];
    uint8_t quote[TEST_QUOTE_MAX];
    size_t quote_size;
    libspdm_key_context key;

    libspdm_set_mem(values, sizeof(values), 0x3C);
    libspdm_set_mem(nonce, sizeof(nonce), 0xA5);
    key.evp_pkey = EVP_EC_gen("secp256k1");
    assert_non_null(key.evp_pkey);
    quote_size = test_make_quote(&key, &p256, nonce, sizeof(nonce), pcrs, 3, values,
                                 sizeof(values), quote);
    assert_false(libspdm_tpm_verify_quote_pcrs(&key, quote, quote_size, nonce, sizeof(nonce),
                                               bank, pcrs, 3, values, sizeof(values)));
    EVP_PKEY_free(key.evp_pkey);
}

static void test_spdm_tpm_verify_quote_pcrs(void **state)
{
    static const test_quote_profile_t p256 = {
        LIBSPDM_CRYPTO_NID_SECP256R1, LIBSPDM_CRYPTO_NID_SHA256, TPM2_ALG_SHA256,
        SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256, 32, TPM2_ALG_SHA256,
        TPM2_ST_ATTEST_QUOTE, TPM2_GENERATED_VALUE
    };
#if LIBSPDM_SHA384_SUPPORT
    /* PCR bank (SHA-256) and Quote signing hash (SHA-384) are independent. */
    static const test_quote_profile_t p384 = {
        LIBSPDM_CRYPTO_NID_SECP384R1, LIBSPDM_CRYPTO_NID_SHA384, TPM2_ALG_SHA384,
        SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_384, 48, TPM2_ALG_SHA256,
        TPM2_ST_ATTEST_QUOTE, TPM2_GENERATED_VALUE
    };
#endif
    const uint32_t bank = SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_256;
    const test_quote_profile_t *profiles[] = {
        &p256,
#if LIBSPDM_SHA384_SUPPORT
        &p384,
#endif
    };
    test_quote_profile_t profile;
    uint8_t pcrs[] = {0, 7, 15};
    uint8_t other_pcrs[] = {0, 7, 16};
    uint8_t values[3 * 32];
    uint8_t nonce[SPDM_NONCE_SIZE];
    uint8_t quote[TEST_QUOTE_MAX + 1];
    size_t quote_size;
    void *key;
    void *public_key;
    void *other_key;
    void *other_public_key;
    size_t i;

    for (i = 0; i < sizeof(values); i++) {
        values[i] = (uint8_t)i;
    }
    for (i = 0; i < sizeof(nonce); i++) {
        nonce[i] = (uint8_t)(0xA0 + i);
    }

    for (i = 0; i < LIBSPDM_ARRAY_SIZE(profiles); i++) {
        profile = *profiles[i];
        key = test_new_ec_key(profile.curve_nid, &public_key);
        other_key = test_new_ec_key(profile.curve_nid, &other_public_key);
        libspdm_ec_free(other_key);

        quote_size = test_make_quote(key, &profile, nonce, sizeof(nonce), pcrs, 3, values,
                                     sizeof(values), quote);
        if (((profile.curve_nid == LIBSPDM_CRYPTO_NID_SECP256R1) &&
             !LIBSPDM_ECDSA_P256_SUPPORT) ||
            ((profile.curve_nid == LIBSPDM_CRYPTO_NID_SECP384R1) &&
             !LIBSPDM_ECDSA_P384_SUPPORT)) {
            assert_false(libspdm_tpm_verify_quote_pcrs(public_key, quote, quote_size,
                                                       nonce, sizeof(nonce), bank, pcrs, 3,
                                                       values, sizeof(values)));
            libspdm_ec_free(public_key);
            libspdm_ec_free(other_public_key);
            libspdm_ec_free(key);
            continue;
        }
        assert_true(libspdm_tpm_verify_quote_pcrs(public_key, quote, quote_size, nonce,
                                                  sizeof(nonce), bank, pcrs, 3, values,
                                                  sizeof(values)));
        /* The PCR-agnostic verifier accepts P-256 and P-384 Quotes as well. */
        assert_true(libspdm_tpm_verify_quote(
                        public_key,
                        (profile.half_size == 48) ?
                        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P384 :
                        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256,
                        (profile.sig_hash == TPM2_ALG_SHA384) ?
                        SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_384 :
                        bank,
                        quote, quote_size, nonce, sizeof(nonce)));

        /* Another key, nonce, PCR value, PCR list or bank. */
        assert_false(libspdm_tpm_verify_quote_pcrs(other_public_key, quote, quote_size, nonce,
                                                   sizeof(nonce), bank, pcrs, 3, values,
                                                   sizeof(values)));
        nonce[0] ^= 1;
        assert_false(libspdm_tpm_verify_quote_pcrs(public_key, quote, quote_size, nonce,
                                                   sizeof(nonce), bank, pcrs, 3, values,
                                                   sizeof(values)));
        nonce[0] ^= 1;
        assert_false(libspdm_tpm_verify_quote_pcrs(public_key, quote, quote_size, nonce,
                                                   sizeof(nonce) - 1, bank, pcrs, 3, values,
                                                   sizeof(values)));
        values[40] ^= 1;
        assert_false(libspdm_tpm_verify_quote_pcrs(public_key, quote, quote_size, nonce,
                                                   sizeof(nonce), bank, pcrs, 3, values,
                                                   sizeof(values)));
        values[40] ^= 1;
        assert_false(libspdm_tpm_verify_quote_pcrs(public_key, quote, quote_size, nonce,
                                                   sizeof(nonce), bank, pcrs, 2, values, 64));
        assert_false(libspdm_tpm_verify_quote_pcrs(public_key, quote, quote_size, nonce,
                                                   sizeof(nonce), bank, other_pcrs, 3, values,
                                                   sizeof(values)));
        assert_false(libspdm_tpm_verify_quote_pcrs(public_key, quote, quote_size, nonce,
                                                   sizeof(nonce), bank, pcrs, 3, values,
                                                   sizeof(values) - 1));
        assert_false(libspdm_tpm_verify_quote_pcrs(public_key, quote, quote_size, nonce,
                                                   sizeof(nonce),
                                                   SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_384,
                                                   pcrs, 3, values, sizeof(values)));
        /* Truncated, trailing byte, tampered signature. */
        assert_false(libspdm_tpm_verify_quote_pcrs(public_key, quote, quote_size - 1, nonce,
                                                   sizeof(nonce), bank, pcrs, 3, values,
                                                   sizeof(values)));
        quote[quote_size] = 0;
        assert_false(libspdm_tpm_verify_quote_pcrs(public_key, quote, quote_size + 1, nonce,
                                                   sizeof(nonce), bank, pcrs, 3, values,
                                                   sizeof(values)));
        quote[quote_size - 1] ^= 1;
        assert_false(libspdm_tpm_verify_quote_pcrs(public_key, quote, quote_size, nonce,
                                                   sizeof(nonce), bank, pcrs, 3, values,
                                                   sizeof(values)));

        /* Signed by the key, but not a TPM-generated Quote, or a Quote of another bank. */
        profile.magic = 0;
        quote_size = test_make_quote(key, &profile, nonce, sizeof(nonce), pcrs, 3, values,
                                     sizeof(values), quote);
        assert_false(libspdm_tpm_verify_quote_pcrs(public_key, quote, quote_size, nonce,
                                                   sizeof(nonce), bank, pcrs, 3, values,
                                                   sizeof(values)));
        profile = *profiles[i];
        profile.type = TPM2_ST_ATTEST_CERTIFY;
        quote_size = test_make_quote(key, &profile, nonce, sizeof(nonce), pcrs, 3, values,
                                     sizeof(values), quote);
        assert_false(libspdm_tpm_verify_quote_pcrs(public_key, quote, quote_size, nonce,
                                                   sizeof(nonce), bank, pcrs, 3, values,
                                                   sizeof(values)));
        profile = *profiles[i];
        profile.bank = TPM2_ALG_SHA384;
        quote_size = test_make_quote(key, &profile, nonce, sizeof(nonce), pcrs, 3, values,
                                     sizeof(values), quote);
        assert_false(libspdm_tpm_verify_quote_pcrs(public_key, quote, quote_size, nonce,
                                                   sizeof(nonce), bank, pcrs, 3, values,
                                                   sizeof(values)));

        /* Parameter validation. */
        assert_false(libspdm_tpm_verify_quote_pcrs(NULL, quote, quote_size, nonce,
                                                   sizeof(nonce), bank, pcrs, 3, values,
                                                   sizeof(values)));
        assert_false(libspdm_tpm_verify_quote_pcrs(public_key, quote, quote_size, NULL, 0,
                                                   bank, pcrs, 3, values, sizeof(values)));
        assert_false(libspdm_tpm_verify_quote_pcrs(public_key, quote, quote_size, nonce,
                                                   sizeof(nonce), bank, NULL, 3, values,
                                                   sizeof(values)));

        libspdm_ec_free(other_public_key);
        libspdm_ec_free(public_key);
        libspdm_ec_free(key);
    }
}

static size_t test_append_block(uint8_t *record, size_t offset, uint8_t index, uint8_t type,
                                const uint8_t *value, size_t value_size)
{
    spdm_measurement_block_dmtf_t *block = (void *)(record + offset);

    block->measurement_block_common_header.index = index;
    block->measurement_block_common_header.measurement_specification =
        SPDM_MEASUREMENT_SPECIFICATION_DMTF;
    block->measurement_block_common_header.measurement_size =
        (uint16_t)(sizeof(spdm_measurement_block_dmtf_header_t) + value_size);
    block->measurement_block_dmtf_header.dmtf_spec_measurement_value_type = type;
    block->measurement_block_dmtf_header.dmtf_spec_measurement_value_size = (uint16_t)value_size;
    libspdm_copy_mem(block + 1, value_size, value, value_size);
    return offset + sizeof(*block) + value_size;
}

static void test_spdm_tpm_verify_quote_measurement_record(void **state)
{
    static const test_quote_profile_t p256 = {
        LIBSPDM_CRYPTO_NID_SECP256R1, LIBSPDM_CRYPTO_NID_SHA256, TPM2_ALG_SHA256,
        SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256, 32, TPM2_ALG_SHA256,
        TPM2_ST_ATTEST_QUOTE, TPM2_GENERATED_VALUE
    };
    const uint32_t bank = SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_256;
    const uint8_t type = SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_IMMUTABLE_ROM;
    const uint8_t reserved_indices[] = {
        SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_TOTAL_NUMBER_OF_MEASUREMENTS,
        SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_ALL_MEASUREMENTS
    };
    uint8_t pcrs[] = {0, 7, 14};
    uint8_t values[3 * 32];
    uint8_t svn[8] = {1};
    uint8_t other_profile[LIBSPDM_TPM_PCR_COUNT];
    uint8_t record[512];
    uint8_t bad[512];
    size_t record_size;
    size_t size;
    uint8_t nonce[SPDM_NONCE_SIZE];
    uint8_t quote[TEST_QUOTE_MAX];
    size_t quote_size;
    void *key;
    void *public_key;
    size_t i;

    for (i = 0; i < sizeof(values); i++) {
        values[i] = (uint8_t)(0x40 + i);
    }
    libspdm_set_mem(nonce, sizeof(nonce), 0x5A);
    key = test_new_ec_key(p256.curve_nid, &public_key);
    quote_size = test_make_quote(key, &p256, nonce, sizeof(nonce), pcrs, 3, values,
                                 sizeof(values), quote);

    /* PCR 14 (0x0F) before PCR 0 (0x01) and an SVN block (0x10) in between. */
    record_size = test_append_block(record, 0, 0x0F, type, values + 64, 32);
    record_size = test_append_block(record, record_size, 0x10,
                                    SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_RAW_BIT_STREAM |
                                    SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_SECURE_VERSION_NUMBER,
                                    svn, sizeof(svn));
    record_size = test_append_block(record, record_size, 0x01, type, values, 32);
    record_size = test_append_block(record, record_size, 0x08, type, values + 32, 32);
    assert_true(libspdm_tpm_verify_quote_measurement_record(public_key, quote, quote_size,
                                                            nonce, sizeof(nonce), bank,
                                                            TEST_PCR_PROFILE,
                                                            record, record_size));

    /* The caller's index profile selects the PCR blocks: PCR 7 now at index 0x20. */
    libspdm_copy_mem(other_profile, sizeof(other_profile), m_test_pcr_profile,
                     sizeof(m_test_pcr_profile));
    other_profile[7] = 0x20;
    assert_false(libspdm_tpm_verify_quote_measurement_record(public_key, quote, quote_size,
                                                             nonce, sizeof(nonce), bank,
                                                             other_profile,
                                                             sizeof(other_profile),
                                                             record, record_size));
    size = test_append_block(bad, 0, 0x0F, type, values + 64, 32);
    size = test_append_block(bad, size, 0x01, type, values, 32);
    size = test_append_block(bad, size, 0x20, type, values + 32, 32);
    assert_true(libspdm_tpm_verify_quote_measurement_record(public_key, quote, quote_size,
                                                            nonce, sizeof(nonce), bank,
                                                            other_profile, sizeof(other_profile),
                                                            bad, size));
    /* A measurement index may not report two PCRs; empty and oversized profiles. */
    other_profile[8] = 0x20;
    assert_false(libspdm_tpm_verify_quote_measurement_record(public_key, quote, quote_size,
                                                             nonce, sizeof(nonce), bank,
                                                             other_profile,
                                                             sizeof(other_profile),
                                                             bad, size));
    assert_false(libspdm_tpm_verify_quote_measurement_record(public_key, quote, quote_size,
                                                             nonce, sizeof(nonce), bank,
                                                             m_test_pcr_profile, 0,
                                                             record, record_size));
    assert_false(libspdm_tpm_verify_quote_measurement_record(public_key, quote, quote_size,
                                                             nonce, sizeof(nonce), bank,
                                                             m_test_pcr_profile, 25,
                                                             record, record_size));

    /* A PCR value the Quote does not attest. */
    libspdm_copy_mem(bad, sizeof(bad), record, record_size);
    bad[record_size - 1] ^= 1;
    assert_false(libspdm_tpm_verify_quote_measurement_record(public_key, quote, quote_size,
                                                             nonce, sizeof(nonce), bank,
                                                             TEST_PCR_PROFILE,
                                                             bad, record_size));
    /* A quoted PCR missing from the record, a truncated record. */
    assert_false(libspdm_tpm_verify_quote_measurement_record(public_key, quote, quote_size,
                                                             nonce, sizeof(nonce), bank,
                                                             TEST_PCR_PROFILE,
                                                             record,
                                                             record_size - sizeof(
                                                                 spdm_measurement_block_dmtf_t) -
                                                             32));
    assert_false(libspdm_tpm_verify_quote_measurement_record(public_key, quote, quote_size,
                                                             nonce, sizeof(nonce), bank,
                                                             TEST_PCR_PROFILE,
                                                             record, record_size - 1));
    /* A PCR reported twice. */
    size = test_append_block(bad, 0, 0x01, type, values, 32);
    libspdm_copy_mem(bad + size, sizeof(bad) - size, record, record_size);
    assert_false(libspdm_tpm_verify_quote_measurement_record(public_key, quote, quote_size,
                                                             nonce, sizeof(nonce), bank,
                                                             TEST_PCR_PROFILE,
                                                             bad, size + record_size));
    /* A raw bit stream PCR block. */
    libspdm_copy_mem(bad, sizeof(bad), record, record_size);
    ((spdm_measurement_block_dmtf_t *)bad)->measurement_block_dmtf_header
    .dmtf_spec_measurement_value_type |= SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_RAW_BIT_STREAM;
    assert_false(libspdm_tpm_verify_quote_measurement_record(public_key, quote, quote_size,
                                                             nonce, sizeof(nonce), bank,
                                                             TEST_PCR_PROFILE,
                                                             bad, record_size));
    /* A non-PCR DMTF block (the SVN after PCR 14) whose value overruns the block. */
    libspdm_copy_mem(bad, sizeof(bad), record, record_size);
    ((spdm_measurement_block_dmtf_t *)(bad + sizeof(spdm_measurement_block_dmtf_t) + 32))
    ->measurement_block_dmtf_header.dmtf_spec_measurement_value_size = sizeof(svn) + 1;
    assert_false(libspdm_tpm_verify_quote_measurement_record(public_key, quote, quote_size,
                                                             nonce, sizeof(nonce), bank,
                                                             TEST_PCR_PROFILE,
                                                             bad, record_size));
    /* A well-formed extra block with a reserved index (0 or 0xFF). */
    for (i = 0; i < LIBSPDM_ARRAY_SIZE(reserved_indices); i++) {
        libspdm_copy_mem(bad, sizeof(bad), record, record_size);
        size = test_append_block(bad, record_size, reserved_indices[i],
                                 SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_RAW_BIT_STREAM |
                                 SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_SECURE_VERSION_NUMBER,
                                 svn, sizeof(svn));
        assert_false(libspdm_tpm_verify_quote_measurement_record(public_key, quote, quote_size,
                                                                 nonce, sizeof(nonce), bank,
                                                                 TEST_PCR_PROFILE,
                                                                 bad, size));
    }
    /* No PCR block at all, another bank, another nonce. */
    size = test_append_block(bad, 0, 0x10,
                             SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_RAW_BIT_STREAM |
                             SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_SECURE_VERSION_NUMBER,
                             svn, sizeof(svn));
    assert_false(libspdm_tpm_verify_quote_measurement_record(public_key, quote, quote_size,
                                                             nonce, sizeof(nonce), bank,
                                                             TEST_PCR_PROFILE,
                                                             bad, size));
    assert_false(libspdm_tpm_verify_quote_measurement_record(
                     public_key, quote, quote_size, nonce, sizeof(nonce),
                     SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_384, TEST_PCR_PROFILE,
                     record, record_size));
    nonce[0] ^= 1;
    assert_false(libspdm_tpm_verify_quote_measurement_record(public_key, quote, quote_size,
                                                             nonce, sizeof(nonce), bank,
                                                             TEST_PCR_PROFILE,
                                                             record, record_size));

    libspdm_ec_free(public_key);
    libspdm_ec_free(key);
}

static void test_spdm_tpm_quote_pcr_banks(void **state)
{
    static const struct {
        uint32_t spdm_hash;
        TPMI_ALG_HASH tpm_hash;
        size_t digest_size;
    } banks[] = {
        {SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_256, TPM2_ALG_SHA256, 32},
        {SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_384, TPM2_ALG_SHA384, 48},
        {SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_512, TPM2_ALG_SHA512, 64},
        {SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SM3_256, TPM2_ALG_SM3_256, 32},
    };
    static const uint32_t sha3[] = {
        SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA3_256,
        SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA3_384,
        SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA3_512
    };
    test_quote_profile_t profile = {
        LIBSPDM_CRYPTO_NID_SECP256R1, LIBSPDM_CRYPTO_NID_SHA256, TPM2_ALG_SHA256,
        SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256, 32, TPM2_ALG_SHA256,
        TPM2_ST_ATTEST_QUOTE, TPM2_GENERATED_VALUE
    };
    uint8_t pcrs[] = {0};
    uint8_t values[64] = {0};
    uint8_t nonce[SPDM_NONCE_SIZE] = {0};
    uint8_t quote[TEST_QUOTE_MAX];
    uint8_t record[128];
    size_t quote_size;
    size_t record_size;
    size_t i;
    size_t j;
    void *key;
    void *public_key;

    key = test_new_ec_key(profile.curve_nid, &public_key);
    for (i = 0; i < LIBSPDM_ARRAY_SIZE(banks); i++) {
        profile.bank = banks[i].tpm_hash;
        quote_size = test_make_quote(key, &profile, nonce, sizeof(nonce), pcrs, 1, values,
                                     banks[i].digest_size, quote);
        record_size = test_append_block(record, 0, 1,
                                        SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_IMMUTABLE_ROM,
                                        values, banks[i].digest_size);
        assert_true(libspdm_tpm_verify_quote_pcrs(public_key, quote, quote_size, nonce,
                                                  sizeof(nonce), banks[i].spdm_hash, pcrs, 1,
                                                  values, banks[i].digest_size));
        assert_true(libspdm_tpm_verify_quote_measurement_record(public_key, quote, quote_size,
                                                                nonce, sizeof(nonce),
                                                                banks[i].spdm_hash,
                                                                TEST_PCR_PROFILE, record,
                                                                record_size));
        if (i < LIBSPDM_ARRAY_SIZE(sha3)) {
            assert_false(libspdm_tpm_verify_quote_pcrs(public_key, quote, quote_size, nonce,
                                                       sizeof(nonce), sha3[i], pcrs, 1,
                                                       values, banks[i].digest_size));
            assert_false(libspdm_tpm_verify_quote_measurement_record(
                             public_key, quote, quote_size, nonce, sizeof(nonce), sha3[i],
                             TEST_PCR_PROFILE, record, record_size));
        }
        for (j = 0; j < LIBSPDM_ARRAY_SIZE(banks); j++) {
            if (i == j) {
                continue;
            }
            /* Equal digest lengths must not make distinct PCR banks interchangeable. */
            assert_false(libspdm_tpm_verify_quote_pcrs(public_key, quote, quote_size, nonce,
                                                       sizeof(nonce), banks[j].spdm_hash, pcrs,
                                                       1, values, banks[i].digest_size));
            assert_false(libspdm_tpm_verify_quote_measurement_record(public_key, quote,
                                                                     quote_size, nonce,
                                                                     sizeof(nonce),
                                                                     banks[j].spdm_hash,
                                                                     TEST_PCR_PROFILE,
                                                                     record, record_size));
        }
    }
    libspdm_ec_free(public_key);
    libspdm_ec_free(key);
}

/* Self-signed test certificates with TCG DevID fields: SubjectAltName otherName
 * hardwareModuleName {hwType 2.23.133.1.2, hwSerialNum 0011223344556677}; certificatePolicies
 * 2.23.133.11.1.1 + 2.23.133.11.1.3 (IAK) or 2.23.133.11.1.1 only (plain). */
static const uint8_t m_test_tcg_iak_cert[] = {
    0x30, 0x82, 0x01, 0xa7, 0x30, 0x82, 0x01, 0x4d, 0xa0, 0x03, 0x02, 0x01,
    0x02, 0x02, 0x14, 0x6a, 0xb0, 0x69, 0x3c, 0xc8, 0x6b, 0x5f, 0xc5, 0xb3,
    0x1a, 0x04, 0x0c, 0x6e, 0x56, 0x81, 0x38, 0x30, 0x64, 0x0a, 0xb7, 0x30,
    0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30,
    0x13, 0x31, 0x11, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x08,
    0x74, 0x65, 0x73, 0x74, 0x20, 0x49, 0x41, 0x4b, 0x30, 0x1e, 0x17, 0x0d,
    0x32, 0x36, 0x31, 0x31, 0x31, 0x31, 0x30, 0x36, 0x30, 0x37, 0x31, 0x36,
    0x5a, 0x17, 0x0d, 0x32, 0x36, 0x31, 0x31, 0x31, 0x32, 0x30, 0x36, 0x30,
    0x37, 0x31, 0x36, 0x5a, 0x30, 0x13, 0x31, 0x11, 0x30, 0x0f, 0x06, 0x03,
    0x55, 0x04, 0x03, 0x0c, 0x08, 0x74, 0x65, 0x73, 0x74, 0x20, 0x49, 0x41,
    0x4b, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d,
    0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
    0x03, 0x42, 0x00, 0x04, 0xcb, 0xd8, 0x99, 0x12, 0xf7, 0x1b, 0xca, 0xb2,
    0x14, 0xe7, 0xd5, 0x76, 0x6c, 0xf7, 0x3a, 0x19, 0x4a, 0x82, 0xbf, 0x8d,
    0x7c, 0x3b, 0xe7, 0xf4, 0xfe, 0xe7, 0x54, 0x50, 0xd7, 0xd7, 0x52, 0x01,
    0xdc, 0x4c, 0x0e, 0x89, 0xee, 0xd1, 0x39, 0x02, 0xf7, 0x88, 0x35, 0xe9,
    0x20, 0x1a, 0x53, 0x0d, 0x07, 0xa2, 0xb8, 0x20, 0x28, 0xf4, 0x7b, 0x3e,
    0xd0, 0x58, 0xb4, 0x81, 0x6b, 0x9a, 0x2c, 0x29, 0xa3, 0x7f, 0x30, 0x7d,
    0x30, 0x2d, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x01, 0x01, 0xff, 0x04, 0x23,
    0x30, 0x21, 0xa0, 0x1f, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07,
    0x08, 0x04, 0xa0, 0x13, 0x30, 0x11, 0x06, 0x05, 0x67, 0x81, 0x05, 0x01,
    0x02, 0x04, 0x08, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x30,
    0x1d, 0x06, 0x03, 0x55, 0x1d, 0x20, 0x04, 0x16, 0x30, 0x14, 0x30, 0x08,
    0x06, 0x06, 0x67, 0x81, 0x05, 0x0b, 0x01, 0x01, 0x30, 0x08, 0x06, 0x06,
    0x67, 0x81, 0x05, 0x0b, 0x01, 0x03, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d,
    0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80, 0x30, 0x1d,
    0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0xb0, 0xad, 0xf6,
    0xd2, 0x08, 0xb9, 0xd5, 0x38, 0x19, 0x71, 0xa0, 0xe1, 0x1a, 0x01, 0x98,
    0x4c, 0xc9, 0xce, 0x94, 0x26, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48,
    0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x48, 0x00, 0x30, 0x45, 0x02, 0x20,
    0x61, 0x7f, 0x54, 0x3c, 0x51, 0xeb, 0x60, 0x11, 0x34, 0x28, 0xdb, 0x87,
    0x20, 0x1a, 0xd4, 0x91, 0xab, 0xf6, 0x49, 0x69, 0xea, 0x2b, 0x64, 0xe9,
    0xc4, 0xd5, 0x38, 0x69, 0x8e, 0x8e, 0xd8, 0xab, 0x02, 0x21, 0x00, 0xac,
    0xb7, 0x94, 0x0e, 0xb1, 0xb3, 0x86, 0x01, 0x31, 0xa7, 0xef, 0x2e, 0x6f,
    0xb1, 0x2f, 0x59, 0x5c, 0xf6, 0x6e, 0x6b, 0x11, 0x18, 0xa0, 0x7f, 0xfe,
    0x22, 0xf4, 0xac, 0x8b, 0xd6, 0x62, 0x57,
};
static const uint8_t m_test_tcg_plain_cert[] = {
    0x30, 0x82, 0x01, 0x8e, 0x30, 0x82, 0x01, 0x33, 0xa0, 0x03, 0x02, 0x01,
    0x02, 0x02, 0x14, 0x3b, 0xc9, 0x8c, 0xf5, 0x6f, 0xe1, 0xce, 0x55, 0x85,
    0x7e, 0x05, 0x76, 0x0b, 0x4d, 0x28, 0x90, 0x8c, 0x8c, 0xdb, 0xac, 0x30,
    0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30,
    0x13, 0x31, 0x11, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x08,
    0x74, 0x65, 0x73, 0x74, 0x20, 0x49, 0x41, 0x4b, 0x30, 0x1e, 0x17, 0x0d,
    0x32, 0x36, 0x31, 0x31, 0x31, 0x31, 0x30, 0x36, 0x30, 0x37, 0x31, 0x36,
    0x5a, 0x17, 0x0d, 0x32, 0x36, 0x31, 0x31, 0x31, 0x32, 0x30, 0x36, 0x30,
    0x37, 0x31, 0x36, 0x5a, 0x30, 0x13, 0x31, 0x11, 0x30, 0x0f, 0x06, 0x03,
    0x55, 0x04, 0x03, 0x0c, 0x08, 0x74, 0x65, 0x73, 0x74, 0x20, 0x49, 0x41,
    0x4b, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d,
    0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
    0x03, 0x42, 0x00, 0x04, 0xcb, 0xd8, 0x99, 0x12, 0xf7, 0x1b, 0xca, 0xb2,
    0x14, 0xe7, 0xd5, 0x76, 0x6c, 0xf7, 0x3a, 0x19, 0x4a, 0x82, 0xbf, 0x8d,
    0x7c, 0x3b, 0xe7, 0xf4, 0xfe, 0xe7, 0x54, 0x50, 0xd7, 0xd7, 0x52, 0x01,
    0xdc, 0x4c, 0x0e, 0x89, 0xee, 0xd1, 0x39, 0x02, 0xf7, 0x88, 0x35, 0xe9,
    0x20, 0x1a, 0x53, 0x0d, 0x07, 0xa2, 0xb8, 0x20, 0x28, 0xf4, 0x7b, 0x3e,
    0xd0, 0x58, 0xb4, 0x81, 0x6b, 0x9a, 0x2c, 0x29, 0xa3, 0x65, 0x30, 0x63,
    0x30, 0x2d, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x01, 0x01, 0xff, 0x04, 0x23,
    0x30, 0x21, 0xa0, 0x1f, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07,
    0x08, 0x04, 0xa0, 0x13, 0x30, 0x11, 0x06, 0x05, 0x67, 0x81, 0x05, 0x01,
    0x02, 0x04, 0x08, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x30,
    0x13, 0x06, 0x03, 0x55, 0x1d, 0x20, 0x04, 0x0c, 0x30, 0x0a, 0x30, 0x08,
    0x06, 0x06, 0x67, 0x81, 0x05, 0x0b, 0x01, 0x01, 0x30, 0x1d, 0x06, 0x03,
    0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0xb0, 0xad, 0xf6, 0xd2, 0x08,
    0xb9, 0xd5, 0x38, 0x19, 0x71, 0xa0, 0xe1, 0x1a, 0x01, 0x98, 0x4c, 0xc9,
    0xce, 0x94, 0x26, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d,
    0x04, 0x03, 0x02, 0x03, 0x49, 0x00, 0x30, 0x46, 0x02, 0x21, 0x00, 0x96,
    0xbf, 0xd8, 0x25, 0x9f, 0x03, 0xb3, 0x14, 0xf9, 0x6d, 0x4a, 0x12, 0x9e,
    0x33, 0xca, 0xf3, 0x1d, 0x84, 0x58, 0x04, 0x6e, 0x12, 0x46, 0xb7, 0xf0,
    0xf7, 0x26, 0x8d, 0xeb, 0x07, 0x57, 0xc5, 0x02, 0x21, 0x00, 0xf4, 0x76,
    0x58, 0xe5, 0xe8, 0x2e, 0x56, 0x7d, 0xc8, 0xdc, 0x2d, 0x4e, 0x79, 0x5b,
    0xfc, 0x5b, 0x4c, 0xa6, 0x68, 0xb2, 0x0b, 0xe4, 0x8e, 0x4e, 0x94, 0x1f,
    0x40, 0xf1, 0x8b, 0xb1, 0xdc, 0xcf,
};

static void test_spdm_tpm_cert_device_identity(void **state)
{
    static const uint8_t expected[] = {
        0x30, 0x11, 0x06, 0x05, 0x67, 0x81, 0x05, 0x01, 0x02,
        0x04, 0x08, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77
    };
    static const uint8_t tpm20_oid[] = {0x06, 0x05, 0x67, 0x81, 0x05, 0x01, 0x02};
    uint8_t name[LIBSPDM_TPM_HW_MODULE_NAME_MAX_SIZE];
    size_t name_size;
    uint32_t policy_flags;
    uint8_t cert[sizeof(m_test_tcg_iak_cert)];
    size_t i;

    name_size = sizeof(name);
    policy_flags = 0;
    assert_true(libspdm_tpm_get_cert_device_identity(m_test_tcg_iak_cert,
                                                     sizeof(m_test_tcg_iak_cert), name,
                                                     &name_size, &policy_flags));
    assert_int_equal(name_size, sizeof(expected));
    assert_memory_equal(name, expected, sizeof(expected));
    assert_true((policy_flags & LIBSPDM_TPM_CERT_POLICY_RESTRICTED) != 0);
    assert_true((policy_flags & LIBSPDM_TPM_CERT_POLICY_RESIDENCY) != 0);
    assert_true((policy_flags &
                 (LIBSPDM_TPM_CERT_POLICY_FIXED | LIBSPDM_TPM_CERT_POLICY_INTENDED_USE_DEVID)) == 0);

    name_size = sizeof(name);
    policy_flags = LIBSPDM_TPM_CERT_POLICY_RESTRICTED;
    assert_true(libspdm_tpm_get_cert_device_identity(m_test_tcg_plain_cert,
                                                     sizeof(m_test_tcg_plain_cert), name,
                                                     &name_size, &policy_flags));
    assert_memory_equal(name, expected, sizeof(expected));
    assert_true((policy_flags & LIBSPDM_TPM_CERT_POLICY_RESTRICTED) == 0);
    assert_true((policy_flags & LIBSPDM_TPM_CERT_POLICY_RESIDENCY) != 0);

    /* Buffer too small, NULL parameters. */
    name_size = sizeof(expected) - 1;
    assert_false(libspdm_tpm_get_cert_device_identity(m_test_tcg_iak_cert,
                                                      sizeof(m_test_tcg_iak_cert), name,
                                                      &name_size, &policy_flags));
    name_size = sizeof(name);
    assert_false(libspdm_tpm_get_cert_device_identity(NULL, sizeof(m_test_tcg_iak_cert), name,
                                                      &name_size, &policy_flags));
    assert_false(libspdm_tpm_get_cert_device_identity(m_test_tcg_iak_cert,
                                                      sizeof(m_test_tcg_iak_cert), name,
                                                      &name_size, NULL));

    /* hwType other than TPM 2.0. */
    libspdm_copy_mem(cert, sizeof(cert), m_test_tcg_iak_cert, sizeof(m_test_tcg_iak_cert));
    for (i = 0; i + sizeof(tpm20_oid) <= sizeof(cert); i++) {
        if (libspdm_consttime_is_mem_equal(cert + i, tpm20_oid, sizeof(tpm20_oid))) {
            break;
        }
    }
    assert_true(i + sizeof(tpm20_oid) <= sizeof(cert));
    cert[i + sizeof(tpm20_oid) - 1] = 0x03;
    name_size = sizeof(name);
    assert_false(libspdm_tpm_get_cert_device_identity(cert, sizeof(cert), name, &name_size,
                                                      &policy_flags));
}

static void test_spdm_tpm_cert_public_key(void **state)
{
    uint32_t algorithm;
    void *public_key;

    /* The IAK's algorithm is independent of the SPDM identity signature algorithm. */
    assert_true(libspdm_tpm_get_public_key_from_cert(m_test_tcg_iak_cert,
                                                     sizeof(m_test_tcg_iak_cert),
                                                     &algorithm, &public_key));
    assert_int_equal(algorithm, SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256);
    libspdm_asym_free(algorithm, public_key);

    assert_false(libspdm_tpm_get_public_key_from_cert(m_test_tcg_iak_cert,
                                                      sizeof(m_test_tcg_iak_cert) - 1,
                                                      &algorithm, &public_key));
    assert_null(public_key);
    assert_false(libspdm_tpm_get_public_key_from_cert(NULL, 0, &algorithm, &public_key));
}

static void test_spdm_tpm_cert_public_key_algorithms(void **state)
{
    static const struct {
        const char *group;
        uint32_t algorithm;
    } cases[] = {
        {"prime256v1", LIBSPDM_ECDSA_P256_SUPPORT ?
         SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256 : 0},
        {"secp384r1", LIBSPDM_ECDSA_P384_SUPPORT ?
         SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P384 : 0},
        {"secp521r1", LIBSPDM_ECDSA_P521_SUPPORT ?
         SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P521 : 0},
        {"secp256k1", 0},
    };
#if (LIBSPDM_RSA_SSA_2048_SUPPORT) || (LIBSPDM_RSA_PSS_2048_SUPPORT)
    EVP_PKEY *rsa_key;
#endif
    X509 *certificate;
    EVP_PKEY *key;
    const unsigned char *ptr;
    unsigned char *der;
    int der_size;
    size_t index;
    uint32_t algorithm;
    void *public_key;

    for (index = 0; index < LIBSPDM_ARRAY_SIZE(cases); index++) {
        key = EVP_EC_gen(cases[index].group);
        assert_non_null(key);
        ptr = m_test_tcg_iak_cert;
        certificate = d2i_X509(NULL, &ptr, sizeof(m_test_tcg_iak_cert));
        assert_non_null(certificate);
        /* Only the public key is parsed here; this API does not authenticate the certificate. */
        assert_int_equal(X509_set_pubkey(certificate, key), 1);
        EVP_PKEY_free(key);
        assert_true(i2d_re_X509_tbs(certificate, NULL) > 0);
        der = NULL;
        der_size = i2d_X509(certificate, &der);
        assert_true(der_size > 0);
        X509_free(certificate);
        assert_int_equal(libspdm_tpm_get_public_key_from_cert(der, (size_t)der_size,
                                                              &algorithm, &public_key),
                         cases[index].algorithm != 0);
        assert_int_equal(algorithm, cases[index].algorithm);
        if (cases[index].algorithm != 0) {
            libspdm_asym_free(algorithm, public_key);
        } else {
            assert_null(public_key);
        }
        OPENSSL_free(der);
    }

#if (LIBSPDM_RSA_SSA_2048_SUPPORT) || (LIBSPDM_RSA_PSS_2048_SUPPORT)
    rsa_key = EVP_RSA_gen(2048);
    assert_non_null(rsa_key);
    ptr = m_test_tcg_iak_cert;
    certificate = d2i_X509(NULL, &ptr, sizeof(m_test_tcg_iak_cert));
    assert_non_null(certificate);
    assert_int_equal(X509_set_pubkey(certificate, rsa_key), 1);
    EVP_PKEY_free(rsa_key);
    assert_true(i2d_re_X509_tbs(certificate, NULL) > 0);
    der = NULL;
    der_size = i2d_X509(certificate, &der);
    assert_true(der_size > 0);
    X509_free(certificate);
    algorithm = 0;
    public_key = NULL;
    assert_true(libspdm_tpm_get_public_key_from_cert(der, (size_t)der_size,
                                                     &algorithm, &public_key));
    assert_int_equal(algorithm, LIBSPDM_RSA_SSA_2048_SUPPORT ?
                     SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_2048 :
                     SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSAPSS_2048);
    libspdm_asym_free(algorithm, public_key);
    OPENSSL_free(der);
#endif
}

/* RSA and RSA-PSS keys with the same public components must compare equal. */
static void test_spdm_tpm_rsa_pss_public_keys_equal(void **state)
{
#if (LIBSPDM_RSA_SSA_SUPPORT) || (LIBSPDM_RSA_PSS_SUPPORT)
    EVP_PKEY *rsa_key;
    EVP_PKEY *pss_key;
    EVP_PKEY_CTX *pss_ctx;
    BIGNUM *n;
    BIGNUM *e;
    OSSL_PARAM_BLD *bld;
    OSSL_PARAM *params;
    libspdm_key_context rsa_context;
    libspdm_key_context pss_context;

    rsa_key = EVP_RSA_gen(2048);
    assert_non_null(rsa_key);
    n = NULL;
    e = NULL;
    assert_int_equal(EVP_PKEY_get_bn_param(rsa_key, OSSL_PKEY_PARAM_RSA_N, &n), 1);
    assert_int_equal(EVP_PKEY_get_bn_param(rsa_key, OSSL_PKEY_PARAM_RSA_E, &e), 1);
    bld = OSSL_PARAM_BLD_new();
    assert_non_null(bld);
    assert_int_equal(OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_N, n), 1);
    assert_int_equal(OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_E, e), 1);
    params = OSSL_PARAM_BLD_to_param(bld);
    assert_non_null(params);
    pss_ctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA-PSS", NULL);
    assert_non_null(pss_ctx);
    pss_key = NULL;
    assert_int_equal(EVP_PKEY_fromdata_init(pss_ctx), 1);
    assert_int_equal(EVP_PKEY_fromdata(pss_ctx, &pss_key, EVP_PKEY_PUBLIC_KEY, params), 1);
    assert_non_null(pss_key);
    assert_int_equal(EVP_PKEY_id(pss_key), EVP_PKEY_RSA_PSS);
    rsa_context.evp_pkey = rsa_key;
    pss_context.evp_pkey = pss_key;
    assert_true(libspdm_tpm_public_keys_equal(&rsa_context, &pss_context));
    EVP_PKEY_free(pss_key);
    EVP_PKEY_CTX_free(pss_ctx);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    BN_free(n);
    BN_free(e);
    EVP_PKEY_free(rsa_key);
#else
    skip();
#endif
}

/* These tests exercise extension parsing only; certificate authentication is the caller's job. */
static uint8_t *test_tpm_cert_extension(uint8_t *cert, size_t cert_size, uint8_t oid_last)
{
    uint8_t oid[] = {0x55, 0x1D, 0};
    uint8_t extension[128];
    size_t extension_size;
    size_t offset;

    oid[2] = oid_last;
    extension_size = sizeof(extension);
    assert_true(libspdm_x509_get_extension_data(cert, cert_size, oid, sizeof(oid), extension,
                                                &extension_size));
    for (offset = 0; offset + extension_size <= cert_size; offset++) {
        if (libspdm_consttime_is_mem_equal(cert + offset, extension, extension_size)) {
            return cert + offset;
        }
    }
    fail();
    return NULL;
}

static void test_spdm_tpm_cert_identity_validation(void **state)
{
    uint8_t cert[sizeof(m_test_tcg_iak_cert)];
    uint8_t name[LIBSPDM_TPM_HW_MODULE_NAME_MAX_SIZE];
    uint8_t *extension;
    size_t name_size;
    size_t i;
    uint32_t policy_flags;

    /* A SAN with no hardwareModuleName leaves the binding decision to the caller. */
    libspdm_copy_mem(cert, sizeof(cert), m_test_tcg_iak_cert, sizeof(cert));
    extension = test_tpm_cert_extension(cert, sizeof(cert), 0x11);
    extension[13] = 0x05; /* Replace the hardwareModuleName OID with another OID. */
    name_size = sizeof(name);
    assert_true(libspdm_tpm_get_cert_device_identity(cert, sizeof(cert), name, &name_size,
                                                     &policy_flags));
    assert_int_equal(name_size, 0);
    assert_true((policy_flags & LIBSPDM_TPM_CERT_POLICY_RESTRICTED) != 0);

    /* Leave a NULL TLV after the serial, hardware sequence, otherName value, or SAN. */
    for (i = 0; i < 4; i++) {
        libspdm_copy_mem(cert, sizeof(cert), m_test_tcg_iak_cert, sizeof(cert));
        extension = test_tpm_cert_extension(cert, sizeof(cert), 0x11);
        extension[26] = 6;
        extension[33] = 0x05;
        extension[34] = 0;
        if (i >= 1) {
            extension[17] -= 2;
        }
        if (i >= 2) {
            extension[15] -= 2;
        }
        if (i >= 3) {
            extension[3] -= 2;
            extension[1] -= 2;
        }
        name_size = sizeof(name);
        assert_false(libspdm_tpm_get_cert_device_identity(cert, sizeof(cert), name, &name_size,
                                                          &policy_flags));
    }

    /* An IAK is a fixedTPM restricted key: a CA may assert fixed together with restricted. */
    libspdm_copy_mem(cert, sizeof(cert), m_test_tcg_iak_cert, sizeof(cert));
    extension = test_tpm_cert_extension(cert, sizeof(cert), 0x20);
    extension[11] = 2;
    name_size = sizeof(name);
    assert_true(libspdm_tpm_get_cert_device_identity(cert, sizeof(cert), name, &name_size,
                                                     &policy_flags));
    assert_int_equal(policy_flags,
                     LIBSPDM_TPM_CERT_POLICY_FIXED | LIBSPDM_TPM_CERT_POLICY_RESTRICTED);

    /* A restricted assertion must not coexist with intendedUseDevID or a duplicate. */
    for (i = 3; i <= 4; i++) {
        libspdm_copy_mem(cert, sizeof(cert), m_test_tcg_iak_cert, sizeof(cert));
        extension = test_tpm_cert_extension(cert, sizeof(cert), 0x20);
        extension[11] = (uint8_t)i;
        name_size = sizeof(name);
        assert_false(libspdm_tpm_get_cert_device_identity(cert, sizeof(cert), name, &name_size,
                                                          &policy_flags));
    }

    /* Finding restricted first must not hide a malformed later policy. */
    libspdm_copy_mem(cert, sizeof(cert), m_test_tcg_iak_cert, sizeof(cert));
    extension = test_tpm_cert_extension(cert, sizeof(cert), 0x20);
    extension[11] = 3;
    extension[14] = 0x04;
    name_size = sizeof(name);
    assert_false(libspdm_tpm_get_cert_device_identity(cert, sizeof(cert), name, &name_size,
                                                      &policy_flags));

    /* A hardware name without any CA assertion of TPM protection is insufficient. */
    libspdm_copy_mem(cert, sizeof(cert), m_test_tcg_iak_cert, sizeof(cert));
    extension = test_tpm_cert_extension(cert, sizeof(cert), 0x20);
    extension[9] = 0x0C;
    extension[19] = 0x0C;
    name_size = sizeof(name);
    assert_false(libspdm_tpm_get_cert_device_identity(cert, sizeof(cert), name, &name_size,
                                                      &policy_flags));

    /* Residency plus fixed is valid for an unrestricted device identity. */
    libspdm_copy_mem(cert, sizeof(cert), m_test_tcg_iak_cert, sizeof(cert));
    extension = test_tpm_cert_extension(cert, sizeof(cert), 0x20);
    extension[21] = 2;
    name_size = sizeof(name);
    assert_true(libspdm_tpm_get_cert_device_identity(cert, sizeof(cert), name, &name_size,
                                                     &policy_flags));
    assert_true((policy_flags & LIBSPDM_TPM_CERT_POLICY_RESTRICTED) == 0);
    assert_true((policy_flags &
                 (LIBSPDM_TPM_CERT_POLICY_RESIDENCY | LIBSPDM_TPM_CERT_POLICY_FIXED)) ==
                (LIBSPDM_TPM_CERT_POLICY_RESIDENCY | LIBSPDM_TPM_CERT_POLICY_FIXED));
}

/* --------------------------------------------------------------------------
 * Live TPM Simulator Tests (gated by TPM2TOOLS_TCTI)
 * -------------------------------------------------------------------------- */

static void test_tpm_live_read_pcr(void **state)
{
    uint8_t buffer[64];
    size_t size;
    bool status;

    if (!is_tpm_available()) {
        skip();
    }

    size = sizeof(buffer);
    status = libspdm_tpm_read_pcr(
        SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_256, 0, buffer, &size);
    assert_true(status);
    assert_int_equal(size, 32);

    /* Read PCR 1 */
    size = sizeof(buffer);
    status = libspdm_tpm_read_pcr(
        SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_256, 1, buffer, &size);
    assert_true(status);
    assert_int_equal(size, 32);
}

static void test_tpm_live_read_nv(void **state)
{
    void *buffer = NULL;
    size_t size = 0;
    bool status;

    if (!is_tpm_available()) {
        skip();
    }

    status = libspdm_tpm_read_nv(
        LIBSPDM_TPM_HANDLE_RESPONDER_CERTCHAIN_SLOT_0, &buffer, &size);
    assert_true(status);
    assert_non_null(buffer);
    assert_true(size > 0);

    free(buffer);
}

#if defined(LIBSPDM_TPM_COLLECTION_TEST)
static bool m_fail_first_key_discovery;

bool __real_libspdm_tpm_get_signing_key_algorithms(const void *handle,
                                                   uint32_t *asym_algos, uint32_t *hash_algos);

bool __wrap_libspdm_tpm_get_signing_key_algorithms(const void *handle,
                                                   uint32_t *asym_algos, uint32_t *hash_algos)
{
    if (m_fail_first_key_discovery) {
        m_fail_first_key_discovery = false;
        return false;
    }
    return __real_libspdm_tpm_get_signing_key_algorithms(handle, asym_algos, hash_algos);
}
#endif

static void *test_tpm_lookup_identity(void *arg)
{
    uint8_t *id = arg;

    *id = libspdm_tpm_get_key_pair_id_by_slot(
        false, SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256, 0, 0);
    return NULL;
}

/* Run before any other test discovers the responder keys. */
static void test_spdm_tpm_first_lookup(void **state)
{
    pthread_t threads[4];
    uint8_t ids[LIBSPDM_ARRAY_SIZE(threads)];
    size_t created;
    size_t i;

    if (!is_tpm_available()) {
        skip();
    }
#if defined(LIBSPDM_TPM_COLLECTION_TEST)
    m_fail_first_key_discovery = true;
#endif
    for (created = 0; created < LIBSPDM_ARRAY_SIZE(threads); created++) {
        if (pthread_create(&threads[created], NULL, test_tpm_lookup_identity, &ids[created]) != 0) {
            break;
        }
    }
    for (i = 0; i < created; i++) {
        assert_int_equal(pthread_join(threads[i], NULL), 0);
    }
    assert_int_equal(created, LIBSPDM_ARRAY_SIZE(threads));
#if defined(LIBSPDM_TPM_COLLECTION_TEST)
    assert_false(m_fail_first_key_discovery);
#endif
    for (i = 0; i < LIBSPDM_ARRAY_SIZE(ids); i++) {
        assert_int_equal(ids[i], 1);
    }
}

static void test_spdm_tpm_requester_slots(void **state)
{
    const uint32_t hash = SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256;
    const uint16_t asym = SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256;
    const uint8_t *leaf;
    size_t leaf_size;
    void *chain;
    size_t size;
    size_t header_size;
    void *cert_key;
    void *tpm_key;
    uint8_t slot;
    uint8_t id;

    if (!is_tpm_available()) {
        skip();
    }
    header_size = sizeof(spdm_cert_chain_t) + libspdm_get_hash_size(hash);
    for (slot = 0; slot <= SPDM_MAX_SLOT_COUNT; slot++) {
        if ((LIBSPDM_TPM_REQUESTER_SUPPORTED_SLOT_MASK & (1u << slot)) == 0) {
            assert_false(libspdm_read_requester_public_certificate_chain_per_slot(
                             slot, hash, asym, &chain, &size, NULL, NULL));
            continue;
        }
        assert_true(libspdm_read_requester_public_certificate_chain_per_slot(
                        slot, hash, asym, &chain, &size, NULL, NULL));
        assert_true(size > header_size);
        assert_true(libspdm_x509_get_cert_from_cert_chain((uint8_t *)chain + header_size,
                                                          size - header_size, -1, &leaf, &leaf_size));
        assert_true(libspdm_asym_get_public_key_from_x509(asym, leaf, leaf_size, &cert_key));
        id = libspdm_tpm_get_key_pair_id_by_slot(true, asym, 0, slot);
        assert_true(id > 0);
        assert_true(libspdm_tpm_get_pub_key_handle(libspdm_tpm_get_signing_key_handle(true, id),
                                                   &tpm_key));
        assert_true(libspdm_tpm_public_keys_equal(cert_key, tpm_key));
        libspdm_tpm_free_key_context(tpm_key);
        libspdm_asym_free(asym, cert_key);
        free(chain);
    }

    /* Legacy certificate selection stays on slot 0, matching key-pair ID 0 signing. */
    assert_true(libspdm_read_requester_public_certificate_chain(
                    hash, asym, &chain, &size, NULL, NULL));
    assert_true(libspdm_x509_get_cert_from_cert_chain((uint8_t *)chain + header_size,
                                                      size - header_size, -1, &leaf, &leaf_size));
    assert_true(libspdm_asym_get_public_key_from_x509(asym, leaf, leaf_size, &cert_key));
    assert_string_equal(libspdm_tpm_get_signing_key_handle(true, 0),
                        LIBSPDM_TPM_HANDLE_REQUESTER_HANDLE_SLOT_0);
    assert_true(libspdm_tpm_get_pub_key_handle(LIBSPDM_TPM_HANDLE_REQUESTER_HANDLE_SLOT_0,
                                               &tpm_key));
    assert_true(libspdm_tpm_public_keys_equal(cert_key, tpm_key));
    libspdm_tpm_free_key_context(tpm_key);
    libspdm_asym_free(asym, cert_key);
    free(chain);
}

/* Reusing outputs across slots must not expose the previous chain on failure. */
static void test_spdm_tpm_chain_failure_outputs(void **state)
{
    const uint32_t hash_algo = SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256;
    const uint32_t asym = SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256;
    uint8_t previous;
    void *chain = &previous;
    void *hash = &previous;
    size_t size = 1;
    size_t hash_size = 1;

    assert_false(libspdm_read_requester_public_certificate_chain_per_slot(
                     SPDM_MAX_SLOT_COUNT, hash_algo, asym, &chain, &size, &hash, &hash_size));
    assert_null(chain);
    assert_null(hash);
    assert_int_equal(size, 0);
    assert_int_equal(hash_size, 0);

    chain = &previous;
    hash = &previous;
    size = 1;
    hash_size = 1;
    assert_false(libspdm_read_responder_public_certificate_chain_per_slot(
                     SPDM_MAX_SLOT_COUNT, hash_algo, asym, &chain, &size, &hash, &hash_size));
    assert_null(chain);
    assert_null(hash);
    assert_int_equal(size, 0);
    assert_int_equal(hash_size, 0);
}

#if LIBSPDM_TPM_IAK_SLOT_ID != LIBSPDM_TPM_IAK_SLOT_NONE
static void test_spdm_tpm_live_iak_cert_chain(void **state)
{
    const uint32_t hash_algo = SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256;
    const uint32_t asym = SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256;
    void *chain;
    size_t size;
    size_t hash_size;
    size_t header_size;
    const uint8_t *leaf;
    size_t leaf_size;
    void *cert_key;
    void *tpm_key;
    void *root0;
    size_t root0_size;

    if (!is_tpm_available()) {
        skip();
    }
    assert_true(libspdm_read_responder_public_certificate_chain_per_slot(
                    LIBSPDM_TPM_IAK_SLOT_ID, hash_algo, asym, &chain, &size, NULL, &hash_size));
    header_size = sizeof(spdm_cert_chain_t) + hash_size;
    assert_true(size > header_size);
    assert_true(libspdm_x509_get_cert_from_cert_chain((uint8_t *)chain + header_size,
                                                      size - header_size, -1, &leaf, &leaf_size));
    assert_true(libspdm_asym_get_public_key_from_x509(asym, leaf, leaf_size, &cert_key));
    assert_true(libspdm_tpm_get_pub_key_handle(LIBSPDM_TPM_HANDLE_IAK, &tpm_key));
    assert_true(libspdm_tpm_public_keys_equal(cert_key, tpm_key));
    libspdm_asym_free(asym, cert_key);
    libspdm_tpm_free_key_context(tpm_key);
    free(chain);

    assert_true(libspdm_read_responder_root_public_certificate_slot(
                    0, hash_algo, asym, &root0, &root0_size, NULL, NULL));
    assert_true(libspdm_read_responder_root_public_certificate_slot(
                    LIBSPDM_TPM_IAK_SLOT_ID, hash_algo, asym, &chain, &size, NULL, NULL));
    assert_int_equal(size, root0_size);
    assert_memory_equal(chain, root0, size);
    free(root0);
    free(chain);
}
#endif

static void test_spdm_tpm_live_read_certchain(void **state)
{
    void *cert_chain = NULL;
    size_t cert_chain_size = 0;
    void *hash = NULL;
    size_t hash_size = 0;
    spdm_cert_chain_t *chain_header;
    const uint8_t *certificates;
    size_t certificates_size;
    const uint8_t *root;
    size_t root_size;
    const uint8_t *issuer;
    size_t issuer_size;
    const uint8_t *leaf;
    size_t leaf_size;
    char common_name[64];
    size_t common_name_size;
    bool status;

    if (!is_tpm_available()) {
        skip();
    }

    status = libspdm_read_responder_public_certificate_chain(
        SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256,
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256,
        &cert_chain, &cert_chain_size, &hash, &hash_size);
    assert_true(status);
    assert_non_null(cert_chain);
    assert_true(cert_chain_size > sizeof(spdm_cert_chain_t));
    assert_non_null(hash);
    assert_int_equal(hash_size, 32);

    chain_header = (spdm_cert_chain_t *)cert_chain;
    assert_int_equal(chain_header->length, (uint32_t)cert_chain_size);

    /* The NV fixture contains a leaf directly signed by the intermediate CA. */
    certificates = (const uint8_t *)(chain_header + 1) + hash_size;
    certificates_size = cert_chain_size - sizeof(*chain_header) - hash_size;
#if (LIBSPDM_TPM_HANDLE_RESPONDER_CERTCHAIN_SLOT_0 >= 0x01C90100) && \
    (LIBSPDM_TPM_HANDLE_RESPONDER_CERTCHAIN_SLOT_0 <= 0x01C902FF)
    {
        void *expected_chain;
        size_t expected_size;

        /* The fixture also stores the same chain in root-first SPDM order. */
        assert_true(libspdm_tpm_read_nv(0x1500021, &expected_chain, &expected_size));
        assert_int_equal(certificates_size, expected_size);
        assert_memory_equal(certificates, expected_chain, expected_size);
        free(expected_chain);
    }
#endif
    assert_true(libspdm_x509_get_cert_from_cert_chain(certificates, certificates_size, 0,
                                                      &root, &root_size));
    assert_true(libspdm_x509_get_cert_from_cert_chain(certificates, certificates_size, 1,
                                                      &issuer, &issuer_size));
    assert_true(libspdm_x509_get_cert_from_cert_chain(certificates, certificates_size, -1,
                                                      &leaf, &leaf_size));
    common_name_size = sizeof(common_name);
    assert_true(libspdm_tpm_get_issuer_bound_common_name(leaf, leaf_size, issuer, issuer_size,
                                                         common_name, &common_name_size));
    assert_string_equal(common_name, "DMTF libspdm ECP256 responder cert");
    common_name_size = sizeof(common_name);
    assert_false(libspdm_tpm_get_issuer_bound_common_name(leaf, leaf_size, root, root_size,
                                                          common_name, &common_name_size));
    common_name_size = 8;
    assert_false(libspdm_tpm_get_issuer_bound_common_name(leaf, leaf_size, issuer, issuer_size,
                                                          common_name, &common_name_size));

    free(cert_chain);

    /* Test root public certificate extraction */
    status = libspdm_read_responder_root_public_certificate(
        SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256,
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256,
        &cert_chain, &cert_chain_size, &hash, &hash_size);
    assert_true(status);
    assert_non_null(cert_chain);
    assert_true(cert_chain_size > 0);
    free(cert_chain);

    /* Test leaf certificate extraction */
    status = libspdm_read_responder_certificate(
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256,
        &cert_chain, &cert_chain_size);
    assert_true(status);
    assert_non_null(cert_chain);
    assert_true(cert_chain_size > 0);
    free(cert_chain);

    /* Test PQC wrapper calls responder cert */
    status = libspdm_read_pqc_responder_root_public_certificate(
        SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256,
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256,
        &cert_chain, &cert_chain_size, &hash, &hash_size);
    assert_true(status);
    assert_non_null(cert_chain);
    free(cert_chain);
}

#if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP
static void test_spdm_tpm_live_fill_meas_block(void **state)
{
    libspdm_context_t context;
    uint8_t buffer[512];
    spdm_measurement_block_dmtf_t *block;
    size_t record_size;
    uint8_t changed;
    uint8_t count;
    spdm_version_number_t version;

    if (!is_tpm_available()) {
        skip();
    }

    libspdm_zero_mem(&context, sizeof(context));
    version = SPDM_MESSAGE_VERSION_12 << SPDM_VERSION_NUMBER_SHIFT_BIT;
    record_size = sizeof(buffer);
    assert_int_equal(
        libspdm_measurement_collection(
            &context, NULL, version, SPDM_MEASUREMENT_SPECIFICATION_DMTF,
            SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_256,
            first_reported_pcr_measurement_index(),
            0, NULL, 0, 0, NULL, &changed, &count, buffer, &record_size),
        LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(count, 1);
    assert_int_equal(record_size, sizeof(spdm_measurement_block_dmtf_t) + 32);
    block = (spdm_measurement_block_dmtf_t *)buffer;
    assert_int_equal(block->measurement_block_common_header.index,
                     first_reported_pcr_measurement_index());
    assert_int_equal(block->measurement_block_common_header.measurement_specification,
                     SPDM_MEASUREMENT_SPECIFICATION_DMTF);
    assert_int_equal(block->measurement_block_dmtf_header.dmtf_spec_measurement_value_size, 32);
}

#endif

static void test_spdm_tpm_live_sign_and_verify(void **state)
{
    uint8_t digest[32];
    uint8_t signature[128];
    size_t sig_size = sizeof(signature);
    void *cert_data = NULL;
    size_t cert_size = 0;
    void *context = NULL;
    bool status;
    size_t i;

    if (!is_tpm_available()) {
        skip();
    }

    /* Prepare a test digest */
    for (i = 0; i < sizeof(digest); i++) {
        digest[i] = (uint8_t)(i + 1);
    }

    /* Perform TPM signature */
    status = libspdm_responder_data_sign(
        NULL, SPDM_MESSAGE_VERSION_12, 0, 0,
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256, 0,
        SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256, true,
        digest, sizeof(digest), signature, &sig_size);
    assert_true(status);
    assert_true(sig_size > 0);

    /* Read the leaf certificate from NV to verify the signature */
    status = libspdm_read_responder_certificate(
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256,
        &cert_data, &cert_size);
    assert_true(status);
    assert_non_null(cert_data);

    /* Extract public key and verify signature */
    status = libspdm_asym_get_public_key_from_x509(
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256,
        cert_data, cert_size, &context);
    assert_true(status);
    assert_non_null(context);

    status = libspdm_asym_verify_hash(
        SPDM_MESSAGE_VERSION_12, 0,
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256,
        SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256,
        context, digest, sizeof(digest), signature, sig_size);
    assert_true(status);

    libspdm_asym_free(SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256, context);
    free(cert_data);
}

#if LIBSPDM_TPM_IAK_SLOT_ID != LIBSPDM_TPM_IAK_SLOT_NONE
void test_spdm_tpm_live_quote(void **state)
{
    uint8_t quote_buf[1024];
    size_t quote_size = sizeof(quote_buf);
    uint8_t pcr_indices[] = {0, 1};
    uint8_t nonce[32];
    uint8_t bad_nonce[32];
    void *pub_key_ctx = NULL;
    bool status;
    size_t i;

    if (!is_tpm_available()) {
        skip();
    }

    for (i = 0; i < sizeof(nonce); i++) {
        nonce[i] = (uint8_t)(0xA0 + i);
        bad_nonce[i] = (uint8_t)(0xB0 + i);
    }

    /* Perform TPM2 quote directly */
    status = libspdm_tpm_quote(
        LIBSPDM_TPM_HANDLE_IAK,
        SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_256,
        pcr_indices, 2,
        nonce, sizeof(nonce),
        quote_buf, &quote_size);
    assert_true(status);
    assert_true(quote_size > 0);

    /* Verify against the dedicated IAK, never the SPDM identity key. */
    assert_true(libspdm_tpm_get_pub_key_handle(LIBSPDM_TPM_HANDLE_IAK, &pub_key_ctx));

    /* Verify quote with matching nonce */
    status = libspdm_tpm_verify_quote(
        pub_key_ctx,
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256,
        SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_256,
        quote_buf, quote_size,
        nonce, sizeof(nonce));
    assert_true(status);

    /* Verification must fail with wrong nonce */
    status = libspdm_tpm_verify_quote(
        pub_key_ctx,
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256,
        SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_256,
        quote_buf, quote_size,
        bad_nonce, sizeof(bad_nonce));
    assert_false(status);

    /* Verification must fail with tampered quote buffer */
    quote_buf[quote_size - 1] ^= 0xFF;
    status = libspdm_tpm_verify_quote(
        pub_key_ctx,
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256,
        SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_256,
        quote_buf, quote_size,
        nonce, sizeof(nonce));
    assert_false(status);

    libspdm_asym_free(SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256, pub_key_ctx);
}

static void test_spdm_tpm_live_quote_pcrs(void **state)
{
    const uint32_t bank = SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_256;
    uint8_t quote[TEST_QUOTE_MAX];
    size_t quote_size = sizeof(quote);
    const uint8_t pcrs[] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14};
    uint8_t values[sizeof(pcrs) * 32];
    size_t values_size = sizeof(values);
    uint8_t opaque[TEST_QUOTE_MAX + 32];
    size_t opaque_size = sizeof(opaque);
    uint8_t nonce[SPDM_NONCE_SIZE];
    uint8_t slot;
    const void *decoded;
    size_t decoded_size;
    void *public_key = NULL;
    size_t i;

    if (!is_tpm_available()) {
        skip();
    }
    for (i = 0; i < sizeof(nonce); i++) {
        nonce[i] = (uint8_t)(0xC0 + i);
    }
    /* Only the restricted IAK qualifies as the Quote key. */
    assert_true(libspdm_tpm_is_restricted_signing_key(LIBSPDM_TPM_HANDLE_IAK));
    assert_false(libspdm_tpm_is_restricted_signing_key(LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_0));

    /* Read and attest the full profile, spanning multiple TPM2_PCR_Read responses. */
    assert_true(libspdm_tpm_read_pcrs(bank, pcrs, sizeof(pcrs), values, &values_size));
    assert_int_equal(values_size, sizeof(values));
    assert_true(libspdm_tpm_quote(LIBSPDM_TPM_HANDLE_IAK, bank, pcrs, sizeof(pcrs),
                                  nonce, sizeof(nonce), quote, &quote_size));
    assert_true(libspdm_tpm_quote_opaque_encode(LIBSPDM_TPM_IAK_SLOT_ID, quote, quote_size,
                                                opaque, &opaque_size));
    assert_int_equal(libspdm_tpm_quote_opaque_parse(opaque, opaque_size, &slot, &decoded,
                                                    &decoded_size),
                     LIBSPDM_TPM_QUOTE_OPAQUE_VALID);
    assert_int_equal(slot, LIBSPDM_TPM_IAK_SLOT_ID);
    assert_true(libspdm_tpm_get_pub_key_handle(LIBSPDM_TPM_HANDLE_IAK,
                                               &public_key));
    assert_true(libspdm_tpm_verify_quote_pcrs(public_key, decoded, decoded_size, nonce,
                                              sizeof(nonce), bank, pcrs, sizeof(pcrs), values,
                                              values_size));
    /* Changing a PCR value from the last batch breaks the binding. */
    values[values_size - 1] ^= 1;
    assert_false(libspdm_tpm_verify_quote_pcrs(public_key, decoded, decoded_size, nonce,
                                               sizeof(nonce), bank, pcrs, sizeof(pcrs), values,
                                               values_size));
    libspdm_ec_free(public_key);
}

#if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP && LIBSPDM_MEAS_COLLECTION_OPAQUE_SUPPORT
static void test_spdm_tpm_live_quote_collection(void **state)
{
    const uint32_t hash = SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256;
    const uint32_t asym = SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256;
    const uint32_t bank = SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_256;
    const spdm_version_number_t version = SPDM_MESSAGE_VERSION_13 << SPDM_VERSION_NUMBER_SHIFT_BIT;
    static libspdm_context_t context;
    uint8_t nonce[SPDM_NONCE_SIZE];
    uint8_t record[LIBSPDM_MAX_MEASUREMENT_RECORD_SIZE + SPDM_NONCE_SIZE + sizeof(uint16_t)];
    libspdm_measurement_opaque_output_t output = {
        .buffer = record + SPDM_NONCE_SIZE + sizeof(uint16_t),
        .capacity = LIBSPDM_MAX_MEASUREMENT_RECORD_SIZE,
    };
    size_t record_size = output.capacity;
    void *chain;
    size_t chain_size;
    size_t header_size;
    const uint8_t *leaf;
    size_t leaf_size;
    uint8_t slot;
    uint8_t changed;
    uint8_t count;
    const void *quote;
    size_t quote_size;
    void *public_key;

    if (!is_tpm_available()) {
        skip();
    }
    libspdm_zero_mem(&context, sizeof(context));
    libspdm_tpm_set_quote_support(&context, true);
    context.connection_info.version = version;
    context.connection_info.algorithm.base_hash_algo = hash;
    context.connection_info.algorithm.base_asym_algo = asym;
    context.connection_info.algorithm.other_params_support = SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_1;
    context.connection_info.multi_key_conn_rsp = true;
    assert_true(libspdm_read_responder_public_certificate_chain_per_slot(
                    LIBSPDM_TPM_IAK_SLOT_ID, hash, asym, &chain, &chain_size, NULL, NULL));
    slot = LIBSPDM_TPM_IAK_SLOT_ID;
    context.local_context.local_cert_chain_provision[slot] = chain;
    context.local_context.local_cert_chain_provision_size[slot] = chain_size;
    context.local_context.local_supported_slot_mask = (uint8_t)(1u << slot);
    context.local_context.local_key_pair_id[slot] =
        libspdm_tpm_get_key_pair_id_by_slot(false, asym, 0, slot);
    context.local_context.local_cert_info[slot] = SPDM_CERTIFICATE_INFO_CERT_MODEL_GENERIC_CERT;
    context.local_context.local_key_usage_bit_mask[slot] = SPDM_KEY_USAGE_BIT_MASK_STANDARDS_KEY_USE;
    context.measurement_opaque_output = &output;
    libspdm_set_mem(nonce, sizeof(nonce), 0x5A);
    assert_int_equal(libspdm_measurement_collection(
                         &context, NULL, version, SPDM_MEASUREMENT_SPECIFICATION_DMTF, bank,
                         SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_ALL_MEASUREMENTS,
                         SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE,
                         nonce, 0, 0, NULL, &changed, &count, record, &record_size),
                     LIBSPDM_STATUS_SUCCESS);
    context.measurement_opaque_output = NULL;
    assert_true(count > 0);
    assert_int_equal(output.measurement_record_size, record_size);
    assert_int_equal(libspdm_tpm_quote_opaque_parse(output.buffer + record_size, output.size,
                                                    &slot, &quote, &quote_size),
                     LIBSPDM_TPM_QUOTE_OPAQUE_VALID);
    assert_int_equal(slot, LIBSPDM_TPM_IAK_SLOT_ID);
    header_size = sizeof(spdm_cert_chain_t) + libspdm_get_hash_size(hash);
    assert_true(libspdm_x509_get_cert_from_cert_chain((uint8_t *)chain + header_size,
                                                      chain_size - header_size, -1, &leaf, &leaf_size));
    assert_true(libspdm_asym_get_public_key_from_x509(asym, leaf, leaf_size, &public_key));
    assert_true(libspdm_tpm_verify_quote_measurement_record(public_key, quote, quote_size,
                                                            nonce, sizeof(nonce), bank,
                                                            TEST_PCR_PROFILE, record, record_size));
    libspdm_asym_free(asym, public_key);

    /* Only the measurement record fits in the shared response space. */
    output.capacity = record_size;
    output.reserved = false;
    output.size = 0;
    context.measurement_opaque_output = &output;
    assert_int_equal(libspdm_measurement_collection(
                         &context, NULL, version, SPDM_MEASUREMENT_SPECIFICATION_DMTF, bank,
                         SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_ALL_MEASUREMENTS,
                         SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE,
                         nonce, 0, 0, NULL, &changed, &count, record, &record_size),
                     LIBSPDM_STATUS_MEAS_INTERNAL_ERROR);
    assert_int_equal(output.size, 0);
    context.measurement_opaque_output = NULL;
    libspdm_tpm_set_quote_support(&context, false);
    free(chain);
}
#endif

#endif

/* Exercise a TPM signing key with a fixed ECC signing scheme and hash. */
static void test_spdm_tpm_live_ecc_signing_constraints(void **state)
{
    const uint32_t algorithm = SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256;
    const uint32_t hash = SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256;
    const char *handle = "handle:0x81020004";
    const spdm_version_number_t version = SPDM_MESSAGE_VERSION_12 << SPDM_VERSION_NUMBER_SHIFT_BIT;
    uint8_t digest[LIBSPDM_SHA256_DIGEST_SIZE];
    uint8_t signature[LIBSPDM_MAX_ASYM_SIG_SIZE];
    size_t sig_size;
    void *private_key;
    void *public_key;
    uint32_t asym_algos;
    uint32_t hash_algos;

    if (!is_tpm_available()) {
        skip();
    }
    libspdm_set_mem(digest, sizeof(digest), 0x5A);
    assert_true(libspdm_tpm_get_signing_key_algorithms(handle, &asym_algos, &hash_algos));
    assert_int_equal(hash_algos, hash);
    assert_true((asym_algos & algorithm) != 0);
    assert_true(libspdm_tpm_get_pvt_key_handle(handle, &private_key));
    sig_size = libspdm_get_asym_signature_size(algorithm);
    assert_true(libspdm_asym_sign_hash(version, SPDM_CHALLENGE_AUTH, algorithm, hash,
                                       private_key, digest, sizeof(digest), signature, &sig_size));
    libspdm_tpm_free_key_context(private_key);
    assert_int_equal(sig_size, libspdm_get_asym_signature_size(algorithm));

    assert_true(libspdm_tpm_get_pub_key_handle(handle, &public_key));
    assert_true(libspdm_asym_verify_hash(version, SPDM_CHALLENGE_AUTH, algorithm, hash,
                                         public_key, digest, sizeof(digest), signature, sig_size));
    libspdm_tpm_free_key_context(public_key);
}

#if (LIBSPDM_RSA_SSA_2048_SUPPORT) || (LIBSPDM_RSA_PSS_2048_SUPPORT)
/* Legacy TPM provisioning can use an unrestricted RSA signing key. */
static void test_spdm_tpm_live_rsa_signing_constraints(void **state)
{
    const uint32_t algorithm = LIBSPDM_RSA_SSA_2048_SUPPORT ?
                               SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_2048 :
                               SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSAPSS_2048;
    const uint32_t hash = SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256;
    const char *handle = "handle:0x81020005";
    const spdm_version_number_t version = SPDM_MESSAGE_VERSION_12 << SPDM_VERSION_NUMBER_SHIFT_BIT;
    uint8_t digest[LIBSPDM_SHA256_DIGEST_SIZE];
    uint8_t signature[LIBSPDM_MAX_ASYM_SIG_SIZE];
    size_t sig_size;
    void *private_key;
    void *public_key;
    uint32_t asym_algos;
    uint32_t hash_algos;
    uint32_t key_algo;
    uint8_t public_key_info[128];
    size_t public_key_info_size;

    if (!is_tpm_available()) {
        skip();
    }
    libspdm_set_mem(digest, sizeof(digest), 0x5A);
    assert_true(libspdm_tpm_get_signing_key_algorithms(handle, &asym_algos, &hash_algos));
    assert_int_equal(hash_algos, UINT32_MAX);
    assert_true((asym_algos & algorithm) != 0);
    public_key_info_size = sizeof(public_key_info);
    assert_true(libspdm_tpm_get_key_info(handle, &key_algo, public_key_info, &public_key_info_size));
    assert_int_equal(key_algo, SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048);
    assert_true(libspdm_tpm_get_pvt_key_handle(handle, &private_key));
    sig_size = libspdm_get_asym_signature_size(algorithm);
    assert_true(libspdm_asym_sign_hash(version, SPDM_CHALLENGE_AUTH, algorithm, hash,
                                       private_key, digest, sizeof(digest), signature, &sig_size));
    libspdm_tpm_free_key_context(private_key);
    assert_int_equal(sig_size, libspdm_get_asym_signature_size(algorithm));

    assert_true(libspdm_tpm_get_pub_key_handle(handle, &public_key));
    assert_true(libspdm_asym_verify_hash(version, SPDM_CHALLENGE_AUTH, algorithm, hash,
                                         public_key, digest, sizeof(digest), signature, sig_size));
    libspdm_tpm_free_key_context(public_key);
}
#endif

#if LIBSPDM_ENABLE_CAPABILITY_SET_KEY_PAIR_INFO_CAP
/* Apply SET_KEY_PAIR_INFO as the responder does: write, read back, then update the context. */
static bool test_spdm_tpm_set_key_pair_slots(libspdm_context_t *context, uint8_t key_pair_id,
                                             uint8_t desired_slots)
{
    uint8_t total, slots, slot;
    uint16_t caps, usages, usage;
    uint32_t algorithms, algorithm, pqc_algorithms, pqc_algorithm;
    bool reset = false;

    if (!libspdm_write_key_pair_info(context, NULL, key_pair_id,
                                     SPDM_SET_KEY_PAIR_INFO_CHANGE_OPERATION, 0, 0, 0,
                                     desired_slots, &reset) ||
        !libspdm_read_key_pair_info(context, NULL, key_pair_id, &total, &caps, &usages, &usage,
                                    &algorithms, &algorithm, &pqc_algorithms, &pqc_algorithm,
                                    &slots, NULL, NULL)) {
        return false;
    }
    for (slot = 0; slot < SPDM_MAX_SLOT_COUNT; slot++) {
        if ((slots & (1u << slot)) != 0) {
            context->local_context.local_key_pair_id[slot] = key_pair_id;
            context->local_context.local_key_usage_bit_mask[slot] = usage;
        } else if (context->local_context.local_key_pair_id[slot] == key_pair_id) {
            context->local_context.local_key_pair_id[slot] = 0;
            context->local_context.local_key_usage_bit_mask[slot] = 0;
        }
    }
    return true;
}
#endif

/* Slot 0 authentication continues when another configured signing handle is missing. */
static void test_spdm_tpm_live_legacy_slot0_without_secondary_key(void **state)
{
    const uint32_t asym = SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256;
    void *cert_data;
    size_t cert_size;
    uint8_t digest[32];
    uint8_t signature[128];
    size_t sig_size;

    if (!is_tpm_available() || (getenv("LIBSPDM_TPM_TEST_LEGACY_NO_SLOT1") == NULL)) {
        skip();
    }
    assert_string_equal(libspdm_tpm_get_signing_key_handle(false, 0),
                        LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_0);
    cert_data = NULL;
    cert_size = 0;
    assert_true(libspdm_read_responder_certificate(asym, &cert_data, &cert_size));
    assert_non_null(cert_data);
    free(cert_data);
    cert_data = NULL;
    cert_size = 0;
    assert_true(libspdm_read_responder_public_certificate_chain_per_slot(
                    0, SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256, asym,
                    &cert_data, &cert_size, NULL, NULL));
    assert_non_null(cert_data);
    free(cert_data);
    libspdm_set_mem(digest, sizeof(digest), 0x5A);
    sig_size = sizeof(signature);
    assert_true(libspdm_responder_data_sign(
                    NULL, SPDM_MESSAGE_VERSION_12, 0, 0, asym, 0,
                    SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256, true,
                    digest, sizeof(digest), signature, &sig_size));
#ifdef LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_1
    /* Default fixtures alias slot 1 to the slot 0 handle. Only a distinct slot 1
     * handle is removed by the test script. */
    if (strcmp(LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_1,
               LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_0) != 0) {
        assert_int_equal(libspdm_tpm_get_key_pair_id_by_slot(false, asym, 0, 1), 0);
    }
#endif
}

/* Slot 0 signing still works when only the OpenSSL TPM provider TCTI is set. */
static void test_spdm_tpm_live_legacy_sign_with_openssl_tcti(void **state)
{
    const uint32_t asym = SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256;
    const char *openssl_tcti;
    uint8_t digest[32];
    uint8_t signature[128];
    size_t sig_size;

    if ((getenv("LIBSPDM_TPM_TEST_OPENSSL_TCTI_ONLY") == NULL) ||
        (getenv("TPM2TOOLS_TCTI") != NULL)) {
        skip();
    }
    openssl_tcti = getenv("TPM2OPENSSL_TCTI");
    assert_non_null(openssl_tcti);
    assert_true(openssl_tcti[0] != '\0');
    assert_string_equal(libspdm_tpm_get_signing_key_handle(false, 0),
                        LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_0);
    libspdm_set_mem(digest, sizeof(digest), 0x5A);
    sig_size = sizeof(signature);
    assert_true(libspdm_responder_data_sign(
                    NULL, SPDM_MESSAGE_VERSION_12, 0, 0, asym, 0,
                    SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256, true,
                    digest, sizeof(digest), signature, &sig_size));
}

/* Legacy TPM provisioning has identity keys and no IAK. Ordinary signing must still work. */
static void test_spdm_tpm_live_legacy_identity_without_iak(void **state)
{
    const uint32_t asym = SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256;
    uint8_t identity;

    if (!is_tpm_available() || (getenv("LIBSPDM_TPM_TEST_LEGACY_NO_IAK") == NULL)) {
        skip();
    }
    identity = libspdm_tpm_get_key_pair_id_by_slot(false, asym, 0, 0);
    assert_true(identity > 0);
    assert_non_null(libspdm_tpm_get_signing_key_handle(false, identity));
    assert_string_equal(libspdm_tpm_get_signing_key_handle(false, 0),
                        LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_0);
#if LIBSPDM_TPM_IAK_SLOT_ID != LIBSPDM_TPM_IAK_SLOT_NONE
    assert_int_equal(libspdm_tpm_get_key_pair_id_by_slot(false, asym, 0,
                                                         LIBSPDM_TPM_IAK_SLOT_ID), 0);
#endif
}

/* The persistent identity key and restricted IAK have independent IDs/usages. */
static void test_spdm_tpm_live_key_pairs(void **state)
{
    const uint32_t asym = SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256;
    uint8_t identity, iak, requester;
#if LIBSPDM_ENABLE_CAPABILITY_GET_KEY_PAIR_INFO_CAP
    uint8_t total, slots, id, identity_slots = 0;
    uint16_t caps, usages, usage, info_size;
    uint32_t algorithms, algorithm, pqc_algorithms, pqc_algorithm;
    uint8_t info[32];
#endif
#if LIBSPDM_ENABLE_CAPABILITY_SET_KEY_PAIR_INFO_CAP
    bool reset = false;
#endif

    if (!is_tpm_available()) {
        skip();
    }
    identity = libspdm_tpm_get_key_pair_id_by_slot(false, asym, 0, 0);
    iak = libspdm_tpm_get_key_pair_id_by_slot(false, asym, 0, LIBSPDM_TPM_IAK_SLOT_ID);
    requester = libspdm_tpm_get_key_pair_id_by_slot(true, asym, 0, 0);
    assert_true(identity > 0);
#if LIBSPDM_TPM_IAK_SLOT_ID != LIBSPDM_TPM_IAK_SLOT_NONE
    assert_true(iak > 0);
    assert_null(libspdm_tpm_get_signing_key_handle(false, iak));
#else
    assert_int_equal(iak, 0);
#endif
    assert_true(requester > 0);
    assert_true(identity != iak);
    assert_string_equal(libspdm_tpm_get_signing_key_handle(false, 0),
                        LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_0);
    assert_string_equal(libspdm_tpm_get_signing_key_handle(true, 0),
                        LIBSPDM_TPM_HANDLE_REQUESTER_HANDLE_SLOT_0);
    assert_string_equal(libspdm_tpm_get_signing_key_handle(false, identity),
                        LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_0);
    assert_string_equal(libspdm_tpm_get_signing_key_handle(true, requester),
                        LIBSPDM_TPM_HANDLE_REQUESTER_HANDLE_SLOT_0);
    assert_null(libspdm_tpm_get_signing_key_handle(false, 255));
    assert_int_equal(libspdm_tpm_get_key_pair_id_by_slot(false, asym, 0, 8), 0);
#ifdef LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_1
    if (strcmp(LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_1, "handle:0x81000022") == 0) {
        /* The fixture provisions two persistent handles for the same signing key. */
        assert_int_equal(libspdm_tpm_get_key_pair_id_by_slot(false, asym, 0, 1), identity);
    }
#endif
#if LIBSPDM_ENABLE_CAPABILITY_SET_KEY_PAIR_INFO_CAP
    /* On a multi-key connection, SET_KEY_PAIR_INFO keeps the only authentication key published. */
    {
        libspdm_context_t context;
        const uint8_t published_chain = 0;

        libspdm_zero_mem(&context, sizeof(context));
        context.connection_info.multi_key_conn_rsp = true;
        context.connection_info.algorithm.base_asym_algo = asym;
        context.connection_info.algorithm.base_hash_algo =
            SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256;
        context.local_context.local_key_pair_id[0] = identity;
        context.local_context.local_cert_chain_provision[0] = &published_chain;

        assert_false(libspdm_write_key_pair_info(
                         &context, NULL, identity, SPDM_SET_KEY_PAIR_INFO_CHANGE_OPERATION,
                         0, 0, 0, 0, &reset));
        assert_int_equal(libspdm_tpm_get_key_pair_id_by_slot(false, asym, 0, 0), identity);
    }
#endif
#if LIBSPDM_ENABLE_CAPABILITY_GET_KEY_PAIR_INFO_CAP
    total = 255;
    for (id = 1; id <= total; id++) {
        info_size = sizeof(info);
        assert_true(libspdm_read_key_pair_info(NULL, NULL, id, &total, &caps,
                                               &usages, &usage, &algorithms, &algorithm, &pqc_algorithms,
                                               &pqc_algorithm,
                                               &slots, &info_size, info));
        assert_true(total >= (iak == 0 ? 1 : 2));
        assert_int_equal(algorithm, SPDM_KEY_PAIR_ASYM_ALGO_CAP_ECC256);
        assert_int_equal(algorithms, algorithm);
        assert_int_equal(pqc_algorithm, 0);
        assert_true(info_size > 0);
        if (id == identity) {
            identity_slots = slots;
        }
        if (id == iak) {
            assert_int_equal(caps, 0);
            assert_int_equal(usage, SPDM_KEY_USAGE_BIT_MASK_STANDARDS_KEY_USE);
            assert_int_equal(usages, usage);
            /* No context publishes the IAK certificate here, so no slot is associated. */
            assert_int_equal(slots, 0);
        }
        if (id == total) {
            break;
        }
    }
#if LIBSPDM_TPM_IAK_SLOT_ID != LIBSPDM_TPM_IAK_SLOT_NONE
    {
        /* Once a context publishes the IAK certificate, KEY_PAIR_INFO reports its slot. */
        static libspdm_context_t iak_context;
        static uint8_t iak_chain[sizeof(spdm_cert_chain_t)];

        libspdm_zero_mem(&iak_context, sizeof(iak_context));
        iak_context.local_context.local_cert_chain_provision[LIBSPDM_TPM_IAK_SLOT_ID] = iak_chain;
        info_size = sizeof(info);
        assert_true(libspdm_read_key_pair_info(&iak_context, NULL, iak, &total, &caps,
                                               &usages, &usage, &algorithms, &algorithm,
                                               &pqc_algorithms, &pqc_algorithm,
                                               &slots, &info_size, info));
        assert_int_equal(slots, 1u << LIBSPDM_TPM_IAK_SLOT_ID);
    }
#endif
    info_size = 0;
    assert_false(libspdm_read_key_pair_info(NULL, NULL, identity, &total, &caps,
                                            &usages, &usage, &algorithms, &algorithm, &pqc_algorithms, &pqc_algorithm,
                                            &slots, &info_size, info));
    assert_true(info_size > 0);
#endif
#if LIBSPDM_ENABLE_CAPABILITY_SET_KEY_PAIR_INFO_CAP
    {
        static libspdm_context_t first, second;
        const uint8_t published_chain = 0;

        libspdm_zero_mem(&first, sizeof(first));
        assert_false(libspdm_write_key_pair_info(
                         NULL, NULL, identity, SPDM_SET_KEY_PAIR_INFO_CHANGE_OPERATION,
                         0, 0, 0, 0, &reset));
        assert_false(libspdm_write_key_pair_info(
                         &first, NULL, iak, SPDM_SET_KEY_PAIR_INFO_CHANGE_OPERATION,
                         0, 0, 0, 0, &reset));
        assert_false(libspdm_write_key_pair_info(
                         &first, NULL, identity, SPDM_SET_KEY_PAIR_INFO_ERASE_OPERATION,
                         0, 0, 0, 0, &reset));
#if LIBSPDM_TPM_IAK_SLOT_ID != LIBSPDM_TPM_IAK_SLOT_NONE
        assert_false(libspdm_write_key_pair_info(
                         &first, NULL, identity, SPDM_SET_KEY_PAIR_INFO_CHANGE_OPERATION,
                         0, 0, 0, 1u << LIBSPDM_TPM_IAK_SLOT_ID, &reset));
#endif

        /* A key with no association history starts with its supported signing usages. */
        assert_true(libspdm_read_key_pair_info(&first, NULL, identity, &total, &caps,
                                               &usages, &usage, &algorithms, &algorithm,
                                               &pqc_algorithms, &pqc_algorithm, &slots, NULL, NULL));
        assert_int_equal(slots, 0);
        assert_int_equal(usage, SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE |
                         SPDM_KEY_USAGE_BIT_MASK_CHALLENGE_USE |
                         SPDM_KEY_USAGE_BIT_MASK_MEASUREMENT_USE |
                         SPDM_KEY_USAGE_BIT_MASK_ENDPOINT_INFO_USE);
        assert_true(test_spdm_tpm_set_key_pair_slots(&first, identity, 1));
        assert_int_equal(first.local_context.local_key_usage_bit_mask[0], usage);

        /* An explicitly provisioned zero usage remains zero after re-association. */
        first.local_context.local_key_usage_bit_mask[0] = 0;
        assert_true(test_spdm_tpm_set_key_pair_slots(&first, identity, 0));
        assert_true(test_spdm_tpm_set_key_pair_slots(&first, identity, 1));
        assert_int_equal(first.local_context.local_key_usage_bit_mask[0], 0);

        first.local_context.local_key_pair_id[0] = identity;
        first.local_context.local_key_usage_bit_mask[0] = SPDM_KEY_USAGE_BIT_MASK_CHALLENGE_USE;
        first.local_context.local_cert_chain_provision[0] = &published_chain;
        /* An association-only change must not grant other supported usages. */
        assert_true(test_spdm_tpm_set_key_pair_slots(&first, identity, 1));
        assert_int_equal(first.local_context.local_key_usage_bit_mask[0],
                         SPDM_KEY_USAGE_BIT_MASK_CHALLENGE_USE);
        assert_true(libspdm_read_key_pair_info(&first, NULL, identity, &total, &caps,
                                               &usages, &usage, &algorithms, &algorithm,
                                               &pqc_algorithms, &pqc_algorithm, &slots, NULL, NULL));
        assert_int_equal(usage, SPDM_KEY_USAGE_BIT_MASK_CHALLENGE_USE);
        assert_true((usages & SPDM_KEY_USAGE_BIT_MASK_MEASUREMENT_USE) != 0);
        /* With CERT_CAP, clearing the last slot-0 signing association must fail. */
        first.local_context.capability.flags = SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_CAP;
        assert_false(libspdm_write_key_pair_info(
                         &first, NULL, identity, SPDM_SET_KEY_PAIR_INFO_CHANGE_OPERATION,
                         0, 0, 0, 0, &reset));
        assert_int_equal(first.local_context.local_key_pair_id[0], identity);

        /* Removing a slot affects only the context that requested the change. */
        first.local_context.capability.flags = 0;
        second = first;
        assert_true(test_spdm_tpm_set_key_pair_slots(&first, identity, 0));
        assert_true(libspdm_read_key_pair_info(&second, NULL, identity, &total, &caps,
                                               &usages, &usage, &algorithms, &algorithm,
                                               &pqc_algorithms, &pqc_algorithm, &slots, NULL, NULL));
        assert_int_equal(slots, 1);
        assert_int_equal(second.local_context.local_key_pair_id[0], identity);
        assert_int_equal(second.local_context.local_key_usage_bit_mask[0],
                         SPDM_KEY_USAGE_BIT_MASK_CHALLENGE_USE);
        assert_true(libspdm_read_key_pair_info(&first, NULL, identity, &total, &caps,
                                               &usages, &usage, &algorithms, &algorithm,
                                               &pqc_algorithms, &pqc_algorithm, &slots, NULL, NULL));
        assert_int_equal(slots, 0);
        assert_int_equal(first.local_context.local_key_pair_id[0], 0);
        assert_int_equal(first.local_context.local_key_usage_bit_mask[0], 0);
        assert_int_equal(libspdm_tpm_get_key_pair_id_by_slot(false, asym, 0, 0), identity);
        assert_true(test_spdm_tpm_set_key_pair_slots(&first, identity, identity_slots));
        assert_int_equal(first.local_context.local_key_pair_id[0], identity);
        assert_int_equal(first.local_context.local_key_usage_bit_mask[0], usage);
        assert_true(libspdm_read_key_pair_info(&first, NULL, identity, &total, &caps,
                                               &usages, &usage, &algorithms, &algorithm,
                                               &pqc_algorithms, &pqc_algorithm, &slots, NULL, NULL));
        assert_int_equal(slots, identity_slots);
        assert_int_equal(usage, SPDM_KEY_USAGE_BIT_MASK_CHALLENGE_USE);

        /* Different alias permissions cannot be represented by one CurrentKeyUsage. */
        if (identity_slots != 1) {
            first.local_context.local_key_usage_bit_mask[0] = SPDM_KEY_USAGE_BIT_MASK_MEASUREMENT_USE;
            assert_false(libspdm_write_key_pair_info(
                             &first, NULL, identity, SPDM_SET_KEY_PAIR_INFO_CHANGE_OPERATION,
                             0, 0, 0, identity_slots, &reset));
            assert_int_equal(first.local_context.local_key_usage_bit_mask[0],
                             SPDM_KEY_USAGE_BIT_MASK_MEASUREMENT_USE);
        }

        /* A P-256 key cannot be the last authentication key for P-384. */
        second.connection_info.multi_key_conn_rsp = true;
        second.connection_info.algorithm.base_asym_algo =
            SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P384;
        second.connection_info.algorithm.base_hash_algo =
            SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256;
        assert_true(test_spdm_tpm_set_key_pair_slots(&second, identity, 0));
    }
#endif
}

#if (LIBSPDM_ENABLE_CAPABILITY_GET_KEY_PAIR_INFO_CAP) && \
    (LIBSPDM_ENABLE_CAPABILITY_SET_KEY_PAIR_INFO_CAP)
/* SET_KEY_PAIR_INFO state is per context: a second context must not overwrite the first. */
static void test_spdm_tpm_live_key_pair_contexts(void **state)
{
    const uint32_t asym = SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256;
    static libspdm_context_t first, second;
    uint8_t identity, total, slots;
    uint16_t caps, usages, first_usage, second_usage;
    uint32_t algorithms, algorithm, pqc_algorithms, pqc_algorithm;
    uint8_t identity_slots;
    bool reset = false;

    if (!is_tpm_available()) {
        skip();
    }
    identity = libspdm_tpm_get_key_pair_id_by_slot(false, asym, 0, 0);
    assert_true(identity > 0);
    assert_true(libspdm_read_key_pair_info(NULL, NULL, identity, &total, &caps, &usages,
                                           &first_usage, &algorithms, &algorithm,
                                           &pqc_algorithms, &pqc_algorithm, &identity_slots,
                                           NULL, NULL));

    libspdm_zero_mem(&first, sizeof(first));
    libspdm_zero_mem(&second, sizeof(second));
    first.local_context.local_key_pair_id[0] = identity;
    first.local_context.local_key_usage_bit_mask[0] = SPDM_KEY_USAGE_BIT_MASK_CHALLENGE_USE;
    second.local_context.local_key_pair_id[0] = identity;
    second.local_context.local_key_usage_bit_mask[0] = SPDM_KEY_USAGE_BIT_MASK_MEASUREMENT_USE;

    /* Leave both updates pending so a shared cache would drop the first result. */
    assert_true(libspdm_write_key_pair_info(
                    &first, NULL, identity, SPDM_SET_KEY_PAIR_INFO_CHANGE_OPERATION,
                    0, 0, 0, 0, &reset));
    assert_true(libspdm_write_key_pair_info(
                    &second, NULL, identity, SPDM_SET_KEY_PAIR_INFO_CHANGE_OPERATION,
                    0, 0, 0, 0, &reset));
    assert_true(libspdm_read_key_pair_info(&first, NULL, identity, &total, &caps, &usages,
                                           &first_usage, &algorithms, &algorithm,
                                           &pqc_algorithms, &pqc_algorithm, &slots, NULL, NULL));
    assert_int_equal(slots, 0);
    assert_int_equal(first_usage, SPDM_KEY_USAGE_BIT_MASK_CHALLENGE_USE);
    assert_true(libspdm_read_key_pair_info(&second, NULL, identity, &total, &caps, &usages,
                                           &second_usage, &algorithms, &algorithm,
                                           &pqc_algorithms, &pqc_algorithm, &slots, NULL, NULL));
    assert_int_equal(slots, 0);
    assert_int_equal(second_usage, SPDM_KEY_USAGE_BIT_MASK_MEASUREMENT_USE);

    first.local_context.local_key_pair_id[0] = 0;
    first.local_context.local_key_usage_bit_mask[0] = 0;
    second.local_context.local_key_pair_id[0] = 0;
    second.local_context.local_key_usage_bit_mask[0] = 0;
    assert_true(libspdm_read_key_pair_info(&first, NULL, identity, &total, &caps, &usages,
                                           &first_usage, &algorithms, &algorithm,
                                           &pqc_algorithms, &pqc_algorithm, &slots, NULL, NULL));
    assert_int_equal(slots, 0);
    assert_int_equal(first_usage, SPDM_KEY_USAGE_BIT_MASK_CHALLENGE_USE);
    assert_true(libspdm_read_key_pair_info(&second, NULL, identity, &total, &caps, &usages,
                                           &second_usage, &algorithms, &algorithm,
                                           &pqc_algorithms, &pqc_algorithm, &slots, NULL, NULL));
    assert_int_equal(slots, 0);
    assert_int_equal(second_usage, SPDM_KEY_USAGE_BIT_MASK_MEASUREMENT_USE);

    assert_true(test_spdm_tpm_set_key_pair_slots(&first, identity, identity_slots));
    assert_true(test_spdm_tpm_set_key_pair_slots(&second, identity, identity_slots));
}

static void test_spdm_tpm_live_key_pair_context_reuse(void **state)
{
    const uint32_t asym = SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256;
    libspdm_context_t *context;
    uint8_t identity, total, slots;
    uint16_t caps, usages, usage;
    uint32_t algorithms, algorithm, pqc_algorithms, pqc_algorithm;
    bool reset = false;
    size_t iteration;

    if (!is_tpm_available()) {
        skip();
    }
    identity = libspdm_tpm_get_key_pair_id_by_slot(false, asym, 0, 0);
    assert_true(identity > 0);
    context = malloc(libspdm_get_context_size());
    assert_non_null(context);

    /* Reinitialize the same storage with and without an unread association update. */
    for (iteration = 0; iteration < 2; iteration++) {
        assert_int_equal(libspdm_init_context(context), LIBSPDM_STATUS_SUCCESS);
        context->local_context.local_key_pair_id[0] = identity;
        context->local_context.local_key_usage_bit_mask[0] = SPDM_KEY_USAGE_BIT_MASK_CHALLENGE_USE;
        if (iteration == 0) {
            assert_true(libspdm_write_key_pair_info(
                            context, NULL, identity, SPDM_SET_KEY_PAIR_INFO_CHANGE_OPERATION,
                            0, 0, 0, 0, &reset));
        } else {
            assert_true(test_spdm_tpm_set_key_pair_slots(context, identity, 0));
        }
        libspdm_deinit_context(context);

        assert_int_equal(libspdm_init_context(context), LIBSPDM_STATUS_SUCCESS);
        assert_true(libspdm_read_key_pair_info(context, NULL, identity, &total, &caps, &usages,
                                               &usage, &algorithms, &algorithm, &pqc_algorithms,
                                               &pqc_algorithm, &slots, NULL, NULL));
        assert_int_equal(slots, 0);
        assert_int_equal(usage, usages);
        libspdm_deinit_context(context);
    }
    free(context);
}
#endif

/* --------------------------------------------------------------------------
 * Main Test Runner
 * -------------------------------------------------------------------------- */

#if defined(LIBSPDM_TPM_COLLECTION_TEST) && LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP && \
    LIBSPDM_MEAS_COLLECTION_OPAQUE_SUPPORT
int libspdm_tpm_collection_setup(void **state);
int libspdm_tpm_collection_teardown(void **state);
void test_spdm_tpm_pcr_collection(void **state);
#endif

static int libspdm_spdm_tpm_test_main(void)
{
    const struct CMUnitTest test_cases[] = {
        /* Offline tests */
        cmocka_unit_test(test_tpm_device_init),
        cmocka_unit_test(test_tpm_key_handle_null_params),
        cmocka_unit_test(test_spdm_tpm_cert_cap_preserves_slot0),
        cmocka_unit_test(test_tpm_read_pcr_validation),
        cmocka_unit_test(test_tpm_read_nv_validation),
        cmocka_unit_test(test_spdm_tpm_security_stubs),
#if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP
        cmocka_unit_test(test_spdm_tpm_meas_validation),
#if LIBSPDM_MAX_HASH_SIZE < LIBSPDM_SHA512_DIGEST_SIZE
        cmocka_unit_test(test_spdm_tpm_meas_digest_capacity),
#endif
#endif
        cmocka_unit_test(test_spdm_tpm_cert_slot_validation),
        cmocka_unit_test(test_spdm_tpm_quote_validation),
        cmocka_unit_test(test_spdm_tpm_read_pcrs_validation),
        cmocka_unit_test(test_spdm_tpm_quote_opaque_encode_parse),
        cmocka_unit_test(test_spdm_tpm_verify_quote_pcrs),
        cmocka_unit_test(test_spdm_tpm_verify_quote_curve),
        cmocka_unit_test(test_spdm_tpm_verify_quote_measurement_record),
        cmocka_unit_test(test_spdm_tpm_quote_pcr_banks),
        cmocka_unit_test(test_spdm_tpm_cert_device_identity),
        cmocka_unit_test(test_spdm_tpm_cert_public_key),
        cmocka_unit_test(test_spdm_tpm_cert_public_key_algorithms),
        cmocka_unit_test(test_spdm_tpm_rsa_pss_public_keys_equal),
        cmocka_unit_test(test_spdm_tpm_cert_identity_validation),

#if defined(LIBSPDM_TPM_COLLECTION_TEST) && LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP && \
        LIBSPDM_MEAS_COLLECTION_OPAQUE_SUPPORT
        cmocka_unit_test_setup_teardown(test_spdm_tpm_pcr_collection,
                                        libspdm_tpm_collection_setup,
                                        libspdm_tpm_collection_teardown),
#endif
        /* Live TPM tests */
        cmocka_unit_test(test_spdm_tpm_first_lookup),
        cmocka_unit_test(test_spdm_tpm_requester_slots),
        cmocka_unit_test(test_tpm_live_read_pcr),
        cmocka_unit_test(test_tpm_live_read_nv),
        cmocka_unit_test(test_spdm_tpm_chain_failure_outputs),
#if LIBSPDM_TPM_IAK_SLOT_ID != LIBSPDM_TPM_IAK_SLOT_NONE
        cmocka_unit_test(test_spdm_tpm_live_iak_cert_chain),
#endif
        cmocka_unit_test(test_spdm_tpm_live_read_certchain),
#if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP
        cmocka_unit_test(test_spdm_tpm_live_fill_meas_block),
#endif
        cmocka_unit_test(test_spdm_tpm_live_sign_and_verify),
#if LIBSPDM_TPM_IAK_SLOT_ID != LIBSPDM_TPM_IAK_SLOT_NONE
        cmocka_unit_test(test_spdm_tpm_live_quote),
        cmocka_unit_test(test_spdm_tpm_live_quote_pcrs),
#if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP && LIBSPDM_MEAS_COLLECTION_OPAQUE_SUPPORT
        cmocka_unit_test(test_spdm_tpm_live_quote_collection),
#endif
#endif
        cmocka_unit_test(test_spdm_tpm_live_ecc_signing_constraints),
#if (LIBSPDM_RSA_SSA_2048_SUPPORT) || (LIBSPDM_RSA_PSS_2048_SUPPORT)
        cmocka_unit_test(test_spdm_tpm_live_rsa_signing_constraints),
#endif
        cmocka_unit_test(test_spdm_tpm_live_key_pairs),
#if (LIBSPDM_ENABLE_CAPABILITY_GET_KEY_PAIR_INFO_CAP) && \
        (LIBSPDM_ENABLE_CAPABILITY_SET_KEY_PAIR_INFO_CAP)
        cmocka_unit_test(test_spdm_tpm_live_key_pair_contexts),
        cmocka_unit_test(test_spdm_tpm_live_key_pair_context_reuse),
#endif
    };

    return cmocka_run_group_tests(test_cases, NULL, NULL);
}

int main(void)
{
    if (getenv("LIBSPDM_TPM_TEST_LEGACY_NO_IAK") != NULL) {
        const struct CMUnitTest legacy_tests[] = {
            cmocka_unit_test(test_spdm_tpm_live_legacy_identity_without_iak),
        };

        return cmocka_run_group_tests(legacy_tests, NULL, NULL);
    }
    if (getenv("LIBSPDM_TPM_TEST_LEGACY_NO_SLOT1") != NULL) {
        const struct CMUnitTest legacy_tests[] = {
            cmocka_unit_test(test_spdm_tpm_live_legacy_slot0_without_secondary_key),
        };

        return cmocka_run_group_tests(legacy_tests, NULL, NULL);
    }
    if (getenv("LIBSPDM_TPM_TEST_OPENSSL_TCTI_ONLY") != NULL) {
        const struct CMUnitTest openssl_tcti_tests[] = {
            cmocka_unit_test(test_spdm_tpm_live_legacy_sign_with_openssl_tcti),
        };

        return cmocka_run_group_tests(openssl_tcti_tests, NULL, NULL);
    }
    return libspdm_spdm_tpm_test_main();
}

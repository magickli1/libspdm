/**
 *  Copyright Notice:
 *  Copyright 2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "spdm_unit_test.h"
#include "internal/libspdm_common_lib.h"
#include "internal/libspdm_device_secret_lib.h"
#include "library/spdm_common_lib.h"
#include "library/spdm_crypt_lib.h"
#include "library/spdm_crypt_ext_lib.h"
/* keys.h first: it sets LIBSPDM_TPM_IAK_SLOT_ID before the Quote header's default. */
#include "keys.h"
#include "library/spdm_tpm_pcr.h"
#include "library/spdm_tpm_quote_opaque.h"
#include "hal/library/responder/measlib.h"
#include <tss2/tss2_mu.h>

/* Compile the production collector without LTO so --wrap intercepts its
 * TPM calls. All other tests continue to use the real backend. */
static bool m_mock_collection;
static void *m_iak_key;
static uint8_t m_iak_public[64];
static uint8_t m_pcrs[LIBSPDM_TPM_PCR_COUNT][LIBSPDM_MAX_HASH_SIZE];
static size_t m_extend_before_quote;
static size_t m_quote_count;
static bool m_iak_restricted;
#if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP && LIBSPDM_MEAS_COLLECTION_OPAQUE_SUPPORT
static libspdm_context_t m_context;
static spdm_version_number_t m_version;
static const uint8_t m_pcr_profile[] = LIBSPDM_TPM_PCR_MEASUREMENT_INDICES;
#endif

bool __real_libspdm_tpm_device_init(void);
bool __real_libspdm_tpm_is_restricted_signing_key(const void *handle);
bool __real_libspdm_tpm_read_pcrs(uint32_t algorithm, const uint8_t *indices,
                                  size_t count, void *values, size_t *size);
bool __real_libspdm_tpm_quote(const void *handle, uint32_t algorithm,
                              const uint8_t *indices, size_t count, const uint8_t *nonce,
                              size_t nonce_size, void *quote, size_t *quote_size);
bool __real_libspdm_tpm_get_pub_key_handle(const void *handle, void **key);
bool __real_libspdm_x509_get_cert_from_cert_chain(const uint8_t *cert_chain, size_t cert_chain_size,
                                                  const int32_t cert_index, const uint8_t **cert,
                                                  size_t *cert_size);
bool __real_libspdm_tpm_get_public_key_from_cert(const uint8_t *cert, size_t cert_size,
                                                 uint32_t *asym_algo, void **context);

bool __wrap_libspdm_tpm_device_init(void)
{
    return m_mock_collection ? true : __real_libspdm_tpm_device_init();
}

bool __wrap_libspdm_tpm_is_restricted_signing_key(const void *handle)
{
    if (!m_mock_collection) {
        return __real_libspdm_tpm_is_restricted_signing_key(handle);
    }
    assert_string_equal(handle, LIBSPDM_TPM_HANDLE_IAK);
    return m_iak_restricted;
}

bool __wrap_libspdm_tpm_read_pcrs(uint32_t algorithm, const uint8_t *indices,
                                  size_t count, void *values, size_t *size)
{
    size_t digest_size;
    size_t index;

    if (!m_mock_collection) {
        return __real_libspdm_tpm_read_pcrs(algorithm, indices, count, values, size);
    }
    digest_size = libspdm_get_measurement_hash_size(algorithm);
    assert_true(*size >= count * digest_size);
    for (index = 0; index < count; index++) {
        assert_true(indices[index] < LIBSPDM_TPM_PCR_COUNT);
        libspdm_copy_mem((uint8_t *)values + index * digest_size, digest_size,
                         m_pcrs[indices[index]], digest_size);
    }
    *size = count * digest_size;
    return true;
}

bool __wrap_libspdm_tpm_get_pub_key_handle(const void *handle, void **key)
{
    if (!m_mock_collection) {
        return __real_libspdm_tpm_get_pub_key_handle(handle, key);
    }
    assert_string_equal(handle, LIBSPDM_TPM_HANDLE_IAK);
    *key = libspdm_ec_new_by_nid(LIBSPDM_CRYPTO_NID_SECP256R1);
    assert_non_null(*key);
    assert_true(libspdm_ec_set_pub_key(*key, m_iak_public, sizeof(m_iak_public)));
    return true;
}

bool __wrap_libspdm_x509_get_cert_from_cert_chain(const uint8_t *cert_chain, size_t cert_chain_size,
                                                  const int32_t cert_index, const uint8_t **cert,
                                                  size_t *cert_size)
{
    if (!m_mock_collection) {
        return __real_libspdm_x509_get_cert_from_cert_chain(cert_chain, cert_chain_size,
                                                            cert_index, cert, cert_size);
    }
    assert_non_null(cert_chain);
    assert_true(cert_chain_size > 0);
    assert_int_equal(cert_index, -1);
    *cert = cert_chain;
    *cert_size = cert_chain_size;
    return true;
}

bool __wrap_libspdm_tpm_get_public_key_from_cert(const uint8_t *cert, size_t cert_size,
                                                 uint32_t *asym_algo, void **context)
{
    if (!m_mock_collection) {
        return __real_libspdm_tpm_get_public_key_from_cert(cert, cert_size, asym_algo, context);
    }
    assert_non_null(cert);
    assert_true(cert_size > 0);
    assert_non_null(asym_algo);
    assert_non_null(context);
    *asym_algo = SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256;
    *context = libspdm_ec_new_by_nid(LIBSPDM_CRYPTO_NID_SECP256R1);
    assert_non_null(*context);
    assert_true(libspdm_ec_set_pub_key(*context, m_iak_public, sizeof(m_iak_public)));
    return true;
}

bool __wrap_libspdm_tpm_quote(const void *handle, uint32_t algorithm,
                              const uint8_t *indices, size_t count, const uint8_t *nonce,
                              size_t nonce_size, void *quote, size_t *quote_size)
{
    TPM2B_ATTEST attest = {0};
    TPMS_ATTEST body = {0};
    TPMT_SIGNATURE signature = {0};
    uint8_t values[LIBSPDM_TPM_PCR_COUNT * LIBSPDM_MAX_HASH_SIZE];
    uint8_t hash[32], raw_signature[64];
    size_t signature_size = sizeof(raw_signature);
    size_t digest_size;
    size_t body_size = 0, offset = 0, index;
    TPMS_PCR_SELECTION *selection;

    if (!m_mock_collection) {
        return __real_libspdm_tpm_quote(handle, algorithm, indices, count, nonce,
                                        nonce_size, quote, quote_size);
    }
    assert_string_equal(handle, LIBSPDM_TPM_HANDLE_IAK);
    digest_size = libspdm_get_measurement_hash_size(algorithm);
    m_quote_count++;
    if (m_extend_before_quote != 0) {
        m_extend_before_quote--;
        m_pcrs[indices[0]][0] ^= 0x80;
    }
    body.magic = TPM2_GENERATED_VALUE;
    body.type = TPM2_ST_ATTEST_QUOTE;
    body.extraData.size = (UINT16)nonce_size;
    libspdm_copy_mem(body.extraData.buffer, sizeof(body.extraData.buffer), nonce, nonce_size);
    body.attested.quote.pcrSelect.count = 1;
    selection = &body.attested.quote.pcrSelect.pcrSelections[0];
    selection->hash = digest_size == 32 ? TPM2_ALG_SHA256 : TPM2_ALG_SHA384;
    selection->sizeofSelect = 3;
    for (index = 0; index < count; index++) {
        selection->pcrSelect[indices[index] / 8] |= (uint8_t)(1u << (indices[index] % 8));
        libspdm_copy_mem(values + index * digest_size, digest_size,
                         m_pcrs[indices[index]], digest_size);
    }
    body.attested.quote.pcrDigest.size = sizeof(hash);
    assert_true(libspdm_hash_all(SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256,
                                 values, count * digest_size, body.attested.quote.pcrDigest.buffer));
    assert_int_equal(Tss2_MU_TPMS_ATTEST_Marshal(&body, attest.attestationData,
                                                 sizeof(attest.attestationData), &body_size), 0);
    attest.size = (UINT16)body_size;
    assert_true(libspdm_hash_all(SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256,
                                 attest.attestationData, body_size, hash));
    assert_true(libspdm_ecdsa_sign(m_iak_key, LIBSPDM_CRYPTO_NID_SHA256, hash, sizeof(hash),
                                   raw_signature, &signature_size));
    signature.sigAlg = TPM2_ALG_ECDSA;
    signature.signature.ecdsa.hash = TPM2_ALG_SHA256;
    signature.signature.ecdsa.signatureR.size = 32;
    signature.signature.ecdsa.signatureS.size = 32;
    libspdm_copy_mem(signature.signature.ecdsa.signatureR.buffer, 32, raw_signature, 32);
    libspdm_copy_mem(signature.signature.ecdsa.signatureS.buffer, 32, raw_signature + 32, 32);
    assert_int_equal(Tss2_MU_TPM2B_ATTEST_Marshal(&attest, quote, *quote_size, &offset), 0);
    assert_int_equal(Tss2_MU_TPMT_SIGNATURE_Marshal(&signature, quote, *quote_size, &offset), 0);
    *quote_size = offset;
    return true;
}

/* Collection tests use the mock TPM I/O during their test cases. */
#if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP && LIBSPDM_MEAS_COLLECTION_OPAQUE_SUPPORT
/* Large enough to pass the SPDM cert-chain header check; leaf bytes are mocked. */
static uint8_t m_iak_cert_chain[sizeof(spdm_cert_chain_t) + LIBSPDM_MAX_HASH_SIZE + 8];

static void libspdm_tpm_collection_mark_iak_ready(libspdm_context_t *context)
{
    libspdm_data_parameter_t parameter;
    uint8_t slot_mask;

    libspdm_zero_mem(&parameter, sizeof(parameter));
    parameter.location = LIBSPDM_DATA_LOCATION_LOCAL;
    libspdm_tpm_set_quote_support(context, true);
    slot_mask = (uint8_t)(context->local_context.local_supported_slot_mask |
                          (1u << LIBSPDM_TPM_IAK_SLOT_ID));
    assert_int_equal(libspdm_set_data(context, LIBSPDM_DATA_LOCAL_SUPPORTED_SLOT_MASK,
                                      &parameter, &slot_mask, sizeof(slot_mask)),
                     LIBSPDM_STATUS_SUCCESS);
    libspdm_zero_mem(m_iak_cert_chain, sizeof(m_iak_cert_chain));
    context->local_context.local_cert_chain_provision[LIBSPDM_TPM_IAK_SLOT_ID] =
        m_iak_cert_chain;
    context->local_context.local_cert_chain_provision_size[LIBSPDM_TPM_IAK_SLOT_ID] =
        sizeof(m_iak_cert_chain);
    context->local_context.local_key_pair_id[LIBSPDM_TPM_IAK_SLOT_ID] = 3;
    context->local_context.local_cert_info[LIBSPDM_TPM_IAK_SLOT_ID] =
        SPDM_CERTIFICATE_INFO_CERT_MODEL_GENERIC_CERT;
    context->local_context.local_key_usage_bit_mask[LIBSPDM_TPM_IAK_SLOT_ID] =
        SPDM_KEY_USAGE_BIT_MASK_STANDARDS_KEY_USE;
}

int libspdm_tpm_collection_setup(void **state)
{
    size_t size = sizeof(m_iak_public);

    m_iak_key = libspdm_ec_new_by_nid(LIBSPDM_CRYPTO_NID_SECP256R1);
    assert_non_null(m_iak_key);
    assert_true(libspdm_ec_generate_key(m_iak_key, m_iak_public, &size));
    m_iak_restricted = true;
    m_version = SPDM_MESSAGE_VERSION_13 << SPDM_VERSION_NUMBER_SHIFT_BIT;
    libspdm_zero_mem(&m_context, sizeof(m_context));
    m_context.connection_info.algorithm.other_params_support =
        SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_1;
    m_context.connection_info.algorithm.base_hash_algo =
        SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_256;
    m_context.connection_info.algorithm.base_asym_algo =
        SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256;
    m_context.connection_info.multi_key_conn_rsp = true;
    libspdm_tpm_collection_mark_iak_ready(&m_context);
    m_mock_collection = true;
    return 0;
}

int libspdm_tpm_collection_teardown(void **state)
{
    m_mock_collection = false;
    libspdm_tpm_set_quote_support(&m_context, false);
    libspdm_ec_free(m_iak_key);
    m_iak_key = NULL;
    return 0;
}

#define TEST_MEASUREMENT_OPAQUE_OFFSET (SPDM_NONCE_SIZE + sizeof(uint16_t))

typedef struct {
    /* Shared response space, including the nonce and OpaqueData length between the two fields. */
    uint8_t record[LIBSPDM_MAX_MEASUREMENT_RECORD_SIZE + TEST_MEASUREMENT_OPAQUE_OFFSET];
    size_t record_size;
    uint8_t *opaque;
    size_t opaque_size;
    uint8_t count;
} collection_t;

static libspdm_return_t collect(uint32_t bank, uint8_t index, const uint8_t *nonce,
                                collection_t *result)
{
    uint8_t changed;
    libspdm_return_t status;
    libspdm_measurement_opaque_output_t opaque_output = {
        .buffer = result->record + TEST_MEASUREMENT_OPAQUE_OFFSET,
        .capacity = LIBSPDM_MAX_MEASUREMENT_RECORD_SIZE,
    };

    result->record_size = opaque_output.capacity;
    result->count = 0;
    m_context.measurement_opaque_output = &opaque_output;
    status = libspdm_measurement_collection(
        &m_context, NULL, m_version, SPDM_MEASUREMENT_SPECIFICATION_DMTF, bank, index,
        nonce == NULL ? 0 : SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE,
        nonce, 0, 0, NULL, &changed, &result->count, result->record, &result->record_size);
    m_context.measurement_opaque_output = NULL;
    result->opaque = opaque_output.reserved ?
                     opaque_output.buffer + opaque_output.measurement_record_size : NULL;
    result->opaque_size = opaque_output.size;
    if ((status == LIBSPDM_STATUS_SUCCESS) && (result->opaque_size != 0)) {
        assert_int_equal(opaque_output.measurement_record_size, result->record_size);
    }
    return status;
}

void test_spdm_tpm_pcr_collection(void **state)
{
    static collection_t result;
    const uint32_t banks[] = {SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_256,
#if LIBSPDM_SHA384_SUPPORT
                              SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_384
#endif
    };
    static const struct {
        uint8_t format;
        spdm_version_number_t version;
    } no_fmt1[] = {
        {SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_NONE, SPDM_MESSAGE_VERSION_13 << SPDM_VERSION_NUMBER_SHIFT_BIT},
        {SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_0, SPDM_MESSAGE_VERSION_13 << SPDM_VERSION_NUMBER_SHIFT_BIT},
    };
    uint8_t nonce[SPDM_NONCE_SIZE], bad_nonce[SPDM_NONCE_SIZE];
    uint8_t slot;
    const void *quote;
    size_t quote_size, bank_index, index;
    void *public_key;
    uint8_t first_pcr;
    uint8_t first_index;

    memset(nonce, 0xA5, sizeof(nonce));
    memset(bad_nonce, 0xB6, sizeof(bad_nonce));
    /* Single-PCR requests use the lowest PCR of LIBSPDM_TPM_PCRS, any non-empty subset of 0-14. */
    for (first_pcr = 0; !libspdm_tpm_is_pcr_reported(first_pcr); first_pcr++) {
    }
    first_index = libspdm_tpm_pcr_measurement_index(first_pcr);
    for (bank_index = 0; bank_index < LIBSPDM_ARRAY_SIZE(banks); bank_index++) {
        for (index = 0; index < LIBSPDM_TPM_PCR_COUNT; index++) {
            memset(m_pcrs[index], (int)index, sizeof(m_pcrs[index]));
        }
        m_quote_count = 0;
        m_extend_before_quote = 0;
        assert_int_equal(collect(banks[bank_index], 0xFF, NULL, &result), LIBSPDM_STATUS_SUCCESS);
        assert_int_equal(m_quote_count, 0);
        assert_int_equal(result.opaque_size, 0);
        assert_int_equal(collect(banks[bank_index], 0xFF, nonce, &result), LIBSPDM_STATUS_SUCCESS);
        assert_int_equal(m_quote_count, 1);
        {
            const spdm_measurement_block_dmtf_t *block;
            size_t offset;
            size_t digest_size;
            static const uint8_t expected_types_v13[LIBSPDM_TPM_PCR_COUNT] = {
                SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_IMMUTABLE_ROM,
                SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_HARDWARE_CONFIGURATION,
                SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_MUTABLE_FIRMWARE,
                SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_FIRMWARE_CONFIGURATION,
                SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_MUTABLE_FIRMWARE,
                SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_FIRMWARE_CONFIGURATION,
                SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_HASH_EXTEND_MEASUREMENT,
                SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_FIRMWARE_CONFIGURATION,
                SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_HASH_EXTEND_MEASUREMENT,
                SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_HASH_EXTEND_MEASUREMENT,
                SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_HASH_EXTEND_MEASUREMENT,
                SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_HASH_EXTEND_MEASUREMENT,
                SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_HASH_EXTEND_MEASUREMENT,
                SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_HASH_EXTEND_MEASUREMENT,
                SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_HASH_EXTEND_MEASUREMENT
            };

            digest_size = libspdm_get_measurement_hash_size(banks[bank_index]);
            offset = 0;
            for (index = 0; index < LIBSPDM_TPM_PCR_COUNT; index++) {
                if (!libspdm_tpm_is_pcr_reported((uint8_t)index)) {
                    continue;
                }
                block = (const void *)(result.record + offset);
                assert_int_equal(block->measurement_block_common_header.index,
                                 libspdm_tpm_pcr_measurement_index((uint8_t)index));
                assert_int_equal(block->measurement_block_dmtf_header.dmtf_spec_measurement_value_type,
                                 expected_types_v13[index]);
                assert_int_equal(block->measurement_block_dmtf_header.dmtf_spec_measurement_value_size,
                                 digest_size);
                offset += sizeof(*block) + digest_size;
            }
        }
        assert_int_equal(libspdm_tpm_quote_opaque_parse(result.opaque, result.opaque_size,
                                                        &slot, &quote, &quote_size),
                         LIBSPDM_TPM_QUOTE_OPAQUE_VALID);
        assert_int_equal(slot, LIBSPDM_TPM_IAK_SLOT_ID);
        assert_true(__wrap_libspdm_tpm_get_pub_key_handle(LIBSPDM_TPM_HANDLE_IAK, &public_key));
        assert_true(libspdm_tpm_verify_quote_measurement_record(public_key, quote, quote_size,
                                                                nonce, sizeof(nonce), banks[bank_index],
                                                                m_pcr_profile, sizeof(m_pcr_profile), result.record,
                                                                result.record_size));
        assert_false(libspdm_tpm_verify_quote_measurement_record(public_key, quote, quote_size,
                                                                 bad_nonce, sizeof(bad_nonce), banks[bank_index],
                                                                 m_pcr_profile, sizeof(m_pcr_profile),
                                                                 result.record, result.record_size));
        result.record[sizeof(spdm_measurement_block_dmtf_t)] ^= 1;
        assert_false(libspdm_tpm_verify_quote_measurement_record(public_key, quote, quote_size,
                                                                 nonce, sizeof(nonce), banks[bank_index],
                                                                 m_pcr_profile, sizeof(m_pcr_profile), result.record,
                                                                 result.record_size));

        /* A single-PCR request must attest only that PCR. */
        {
            uint8_t single_pcr[LIBSPDM_TPM_PCR_COUNT] = {0};
            const spdm_measurement_block_dmtf_t *block;
            size_t digest_size;

            single_pcr[first_pcr] = first_index;
            digest_size = libspdm_get_measurement_hash_size(banks[bank_index]);
            assert_int_equal(collect(banks[bank_index], first_index, nonce, &result),
                             LIBSPDM_STATUS_SUCCESS);
            assert_int_equal(result.count, 1);
            assert_int_equal(result.record_size,
                             sizeof(spdm_measurement_block_dmtf_t) + digest_size);
            block = (const void *)result.record;
            assert_int_equal(block->measurement_block_common_header.index, first_index);
            assert_int_equal(libspdm_tpm_quote_opaque_parse(result.opaque, result.opaque_size,
                                                            &slot, &quote, &quote_size),
                             LIBSPDM_TPM_QUOTE_OPAQUE_VALID);
            assert_true(libspdm_tpm_verify_quote_measurement_record(
                            public_key, quote, quote_size, nonce, sizeof(nonce),
                            banks[bank_index], single_pcr, sizeof(single_pcr),
                            result.record, result.record_size));
        }

        m_quote_count = 0;
        m_extend_before_quote = 1;
        assert_int_equal(collect(banks[bank_index], 0xFF, nonce, &result), LIBSPDM_STATUS_SUCCESS);
        assert_int_equal(m_quote_count, 2);
        assert_int_equal(libspdm_tpm_quote_opaque_parse(result.opaque, result.opaque_size,
                                                        &slot, &quote, &quote_size),
                         LIBSPDM_TPM_QUOTE_OPAQUE_VALID);
        assert_true(libspdm_tpm_verify_quote_measurement_record(public_key, quote, quote_size,
                                                                nonce, sizeof(nonce), banks[bank_index],
                                                                m_pcr_profile, sizeof(m_pcr_profile), result.record,
                                                                result.record_size));
        m_extend_before_quote = (size_t)-1;
        assert_int_equal(collect(banks[bank_index], 0xFF, nonce, &result),
                         LIBSPDM_STATUS_MEAS_INTERNAL_ERROR);
        assert_int_equal(result.opaque_size, 0);
        m_extend_before_quote = 0;
        assert_int_equal(collect(banks[bank_index], LIBSPDM_MEASUREMENT_INDEX_SVN, nonce, &result),
                         LIBSPDM_STATUS_SUCCESS);
        assert_int_equal(result.opaque_size, 0);
        /* The index of a PCR outside LIBSPDM_TPM_PCRS is unused: no TPM read, no Quote. */
        for (index = 0; index < LIBSPDM_TPM_PCR_COUNT; index++) {
            if (libspdm_tpm_is_pcr_reported((uint8_t)index)) {
                continue;
            }
            m_quote_count = 0;
            assert_int_equal(collect(banks[bank_index],
                                     libspdm_tpm_pcr_measurement_index((uint8_t)index), nonce,
                                     &result),
                             LIBSPDM_STATUS_MEAS_INVALID_INDEX);
            assert_int_equal(m_quote_count, 0);
        }

        /* Without OpaqueDataFmt1 at SPDM 1.3+, PCR succeeds but no Quote is produced. */
        for (index = 0; index < LIBSPDM_ARRAY_SIZE(no_fmt1); index++) {
            m_context.connection_info.algorithm.other_params_support = no_fmt1[index].format;
            m_version = no_fmt1[index].version;
            m_quote_count = 0;
            assert_int_equal(collect(banks[bank_index], 0xFF, nonce, &result),
                             LIBSPDM_STATUS_SUCCESS);
            assert_int_equal(m_quote_count, 0);
            assert_int_equal(result.opaque_size, 0);
        }
        m_context.connection_info.algorithm.other_params_support =
            SPDM_ALGORITHMS_OPAQUE_DATA_FORMAT_1;
        m_version = SPDM_MESSAGE_VERSION_13 << SPDM_VERSION_NUMBER_SHIFT_BIT;

        /* OpaqueDataFmt1 alone does not enable Quotes without the local profile flag. */
        {
            libspdm_tpm_set_quote_support(&m_context, false);
            m_iak_restricted = false;
            m_quote_count = 0;
            assert_int_equal(collect(banks[bank_index], 0xFF, nonce, &result),
                             LIBSPDM_STATUS_SUCCESS);
            assert_int_equal(m_quote_count, 0);
            assert_int_equal(result.opaque_size, 0);
            libspdm_tpm_collection_mark_iak_ready(&m_context);
            m_iak_restricted = true;
        }

        /* Quote profile on without a published IAK slot fails signed PCR collection.
         * Non-PCR signed queries (SVN) still succeed without a Quote. */
        {
            libspdm_data_parameter_t parameter;
            uint8_t slot_mask;

            libspdm_zero_mem(&parameter, sizeof(parameter));
            parameter.location = LIBSPDM_DATA_LOCATION_LOCAL;
            slot_mask = 0x03;
            assert_int_equal(libspdm_set_data(&m_context, LIBSPDM_DATA_LOCAL_SUPPORTED_SLOT_MASK,
                                              &parameter, &slot_mask, sizeof(slot_mask)),
                             LIBSPDM_STATUS_SUCCESS);
            m_context.local_context.local_cert_chain_provision[LIBSPDM_TPM_IAK_SLOT_ID] = NULL;
            m_context.local_context.local_cert_chain_provision_size[LIBSPDM_TPM_IAK_SLOT_ID] = 0;
            m_quote_count = 0;
            assert_int_equal(collect(banks[bank_index], 0xFF, nonce, &result),
                             LIBSPDM_STATUS_MEAS_INTERNAL_ERROR);
            assert_int_equal(m_quote_count, 0);
            assert_int_equal(result.opaque_size, 0);
            assert_int_equal(collect(banks[bank_index], LIBSPDM_MEASUREMENT_INDEX_SVN, nonce,
                                     &result),
                             LIBSPDM_STATUS_SUCCESS);
            assert_int_equal(result.opaque_size, 0);
            libspdm_tpm_collection_mark_iak_ready(&m_context);
        }

        /* A certificate alone cannot advertise the restricted IAK for Quote use. */
        m_context.local_context.local_key_usage_bit_mask[LIBSPDM_TPM_IAK_SLOT_ID] = 0;
        assert_int_equal(collect(banks[bank_index], first_index, nonce, &result),
                         LIBSPDM_STATUS_MEAS_INTERNAL_ERROR);
        assert_int_equal(m_quote_count, 0);
        assert_int_equal(result.opaque_size, 0);
        libspdm_tpm_collection_mark_iak_ready(&m_context);

        /* SPDM 1.2 uses legal pre-1.3 types (no reserved HASH_EXTEND) and omits HEM.
         * Quotes need multi-key DIGESTS delivery, which ordinary 1.2 connections lack. */
        {
            spdm_version_number_t saved_version;
            bool saved_multi_key;
            const spdm_measurement_block_dmtf_t *block;
            size_t offset;
            size_t digest_size;
            size_t block_size;
            uint8_t total_count;
            uint8_t changed;
            static const uint8_t expected_types_v12[LIBSPDM_TPM_PCR_COUNT] = {
                SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_IMMUTABLE_ROM,
                SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_HARDWARE_CONFIGURATION,
                SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_MUTABLE_FIRMWARE,
                SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_FIRMWARE_CONFIGURATION,
                SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_MUTABLE_FIRMWARE,
                SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_FIRMWARE_CONFIGURATION,
                SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_MUTABLE_FIRMWARE,
                SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_FIRMWARE_CONFIGURATION,
                SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_MUTABLE_FIRMWARE,
                SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_MUTABLE_FIRMWARE,
                SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_MUTABLE_FIRMWARE,
                SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_MUTABLE_FIRMWARE,
                SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_MUTABLE_FIRMWARE,
                SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_MUTABLE_FIRMWARE,
                SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_MUTABLE_FIRMWARE
            };

            saved_version = m_version;
            saved_multi_key = m_context.connection_info.multi_key_conn_rsp;
            m_version = SPDM_MESSAGE_VERSION_12 << SPDM_VERSION_NUMBER_SHIFT_BIT;
            m_context.connection_info.multi_key_conn_rsp = false;
            result.record_size = LIBSPDM_MAX_MEASUREMENT_RECORD_SIZE;
            assert_int_equal(libspdm_measurement_collection(
                                 &m_context, NULL, m_version, SPDM_MEASUREMENT_SPECIFICATION_DMTF,
                                 banks[bank_index],
                                 SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_TOTAL_NUMBER_OF_MEASUREMENTS,
                                 0, NULL, 0, 0, NULL, &changed, &total_count, result.record,
                                 &result.record_size),
                             LIBSPDM_STATUS_SUCCESS);
            /* Reported PCRs + SVN + manifest + device_mode; no HEM before 1.3. */
            assert_int_equal(total_count, LIBSPDM_TPM_REPORTED_PCR_COUNT + 3);

            m_quote_count = 0;
            assert_int_equal(collect(banks[bank_index], 0xFF, nonce, &result),
                             LIBSPDM_STATUS_SUCCESS);
            assert_int_equal(m_quote_count, 0);
            assert_int_equal(result.opaque_size, 0);
            digest_size = libspdm_get_measurement_hash_size(banks[bank_index]);
            offset = 0;
            for (index = 0; index < LIBSPDM_TPM_PCR_COUNT; index++) {
                if (!libspdm_tpm_is_pcr_reported((uint8_t)index)) {
                    continue;
                }
                block = (const void *)(result.record + offset);
                assert_int_equal(block->measurement_block_dmtf_header.dmtf_spec_measurement_value_type,
                                 expected_types_v12[index]);
                offset += sizeof(*block) + digest_size;
            }
            while (offset < result.record_size) {
                block = (const void *)(result.record + offset);
                assert_int_not_equal(block->measurement_block_common_header.index,
                                     LIBSPDM_MEASUREMENT_INDEX_HEM);
                assert_int_not_equal(
                    block->measurement_block_dmtf_header.dmtf_spec_measurement_value_type &
                    SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_MASK,
                    SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_HASH_EXTEND_MEASUREMENT);
                block_size = sizeof(spdm_measurement_block_common_header_t) +
                             block->measurement_block_common_header.measurement_size;
                offset += block_size;
            }
            assert_int_equal(collect(banks[bank_index], LIBSPDM_MEASUREMENT_INDEX_HEM, NULL,
                                     &result),
                             LIBSPDM_STATUS_MEAS_INVALID_INDEX);
            m_context.connection_info.multi_key_conn_rsp = saved_multi_key;
            m_version = saved_version;
        }

        /* Nothing about the IAK is kept between requests: every signed request checks that the
         * TPM IAK is a restricted signing key, and one that is not is never used. */
        assert_int_equal(collect(banks[bank_index], 0xFF, nonce, &result),
                         LIBSPDM_STATUS_SUCCESS);
        m_iak_restricted = false;
        m_quote_count = 0;
        assert_int_equal(collect(banks[bank_index], 0xFF, nonce, &result),
                         LIBSPDM_STATUS_MEAS_INTERNAL_ERROR);
        assert_int_equal(m_quote_count, 0);
        assert_int_equal(result.opaque_size, 0);
        m_iak_restricted = true;

        /* A raw public key (slot 0xF) has no certificate to bind to the IAK: no Quote. */
        {
            uint8_t changed;
            libspdm_measurement_opaque_output_t raw_key_output = {
                .buffer = result.record + TEST_MEASUREMENT_OPAQUE_OFFSET,
                .capacity = LIBSPDM_MAX_MEASUREMENT_RECORD_SIZE,
            };

            m_quote_count = 0;
            result.record_size = raw_key_output.capacity;
            m_context.measurement_opaque_output = &raw_key_output;
            assert_int_equal(libspdm_measurement_collection(
                                 &m_context, NULL, m_version, SPDM_MEASUREMENT_SPECIFICATION_DMTF,
                                 banks[bank_index],
                                 SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_ALL_MEASUREMENTS,
                                 SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE,
                                 nonce, 0xF, 0, NULL, &changed, &result.count, result.record,
                                 &result.record_size),
                             LIBSPDM_STATUS_SUCCESS);
            m_context.measurement_opaque_output = NULL;
            assert_int_equal(m_quote_count, 0);
            assert_int_equal(raw_key_output.size, 0);
        }
        libspdm_ec_free(public_key);
    }

    /* Collecting another request on the same context leaves the first response intact. */
    {
        static collection_t other;
        uint8_t changed;
        uint8_t count;
        uint32_t bank = banks[0];
        libspdm_measurement_opaque_output_t small_output = {
            .buffer = other.record + TEST_MEASUREMENT_OPAQUE_OFFSET,
        };

        assert_int_equal(collect(bank, 0xFF, nonce, &result), LIBSPDM_STATUS_SUCCESS);
        assert_int_equal(collect(bank, first_index, bad_nonce, &other), LIBSPDM_STATUS_SUCCESS);
        assert_true(__wrap_libspdm_tpm_get_pub_key_handle(LIBSPDM_TPM_HANDLE_IAK, &public_key));

        assert_int_equal(libspdm_tpm_quote_opaque_parse(result.opaque, result.opaque_size, &slot,
                                                        &quote, &quote_size),
                         LIBSPDM_TPM_QUOTE_OPAQUE_VALID);
        assert_true(libspdm_tpm_verify_quote_measurement_record(
                        public_key, quote, quote_size, nonce, sizeof(nonce), bank,
                        m_pcr_profile, sizeof(m_pcr_profile), result.record, result.record_size));
        assert_int_equal(libspdm_tpm_quote_opaque_parse(other.opaque, other.opaque_size, &slot,
                                                        &quote, &quote_size),
                         LIBSPDM_TPM_QUOTE_OPAQUE_VALID);
        assert_true(libspdm_tpm_verify_quote_measurement_record(
                        public_key, quote, quote_size, bad_nonce, sizeof(bad_nonce), bank,
                        m_pcr_profile, sizeof(m_pcr_profile), other.record, other.record_size));
        libspdm_ec_free(public_key);

        small_output.capacity = other.record_size + 1;
        other.record_size = small_output.capacity;
        m_context.measurement_opaque_output = &small_output;
        assert_int_equal(libspdm_measurement_collection(
                             &m_context, NULL, m_version, SPDM_MEASUREMENT_SPECIFICATION_DMTF,
                             bank, first_index, SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE,
                             nonce, 0, 0, NULL, &changed, &count, other.record, &other.record_size),
                         LIBSPDM_STATUS_MEAS_INTERNAL_ERROR);
        m_context.measurement_opaque_output = NULL;
        assert_int_equal(small_output.size, 0);
        assert_int_equal(collect(bank, first_index, nonce, &other), LIBSPDM_STATUS_SUCCESS);
        assert_true(other.opaque_size > 0);

        {
            uint8_t tiny[8];
            size_t tiny_size;

            tiny_size = sizeof(tiny);
            m_context.measurement_opaque_output = NULL;
            assert_int_equal(
                libspdm_measurement_collection(
                    &m_context, NULL, m_version, SPDM_MEASUREMENT_SPECIFICATION_DMTF, bank,
                    SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_ALL_MEASUREMENTS, 0, NULL,
                    0, 0, NULL, &changed, &count, tiny, &tiny_size),
                LIBSPDM_STATUS_BUFFER_TOO_SMALL);
        }
    }
}
#endif /* LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP && LIBSPDM_MEAS_COLLECTION_OPAQUE_SUPPORT */

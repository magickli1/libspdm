/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "internal/libspdm_lib_config.h"
#include "library/spdm_crypt_ext_lib.h"
#include "hal/library/cryptlib.h"
#include "hal/library/cryptlib_ext.h"
#include "industry_standard/spdm.h"
#include "hal/library/debuglib.h"
#include "hal/library/memlib.h"

/**
 * Return asymmetric GET_PRIVATE_KEY_FROM_PEM function, based upon the asymmetric algorithm.
 *
 * @param  base_asym_algo                 SPDM base_asym_algo
 *
 * @return asymmetric GET_PRIVATE_KEY_FROM_PEM function
 **/
libspdm_asym_get_private_key_from_pem_func
libspdm_get_asym_get_private_key_from_pem(uint32_t base_asym_algo)
{
    switch (base_asym_algo) {
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_2048:
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_3072:
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_4096:
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSAPSS_2048:
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSAPSS_3072:
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSAPSS_4096:
#if (LIBSPDM_RSA_SSA_SUPPORT) || (LIBSPDM_RSA_PSS_SUPPORT)
        return libspdm_rsa_get_private_key_from_pem;
#else
        LIBSPDM_ASSERT(false);
        break;
#endif
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256:
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P384:
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P521:
#if LIBSPDM_ECDSA_SUPPORT
        return libspdm_ec_get_private_key_from_pem;
#else
        LIBSPDM_ASSERT(false);
        break;
#endif
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_EDDSA_ED25519:
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_EDDSA_ED448:
#if (LIBSPDM_EDDSA_ED25519_SUPPORT) || (LIBSPDM_EDDSA_ED448_SUPPORT)
        return libspdm_ecd_get_private_key_from_pem;
#else
        LIBSPDM_ASSERT(false);
        break;
#endif
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_SM2_ECC_SM2_P256:
#if LIBSPDM_SM2_DSA_SUPPORT
        return libspdm_sm2_get_private_key_from_pem;
#else
        LIBSPDM_ASSERT(false);
        break;
#endif
    default:
        LIBSPDM_ASSERT(false);
        break;
    }

    return NULL;
}

/**
 * Retrieve the Private key from the password-protected PEM key data.
 *
 * @param  base_asym_algo                 SPDM base_asym_algo
 * @param  pem_data                      Pointer to the PEM-encoded key data to be retrieved.
 * @param  pem_size                      size of the PEM key data in bytes.
 * @param  password                     NULL-terminated passphrase used for encrypted PEM key data.
 * @param  context                      Pointer to newly generated asymmetric context which contain the retrieved private key component.
 *                                     Use libspdm_asym_free() function to free the resource.
 *
 * @retval  true   Private key was retrieved successfully.
 * @retval  false  Invalid PEM key data or incorrect password.
 **/
bool libspdm_asym_get_private_key_from_pem(uint32_t base_asym_algo,
                                           const uint8_t *pem_data,
                                           size_t pem_size,
                                           const char *password,
                                           void **context)
{
    libspdm_asym_get_private_key_from_pem_func asym_get_private_key_from_pem;
    asym_get_private_key_from_pem = libspdm_get_asym_get_private_key_from_pem(base_asym_algo);
    if (asym_get_private_key_from_pem == NULL) {
        return false;
    }
    return asym_get_private_key_from_pem(pem_data, pem_size, password, context);
}

/**
 * Return asymmetric GET_PRIVATE_KEY_FROM_PEM function, based upon the asymmetric algorithm.
 *
 * @param  req_base_asym_alg               SPDM req_base_asym_alg
 *
 * @return asymmetric GET_PRIVATE_KEY_FROM_PEM function
 **/
static libspdm_asym_get_private_key_from_pem_func
libspdm_get_req_asym_get_private_key_from_pem(uint16_t req_base_asym_alg)
{
    return libspdm_get_asym_get_private_key_from_pem(req_base_asym_alg);
}

/**
 * Retrieve the Private key from the password-protected PEM key data.
 *
 * @param  req_base_asym_alg               SPDM req_base_asym_alg
 * @param  pem_data                      Pointer to the PEM-encoded key data to be retrieved.
 * @param  pem_size                      size of the PEM key data in bytes.
 * @param  password                     NULL-terminated passphrase used for encrypted PEM key data.
 * @param  context                      Pointer to newly generated asymmetric context which contain the retrieved private key component.
 *                                     Use libspdm_asym_free() function to free the resource.
 *
 * @retval  true   Private key was retrieved successfully.
 * @retval  false  Invalid PEM key data or incorrect password.
 **/
bool libspdm_req_asym_get_private_key_from_pem(uint16_t req_base_asym_alg,
                                               const uint8_t *pem_data,
                                               size_t pem_size,
                                               const char *password,
                                               void **context)
{
    libspdm_asym_get_private_key_from_pem_func asym_get_private_key_from_pem;
    asym_get_private_key_from_pem =
        libspdm_get_req_asym_get_private_key_from_pem(req_base_asym_alg);
    if (asym_get_private_key_from_pem == NULL) {
        return false;
    }
    return asym_get_private_key_from_pem(pem_data, pem_size, password,
                                         context);
}

/**
 * Computes the hash of a input data buffer.
 *
 * This function performs the hash of a given data buffer, and return the hash value.
 *
 * @param  data        Pointer to the buffer containing the data to be hashed.
 * @param  data_size   Size of data buffer in bytes.
 * @param  hash_value  Pointer to a buffer that receives the hash value.
 *
 * @retval true   hash computation succeeded.
 * @retval false  hash computation failed.
 **/
typedef bool (*libspdm_hash_all_func)(const void *data, size_t data_size, uint8_t *hash_value);

/**
 * Return hash function, based upon the negotiated measurement hash algorithm.
 *
 * @param  measurement_hash_algo          SPDM measurement_hash_algo
 *
 * @return hash function
 **/
static libspdm_hash_all_func libspdm_spdm_measurement_hash_func(uint32_t measurement_hash_algo)
{
    switch (measurement_hash_algo) {
    case SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_256:
#if LIBSPDM_SHA256_SUPPORT
        return libspdm_sha256_hash_all;
#else
        LIBSPDM_ASSERT(false);
        break;
#endif
    case SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_384:
#if LIBSPDM_SHA384_SUPPORT
        return libspdm_sha384_hash_all;
#else
        LIBSPDM_ASSERT(false);
        break;
#endif
    case SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_512:
#if LIBSPDM_SHA512_SUPPORT
        return libspdm_sha512_hash_all;
#else
        LIBSPDM_ASSERT(false);
        break;
#endif
    case SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA3_256:
#if LIBSPDM_SHA3_256_SUPPORT
        return libspdm_sha3_256_hash_all;
#else
        LIBSPDM_ASSERT(false);
        break;
#endif
    case SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA3_384:
#if LIBSPDM_SHA3_384_SUPPORT
        return libspdm_sha3_384_hash_all;
#else
        LIBSPDM_ASSERT(false);
        break;
#endif
    case SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA3_512:
#if LIBSPDM_SHA3_512_SUPPORT
        return libspdm_sha3_512_hash_all;
#else
        LIBSPDM_ASSERT(false);
        break;
#endif
    case SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SM3_256:
#if LIBSPDM_SM3_256_SUPPORT
        return libspdm_sm3_256_hash_all;
#else
        LIBSPDM_ASSERT(false);
        break;
#endif
    default:
        LIBSPDM_ASSERT(false);
        break;
    }

    return NULL;
}

bool libspdm_measurement_hash_all(uint32_t measurement_hash_algo,
                                  const void *data, size_t data_size,
                                  uint8_t *hash_value)
{
    libspdm_hash_all_func hash_function;
    hash_function = libspdm_spdm_measurement_hash_func(measurement_hash_algo);
    if (hash_function == NULL) {
        return false;
    }
    return hash_function(data, data_size, hash_value);
}

size_t libspdm_get_aysm_nid(uint32_t base_asym_algo)
{
    switch (base_asym_algo)
    {
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_2048:
        return LIBSPDM_CRYPTO_NID_RSASSA2048;
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_3072:
        return LIBSPDM_CRYPTO_NID_RSASSA3072;
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_4096:
        return LIBSPDM_CRYPTO_NID_RSASSA4096;
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSAPSS_2048:
        return LIBSPDM_CRYPTO_NID_RSAPSS2048;
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSAPSS_3072:
        return LIBSPDM_CRYPTO_NID_RSAPSS3072;
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSAPSS_4096:
        return LIBSPDM_CRYPTO_NID_RSAPSS4096;
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256:
        return LIBSPDM_CRYPTO_NID_ECDSA_NIST_P256;
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P384:
        return LIBSPDM_CRYPTO_NID_ECDSA_NIST_P384;
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P521:
        return LIBSPDM_CRYPTO_NID_ECDSA_NIST_P521;
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_EDDSA_ED25519:
        return LIBSPDM_CRYPTO_NID_EDDSA_ED25519;
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_EDDSA_ED448:
        return LIBSPDM_CRYPTO_NID_EDDSA_ED448;
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_SM2_ECC_SM2_P256:
        return LIBSPDM_CRYPTO_NID_SM2_DSA_P256;
    default:
        return LIBSPDM_CRYPTO_NID_NULL;
    }
}

#if LIBSPDM_TPM_SUPPORT
#include "industry_standard/spdm_secured_message.h"
#include "library/malloclib.h"
#include "library/spdm_tpm_quote_opaque.h"

/* OpaqueData integers are little endian; the codec is independent of the crypto backend. */
static uint16_t tpm_read_le16(const uint8_t *p)
{
    return (uint16_t)(p[0] | (p[1] << 8));
}

static void tpm_write_le16(uint8_t *p, uint16_t value)
{
    p[0] = (uint8_t)value;
    p[1] = (uint8_t)(value >> 8);
}

/* quote = MU(TPM2B_ATTEST) || MU(TPMT_SIGNATURE); the TPM2B size is big endian. */
static bool tpm_quote_split(const uint8_t *quote, size_t quote_size, size_t *attest_size)
{
    if (quote_size < sizeof(uint16_t)) {
        return false;
    }
    *attest_size = sizeof(uint16_t) + (((size_t)quote[0] << 8) | quote[1]);
    return (*attest_size < quote_size) && (*attest_size <= 0xFFFF) &&
           (quote_size - *attest_size <= 0xFFFF);
}

bool libspdm_tpm_quote_opaque_encode(uint8_t iak_slot_id, const void *quote, size_t quote_size,
                                     void *opaque_data, size_t *opaque_size)
{
    spdm_general_opaque_data_table_header_t *table;
    opaque_element_table_header_t *element;
    uint8_t *ptr;
    size_t attest_size;
    size_t element_data_size;
    size_t total_size;

    if ((quote == NULL) || (opaque_size == NULL) || (iak_slot_id >= SPDM_MAX_SLOT_COUNT) ||
        !tpm_quote_split(quote, quote_size, &attest_size)) {
        return false;
    }
    element_data_size = LIBSPDM_TPM_QUOTE_ELEMENT_HEADER_SIZE + quote_size;
    if (element_data_size > 0xFFFF) {
        return false;
    }
    total_size = (LIBSPDM_TPM_QUOTE_ELEMENT_OFFSET + element_data_size + 3) & ~(size_t)3;
    if ((opaque_data == NULL) || (*opaque_size < total_size)) {
        *opaque_size = total_size;
        return false;
    }

    /* The Quote may already sit at its final offset (in-place encoding); otherwise copy it. */
    ptr = (uint8_t *)opaque_data;
    if ((const uint8_t *)quote != ptr + LIBSPDM_TPM_QUOTE_OPAQUE_QUOTE_OFFSET) {
        /* A Quote elsewhere inside opaque_data would be overwritten while it is copied.
         * Compare addresses as integers: the buffers may be unrelated objects. Unsigned
         * subtraction tests a < b + n as a - b < n without overflow. */
        if (((uintptr_t)quote - (uintptr_t)ptr < total_size) ||
            ((uintptr_t)ptr - (uintptr_t)quote < quote_size)) {
            return false;
        }
        libspdm_copy_mem(ptr + LIBSPDM_TPM_QUOTE_OPAQUE_QUOTE_OFFSET,
                         *opaque_size - LIBSPDM_TPM_QUOTE_OPAQUE_QUOTE_OFFSET,
                         quote, quote_size);
    }
    libspdm_zero_mem(ptr, LIBSPDM_TPM_QUOTE_OPAQUE_QUOTE_OFFSET);
    libspdm_zero_mem(ptr + LIBSPDM_TPM_QUOTE_OPAQUE_QUOTE_OFFSET + quote_size,
                     total_size - LIBSPDM_TPM_QUOTE_OPAQUE_QUOTE_OFFSET - quote_size);
    table = opaque_data;
    table->total_elements = 1;
    element = (opaque_element_table_header_t *)(table + 1);
    element->id = SPDM_REGISTRY_ID_TCG;
    element->vendor_len = LIBSPDM_TPM_QUOTE_VENDOR_ID_LEN;
    ptr = (uint8_t *)(element + 1);
    tpm_write_le16(ptr, LIBSPDM_TPM_QUOTE_TCG_VENDOR_ID);
    ptr += LIBSPDM_TPM_QUOTE_VENDOR_ID_LEN;
    tpm_write_le16(ptr, (uint16_t)element_data_size);
    ptr += sizeof(uint16_t);
    ptr[0] = LIBSPDM_TPM_QUOTE_ELEMENT_VERSION;
    ptr[1] = iak_slot_id;
    tpm_write_le16(ptr + 2, (uint16_t)attest_size);
    tpm_write_le16(ptr + 4, (uint16_t)(quote_size - attest_size));
    *opaque_size = total_size;
    return true;
}

/* Body of a version-1 Quote element: version, iak_slot_id, attest_size, signature_size, then
 * MU(TPM2B_ATTEST) whose size field matches attest_size, then MU(TPMT_SIGNATURE). */
static bool tpm_quote_element_body_parse(const uint8_t *body, size_t body_size,
                                         uint8_t *iak_slot_id, size_t *quote_size)
{
    size_t attest_size;
    size_t signature_size;

    if ((body_size < LIBSPDM_TPM_QUOTE_ELEMENT_HEADER_SIZE) ||
        (body[0] != LIBSPDM_TPM_QUOTE_ELEMENT_VERSION) || (body[1] >= SPDM_MAX_SLOT_COUNT)) {
        return false;
    }
    attest_size = tpm_read_le16(body + 2);
    signature_size = tpm_read_le16(body + 4);
    if ((attest_size < sizeof(uint16_t)) || (signature_size == 0) ||
        (LIBSPDM_TPM_QUOTE_ELEMENT_HEADER_SIZE + attest_size + signature_size != body_size)) {
        return false;
    }
    if (sizeof(uint16_t) + (((size_t)body[LIBSPDM_TPM_QUOTE_ELEMENT_HEADER_SIZE] << 8) |
                            body[LIBSPDM_TPM_QUOTE_ELEMENT_HEADER_SIZE + 1]) != attest_size) {
        return false;
    }
    *iak_slot_id = body[1];
    *quote_size = attest_size + signature_size;
    return true;
}

libspdm_tpm_quote_opaque_result_t libspdm_tpm_quote_opaque_parse(
    const void *opaque_data, size_t opaque_size,
    uint8_t *iak_slot_id, const void **quote, size_t *quote_size)
{
    const spdm_general_opaque_data_table_header_t *table;
    const opaque_element_table_header_t *element;
    const uint8_t *data;
    const uint8_t *body;
    size_t body_size;
    size_t element_size;
    size_t padded_size;
    size_t offset;
    size_t i;
    size_t found_quote_size;
    uint8_t found_slot_id;
    const uint8_t *found_quote;
    uint8_t index;

    if (iak_slot_id != NULL) {
        *iak_slot_id = 0;
    }
    if (quote != NULL) {
        *quote = NULL;
    }
    if (quote_size != NULL) {
        *quote_size = 0;
    }
    if (opaque_size == 0) {
        return LIBSPDM_TPM_QUOTE_OPAQUE_ABSENT;
    }
    /* Non-empty size with a NULL pointer is a caller error, not an absent Quote. */
    if (opaque_data == NULL) {
        return LIBSPDM_TPM_QUOTE_OPAQUE_MALFORMED;
    }
    /* A non-empty buffer that is too short for a Fmt1 table is garbled, not absent. */
    if (opaque_size < sizeof(*table)) {
        return LIBSPDM_TPM_QUOTE_OPAQUE_MALFORMED;
    }
    table = opaque_data;
    if ((table->total_elements == 0) || (table->reserved[0] != 0) ||
        (table->reserved[1] != 0) || (table->reserved[2] != 0)) {
        return LIBSPDM_TPM_QUOTE_OPAQUE_MALFORMED;
    }

    /* Walk every element once. The table must be well formed. A TCG element with the configured
     * vendor ID is the Quote only when its body is a well-formed version-1 Quote; any other
     * element, including another TCG element that shares the vendor ID or a later element
     * version, is skipped. At most one Quote element is allowed. */
    data = opaque_data;
    found_quote = NULL;
    found_quote_size = 0;
    found_slot_id = 0;
    offset = sizeof(*table);
    for (index = 0; index < table->total_elements; index++) {
        if (opaque_size - offset < sizeof(*element)) {
            return LIBSPDM_TPM_QUOTE_OPAQUE_MALFORMED;
        }
        element = (const opaque_element_table_header_t *)(data + offset);
        if (element->id > SPDM_REGISTRY_ID_MAX) {
            return LIBSPDM_TPM_QUOTE_OPAQUE_MALFORMED;
        }
        element_size = sizeof(*element) + element->vendor_len;
        if (opaque_size - offset < element_size + sizeof(uint16_t)) {
            return LIBSPDM_TPM_QUOTE_OPAQUE_MALFORMED;
        }
        body = data + offset + element_size + sizeof(uint16_t);
        body_size = tpm_read_le16(data + offset + element_size);
        element_size += sizeof(uint16_t) + body_size;
        padded_size = (element_size + 3) & ~(size_t)3;
        if (opaque_size - offset < padded_size) {
            return LIBSPDM_TPM_QUOTE_OPAQUE_MALFORMED;
        }
        for (i = offset + element_size; i < offset + padded_size; i++) {
            if (data[i] != 0) {
                return LIBSPDM_TPM_QUOTE_OPAQUE_MALFORMED;
            }
        }
        if ((element->id == SPDM_REGISTRY_ID_TCG) &&
            (element->vendor_len == LIBSPDM_TPM_QUOTE_VENDOR_ID_LEN) &&
            (tpm_read_le16((const uint8_t *)(element + 1)) == LIBSPDM_TPM_QUOTE_TCG_VENDOR_ID)) {
            uint8_t slot_id;
            size_t size;

            if (tpm_quote_element_body_parse(body, body_size, &slot_id, &size)) {
                if (found_quote != NULL) {
                    return LIBSPDM_TPM_QUOTE_OPAQUE_MALFORMED;
                }
                found_quote = body + LIBSPDM_TPM_QUOTE_ELEMENT_HEADER_SIZE;
                found_quote_size = size;
                found_slot_id = slot_id;
            }
        }
        offset += padded_size;
    }
    if (offset != opaque_size) {
        return LIBSPDM_TPM_QUOTE_OPAQUE_MALFORMED;
    }
    if (found_quote == NULL) {
        return LIBSPDM_TPM_QUOTE_OPAQUE_ABSENT;
    }
    if (iak_slot_id != NULL) {
        *iak_slot_id = found_slot_id;
    }
    if (quote != NULL) {
        *quote = found_quote;
    }
    if (quote_size != NULL) {
        *quote_size = found_quote_size;
    }
    return LIBSPDM_TPM_QUOTE_OPAQUE_VALID;
}

#define LIBSPDM_TPM_QUOTE_PCR_MAX 24

static size_t libspdm_tpm_pcr_digest_size(uint32_t measurement_hash_algo)
{
    switch (measurement_hash_algo) {
    case SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_256:
    case SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA3_256:
    case SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SM3_256:
        return 32;
    case SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_384:
    case SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA3_384:
        return 48;
    case SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_512:
    case SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA3_512:
        return 64;
    default:
        return 0;
    }
}

bool libspdm_tpm_verify_quote_measurement_record(
    const void *pub_key_context,
    const void *quote_buffer,
    size_t quote_buffer_size,
    const uint8_t *expected_nonce,
    size_t expected_nonce_size,
    uint32_t measurement_hash_algo,
    const uint8_t *pcr_measurement_indices,
    size_t pcr_count,
    const void *measurement_record,
    size_t measurement_record_length)
{
    const uint8_t *pcr_digest[LIBSPDM_TPM_QUOTE_PCR_MAX];
    uint8_t pcr_indices[LIBSPDM_TPM_QUOTE_PCR_MAX];
    uint8_t pcr_values[LIBSPDM_TPM_QUOTE_PCR_MAX * LIBSPDM_SHA512_DIGEST_SIZE];
    const spdm_measurement_block_dmtf_t *block;
    const uint8_t *record;
    size_t digest_size;
    size_t offset;
    size_t block_size;
    size_t quoted_count;
    uint8_t pcr;
    uint8_t other;

    digest_size = libspdm_tpm_pcr_digest_size(measurement_hash_algo);
    if ((digest_size == 0) || (measurement_record == NULL) ||
        (pcr_measurement_indices == NULL) || (pcr_count == 0) ||
        (pcr_count > LIBSPDM_TPM_QUOTE_PCR_MAX)) {
        return false;
    }
    /* A measurement index may report at most one PCR. */
    for (pcr = 0; pcr < pcr_count; pcr++) {
        pcr_digest[pcr] = NULL;
        for (other = 0; other < pcr; other++) {
            if ((pcr_measurement_indices[pcr] != 0) &&
                (pcr_measurement_indices[pcr] == pcr_measurement_indices[other])) {
                return false;
            }
        }
    }

    /* Every block must be well formed; a PCR block (caller's index profile) must be a digest of
     * the PCR bank size and may appear only once. */
    record = measurement_record;
    offset = 0;
    while (offset < measurement_record_length) {
        if (measurement_record_length - offset < sizeof(*block)) {
            return false;
        }
        block = (const void *)(record + offset);
        block_size = sizeof(spdm_measurement_block_common_header_t) +
                     block->measurement_block_common_header.measurement_size;
        if ((block_size < sizeof(*block)) || (block_size > measurement_record_length - offset)) {
            return false;
        }
        /* Indices 0 and 0xFF are reserved for measurement operations, as the Requester checks. */
        if ((block->measurement_block_common_header.index ==
             SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_TOTAL_NUMBER_OF_MEASUREMENTS) ||
            (block->measurement_block_common_header.index ==
             SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_ALL_MEASUREMENTS)) {
            return false;
        }
        /* The value of a DMTF block must fill it, whether or not the block reports a PCR. */
        if ((block->measurement_block_common_header.measurement_specification ==
             SPDM_MEASUREMENT_SPECIFICATION_DMTF) &&
            (block_size !=
             sizeof(*block) + block->measurement_block_dmtf_header.dmtf_spec_measurement_value_size)) {
            return false;
        }
        for (pcr = 0; pcr < pcr_count; pcr++) {
            if ((pcr_measurement_indices[pcr] != 0) &&
                (pcr_measurement_indices[pcr] == block->measurement_block_common_header.index)) {
                break;
            }
        }
        if (pcr < pcr_count) {
            if ((pcr_digest[pcr] != NULL) ||
                (block->measurement_block_common_header.measurement_specification !=
                 SPDM_MEASUREMENT_SPECIFICATION_DMTF) ||
                (block->measurement_block_dmtf_header.dmtf_spec_measurement_value_size !=
                 digest_size) ||
                (block_size != sizeof(*block) + digest_size) ||
                ((block->measurement_block_dmtf_header.dmtf_spec_measurement_value_type &
                  SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_RAW_BIT_STREAM) != 0)) {
                return false;
            }
            pcr_digest[pcr] = (const uint8_t *)(block + 1);
        }
        offset += block_size;
    }

    /* The Quote must attest exactly the reported PCRs, in ascending PCR order. */
    quoted_count = 0;
    for (pcr = 0; pcr < pcr_count; pcr++) {
        if (pcr_digest[pcr] != NULL) {
            pcr_indices[quoted_count] = pcr;
            libspdm_copy_mem(pcr_values + quoted_count * digest_size,
                             sizeof(pcr_values) - quoted_count * digest_size,
                             pcr_digest[pcr], digest_size);
            quoted_count++;
        }
    }
    if (quoted_count == 0) {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR, "no PCR measurement block for the TPM Quote\n"));
        return false;
    }
    return libspdm_tpm_verify_quote_pcrs(pub_key_context, quote_buffer, quote_buffer_size,
                                         expected_nonce, expected_nonce_size,
                                         measurement_hash_algo, pcr_indices, quoted_count,
                                         pcr_values, quoted_count * digest_size);
}

/* TCG "TPM 2.0 Keys for Device Identity and Attestation" v1.10 sec. 8: DevID / IAK
 * certificate fields that identify the TPM. */
#define LIBSPDM_TPM_CERT_EXTENSION_MAX_SIZE 1024
/* id-on-hardwareModuleName 1.3.6.1.5.5.7.8.4 (RFC 4108) */
static const uint8_t m_oid_hw_module_name[] = {0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x08, 0x04};
/* hwType TPM 2.0: 2.23.133.1.2 */
static const uint8_t m_oid_tcg_tpm20[] = {0x67, 0x81, 0x05, 0x01, 0x02};
/* tcg-cap-verifiedTPMRestricted 2.23.133.11.1.3 */
static const uint8_t m_oid_tcg_verified_tpm_restricted[] = {0x67, 0x81, 0x05, 0x0B, 0x01, 0x03};
static const uint8_t m_oid_tcg_verified_tpm_residency[] = {0x67, 0x81, 0x05, 0x0B, 0x01, 0x01};
static const uint8_t m_oid_tcg_verified_tpm_fixed[] = {0x67, 0x81, 0x05, 0x0B, 0x01, 0x02};
static const uint8_t m_oid_tcg_intended_use_devid[] = {0x67, 0x81, 0x05, 0x0B, 0x01, 0x04};
/* id-ce-subjectAltName 2.5.29.17, id-ce-certificatePolicies 2.5.29.32 */
static const uint8_t m_oid_subject_alt_name[] = {0x55, 0x1D, 0x11};
static const uint8_t m_oid_certificate_policies[] = {0x55, 0x1D, 0x20};

/* One ASN.1 element via libspdm_asn1_get_tag. High-tag-number form is rejected. */
static bool libspdm_tpm_asn1_get(uint8_t **ptr, const uint8_t *end, uint32_t *tag,
                                 uint8_t **value, size_t *value_size)
{
    uint8_t *saved;
    uint32_t expect;

    if ((ptr == NULL) || (*ptr == NULL) || (*ptr >= end) || (tag == NULL) ||
        (value == NULL) || (value_size == NULL)) {
        return false;
    }
    if ((**ptr & LIBSPDM_CRYPTO_ASN1_TAG_VALUE_MASK) == LIBSPDM_CRYPTO_ASN1_TAG_VALUE_MASK) {
        return false;
    }
    saved = *ptr;
    expect = **ptr;
    if (!libspdm_asn1_get_tag(ptr, end, value_size, expect)) {
        *ptr = saved;
        return false;
    }
    *tag = expect;
    *value = *ptr;
    *ptr += *value_size;
    return true;
}

static bool libspdm_tpm_der_is_oid(uint32_t tag, const uint8_t *value, size_t value_size,
                                   const uint8_t *oid, size_t oid_size)
{
    return (tag == LIBSPDM_CRYPTO_ASN1_OID) && (value_size == oid_size) &&
           libspdm_consttime_is_mem_equal(value, oid, oid_size);
}

/* SubjectAltName GeneralNames: find otherName {id-on-hardwareModuleName, [0] HardwareModuleName}
 * with hwType TPM 2.0 and return the HardwareModuleName DER. */
static bool libspdm_tpm_hw_module_name_from_san(const uint8_t *san, size_t san_size,
                                                uint8_t *hw_module_name, size_t *hw_module_name_size)
{
    uint8_t *ptr;
    const uint8_t *end;
    uint8_t *names;
    size_t names_size;
    uint8_t *name;
    uint8_t *name_end;
    uint8_t *value;
    size_t value_size;
    uint8_t *explicit_value;
    size_t explicit_size;
    uint8_t *hw_start;
    uint8_t *hw_end;
    uint8_t *field;
    size_t field_size;
    uint8_t *item;
    size_t item_size;
    uint32_t tag;
    bool found;

    found = false;
    ptr = (uint8_t *)(size_t)san;
    end = san + san_size;
    if (!libspdm_tpm_asn1_get(&ptr, end, &tag, &names, &names_size) ||
        (tag != (LIBSPDM_CRYPTO_ASN1_SEQUENCE | LIBSPDM_CRYPTO_ASN1_CONSTRUCTED)) ||
        (ptr != end)) {
        return false;
    }
    ptr = names;
    end = names + names_size;
    while (ptr < end) {
        if (!libspdm_tpm_asn1_get(&ptr, end, &tag, &name, &value_size)) {
            return false;
        }
        if (tag != (LIBSPDM_CRYPTO_ASN1_CONTEXT_SPECIFIC | LIBSPDM_CRYPTO_ASN1_CONSTRUCTED | 0)) {
            continue;
        }
        /* OtherName ::= SEQUENCE { type-id OID, value [0] EXPLICIT ANY } (implicit [0] tag) */
        name_end = name + value_size;
        if (!libspdm_tpm_asn1_get(&name, name_end, &tag, &value, &value_size) ||
            !libspdm_tpm_der_is_oid(tag, value, value_size, m_oid_hw_module_name,
                                    sizeof(m_oid_hw_module_name))) {
            continue;
        }
        if (!libspdm_tpm_asn1_get(&name, name_end, &tag, &explicit_value, &explicit_size) ||
            (tag != (LIBSPDM_CRYPTO_ASN1_CONTEXT_SPECIFIC | LIBSPDM_CRYPTO_ASN1_CONSTRUCTED | 0)) ||
            (name != name_end) || found) {
            return false;
        }
        /* HardwareModuleName ::= SEQUENCE { hwType OID, hwSerialNum OCTET STRING } */
        hw_start = explicit_value;
        hw_end = explicit_value;
        if (!libspdm_tpm_asn1_get(&hw_end, explicit_value + explicit_size, &tag, &field,
                                  &field_size) ||
            (tag != (LIBSPDM_CRYPTO_ASN1_SEQUENCE | LIBSPDM_CRYPTO_ASN1_CONSTRUCTED)) ||
            (hw_end != explicit_value + explicit_size)) {
            return false;
        }
        item = field;
        if (!libspdm_tpm_asn1_get(&item, field + field_size, &tag, &value, &item_size) ||
            !libspdm_tpm_der_is_oid(tag, value, item_size, m_oid_tcg_tpm20,
                                    sizeof(m_oid_tcg_tpm20))) {
            return false;
        }
        if (!libspdm_tpm_asn1_get(&item, field + field_size, &tag, &value, &item_size) ||
            (tag != LIBSPDM_CRYPTO_ASN1_OCTET_STRING) || (item_size == 0) ||
            (item != field + field_size)) {
            return false;
        }
        if ((size_t)(hw_end - hw_start) > *hw_module_name_size) {
            return false;
        }
        *hw_module_name_size = (size_t)(hw_end - hw_start);
        libspdm_copy_mem(hw_module_name, *hw_module_name_size, hw_start, *hw_module_name_size);
        found = true;
    }
    if (!found) {
        *hw_module_name_size = 0;
    }
    return true;
}

/* certificatePolicies: SEQUENCE OF PolicyInformation { policyIdentifier, ... } */
static bool libspdm_tpm_get_cert_policies(const uint8_t *policies, size_t policies_size,
                                          uint32_t *policy_flags)
{
    uint8_t *ptr;
    const uint8_t *end;
    uint8_t *list;
    size_t list_size;
    uint8_t *info;
    size_t info_size;
    uint8_t *value;
    size_t value_size;
    uint8_t *info_end;
    uint32_t tag;
    uint32_t flags;
    uint32_t bit;
    bool *seen;
    bool residency;
    bool fixed;
    bool restricted;
    bool intended_use_devid;

    residency = false;
    fixed = false;
    restricted = false;
    intended_use_devid = false;
    flags = 0;
    ptr = (uint8_t *)(size_t)policies;
    end = policies + policies_size;
    if (!libspdm_tpm_asn1_get(&ptr, end, &tag, &list, &list_size) ||
        (tag != (LIBSPDM_CRYPTO_ASN1_SEQUENCE | LIBSPDM_CRYPTO_ASN1_CONSTRUCTED)) ||
        (ptr != end) || (list_size == 0)) {
        return false;
    }
    ptr = list;
    end = list + list_size;
    while (ptr < end) {
        if (!libspdm_tpm_asn1_get(&ptr, end, &tag, &info, &info_size) ||
            (tag != (LIBSPDM_CRYPTO_ASN1_SEQUENCE | LIBSPDM_CRYPTO_ASN1_CONSTRUCTED))) {
            return false;
        }
        info_end = info + info_size;
        if (!libspdm_tpm_asn1_get(&info, info_end, &tag, &value, &value_size) ||
            (tag != LIBSPDM_CRYPTO_ASN1_OID) || (value_size == 0)) {
            return false;
        }
        seen = NULL;
        bit = 0;
        if (libspdm_tpm_der_is_oid(tag, value, value_size, m_oid_tcg_verified_tpm_residency,
                                   sizeof(m_oid_tcg_verified_tpm_residency))) {
            seen = &residency;
            bit = LIBSPDM_TPM_CERT_POLICY_RESIDENCY;
        } else if (libspdm_tpm_der_is_oid(tag, value, value_size, m_oid_tcg_verified_tpm_fixed,
                                          sizeof(m_oid_tcg_verified_tpm_fixed))) {
            seen = &fixed;
            bit = LIBSPDM_TPM_CERT_POLICY_FIXED;
        } else if (libspdm_tpm_der_is_oid(tag, value, value_size,
                                          m_oid_tcg_verified_tpm_restricted,
                                          sizeof(m_oid_tcg_verified_tpm_restricted))) {
            seen = &restricted;
            bit = LIBSPDM_TPM_CERT_POLICY_RESTRICTED;
        } else if (libspdm_tpm_der_is_oid(tag, value, value_size, m_oid_tcg_intended_use_devid,
                                          sizeof(m_oid_tcg_intended_use_devid))) {
            seen = &intended_use_devid;
            bit = LIBSPDM_TPM_CERT_POLICY_INTENDED_USE_DEVID;
        }
        if (seen != NULL) {
            /* TCG policies have no qualifiers and must not be repeated. */
            if (*seen || (info != info_end)) {
                return false;
            }
            *seen = true;
            flags |= bit;
        } else if (info != info_end) {
            if (!libspdm_tpm_asn1_get(&info, info_end, &tag, &value, &value_size) ||
                (tag != (LIBSPDM_CRYPTO_ASN1_SEQUENCE | LIBSPDM_CRYPTO_ASN1_CONSTRUCTED)) ||
                (value_size == 0) || (info != info_end)) {
                return false;
            }
        }
    }
    /* An IAK is a restricted, fixedTPM key, so a CA may assert verifiedTPMRestricted together
     * with verifiedTPMFixed. A restricted key is never a DevID, so Restricted excludes
     * intendedUseDevID. At least one of residency, fixedTPM, or restricted must be asserted. */
    if ((restricted && intended_use_devid) ||
        !(residency || fixed || restricted)) {
        return false;
    }
    *policy_flags = flags;
    return true;
}

bool libspdm_tpm_get_cert_device_identity(const uint8_t *cert, size_t cert_size,
                                          uint8_t *hw_module_name, size_t *hw_module_name_size,
                                          uint32_t *policy_flags)
{
    uint8_t extension[LIBSPDM_TPM_CERT_EXTENSION_MAX_SIZE];
    uint8_t *large_extension; /* extension larger than extension[] */
    size_t extension_size;
    bool result;

    if ((cert == NULL) || (hw_module_name == NULL) || (hw_module_name_size == NULL) ||
        (policy_flags == NULL)) {
        return false;
    }
    *policy_flags = 0;

    /* SubjectAltName may carry many names: retry with its actual size when it is larger. */
    large_extension = NULL;
    extension_size = sizeof(extension);
    result = libspdm_x509_get_extension_data(cert, cert_size, m_oid_subject_alt_name,
                                             sizeof(m_oid_subject_alt_name), extension,
                                             &extension_size);
    if (!result && (extension_size > sizeof(extension))) {
        large_extension = allocate_pool(extension_size);
        if (large_extension == NULL) {
            return false;
        }
        result = libspdm_x509_get_extension_data(cert, cert_size, m_oid_subject_alt_name,
                                                 sizeof(m_oid_subject_alt_name), large_extension,
                                                 &extension_size);
    }
    if (result && (extension_size == 0)) {
        *hw_module_name_size = 0;
    } else if (result) {
        /* Malformed hardwareModuleName otherName is rejected; absence is size 0. */
        result = libspdm_tpm_hw_module_name_from_san(large_extension != NULL ? large_extension : extension,
                                                     extension_size, hw_module_name,
                                                     hw_module_name_size);
    }
    if (large_extension != NULL) {
        free_pool(large_extension);
    }
    if (!result) {
        return false;
    }

    /* certificatePolicies is required; like SubjectAltName, retry with its actual size. */
    large_extension = NULL;
    extension_size = sizeof(extension);
    result = libspdm_x509_get_extension_data(cert, cert_size, m_oid_certificate_policies,
                                             sizeof(m_oid_certificate_policies), extension,
                                             &extension_size);
    if (!result && (extension_size > sizeof(extension))) {
        large_extension = allocate_pool(extension_size);
        if (large_extension == NULL) {
            return false;
        }
        result = libspdm_x509_get_extension_data(cert, cert_size, m_oid_certificate_policies,
                                                 sizeof(m_oid_certificate_policies), large_extension,
                                                 &extension_size);
    }
    result = result && (extension_size != 0) &&
             libspdm_tpm_get_cert_policies(large_extension != NULL ? large_extension : extension, extension_size,
                                           policy_flags);
    if (large_extension != NULL) {
        free_pool(large_extension);
    }
    return result;
}
#endif /* LIBSPDM_TPM_SUPPORT */

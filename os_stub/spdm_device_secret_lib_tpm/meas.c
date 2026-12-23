/**
 *  Copyright Notice:
 *  Copyright 2025-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <assert.h>
#include <string.h>
#include <errno.h>

#include <base.h>
#include "library/memlib.h"
#include "internal/libspdm_device_secret_lib.h"
#include "library/spdm_crypt_ext_lib.h"
#include "internal/libspdm_common_lib.h"
#include "keys.h"
#include "library/spdm_tpm_pcr.h"
#if LIBSPDM_MEAS_COLLECTION_OPAQUE_SUPPORT
#include "library/spdm_tpm_quote_opaque.h"
#endif

/* Quote evidence needs a published IAK slot and MEASUREMENTS OpaqueData. */
#if (LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP) && (LIBSPDM_MEAS_COLLECTION_OPAQUE_SUPPORT) && \
    (LIBSPDM_TPM_IAK_SLOT_ID < SPDM_MAX_SLOT_COUNT)
#define LIBSPDM_TPM_QUOTE_COLLECTION_SUPPORT 1
#else
#define LIBSPDM_TPM_QUOTE_COLLECTION_SUPPORT 0
#endif

#if (LIBSPDM_ENABLE_CAPABILITY_MEL_CAP) || (LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP)

#define LIBSPDM_MAX_MEASUREMENT_EXTENSION_LOG_SIZE 0x1000
uint8_t m_libspdm_mel[LIBSPDM_MAX_MEASUREMENT_EXTENSION_LOG_SIZE];

#endif /* (LIBSPDM_ENABLE_CAPABILITY_MEL_CAP) || (LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP) */

#if (LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP) || (LIBSPDM_ENABLE_CAPABILITY_MEL_CAP)
void libspdm_generate_mel(uint32_t measurement_hash_algo)
{
    spdm_measurement_extension_log_dmtf_t *measurement_extension_log;
    spdm_mel_entry_dmtf_t *mel_entry1;
    spdm_mel_entry_dmtf_t *mel_entry2;
    spdm_mel_entry_dmtf_t *mel_entry3;

    uint8_t rom_informational[] = "ROM";
    uint8_t bootfv_informational[] = "Boot FW";
    uint32_t version = 0x0100030A;

    /*generate MEL*/
    measurement_extension_log = (spdm_measurement_extension_log_dmtf_t *)m_libspdm_mel;

    measurement_extension_log->number_of_entries = 3;
    measurement_extension_log->mel_entries_len =
        measurement_extension_log->number_of_entries * sizeof(spdm_mel_entry_dmtf_t) +
        sizeof(rom_informational) - 1 + sizeof(bootfv_informational) - 1 + sizeof(version);
    measurement_extension_log->reserved = 0;

    /*MEL Entry 1: informational ROM */
    mel_entry1 = (spdm_mel_entry_dmtf_t *)((uint8_t *)measurement_extension_log +
                                           sizeof(spdm_measurement_extension_log_dmtf_t));
    mel_entry1->mel_index = 1;
    mel_entry1->meas_index = LIBSPDM_MEASUREMENT_INDEX_HEM;
    libspdm_write_uint24(mel_entry1->reserved, 0);
    mel_entry1->measurement_block_dmtf_header.dmtf_spec_measurement_value_type =
        SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_INFORMATIONAL |
        SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_RAW_BIT_STREAM;
    mel_entry1->measurement_block_dmtf_header.dmtf_spec_measurement_value_size =
        sizeof(rom_informational) - 1;
    libspdm_copy_mem((void *)(mel_entry1 + 1), sizeof(rom_informational) - 1,
                     rom_informational, sizeof(rom_informational) - 1);

    /*MEL Entry 2: informational Boot FW */
    mel_entry2 = (spdm_mel_entry_dmtf_t *)((uint8_t *)(mel_entry1 + 1) +
                                           sizeof(rom_informational) - 1);
    mel_entry2->mel_index = 2;
    mel_entry2->meas_index = LIBSPDM_MEASUREMENT_INDEX_HEM;
    libspdm_write_uint24(mel_entry2->reserved, 0);
    mel_entry2->measurement_block_dmtf_header.dmtf_spec_measurement_value_type =
        SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_INFORMATIONAL |
        SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_RAW_BIT_STREAM;
    mel_entry2->measurement_block_dmtf_header.dmtf_spec_measurement_value_size =
        sizeof(bootfv_informational) - 1;
    libspdm_copy_mem((void *)(mel_entry2 + 1), sizeof(bootfv_informational) - 1,
                     bootfv_informational, sizeof(bootfv_informational) - 1);

    /*MEL Entry 3: version 0x0100030A */
    mel_entry3 = (spdm_mel_entry_dmtf_t *)((uint8_t *)(mel_entry2 + 1) +
                                           sizeof(bootfv_informational) - 1);
    mel_entry3->mel_index = 3;
    mel_entry3->meas_index = LIBSPDM_MEASUREMENT_INDEX_HEM;
    libspdm_write_uint24(mel_entry3->reserved, 0);
    mel_entry3->measurement_block_dmtf_header.dmtf_spec_measurement_value_type =
        SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_VERSION |
        SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_RAW_BIT_STREAM;
    mel_entry3->measurement_block_dmtf_header.dmtf_spec_measurement_value_size = sizeof(version);
    libspdm_copy_mem((void *)(mel_entry3 + 1), sizeof(version), &version, sizeof(version));
}
#endif /*(LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP) || (LIBSPDM_ENABLE_CAPABILITY_MEL_CAP)*/

/* The TPM profile extends the generic four-block sample to the reported PCRs. */
#define LIBSPDM_TPM_MEASUREMENT_HASH_BLOCK_COUNT LIBSPDM_TPM_REPORTED_PCR_COUNT
#define LIBSPDM_TPM_MEASUREMENT_BLOCK_COUNT \
    (LIBSPDM_TPM_MEASUREMENT_HASH_BLOCK_COUNT + 4)

void libspdm_tpm_set_quote_support(void *spdm_context, bool enable)
{
#if LIBSPDM_TPM_QUOTE_COLLECTION_SUPPORT
    libspdm_context_t *context;

    context = spdm_context;
    if (context != NULL) {
        context->local_context.local_tpm_quote_support = enable;
    }
#else
    (void)spdm_context;
    (void)enable;
#endif
}

#if LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP

/* HEM uses HASH_EXTEND_MEASUREMENT (0x08), defined from SPDM 1.3. */
static bool libspdm_tpm_hem_supported(spdm_version_number_t spdm_version)
{
    return (spdm_version >> SPDM_VERSION_NUMBER_SHIFT_BIT) >= SPDM_MESSAGE_VERSION_13;
}

static uint8_t libspdm_tpm_measurement_block_count(spdm_version_number_t spdm_version)
{
    if (libspdm_tpm_hem_supported(spdm_version)) {
        return LIBSPDM_TPM_MEASUREMENT_BLOCK_COUNT;
    }
    /* Drop the HEM block before SPDM 1.3 (reserved type 0x08). */
    return (uint8_t)(LIBSPDM_TPM_MEASUREMENT_BLOCK_COUNT - 1);
}

static uint8_t libspdm_pcr_measurement_value_type(spdm_version_number_t spdm_version,
                                                  uint8_t measurements_index)
{
    /* PFP defines PCR roles; these DMTF categories are this project's profile.
     * Digest PCR values must use a DMTF type that allows bit 7 clear. Informational
     * requires RAW_BIT_STREAM, which the Quote verifier rejects for PCR blocks.
     * HASH_EXTEND_MEASUREMENT (0x08) is reserved before SPDM 1.3 (DSP0274 1.2.4 Table 45),
     * so those PCRs use MUTABLE_FIRMWARE there. */
    static const uint8_t types[LIBSPDM_TPM_PCR_COUNT] = {
        SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_IMMUTABLE_ROM, /* PCR 0 */
        SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_HARDWARE_CONFIGURATION, /* PCR 1 */
        SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_MUTABLE_FIRMWARE, /* PCR 2 */
        SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_FIRMWARE_CONFIGURATION, /* PCR 3 */
        SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_MUTABLE_FIRMWARE, /* PCR 4 */
        SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_FIRMWARE_CONFIGURATION, /* PCR 5 */
        SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_HASH_EXTEND_MEASUREMENT, /* PCR 6: vendor */
        SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_FIRMWARE_CONFIGURATION, /* PCR 7 */
        SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_HASH_EXTEND_MEASUREMENT, /* PCR 8..14: OS */
        SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_HASH_EXTEND_MEASUREMENT,
        SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_HASH_EXTEND_MEASUREMENT,
        SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_HASH_EXTEND_MEASUREMENT,
        SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_HASH_EXTEND_MEASUREMENT,
        SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_HASH_EXTEND_MEASUREMENT,
        SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_HASH_EXTEND_MEASUREMENT
    };
    uint8_t type;

    type = types[libspdm_tpm_measurement_pcr_index(measurements_index)];
    if ((type == SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_HASH_EXTEND_MEASUREMENT) &&
        !libspdm_tpm_hem_supported(spdm_version)) {
        type = SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_MUTABLE_FIRMWARE;
    }
    return type;
}

#define LIBSPDM_TPM_COLLECT_RETRIES 3
/* PCRs reported by a GET_MEASUREMENTS: all reported PCRs for 0xFF, one for the index of a
 * reported PCR, none otherwise. */
static size_t libspdm_tpm_get_requested_pcrs(uint8_t measurement_index, uint8_t *pcr_indices)
{
    uint8_t index;
    size_t count;

    if (measurement_index ==
        SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_ALL_MEASUREMENTS) {
        count = 0;
        for (index = 0; index < LIBSPDM_TPM_PCR_COUNT; index++) {
            if (libspdm_tpm_is_pcr_reported(index)) {
                pcr_indices[count++] = index;
            }
        }
        return count;
    }
    if (libspdm_tpm_measurement_pcr_index(measurement_index) < LIBSPDM_TPM_PCR_COUNT) {
        pcr_indices[0] = libspdm_tpm_measurement_pcr_index(measurement_index);
        return 1;
    }
    return 0;
}

#if LIBSPDM_TPM_QUOTE_COLLECTION_SUPPORT
/* Leaf public key of the IAK certificate published in this context, once the TPM IAK is
 * confirmed to be a restricted signing key. Quotes are verified with this key, so a rebound TPM
 * IAK handle cannot be returned under the published slot. Nothing is kept between requests, so
 * contexts never share it; the caller frees it with libspdm_asym_free(*asym_algo, key). */
static bool libspdm_tpm_get_iak_quote_key(const void *spdm_context,
                                          uint32_t *asym_algo, void **iak_public_key)
{
    const libspdm_context_t *context;
    const uint8_t slot_id = LIBSPDM_TPM_IAK_SLOT_ID;
    const uint8_t *chain;
    size_t chain_size;
    size_t header_size;
    const uint8_t *leaf;
    size_t leaf_size;

    context = spdm_context;
    *iak_public_key = NULL;
    /* Unreachable with LIBSPDM_TPM_IAK_SLOT_NONE; keeps the constant index in bounds. */
    if (slot_id >= SPDM_MAX_SLOT_COUNT) {
        return false;
    }
    chain = context->local_context.local_cert_chain_provision[slot_id];
    chain_size = context->local_context.local_cert_chain_provision_size[slot_id];
    header_size = sizeof(spdm_cert_chain_t) +
                  libspdm_get_hash_size(context->connection_info.algorithm.base_hash_algo);
    if (chain_size <= header_size) {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR,
                       "IAK slot %d has no provisioned certificate public key\n", slot_id));
        return false;
    }
    if (!libspdm_tpm_is_restricted_signing_key(LIBSPDM_TPM_HANDLE_IAK)) {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR,
                       "IAK %s is not a restricted fixedTPM signing key\n",
                       LIBSPDM_TPM_HANDLE_IAK));
        return false;
    }
    if (!libspdm_x509_get_cert_from_cert_chain(chain + header_size, chain_size - header_size,
                                               -1, &leaf, &leaf_size) ||
        !libspdm_tpm_get_public_key_from_cert(leaf, leaf_size, asym_algo, iak_public_key)) {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR,
                       "IAK slot %d has no provisioned certificate public key\n", slot_id));
        return false;
    }
    return true;
}
#endif /* LIBSPDM_TPM_QUOTE_COLLECTION_SUPPORT */

/* Read the reported PCRs in one snapshot. Given a nonce (signed request on an OpaqueDataFmt1
 * connection), also TPM2_Quote them with the
 * restricted IAK (qualifyingData = requester nonce) and check, with the provisioned IAK
 * certificate public key, that the Quote attests exactly the values that go into the measurement
 * record. If a PCR is extended between the read and the Quote, the check fails and the collection
 * is repeated, so the record and the Quote always describe the same PCR state. */
static bool libspdm_tpm_collect_pcrs(void *spdm_context, uint32_t measurement_hash_algo,
                                     const uint8_t *pcr_indices, size_t pcr_count,
                                     const uint8_t *requester_nonce, uint8_t *pcr_values,
                                     size_t pcr_values_size, size_t measurement_record_size)
{
#if LIBSPDM_TPM_QUOTE_COLLECTION_SUPPORT
    uint8_t *opaque_buffer;
    size_t opaque_capacity;
    uint8_t *quote;
    size_t quote_size;
    size_t opaque_size;
    void *iak_public_key;
    uint32_t iak_asym_algo;
    size_t attempt;
#endif
    size_t values_size;
    bool result;

    if (!libspdm_tpm_device_init()) {
        return false;
    }
#if LIBSPDM_TPM_QUOTE_COLLECTION_SUPPORT
    /* The Quote is written straight into the response OpaqueData buffer and encoded in place. */
    opaque_buffer = NULL;
    opaque_capacity = 0;
    if (requester_nonce != NULL) {
        opaque_buffer = libspdm_get_measurement_collection_opaque_buffer(spdm_context,
                                                                         measurement_record_size,
                                                                         &opaque_capacity);
        opaque_capacity &= ~(size_t)3;
        if ((opaque_buffer == NULL) ||
            (opaque_capacity <= LIBSPDM_TPM_QUOTE_OPAQUE_QUOTE_OFFSET)) {
            return false;
        }
    }
    iak_public_key = NULL;
    iak_asym_algo = 0;
    if ((requester_nonce != NULL) &&
        !libspdm_tpm_get_iak_quote_key(spdm_context, &iak_asym_algo, &iak_public_key)) {
        return false;
    }
    result = false;
    for (attempt = 0; attempt < LIBSPDM_TPM_COLLECT_RETRIES; attempt++) {
        values_size = pcr_values_size;
        if (!libspdm_tpm_read_pcrs(measurement_hash_algo, pcr_indices, pcr_count,
                                   pcr_values, &values_size)) {
            LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR, "failed to read PCRs from TPM\n"));
            goto done;
        }
        if (requester_nonce == NULL) {
            result = true;
            goto done;
        }

        quote = opaque_buffer + LIBSPDM_TPM_QUOTE_OPAQUE_QUOTE_OFFSET;
        quote_size = opaque_capacity - LIBSPDM_TPM_QUOTE_OPAQUE_QUOTE_OFFSET;
        if (!libspdm_tpm_quote(LIBSPDM_TPM_HANDLE_IAK, measurement_hash_algo, pcr_indices,
                               pcr_count, requester_nonce, SPDM_NONCE_SIZE, quote, &quote_size)) {
            LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR, "TPM2_Quote with IAK %s failed\n",
                           LIBSPDM_TPM_HANDLE_IAK));
            goto done;
        }
        if (libspdm_tpm_verify_quote_pcrs(iak_public_key, quote, quote_size,
                                          requester_nonce, SPDM_NONCE_SIZE,
                                          measurement_hash_algo, pcr_indices, pcr_count,
                                          pcr_values, values_size)) {
            opaque_size = opaque_capacity;
            result = libspdm_tpm_quote_opaque_encode(LIBSPDM_TPM_IAK_SLOT_ID, quote, quote_size,
                                                     opaque_buffer, &opaque_size) &&
                     !LIBSPDM_STATUS_IS_ERROR(libspdm_set_measurement_collection_opaque_size(
                                                  spdm_context, opaque_size));
            goto done;
        }
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_INFO, "TPM2_Quote verification failed, collect again\n"));
    }
    LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR, "no verified PCR snapshot for TPM2_Quote\n"));
done:
    if (iak_public_key != NULL) {
        libspdm_asym_free(iak_asym_algo, iak_public_key);
    }
    return result;
#else
    (void)spdm_context;
    (void)requester_nonce;
    (void)measurement_record_size;
    values_size = pcr_values_size;
    result = libspdm_tpm_read_pcrs(measurement_hash_algo, pcr_indices, pcr_count,
                                   pcr_values, &values_size);
    if (!result) {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR, "failed to read PCRs from TPM\n"));
    }
    return result;
#endif
}

#if LIBSPDM_TPM_QUOTE_COLLECTION_SUPPORT
/* Quote support requires the local setting and the negotiated multi-key and OpaqueData formats. */
static bool libspdm_tpm_is_quote_enabled(const void *spdm_context,
                                         spdm_version_number_t spdm_version)
{
    const libspdm_context_t *context;

    context = spdm_context;
    return (context != NULL) &&
           context->local_context.local_tpm_quote_support &&
           libspdm_tpm_is_quote_profile_negotiated(
        context->connection_info.multi_key_conn_rsp, spdm_version,
        context->connection_info.algorithm.other_params_support);
}

/* IAK slot has the certificate and evidence-only metadata that DIGESTS will publish. */
static bool libspdm_tpm_iak_evidence_ready(const void *spdm_context)
{
    const libspdm_context_t *context;
    uint8_t slot_id;

    context = spdm_context;
    slot_id = LIBSPDM_TPM_IAK_SLOT_ID;
    if ((context == NULL) || (slot_id >= SPDM_MAX_SLOT_COUNT)) {
        return false;
    }
    return ((context->local_context.local_supported_slot_mask & (1u << slot_id)) != 0) &&
           (context->local_context.local_cert_chain_provision[slot_id] != NULL) &&
           (context->local_context.local_cert_chain_provision_size[slot_id] != 0) &&
           (context->local_context.local_key_pair_id[slot_id] != 0) &&
           ((context->local_context.local_cert_info[slot_id] & SPDM_CERTIFICATE_INFO_CERT_MODEL_MASK) ==
            SPDM_CERTIFICATE_INFO_CERT_MODEL_GENERIC_CERT) &&
           (context->local_context.local_key_usage_bit_mask[slot_id] ==
            SPDM_KEY_USAGE_BIT_MASK_STANDARDS_KEY_USE);
}
#endif /* LIBSPDM_TPM_QUOTE_COLLECTION_SUPPORT */

static size_t libspdm_fill_pcr_block(spdm_version_number_t spdm_version,
                                     uint8_t measurements_index, size_t hash_size,
                                     const uint8_t *pcr_value,
                                     spdm_measurement_block_dmtf_t *measurement_block)
{
    measurement_block->measurement_block_common_header.index = measurements_index;
    measurement_block->measurement_block_common_header.measurement_specification =
        SPDM_MEASUREMENT_SPECIFICATION_DMTF;
    measurement_block->measurement_block_dmtf_header.dmtf_spec_measurement_value_type =
        libspdm_pcr_measurement_value_type(spdm_version, measurements_index);
    measurement_block->measurement_block_dmtf_header.dmtf_spec_measurement_value_size =
        (uint16_t)hash_size;
    measurement_block->measurement_block_common_header.measurement_size =
        (uint16_t)(sizeof(spdm_measurement_block_dmtf_header_t) + hash_size);
    libspdm_copy_mem(measurement_block + 1, hash_size, pcr_value, hash_size);
    return sizeof(spdm_measurement_block_dmtf_t) + hash_size;
}

/**
 * Fill svn measurement block.
 *
 * @return measurement block size.
 **/
size_t libspdm_fill_measurement_svn_block (
    spdm_measurement_block_dmtf_t *measurement_block
    )
{
    spdm_measurements_secure_version_number_t svn;

    measurement_block->measurement_block_common_header
    .index = LIBSPDM_MEASUREMENT_INDEX_SVN;
    measurement_block->measurement_block_common_header
    .measurement_specification =
        SPDM_MEASUREMENT_SPECIFICATION_DMTF;

    svn = 0x7;

    measurement_block->measurement_block_dmtf_header
    .dmtf_spec_measurement_value_type =
        SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_SECURE_VERSION_NUMBER |
        SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_RAW_BIT_STREAM;
    measurement_block->measurement_block_dmtf_header
    .dmtf_spec_measurement_value_size =
        (uint16_t)sizeof(svn);

    measurement_block->measurement_block_common_header
    .measurement_size =
        (uint16_t)(sizeof(spdm_measurement_block_dmtf_header_t) +
                   (uint16_t)sizeof(svn));

    libspdm_copy_mem((void *)(measurement_block + 1), sizeof(svn), (void *)&svn, sizeof(svn));

    return sizeof(spdm_measurement_block_dmtf_t) + sizeof(svn);
}

/**
 * Fill HEM measurement block.
 *
 * @param  measurement_block          A pointer to store measurement block.
 * @param  measurement_hash_algo      Indicates the measurement hash algorithm.
 *                                    It must align with measurement_hash_alg
 *                                    (SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_*)
 *
 * @return measurement block size.
 **/
size_t libspdm_fill_measurement_hem_block (
    spdm_measurement_block_dmtf_t *measurement_block, uint32_t measurement_hash_algo
    )
{
    size_t hash_size;
    spdm_measurement_extension_log_dmtf_t *measurement_extension_log;
    spdm_mel_entry_dmtf_t *mel_entry;
    uint32_t index;
    uint8_t *verify_hem;

    if (measurement_hash_algo == SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_RAW_BIT_STREAM_ONLY) {
        return 0;
    }

    libspdm_generate_mel(measurement_hash_algo);

    hash_size = libspdm_get_measurement_hash_size(measurement_hash_algo);
    if (measurement_block == NULL) {
        return sizeof(spdm_measurement_block_dmtf_t) + hash_size;
    }

    /*MEL*/
    measurement_extension_log = (spdm_measurement_extension_log_dmtf_t *)m_libspdm_mel;

    /*generate measurement block*/
    measurement_block->measurement_block_common_header
    .index = LIBSPDM_MEASUREMENT_INDEX_HEM;
    measurement_block->measurement_block_common_header
    .measurement_specification =
        SPDM_MEASUREMENT_SPECIFICATION_DMTF;

    measurement_block->measurement_block_dmtf_header
    .dmtf_spec_measurement_value_type =
        SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_HASH_EXTEND_MEASUREMENT;
    measurement_block->measurement_block_dmtf_header
    .dmtf_spec_measurement_value_size =
        (uint16_t)hash_size;

    measurement_block->measurement_block_common_header
    .measurement_size =
        (uint16_t)(sizeof(spdm_measurement_block_dmtf_header_t) +
                   (uint16_t)hash_size);

    verify_hem = malloc(measurement_extension_log->mel_entries_len + hash_size);
    if (verify_hem == NULL) {
        return 0;
    }

    libspdm_zero_mem(verify_hem, measurement_extension_log->mel_entries_len + hash_size);
    mel_entry = (spdm_mel_entry_dmtf_t *)((uint8_t *)measurement_extension_log +
                                          sizeof(spdm_measurement_extension_log_dmtf_t));
    for (index = 0; index < measurement_extension_log->number_of_entries; index++) {
        libspdm_copy_mem(
            verify_hem + hash_size,
            measurement_extension_log->mel_entries_len,
            mel_entry,
            sizeof(spdm_mel_entry_dmtf_t) +
            mel_entry->measurement_block_dmtf_header.dmtf_spec_measurement_value_size);

        if (!libspdm_measurement_hash_all(
                measurement_hash_algo,
                verify_hem,
                hash_size + sizeof(spdm_mel_entry_dmtf_t) +
                mel_entry->measurement_block_dmtf_header.dmtf_spec_measurement_value_size,
                verify_hem
                )) {
            free(verify_hem);
            return 0;
        }
        mel_entry = (spdm_mel_entry_dmtf_t *)
                    ((uint8_t *)mel_entry + sizeof(spdm_mel_entry_dmtf_t)+
                     mel_entry->measurement_block_dmtf_header.dmtf_spec_measurement_value_size);
    }

    libspdm_copy_mem((void *)(measurement_block + 1), hash_size, verify_hem, hash_size);
    free(verify_hem);
    return sizeof(spdm_measurement_block_dmtf_t) + hash_size;
}

/**
 * Fill manifest measurement block.
 *
 * @return measurement block size.
 **/
size_t libspdm_fill_measurement_manifest_block (
    spdm_measurement_block_dmtf_t *measurement_block
    )
{
    uint8_t data[LIBSPDM_MEASUREMENT_MANIFEST_SIZE];

    measurement_block->measurement_block_common_header
    .index = SPDM_MEASUREMENT_BLOCK_MEASUREMENT_INDEX_MEASUREMENT_MANIFEST;
    measurement_block->measurement_block_common_header
    .measurement_specification =
        SPDM_MEASUREMENT_SPECIFICATION_DMTF;

    libspdm_set_mem(data, sizeof(data),
                    (uint8_t)SPDM_MEASUREMENT_BLOCK_MEASUREMENT_INDEX_MEASUREMENT_MANIFEST);

    measurement_block->measurement_block_dmtf_header
    .dmtf_spec_measurement_value_type =
        SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_MEASUREMENT_MANIFEST |
        SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_RAW_BIT_STREAM;
    measurement_block->measurement_block_dmtf_header
    .dmtf_spec_measurement_value_size =
        (uint16_t)sizeof(data);

    measurement_block->measurement_block_common_header
    .measurement_size =
        (uint16_t)(sizeof(spdm_measurement_block_dmtf_header_t) +
                   (uint16_t)sizeof(data));

    libspdm_copy_mem((void *)(measurement_block + 1), sizeof(data), data, sizeof(data));

    return sizeof(spdm_measurement_block_dmtf_t) + sizeof(data);
}

/**
 * Fill device mode measurement block.
 *
 * @return measurement block size.
 **/
size_t libspdm_fill_measurement_device_mode_block (
    spdm_measurement_block_dmtf_t *measurement_block
    )
{
    spdm_measurements_device_mode_t device_mode;

    measurement_block->measurement_block_common_header
    .index = SPDM_MEASUREMENT_BLOCK_MEASUREMENT_INDEX_DEVICE_MODE;
    measurement_block->measurement_block_common_header
    .measurement_specification =
        SPDM_MEASUREMENT_SPECIFICATION_DMTF;

    device_mode.operational_mode_capabilities =
        SPDM_MEASUREMENT_DEVICE_OPERATION_MODE_MANUFACTURING_MODE |
        SPDM_MEASUREMENT_DEVICE_OPERATION_MODE_VALIDATION_MODE |
        SPDM_MEASUREMENT_DEVICE_OPERATION_MODE_NORMAL_MODE |
        SPDM_MEASUREMENT_DEVICE_OPERATION_MODE_RECOVERY_MODE |
        SPDM_MEASUREMENT_DEVICE_OPERATION_MODE_RMA_MODE |
        SPDM_MEASUREMENT_DEVICE_OPERATION_MODE_DECOMMISSIONED_MODE;
    device_mode.operational_mode_state =
        SPDM_MEASUREMENT_DEVICE_OPERATION_MODE_NORMAL_MODE;
    device_mode.device_mode_capabilities =
        SPDM_MEASUREMENT_DEVICE_MODE_NON_INVASIVE_DEBUG_MODE_IS_ACTIVE |
        SPDM_MEASUREMENT_DEVICE_MODE_INVASIVE_DEBUG_MODE_IS_ACTIVE |
        SPDM_MEASUREMENT_DEVICE_MODE_NON_INVASIVE_DEBUG_MODE_HAS_BEEN_ACTIVE |
        SPDM_MEASUREMENT_DEVICE_MODE_INVASIVE_DEBUG_MODE_HAS_BEEN_ACTIVE |
        SPDM_MEASUREMENT_DEVICE_MODE_INVASIVE_DEBUG_MODE_HAS_BEEN_ACTIVE_AFTER_MFG;
    device_mode.device_mode_state =
        SPDM_MEASUREMENT_DEVICE_MODE_NON_INVASIVE_DEBUG_MODE_IS_ACTIVE |
        SPDM_MEASUREMENT_DEVICE_MODE_INVASIVE_DEBUG_MODE_HAS_BEEN_ACTIVE_AFTER_MFG;

    measurement_block->measurement_block_dmtf_header
    .dmtf_spec_measurement_value_type =
        SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_DEVICE_MODE |
        SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_RAW_BIT_STREAM;
    measurement_block->measurement_block_dmtf_header
    .dmtf_spec_measurement_value_size =
        (uint16_t)sizeof(device_mode);

    measurement_block->measurement_block_common_header
    .measurement_size =
        (uint16_t)(sizeof(spdm_measurement_block_dmtf_header_t) +
                   (uint16_t)sizeof(device_mode));

    libspdm_copy_mem((void *)(measurement_block + 1), sizeof(device_mode),
                     (void *)&device_mode, sizeof(device_mode));

    return sizeof(spdm_measurement_block_dmtf_t) + sizeof(device_mode);
}

bool g_check_measurement_request_context = false;
uint64_t g_measurement_request_context;

libspdm_return_t libspdm_measurement_collection(
    void *spdm_context,
    const uint32_t *session_id,
    spdm_version_number_t spdm_version,
    uint8_t measurement_specification,
    uint32_t measurement_hash_algo,
    uint8_t measurements_index,
    uint8_t request_attribute,
    const uint8_t *requester_nonce,
    uint8_t slot_id_param,
    size_t request_context_size,
    const void *request_context,
    uint8_t *content_changed,
    uint8_t *measurements_count,
    void *measurements,
    size_t *measurements_size)
{
    spdm_measurement_block_dmtf_t *measurement_block;
    size_t hash_size;
    uint8_t index;
    size_t total_size_needed;
    bool use_bit_stream;
    size_t measurement_block_size;
    uint8_t pcr_indices[LIBSPDM_TPM_PCR_COUNT];
    uint8_t pcr_values[LIBSPDM_TPM_PCR_COUNT * LIBSPDM_MAX_HASH_SIZE];
    size_t pcr_count;
    const uint8_t *quote_nonce;
#if LIBSPDM_TPM_QUOTE_COLLECTION_SUPPORT
    bool quote_profile_active;
#endif

    if ((measurement_specification != SPDM_MEASUREMENT_SPECIFICATION_DMTF) ||
        (measurement_hash_algo == 0)) {
        return LIBSPDM_STATUS_UNSUPPORTED_CAP;
    }

    if (g_check_measurement_request_context) {
        if ((spdm_version >> SPDM_VERSION_NUMBER_SHIFT_BIT) >= SPDM_MESSAGE_VERSION_13) {
            LIBSPDM_ASSERT(request_context_size == SPDM_REQ_CONTEXT_SIZE);
            LIBSPDM_ASSERT(libspdm_read_uint64(request_context) == g_measurement_request_context);
        } else {
            LIBSPDM_ASSERT(request_context_size == 0);
            LIBSPDM_ASSERT(request_context == NULL);
        }
    }

    hash_size = libspdm_get_measurement_hash_size(measurement_hash_algo);
    LIBSPDM_ASSERT(hash_size != 0);

    pcr_count = libspdm_tpm_get_requested_pcrs(measurements_index, pcr_indices);
#if LIBSPDM_TPM_QUOTE_COLLECTION_SUPPORT
    /* A Quote binds to the certificate of the signing slot; a provisioned raw public key
     * (slot 0xF) has none, so its signed measurements carry no Quote. */
    quote_profile_active = (requester_nonce != NULL) && (pcr_count != 0) &&
                           (slot_id_param < SPDM_MAX_SLOT_COUNT) &&
                           libspdm_tpm_is_quote_enabled(spdm_context, spdm_version);
    /* Signed PCR requests with Quotes enabled require a published IAK slot. */
    if (quote_profile_active && !libspdm_tpm_iak_evidence_ready(spdm_context)) {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR, "TPM Quote enabled but IAK slot %d is not ready\n",
                       LIBSPDM_TPM_IAK_SLOT_ID));
        return LIBSPDM_STATUS_MEAS_INTERNAL_ERROR;
    }
    quote_nonce = quote_profile_active ? requester_nonce : NULL;
#else
    (void)requester_nonce;
    (void)slot_id_param;
    quote_nonce = NULL;
#endif

    use_bit_stream = false;
    if ((measurement_hash_algo == SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_RAW_BIT_STREAM_ONLY) ||
        ((request_attribute & SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_RAW_BIT_STREAM_REQUESTED) !=
         0)) {
        use_bit_stream = true;
    }
    /* PCR digests must fit the snapshot entries. The size is known for every algorithm, also one
     * this build does not enable; raw-only and non-PCR requests read no digest. */
    if (!use_bit_stream && (pcr_count != 0) && (hash_size > LIBSPDM_MAX_HASH_SIZE)) {
        return LIBSPDM_STATUS_UNSUPPORTED_CAP;
    }

    if (measurements_index ==
        SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_TOTAL_NUMBER_OF_MEASUREMENTS) {
        *measurements_count = libspdm_tpm_measurement_block_count(spdm_version);
        goto successful_return;
    } else if (measurements_index ==
               SPDM_GET_MEASUREMENTS_REQUEST_MEASUREMENT_OPERATION_ALL_MEASUREMENTS) {

        /* Calculate total_size_needed based on hash algo selected.
         * If there is a hash algo, then the first HASH_NUMBER elements will be
         * hash values, otherwise HASH_NUMBER raw bitstream values.*/
        if (!use_bit_stream) {
            total_size_needed =
                LIBSPDM_TPM_MEASUREMENT_HASH_BLOCK_COUNT *
                (sizeof(spdm_measurement_block_dmtf_t) + hash_size);
        } else {
            total_size_needed =
                LIBSPDM_TPM_MEASUREMENT_HASH_BLOCK_COUNT *
                (sizeof(spdm_measurement_block_dmtf_t) + LIBSPDM_MEASUREMENT_RAW_DATA_SIZE);
        }
        /* Next one - SVN is always raw bitstream data.*/
        total_size_needed +=
            (sizeof(spdm_measurement_block_dmtf_t) +
             sizeof(spdm_measurements_secure_version_number_t));
        /* Next one - HEM digest only when HASH_EXTEND is defined (SPDM 1.3+). */
        if (libspdm_tpm_hem_supported(spdm_version)) {
            total_size_needed +=
                (sizeof(spdm_measurement_block_dmtf_t) + hash_size);
        }
        /* Next one - manifest is always raw bitstream data.*/
        total_size_needed +=
            (sizeof(spdm_measurement_block_dmtf_t) + LIBSPDM_MEASUREMENT_MANIFEST_SIZE);
        /* Next one - device_mode is always raw bitstream data.*/
        total_size_needed +=
            (sizeof(spdm_measurement_block_dmtf_t) + sizeof(spdm_measurements_device_mode_t));

        if (total_size_needed > *measurements_size) {
            return LIBSPDM_STATUS_BUFFER_TOO_SMALL;
        }

        if (use_bit_stream) {
            return LIBSPDM_STATUS_MEAS_INTERNAL_ERROR;
        }
        if (!libspdm_tpm_collect_pcrs(spdm_context, measurement_hash_algo, pcr_indices, pcr_count,
                                      quote_nonce, pcr_values, sizeof(pcr_values),
                                      total_size_needed)) {
            return LIBSPDM_STATUS_MEAS_INTERNAL_ERROR;
        }

        *measurements_size = total_size_needed;
        *measurements_count = libspdm_tpm_measurement_block_count(spdm_version);
        measurement_block = measurements;

        /* The reported PCRs from the snapshot the Quote attests */
        for (index = 0; index < pcr_count; index++) {
            measurement_block_size = libspdm_fill_pcr_block(
                spdm_version, libspdm_tpm_pcr_measurement_index(pcr_indices[index]), hash_size,
                pcr_values + index * hash_size, measurement_block);
            measurement_block = (void *)((uint8_t *)measurement_block + measurement_block_size);
        }
        /* Next one - SVN is always raw bitstream data.*/
        {
            measurement_block_size = libspdm_fill_measurement_svn_block (measurement_block);
            measurement_block = (void *)((uint8_t *)measurement_block + measurement_block_size);
        }
        /* Next one - HEM digest only at SPDM 1.3+. */
        if (libspdm_tpm_hem_supported(spdm_version)) {
            measurement_block_size = libspdm_fill_measurement_hem_block (measurement_block,
                                                                         measurement_hash_algo);
            if (measurement_block_size == 0) {
                return LIBSPDM_STATUS_MEAS_INTERNAL_ERROR;
            }
            measurement_block = (void *)((uint8_t *)measurement_block + measurement_block_size);
        }
        /* Next one - manifest is always raw bitstream data.*/
        {
            measurement_block_size = libspdm_fill_measurement_manifest_block (measurement_block);
            measurement_block = (void *)((uint8_t *)measurement_block + measurement_block_size);
        }
        /* Next one - device_mode is always raw bitstream data.*/
        {
            measurement_block_size = libspdm_fill_measurement_device_mode_block (measurement_block);
            measurement_block = (void *)((uint8_t *)measurement_block + measurement_block_size);
        }

        goto successful_return;
    } else {
        /* One Index */
        if (libspdm_tpm_measurement_pcr_index(measurements_index) < LIBSPDM_TPM_PCR_COUNT) {
            if (!use_bit_stream) {
                total_size_needed =
                    sizeof(spdm_measurement_block_dmtf_t) +
                    hash_size;
            } else {
                total_size_needed =
                    sizeof(spdm_measurement_block_dmtf_t) +
                    LIBSPDM_MEASUREMENT_RAW_DATA_SIZE;
            }
            LIBSPDM_ASSERT(total_size_needed <= *measurements_size);
            if (total_size_needed > *measurements_size) {
                return LIBSPDM_STATUS_BUFFER_TOO_SMALL;
            }

            if (use_bit_stream) {
                return LIBSPDM_STATUS_MEAS_INTERNAL_ERROR;
            }
            if (!libspdm_tpm_collect_pcrs(spdm_context, measurement_hash_algo, pcr_indices,
                                          pcr_count, quote_nonce, pcr_values,
                                          sizeof(pcr_values), total_size_needed)) {
                return LIBSPDM_STATUS_MEAS_INTERNAL_ERROR;
            }

            *measurements_count = 1;
            *measurements_size = total_size_needed;

            measurement_block = measurements;
            libspdm_fill_pcr_block(spdm_version, measurements_index, hash_size, pcr_values,
                                   measurement_block);
        } else if (measurements_index == LIBSPDM_MEASUREMENT_INDEX_SVN) {
            total_size_needed =
                sizeof(spdm_measurement_block_dmtf_t) +
                sizeof(spdm_measurements_secure_version_number_t);
            LIBSPDM_ASSERT(total_size_needed <= *measurements_size);
            if (total_size_needed > *measurements_size) {
                return LIBSPDM_STATUS_BUFFER_TOO_SMALL;
            }

            *measurements_count = 1;
            *measurements_size = total_size_needed;

            measurement_block = measurements;
            measurement_block_size = libspdm_fill_measurement_svn_block (measurement_block);
            if (measurement_block_size == 0) {
                return LIBSPDM_STATUS_MEAS_INTERNAL_ERROR;
            }
        } else if (measurements_index == LIBSPDM_MEASUREMENT_INDEX_HEM) {
            if (!libspdm_tpm_hem_supported(spdm_version)) {
                *measurements_count = 0;
                return LIBSPDM_STATUS_MEAS_INVALID_INDEX;
            }
            total_size_needed =
                sizeof(spdm_measurement_block_dmtf_t) + hash_size;
            LIBSPDM_ASSERT(total_size_needed <= *measurements_size);
            if (total_size_needed > *measurements_size) {
                return LIBSPDM_STATUS_BUFFER_TOO_SMALL;
            }

            *measurements_count = 1;
            *measurements_size = total_size_needed;

            measurement_block = measurements;
            measurement_block_size = libspdm_fill_measurement_hem_block (measurement_block,
                                                                         measurement_hash_algo);
            if (measurement_block_size == 0) {
                return LIBSPDM_STATUS_MEAS_INTERNAL_ERROR;
            }
        } else if (measurements_index ==
                   SPDM_MEASUREMENT_BLOCK_MEASUREMENT_INDEX_MEASUREMENT_MANIFEST) {
            total_size_needed =
                sizeof(spdm_measurement_block_dmtf_t) +
                LIBSPDM_MEASUREMENT_MANIFEST_SIZE;
            LIBSPDM_ASSERT(total_size_needed <= *measurements_size);
            if (total_size_needed > *measurements_size) {
                return LIBSPDM_STATUS_BUFFER_TOO_SMALL;
            }

            *measurements_count = 1;
            *measurements_size = total_size_needed;

            measurement_block = measurements;
            measurement_block_size = libspdm_fill_measurement_manifest_block (measurement_block);
            if (measurement_block_size == 0) {
                return LIBSPDM_STATUS_MEAS_INTERNAL_ERROR;
            }
        } else if (measurements_index == SPDM_MEASUREMENT_BLOCK_MEASUREMENT_INDEX_DEVICE_MODE) {
            total_size_needed =
                sizeof(spdm_measurement_block_dmtf_t) +
                sizeof(spdm_measurements_device_mode_t);
            LIBSPDM_ASSERT(total_size_needed <= *measurements_size);
            if (total_size_needed > *measurements_size) {
                return LIBSPDM_STATUS_BUFFER_TOO_SMALL;
            }

            *measurements_count = 1;
            *measurements_size = total_size_needed;

            measurement_block = measurements;
            measurement_block_size = libspdm_fill_measurement_device_mode_block (measurement_block);
            if (measurement_block_size == 0) {
                return LIBSPDM_STATUS_MEAS_INTERNAL_ERROR;
            }
        } else {
            *measurements_count = 0;
            return LIBSPDM_STATUS_MEAS_INVALID_INDEX;
        }
    }

successful_return:
    if ((content_changed != NULL) &&
        ((spdm_version >> SPDM_VERSION_NUMBER_SHIFT_BIT) >= SPDM_MESSAGE_VERSION_12)) {
        /* return content change*/
        if ((request_attribute & SPDM_GET_MEASUREMENTS_REQUEST_ATTRIBUTES_GENERATE_SIGNATURE) !=
            0) {
            *content_changed = SPDM_MEASUREMENTS_RESPONSE_CONTENT_NO_CHANGE_DETECTED;
        } else {
            *content_changed = SPDM_MEASUREMENTS_RESPONSE_CONTENT_CHANGE_NO_DETECTION;
        }
    }

    return LIBSPDM_STATUS_SUCCESS;
}

/* Test harness hook shared with the sample secret lib. Quote OpaqueData is filled during
 * measurement collection; this callback only supplies the optional trailing opaque payload. */
size_t libspdm_secret_lib_meas_opaque_data_size;

bool libspdm_measurement_opaque_data(
    void *spdm_context,
    const uint32_t *session_id,
    spdm_version_number_t spdm_version,
    uint8_t measurement_specification,
    uint32_t measurement_hash_algo,
    uint8_t measurement_index,
    uint8_t request_attribute,
    size_t request_context_size,
    const void *request_context,
    void *opaque_data,
    size_t *opaque_data_size)
{
    size_t index;

    LIBSPDM_ASSERT(libspdm_secret_lib_meas_opaque_data_size <= *opaque_data_size);

    if (g_check_measurement_request_context) {
        if ((spdm_version >> SPDM_VERSION_NUMBER_SHIFT_BIT) >= SPDM_MESSAGE_VERSION_13) {
            LIBSPDM_ASSERT(request_context_size == SPDM_REQ_CONTEXT_SIZE);
            LIBSPDM_ASSERT(libspdm_read_uint64(request_context) == g_measurement_request_context);
        } else {
            LIBSPDM_ASSERT(request_context_size == 0);
            LIBSPDM_ASSERT(request_context == NULL);
        }
    }

    /* Raw trailing sample opaque (not OpaqueDataFmt1). */
    *opaque_data_size = libspdm_secret_lib_meas_opaque_data_size;

    for (index = 0; index < *opaque_data_size; index++) {
        ((uint8_t *)opaque_data)[index] = (uint8_t)index;
    }

    return true;
}

#ifndef LIBSPDM_MAX_MEASUREMENT_RECORD_SIZE
#define LIBSPDM_MAX_MEASUREMENT_RECORD_SIZE 0x1000
#endif

bool libspdm_generate_measurement_summary_hash(
    void *spdm_context,
    spdm_version_number_t spdm_version, uint32_t base_hash_algo,
    uint8_t measurement_specification, uint32_t measurement_hash_algo,
    uint8_t measurement_summary_hash_type,
    uint8_t *measurement_summary_hash,
    uint32_t measurement_summary_hash_size)
{
    uint8_t measurement_data[LIBSPDM_MAX_MEASUREMENT_RECORD_SIZE];
    size_t index;
    spdm_measurement_block_dmtf_t *cached_measurement_block;
    size_t measurement_data_size;
    size_t measurement_block_size;
    uint8_t device_measurement[LIBSPDM_MAX_MEASUREMENT_RECORD_SIZE];
    uint8_t device_measurement_count;
    size_t device_measurement_size;
    libspdm_return_t status;
    bool result;

    switch (measurement_summary_hash_type) {
    case SPDM_REQUEST_NO_MEASUREMENT_SUMMARY_HASH:
        return false;

    case SPDM_REQUEST_TCB_COMPONENT_MEASUREMENT_HASH:
    case SPDM_REQUEST_ALL_MEASUREMENTS_HASH:
        if (measurement_summary_hash_size != libspdm_get_hash_size(base_hash_algo)) {
            return false;
        }

        /* get all measurement data*/
        device_measurement_size = sizeof(device_measurement);
        status = libspdm_measurement_collection(
            spdm_context,
            NULL,
            spdm_version, measurement_specification,
            measurement_hash_algo,
            0xFF, /* Get all measurements*/
            0,
            NULL,
            0,
            0,
            NULL,
            NULL,
            &device_measurement_count, device_measurement,
            &device_measurement_size);
        if (LIBSPDM_STATUS_IS_ERROR(status)) {
            return false;
        }

        /* double confirm that MeasurementData internal size is correct*/
        measurement_data_size = 0;
        cached_measurement_block = (void *)device_measurement;
        for (index = 0; index < device_measurement_count; index++) {
            measurement_block_size =
                sizeof(spdm_measurement_block_common_header_t) +
                cached_measurement_block
                ->measurement_block_common_header
                .measurement_size;
            LIBSPDM_ASSERT(cached_measurement_block
                           ->measurement_block_common_header
                           .measurement_size ==
                           sizeof(spdm_measurement_block_dmtf_header_t) +
                           cached_measurement_block
                           ->measurement_block_dmtf_header
                           .dmtf_spec_measurement_value_size);
            measurement_data_size +=
                cached_measurement_block
                ->measurement_block_common_header
                .measurement_size;
            cached_measurement_block =
                (void *)((size_t)cached_measurement_block +
                         measurement_block_size);
        }

        LIBSPDM_ASSERT(measurement_data_size <=
                       LIBSPDM_MAX_MEASUREMENT_RECORD_SIZE);

        /* get required data and hash them*/
        cached_measurement_block = (void *)device_measurement;
        measurement_data_size = 0;
        for (index = 0; index < device_measurement_count; index++) {
            measurement_block_size =
                sizeof(spdm_measurement_block_common_header_t) +
                cached_measurement_block
                ->measurement_block_common_header
                .measurement_size;
            /* filter unneeded data*/
            if ((measurement_summary_hash_type ==
                 SPDM_REQUEST_ALL_MEASUREMENTS_HASH) ||
                ((cached_measurement_block
                  ->measurement_block_dmtf_header
                  .dmtf_spec_measurement_value_type &
                  SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_MASK) ==
                 SPDM_MEASUREMENT_BLOCK_MEASUREMENT_TYPE_IMMUTABLE_ROM)) {
                libspdm_copy_mem(&measurement_data[measurement_data_size],
                                 sizeof(measurement_data)
                                 - (&measurement_data[measurement_data_size] - measurement_data),
                                 cached_measurement_block,
                                 sizeof(cached_measurement_block->
                                        measurement_block_common_header) +
                                 cached_measurement_block->measurement_block_common_header
                                 .measurement_size);
                measurement_data_size +=
                    sizeof(cached_measurement_block->measurement_block_common_header) +
                    cached_measurement_block
                    ->measurement_block_common_header
                    .measurement_size;
            }
            cached_measurement_block =
                (void *)((size_t)cached_measurement_block +
                         measurement_block_size);
        }

        result = libspdm_hash_all(base_hash_algo, measurement_data,
                                  measurement_data_size, measurement_summary_hash);
        if (!result) {
            return false;
        }
        break;
    default:
        return false;
        break;
    }
    return true;
}
#endif /* LIBSPDM_ENABLE_CAPABILITY_MEAS_CAP */

#if LIBSPDM_ENABLE_CAPABILITY_MEL_CAP
/*Collect the measurement extension log.*/
bool libspdm_measurement_extension_log_collection(
    void *spdm_context,
    const uint32_t *session_id,
    uint8_t mel_specification,
    uint8_t measurement_specification,
    uint32_t measurement_hash_algo,
    void **spdm_mel,
    size_t *spdm_mel_size)
{
    spdm_measurement_extension_log_dmtf_t *measurement_extension_log;

    if ((measurement_specification !=
         SPDM_MEASUREMENT_SPECIFICATION_DMTF) ||
        (mel_specification != SPDM_MEL_SPECIFICATION_DMTF) ||
        (measurement_hash_algo == 0)) {
        return false;
    }

    libspdm_generate_mel(measurement_hash_algo);

    measurement_extension_log = (spdm_measurement_extension_log_dmtf_t *)m_libspdm_mel;
    *spdm_mel = (spdm_measurement_extension_log_dmtf_t *)m_libspdm_mel;
    *spdm_mel_size = (size_t)(measurement_extension_log->mel_entries_len) +
                     sizeof(spdm_measurement_extension_log_dmtf_t);
    return true;
}
#endif /* LIBSPDM_ENABLE_CAPABILITY_MEL_CAP */

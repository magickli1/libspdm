/**
 *  Copyright Notice:
 *  Copyright 2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "internal/libspdm_device_secret_lib.h"
#include "internal/libspdm_common_lib.h"
#include "hal/library/responder/key_pair_info.h"
#include "hal/library/memlib.h"
#include "keys.h"
#include <pthread.h>
#include <string.h>

#define LIBSPDM_TPM_KEY_DISCOVERY_RETRIES 3

/* Persistent keys are provisioned outside SPDM. Deduplicate configured handles,
 * assign contiguous endpoint-local IDs, and expose the actual key metadata.
 * Signing-key certificate associations may change; key material and IAK usage may not. */
typedef struct {
    const char *handle;
    uint8_t configured_slot_mask;
    uint32_t algorithm;
    uint32_t base_asym_algos;
    uint32_t base_hash_algos;
    size_t public_key_info_size;
    uint8_t public_key_info[128];
    bool quote_only;
} libspdm_tpm_key_pair_t;

typedef struct {
    bool discovered;
    uint8_t count;
    libspdm_tpm_key_pair_t keys[SPDM_MAX_SLOT_COUNT];
} libspdm_tpm_key_pairs_t;

static const char *m_requester_handles[SPDM_MAX_SLOT_COUNT] = {
#ifdef LIBSPDM_TPM_HANDLE_REQUESTER_HANDLE_SLOT_0
    [0] = LIBSPDM_TPM_HANDLE_REQUESTER_HANDLE_SLOT_0,
#endif
#ifdef LIBSPDM_TPM_HANDLE_REQUESTER_HANDLE_SLOT_1
    [1] = LIBSPDM_TPM_HANDLE_REQUESTER_HANDLE_SLOT_1,
#endif
#ifdef LIBSPDM_TPM_HANDLE_REQUESTER_HANDLE_SLOT_2
    [2] = LIBSPDM_TPM_HANDLE_REQUESTER_HANDLE_SLOT_2,
#endif
#ifdef LIBSPDM_TPM_HANDLE_REQUESTER_HANDLE_SLOT_3
    [3] = LIBSPDM_TPM_HANDLE_REQUESTER_HANDLE_SLOT_3,
#endif
#ifdef LIBSPDM_TPM_HANDLE_REQUESTER_HANDLE_SLOT_4
    [4] = LIBSPDM_TPM_HANDLE_REQUESTER_HANDLE_SLOT_4,
#endif
#ifdef LIBSPDM_TPM_HANDLE_REQUESTER_HANDLE_SLOT_5
    [5] = LIBSPDM_TPM_HANDLE_REQUESTER_HANDLE_SLOT_5,
#endif
#ifdef LIBSPDM_TPM_HANDLE_REQUESTER_HANDLE_SLOT_6
    [6] = LIBSPDM_TPM_HANDLE_REQUESTER_HANDLE_SLOT_6,
#endif
#ifdef LIBSPDM_TPM_HANDLE_REQUESTER_HANDLE_SLOT_7
    [7] = LIBSPDM_TPM_HANDLE_REQUESTER_HANDLE_SLOT_7,
#endif
};

static const char *m_responder_handles[SPDM_MAX_SLOT_COUNT] = {
#ifdef LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_0
    [0] = LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_0,
#endif
#ifdef LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_1
    [1] = LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_1,
#endif
#ifdef LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_2
    [2] = LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_2,
#endif
#ifdef LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_3
    [3] = LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_3,
#endif
#ifdef LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_4
    [4] = LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_4,
#endif
#ifdef LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_5
    [5] = LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_5,
#endif
#ifdef LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_6
    [6] = LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_6,
#endif
#ifdef LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_7
    [7] = LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_7,
#endif
};

static pthread_mutex_t m_inventory_lock = PTHREAD_MUTEX_INITIALIZER;
static libspdm_tpm_key_pairs_t m_responder_keys;
static libspdm_tpm_key_pairs_t m_requester_keys;

/* Distinct persistent handles can contain the same public key. Use one KeyPairID
 * in that case, so aliases do not make a single identity qualify for multi-key. */
static bool libspdm_tpm_find_public_key(libspdm_tpm_key_pairs_t *pairs,
                                        const libspdm_tpm_key_pair_t *candidate,
                                        libspdm_tpm_key_pair_t **matching_key)
{
    libspdm_tpm_key_pair_t *key;
    void *candidate_public;
    void *existing_public;
    uint8_t index;
    bool result;

    *matching_key = NULL;
    candidate_public = NULL;
    result = true;
    for (index = 0; index < pairs->count; index++) {
        key = &pairs->keys[index];
        if (key->algorithm != candidate->algorithm) {
            continue;
        }
        if (((candidate_public == NULL) &&
             !libspdm_tpm_get_pub_key_handle(candidate->handle, &candidate_public)) ||
            !libspdm_tpm_get_pub_key_handle(key->handle, &existing_public)) {
            result = false;
            break;
        }
        if (libspdm_tpm_public_keys_equal(candidate_public, existing_public)) {
            *matching_key = key;
        }
        libspdm_tpm_free_key_context(existing_public);
        if (*matching_key != NULL) {
            break;
        }
    }
    libspdm_tpm_free_key_context(candidate_public);
    return result;
}

static bool libspdm_tpm_add_key(libspdm_tpm_key_pairs_t *pairs, const char *handle,
                                uint8_t slot, bool quote_only)
{
    libspdm_tpm_key_pair_t *key;
    libspdm_tpm_key_pair_t *matching_key;
    uint8_t index;

    for (index = 0; index < pairs->count; index++) {
        key = &pairs->keys[index];
        if (strcmp(key->handle, handle) == 0) {
            /* A Quote-only IAK must never alias an SPDM signing key. */
            if (key->quote_only != quote_only) {
                return false;
            }
            key->configured_slot_mask |= (uint8_t)(1u << slot);
            return true;
        }
    }
    if (pairs->count == LIBSPDM_ARRAY_SIZE(pairs->keys)) {
        return false;
    }
    key = &pairs->keys[pairs->count];
    key->handle = handle;
    key->configured_slot_mask = (uint8_t)(1u << slot);
    key->quote_only = quote_only;
    key->base_asym_algos = 0;
    key->base_hash_algos = 0;
    key->public_key_info_size = sizeof(key->public_key_info);
    if ((!quote_only && !libspdm_tpm_get_signing_key_algorithms(handle, &key->base_asym_algos,
                                                                &key->base_hash_algos)) ||
        !libspdm_tpm_get_key_info(handle, &key->algorithm, key->public_key_info,
                                  &key->public_key_info_size) ||
        !libspdm_tpm_find_public_key(pairs, key, &matching_key)) {
        return false;
    }
    if (matching_key != NULL) {
        /* A shared KeyPairID must have one consistent signing policy. */
        if ((matching_key->quote_only != quote_only) ||
            (matching_key->base_asym_algos != key->base_asym_algos) ||
            (matching_key->base_hash_algos != key->base_hash_algos)) {
            LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR,
                           "TPM key %s has incompatible constraints for its public key alias\n",
                           handle));
            return false;
        }
        matching_key->configured_slot_mask |= key->configured_slot_mask;
        return true;
    }
    pairs->count++;
    return true;
}

/* Append the Quote-only IAK, after the signing keys, if it is usable. */
static bool libspdm_tpm_try_add_iak(libspdm_tpm_key_pairs_t *pairs)
{
    if (!libspdm_tpm_is_restricted_signing_key(LIBSPDM_TPM_HANDLE_IAK) ||
        !libspdm_tpm_add_key(pairs, LIBSPDM_TPM_HANDLE_IAK, LIBSPDM_TPM_IAK_SLOT_ID, true)) {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR, "IAK %s is not a usable Quote key\n",
                       LIBSPDM_TPM_HANDLE_IAK));
        return false;
    }
    return true;
}

/* The key inventory is discovered once per process, with bounded retries, so TotalKeyPairs
 * and the KeyPairIDs stay fixed for every connection.
 * Every configured signing handle must be readable. The IAK is optional: if its
 * handle is unavailable, identity authentication continues and Quote stays off.
 * A signing-key failure leaves the inventory undiscovered so a later call can retry.
 * Only the provisioning layout is shared. SET_KEY_PAIR_INFO state is kept per context. */
static libspdm_tpm_key_pairs_t *libspdm_tpm_get_key_pairs(bool requester)
{
    libspdm_tpm_key_pairs_t *pairs;
    const char *const *handles;
    uint8_t slot;
    size_t attempt;
    bool discovered;

    if (pthread_mutex_lock(&m_inventory_lock) != 0) {
        return NULL;
    }
    pairs = requester ? &m_requester_keys : &m_responder_keys;
    if (pairs->discovered) {
        pthread_mutex_unlock(&m_inventory_lock);
        return pairs;
    }
    libspdm_zero_mem(pairs, sizeof(*pairs));
    discovered = true;
    handles = requester ? m_requester_handles : m_responder_handles;
    for (slot = 0; slot < SPDM_MAX_SLOT_COUNT; slot++) {
        if (handles[slot] == NULL) {
            continue;
        }
        for (attempt = 0; attempt < LIBSPDM_TPM_KEY_DISCOVERY_RETRIES; attempt++) {
            if (libspdm_tpm_add_key(pairs, handles[slot], slot, false)) {
                break;
            }
        }
        if (attempt == LIBSPDM_TPM_KEY_DISCOVERY_RETRIES) {
            LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR,
                           "TPM key %s for slot %u unavailable\n",
                           handles[slot], slot));
            discovered = false;
            break;
        }
    }
    if (discovered && !requester && (LIBSPDM_TPM_IAK_SLOT_ID < SPDM_MAX_SLOT_COUNT)) {
        for (attempt = 0; attempt < LIBSPDM_TPM_KEY_DISCOVERY_RETRIES; attempt++) {
            if (libspdm_tpm_try_add_iak(pairs)) {
                break;
            }
        }
        if (attempt == LIBSPDM_TPM_KEY_DISCOVERY_RETRIES) {
            LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR,
                           "IAK %s unavailable; continuing without Quote evidence\n",
                           LIBSPDM_TPM_HANDLE_IAK));
        }
    }
    if (!discovered) {
        libspdm_zero_mem(pairs, sizeof(*pairs));
        pthread_mutex_unlock(&m_inventory_lock);
        return NULL;
    }
    pairs->discovered = true;
    pthread_mutex_unlock(&m_inventory_lock);
    return pairs;
}

uint32_t libspdm_tpm_get_key_pair_algorithm(uint32_t asym)
{
    switch (asym) {
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_2048:
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSAPSS_2048:
        return SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048;
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_3072:
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSAPSS_3072:
        return SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA3072;
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_4096:
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSAPSS_4096:
        return SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA4096;
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256:
        return SPDM_KEY_PAIR_ASYM_ALGO_CAP_ECC256;
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P384:
        return SPDM_KEY_PAIR_ASYM_ALGO_CAP_ECC384;
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P521:
        return SPDM_KEY_PAIR_ASYM_ALGO_CAP_ECC521;
    default:
        return 0;
    }
}

uint8_t libspdm_tpm_get_key_pair_id_by_slot(bool requester, uint32_t base_asym_algo,
                                            uint32_t pqc_asym_algo, uint8_t slot_id)
{
    libspdm_tpm_key_pairs_t *pairs;
    const libspdm_tpm_key_pair_t *key;
    uint32_t algorithm;
    uint8_t index;

    if ((slot_id >= SPDM_MAX_SLOT_COUNT) || (pqc_asym_algo != 0)) {
        return 0;
    }
    algorithm = libspdm_tpm_get_key_pair_algorithm(base_asym_algo);
    if ((algorithm == 0) && (base_asym_algo != 0)) {
        return 0;
    }
    pairs = libspdm_tpm_get_key_pairs(requester);
    if (pairs == NULL) {
        return 0;
    }
    for (index = 0; index < pairs->count; index++) {
        key = &pairs->keys[index];
        if ((key->configured_slot_mask & (1u << slot_id)) == 0) {
            continue;
        }
        if (key->quote_only ?
            ((base_asym_algo == 0) || (key->algorithm == algorithm)) :
            ((key->algorithm == algorithm) && ((key->base_asym_algos & base_asym_algo) != 0))) {
            return (uint8_t)(index + 1);
        }
    }
    return 0;
}

uint8_t libspdm_tpm_get_responder_auth_key_pair_id(uint8_t slot_id, uint32_t base_hash_algo,
                                                   uint32_t base_asym_algo)
{
    uint8_t id;

    id = libspdm_tpm_get_key_pair_id_by_slot(false, base_asym_algo, 0, slot_id);
    if ((id == 0) || ((m_responder_keys.keys[id - 1].base_hash_algos & base_hash_algo) == 0)) {
        return 0;
    }
    return id;
}

/* Slot 0 is the legacy identity key. Its handle is usable even when another
 * configured signing handle is unavailable and the full inventory cannot be built. */
static const char *libspdm_tpm_get_slot0_signing_handle(bool requester)
{
    const char *handle;
    uint32_t base_asym_algos;
    uint32_t base_hash_algos;

    handle = requester ? m_requester_handles[0] : m_responder_handles[0];
    if ((handle == NULL) ||
        !libspdm_tpm_device_init() ||
        !libspdm_tpm_get_signing_key_algorithms(handle, &base_asym_algos, &base_hash_algos)) {
        return NULL;
    }
    return handle;
}

const void *libspdm_tpm_get_signing_key_handle(bool requester, uint8_t key_pair_id)
{
    libspdm_tpm_key_pairs_t *pairs;
    libspdm_tpm_key_pair_t *key;

    /* Legacy ID zero selects slot 0 without requiring the other signing handles. */
    if (key_pair_id == 0) {
        return libspdm_tpm_get_slot0_signing_handle(requester);
    }
    pairs = libspdm_tpm_get_key_pairs(requester);
    if ((pairs == NULL) || (key_pair_id > pairs->count)) {
        return NULL;
    }
    key = &pairs->keys[key_pair_id - 1];
    return key->quote_only ? NULL : key->handle;
}

#if LIBSPDM_ENABLE_CAPABILITY_GET_KEY_PAIR_INFO_CAP
uint8_t libspdm_get_key_pair_id_by_slot(uint32_t base_asym_algo, uint32_t pqc_asym_algo,
                                        uint8_t slot_id)
{
    return libspdm_tpm_get_key_pair_id_by_slot(false, base_asym_algo, pqc_asym_algo, slot_id);
}

static const uint16_t m_signing_key_usage =
    SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE | SPDM_KEY_USAGE_BIT_MASK_CHALLENGE_USE |
    SPDM_KEY_USAGE_BIT_MASK_MEASUREMENT_USE | SPDM_KEY_USAGE_BIT_MASK_ENDPOINT_INFO_USE;

static uint8_t libspdm_tpm_get_current_slot_mask(const libspdm_context_t *context,
                                                 const libspdm_tpm_key_pair_t *key, uint8_t key_pair_id)
{
    uint8_t slot_id;
    uint8_t slot_mask;

    if (context == NULL) {
        return key->quote_only ? 0 : key->configured_slot_mask;
    }
    slot_mask = 0;
    for (slot_id = 0; slot_id < SPDM_MAX_SLOT_COUNT; slot_id++) {
        if ((key->configured_slot_mask & (1u << slot_id)) == 0) {
            continue;
        }
        /* Only advertise the IAK when its certificate was loaded. */
        if (key->quote_only ? (context->local_context.local_cert_chain_provision[slot_id] != NULL) :
            (context->local_context.local_key_pair_id[slot_id] == key_pair_id)) {
            slot_mask |= (uint8_t)(1u << slot_id);
        }
    }
    return slot_mask;
}

/* KEY_PAIR_INFO has one CurrentKeyUsage for all aliases. Never merge different
 * slot permissions into a more permissive mask. */
static bool libspdm_tpm_get_signing_key_usage(const libspdm_context_t *context,
                                              uint8_t key_pair_id, uint8_t slot_mask,
                                              uint16_t *usage)
{
    const libspdm_key_pair_state_t *key_pair_state;
    uint8_t slot;
    bool found;

    if (context == NULL) {
        *usage = m_signing_key_usage;
        return true;
    }
    found = false;
    for (slot = 0; slot < SPDM_MAX_SLOT_COUNT; slot++) {
        if ((slot_mask & (1u << slot)) == 0) {
            continue;
        }
        if (found && (*usage != context->local_context.local_key_usage_bit_mask[slot])) {
            return false;
        }
        *usage = context->local_context.local_key_usage_bit_mask[slot];
        found = true;
    }
    if (!found) {
        *usage = m_signing_key_usage;
        if (pthread_mutex_lock(&m_inventory_lock) != 0) {
            return false;
        }
        key_pair_state = &context->local_context.local_key_pair_state[key_pair_id - 1];
        if (key_pair_state->saved_key_usage_valid) {
            *usage = key_pair_state->saved_key_usage;
        }
        pthread_mutex_unlock(&m_inventory_lock);
    }
    return true;
}

/* Read and clear the SET_KEY_PAIR_INFO result for the requesting context.
 * Subsequent reads use the certificate slots updated by the responder. */
static bool libspdm_tpm_read_key_pair_update_result(libspdm_context_t *context,
                                                    uint8_t key_pair_id, uint8_t *slot_mask,
                                                    uint16_t *usage)
{
    libspdm_key_pair_state_t *key_pair_state;
    bool found;

    if ((context == NULL) || (pthread_mutex_lock(&m_inventory_lock) != 0)) {
        return false;
    }
    key_pair_state = &context->local_context.local_key_pair_state[key_pair_id - 1];
    found = key_pair_state->update_result_valid;
    if (found) {
        *slot_mask = key_pair_state->update_result_slot_mask;
        *usage = key_pair_state->update_result_key_usage;
        key_pair_state->update_result_valid = false;
    }
    pthread_mutex_unlock(&m_inventory_lock);
    return found;
}

bool libspdm_read_key_pair_info(
    void *spdm_context, const uint32_t *session_id, uint8_t key_pair_id,
    uint8_t *total_key_pairs, uint16_t *capabilities, uint16_t *key_usage_capabilities,
    uint16_t *current_key_usage, uint32_t *asym_algo_capabilities, uint32_t *current_asym_algo,
    uint32_t *pqc_asym_algo_capabilities, uint32_t *current_pqc_asym_algo,
    uint8_t *assoc_cert_slot_mask, uint16_t *public_key_info_len, uint8_t *public_key_info)
{
    libspdm_tpm_key_pairs_t *pairs;
    libspdm_tpm_key_pair_t *key;
    uint16_t usage;
    size_t capacity;

    if (total_key_pairs == NULL) {
        return false;
    }
    pairs = libspdm_tpm_get_key_pairs(false);
    *total_key_pairs = pairs == NULL ? 0 : pairs->count;
    if ((pairs == NULL) || (key_pair_id == 0) || (key_pair_id > pairs->count) ||
        (capabilities == NULL) || (key_usage_capabilities == NULL) ||
        (current_key_usage == NULL) || (asym_algo_capabilities == NULL) ||
        (current_asym_algo == NULL) || (pqc_asym_algo_capabilities == NULL) ||
        (current_pqc_asym_algo == NULL) || (assoc_cert_slot_mask == NULL)) {
        return false;
    }
    key = &pairs->keys[key_pair_id - 1];
    if ((public_key_info != NULL) && (public_key_info_len == NULL)) {
        return false;
    }
    if (public_key_info_len != NULL) {
        capacity = *public_key_info_len;
        *public_key_info_len = (uint16_t)key->public_key_info_size;
        if (public_key_info != NULL) {
            if (capacity < key->public_key_info_size) {
                return false;
            }
            libspdm_copy_mem(public_key_info, capacity, key->public_key_info, key->public_key_info_size);
        }
    }
    usage = key->quote_only ? SPDM_KEY_USAGE_BIT_MASK_STANDARDS_KEY_USE : m_signing_key_usage;
    *capabilities = key->quote_only ? 0 : SPDM_KEY_PAIR_CAP_CERT_ASSOC_CAP;
    if (!key->quote_only && ((key->configured_slot_mask & (key->configured_slot_mask - 1)) != 0)) {
        *capabilities |= SPDM_KEY_PAIR_CAP_SHAREABLE_CAP;
    }
    *key_usage_capabilities = usage;
    *current_key_usage = usage;
    *asym_algo_capabilities = key->algorithm;
    *current_asym_algo = key->algorithm;
    *pqc_asym_algo_capabilities = 0;
    *current_pqc_asym_algo = 0;
    *assoc_cert_slot_mask = libspdm_tpm_get_current_slot_mask(spdm_context, key, key_pair_id);
    if (key->quote_only ||
        libspdm_tpm_read_key_pair_update_result(spdm_context, key_pair_id, assoc_cert_slot_mask,
                                                current_key_usage)) {
        return true;
    }
    return libspdm_tpm_get_signing_key_usage(spdm_context, key_pair_id, *assoc_cert_slot_mask,
                                             current_key_usage);
}
#endif

bool libspdm_tpm_cert_cap_preserves_slot0(const bool *quote_only, const uint8_t *current_slot_masks,
                                          uint8_t count, uint8_t change_index,
                                          uint8_t requested_slot_mask)
{
    uint8_t index;
    uint8_t next_slot_mask;

    if ((quote_only == NULL) || (current_slot_masks == NULL) || (change_index >= count)) {
        return false;
    }
    for (index = 0; index < count; index++) {
        next_slot_mask = (index == change_index) ? requested_slot_mask : current_slot_masks[index];
        if (!quote_only[index] && ((next_slot_mask & 0x1) != 0)) {
            return true;
        }
    }
    return false;
}

#if LIBSPDM_ENABLE_CAPABILITY_SET_KEY_PAIR_INFO_CAP
static bool libspdm_tpm_preserves_multi_key_auth(
    const libspdm_context_t *context, const libspdm_tpm_key_pairs_t *pairs,
    uint8_t changed_id, uint8_t requested_slot_mask)
{
    const libspdm_tpm_key_pair_t *key;
    uint32_t algorithm;
    uint8_t published_slot_mask;
    uint8_t count;
    uint8_t index;
    uint8_t slot;
    uint8_t id;
    bool removes_auth_key;

    algorithm = libspdm_tpm_get_key_pair_algorithm(context->connection_info.algorithm.base_asym_algo);
    count = 0;
    removes_auth_key = false;
    for (index = 0; index < pairs->count; index++) {
        key = &pairs->keys[index];
        published_slot_mask = 0;
        id = (uint8_t)(index + 1);
        if (key->quote_only || (key->algorithm != algorithm) ||
            ((key->base_asym_algos & context->connection_info.algorithm.base_asym_algo) == 0) ||
            ((key->base_hash_algos & context->connection_info.algorithm.base_hash_algo) == 0)) {
            continue;
        }
        for (slot = 0; slot < SPDM_MAX_SLOT_COUNT; slot++) {
            if ((context->local_context.local_key_pair_id[slot] == id) &&
                (context->local_context.local_cert_chain_provision[slot] != NULL)) {
                published_slot_mask |= (uint8_t)(1u << slot);
            }
        }
        if ((key->configured_slot_mask & published_slot_mask) == 0) {
            continue;
        }
        if ((id == changed_id) && ((requested_slot_mask & published_slot_mask) == 0)) {
            removes_auth_key = true;
        } else {
            count++;
        }
    }
    return !removes_auth_key || (count != 0);
}

bool libspdm_write_key_pair_info(
    void *spdm_context, const uint32_t *session_id, uint8_t key_pair_id, uint8_t operation,
    uint16_t desired_key_usage, uint32_t desired_asym_algo, uint32_t desired_pqc_asym_algo,
    uint8_t desired_assoc_cert_slot_mask, bool *need_reset)
{
    libspdm_context_t *context;
    libspdm_tpm_key_pairs_t *pairs;
    libspdm_tpm_key_pair_t *key;
    libspdm_key_pair_state_t *key_pair_state;
    uint8_t index;
    uint16_t usage;
    bool quote_only[SPDM_MAX_SLOT_COUNT];
    uint8_t current_slot_masks[SPDM_MAX_SLOT_COUNT];

    if (need_reset != NULL) {
        *need_reset = false;
    }
    pairs = libspdm_tpm_get_key_pairs(false);
    if ((pairs == NULL) || (key_pair_id == 0) || (key_pair_id > pairs->count) ||
        (spdm_context == NULL) || (operation != SPDM_SET_KEY_PAIR_INFO_CHANGE_OPERATION)) {
        return false;
    }
    key = &pairs->keys[key_pair_id - 1];
    if (key->quote_only || (desired_key_usage != 0) || (desired_asym_algo != 0) ||
        (desired_pqc_asym_algo != 0) ||
        ((desired_assoc_cert_slot_mask & ~key->configured_slot_mask) != 0)) {
        return false;
    }

    context = spdm_context;
    /* Keep a published authentication key for the negotiated algorithm. */
    if (context->connection_info.multi_key_conn_rsp &&
        !libspdm_tpm_preserves_multi_key_auth(context, pairs, key_pair_id,
                                              desired_assoc_cert_slot_mask)) {
        return false;
    }
    /* With CERT_CAP, slot 0 must keep a signing-key association for DIGESTS. */
    if ((context->local_context.capability.flags & SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_CERT_CAP) != 0) {
        for (index = 0; index < pairs->count; index++) {
            quote_only[index] = pairs->keys[index].quote_only;
            current_slot_masks[index] = libspdm_tpm_get_current_slot_mask(context, &pairs->keys[index],
                                                                          (uint8_t)(index + 1));
        }
        if (!libspdm_tpm_cert_cap_preserves_slot0(quote_only, current_slot_masks, pairs->count,
                                                  (uint8_t)(key_pair_id - 1),
                                                  desired_assoc_cert_slot_mask)) {
            return false;
        }
    }

    if (!libspdm_tpm_get_signing_key_usage(context, key_pair_id,
                                           libspdm_tpm_get_current_slot_mask(context, key, key_pair_id),
                                           &usage)) {
        return false;
    }
    if (pthread_mutex_lock(&m_inventory_lock) != 0) {
        return false;
    }
    key_pair_state = &context->local_context.local_key_pair_state[key_pair_id - 1];
    if (desired_assoc_cert_slot_mask == 0) {
        key_pair_state->saved_key_usage_valid = true;
        key_pair_state->saved_key_usage = usage;
    }
    key_pair_state->update_result_valid = true;
    key_pair_state->update_result_slot_mask = desired_assoc_cert_slot_mask;
    key_pair_state->update_result_key_usage = usage;
    pthread_mutex_unlock(&m_inventory_lock);
    return true;
}

bool libspdm_read_cached_last_set_key_pair_info_request(uint8_t **request, size_t *size)
{
    *request = NULL;
    *size = 0;
    return false;
}

bool libspdm_cache_last_set_key_pair_info_request(const uint8_t *request, size_t size)
{
    return false;
}
#endif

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

#include <base.h>
#include "library/memlib.h"
#include "internal/libspdm_device_secret_lib.h"
#include "internal/libspdm_common_lib.h"
#include "library/spdm_crypt_ext_lib.h"
#include "keys.h"

/* TCG "TPM 2.0 Keys for Device Identity and Attestation" sec. 7.3.2: IAK chains in NV
 * 0x01C90100-0x01C901FF, IDevID chains in 0x01C90200-0x01C902FF. */
#define LIBSPDM_TPM_TCG_DEVID_NV_FIRST 0x01C90100
#define LIBSPDM_TPM_TCG_DEVID_NV_LAST 0x01C902FF
#define LIBSPDM_TPM_TCG_DEVID_MAX_CERTS 16

static bool is_tcg_devid_chain_index(uint32_t index)
{
    return (index >= LIBSPDM_TPM_TCG_DEVID_NV_FIRST) &&
           (index <= LIBSPDM_TPM_TCG_DEVID_NV_LAST);
}

/* An NV index defined larger than its DER data may be filled with 0x00 or 0xFF after it. True if
 * data[used..size) is such filler; data[0..used) must be non-empty. */
static bool is_nv_padding(const uint8_t *data, size_t used, size_t size)
{
    size_t pos;

    if ((used == 0) || (used >= size) || ((data[used] != 0x00) && (data[used] != 0xFF))) {
        return false;
    }
    for (pos = used + 1; pos < size; pos++) {
        if (data[pos] != data[used]) {
            return false;
        }
    }
    return true;
}

/* Read a DER certificate chain ordered Root CA first, leaf last.
 *
 * A TCG DevID index holds the DevID chain without the Root CA certificate, leaf at index 0
 * followed by its issuing intermediates (sec. 7.3.2). The Root CA certificate is read from
 * LIBSPDM_TPM_HANDLE_ROOT_CERT and the chain is reordered to the SPDM order. Only the first
 * NV index of a range is read (no overflow into the next index), and intermediates shared
 * with the IAK chain are not taken from the IAK range. Any other index holds the chain in
 * SPDM order already. The returned buffer is freed with free(). */
static bool read_cert_chain_der(uint32_t index, void **data, size_t *size)
{
    void *devid_chain;
    size_t devid_chain_size;
    void *root_cert;
    size_t root_cert_size;
    const uint8_t *cert[LIBSPDM_TPM_TCG_DEVID_MAX_CERTS];
    size_t cert_size[LIBSPDM_TPM_TCG_DEVID_MAX_CERTS];
    size_t cert_count;
    uint8_t *chain;
    size_t offset;

    if (!is_tcg_devid_chain_index(index)) {
        return libspdm_tpm_read_nv(index, data, size);
    }

    if (!libspdm_tpm_read_nv(index, &devid_chain, &devid_chain_size)) {
        return false;
    }
    if (!libspdm_tpm_read_nv(LIBSPDM_TPM_HANDLE_ROOT_CERT, &root_cert, &root_cert_size)) {
        free(devid_chain);
        return false;
    }
    {
        const uint8_t *root;
        size_t root_size;

        if (!libspdm_x509_get_cert_from_cert_chain(root_cert, root_cert_size, 0, &root,
                                                   &root_size) ||
            ((root_size != root_cert_size) && !is_nv_padding(root_cert, root_size, root_cert_size))) {
            free(root_cert);
            free(devid_chain);
            return false;
        }
        root_cert_size = root_size;
    }

    offset = 0;
    for (cert_count = 0; cert_count < LIBSPDM_TPM_TCG_DEVID_MAX_CERTS; cert_count++) {
        if (!libspdm_x509_get_cert_from_cert_chain(devid_chain, devid_chain_size,
                                                   (int32_t)cert_count, &cert[cert_count],
                                                   &cert_size[cert_count])) {
            break;
        }
        offset += cert_size[cert_count];
    }
    if (is_nv_padding(devid_chain, offset, devid_chain_size)) {
        devid_chain_size = offset;
    }
    if (offset != devid_chain_size) {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR,
                       "TPM DevID certificate chain is invalid or exceeds the certificate limit\n"));
        free(root_cert);
        free(devid_chain);
        return false;
    }

    chain = malloc(root_cert_size + devid_chain_size);
    if ((cert_count == 0) || (chain == NULL)) {
        free(chain);
        free(root_cert);
        free(devid_chain);
        return false;
    }

    libspdm_copy_mem(chain, root_cert_size + devid_chain_size, root_cert, root_cert_size);
    offset = root_cert_size;
    while (cert_count > 0) {
        cert_count--;
        libspdm_copy_mem(chain + offset, root_cert_size + devid_chain_size - offset,
                         cert[cert_count], cert_size[cert_count]);
        offset += cert_size[cert_count];
    }

    free(root_cert);
    free(devid_chain);
    *data = chain;
    *size = offset;
    return true;
}

static bool get_root_certificate_from_chain(uint32_t chain_index, uint32_t base_hash_algo,
                                            uint32_t base_asym_algo, void **data,
                                            size_t *size, void **hash, size_t *hash_size)
{
    bool result;
    void *cert_chain_data;
    size_t cert_chain_size;
    const uint8_t *root_cert;
    size_t root_cert_len;
    spdm_cert_chain_t *cert_chain;
    size_t output_cert_chain_size;
    size_t digest_size;

    if (data == NULL || size == NULL) {
        return false;
    }
    *data = NULL;
    *size = 0;
    if (hash != NULL) {
        *hash = NULL;
    }
    if (hash_size != NULL) {
        *hash_size = 0;
    }

    if (!libspdm_tpm_device_init())
        return false;

    digest_size = libspdm_get_hash_size(base_hash_algo);
    if (digest_size == 0) {
        return false;
    }

    result = read_cert_chain_der(chain_index, &cert_chain_data, &cert_chain_size);
    if (!result)
        return false;

    /* Extract root certificate from chain */
    result = libspdm_x509_get_cert_from_cert_chain(cert_chain_data, cert_chain_size, 0,
                                                   &root_cert, &root_cert_len);
    if (!result) {
        free(cert_chain_data);
        return false;
    }

    /* Create cert chain with just root cert */
    output_cert_chain_size = sizeof(spdm_cert_chain_t) + digest_size + root_cert_len;
    cert_chain = (void *)malloc(output_cert_chain_size);
    if (cert_chain == NULL){
        free(cert_chain_data);
        return false;
    }
    cert_chain->length = (uint32_t)output_cert_chain_size;

    result = libspdm_hash_all(base_hash_algo, root_cert, root_cert_len,
                              (uint8_t *)(cert_chain + 1));
    if (!result){
        free(cert_chain);
        free(cert_chain_data);
        return false;
    }

    libspdm_copy_mem((uint8_t *)cert_chain + sizeof(spdm_cert_chain_t) + digest_size,
                     output_cert_chain_size - (sizeof(spdm_cert_chain_t) + digest_size),
                     root_cert, root_cert_len);

    *data = cert_chain;
    *size = output_cert_chain_size;

    if (hash != NULL)
        *hash = (cert_chain + 1);

    if (hash_size != NULL)
        *hash_size = digest_size;

    free(cert_chain_data);
    return true;
}

static bool get_leaf_certificate_from_chain(uint32_t chain_index, uint32_t base_asym_algo,
                                            void **data, size_t *size)
{
    bool result;
    void *cert_chain_data;
    size_t cert_chain_size;
    const uint8_t *leaf_cert;
    size_t leaf_cert_len;

    if (data == NULL || size == NULL) {
        return false;
    }
    *data = NULL;
    *size = 0;

    if (!libspdm_tpm_device_init())
        return false;

    result = read_cert_chain_der(chain_index, &cert_chain_data, &cert_chain_size);
    if (!result)
        return false;

    /* Extract leaf certificate (last in chain) */
    result = libspdm_x509_get_cert_from_cert_chain(cert_chain_data, cert_chain_size,
                                                   -1, &leaf_cert, &leaf_cert_len);
    if (!result) {
        free(cert_chain_data);
        return false;
    }

    /* Allocate and copy leaf cert */
    *data = malloc(leaf_cert_len);
    if (*data == NULL) {
        free(cert_chain_data);
        return false;
    }

    libspdm_copy_mem(*data, leaf_cert_len, leaf_cert, leaf_cert_len);
    *size = leaf_cert_len;

    free(cert_chain_data);
    return true;
}

static const char *responder_signing_handle_for_slot(uint8_t slot_id)
{
    switch (slot_id) {
#ifdef LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_0
    case 0:
        return LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_0;
#endif
#ifdef LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_1
    case 1:
        return LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_1;
#endif
#ifdef LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_2
    case 2:
        return LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_2;
#endif
#ifdef LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_3
    case 3:
        return LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_3;
#endif
#ifdef LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_4
    case 4:
        return LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_4;
#endif
#ifdef LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_5
    case 5:
        return LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_5;
#endif
#ifdef LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_6
    case 6:
        return LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_6;
#endif
#ifdef LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_7
    case 7:
        return LIBSPDM_TPM_HANDLE_RESPONDER_HANDLE_SLOT_7;
#endif
    default:
        return NULL;
    }
}

static const char *requester_signing_handle_for_slot(uint8_t slot_id)
{
    switch (slot_id) {
#ifdef LIBSPDM_TPM_HANDLE_REQUESTER_HANDLE_SLOT_0
    case 0:
        return LIBSPDM_TPM_HANDLE_REQUESTER_HANDLE_SLOT_0;
#endif
#ifdef LIBSPDM_TPM_HANDLE_REQUESTER_HANDLE_SLOT_1
    case 1:
        return LIBSPDM_TPM_HANDLE_REQUESTER_HANDLE_SLOT_1;
#endif
#ifdef LIBSPDM_TPM_HANDLE_REQUESTER_HANDLE_SLOT_2
    case 2:
        return LIBSPDM_TPM_HANDLE_REQUESTER_HANDLE_SLOT_2;
#endif
#ifdef LIBSPDM_TPM_HANDLE_REQUESTER_HANDLE_SLOT_3
    case 3:
        return LIBSPDM_TPM_HANDLE_REQUESTER_HANDLE_SLOT_3;
#endif
#ifdef LIBSPDM_TPM_HANDLE_REQUESTER_HANDLE_SLOT_4
    case 4:
        return LIBSPDM_TPM_HANDLE_REQUESTER_HANDLE_SLOT_4;
#endif
#ifdef LIBSPDM_TPM_HANDLE_REQUESTER_HANDLE_SLOT_5
    case 5:
        return LIBSPDM_TPM_HANDLE_REQUESTER_HANDLE_SLOT_5;
#endif
#ifdef LIBSPDM_TPM_HANDLE_REQUESTER_HANDLE_SLOT_6
    case 6:
        return LIBSPDM_TPM_HANDLE_REQUESTER_HANDLE_SLOT_6;
#endif
#ifdef LIBSPDM_TPM_HANDLE_REQUESTER_HANDLE_SLOT_7
    case 7:
        return LIBSPDM_TPM_HANDLE_REQUESTER_HANDLE_SLOT_7;
#endif
    default:
        return NULL;
    }
}

static bool leaf_matches_tpm_handle(const char *handle, uint32_t base_asym_algo,
                                    const void *leaf, size_t leaf_size)
{
    void *cert_key;
    void *tpm_key;
    bool matches;

    cert_key = NULL;
    tpm_key = NULL;
    if ((handle == NULL) || !libspdm_tpm_device_init() ||
        !libspdm_asym_get_public_key_from_x509(base_asym_algo, leaf, leaf_size, &cert_key)) {
        return false;
    }
    matches = libspdm_tpm_get_pub_key_handle(handle, &tpm_key) &&
              libspdm_tpm_public_keys_equal(cert_key, tpm_key);
    libspdm_tpm_free_key_context(tpm_key);
    libspdm_asym_free(base_asym_algo, cert_key);
    return matches;
}

/* Traditional authentication checks only this slot's TPM key. */
static bool responder_leaf_matches_slot(uint8_t slot_id, uint32_t base_asym_algo,
                                        const void *leaf, size_t leaf_size)
{
    return leaf_matches_tpm_handle(responder_signing_handle_for_slot(slot_id),
                                   base_asym_algo, leaf, leaf_size);
}

static bool init_certificate_chain_outputs(void **data, size_t *size, void **hash,
                                           size_t *hash_size)
{
    if (data != NULL) {
        *data = NULL;
    }
    if (size != NULL) {
        *size = 0;
    }
    if (hash != NULL) {
        *hash = NULL;
    }
    if (hash_size != NULL) {
        *hash_size = 0;
    }
    return (data != NULL) && (size != NULL);
}

static bool get_certificate_chain_from_der(void *cert, size_t cert_size,
                                           uint32_t base_hash_algo, uint32_t base_asym_algo,
                                           void **data, size_t *size, void **hash,
                                           size_t *hash_size, bool is_requester_cert,
                                           bool is_device_cert_model)
{
    bool result;
    const uint8_t *root_cert;
    size_t root_cert_len;
    spdm_cert_chain_t *cert_chain;
    size_t cert_chain_size;
    size_t digest_size;

    if ((cert == NULL) || (cert_size == 0)) {
        return false;
    }
    digest_size = libspdm_get_hash_size(base_hash_algo);
    if (digest_size == 0) {
        return false;
    }

    cert_chain_size = sizeof(spdm_cert_chain_t) + digest_size + cert_size;
    cert_chain = (void *)malloc(cert_chain_size);
    if (cert_chain == NULL) {
        return false;
    }
    cert_chain->length = (uint32_t)cert_chain_size;
    result = libspdm_verify_cert_chain_data(SPDM_MESSAGE_VERSION_12,
                                            cert, cert_size,
                                            base_asym_algo, 0, base_hash_algo,
                                            is_requester_cert, is_device_cert_model) &&
             libspdm_x509_get_cert_from_cert_chain(cert, cert_size, 0, &root_cert,
                                                   &root_cert_len) &&
             libspdm_hash_all(base_hash_algo, root_cert, root_cert_len,
                              (uint8_t *)(cert_chain + 1));
    if (!result) {
        free(cert_chain);
        return false;
    }

    libspdm_copy_mem((uint8_t *)cert_chain + sizeof(spdm_cert_chain_t) + digest_size,
                     cert_chain_size - (sizeof(spdm_cert_chain_t) + digest_size),
                     cert, cert_size);

    *data = cert_chain;
    *size = cert_chain_size;
    if (hash != NULL) {
        *hash = (cert_chain + 1);
    }
    if (hash_size != NULL) {
        *hash_size = digest_size;
    }
    return true;
}

static bool get_certificate_chain(uint32_t index, uint32_t base_hash_algo, uint32_t base_asym_algo, void **data,
                                  size_t *size, void **hash, size_t *hash_size,
                                  bool is_requester_cert, bool is_device_cert_model)
{
    bool result;
    void *cert;
    size_t cert_size;

    if (!read_cert_chain_der(index, &cert, &cert_size)) {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR, "failed to read nv index %d\n", index));
        return false;
    }
    result = get_certificate_chain_from_der(cert, cert_size, base_hash_algo, base_asym_algo,
                                            data, size, hash, hash_size, is_requester_cert,
                                            is_device_cert_model);
    free(cert);
    return result;
}

bool libspdm_read_requester_root_public_certificate(uint32_t base_hash_algo,
                                                    uint16_t base_asym_algo,
                                                    void **data, size_t *size,
                                                    void **hash,
                                                    size_t *hash_size)
{
    return get_root_certificate_from_chain(LIBSPDM_TPM_HANDLE_REQUESTER_CERTCHAIN_SLOT_0,
                                           base_hash_algo, base_asym_algo, data, size, hash, hash_size);
}

bool libspdm_read_requester_public_certificate_chain(
    uint32_t base_hash_algo, uint16_t req_base_asym_alg, void **data,
    size_t *size, void **hash, size_t *hash_size)
{
    return libspdm_read_requester_public_certificate_chain_per_slot(
        0, base_hash_algo, req_base_asym_alg, data, size, hash, hash_size);
}

bool libspdm_read_requester_public_certificate_chain_per_slot(
    uint8_t slot_id, uint32_t base_hash_algo, uint16_t req_base_asym_alg, void **data,
    size_t *size, void **hash, size_t *hash_size)
{
    static const uint32_t indices[SPDM_MAX_SLOT_COUNT] = LIBSPDM_TPM_REQUESTER_CERTCHAINS_BY_SLOT;

    if (!init_certificate_chain_outputs(data, size, hash, hash_size)) {
        return false;
    }
    if ((slot_id >= SPDM_MAX_SLOT_COUNT) ||
        ((LIBSPDM_TPM_REQUESTER_SUPPORTED_SLOT_MASK & (1u << slot_id)) == 0)) {
        return false;
    }
    if (!get_certificate_chain(indices[slot_id], base_hash_algo, req_base_asym_alg,
                               data, size, hash, hash_size, true, true)) {
        return false;
    }
    /* The slot chain must match the TPM key that signs for that slot. */
    {
        size_t header_size;
        const uint8_t *leaf;
        size_t leaf_size;

        header_size = sizeof(spdm_cert_chain_t) + libspdm_get_hash_size(base_hash_algo);
        if ((*size <= header_size) ||
            !libspdm_x509_get_cert_from_cert_chain((const uint8_t *)*data + header_size,
                                                   *size - header_size, -1, &leaf, &leaf_size) ||
            !leaf_matches_tpm_handle(requester_signing_handle_for_slot(slot_id),
                                     req_base_asym_alg, leaf, leaf_size)) {
            free(*data);
            (void)init_certificate_chain_outputs(data, size, hash, hash_size);
            return false;
        }
    }
    return true;
}

bool libspdm_read_responder_certificate(uint32_t base_asym_algo,
                                        void **data, size_t *size)
{
    if (base_asym_algo == 0) {
        return false;
    }

    if (!get_leaf_certificate_from_chain(LIBSPDM_TPM_HANDLE_RESPONDER_CERTCHAIN_SLOT_0,
                                         base_asym_algo, data, size)) {
        return false;
    }
    if (!responder_leaf_matches_slot(0, base_asym_algo, *data, *size)) {
        free(*data);
        *data = NULL;
        *size = 0;
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR,
                       "slot 0 leaf certificate does not match the TPM signing key\n"));
        return false;
    }
    return true;
}

bool libspdm_read_responder_root_public_certificate(uint32_t base_hash_algo,
                                                    uint32_t base_asym_algo,
                                                    void **data, size_t *size,
                                                    void **hash,
                                                    size_t *hash_size)
{
    return get_root_certificate_from_chain(LIBSPDM_TPM_HANDLE_RESPONDER_CERTCHAIN_SLOT_0,
                                           base_hash_algo, base_asym_algo, data, size, hash, hash_size);
}

bool libspdm_read_responder_public_certificate_chain(
    uint32_t base_hash_algo, uint32_t base_asym_algo, void **data,
    size_t *size, void **hash, size_t *hash_size)
{
    return libspdm_read_responder_public_certificate_chain_per_slot(
        0, base_hash_algo, base_asym_algo, data, size, hash, hash_size);
}

bool libspdm_read_responder_root_public_certificate_slot(uint8_t slot_id,
                                                         uint32_t base_hash_algo,
                                                         uint32_t base_asym_algo,
                                                         void **data, size_t *size,
                                                         void **hash,
                                                         size_t *hash_size)
{
    uint32_t chain_index;

    /* LIBSPDM_TPM_IAK_SLOT_NONE is out of range: such a slot_id is rejected below. */
    if ((LIBSPDM_TPM_IAK_SLOT_ID < SPDM_MAX_SLOT_COUNT) && (slot_id == LIBSPDM_TPM_IAK_SLOT_ID)) {
        return get_root_certificate_from_chain(LIBSPDM_TPM_HANDLE_IAK_CERTCHAIN, base_hash_algo,
                                               base_asym_algo, data, size, hash, hash_size);
    }

    if ((slot_id >= SPDM_MAX_SLOT_COUNT) ||
        ((LIBSPDM_TPM_RESPONDER_SUPPORTED_SLOT_MASK & (1u << slot_id)) == 0)) {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR, "unsupported slot_id %d (supported mask: 0x%x)\n",
                       slot_id, LIBSPDM_TPM_RESPONDER_SUPPORTED_SLOT_MASK));
        return false;
    }

    switch (slot_id) {
#ifdef LIBSPDM_TPM_HANDLE_RESPONDER_CERTCHAIN_SLOT_0
    case 0:
        chain_index = LIBSPDM_TPM_HANDLE_RESPONDER_CERTCHAIN_SLOT_0;
        break;
#endif
#ifdef LIBSPDM_TPM_HANDLE_RESPONDER_CERTCHAIN_SLOT_1
    case 1:
        chain_index = LIBSPDM_TPM_HANDLE_RESPONDER_CERTCHAIN_SLOT_1;
        break;
#endif
#ifdef LIBSPDM_TPM_HANDLE_RESPONDER_CERTCHAIN_SLOT_2
    case 2:
        chain_index = LIBSPDM_TPM_HANDLE_RESPONDER_CERTCHAIN_SLOT_2;
        break;
#endif
#ifdef LIBSPDM_TPM_HANDLE_RESPONDER_CERTCHAIN_SLOT_3
    case 3:
        chain_index = LIBSPDM_TPM_HANDLE_RESPONDER_CERTCHAIN_SLOT_3;
        break;
#endif
#ifdef LIBSPDM_TPM_HANDLE_RESPONDER_CERTCHAIN_SLOT_4
    case 4:
        chain_index = LIBSPDM_TPM_HANDLE_RESPONDER_CERTCHAIN_SLOT_4;
        break;
#endif
#ifdef LIBSPDM_TPM_HANDLE_RESPONDER_CERTCHAIN_SLOT_5
    case 5:
        chain_index = LIBSPDM_TPM_HANDLE_RESPONDER_CERTCHAIN_SLOT_5;
        break;
#endif
#ifdef LIBSPDM_TPM_HANDLE_RESPONDER_CERTCHAIN_SLOT_6
    case 6:
        chain_index = LIBSPDM_TPM_HANDLE_RESPONDER_CERTCHAIN_SLOT_6;
        break;
#endif
#ifdef LIBSPDM_TPM_HANDLE_RESPONDER_CERTCHAIN_SLOT_7
    case 7:
        chain_index = LIBSPDM_TPM_HANDLE_RESPONDER_CERTCHAIN_SLOT_7;
        break;
#endif
    default:
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR, "unsupported slot_id %d\n", slot_id));
        return false;
    }

    return get_root_certificate_from_chain(chain_index, base_hash_algo, base_asym_algo,
                                           data, size, hash, hash_size);
}

/* Certificate chain of the restricted TPM IAK. It is served on LIBSPDM_TPM_IAK_SLOT_ID for
 * GET_CERTIFICATE (and DIGESTS only in multi-key connections). The IAK is a Quote-only key
 * pair, so libspdm_tpm_get_signing_key_handle() returns no handle for it and sign.c never
 * signs with it. The leaf must match the TPM IAK public key and be acceptable for the negotiated
 * BaseAsymAlgo, because a Requester takes the leaf key of every slot with that algorithm. */
static bool read_responder_iak_certificate_chain(
    uint32_t base_hash_algo, uint32_t base_asym_algo,
    void **data, size_t *size, void **hash, size_t *hash_size)
{
    void *cert;
    size_t cert_size;
    const uint8_t *leaf;
    size_t leaf_size;
    void *cert_key;
    void *tpm_key;
    uint32_t iak_asym_algo;
    uint32_t key_pair_algorithm;
    bool result;

    cert_key = NULL;
    tpm_key = NULL;
    iak_asym_algo = 0;
    if (!read_cert_chain_der(LIBSPDM_TPM_HANDLE_IAK_CERTCHAIN, &cert, &cert_size)) {
        return false;
    }
    result = libspdm_x509_get_cert_from_cert_chain(cert, cert_size, -1, &leaf, &leaf_size) &&
             libspdm_tpm_get_public_key_from_cert(leaf, leaf_size, &iak_asym_algo, &cert_key);
    if (!result) {
        free(cert);
        return false;
    }
    key_pair_algorithm = libspdm_tpm_get_key_pair_algorithm(iak_asym_algo);
    if ((key_pair_algorithm == 0) ||
        (key_pair_algorithm != libspdm_tpm_get_key_pair_algorithm(base_asym_algo))) {
        libspdm_asym_free(iak_asym_algo, cert_key);
        free(cert);
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR,
                       "IAK certificate key type does not match the negotiated BaseAsymAlgo\n"));
        return false;
    }
    result = libspdm_tpm_get_pub_key_handle(LIBSPDM_TPM_HANDLE_IAK, &tpm_key) &&
             libspdm_tpm_public_keys_equal(cert_key, tpm_key);
    libspdm_asym_free(iak_asym_algo, cert_key);
    libspdm_tpm_free_key_context(tpm_key);
    if (!result) {
        free(cert);
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR,
                       "IAK certificate does not match the TPM IAK public key\n"));
        return false;
    }
    /* Validate with the negotiated algorithm, matching GET_CERTIFICATE on the Requester. */
    result = get_certificate_chain_from_der(cert, cert_size, base_hash_algo, base_asym_algo,
                                            data, size, hash, hash_size, false, true);
    free(cert);
    return result;
}

uint8_t libspdm_tpm_get_certified_responder_key_pair_id(uint8_t slot_id, uint32_t base_hash_algo,
                                                        uint32_t base_asym_algo,
                                                        const void *chain, size_t chain_size)
{
    size_t header_size;
    const uint8_t *leaf;
    size_t leaf_size;

    header_size = sizeof(spdm_cert_chain_t) + libspdm_get_hash_size(base_hash_algo);
    if ((chain == NULL) || (chain_size <= header_size)) {
        return 0;
    }
    if (!libspdm_x509_get_cert_from_cert_chain((const uint8_t *)chain + header_size,
                                               chain_size - header_size, -1, &leaf, &leaf_size) ||
        !responder_leaf_matches_slot(slot_id, base_asym_algo, leaf, leaf_size)) {
        return 0;
    }
    /* Multi-key KeyPairID comes from inventory. A missing ID is not replaced with 1. */
    return libspdm_tpm_get_responder_auth_key_pair_id(slot_id, base_hash_algo, base_asym_algo);
}

bool libspdm_read_responder_public_certificate_chain_per_slot(
    uint8_t slot_id, uint32_t base_hash_algo, uint32_t base_asym_algo,
    void **data, size_t *size, void **hash, size_t *hash_size)
{
    uint32_t chain_index;

    if (!init_certificate_chain_outputs(data, size, hash, hash_size)) {
        return false;
    }
    /* LIBSPDM_TPM_IAK_SLOT_NONE is out of range: such a slot_id is rejected below. */
    if ((LIBSPDM_TPM_IAK_SLOT_ID < SPDM_MAX_SLOT_COUNT) && (slot_id == LIBSPDM_TPM_IAK_SLOT_ID)) {
        return read_responder_iak_certificate_chain(base_hash_algo, base_asym_algo,
                                                    data, size, hash, hash_size);
    }

    if ((slot_id >= SPDM_MAX_SLOT_COUNT) ||
        ((LIBSPDM_TPM_RESPONDER_SUPPORTED_SLOT_MASK & (1u << slot_id)) == 0)) {
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR, "unsupported slot_id %d (supported mask: 0x%x)\n",
                       slot_id, LIBSPDM_TPM_RESPONDER_SUPPORTED_SLOT_MASK));
        return false;
    }

    switch (slot_id) {
#ifdef LIBSPDM_TPM_HANDLE_RESPONDER_CERTCHAIN_SLOT_0
    case 0:
        chain_index = LIBSPDM_TPM_HANDLE_RESPONDER_CERTCHAIN_SLOT_0;
        break;
#endif
#ifdef LIBSPDM_TPM_HANDLE_RESPONDER_CERTCHAIN_SLOT_1
    case 1:
        chain_index = LIBSPDM_TPM_HANDLE_RESPONDER_CERTCHAIN_SLOT_1;
        break;
#endif
#ifdef LIBSPDM_TPM_HANDLE_RESPONDER_CERTCHAIN_SLOT_2
    case 2:
        chain_index = LIBSPDM_TPM_HANDLE_RESPONDER_CERTCHAIN_SLOT_2;
        break;
#endif
#ifdef LIBSPDM_TPM_HANDLE_RESPONDER_CERTCHAIN_SLOT_3
    case 3:
        chain_index = LIBSPDM_TPM_HANDLE_RESPONDER_CERTCHAIN_SLOT_3;
        break;
#endif
#ifdef LIBSPDM_TPM_HANDLE_RESPONDER_CERTCHAIN_SLOT_4
    case 4:
        chain_index = LIBSPDM_TPM_HANDLE_RESPONDER_CERTCHAIN_SLOT_4;
        break;
#endif
#ifdef LIBSPDM_TPM_HANDLE_RESPONDER_CERTCHAIN_SLOT_5
    case 5:
        chain_index = LIBSPDM_TPM_HANDLE_RESPONDER_CERTCHAIN_SLOT_5;
        break;
#endif
#ifdef LIBSPDM_TPM_HANDLE_RESPONDER_CERTCHAIN_SLOT_6
    case 6:
        chain_index = LIBSPDM_TPM_HANDLE_RESPONDER_CERTCHAIN_SLOT_6;
        break;
#endif
#ifdef LIBSPDM_TPM_HANDLE_RESPONDER_CERTCHAIN_SLOT_7
    case 7:
        chain_index = LIBSPDM_TPM_HANDLE_RESPONDER_CERTCHAIN_SLOT_7;
        break;
#endif
    default:
        LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR, "unsupported slot_id %d\n", slot_id));
        return false;
    }

    if (!get_certificate_chain(chain_index, base_hash_algo, base_asym_algo, data, size, hash,
                               hash_size, false, true)) {
        return false;
    }
    /* Traditional authentication matches this slot's TPM key and does not need inventory. */
    {
        size_t header_size;
        const uint8_t *leaf;
        size_t leaf_size;

        header_size = sizeof(spdm_cert_chain_t) + libspdm_get_hash_size(base_hash_algo);
        if ((*size <= header_size) ||
            !libspdm_x509_get_cert_from_cert_chain((const uint8_t *)*data + header_size,
                                                   *size - header_size, -1, &leaf, &leaf_size) ||
            !responder_leaf_matches_slot(slot_id, base_asym_algo, leaf, leaf_size)) {
            free(*data);
            (void)init_certificate_chain_outputs(data, size, hash, hash_size);
            LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR,
                           "slot %d certificate does not match the TPM signing key\n", slot_id));
            return false;
        }
    }
    return true;
}

/*This alias cert chain is partial, from root CA to device certificate CA.*/
bool libspdm_read_responder_public_certificate_chain_alias_cert_till_dev_cert_ca(
    uint32_t base_hash_algo, uint32_t base_asym_algo, void **data,
    size_t *size, void **hash, size_t *hash_size)
{
    LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR,
                   "libspdm_read_responder_public_certificate_chain_alias_cert_till_dev_cert_ca not yet implemented\n"));
    return false;
}

/*This alias cert chain is entire, from root CA to leaf certificate.*/
bool libspdm_read_responder_public_certificate_chain_alias_cert(
    uint32_t base_hash_algo, uint32_t base_asym_algo, void **data,
    size_t *size, void **hash, size_t *hash_size)
{
    LIBSPDM_DEBUG((LIBSPDM_DEBUG_ERROR,
                   "libspdm_read_responder_public_certificate_chain_alias_cert not yet implemented\n"));
    return false;
}

/**
 *  Copyright Notice:
 *  Copyright 2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

/**
 * TPM PCR measurement profile shared by the TPM device library and the requester-side
 * TPM2_Quote verifier: the PCRs selected by LIBSPDM_TPM_PCR_MASK (default PCR 0..14) are
 * reported as DMTF measurement blocks. PCR n uses measurement index n + 1 (so PCR 0..14 map to
 * index 1..15); the index of an unselected PCR is unused. Index 0x10 (SVN) and 0x11 (HEM)
 * remain available for non-PCR blocks. PCR 15 is not reported yet.
 **/

#ifndef SPDM_TPM_PCR_H
#define SPDM_TPM_PCR_H

#include "hal/base.h"

/* PCRs this profile can report: PCR 0..14. */
#define LIBSPDM_TPM_PCR_COUNT 15

/* Bitmap of the reported PCRs (bit n = PCR n). The build sets it from the LIBSPDM_TPM_PCRS
 * CMake option, for example "0-7;14"; Responder and Requester must use the same value. */
#ifndef LIBSPDM_TPM_PCR_MASK
#define LIBSPDM_TPM_PCR_MASK 0x7FFF
#endif
#if ((LIBSPDM_TPM_PCR_MASK) == 0) || (((LIBSPDM_TPM_PCR_MASK) >> LIBSPDM_TPM_PCR_COUNT) != 0)
#error "LIBSPDM_TPM_PCR_MASK must select at least one of PCR 0..14"
#endif

#define LIBSPDM_TPM_PCR_BIT(pcr) (((LIBSPDM_TPM_PCR_MASK) >> (pcr)) & 1)
/* Number of reported PCRs. */
#define LIBSPDM_TPM_REPORTED_PCR_COUNT \
    (LIBSPDM_TPM_PCR_BIT(0) + LIBSPDM_TPM_PCR_BIT(1) + LIBSPDM_TPM_PCR_BIT(2) + \
     LIBSPDM_TPM_PCR_BIT(3) + LIBSPDM_TPM_PCR_BIT(4) + LIBSPDM_TPM_PCR_BIT(5) + \
     LIBSPDM_TPM_PCR_BIT(6) + LIBSPDM_TPM_PCR_BIT(7) + LIBSPDM_TPM_PCR_BIT(8) + \
     LIBSPDM_TPM_PCR_BIT(9) + LIBSPDM_TPM_PCR_BIT(10) + LIBSPDM_TPM_PCR_BIT(11) + \
     LIBSPDM_TPM_PCR_BIT(12) + LIBSPDM_TPM_PCR_BIT(13) + LIBSPDM_TPM_PCR_BIT(14))

/* True if PCR pcr_index is reported. */
static inline bool libspdm_tpm_is_pcr_reported(uint8_t pcr_index)
{
    return (pcr_index < LIBSPDM_TPM_PCR_COUNT) && (LIBSPDM_TPM_PCR_BIT(pcr_index) != 0);
}

/* PCR n -> measurement index n + 1 for PCR 0..14. */
static inline uint8_t libspdm_tpm_pcr_measurement_index(uint8_t pcr_index)
{
    return (uint8_t)(pcr_index + 1);
}

/* pcr_measurement_indices of this profile for libspdm_tpm_verify_quote_measurement_record().
 * It maps every PCR 0..14; a record only carries the reported ones. */
#define LIBSPDM_TPM_PCR_MEASUREMENT_INDICES \
    {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}

/* Return LIBSPDM_TPM_PCR_COUNT for indices outside this profile or of an unreported PCR. */
static inline uint8_t libspdm_tpm_measurement_pcr_index(uint8_t measurement_index)
{
    if ((measurement_index >= 1) &&
        libspdm_tpm_is_pcr_reported((uint8_t)(measurement_index - 1))) {
        return (uint8_t)(measurement_index - 1);
    }
    return LIBSPDM_TPM_PCR_COUNT;
}

#endif /* SPDM_TPM_PCR_H */

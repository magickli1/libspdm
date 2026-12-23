# LIBSPDM_TPM_PCRS lists the TPM PCRs that the TPM device library reports as MEASUREMENTS blocks
# (PCR n at measurement index n + 1) and attests with the TPM Quote. Entries are PCR numbers or
# ranges, for example "0-14" (the default) or "0-7;14". Responder and Requester must use the same
# list. Sets OUT_MASK to the PCR bitmap (bit n = PCR n) for LIBSPDM_TPM_PCR_MASK.
function(libspdm_tpm_pcr_mask PCRS OUT_MASK)
    set(MASK 0)
    foreach(ENTRY IN LISTS PCRS)
        if(NOT ENTRY MATCHES "^([0-9]+)(-([0-9]+))?$")
            message(FATAL_ERROR
                "LIBSPDM_TPM_PCRS entry '${ENTRY}' is invalid. Use PCR numbers or ranges, e.g. 0-7;14")
        endif()
        set(FIRST ${CMAKE_MATCH_1})
        set(LAST ${CMAKE_MATCH_1})
        if(NOT "${CMAKE_MATCH_3}" STREQUAL "")
            set(LAST ${CMAKE_MATCH_3})
        endif()
        if(FIRST GREATER LAST OR LAST GREATER 14)
            message(FATAL_ERROR
                "LIBSPDM_TPM_PCRS entry '${ENTRY}' is invalid. Valid PCRs are 0..14")
        endif()
        foreach(PCR RANGE ${FIRST} ${LAST})
            math(EXPR MASK "${MASK} | (1 << ${PCR})")
        endforeach()
    endforeach()
    if(MASK EQUAL 0)
        message(FATAL_ERROR "LIBSPDM_TPM_PCRS must select at least one PCR")
    endif()
    set(${OUT_MASK} ${MASK} PARENT_SCOPE)
endfunction()

cmake_minimum_required(VERSION 3.16)

add_executable(test_spdm_tpm)

target_include_directories(test_spdm_tpm
    PRIVATE
        ${LIBSPDM_DIR}/include/hal
        ${LIBSPDM_DIR}/os_stub
        ${LIBSPDM_DIR}/unit_test/include
        ${CMAKE_BINARY_DIR}/os_stub/spdm_device_secret_lib_tpm
        ${LIBSPDM_DIR}/unit_test/spdm_unit_test_common
)

target_sources(test_spdm_tpm
    PRIVATE
        test_spdm_tpm.c
        ${LIBSPDM_DIR}/unit_test/spdm_unit_test_common/support.c
        ${LIBSPDM_DIR}/unit_test/spdm_unit_test_common/algo.c
)

target_link_libraries(test_spdm_tpm
    PRIVATE
        memlib
        debuglib
        spdm_crypt_lib
        cryptlib_${CRYPTO}
        malloclib
        cmockalib
        spdm_device_secret_lib_tpm
        spdm_crypt_ext_lib
        spdm_common_lib
        spdm_secured_message_lib
)

# Wrap TPM I/O across the test executable; the wrappers forward to the real backend
# unless a test enables collection mocking or a key discovery failure.
if(NOT LIBSPDM_TPM_IAK_SLOT_ID STREQUAL "NONE" AND
   CMAKE_SYSTEM_NAME STREQUAL "Linux" AND TOOLCHAIN MATCHES "GCC|CLANG")
    target_sources(test_spdm_tpm PRIVATE
        test_tpm_pcr_collection.c
        ${LIBSPDM_DIR}/os_stub/spdm_device_secret_lib_tpm/meas.c
        ${LIBSPDM_DIR}/os_stub/spdm_device_secret_lib_tpm/key_pair.c)
    target_compile_definitions(test_spdm_tpm PRIVATE LIBSPDM_TPM_COLLECTION_TEST=1)
    set_source_files_properties(
        ${LIBSPDM_DIR}/os_stub/spdm_device_secret_lib_tpm/meas.c
        ${LIBSPDM_DIR}/os_stub/spdm_device_secret_lib_tpm/key_pair.c
        PROPERTIES COMPILE_OPTIONS -fno-lto)
    target_link_options(test_spdm_tpm PRIVATE
        -Wl,--wrap=libspdm_tpm_device_init
        -Wl,--wrap=libspdm_tpm_read_pcrs
        -Wl,--wrap=libspdm_tpm_quote
        -Wl,--wrap=libspdm_tpm_is_restricted_signing_key
        -Wl,--wrap=libspdm_tpm_get_pub_key_handle
        -Wl,--wrap=libspdm_tpm_get_signing_key_algorithms
        -Wl,--wrap=libspdm_x509_get_cert_from_cert_chain
        -Wl,--wrap=libspdm_tpm_get_public_key_from_cert)
endif()

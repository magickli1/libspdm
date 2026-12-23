#!/usr/bin/env bash
#
# Copyright 2026 DMTF. All rights reserved.
# License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
#
# Helper script to launch swtpm, provision required TPM keys/NV/PCRs,
# and execute the libspdm TPM test binary.
#

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIBSPDM_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

TEST_BIN="${1:-${LIBSPDM_ROOT}/build/bin/test_spdm_tpm}"

if [ ! -x "${TEST_BIN}" ]; then
    echo "[ERROR] Test binary not found or not executable: ${TEST_BIN}"
    echo "Usage: $0 [path/to/test_spdm_tpm]"
    exit 1
fi

# Detect openssl modules path for tpm2 provider if not set
if [ -z "${OPENSSL_MODULES}" ]; then
    for mod_path in \
        /usr/lib/$(uname -m)-linux-gnu/ossl-modules \
        /usr/lib64/ossl-modules \
        /usr/lib/ossl-modules \
        /usr/local/lib/ossl-modules \
        /usr/local/lib64/ossl-modules ; do
        if [ -f "${mod_path}/tpm2.so" ]; then
            export OPENSSL_MODULES="${mod_path}"
            break
        fi
    done
fi

# Check if swtpm and tpm2-tools are available
if ! command -v swtpm >/dev/null 2>&1 || ! command -v tpm2_startup >/dev/null 2>&1; then
    echo "[WARN] swtpm or tpm2-tools not installed. Running offline tests only..."
    "${TEST_BIN}"
    exit $?
fi

# Find two adjacent free TCP ports for swtpm (tcti-swtpm uses server_port + 1 for ctrl)
PORTS=$(python3 -c '
import socket
for p in range(2321, 60000):
    try:
        s1 = socket.socket()
        s1.bind(("", p))
        s2 = socket.socket()
        s2.bind(("", p + 1))
        s1.close()
        s2.close()
        print(f"{p} {p+1}")
        break
    except:
        continue
')

SERVER_PORT=$(echo "${PORTS}" | cut -d' ' -f1)
CTRL_PORT=$(echo "${PORTS}" | cut -d' ' -f2)

TPM_DIR=$(mktemp -d -t tpm_test_XXXXXX)
SWTPM_PID=""

cleanup() {
    if [ -n "${SWTPM_PID}" ] && kill -0 "${SWTPM_PID}" 2>/dev/null; then
        kill "${SWTPM_PID}" 2>/dev/null || true
        wait "${SWTPM_PID}" 2>/dev/null || true
    fi
    if [ -n "${TPM_DIR}" ] && [ -d "${TPM_DIR}" ]; then
        rm -rf "${TPM_DIR}"
    fi
}
trap cleanup EXIT INT TERM

echo "[INFO] Starting swtpm on port ${SERVER_PORT} (ctrl: ${CTRL_PORT})..."
swtpm socket \
    --tpmstate dir="${TPM_DIR}" \
    --tpm2 \
    --ctrl type=tcp,port="${CTRL_PORT}" \
    --server type=tcp,port="${SERVER_PORT}" \
    --flags not-need-init &
SWTPM_PID=$!

# Wait briefly for swtpm socket readiness
sleep 0.5

export TPM2TOOLS_TCTI="swtpm:port=${SERVER_PORT}"
export TPM2OPENSSL_TCTI="swtpm:port=${SERVER_PORT}"

echo "[INFO] Initializing TPM simulator..."
tpm2_startup -c

# Locate sample keys
RESP_KEY="${LIBSPDM_ROOT}/unit_test/sample_key/ecp256/end_responder.key"
REQ_KEY="${LIBSPDM_ROOT}/unit_test/sample_key/ecp256/end_requester.key"
RESP_CERT="${LIBSPDM_ROOT}/unit_test/sample_key/ecp256/bundle_responder.certchain.der"
REQ_CERT="${LIBSPDM_ROOT}/unit_test/sample_key/ecp256/bundle_requester.certchain.der"

echo "[INFO] Provisioning primary parent handle 0x81000000..."
tpm2_createprimary -C o -g sha256 -G ecc -c "${TPM_DIR}/parent.ctx"
tpm2_evictcontrol -C o -c "${TPM_DIR}/parent.ctx" 0x81000000
tpm2_flushcontext -t

echo "[INFO] Importing Responder key to 0x81000021..."
tpm2_import -C 0x81000000 -G ecc256:ecdsa -i "${RESP_KEY}" -u "${TPM_DIR}/resp.pub" -r "${TPM_DIR}/resp.priv"
tpm2_flushcontext -t
tpm2_load -C 0x81000000 -u "${TPM_DIR}/resp.pub" -r "${TPM_DIR}/resp.priv" -c "${TPM_DIR}/resp.ctx"
tpm2_evictcontrol -C o -c "${TPM_DIR}/resp.ctx" 0x81000021
# A second persistent handle for the same key exercises inventory deduplication.
tpm2_evictcontrol -C o -c "${TPM_DIR}/resp.ctx" 0x81000022
tpm2_flushcontext -t

# A second requester identity exercises per-slot key and NV selection.
for id in 11 14; do
    case "$id" in
        11) key="$REQ_KEY" ;;
        14) key="${LIBSPDM_ROOT}/unit_test/sample_key/ecp256/end_requester4.key" ;;
    esac
    echo "[INFO] Importing Requester key to 0x810000${id}..."
    tpm2_import -C 0x81000000 -G ecc256:ecdsa -i "$key" -u "${TPM_DIR}/req$id.pub" -r "${TPM_DIR}/req$id.priv"
    tpm2_flushcontext -t
    tpm2_load -C 0x81000000 -u "${TPM_DIR}/req$id.pub" -r "${TPM_DIR}/req$id.priv" -c "${TPM_DIR}/req$id.ctx"
    tpm2_evictcontrol -C o -c "${TPM_DIR}/req$id.ctx" "0x810000${id}"
    tpm2_flushcontext -t
done

echo "[INFO] Provisioning restricted IAK 0x81020001..."
tpm2_createprimary -C e -g sha256 -G ecc256:ecdsa-sha256:null \
    -a 'fixedtpm|fixedparent|sensitivedataorigin|userwithauth|restricted|sign' \
    -c "${TPM_DIR}/iak.ctx"
tpm2_evictcontrol -C o -c "${TPM_DIR}/iak.ctx" 0x81020001
tpm2_flushcontext -t

# Exercise an ECC signing key with a fixed signing hash.
echo "[INFO] Provisioning ECC signing test key 0x81020004..."
tpm2_createprimary -C o -g sha256 -G ecc256:ecdsa-sha256:null \
    -a 'fixedtpm|fixedparent|sensitivedataorigin|userwithauth|sign' -c "${TPM_DIR}/ecc_sign.ctx"
tpm2_evictcontrol -C o -c "${TPM_DIR}/ecc_sign.ctx" 0x81020004
tpm2_flushcontext -t

# Exercise an unrestricted RSA signing key with scheme NULL, as in legacy RSA provisioning.
echo "[INFO] Provisioning RSA signing test key 0x81020005..."
tpm2_createprimary -C o -g sha256 -G rsa2048:null:null \
    -a 'fixedtpm|fixedparent|sensitivedataorigin|userwithauth|sign' -c "${TPM_DIR}/rsa_sign.ctx"
tpm2_evictcontrol -C o -c "${TPM_DIR}/rsa_sign.ctx" 0x81020005
tpm2_flushcontext -t

echo "[INFO] Provisioning Certificate NV Indices (0x1500021, 0x1500011 and 0x1500014)..."
RESP_CERT_SIZE=$(stat -c %s "${RESP_CERT}")
REQ_CERT_SIZE=$(stat -c %s "${REQ_CERT}")

tpm2_nvdefine -C o -s "${RESP_CERT_SIZE}" -a "ownerread|ownerwrite|authread|authwrite|ppread|ppwrite" 0x1500021
tpm2_nvwrite -C o -i "${RESP_CERT}" 0x1500021

tpm2_nvdefine -C o -s "${REQ_CERT_SIZE}" -a "ownerread|ownerwrite|authread|authwrite|ppread|ppwrite" 0x1500011
tpm2_nvwrite -C o -i "${REQ_CERT}" 0x1500011

REQ_CERT4="${LIBSPDM_ROOT}/unit_test/sample_key/ecp256/bundle_requester.certchain4.der"
tpm2_nvdefine -C o -s "$(stat -c %s "$REQ_CERT4")" -a "ownerread|ownerwrite|authread|authwrite|ppread|ppwrite" 0x1500014
tpm2_nvwrite -C o -i "$REQ_CERT4" 0x1500014

# TCG DevID chains store the leaf first and the root in a separate NV index.
CERT_DIR="${LIBSPDM_ROOT}/unit_test/sample_key/ecp256"
echo "[INFO] Issuing a test certificate for the restricted IAK public key..."
tpm2_readpublic -c 0x81020001 -f pem -o "${TPM_DIR}/iak.pub.pem"
cat > "${TPM_DIR}/iak.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=digitalSignature
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
certificatePolicies=2.23.133.11.1.1,2.23.133.11.1.3
EOF
openssl x509 -new -force_pubkey "${TPM_DIR}/iak.pub.pem" \
    -subj '/CN=libspdm swtpm IAK' -CA "$CERT_DIR/inter.cert" -CAkey "$CERT_DIR/inter.key" \
    -set_serial 1001 -days 365 -sha256 -extfile "${TPM_DIR}/iak.ext" \
    -outform DER -out "${TPM_DIR}/iak.cert.der"
cat "${TPM_DIR}/iak.cert.der" "$CERT_DIR/inter.cert.der" > "${TPM_DIR}/iak.der"
cat "$CERT_DIR/end_responder.cert.der" "$CERT_DIR/inter.cert.der" > "${TPM_DIR}/devid.der"
dd if=/dev/zero bs=1 count=16 status=none >> "${TPM_DIR}/devid.der"
cat "$CERT_DIR/ca.cert.der" > "${TPM_DIR}/root.der"
dd if=/dev/zero bs=1 count=16 status=none >> "${TPM_DIR}/root.der"
for entry in 0x01C90100:iak 0x01C90200:devid 0x1500000:root; do
    index=${entry%%:*}
    file="${TPM_DIR}/${entry#*:}.der"
    tpm2_nvdefine -C o -s "$(stat -c %s "$file")" -a "ownerread|ownerwrite|authread|authwrite" "$index"
    tpm2_nvwrite -C o -i "$file" "$index"
done

echo "[INFO] Extending PCRs 0, 1 and 14..."
tpm2_pcrextend 0:sha256=1111111111111111111111111111111111111111111111111111111111111111
tpm2_pcrextend 1:sha256=2222222222222222222222222222222222222222222222222222222222222222
tpm2_pcrextend 14:sha256=3333333333333333333333333333333333333333333333333333333333333333

echo "[INFO] Executing test binary: ${TEST_BIN}..."
"${TEST_BIN}"
TEST_STATUS=$?

if [ "${TEST_STATUS}" -eq 0 ]; then
    echo "[INFO] Re-running identity discovery without the IAK handle..."
    tpm2_evictcontrol -C o -c 0x81020001
    LIBSPDM_TPM_TEST_LEGACY_NO_IAK=1 "${TEST_BIN}"
    TEST_STATUS=$?
fi

if [ "${TEST_STATUS}" -eq 0 ]; then
    echo "[INFO] Re-running slot 0 authentication without the slot 1 signing handle..."
    tpm2_evictcontrol -C o -c 0x81000022
    LIBSPDM_TPM_TEST_LEGACY_NO_SLOT1=1 "${TEST_BIN}"
    TEST_STATUS=$?
fi

if [ "${TEST_STATUS}" -eq 0 ]; then
    echo "[INFO] Re-running slot 0 signing with only TPM2OPENSSL_TCTI..."
    unset TPM2TOOLS_TCTI
    LIBSPDM_TPM_TEST_OPENSSL_TCTI_ONLY=1 "${TEST_BIN}"
    TEST_STATUS=$?
    export TPM2TOOLS_TCTI="swtpm:port=${SERVER_PORT}"
fi

echo "[INFO] Test execution completed with exit code: ${TEST_STATUS}"
exit ${TEST_STATUS}

# TPM Integration Guide for libspdm

This document describes how to use TPM-backed helper APIs with libspdm for secure key handling, measurements, and platform attestation.

---

## CMake Configuration

Configure TPM key handles and certificate chain NV indices at build time. The TPM sample is built
with `CRYPTO=openssl`, `DEVICE=tpm` and `LIBSPDM_TPM_SUPPORT=ON`, and the `LIBSPDM_TPM_*`
variables below have no effect with any other `DEVICE`:

```bash
cmake -B build \
    -DTOOLCHAIN=GCC \
    -DTARGET=Release \
    -DCRYPTO=openssl \
    -DDEVICE=tpm \
    -DLIBSPDM_TPM_SUPPORT=ON \
    -DLIBSPDM_TPM_REQUESTER_SLOT_IDS="0;1" \
    -DLIBSPDM_TPM_REQUESTER_HANDLES="0x81000011;0x81000011" \
    -DLIBSPDM_TPM_REQUESTER_CERTCHAINS="0x1500011;0x1500012" \
    -DLIBSPDM_TPM_RESPONDER_SLOT_IDS="0;1;4" \
    -DLIBSPDM_TPM_RESPONDER_HANDLES="0x81000021;0x81000021;0x81000021" \
    -DLIBSPDM_TPM_RESPONDER_CERTCHAINS="0x1500021;0x1500022;0x1500024"
```

### Configuration Parameters

| Parameter | Description | Format |
|-----------|-------------|--------|
| `LIBSPDM_TPM_REQUESTER_SLOT_IDS` | SPDM requester slot IDs that the following requester handles/certchains map to | Semicolon-separated decimal values, 0..7 |
| `LIBSPDM_TPM_REQUESTER_HANDLES` | TPM persistent key handles for requester | Semicolon-separated hex values |
| `LIBSPDM_TPM_REQUESTER_CERTCHAINS` | NV indices for requester certificate chains | Semicolon-separated hex values |
| `LIBSPDM_TPM_RESPONDER_SLOT_IDS` | SPDM responder slot IDs that the following responder handles/certchains map to | Semicolon-separated decimal values, 0..7 |
| `LIBSPDM_TPM_RESPONDER_HANDLES` | TPM persistent key handles for responder | Semicolon-separated hex values |
| `LIBSPDM_TPM_RESPONDER_CERTCHAINS` | NV indices for responder certificate chains | Semicolon-separated hex values |
| `LIBSPDM_TPM_IAK_SLOT_ID` | Responder slot for the restricted IAK certificate chain. The IAK signs TPM2_Quote only, so this slot must not appear in `LIBSPDM_TPM_RESPONDER_SLOT_IDS`. `NONE` reserves no slot and disables Quote evidence | Decimal value, 1..7, or `NONE` (default `5`) |
| `LIBSPDM_TPM_IAK_HANDLE` | TPM persistent handle of the restricted IAK | Hex value (default `0x81020001`) |
| `LIBSPDM_TPM_IAK_CERTCHAIN` | NV index of the IAK certificate chain | Hex value (default `0x01C90100`) |
| `LIBSPDM_TPM_PCRS` | PCRs reported as measurement blocks and covered by the Quote. Responder and Requester must use the same list | PCR numbers or ranges within 0..14, for example `0-7;14` (default `0-14`) |
| `LIBSPDM_TPM_ROOT_CERT` | Sample NV index of the Root CA certificate (DER) used when assembling SPDM chains | Hex value (default `0x1500000`) |

TCG "TPM 2.0 Keys for Device Identity and Attestation" sec. 7.3.2 Table 4 assigns IAK
certificate chains to NV 0x01C90100-0x01C901FF and IDevID chains to 0x01C90200-0x01C902FF.
TCG recommends placing the leaf at the first index and requires overflow to continue into subsequent indices.
The sample script writes one DER leaf each at `0x01C90100` and `0x01C90200`. The sample
reader reads only that configured NV index, assumes leaf-then-issuer order inside it,
reverses the certificates, and prepends the Root CA from `LIBSPDM_TPM_ROOT_CERT` (default
`0x1500000`, equivalent to `0x01500000`; sample-only, not TCG-assigned) before SPDM wrapping.
TCG stores intermediates shared by the IAK and IDevID chains only in the IAK range. The sample
reader does not merge them into the IDevID chain, so each configured index must hold the
complete chain below the Root CA.
When a configured cert-chain index falls outside those TCG ranges, the reader passes the DER
sequence as stored through to SPDM wrapping.

A Requester must establish trust using a locally provisioned Root CA and set
`LIBSPDM_DATA_PEER_PUBLIC_ROOT_CERT`. In the sample TPM layout that root is stored at
`LIBSPDM_TPM_ROOT_CERT`.

`LIBSPDM_TPM_QUOTE_TCG_VENDOR_ID` is the two-byte VendorID of the sample's vendor-defined
TPM Quote element under `SPDM_REGISTRY_ID_TCG` (default `0x0000` in
`library/spdm_tpm_quote_opaque.h` under `os_stub/include`). `0x0000` is a sample placeholder;
product peers must use the same assigned TCG Vendor ID. The decoder matches that compile-time value; a mismatch is not
recognized as a Quote.

**Note:** The `*_SLOT_IDS`, `*_HANDLES`, and `*_CERTCHAINS` lists are mapped by entry position. For example, `LIBSPDM_TPM_RESPONDER_SLOT_IDS="0;1;4"` maps the first responder handle/certchain pair to slot 0, the second pair to slot 1, and the third pair to slot 4. This supports empty/non-contiguous SPDM slots.

The per-slot certificate chain readers for both Responder and Requester read the NV index
configured for the requested slot. The legacy Requester certificate chain reader uses slot 0.
Signing uses the KeyPairID that libspdm passes to the signing functions, not the certificate
SlotID: KeyPairID 0 selects the handle configured for slot 0; a non-zero KeyPairID indexes
the endpoint key table 1-based and returns NULL when
out of range or when the entry is the quote-only IAK, which is never used for SPDM signing.
This is why the example above, like the default configuration, uses one handle for all
identity slots.

Handles that refer to the same public key share one KeyPairID when their signing scheme and hash
constraints agree. Discovery rejects aliases with conflicting constraints. The restricted IAK
is Quote-only and is never an SPDM authentication key. A TPM usually holds only its manufacturer keys, one IDevID and
one IAK. Such a deployment, unlike the multi-slot example above, configures only slot 0 for
authentication: the IDevID certificate in slot 0 authenticates the Responder, and the IAK
certificate in slot 5 carries the Quote key:

```
-DLIBSPDM_TPM_RESPONDER_SLOT_IDS="0"
-DLIBSPDM_TPM_RESPONDER_HANDLES="0x81020000"
-DLIBSPDM_TPM_RESPONDER_CERTCHAINS="0x01C90200"
```

The Quote profile needs multi-key DIGESTS so that the IAK slot can publish `CertInfo` / `KeyUsage`.
With only the IDevID, the IAK is the second key pair of the negotiated algorithm. As DSP0274
KeyUsageMask provides, its slot sets only `StandardsKeyUse` (bit 14, usage defined by a standard
other than DMTF specifications, here TCG TPM attestation), so it signs Quotes and is never used for
Responder authentication. The TPM certificate reader returns a signing-slot chain only when the
leaf matches the TPM signing key for that slot. Which slots carry authentication certificates is
the integrator's policy. `LIBSPDM_TPM_IAK_SLOT_ID` stays configurable (default 5).

---

## Overview

The TPM integration layer provides:

- Private key protection (keys never leave TPM)
- Public key access for SPDM flows
- PCR reads for measurements
- TPM2_Quote evidence for the PCR measurements, signed by a restricted IAK
- NV storage access for certificates/config

These APIs are designed to plug into libspdm cryptographic and measurement flows.

The TPM device-secret sample writes Quote OpaqueData to a response buffer supplied by the Responder
during measurement collection. The PCR blocks and Quote use the same snapshot and are returned in
one MEASUREMENTS response.

Quote OpaqueData is off by default. Call `libspdm_tpm_set_quote_support(context, true)` so signed
PCR measurements on that context also produce a Quote when OpaqueDataFmt1, a multi-key
connection, and an IAK certificate slot configured for DIGESTS are all in place. The setting
belongs to the TPM device-secret library and is stored on the SPDM context. Ordinary connections
omit the IAK slot and do not emit a Quote. If Quote support is enabled on a multi-key connection
but the IAK slot is not ready, signed PCR collection fails.

### IAK DIGESTS publish steps (multi-key Quote)

The Responder performs these steps. libspdm supplies the TPM certificate reader, KeyPairID
lookup and Quote switch; slot publication stays with the integrator.

1. Provision the restricted IAK handle and its certificate NV index; keep the IAK slot out of
   `LIBSPDM_TPM_RESPONDER_SLOT_IDS`. The IAK then never signs SPDM transcripts: the signing-key
   lookup returns no handle for it, and its `StandardsKeyUse`-only KeyUsageMask rules it out for
   CHALLENGE_AUTH, MEASUREMENTS, KEY_EXCHANGE_RSP and ENDPOINT_INFO.
2. Negotiate SPDM 1.3+ with `MULTI_KEY_CAP` only when slot 0 holds a certified identity
   signing key (see above).
3. On each negotiation, load the IAK chain into the IAK slot when the leaf matches
   `BaseAsymAlgo` and the TPM IAK public key. Include the slot in
   `LIBSPDM_DATA_LOCAL_SUPPORTED_SLOT_MASK`, provision the chain and its KeyPairID, and set
   `CertInfo` to `GenericCert` and `KeyUsage` to `StandardsKeyUse` only. Call
   `libspdm_tpm_set_quote_support(context, true)` once the slot is ready.
4. Multi-key DIGESTS then advertises the IAK for GET_CERTIFICATE / evidence binding. Without
   multi-key, leave the IAK slot empty, so that DIGESTS omits it and Quotes stay off.

---

## Initialization

Before using any TPM functionality, the TPM backend must be initialized.

```c
if (!libspdm_tpm_device_init()) {
    printf("TPM initialization failed\n");
    return -1;
}
```

### What happens internally

- Connects to TPM (hardware or simulator like `swtpm`)
- Initializes TPM context
 
**Must be called **once** during platform initialization.**

---

## Using TPM-backed Keys

### Private Key Handle

```c
void *priv_ctx = NULL;

if (!libspdm_tpm_get_pvt_key_handle("handle:0x81000021", &priv_ctx)) {
    printf("Failed to get private key\n");
    return -1;
}
```

- The key is named as the OpenSSL TPM provider expects, such as `"handle:0x81000021"`.
  The generated `LIBSPDM_TPM_HANDLE_*_HANDLE_SLOT_n` macros have this form.
- Opaque handle
- Used for signing (SPDM `CHALLENGE_AUTH`)

---

### Public Key Handle

```c
void *pub_ctx = NULL;

if (!libspdm_tpm_get_pub_key_handle("handle:0x81000021", &pub_ctx)) {
    printf("Failed to get public key\n");
    return -1;
}
```

The key is named the same way as for the private key handle. Used for certificate and verification
flows.

---

## Reading PCR Values

```c
uint8_t buffer[64];
size_t size = sizeof(buffer);

if (!libspdm_tpm_read_pcr(SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_256, 0, buffer,
                          &size)) {
    printf("Failed to read PCR\n");
    return -1;
}
```

- `hash_algo`: the PCR bank, as an SPDM `MeasurementHashAlgo` value
- `index`: PCR number

To read several PCRs in one consistent snapshot, for example the PCRs that a TPM2_Quote attests:

```c
uint8_t pcrs[] = {0, 1, 7};
uint8_t values[3 * 32];
size_t values_size = sizeof(values);

if (!libspdm_tpm_read_pcrs(SPDM_ALGORITHMS_MEASUREMENT_HASH_ALGO_TPM_ALG_SHA_256, pcrs, 3,
                           values, &values_size)) {
    printf("Failed to read PCRs\n");
    return -1;
}
```

- `pcr_indices`: strictly ascending PCR numbers (0..23)
- `pcr_values`: the digests, concatenated in `pcr_indices` order; with `NULL` the function
  returns the required size in `pcr_values_size`

---

## TPM Quote Evidence for Measurements

PCR snapshots and strict Quote verification support SHA-256, SHA-384, SHA-512
and SM3-256 banks. They reject SHA-3 measurement algorithms because a SHA-2 bank
with the same digest size cannot represent the negotiated SHA-3 bank.

The implementation-defined Quote element has a 6-byte header: `version`, `iak_slot_id`, and
little-endian `attest_size` and `signature_size`. The header is followed by the marshaled
`TPM2B_ATTEST` and `TPMT_SIGNATURE`. The element version is 1.

The TPM sample reports the PCRs of `LIBSPDM_TPM_PCRS` (default PCR 0..14) as measurement blocks
(`os_stub/include/library/spdm_tpm_pcr.h`: PCR n at measurement index n + 1, so index 1..15).
For example, `LIBSPDM_TPM_PCRS="0-3"` reports 4 PCR blocks. The index of a PCR outside the list
is unused, and a Quote covers only listed PCRs. Index 0x10 (SVN) is always a non-PCR block;
index 0x11 (HEM) is reported only at SPDM 1.3+. PCR 15 is not reported yet. At SPDM 1.3+, PCR 6
and 8..14 use `HASH_EXTEND_MEASUREMENT`; before 1.3 those same digests use `MUTABLE_FIRMWARE`
because `0x08` is reserved in DSP0274 1.2. Before SPDM 1.3, HEM is omitted from the total count
and ALL response, and a single-index HEM query is rejected. For a GET_MEASUREMENTS that requests
a signature, when Quote support is enabled, OpaqueDataFmt1 is negotiated, the connection
is multi-key, and the IAK slot is configured for DIGESTS, `libspdm_measurement_collection()`
also produces a TPM2_Quote of the reported PCRs. The IAK certificate is loaded only when its
leaf public key matches both the negotiated `BaseAsymAlgo` and the TPM IAK handle.
Multi-key DIGESTS CertInfo/KeyUsage marks the slot evidence-only; ordinary connections do not
publish an IAK slot or emit a Quote.

1. `libspdm_tpm_read_pcrs()` reads the reported PCRs. TPM2_PCR_Read returns at most eight
   digests per command. A counter change between commands restarts the read. Across multiple
   commands this guarantees a consistent snapshot only when updates to the selected PCRs
   increment `pcrUpdateCounter` (see `TPM_PT_PCR_NO_INCREMENT`). Quote verification checks the
   PCR digest independently and uses the requester nonce for freshness.
2. `libspdm_tpm_quote()` quotes the same PCRs with the restricted IAK
   (`LIBSPDM_TPM_HANDLE_IAK`); the qualifying data is the requester nonce. If
   `libspdm_tpm_is_restricted_signing_key()` does not confirm the IAK, the collection fails and
   the IAK is not added to the key-pair table.
3. `libspdm_tpm_verify_quote_pcrs()` checks the Quote against the snapshot with the IAK public key.
   If a PCR was extended in between, the collection is repeated a bounded number of times and
   then fails, so the measurement record and the Quote always describe the same PCR state.
4. `libspdm_tpm_quote_opaque_encode()` encodes the Quote as one `SPDM_REGISTRY_ID_TCG` element of
   the general opaque data table (OpaqueDataFmt1). The collection gets the response OpaqueData
   buffer directly in the final response by passing the calculated measurement record size to
   `libspdm_get_measurement_collection_opaque_buffer()`, has the TPM write the Quote
   at `LIBSPDM_TPM_QUOTE_OPAQUE_QUOTE_OFFSET`, encodes it in place, and commits it with
   `libspdm_set_measurement_collection_opaque_size()`. libspdm checks the table and sends it
   instead of calling `libspdm_measurement_opaque_data()`.

The Quote is extra evidence: `MEASUREMENTS.Signature` is still made with the SPDM signing key.
The element layout is in `os_stub/include/library/spdm_tpm_quote_opaque.h`.

A Requester verifies the evidence with:

| API | Purpose |
| --- | ------- |
| `libspdm_tpm_quote_opaque_parse()` | One-pass parse of OpaqueData: `ABSENT`, `VALID` (IAK slot + Quote), or `MALFORMED` (malformed table or two Quotes). A TCG element with the Quote vendor ID counts as the Quote only when its body is a well-formed version-1 Quote; other elements are skipped |
| `libspdm_tpm_verify_quote_measurement_record()` | Verify the Quote signature, nonce and PCR blocks. The caller passes `pcr_measurement_indices` (PCR n maps to that measurement index, or 0 if not reported); `LIBSPDM_TPM_PCR_MEASUREMENT_INDICES` is the TPM sample profile |
| `libspdm_tpm_verify_quote_pcrs()` | Verify a Quote against a known PCR list and values. The caller must establish that the signing key is restricted, for example through `tcg-cap-verifiedTPMRestricted`. |
| `libspdm_tpm_get_cert_device_identity()` | Extract the TCG TPM hardware identity and certificatePolicies bitmask (`LIBSPDM_TPM_CERT_POLICY_*`) from a certificate with valid TPM protection policies. Callers authenticate the chains and apply role checks (IAK restricted, IDevID not) when binding identities |
| `libspdm_tpm_get_public_key_from_cert()` | Extract an RSA or NIST EC public key and a compatible SPDM algorithm identifier from a DER certificate, independently of negotiation; certificate authentication remains the caller's responsibility |

Which slots to trust and how to compare the certificate identities is verifier policy, left to the
caller. `libspdm_tpm_get_pub_key_handle()` returns the public part of a TPM key handle as a
software key, for example to verify a Quote locally.

### Scope and limitations

- TPM-backed SPDM authentication, IAK certificate provisioning, and Quote verification in this
  flow support RSA and NIST EC keys. RSA identity keys may use RSASSA or RSAPSS.
- The Quote covers PCR blocks only (the PCRs of `LIBSPDM_TPM_PCRS`). SVN, HEM, manifest and
  device-mode blocks are covered by `MEASUREMENTS.Signature` alone.
- Only a signed GET_MEASUREMENTS carries a Quote, because the requester nonce is its qualifying
  data. When several requests share one signature (unsigned requests followed by a signed one),
  the unsigned PCR blocks carry no Quote. A verifier that needs TPM evidence for every PCR
  requests all measurements in one signed GET_MEASUREMENTS.
- The signing slot must be a certificate slot (0..7). SlotID 0xF (a provisioned raw public key)
  has no certificate to bind to the IAK certificate, so it cannot carry Quote evidence.
- The Quote element layout is implementation-defined. `LIBSPDM_TPM_QUOTE_TCG_VENDOR_ID` defaults
  to the sample value 0x0000; a deployment sets its own vendor ID, and both peers must use the
  same value. Other TCG elements are skipped, even with the same vendor ID.
- `libspdm_tpm_get_cert_device_identity()` requires `LIBSPDM_CERT_PARSE_SUPPORT`. It accepts
  `tcg-cap-verifiedTPMRestricted` together with
  `tcg-cap-verifiedTPMFixed`, since an IAK is a fixedTPM restricted key. It rejects Restricted
  together with `tcg-cap-intendedUseDevID`, and repeated TCG policies.
- The device library discovers its key pairs (type, AlgorithmIdentifier and allowed schemes of
  each configured persistent key, then the IAK) once per process, with bounded retries, so
  TotalKeyPairs and the KeyPairIDs stay fixed across connections. Discovery fails if a configured
  signing handle is still unavailable after those retries. A missing IAK leaves identity
  authentication available and keeps Quote evidence off.
  Restart the Responder after provisioning or reprovisioning a key at a configured handle. Until
  then KEY_PAIR_INFO reports the earlier inventory, and a slot whose certificate no longer
  matches the TPM key is not published.
- For SET_KEY_PAIR_INFO, the TPM device library caches the updated certificate slot mask and
  key usage for the requesting context. The Responder reads this result back once and updates
  its context. Subsequent reads use the updated certificate slot information.
- `LIBSPDM_MEAS_COLLECTION_OPAQUE_SUPPORT` (on with `LIBSPDM_TPM_SUPPORT` and MEAS_CAP, or with
  the CMake option of the same name) lets the collector write OpaqueData directly into the
  response. The record size declared when requesting the buffer must match the final record size.

---

## Reading TPM NV Storage

```c
void *nv_data = NULL;
size_t nv_size = 0;

if (!libspdm_tpm_read_nv(0x1500021, &nv_data, &nv_size)) {
    printf("Failed to read NV index\n");
    return -1;
}

/* Use nv_data, then release it. */
free(nv_data);
```

Used for certificates and persistent data. The function allocates the returned buffer, which the
caller frees with `free()`. The sample reads certificate chains from the NV indices that the build
generates as `LIBSPDM_TPM_HANDLE_*_CERTCHAIN_SLOT_n`.

---

## SPDM Mapping

| SPDM Operation   | TPM API                          |
| ---------------- | -------------------------------- |
| `CERTIFICATE`    | `libspdm_tpm_read_nv` (IAK chain on `LIBSPDM_TPM_IAK_SLOT_ID`) |
| `CHALLENGE_AUTH` | `libspdm_tpm_get_pvt_key_handle` |
| `MEASUREMENTS`   | `libspdm_tpm_read_pcrs`; OpaqueData: `libspdm_tpm_quote` |
| `KEY_EXCHANGE`   | TPM-backed keys                  |

---

## Testing with spdm-emu + swtpm

Test TPM-backed libspdm integration with the official SPDM emulator:

[SPDM-EMU DOCS](https://github.com/DMTF/spdm-emu/blob/main/doc/)

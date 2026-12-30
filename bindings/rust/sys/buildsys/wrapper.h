/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Declarations read by bindgen and by the native layout check. */
#include <tiny_crypto/tiny_crypto.h>
#include <tiny_crypto/aes_dynamic.h>
#include <aes_bindings_internal.h>
#include <aes_tag_internal.h>
#if TC_CMS_NEEDS_VERIFY
#include <cms_signer_internal.h>
#endif
#if TC_ENABLE_DER && (TC_DER_OPERATIONS & TC_DER_OP_RSA_KEY_SIGNATURE_CHECK)
#include <pki_key_internal.h>
#endif
#if TC_ENABLE_PIV_SECURITY_AUTHENTICATION || \
    (TC_ENABLE_LDS && (TC_LDS_HASH_CHECK_ALGORITHMS || (TC_LDS_OPERATIONS & TC_LDS_OP_HASH_FIND)))
#include <lds_internal.h>
#endif
#if TC_ENABLE_PIV_SM_APDU
#include <piv_sm_apdu_internal.h>
enum tc_rust_piv_sm_sizes {
    TC_RUST_PIV_SM_KEY_RESPONSE = TC_PIV_SM_KEY_RESPONSE_BYTES,
    TC_RUST_PIV_SM_COMMAND_SCRATCH = TC_PIV_SM_COMMAND_DATA_BYTES(TC_PIV_COMMAND_MAX_NC)
};
#endif
#if TC_PIV_COMMAND_NEEDS_LINK
#include <piv_link_internal.h>
enum tc_rust_piv_sizes { TC_RUST_PIV_EXTENDED_SCRATCH = TC_PIV_EXTENDED_SCRATCH_BYTES };
#endif
#if TC_PIV_NEEDS_KEY_PROOF
#include <piv_key_proof_internal.h>
#endif
#if TC_PIV_NEEDS_CMS
#include <piv_cms_internal.h>
#endif
#if TC_PIV_NEEDS_SECURITY
#include <piv_security_internal.h>
#endif
#if TC_PIV_NEEDS_INVENTORY
#include <piv_inventory_internal.h>
#endif
#if TC_ENABLE_PIV_VCI
#include <piv_vci_internal.h>
enum tc_rust_piv_vci_sizes { TC_RUST_PIV_VCI_DISCOVERY_RESPONSE = TC_PIV_DISCOVERY_RESPONSE_BYTES };
#endif
#if TC_CCL_SELECTED(SNAPSHOT)
#include <twic_ccl_internal.h>
#endif
#if (TC_ENABLE_X509_TIME && TC_X509_TIME_OPERATIONS) || TC_X509_NEEDS_PATH || TC_PIV_NEEDS_KEY_PROOF
#include <x509_time_internal.h>
#endif
#if (TC_X509_SIG_SELECTED(CERTIFICATE) && !TC_X509_EXPOSE_CERTIFICATE_READ) || TC_ENABLE_X509_ANCHOR_CONVERSION || TC_PIV_CVC_VERIFY_STANDALONE
#include <x509_reader_internal.h>
#endif
#if TC_X509_NEEDS_ANCHOR_CONTROLS || TC_X509_NEEDS_PATH_WORKSPACE
#include <tiny_crypto/x509_path.h>
#endif
#if TC_ENABLE_X509_OCSP_VERIFY || TC_CMS_NEEDS_SIGNER_PATH
#include <x509_store_internal.h>
#endif
#if TC_ENABLE_X509_REVOCATION_COVERAGE
#include <x509_revocation_coverage_internal.h>
#include <x509_search_budget_internal.h>
#endif
#if TC_VALIDATION_NEEDS_WORKSPACE
enum tc_rust_validation_sizes {
    TC_RUST_VALIDATION_MICRO_ARENA_BYTES = TC_VALIDATION_ARENA_BYTES_OF(TC_VALIDATION_MICRO_CAPACITY),
    TC_RUST_VALIDATION_MINI_ARENA_BYTES = TC_VALIDATION_ARENA_BYTES_OF(TC_VALIDATION_MINI_CAPACITY),
    TC_RUST_VALIDATION_DESKTOP_ARENA_BYTES =
        TC_VALIDATION_ARENA_BYTES_OF(TC_VALIDATION_DESKTOP_CAPACITY),
};
#endif
#if TC_PIV_ENABLE_CATALOG_ACCESS
#include <piv_catalog_internal.h>
#endif
#if TC_ENABLE_PIV_CHUID_AUTHENTICATION
#include <piv_chuid_authentication_internal.h>
#endif
#if TC_ENABLE_PIV_CVC_SIGNER_AUTHENTICATION
#include <piv_cvc_signer_internal.h>
#endif
#if TC_ENABLE_X509_NATIVE_PROVIDER && TC_X509_NATIVE_OPERATIONS
enum tc_rust_x509_sizes {
    TC_RUST_X509_RSA_WORKSPACE_WORDS = (TC_X509_NATIVE_RSA_VERIFY_WIDTHS & 32) ? TC_RSA_VERIFY_WORKSPACE_WORDS(8192)
        : (TC_X509_NATIVE_RSA_VERIFY_WIDTHS & 8) ? TC_RSA_VERIFY_WORKSPACE_WORDS(4096)
        : (TC_X509_NATIVE_RSA_VERIFY_WIDTHS & 4) ? TC_RSA_VERIFY_WORKSPACE_WORDS(3072)
        : (TC_X509_NATIVE_RSA_VERIFY_WIDTHS & 2) ? TC_RSA_VERIFY_WORKSPACE_WORDS(2048)
        : (TC_X509_NATIVE_RSA_VERIFY_WIDTHS & 1) ? TC_RSA_VERIFY_WORKSPACE_WORDS(1024) : 0,
};
#endif
#include <des_bindings_internal.h>
#if TC_ENABLE_AES
#define TC_RUST_TUNING_SBOX TC_AES_SBOX_MODE
#endif
#if TC_ENABLE_DES || TC_SCP_TDEA_CORE
#define TC_RUST_TUNING_DES_SBOX TC_DES_SBOX_MODE
#define TC_RUST_TUNING_DES_KEYS TC_DES_CONTEXT_MAX_KEYS
#endif
#if TC_AES_ENABLE_GCM
#include <aes_ghash_internal.h>
#define TC_RUST_TUNING_GHASH TC_AES_GCM_GHASH_EFFECTIVE_MODE
#endif
#if TC_ENABLE_EC
#include <tiny_crypto/ec.h>
#define TC_RUST_TUNING_EC_BITS TC_EC_WORD_BITS
#endif
#define TC_RUST_RSA_WORDS(operation, width) \
    TC_RSA_##operation##_##width##_WORDS = TC_RSA_##operation##_WORKSPACE_WORDS(width),
#if TC_RSA_RAW_PUBLIC_MASK
enum tc_rust_rsa_raw_public_words {
    TC_RUST_RSA_WIDTHS(TC_RUST_RSA_WORDS, RAW_PUBLIC)
};
#endif
#if TC_RSA_RAW_PRIVATE_MASK
enum tc_rust_rsa_raw_private_words {
    TC_RUST_RSA_WIDTHS(TC_RUST_RSA_WORDS, RAW_PRIVATE)
};
#endif
#if TC_RSA_KEY_INSPECTION_MASK
#define TC_RUST_RSA_CRT_WORK(operation, width) \
    TC_RSA_##operation##_CRT_##width##_WORK = TC_RSA_##operation##_CRT_WORK((width) / 8u),
enum tc_rust_rsa_inspection_values {
    TC_RUST_RSA_WIDTHS(TC_RUST_RSA_WORDS, CRT)
    TC_RUST_RSA_WIDTHS(TC_RUST_RSA_WORDS, VALIDATE)
    TC_RUST_RSA_WIDTHS(TC_RUST_RSA_CRT_WORK, VALIDATE)
    TC_RUST_RSA_WIDTHS(TC_RUST_RSA_CRT_WORK, DERIVE)
};
#undef TC_RUST_RSA_CRT_WORK
#endif
#if TC_RSA_PREPARE_PUBLIC_MASK
#define TC_RUST_RSA_PREPARE(operation, width) \
    TC_RSA_PREPARE_##width##_##operation = TC_RSA_PREPARE_##operation(width),
enum tc_rust_rsa_prepare_values {
    TC_RUST_RSA_WIDTHS(TC_RUST_RSA_PREPARE, CACHE_WORDS)
    TC_RUST_RSA_WIDTHS(TC_RUST_RSA_PREPARE, WORKSPACE_WORDS)
    TC_RUST_RSA_WIDTHS(TC_RUST_RSA_PREPARE, WORK)
};
#undef TC_RUST_RSA_PREPARE
#endif
#if TC_RSA_PSS_MASK || TC_RSA_OAEP_MASK
#define TC_RUST_RSA_BYTES(operation, width) TC_RSA_##width##_BYTES = (width) / 8u,
enum tc_rust_rsa_modulus_bytes {
    TC_RUST_RSA_WIDTHS(TC_RUST_RSA_BYTES, MODULUS)
};
#undef TC_RUST_RSA_BYTES
#endif
#if TC_RSA_VERIFY_MASK
enum tc_rust_rsa_verify_words {
    TC_RUST_RSA_WIDTHS(TC_RUST_RSA_WORDS, VERIFY)
};
#endif
#if TC_RSA_SIGN_MASK
enum tc_rust_rsa_sign_words {
    TC_RUST_RSA_WIDTHS(TC_RUST_RSA_WORDS, SIGN)
};
#endif
#if TC_RSA_OAEP_MASK
enum tc_rust_rsa_oaep_overhead {
    TC_RSA_OAEP_SHA1_OVERHEAD = TC_RSA_OAEP_OVERHEAD(TC_SHA1_DIGESTLEN),
    TC_RSA_OAEP_SHA224_OVERHEAD = TC_RSA_OAEP_OVERHEAD(TC_SHA224_DIGESTLEN),
    TC_RSA_OAEP_SHA256_OVERHEAD = TC_RSA_OAEP_OVERHEAD(TC_SHA256_DIGESTLEN),
    TC_RSA_OAEP_SHA384_OVERHEAD = TC_RSA_OAEP_OVERHEAD(TC_SHA384_DIGESTLEN),
    TC_RSA_OAEP_SHA512_OVERHEAD = TC_RSA_OAEP_OVERHEAD(TC_SHA512_DIGESTLEN),
};
enum tc_rust_rsa_oaep_words {
    TC_RUST_RSA_WIDTHS(TC_RUST_RSA_WORDS, ENCRYPT)
    TC_RUST_RSA_WIDTHS(TC_RUST_RSA_WORDS, DECRYPT)
};
#endif
#undef TC_RUST_RSA_WIDTHS
#undef TC_RUST_RSA_WORDS

/* Macros built from casts or sizeof, which bindgen cannot evaluate. The
 * binding names drop the TC_RUST_CONST_ prefix. tests/rust/check_constants.py
 * reports a public constant that is missing here. */
#ifdef TC_AES_GCM_MAX_PLAINTEXT_BYTES
static const uint64_t TC_RUST_CONST_AES_GCM_MAX_PLAINTEXT_BYTES = TC_AES_GCM_MAX_PLAINTEXT_BYTES;
#endif
#ifdef TC_AES_GCM_SHORT_TAG4_MAX_PACKET
static const uint64_t TC_RUST_CONST_AES_GCM_SHORT_TAG4_MAX_PACKET = TC_AES_GCM_SHORT_TAG4_MAX_PACKET;
#endif
#ifdef TC_AES_GCM_SHORT_TAG8_MAX_PACKET
static const uint64_t TC_RUST_CONST_AES_GCM_SHORT_TAG8_MAX_PACKET = TC_AES_GCM_SHORT_TAG8_MAX_PACKET;
#endif
#ifdef TC_AES_KW_MAX_KEY_DATA_BYTES
static const uint64_t TC_RUST_CONST_AES_KW_MAX_KEY_DATA_BYTES = TC_AES_KW_MAX_KEY_DATA_BYTES;
#endif
#ifdef TC_AES_KW_MAX_WRAPPED_BYTES
static const uint64_t TC_RUST_CONST_AES_KW_MAX_WRAPPED_BYTES = TC_AES_KW_MAX_WRAPPED_BYTES;
#endif
#ifdef TC_AES_KWP_MAX_KEY_DATA_BYTES
static const uint64_t TC_RUST_CONST_AES_KWP_MAX_KEY_DATA_BYTES = TC_AES_KWP_MAX_KEY_DATA_BYTES;
#endif
#ifdef TC_AES_KWP_MAX_WRAPPED_BYTES
static const uint64_t TC_RUST_CONST_AES_KWP_MAX_WRAPPED_BYTES = TC_AES_KWP_MAX_WRAPPED_BYTES;
#endif
#ifdef TC_CRC32_INIT
static const uint32_t TC_RUST_CONST_CRC32_INIT = TC_CRC32_INIT;
#endif
#ifdef TC_CRC16_ISO14443A_INIT
static const uint16_t TC_RUST_CONST_CRC16_ISO14443A_INIT = TC_CRC16_ISO14443A_INIT;
#endif
#ifdef TC_CRC16_ISO14443B_INIT
static const uint16_t TC_RUST_CONST_CRC16_ISO14443B_INIT = TC_CRC16_ISO14443B_INIT;
#endif
#ifdef TC_DRBG_MAX_RESEED_INTERVAL
static const uint64_t TC_RUST_CONST_DRBG_MAX_RESEED_INTERVAL = TC_DRBG_MAX_RESEED_INTERVAL;
#endif
#ifdef TC_PIV_COMMAND_MAX_NC
static const size_t TC_RUST_CONST_PIV_COMMAND_MAX_NC = TC_PIV_COMMAND_MAX_NC;
#endif
#ifdef TC_PIV_EXTENDED_SCRATCH_BYTES
static const size_t TC_RUST_CONST_PIV_EXTENDED_SCRATCH_BYTES = TC_PIV_EXTENDED_SCRATCH_BYTES;
#endif
#ifdef TC_PIV_KEY_PROOF_REQUEST_BYTES
static const size_t TC_RUST_CONST_PIV_KEY_PROOF_REQUEST_BYTES = TC_PIV_KEY_PROOF_REQUEST_BYTES;
#endif
#ifdef TC_PIV_KEY_PROOF_SIGNATURE_BYTES
static const size_t TC_RUST_CONST_PIV_KEY_PROOF_SIGNATURE_BYTES = TC_PIV_KEY_PROOF_SIGNATURE_BYTES;
#endif
#ifdef TC_PIV_KEY_PROOF_RESPONSE_BYTES
static const size_t TC_RUST_CONST_PIV_KEY_PROOF_RESPONSE_BYTES = TC_PIV_KEY_PROOF_RESPONSE_BYTES;
#endif
#ifdef TC_PIV_DISCOVERY_RESPONSE_BYTES
static const size_t TC_RUST_CONST_PIV_DISCOVERY_RESPONSE_BYTES = TC_PIV_DISCOVERY_RESPONSE_BYTES;
#endif
#ifdef TC_TLV_HEADER_BYTES
static const size_t TC_RUST_CONST_TLV_HEADER_BYTES = TC_TLV_HEADER_BYTES;
#endif

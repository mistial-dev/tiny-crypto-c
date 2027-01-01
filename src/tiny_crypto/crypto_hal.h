/* SPDX-FileCopyrightText: The CORE Group
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* Optional platform acceleration hooks.
 * Contracts: docs/api.md. Consumer setup: docs/hardware-acceleration.md. */
#ifndef TINY_CRYPTO_CRYPTO_HAL_H_
#define TINY_CRYPTO_CRYPTO_HAL_H_

#include <tiny_crypto/common.h>

#ifdef __cplusplus
extern "C" {
#endif

#if TC_ENABLE_AES && TC_AES_HARDWARE_DECRYPT_BLOCK
/* Same key and fallback contract as the encrypt-block hook below. */
TC_status TC_crypto_hal_aes_decrypt_block(const uint8_t* key, size_t key_bytes, uint8_t block[16]);
#endif

#if TC_AES_HARDWARE_CCM
/* UNSUPPORTED must leave both outputs unchanged. Failure may change text
 * output, which the caller clears. A tag mismatch returns TC_MISMATCH. */
TC_status TC_crypto_hal_aes_ccm_seal(TC_bytes key, TC_bytes nonce, TC_bytes aad, TC_bytes plaintext,
                                     TC_buffer ciphertext, TC_buffer tag);
TC_status TC_crypto_hal_aes_ccm_open(TC_bytes key, TC_bytes nonce, TC_bytes aad,
                                     TC_bytes ciphertext, TC_bytes tag, TC_buffer plaintext);
#endif

#if TC_EC_HARDWARE_ECDH
/* Raw uncompressed public key includes the 0x04 prefix. The output holds
 * the curve's X coordinate. The library passes a private scalar in [1, n - 1]
 * and a public key on the curve. UNSUPPORTED leaves output unchanged. Any
 * other status besides TC_OK and TC_MISMATCH is reported as a failure. */
TC_status TC_crypto_hal_ecdh(TC_EC_curve curve, TC_bytes private_key, TC_bytes peer_public_key,
                             uint8_t* secret);
#endif
#if TC_EC_HARDWARE_ECDSA_VERIFY
/* Signature is fixed-width r || s and the library passes a public key on the
 * curve. The adapter rejects r or s outside [1, n - 1]. Invalid signatures
 * return TC_MISMATCH. */
TC_status TC_crypto_hal_ecdsa_verify(TC_EC_curve curve, TC_bytes public_key, TC_bytes digest,
                                     TC_bytes signature);
#endif

#if TC_ENABLE_SHA512 && TC_SHA512_HARDWARE_DIGEST
/* One-shot SHA-512. UNSUPPORTED leaves digest unchanged. */
TC_status TC_crypto_hal_sha512_digest(TC_bytes data, uint8_t digest[64]);
#endif

#if TC_HMAC_SHA256_HARDWARE_DIGEST
/* One-shot HMAC. UNSUPPORTED must leave tag unchanged. */
TC_status TC_crypto_hal_hmac_sha256(TC_bytes key, TC_bytes message, uint8_t tag[32]);
#endif
#if TC_HMAC_SHA512_HARDWARE_DIGEST
TC_status TC_crypto_hal_hmac_sha512(TC_bytes key, TC_bytes message, uint8_t tag[64]);
#endif

#if TC_ENABLE_SHA256 && TC_SHA256_HARDWARE_DIGEST
/* One-shot only. UNSUPPORTED must leave digest unchanged; other failures
 * cannot be retried in software. The caller may overlap data and digest. */
TC_status TC_crypto_hal_sha256_digest(TC_bytes data, uint8_t digest[32]);
#endif

#if TC_ENABLE_AES && TC_AES_HARDWARE_BLOCK
/* Optional platform hook for one AES block. key is the original key, stored
 * at the start of the expanded schedule, and key_bytes is 16, 24 or 32.
 * TC_RESULT_UNSUPPORTED means no write occurred and permits software fallback.
 * Other failures may have changed block; the AES caller wipes its output.
 * The platform must serialize access to its crypto engine and release it on
 * every return path. The key and block are borrowed for this call only. */
TC_status TC_crypto_hal_aes_encrypt_block(const uint8_t* key, size_t key_bytes, uint8_t block[16]);
#endif

#if TC_ENABLE_AES && TC_AES_HARDWARE_CBC_ENCRYPT
/* CBC processes a complete block-multiple in place and advances iv to the
 * final ciphertext block. UNSUPPORTED must leave both buffers unchanged. */
TC_status TC_crypto_hal_aes_cbc_encrypt(const uint8_t* key, size_t key_bytes, uint8_t iv[16],
                                        uint8_t* blocks, size_t length);
#endif

#if TC_ENABLE_AES && TC_AES_HARDWARE_CBC_MAC
/* CBC-MAC absorbs complete blocks without changing the input. On success mac
 * becomes the last chaining block. UNSUPPORTED leaves mac unchanged. */
TC_status TC_crypto_hal_aes_cbc_mac_update(const uint8_t* key, size_t key_bytes, uint8_t mac[16],
                                           const uint8_t* blocks, size_t length);
#endif

#ifdef __cplusplus
}
#endif
#endif

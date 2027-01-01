/* SPDX-FileCopyrightText: The CORE Group
 * SPDX-License-Identifier: GPL-2.0-or-later
 * nRF52840 CryptoCell adapter using the Nordic nrf_crypto SDK. */
#if defined(_MSC_VER)
#include <intrin.h>
#endif
#include "cc310.h"
#include <tiny_crypto/crypto_hal.h>
#if TC_ENABLE_AES && (TC_AES_HARDWARE_BLOCK || TC_AES_HARDWARE_DECRYPT_BLOCK ||                    \
                      TC_AES_HARDWARE_CBC_ENCRYPT || TC_AES_HARDWARE_CBC_MAC)
#include <nrf_crypto_aes.h>
#endif
#if (TC_ENABLE_SHA256 && TC_SHA256_HARDWARE_DIGEST) ||                                             \
    (TC_ENABLE_SHA512 && TC_SHA512_HARDWARE_DIGEST)
#include <nrf_crypto_hash.h>
#endif
#include <nrf_crypto_rng.h>
#if TC_HMAC_SHA256_HARDWARE_DIGEST || TC_HMAC_SHA512_HARDWARE_DIGEST
#include <nrf_crypto_hmac.h>
#endif
#if TC_AES_HARDWARE_CCM
#include <nrf_crypto_aead.h>
#include <drivers/nrfx_common.h>
#endif
#if TC_AES_HARDWARE_CCM || TC_EC_HARDWARE_ECDH || TC_EC_HARDWARE_ECDSA_VERIFY
#include <nrf_crypto_error.h>
#endif
#include <string.h>
#if TC_EC_HARDWARE_ECDH || TC_EC_HARDWARE_ECDSA_VERIFY
#include <nrf_crypto_ecc.h>
#include <nrf_crypto_ecdh.h>
#include <nrf_crypto_ecdsa.h>
#endif

#define TC_CC310_CHUNK 128u

#if TC_EC_HARDWARE_ECDH || TC_EC_HARDWARE_ECDSA_VERIFY
static struct {
  nrf_crypto_ecc_public_key_t public_object;
  uint8_t public_ram[132];
#if TC_EC_HARDWARE_ECDH
  nrf_crypto_ecc_private_key_t private_object;
  uint8_t private_ram[66], result_ram[66];
#endif
#if TC_EC_HARDWARE_ECDSA_VERIFY
  uint8_t digest_ram[66], signature_ram[132];
#endif
  union {
#if TC_EC_HARDWARE_ECDH
    nrf_crypto_ecdh_context_t ecdh;
#endif
#if TC_EC_HARDWARE_ECDSA_VERIFY
    nrf_crypto_ecdsa_verify_context_t verify;
#endif
  } context;
} ec_scratch;
/* The firmware builds with GCC. MSVC compiles this file only for the host
 * tests of the adapter, and has its own atomic exchange. */
#if defined(_MSC_VER)
static volatile char ec_busy;
#define CC310_EC_TEST_AND_SET() _InterlockedExchange8(&ec_busy, 1)
#define CC310_EC_CLEAR() ((void)_InterlockedExchange8(&ec_busy, 0))
#else
static volatile unsigned char ec_busy;
#define CC310_EC_TEST_AND_SET() __atomic_test_and_set(&ec_busy, __ATOMIC_ACQUIRE)
#define CC310_EC_CLEAR() __atomic_clear(&ec_busy, __ATOMIC_RELEASE)
#endif

static int cc310_ec_claim(void)
{
  return !CC310_EC_TEST_AND_SET();
}

static void cc310_ec_release(void)
{
  TC_secure_zero(&ec_scratch, sizeof ec_scratch);
  CC310_EC_CLEAR();
}

static const nrf_crypto_ecc_curve_info_t* cc310_curve(TC_EC_curve curve)
{
  switch (curve) {
  case TC_EC_P192:
    return &g_nrf_crypto_ecc_secp192r1_curve_info;
  case TC_EC_P256:
    return &g_nrf_crypto_ecc_secp256r1_curve_info;
  case TC_EC_P384:
    return &g_nrf_crypto_ecc_secp384r1_curve_info;
  case TC_EC_P521:
    return &g_nrf_crypto_ecc_secp521r1_curve_info;
  default:
    return NULL;
  }
}

static TC_status cc310_ec_error(ret_code_t result)
{
  if (result == NRF_ERROR_CRYPTO_ECC_INVALID_KEY ||
      result == NRF_ERROR_CRYPTO_ECDSA_INVALID_SIGNATURE)
    return TC_RESULT_INVALID;
  if (result == NRF_ERROR_CRYPTO_BUSY || result == NRF_ERROR_CRYPTO_INTERNAL)
    return TC_RESULT_UNSUPPORTED;
  return TC_ERROR;
}
#endif

#if TC_EC_HARDWARE_ECDH
TC_status TC_crypto_hal_ecdh(TC_EC_curve curve, TC_bytes private_key, TC_bytes peer_public_key,
                             uint8_t* secret)
{
  const nrf_crypto_ecc_curve_info_t* info = cc310_curve(curve);
  size_t result_size = private_key.length;
  ret_code_t result;
  TC_status status = TC_ERROR;
  if (!info || private_key.length != info->raw_private_key_size ||
      peer_public_key.length != 1u + info->raw_public_key_size || peer_public_key.data[0] != 4)
    return TC_RESULT_UNSUPPORTED;
  if (!cc310_ec_claim())
    return TC_RESULT_UNSUPPORTED;
  memcpy(ec_scratch.private_ram, private_key.data, private_key.length);
  memcpy(ec_scratch.public_ram, peer_public_key.data + 1, peer_public_key.length - 1);
  result = nrf_crypto_ecc_private_key_from_raw(info, &ec_scratch.private_object,
                                               ec_scratch.private_ram, private_key.length);
  if (result != NRF_SUCCESS) {
    status = cc310_ec_error(result);
    goto cleanup;
  }
  result = nrf_crypto_ecc_public_key_from_raw(info, &ec_scratch.public_object,
                                              ec_scratch.public_ram, peer_public_key.length - 1);
  if (result != NRF_SUCCESS) {
    status = cc310_ec_error(result);
    goto free_private;
  }
  result = nrf_crypto_ecdh_compute(&ec_scratch.context.ecdh, &ec_scratch.private_object,
                                   &ec_scratch.public_object, ec_scratch.result_ram, &result_size);
  if (result == NRF_SUCCESS && result_size == private_key.length) {
    status = TC_OK;
  } else {
    status = cc310_ec_error(result);
  }
  if (nrf_crypto_ecc_public_key_free(&ec_scratch.public_object) != NRF_SUCCESS)
    status = TC_ERROR;
free_private:
  if (nrf_crypto_ecc_private_key_free(&ec_scratch.private_object) != NRF_SUCCESS)
    status = TC_ERROR;
cleanup:
  if (status == TC_OK)
    memcpy(secret, ec_scratch.result_ram, result_size);
  cc310_ec_release();
  return status;
}
#endif

#if TC_EC_HARDWARE_ECDSA_VERIFY
TC_status TC_crypto_hal_ecdsa_verify(TC_EC_curve curve, TC_bytes public_key, TC_bytes digest,
                                     TC_bytes signature)
{
  const nrf_crypto_ecc_curve_info_t* info = cc310_curve(curve);
  ret_code_t result;
  TC_status status = TC_ERROR;
  if (!info || public_key.length != 1u + info->raw_public_key_size || public_key.data[0] != 4 ||
      signature.length != 2u * info->raw_private_key_size ||
      digest.length != info->raw_private_key_size || (digest.length != 32 && digest.length != 48))
    return TC_RESULT_UNSUPPORTED;
  if (!cc310_ec_claim())
    return TC_RESULT_UNSUPPORTED;
  memcpy(ec_scratch.public_ram, public_key.data + 1, public_key.length - 1);
  memcpy(ec_scratch.digest_ram, digest.data, digest.length);
  memcpy(ec_scratch.signature_ram, signature.data, signature.length);
  result = nrf_crypto_ecc_public_key_from_raw(info, &ec_scratch.public_object,
                                              ec_scratch.public_ram, public_key.length - 1);
  if (result != NRF_SUCCESS) {
    status = cc310_ec_error(result);
    goto cleanup;
  }
  result = nrf_crypto_ecdsa_verify(&ec_scratch.context.verify, &ec_scratch.public_object,
                                   ec_scratch.digest_ram, digest.length, ec_scratch.signature_ram,
                                   signature.length);
  status = result == NRF_SUCCESS ? TC_OK : cc310_ec_error(result);
  if (nrf_crypto_ecc_public_key_free(&ec_scratch.public_object) != NRF_SUCCESS)
    status = TC_ERROR;
cleanup:
  cc310_ec_release();
  return status;
}
#endif

#if TC_ENABLE_AES &&                                                                               \
    (TC_AES_HARDWARE_BLOCK || TC_AES_HARDWARE_CBC_ENCRYPT || TC_AES_HARDWARE_CBC_MAC)
#if TC_AES_HARDWARE_CBC_ENCRYPT || TC_AES_HARDWARE_CBC_MAC
static TC_status cc310_cbc(const uint8_t* key, size_t key_bytes, uint8_t iv[16],
                           const uint8_t* input, uint8_t* output, size_t length)
{
  nrf_crypto_aes_context_t context;
  uint8_t key_ram[16], iv_ram[16], input_ram[TC_CC310_CHUNK];
  uint8_t output_ram[TC_CC310_CHUNK], last[16];
  ret_code_t result;
  TC_status status = TC_ERROR;
  if (key_bytes != 16)
    return TC_RESULT_UNSUPPORTED;
  if (length == 0)
    return TC_OK;
  memcpy(key_ram, key, 16);
  memcpy(iv_ram, iv, 16);
  result = nrf_crypto_aes_init(&context, &g_nrf_crypto_aes_cbc_128_info, NRF_CRYPTO_ENCRYPT);
  if (result != NRF_SUCCESS)
    goto cleanup;
  result = nrf_crypto_aes_key_set(&context, key_ram);
  if (result != NRF_SUCCESS)
    goto uninit;
  result = nrf_crypto_aes_iv_set(&context, iv_ram);
  if (result != NRF_SUCCESS)
    goto uninit;
  for (size_t offset = 0; offset < length; offset += TC_CC310_CHUNK) {
    size_t take = length - offset;
    if (take > TC_CC310_CHUNK)
      take = TC_CC310_CHUNK;
    memcpy(input_ram, input + offset, take);
    result = nrf_crypto_aes_update(&context, input_ram, take, output_ram);
    if (result != NRF_SUCCESS)
      goto uninit;
    memcpy(last, output_ram + take - 16, 16);
    if (output)
      memcpy(output + offset, output_ram, take);
  }
  memcpy(iv, last, 16);
  status = TC_OK;
uninit:
  if (nrf_crypto_aes_uninit(&context) != NRF_SUCCESS)
    status = TC_ERROR;
cleanup:
  TC_secure_zero(&context, sizeof context);
  TC_secure_zero(key_ram, sizeof key_ram);
  TC_secure_zero(iv_ram, sizeof iv_ram);
  TC_secure_zero(input_ram, sizeof input_ram);
  TC_secure_zero(output_ram, sizeof output_ram);
  TC_secure_zero(last, sizeof last);
  return status;
}
#endif

#if TC_AES_HARDWARE_BLOCK
TC_status TC_crypto_hal_aes_encrypt_block(const uint8_t* key, size_t key_bytes, uint8_t block[16])
{
  nrf_crypto_aes_context_t context;
  uint8_t key_ram[16], input_ram[16], output_ram[16];
  ret_code_t result;
  TC_status status = TC_ERROR;
  if (key_bytes != 16)
    return TC_RESULT_UNSUPPORTED;
  memcpy(key_ram, key, 16);
  memcpy(input_ram, block, 16);
  result = nrf_crypto_aes_init(&context, &g_nrf_crypto_aes_ecb_128_info, NRF_CRYPTO_ENCRYPT);
  if (result != NRF_SUCCESS)
    goto cleanup;
  result = nrf_crypto_aes_key_set(&context, key_ram);
  if (result == NRF_SUCCESS)
    result = nrf_crypto_aes_update(&context, input_ram, 16, output_ram);
  if (result == NRF_SUCCESS) {
    memcpy(block, output_ram, 16);
    status = TC_OK;
  }
  if (nrf_crypto_aes_uninit(&context) != NRF_SUCCESS)
    status = TC_ERROR;
cleanup:
  TC_secure_zero(&context, sizeof context);
  TC_secure_zero(key_ram, sizeof key_ram);
  TC_secure_zero(input_ram, sizeof input_ram);
  TC_secure_zero(output_ram, sizeof output_ram);
  return status;
}
#endif

#if TC_AES_HARDWARE_CBC_ENCRYPT
TC_status TC_crypto_hal_aes_cbc_encrypt(const uint8_t* key, size_t key_bytes, uint8_t iv[16],
                                        uint8_t* blocks, size_t length)
{
  return cc310_cbc(key, key_bytes, iv, blocks, blocks, length);
}
#endif

#if TC_AES_HARDWARE_CBC_MAC
TC_status TC_crypto_hal_aes_cbc_mac_update(const uint8_t* key, size_t key_bytes, uint8_t mac[16],
                                           const uint8_t* blocks, size_t length)
{
  uint8_t iv[16];
  TC_status status;
  if (key_bytes != 16)
    return TC_RESULT_UNSUPPORTED;
  if (!length)
    return TC_OK;
  memcpy(iv, mac, 16);
  /* The CBC helper copies through RAM and preserves the caller's input. */
  status = cc310_cbc(key, key_bytes, iv, blocks, NULL, length);
  if (status == TC_OK)
    memcpy(mac, iv, 16);
  TC_secure_zero(iv, sizeof iv);
  return status;
}
#endif
#endif

#if TC_AES_HARDWARE_CCM
static TC_status cc310_ccm(TC_bytes key, TC_bytes nonce, TC_bytes aad, TC_bytes input,
                           uint8_t* output, uint8_t* tag, size_t tag_length,
                           nrf_crypto_operation_t operation)
{
  nrf_crypto_aead_context_t context;
  uint8_t key_ram[16], nonce_ram[13], aad_ram[TC_CC310_CHUNK], tag_ram[16];
  uint8_t authenticated_plaintext[TC_CC310_CHUNK];
  uint8_t* hardware_output = operation == NRF_CRYPTO_DECRYPT ? authenticated_plaintext : output;
  ret_code_t result;
  TC_status status = TC_ERROR;
  if (key.length != 16 || !input.length || input.length > 65535 || aad.length > sizeof aad_ram ||
      input.data == output ||
      (operation == NRF_CRYPTO_DECRYPT && input.length > sizeof authenticated_plaintext) ||
      !nrfx_is_in_ram(input.data) || !nrfx_is_in_ram(input.data + input.length - 1) ||
      !nrfx_is_in_ram(output) || !nrfx_is_in_ram(output + input.length - 1))
    return TC_RESULT_UNSUPPORTED;
  memcpy(key_ram, key.data, 16);
  memcpy(nonce_ram, nonce.data, nonce.length);
  if (aad.length)
    memcpy(aad_ram, aad.data, aad.length);
  memset(tag_ram, 0, sizeof tag_ram);
  if (operation == NRF_CRYPTO_DECRYPT)
    memcpy(tag_ram, tag, tag_length);
  result = nrf_crypto_aead_init(&context, &g_nrf_crypto_aes_ccm_128_info, key_ram);
  if (result != NRF_SUCCESS)
    goto cleanup;
  result = nrf_crypto_aead_crypt(&context, operation, nonce_ram, (uint8_t)nonce.length, aad_ram,
                                 aad.length, (uint8_t*)input.data, input.length, hardware_output,
                                 tag_ram, (uint8_t)tag_length);
  if (nrf_crypto_aead_uninit(&context) != NRF_SUCCESS)
    result = NRF_ERROR_CRYPTO_INTERNAL;
  if (result == NRF_SUCCESS) {
    if (operation == NRF_CRYPTO_ENCRYPT)
      memcpy(tag, tag_ram, tag_length);
    else
      memcpy(output, authenticated_plaintext, input.length);
    status = TC_OK;
  } else if (result == NRF_ERROR_CRYPTO_AEAD_INVALID_MAC) {
    status = TC_MISMATCH;
  }
cleanup:
  TC_secure_zero(&context, sizeof context);
  TC_secure_zero(key_ram, sizeof key_ram);
  TC_secure_zero(nonce_ram, sizeof nonce_ram);
  TC_secure_zero(aad_ram, sizeof aad_ram);
  TC_secure_zero(tag_ram, sizeof tag_ram);
  TC_secure_zero(authenticated_plaintext, sizeof authenticated_plaintext);
  return status;
}

TC_status TC_crypto_hal_aes_ccm_seal(TC_bytes key, TC_bytes nonce, TC_bytes aad, TC_bytes plaintext,
                                     TC_buffer ciphertext, TC_buffer tag)
{
  return cc310_ccm(key, nonce, aad, plaintext, ciphertext.data, tag.data, tag.capacity,
                   NRF_CRYPTO_ENCRYPT);
}

TC_status TC_crypto_hal_aes_ccm_open(TC_bytes key, TC_bytes nonce, TC_bytes aad,
                                     TC_bytes ciphertext, TC_bytes tag, TC_buffer plaintext)
{
  return cc310_ccm(key, nonce, aad, ciphertext, plaintext.data, (uint8_t*)tag.data, tag.length,
                   NRF_CRYPTO_DECRYPT);
}
#endif

#if TC_ENABLE_AES && TC_AES_HARDWARE_DECRYPT_BLOCK
TC_status TC_crypto_hal_aes_decrypt_block(const uint8_t* key, size_t key_bytes, uint8_t block[16])
{
  nrf_crypto_aes_context_t context;
  uint8_t key_ram[16], input_ram[16], output_ram[16];
  ret_code_t result;
  TC_status status = TC_ERROR;
  if (key_bytes != 16)
    return TC_RESULT_UNSUPPORTED;
  memcpy(key_ram, key, 16);
  memcpy(input_ram, block, 16);
  result = nrf_crypto_aes_init(&context, &g_nrf_crypto_aes_ecb_128_info, NRF_CRYPTO_DECRYPT);
  if (result != NRF_SUCCESS)
    goto cleanup;
  result = nrf_crypto_aes_key_set(&context, key_ram);
  if (result == NRF_SUCCESS)
    result = nrf_crypto_aes_update(&context, input_ram, 16, output_ram);
  if (result == NRF_SUCCESS) {
    memcpy(block, output_ram, 16);
    status = TC_OK;
  }
  if (nrf_crypto_aes_uninit(&context) != NRF_SUCCESS)
    status = TC_ERROR;
cleanup:
  TC_secure_zero(&context, sizeof context);
  TC_secure_zero(key_ram, sizeof key_ram);
  TC_secure_zero(input_ram, sizeof input_ram);
  TC_secure_zero(output_ram, sizeof output_ram);
  return status;
}
#endif

#if TC_HMAC_SHA256_HARDWARE_DIGEST || TC_HMAC_SHA512_HARDWARE_DIGEST
static TC_status cc310_hmac(const nrf_crypto_hmac_info_t* info, TC_bytes key, TC_bytes message,
                            uint8_t* tag, size_t digest_length, size_t max_key_length)
{
  nrf_crypto_hmac_context_t context;
  uint8_t key_ram[128], input_ram[TC_CC310_CHUNK], result[64];
  size_t result_size = digest_length;
  TC_status status = TC_ERROR;
  if (!key.length || key.length > max_key_length || !message.length)
    return TC_RESULT_UNSUPPORTED;
  memcpy(key_ram, key.data, key.length);
  if (nrf_crypto_hmac_init(&context, info, key_ram, key.length) != NRF_SUCCESS)
    goto cleanup;
  for (size_t offset = 0; offset < message.length; offset += TC_CC310_CHUNK) {
    size_t take = message.length - offset;
    if (take > TC_CC310_CHUNK)
      take = TC_CC310_CHUNK;
    memcpy(input_ram, message.data + offset, take);
    if (nrf_crypto_hmac_update(&context, input_ram, take) != NRF_SUCCESS)
      goto cleanup;
  }
  if (nrf_crypto_hmac_finalize(&context, result, &result_size) != NRF_SUCCESS ||
      result_size != digest_length)
    goto cleanup;
  memcpy(tag, result, digest_length);
  status = TC_OK;
cleanup:
  TC_secure_zero(&context, sizeof context);
  TC_secure_zero(key_ram, sizeof key_ram);
  TC_secure_zero(input_ram, sizeof input_ram);
  TC_secure_zero(result, sizeof result);
  return status;
}
#endif

#if TC_HMAC_SHA256_HARDWARE_DIGEST
TC_status TC_crypto_hal_hmac_sha256(TC_bytes key, TC_bytes message, uint8_t tag[32])
{
  return cc310_hmac(&g_nrf_crypto_hmac_sha256_info, key, message, tag, 32, 64);
}
#endif

#if TC_HMAC_SHA512_HARDWARE_DIGEST
TC_status TC_crypto_hal_hmac_sha512(TC_bytes key, TC_bytes message, uint8_t tag[64])
{
  return cc310_hmac(&g_nrf_crypto_hmac_sha512_info, key, message, tag, 64, 128);
}
#endif

#if (TC_ENABLE_SHA256 && TC_SHA256_HARDWARE_DIGEST) ||                                             \
    (TC_ENABLE_SHA512 && TC_SHA512_HARDWARE_DIGEST)
static TC_status cc310_hash(const nrf_crypto_hash_info_t* info, TC_bytes data, uint8_t* digest,
                            size_t digest_length)
{
  nrf_crypto_hash_context_t context;
  uint8_t input_ram[TC_CC310_CHUNK], result[64];
  size_t result_size = digest_length;
  TC_status status = TC_ERROR;
  if (nrf_crypto_hash_init(&context, info) != NRF_SUCCESS)
    goto cleanup;
  for (size_t offset = 0; offset < data.length; offset += TC_CC310_CHUNK) {
    size_t take = data.length - offset;
    if (take > TC_CC310_CHUNK)
      take = TC_CC310_CHUNK;
    memcpy(input_ram, data.data + offset, take);
    if (nrf_crypto_hash_update(&context, input_ram, take) != NRF_SUCCESS)
      goto cleanup;
  }
  if (nrf_crypto_hash_finalize(&context, result, &result_size) != NRF_SUCCESS ||
      result_size != digest_length)
    goto cleanup;
  memcpy(digest, result, digest_length);
  status = TC_OK;
cleanup:
  TC_secure_zero(&context, sizeof context);
  TC_secure_zero(input_ram, sizeof input_ram);
  TC_secure_zero(result, sizeof result);
  return status;
}
#endif

#if TC_ENABLE_SHA256 && TC_SHA256_HARDWARE_DIGEST
TC_status TC_crypto_hal_sha256_digest(TC_bytes data, uint8_t digest[32])
{
  return cc310_hash(&g_nrf_crypto_hash_sha256_info, data, digest, 32);
}
#endif

#if TC_ENABLE_SHA512 && TC_SHA512_HARDWARE_DIGEST
TC_status TC_crypto_hal_sha512_digest(TC_bytes data, uint8_t digest[64])
{
  return cc310_hash(&g_nrf_crypto_hash_sha512_info, data, digest, 64);
}
#endif

static TC_status cc310_random_fill(void* context, uint8_t* output, size_t length)
{
  (void)context;
  if (!length)
    return TC_OK;
  if (!output)
    return TC_ERROR;
  for (size_t offset = 0; offset < length; offset += TC_CC310_CHUNK) {
    size_t take = length - offset;
    if (take > TC_CC310_CHUNK)
      take = TC_CC310_CHUNK;
    if (nrf_crypto_rng_vector_generate(output + offset, take) != NRF_SUCCESS) {
      TC_secure_zero(output, length);
      return TC_ERROR;
    }
  }
  return TC_OK;
}

TC_random_source tc_nrf52840_cc310_random_source(void)
{
  const TC_random_source source = {cc310_random_fill, NULL};
  return source;
}

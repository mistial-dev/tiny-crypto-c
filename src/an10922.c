/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * AN10922 key diversification over the shared CMAC core. */
#include <string.h>
#include <tiny_crypto/an10922.h>
#include "internal.h"

#if TC_ENABLE_AN10922
#include "mac_core_internal.h"

#define TC_AN10922_HAVE_AES (TC_ENABLE_AES && TC_AES_ENABLE_CMAC && TC_AES_KEY_BITS == 128)
#define TC_AN10922_HAVE_TDEA (TC_ENABLE_DES && TC_DES_ENABLE_CMAC && TC_DES_ENABLE_TDES)

#if TC_AN10922_HAVE_AES
#include "aes_internal.h"
#endif
#if TC_AN10922_HAVE_TDEA
#include "des_internal.h"
#endif

/* One part of the derived key: CMAC over prefix || input, padded with 0x80
 * and zeros to two blocks when shorter. Caller derives K1/K2 once per master
 * key and supplies the active subkey (K2 when padded, K1 otherwise). */
static TC_status an10922_part(const tc_block_cipher* cipher, const tc_mac_subkey* subkey,
                              uint8_t prefix, TC_bytes input, uint8_t* out)
{
  const size_t width = cipher->block_size;
  const size_t length = 1 + input.length;
  uint8_t message[2 * TC_BLOCK_MAX];
  const TC_bytes part = {message, 2 * width};

  message[0] = prefix;
  memcpy(message + 1, input.data, input.length);
  if (length < 2 * width) {
    message[length] = 0x80;
    memset(message + length + 1, 0, 2 * width - length - 1);
  }
  const TC_status status = tc_mac_cmac_parts(cipher, NULL, &part, 1, subkey, out);
  TC_secure_zero(message, sizeof message);
  return status;
}

static TC_status an10922_subkey(const tc_block_cipher* cipher, uint8_t reduction, size_t input_len,
                                uint8_t subkey_bytes[TC_BLOCK_MAX])
{
  uint8_t k1[TC_BLOCK_MAX], k2[TC_BLOCK_MAX];
  const int padded = 1 + input_len < 2 * cipher->block_size;
  const TC_status status = tc_mac_derive_subkeys(cipher, reduction, 0, k1, padded ? k2 : NULL);
  if (status == TC_OK)
    memcpy(subkey_bytes, padded ? k2 : k1, cipher->block_size);
  TC_secure_zero(k1, sizeof k1);
  TC_secure_zero(k2, sizeof k2);
  return status;
}

#if TC_AN10922_HAVE_AES
static TC_status an10922_aes(TC_bytes master_key, TC_bytes input, uint8_t* derived)
{
  struct TC_AES_key_ctx schedule;
  uint8_t subkey_bytes[TC_BLOCK_MAX];
  TC_status status = TC_AES_key_init(&schedule, master_key);
  if (status == TC_OK) {
    const tc_aes_block_key key = {schedule.round_key, TC_AES_FIXED_ROUNDS};
    const tc_block_cipher cipher = tc_aes_block_cipher(&key);
    status = an10922_subkey(&cipher, 0x87, input.length, subkey_bytes);
    if (status == TC_OK) {
      const tc_mac_subkey subkey = {subkey_bytes, 0x87, 0};
      status = an10922_part(&cipher, &subkey, 0x01, input, derived);
    }
  }
  TC_secure_zero(subkey_bytes, sizeof subkey_bytes);
  TC_AES_key_ctx_clear(&schedule);
  return status;
}
#endif

#if TC_AN10922_HAVE_TDEA
static TC_status an10922_tdea(TC_bytes master_key, TC_bytes input, uint8_t* derived)
{
  const size_t parts = master_key.length / TC_DES_KEYLEN;
  const uint8_t base = parts == 2 ? 0x21 : 0x31;
  TC_DES_key_bundle keys;
  uint8_t subkey_bytes[TC_BLOCK_MAX];
  TC_status status = TC_OK;
  size_t i;

#if TC_DES_REJECT_WEAK_KEYS
  if (tc_des_bundle_is_rejected(master_key.data, master_key.length))
    return TC_ERROR;
#endif
  tc_des_schedule_key(keys.schedule, master_key.data, master_key.length);
  {
    const tc_des_block_key key = {keys.schedule, 1};
    const tc_block_cipher cipher = tc_des_block_cipher(&key);
    status = an10922_subkey(&cipher, 0x1b, input.length, subkey_bytes);
    if (status == TC_OK) {
      const tc_mac_subkey subkey = {subkey_bytes, 0x1b, 0};
      for (i = 0; status == TC_OK && i < parts; ++i)
        status = an10922_part(&cipher, &subkey, (uint8_t)(base + i), input,
                              derived + i * TC_DES_BLOCKLEN);
    }
  }
  TC_secure_zero(subkey_bytes, sizeof subkey_bytes);
  TC_secure_zero(&keys, sizeof keys);
  if (status != TC_OK)
    return status;
  /* The card stores the key version in the parity bits of the first 8
   * bytes, so the derived key carries the master key version. */
  for (i = 0; i < TC_DES_BLOCKLEN; ++i)
    derived[i] = (uint8_t)((derived[i] & 0xfe) | (master_key.data[i] & 0x01));
  return TC_OK;
}
#endif

/* Key length (master and derived) and longest input of an algorithm, or 0
 * for an unknown algorithm. */
static size_t an10922_lengths(TC_AN10922_algorithm algorithm, size_t* input_max)
{
  switch (algorithm) {
  case TC_AN10922_AES128:
    *input_max = TC_AN10922_AES128_INPUT_MAX;
    return TC_AN10922_AES128_KEYLEN;
  case TC_AN10922_TDEA_2KEY:
    *input_max = TC_AN10922_TDEA_INPUT_MAX;
    return TC_AN10922_TDEA_2KEY_KEYLEN;
  case TC_AN10922_TDEA_3KEY:
    *input_max = TC_AN10922_TDEA_INPUT_MAX;
    return TC_AN10922_TDEA_3KEY_KEYLEN;
  default:
    return 0;
  }
}

TC_status TC_AN10922_diversify(TC_AN10922_algorithm algorithm, TC_bytes master_key, TC_bytes input,
                               TC_buffer key)
{
  uint8_t derived[TC_AN10922_TDEA_3KEY_KEYLEN];
  size_t input_max = 0;
  const size_t keylen = an10922_lengths(algorithm, &input_max);
  TC_status status = TC_ERROR;

  if (keylen == 0 || !tc_internal_span_valid(key.data, key.capacity) || !key.data ||
      key.capacity < keylen || !tc_internal_span_valid(master_key.data, master_key.length) ||
      !master_key.data || master_key.length != keylen ||
      !tc_internal_span_valid(input.data, input.length) || !input.data || input.length == 0 ||
      input.length > input_max ||
      !tc_internal_ranges_disjoint(key.data, keylen, master_key.data, master_key.length) ||
      !tc_internal_ranges_disjoint(key.data, keylen, input.data, input.length))
    return TC_ERROR;

  switch (algorithm) {
#if TC_AN10922_HAVE_AES
  case TC_AN10922_AES128:
    status = an10922_aes(master_key, input, derived);
    break;
#endif
#if TC_AN10922_HAVE_TDEA
  case TC_AN10922_TDEA_2KEY:
  case TC_AN10922_TDEA_3KEY:
    status = an10922_tdea(master_key, input, derived);
    break;
#endif
  default:
    break;
  }
  if (status == TC_OK)
    memcpy(key.data, derived, keylen);
  TC_secure_zero(derived, sizeof derived);
  return status;
}
#endif /* TC_ENABLE_AN10922 */

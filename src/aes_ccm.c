/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "aes_mac_core_internal.h"
#include "aes_tag_internal.h"

#if TC_AES_ENABLE_CCM

#define TC_AES_CCM_MIN_NONCE_LEN 7u
#define TC_AES_CCM_MAX_NONCE_LEN 13u

/* SP 800-38C A.1 permits tags of 4..16 even bytes. short_tag selects the
 * lengths below TC_MIN_TAG_LEN, so each length has one entry point. */
int tc_aes_ccm_tag_class(size_t length)
{
  const int short_tag = length < TC_MIN_TAG_LEN;
  if (length < 4 || (length & 1u) ||
      !tc_internal_tag_length_allowed(length, TC_AES_BLOCKLEN, short_tag))
    return -1;
  return short_tag;
}

static unsigned tc_aes_ccm_length_field_size(size_t nonce_len)
{
  return (unsigned)(15u - nonce_len);
}

static int tc_aes_ccm_payload_length_is_valid(size_t nonce_len, size_t length)
{
  const unsigned q = tc_aes_ccm_length_field_size(nonce_len);

  if (q == sizeof(uint64_t))
    return 1;
  return (uint64_t)length <= ((UINT64_C(1) << (8u * q)) - 1u);
}

static void tc_aes_ccm_store_length(uint8_t* dst, uint64_t value, unsigned length)
{
  while (length-- != 0) {
    dst[length] = (uint8_t)value;
    value >>= 8;
  }
}

static void tc_aes_ccm_make_counter(uint8_t* counter, const uint8_t* nonce, size_t nonce_len,
                                    uint64_t value)
{
  const unsigned q = tc_aes_ccm_length_field_size(nonce_len);

  memset(counter, 0, TC_AES_BLOCKLEN);
  counter[0] = (uint8_t)(q - 1u);
  memcpy(counter + 1, nonce, nonce_len);
  tc_aes_ccm_store_length(counter + 1 + nonce_len, value, q);
}

/* The counter occupies the low q bytes of the block (SP 800-38C A.3). The
 * payload limit keeps the block count below 2^(8q), so the full-block
 * increment of the shared AEAD keystream never carries into the nonce. */
static const tc_aes_mac_ctr_bits tc_aes_ccm_counter_bits = {0, 0, 0};

/* Decrypt when expected_tag is set, otherwise encrypt and write output_tag.
 * Exactly one tag pointer is set. The policy wrappers have already checked
 * tag_len with tc_aes_ccm_tag_class. */
static TC_status tc_aes_ccm_crypt(TC_bytes key, uint8_t* schedule, TC_bytes nonce_span,
                                  TC_bytes aad_span, TC_bytes input_span, TC_buffer output_span,
                                  const uint8_t* expected_tag, uint8_t* output_tag, size_t tag_len)
{
  const uint8_t* nonce = nonce_span.data;
  const size_t nonce_len = nonce_span.length;
  const uint8_t* aad = aad_span.data;
  const size_t aad_len = aad_span.length;
  const uint8_t* input = input_span.data;
  const size_t input_len = input_span.length;
  uint8_t* output = output_span.data;
  const int decrypt = expected_tag != NULL;
  /* Keep the per-packet state together for cleanup. The key schedule is sized
   * by the entry point for the selected direction. */
  struct {
    uint8_t mac[TC_AES_BLOCKLEN];
    uint8_t block[TC_AES_BLOCKLEN];
    uint8_t work[TC_AES_BLOCKLEN]; /* B0, the decrypt pass counter, then the tag */
    uint8_t counter[TC_AES_BLOCKLEN];
    uint8_t s0[TC_AES_BLOCKLEN];
#if TC_AES_CCM_OPEN_MASK
    uint8_t plain[TC_AES_BLOCKLEN];
#endif
  } st;
  const tc_aes_block_key mac_key = {schedule, (uint8_t)(key.length / 4 + 6)};
  const tc_block_cipher mac_cipher = tc_aes_block_cipher(&mac_key);
  uint8_t used = 0;

  unsigned q;
  uint8_t i;
  TC_status status = TC_ERROR;

  if (!tc_internal_span_valid(key.data, key.length) || nonce == NULL ||
      (expected_tag == NULL && output_tag == NULL) || !tc_internal_span_valid(aad, aad_len) ||
      !tc_aes_text_ok(input_span, output_span) || nonce_len < TC_AES_CCM_MIN_NONCE_LEN ||
      nonce_len > TC_AES_CCM_MAX_NONCE_LEN ||
      !tc_aes_ccm_payload_length_is_valid(nonce_len, input_len) ||
      !tc_internal_ranges_disjoint(output, input_len,
                                   decrypt ? (const void*)expected_tag : (const void*)output_tag,
                                   tag_len))
    return TC_ERROR;

  memset(&st, 0, sizeof(st));
  q = tc_aes_ccm_length_field_size(nonce_len);
  st.work[0] = (uint8_t)((aad_len != 0 ? 0x40u : 0u) | (uint8_t)(((tag_len - 2u) / 2u) << 3) |
                         (uint8_t)(q - 1u));
  memcpy(st.work + 1, nonce, nonce_len);
  tc_aes_ccm_store_length(st.work + 1 + nonce_len, (uint64_t)input_len, q);

  if (tc_aes_expand_variable(schedule, key) != TC_OK)
    goto done;
  if (tc_mac_cbc_block(&mac_cipher, st.mac, st.work) != TC_OK)
    goto done;

  if (aad_len != 0) {
    uint8_t aad_header[10] = {0};
    size_t header_len;

    if (aad_len < 0xff00u) {
      header_len = 2;
      tc_aes_ccm_store_length(aad_header, (uint64_t)aad_len, 2);
    } else if ((uint64_t)aad_len <= UINT32_MAX) {
      header_len = 6;
      aad_header[0] = 0xff;
      aad_header[1] = 0xfe;
      tc_aes_ccm_store_length(aad_header + 2, (uint64_t)aad_len, 4);
    } else {
      header_len = 10;
      aad_header[0] = 0xff;
      aad_header[1] = 0xff;
      tc_aes_ccm_store_length(aad_header + 2, (uint64_t)aad_len, 8);
    }
    if (tc_mac_cbc_update(&mac_cipher, st.mac, st.block, &used, aad_header, header_len, 0) !=
            TC_OK ||
        tc_mac_cbc_update(&mac_cipher, st.mac, st.block, &used, aad, aad_len, 0) != TC_OK ||
        tc_mac_cbc_pad(&mac_cipher, st.mac, st.block, &used) != TC_OK)
      goto done;
  }

  /* S0 encrypts Ctr0, and the payload starts at Ctr1 (SP 800-38C 6.1). */
  tc_aes_ccm_make_counter(st.counter, nonce, nonce_len, 0);
  memcpy(st.s0, st.counter, TC_AES_BLOCKLEN);
  if (tc_aes_cipher_rounds((state_t*)st.s0, mac_key.round_key, mac_key.rounds) != TC_OK)
    goto done;
  tc_internal_increment_be(st.counter, TC_AES_BLOCKLEN);

  if (!decrypt) {
#if TC_AES_CCM_SEAL_MASK
    /* The MAC reads all plaintext before CTR writes output, so the text may
     * be encrypted in place. */
    if (tc_mac_cbc_update(&mac_cipher, st.mac, st.block, &used, input, input_len, 0) != TC_OK ||
        tc_aes_mac_ctr_xor(&mac_key, st.counter, input, output, input_len,
                           tc_aes_ccm_counter_bits) != TC_OK)
      goto done;
#endif
  } else {
#if TC_AES_CCM_OPEN_MASK
    /* CBC-MAC needs plaintext, so the first pass decrypts each block into
     * private storage and leaves the caller's buffer untouched. */
    memcpy(st.work, st.counter, TC_AES_BLOCKLEN);
    size_t offset = 0;
    while (offset < input_len) {
      const size_t length =
          (input_len - offset < TC_AES_BLOCKLEN) ? input_len - offset : TC_AES_BLOCKLEN;
      if (tc_aes_mac_ctr_xor(&mac_key, st.work, input + offset, st.plain, length,
                             tc_aes_ccm_counter_bits) != TC_OK ||
          tc_mac_cbc_update(&mac_cipher, st.mac, st.block, &used, st.plain, length, 0) != TC_OK)
        goto done;
      tc_internal_increment_be(st.work, TC_AES_BLOCKLEN);
      offset += length;
    }
#endif
  }
  if (tc_mac_cbc_pad(&mac_cipher, st.mac, st.block, &used) != TC_OK)
    goto done;

  for (i = 0; i < TC_AES_BLOCKLEN; ++i)
    st.work[i] = (uint8_t)(st.mac[i] ^ st.s0[i]);
  if (decrypt) {
#if TC_AES_CCM_OPEN_MASK
    status = TC_ct_equal((TC_bytes){st.work, tag_len}, (TC_bytes){expected_tag, tag_len});
    /* The second CTR pass writes the caller's buffer after authentication. */
    if (status == TC_OK)
      status = tc_aes_mac_ctr_xor(&mac_key, st.counter, input, output, input_len,
                                  tc_aes_ccm_counter_bits);
#endif
  } else {
#if TC_AES_CCM_SEAL_MASK
    memcpy(output_tag, st.work, tag_len);
    status = TC_OK;
#endif
  }
done:
  /* One-shot AEAD failure rule: after the argument checks, any failure wipes
   * the text output, including in-place ciphertext after a tag mismatch. */
  if (status != TC_OK && input_len != 0)
    TC_secure_zero(output, input_len);
  TC_secure_zero(schedule, (size_t)(mac_key.rounds + 1u) * TC_AES_BLOCKLEN);
  TC_secure_zero(&st, sizeof(st));
  return status;
}

#if TC_AES_CCM_SEAL_MASK
static TC_status tc_aes_ccm_encrypt_with_policy(TC_bytes key, TC_bytes nonce, TC_bytes aad,
                                                TC_bytes plaintext, TC_buffer ciphertext,
                                                TC_buffer tag, int short_tag)
{
  if (!TC_AES_WIDTH_ALLOWED(TC_AES_CCM_SEAL_MASK, key.length) ||
      tc_aes_ccm_tag_class(tag.capacity) != short_tag)
    return TC_ERROR;
  uint8_t schedule[TC_AES_MAX_SCHEDULE_BYTES(TC_AES_CCM_SEAL_MASK)];
  return tc_aes_ccm_crypt(key, schedule, nonce, aad, plaintext, ciphertext, NULL, tag.data,
                          tag.capacity);
}

TC_status TC_AES_CCM_encrypt(TC_bytes key, TC_bytes nonce, TC_bytes aad, TC_bytes plaintext,
                             TC_buffer ciphertext, TC_buffer tag)
{
  return tc_aes_ccm_encrypt_with_policy(key, nonce, aad, plaintext, ciphertext, tag, 0);
}

TC_status TC_AES_CCM_encrypt_short_tag(TC_bytes key, TC_bytes nonce, TC_bytes aad,
                                       TC_bytes plaintext, TC_buffer ciphertext, TC_buffer tag)
{
  return tc_aes_ccm_encrypt_with_policy(key, nonce, aad, plaintext, ciphertext, tag, 1);
}
#endif

#if TC_AES_CCM_OPEN_MASK
static TC_status tc_aes_ccm_decrypt_with_policy(TC_bytes key, TC_bytes nonce, TC_bytes aad,
                                                TC_bytes ciphertext, TC_bytes tag,
                                                TC_buffer plaintext, int short_tag)
{
  if (!TC_AES_WIDTH_ALLOWED(TC_AES_CCM_OPEN_MASK, key.length) || tag.data == NULL ||
      tc_aes_ccm_tag_class(tag.length) != short_tag)
    return TC_ERROR;
  uint8_t schedule[TC_AES_MAX_SCHEDULE_BYTES(TC_AES_CCM_OPEN_MASK)];
  return tc_aes_ccm_crypt(key, schedule, nonce, aad, ciphertext, plaintext, tag.data, NULL,
                          tag.length);
}

TC_status TC_AES_CCM_decrypt(TC_bytes key, TC_bytes nonce, TC_bytes aad, TC_bytes ciphertext,
                             TC_bytes tag, TC_buffer plaintext)
{
  return tc_aes_ccm_decrypt_with_policy(key, nonce, aad, ciphertext, tag, plaintext, 0);
}

TC_status TC_AES_CCM_decrypt_short_tag(TC_bytes key, TC_bytes nonce, TC_bytes aad,
                                       TC_bytes ciphertext, TC_bytes tag, TC_buffer plaintext)
{
  return tc_aes_ccm_decrypt_with_policy(key, nonce, aad, ciphertext, tag, plaintext, 1);
}
#endif
#endif

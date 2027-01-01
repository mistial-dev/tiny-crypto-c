/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 * SPDX-FileCopyrightText: Mistial Dev
 *
 * EAX RFC and Wycheproof tests. This translation unit is test-only.
 */

#include <tiny_crypto/aes.h>
#include "munit.h"
#include "cavp.h"
#include "test_util.h"
#include "test_io.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef EAX_VECTOR_FILE
#define EAX_VECTOR_FILE "tests/vectors/wycheproof/testvectors_v1/aes_eax_test.json"
#endif

#if TC_AES_ENABLE_EAX || TC_AES_ENABLE_EAX_PRIME

#if TC_AES_ENABLE_EAX

#if TC_AES_KEY_BITS == 128
struct eax_rfc_vector {
  const char* key;
  const char* nonce;
  const char* aad;
  const char* msg;
  const char* cipher_and_tag;
};

static const struct eax_rfc_vector eax_rfc_vectors[] = {
    {"233952DEE4D5ED5F9B9C6D6FF80FF478", "62EC67F9C3A4A407FCB2A8C49031A8B3", "6BFB914FD07EAE6B", "",
     "E037830E8389F27B025A2D6527E79D01"},
    {"91945D3F4DCBEE0BF45EF52255F095A4", "BECAF043B0A23D843194BA972C66DEBD", "FA3BFD4806EB53FA",
     "F7FB", "19DD5C4C9331049D0BDAB0277408F67967E5"},
    {"01F74AD64077F2E704C0F60ADA3DD523", "70C3DB4F0D26368400A10ED05D2BFF5E", "234A3463C1264AC6",
     "1A47CB4933", "D851D5BAE03A59F238A23E39199DC9266626C40F80"},
    {"D07CF6CBB7F313BDDE66B727AFD3C5E8", "8408DFFF3C1A2B1292DC199E46B7D617", "33CCE2EABFF5A79D",
     "481C9E39B1", "632A9D131AD4C168A4225D8E1FF755939974A7BEDE"},
    {"35B6D0580005BBC12B0587124557D2C2", "FDB6B06676EEDC5C61D74276E1F8E816", "AEB96EAEBE2970E9",
     "40D0C07DA5E4", "071DFE16C675CB0677E536F73AFE6A14B74EE49844DD"},
    {"BD8E6E11475E60B268784C38C62FEB22", "6EAC5C93072D8E8513F750935E46DA1B", "D4482D1CA78DCE0F",
     "4DE3B35C3FC039245BD1FB7D", "835BB4F15D743E350E728414ABB8644FD6CCB86947C5E10590210A4F"},
    {"7C77D6E813BED5AC98BAA417477A2E7D", "1A8C98DCD73D38393B2BF1569DEEFC19", "65D2017990D62528",
     "8B0A79306C9CE7ED99DAE4F87F8DD61636",
     "02083E3979DA014812F59F11D52630DA30137327D10649B0AA6E1C181DB617D7F2"},
    {"5FFF20CAFAB119CA2FC73549E20F5B0D", "DDE59B97D722156D4D9AFF2BC7559826", "54B9F04E6A09189A",
     "1BDA122BCE8A8DBAF1877D962B8592DD2D56",
     "2EC47B2C4954A489AFC7BA4897EDCDAE8CC33B60450599BD02C96382902AEF7F832A"},
    {"A4A4782BCFFD3EC5E7EF6D8C34A56123", "B781FCF2F75FA5A8DE97A9CA48E522EC", "899A175897561D7E",
     "6CF36720872B8513F6EAB1A8A44438D5EF11",
     "0DE18FD0FDD91E7AF19F1D8EE8733938B1E8E7F6D2231618102FDB7FE55FF1991700"},
    {"8395FCF1E95BEBD697BD010BC766AAC3", "22E7ADD93CFC6393C57EC0B3C17D6B44", "126735FCC320D25A",
     "CA40D7446E545FFAED3BD12A740A659FFBBB3CEAB7",
     "CB8920F87A6C75CFF39627B56E3ED197C552D295A7CFC46AFC253B4652B1AF3795B124AB6E"}};
#endif

#if TC_AES_KEY_BITS == 128
/* One decoded RFC vector. The views borrow the storage arrays. */
typedef struct {
  uint8_t key_bytes[32], nonce_bytes[2048], aad_bytes[2048], msg_bytes[2048];
  uint8_t cipher_bytes[2048], tag_bytes[16];
  TC_bytes key, nonce, aad, msg, cipher, tag;
} eax_decoded;

static int eax_decode_field(const char* hex, uint8_t* storage, size_t capacity, TC_bytes* out)
{
  size_t length = 0;
  if (!tc_test_hex_decode(hex, TC_TEST_HEX_SEPARATED, storage, capacity, &length))
    return 0;
  *out = (TC_bytes){storage, length};
  return 1;
}

/* The RFC vectors append the 16-byte tag to the ciphertext. */
static int eax_decode_vector(const struct eax_rfc_vector* vector, eax_decoded* out)
{
  TC_bytes combined;
  if (!eax_decode_field(vector->key, out->key_bytes, sizeof out->key_bytes, &out->key) ||
      !eax_decode_field(vector->nonce, out->nonce_bytes, sizeof out->nonce_bytes, &out->nonce) ||
      !eax_decode_field(vector->aad, out->aad_bytes, sizeof out->aad_bytes, &out->aad) ||
      !eax_decode_field(vector->msg, out->msg_bytes, sizeof out->msg_bytes, &out->msg) ||
      !eax_decode_field(vector->cipher_and_tag, out->cipher_bytes, sizeof out->cipher_bytes,
                        &combined) ||
      combined.length < sizeof out->tag_bytes)
    return 0;
  memcpy(out->tag_bytes, combined.data + combined.length - sizeof out->tag_bytes,
         sizeof out->tag_bytes);
  out->tag = (TC_bytes){out->tag_bytes, sizeof out->tag_bytes};
  out->cipher = (TC_bytes){out->cipher_bytes, combined.length - sizeof out->tag_bytes};
  return 1;
}
#endif

TC_TEST(test_eax_rfc)
{
  size_t i;

#if TC_AES_SBOX_RUNTIME_TABLES
  TC_AES_init_sbox();
#endif
#if TC_AES_KEY_BITS == 128
  for (i = 0; i < sizeof(eax_rfc_vectors) / sizeof(eax_rfc_vectors[0]); ++i) {
    static eax_decoded v;
    uint8_t generated[16], output[2048];

    munit_assert_true(eax_decode_vector(&eax_rfc_vectors[i], &v));
    munit_assert_int(TC_AES_EAX_encrypt((TC_bytes){v.key_bytes, TC_AES_KEYLEN}, v.nonce, v.aad,
                                        v.msg, (TC_buffer){output, v.msg.length},
                                        (TC_buffer){generated, v.tag.length}),
                     ==, TC_OK);
    munit_assert_memory_equal(v.cipher.length, output, v.cipher.data);
    munit_assert_memory_equal(v.tag.length, generated, v.tag.data);
    munit_assert_int(TC_AES_EAX_decrypt((TC_bytes){v.key_bytes, TC_AES_KEYLEN}, v.nonce, v.aad,
                                        v.cipher, v.tag, (TC_buffer){output, v.cipher.length}),
                     ==, TC_OK);
    munit_assert_memory_equal(v.msg.length, output, v.msg.data);
  }
#else
  (void)i;
#endif
  return MUNIT_OK;
}

static int eax_json_field(const char* line, const char* name, char* output, size_t capacity)
{
  char marker[32];
  const char* start;
  const char* end;
  size_t length;

  (void)snprintf(marker, sizeof(marker), "\"%s\"", name);
  start = strstr(line, marker);
  if (start == NULL)
    return 0;
  start = strchr(start + strlen(marker), ':');
  if (start == NULL || (start = strchr(start + 1, '"')) == NULL)
    return 0;
  end = strchr(start + 1, '"');
  if (end == NULL)
    return 0;
  length = (size_t)(end - start - 1);
  if (length >= capacity)
    return 0;
  memcpy(output, start + 1, length);
  output[length] = '\0';
  return 1;
}

static int eax_json_uint(const char* line, const char* name, unsigned* output)
{
  char marker[32];
  const char* start;
  char* end;
  unsigned long value;
  int marker_length;

  marker_length = snprintf(marker, sizeof(marker), "\"%s\"", name);
  if (marker_length < 0 || (size_t)marker_length >= sizeof(marker))
    return 0;
  start = strstr(line, marker);
  if (start == NULL)
    return 0;
  start = strchr(start + (size_t)marker_length, ':');
  if (start == NULL)
    return 0;
  do {
    ++start;
  } while (isspace((unsigned char)*start));
  if (*start < '0' || *start > '9')
    return 0;

  errno = 0;
  value = strtoul(start, &end, 10);
  if (end == start || errno == ERANGE || value > UINT_MAX)
    return 0;
  *output = (unsigned)value;
  return 1;
}

TC_TEST(test_eax_wycheproof)
{
  FILE* file;
  char line[4096];
  char key_text[4096] = {0}, iv_text[4096] = {0};
  char aad_text[4096] = {0}, msg_text[4096] = {0};
  char ct_text[4096] = {0}, tag_text[4096] = {0};
  char result[32] = {0};
  unsigned tc_id = 0;
  size_t vector_count = 0;

  file = tc_test_fopen(EAX_VECTOR_FILE, "rb");
  munit_assert_not_null(file);
  while (fgets(line, sizeof(line), file) != NULL) {
    unsigned parsed_id;
    if (eax_json_uint(line, "tcId", &parsed_id)) {
      tc_id = parsed_id;
      key_text[0] = iv_text[0] = aad_text[0] = msg_text[0] = '\0';
      ct_text[0] = tag_text[0] = result[0] = '\0';
    }
    (void)eax_json_field(line, "key", key_text, sizeof(key_text));
    (void)eax_json_field(line, "iv", iv_text, sizeof(iv_text));
    (void)eax_json_field(line, "aad", aad_text, sizeof(aad_text));
    (void)eax_json_field(line, "msg", msg_text, sizeof(msg_text));
    (void)eax_json_field(line, "ct", ct_text, sizeof(ct_text));
    (void)eax_json_field(line, "tag", tag_text, sizeof(tag_text));
    if (eax_json_field(line, "result", result, sizeof(result))) {
      uint8_t key[32], iv[2048], aad[2048], msg[2048], ct[2048], tag[32];
      uint8_t output[2048], generated[32];
      size_t key_len = 0, iv_len = 0, aad_len = 0, msg_len = 0, ct_len = 0, tag_len = 0;
      int key_decoded =
          tc_test_hex_decode(key_text, TC_TEST_HEX_SEPARATED, key, sizeof(key), &key_len);

      munit_assert_uint(tc_id, >, 0);
      ++vector_count;
      if (!key_decoded || key_len != TC_AES_KEYLEN)
        continue;
      munit_assert_true(
          tc_test_hex_decode(iv_text, TC_TEST_HEX_SEPARATED, iv, sizeof(iv), &iv_len));
      munit_assert_true(
          tc_test_hex_decode(aad_text, TC_TEST_HEX_SEPARATED, aad, sizeof(aad), &aad_len));
      munit_assert_true(
          tc_test_hex_decode(msg_text, TC_TEST_HEX_SEPARATED, msg, sizeof(msg), &msg_len));
      munit_assert_true(
          tc_test_hex_decode(ct_text, TC_TEST_HEX_SEPARATED, ct, sizeof(ct), &ct_len));
      munit_assert_true(
          tc_test_hex_decode(tag_text, TC_TEST_HEX_SEPARATED, tag, sizeof(tag), &tag_len));
      munit_assert_size(tag_len, ==, 16);
      if (strcmp(result, "valid") == 0) {
        munit_assert_int(TC_AES_EAX_encrypt((TC_bytes){key, TC_AES_KEYLEN}, (TC_bytes){iv, iv_len},
                                            (TC_bytes){aad, aad_len}, (TC_bytes){msg, msg_len},
                                            (TC_buffer){output, msg_len},
                                            (TC_buffer){generated, tag_len}),
                         ==, TC_OK);
        munit_assert_memory_equal(ct_len, output, ct);
        munit_assert_memory_equal(tag_len, generated, tag);
      }
      memset(output, 0xa5, sizeof(output));
      munit_assert_int(TC_AES_EAX_decrypt((TC_bytes){key, TC_AES_KEYLEN}, (TC_bytes){iv, iv_len},
                                          (TC_bytes){aad, aad_len}, (TC_bytes){ct, ct_len},
                                          (TC_bytes){tag, tag_len}, (TC_buffer){output, ct_len}),
                       ==, strcmp(result, "valid") == 0 ? TC_OK : TC_MISMATCH);
      if (strcmp(result, "valid") == 0)
        munit_assert_memory_equal(msg_len, output, msg);
    }
  }
  fclose(file);
  munit_assert_size(vector_count, ==, 240);
  return MUNIT_OK;
}

TC_TEST(test_eax_api)
{
  static const uint8_t key[TC_AES_KEYLEN] = {0x23, 0x39, 0x52, 0xde, 0xe4, 0xd5, 0xed, 0x5f,
                                             0x9b, 0x9c, 0x6d, 0x6f, 0xf8, 0x0f, 0xf4, 0x78};
  static const uint8_t nonce[16] = {0x62, 0xec, 0x67, 0xf9, 0xc3, 0xa4, 0xa4, 0x07,
                                    0xfc, 0xb2, 0xa8, 0xc4, 0x90, 0x31, 0xa8, 0xb3};
  static const uint8_t aad[8] = {0x6b, 0xfb, 0x91, 0x4f, 0xd0, 0x7e, 0xae, 0x6b};
  uint8_t message[32] = {0};
  uint8_t ciphertext[32] = {0};
  uint8_t tag[16] = {0};
  uint8_t bad[32];
  uint8_t bad_tag[16];
  uint8_t empty_tag[1];
  uint8_t untouched[32];

  munit_assert_int(
      TC_AES_EAX_encrypt((TC_bytes){key, TC_AES_KEYLEN}, (TC_bytes){nonce, sizeof(nonce)},
                         (TC_bytes){aad, sizeof(aad)}, (TC_bytes){message, sizeof(message)},
                         (TC_buffer){ciphertext, sizeof(message)}, (TC_buffer){tag, sizeof(tag)}),
      ==, TC_OK);

  memcpy(bad, message, sizeof(message));
  munit_assert_int(TC_AES_EAX_encrypt((TC_bytes){key, TC_AES_KEYLEN},
                                      (TC_bytes){nonce, sizeof(nonce)},
                                      (TC_bytes){aad, sizeof(aad)}, (TC_bytes){bad, sizeof(bad)},
                                      (TC_buffer){bad, sizeof(bad)}, (TC_buffer){tag, sizeof(tag)}),
                   ==, TC_OK);
  munit_assert_memory_equal(sizeof(ciphertext), bad, ciphertext);

  memcpy(bad, ciphertext, sizeof(ciphertext));
  munit_assert_int(TC_AES_EAX_decrypt((TC_bytes){key, TC_AES_KEYLEN},
                                      (TC_bytes){nonce, sizeof(nonce)},
                                      (TC_bytes){aad, sizeof(aad)}, (TC_bytes){bad, sizeof(bad)},
                                      (TC_bytes){tag, sizeof(tag)}, (TC_buffer){bad, sizeof(bad)}),
                   ==, TC_OK);
  munit_assert_memory_equal(sizeof(message), bad, message);

  memcpy(bad_tag, tag, sizeof(bad_tag));
  bad_tag[0] ^= 1;
  memset(bad, 0xa5, sizeof(bad));
  memset(untouched, 0xa5, sizeof(untouched));
  munit_assert_int(TC_AES_EAX_decrypt(
                       (TC_bytes){key, TC_AES_KEYLEN}, (TC_bytes){nonce, sizeof(nonce)},
                       (TC_bytes){aad, sizeof(aad)}, (TC_bytes){ciphertext, sizeof(ciphertext)},
                       (TC_bytes){bad_tag, sizeof(bad_tag)}, (TC_buffer){bad, sizeof(ciphertext)}),
                   ==, TC_MISMATCH);
  /* A mismatch wipes a separate output. */
  memset(untouched, 0, sizeof(ciphertext));
  munit_assert_memory_equal(sizeof(bad), bad, untouched);

  /* An in-place mismatch wipes the forged ciphertext. */
  memcpy(bad, ciphertext, sizeof(ciphertext));
  memset(untouched, 0, sizeof(untouched));
  munit_assert_int(
      TC_AES_EAX_decrypt((TC_bytes){key, TC_AES_KEYLEN}, (TC_bytes){nonce, sizeof(nonce)},
                         (TC_bytes){aad, sizeof(aad)}, (TC_bytes){bad, sizeof(bad)},
                         (TC_bytes){bad_tag, sizeof(bad_tag)}, (TC_buffer){bad, sizeof(bad)}),
      ==, TC_MISMATCH);
  munit_assert_memory_equal(sizeof(bad), bad, untouched);

  /* A zero-length tag never authenticates. Tag length errors are argument
   * errors, so an in-place buffer keeps its ciphertext. */
  memset(bad, 0xa5, sizeof(bad));
  memset(untouched, 0xa5, sizeof(untouched));
  munit_assert_int(
      TC_AES_EAX_decrypt((TC_bytes){key, TC_AES_KEYLEN}, (TC_bytes){nonce, sizeof(nonce)},
                         (TC_bytes){aad, sizeof(aad)}, (TC_bytes){ciphertext, sizeof(ciphertext)},
                         (TC_bytes){tag, 0}, (TC_buffer){bad, sizeof(ciphertext)}),
      ==, TC_ERROR);
  munit_assert_memory_equal(sizeof(bad), bad, untouched);
  memcpy(bad, ciphertext, sizeof(ciphertext));
  munit_assert_int(TC_AES_EAX_decrypt((TC_bytes){key, TC_AES_KEYLEN},
                                      (TC_bytes){nonce, sizeof(nonce)},
                                      (TC_bytes){aad, sizeof(aad)}, (TC_bytes){bad, sizeof(bad)},
                                      (TC_bytes){tag, 0}, (TC_buffer){bad, sizeof(bad)}),
                   ==, TC_ERROR);
  munit_assert_memory_equal(sizeof(bad), bad, ciphertext);
  munit_assert_int(
      TC_AES_EAX_decrypt((TC_bytes){key, TC_AES_KEYLEN}, (TC_bytes){nonce, sizeof(nonce)},
                         (TC_bytes){aad, sizeof(aad)}, (TC_bytes){bad, sizeof(bad)},
                         (TC_bytes){tag, TC_MIN_TAG_LEN - 1u}, (TC_buffer){bad, sizeof(bad)}),
      ==, TC_ERROR);
  munit_assert_memory_equal(sizeof(bad), bad, ciphertext);

  bad[0] = ciphertext[0] ^ 1;
  memcpy(bad + 1, ciphertext + 1, sizeof(ciphertext) - 1);
  munit_assert_int(TC_AES_EAX_decrypt((TC_bytes){key, TC_AES_KEYLEN},
                                      (TC_bytes){nonce, sizeof(nonce)},
                                      (TC_bytes){aad, sizeof(aad)}, (TC_bytes){bad, sizeof(bad)},
                                      (TC_bytes){tag, sizeof(tag)}, (TC_buffer){NULL, sizeof(bad)}),
                   ==, TC_ERROR);
  munit_assert_int(
      TC_AES_EAX_decrypt((TC_bytes){key, TC_AES_KEYLEN}, (TC_bytes){nonce, sizeof(nonce)},
                         (TC_bytes){aad, sizeof(aad)}, (TC_bytes){ciphertext, sizeof(ciphertext)},
                         (TC_bytes){tag, sizeof(tag)}, (TC_buffer){NULL, sizeof(ciphertext)}),
      ==, TC_ERROR);

  bad[0] = aad[0] ^ 1;
  munit_assert_int(
      TC_AES_EAX_decrypt((TC_bytes){key, TC_AES_KEYLEN}, (TC_bytes){nonce, sizeof(nonce)},
                         (TC_bytes){bad, sizeof(aad)}, (TC_bytes){ciphertext, sizeof(ciphertext)},
                         (TC_bytes){tag, sizeof(tag)}, (TC_buffer){bad, sizeof(ciphertext)}),
      ==, TC_MISMATCH);
  bad[0] = nonce[0] ^ 1;
  munit_assert_int(
      TC_AES_EAX_decrypt((TC_bytes){key, TC_AES_KEYLEN}, (TC_bytes){bad, sizeof(nonce)},
                         (TC_bytes){aad, sizeof(aad)}, (TC_bytes){ciphertext, sizeof(ciphertext)},
                         (TC_bytes){tag, sizeof(tag)}, (TC_buffer){bad, sizeof(ciphertext)}),
      ==, TC_MISMATCH);

  munit_assert_int(TC_AES_EAX_encrypt((TC_bytes){key, TC_AES_KEYLEN}, (TC_bytes){NULL, 0},
                                      (TC_bytes){NULL, 0}, (TC_bytes){NULL, 0},
                                      (TC_buffer){NULL, 0}, (TC_buffer){tag, sizeof(tag)}),
                   ==, TC_OK);
  munit_assert_int(TC_AES_EAX_decrypt((TC_bytes){key, TC_AES_KEYLEN}, (TC_bytes){NULL, 0},
                                      (TC_bytes){NULL, 0}, (TC_bytes){NULL, 0},
                                      (TC_bytes){tag, sizeof(tag)}, (TC_buffer){NULL, 0}),
                   ==, TC_OK);
  munit_assert_int(TC_AES_EAX_encrypt(
                       (TC_bytes){key, TC_AES_KEYLEN}, (TC_bytes){nonce, sizeof(nonce)},
                       (TC_bytes){aad, sizeof(aad)}, (TC_bytes){message, sizeof(message)},
                       (TC_buffer){ciphertext, sizeof(message)}, (TC_buffer){tag, sizeof(tag) + 1}),
                   ==, TC_ERROR);
  munit_assert_int(
      TC_AES_EAX_encrypt((TC_bytes){NULL, TC_AES_KEYLEN}, (TC_bytes){nonce, sizeof(nonce)},
                         (TC_bytes){aad, sizeof(aad)}, (TC_bytes){message, sizeof(message)},
                         (TC_buffer){ciphertext, sizeof(message)}, (TC_buffer){tag, sizeof(tag)}),
      ==, TC_ERROR);
  munit_assert_int(
      TC_AES_EAX_encrypt((TC_bytes){key, TC_AES_KEYLEN}, (TC_bytes){NULL, 1},
                         (TC_bytes){aad, sizeof(aad)}, (TC_bytes){message, sizeof(message)},
                         (TC_buffer){ciphertext, sizeof(message)}, (TC_buffer){tag, sizeof(tag)}),
      ==, TC_ERROR);
  munit_assert_int(
      TC_AES_EAX_encrypt((TC_bytes){key, TC_AES_KEYLEN}, (TC_bytes){nonce, sizeof(nonce)},
                         (TC_bytes){NULL, 1}, (TC_bytes){message, sizeof(message)},
                         (TC_buffer){ciphertext, sizeof(message)}, (TC_buffer){tag, sizeof(tag)}),
      ==, TC_ERROR);
  munit_assert_int(
      TC_AES_EAX_encrypt((TC_bytes){key, TC_AES_KEYLEN}, (TC_bytes){nonce, sizeof(nonce)},
                         (TC_bytes){aad, sizeof(aad)}, (TC_bytes){message, sizeof(message)},
                         (TC_buffer){ciphertext, sizeof(message)}, (TC_buffer){NULL, sizeof(tag)}),
      ==, TC_ERROR);
  munit_assert_int(
      TC_AES_EAX_encrypt((TC_bytes){key, TC_AES_KEYLEN}, (TC_bytes){nonce, sizeof(nonce)},
                         (TC_bytes){aad, sizeof(aad)}, (TC_bytes){message, sizeof(message)},
                         (TC_buffer){ciphertext, sizeof(message)}, (TC_buffer){empty_tag, 0}),
      ==, TC_ERROR);
  return MUNIT_OK;
}

/* The default entry points take TC_MIN_TAG_LEN..16 bytes and the _short_tag
 * forms take 1..TC_MIN_TAG_LEN - 1. A rejected length leaves every output
 * unchanged. A short tag is the leading bytes of the full tag. */
TC_TEST(test_eax_tag_policy)
{
  static const uint8_t key[TC_AES_KEYLEN] = {0x91, 0x94, 0x5d, 0x3f, 0x5f, 0x04, 0x6d, 0x2b,
                                             0x1a, 0x3c, 0x7e, 0x55, 0x60, 0x21, 0x0a, 0xc4};
  static const uint8_t nonce[12] = {0xbe, 0xca, 0xf0, 0x43, 0xb0, 0xa2,
                                    0x3d, 0x84, 0x31, 0x94, 0xba, 0x97};
  static const uint8_t aad[5] = {0x61, 0x62, 0x63, 0x64, 0x65};
  static const uint8_t message[21] = {0x70, 0x6c, 0x61, 0x69, 0x6e, 0x74, 0x65,
                                      0x78, 0x74, 0x2e, 0x31, 0x32, 0x33, 0x34,
                                      0x35, 0x36, 0x37, 0x38, 0x39, 0x30, 0x21};
  const TC_bytes n = {nonce, sizeof(nonce)}, a = {aad, sizeof(aad)};
  const TC_bytes m = {message, sizeof(message)};
  const size_t below = TC_MIN_TAG_LEN - 1u;
  uint8_t ciphertext[sizeof(message)], full[16], tag[16], output[sizeof(message)];

  munit_assert_int(TC_AES_EAX_encrypt((TC_bytes){key, TC_AES_KEYLEN}, n, a, m,
                                      (TC_buffer){ciphertext, sizeof(ciphertext)},
                                      (TC_buffer){full, sizeof(full)}),
                   ==, TC_OK);

  /* Default entry: min - 1 is rejected before any output is written. */
  memset(output, 0xa5, sizeof(output));
  memset(tag, 0xa5, sizeof(tag));
  munit_assert_int(TC_AES_EAX_encrypt((TC_bytes){key, TC_AES_KEYLEN}, n, a, m,
                                      (TC_buffer){output, sizeof(output)}, (TC_buffer){tag, below}),
                   ==, TC_ERROR);
  munit_assert_true(tc_test_all_value(output, sizeof(output), 0xa5));
  munit_assert_true(tc_test_all_value(tag, sizeof(tag), 0xa5));
  munit_assert_int(TC_AES_EAX_decrypt((TC_bytes){key, TC_AES_KEYLEN}, n, a,
                                      (TC_bytes){ciphertext, sizeof(ciphertext)},
                                      (TC_bytes){full, below}, (TC_buffer){output, sizeof(output)}),
                   ==, TC_ERROR);
  munit_assert_true(tc_test_all_value(output, sizeof(output), 0xa5));

  /* Default entry: min is accepted. */
  munit_assert_int(TC_AES_EAX_encrypt((TC_bytes){key, TC_AES_KEYLEN}, n, a, m,
                                      (TC_buffer){output, sizeof(output)},
                                      (TC_buffer){tag, TC_MIN_TAG_LEN}),
                   ==, TC_OK);
  munit_assert_memory_equal(TC_MIN_TAG_LEN, tag, full);
  munit_assert_int(TC_AES_EAX_decrypt((TC_bytes){key, TC_AES_KEYLEN}, n, a,
                                      (TC_bytes){ciphertext, sizeof(ciphertext)},
                                      (TC_bytes){full, TC_MIN_TAG_LEN},
                                      (TC_buffer){output, sizeof(output)}),
                   ==, TC_OK);
  munit_assert_memory_equal(sizeof(message), output, message);

  /* Short-tag entry: 0 and min are rejected with outputs unchanged. */
  memset(output, 0xa5, sizeof(output));
  memset(tag, 0xa5, sizeof(tag));
  munit_assert_int(TC_AES_EAX_encrypt_short_tag((TC_bytes){key, TC_AES_KEYLEN}, n, a, m,
                                                (TC_buffer){output, sizeof(output)},
                                                (TC_buffer){tag, 0}),
                   ==, TC_ERROR);
  munit_assert_int(TC_AES_EAX_encrypt_short_tag((TC_bytes){key, TC_AES_KEYLEN}, n, a, m,
                                                (TC_buffer){output, sizeof(output)},
                                                (TC_buffer){tag, TC_MIN_TAG_LEN}),
                   ==, TC_ERROR);
  munit_assert_int(TC_AES_EAX_encrypt_short_tag((TC_bytes){NULL, TC_AES_KEYLEN}, n, a, m,
                                                (TC_buffer){output, sizeof(output)},
                                                (TC_buffer){tag, below}),
                   ==, TC_ERROR);
  munit_assert_int(TC_AES_EAX_decrypt_short_tag((TC_bytes){key, TC_AES_KEYLEN}, n, a,
                                                (TC_bytes){ciphertext, sizeof(ciphertext)},
                                                (TC_bytes){full, TC_MIN_TAG_LEN},
                                                (TC_buffer){output, sizeof(output)}),
                   ==, TC_ERROR);
  munit_assert_int(TC_AES_EAX_decrypt_short_tag((TC_bytes){key, TC_AES_KEYLEN}, n, a,
                                                (TC_bytes){ciphertext, sizeof(ciphertext)},
                                                (TC_bytes){NULL, below},
                                                (TC_buffer){output, sizeof(output)}),
                   ==, TC_ERROR);
  munit_assert_true(tc_test_all_value(output, sizeof(output), 0xa5));
  munit_assert_true(tc_test_all_value(tag, sizeof(tag), 0xa5));

  /* Short-tag entry: 1, 2 and 3 bytes are below the 32-bit floor. */
  for (size_t length = 1; length < 4; ++length) {
    munit_assert_int(TC_AES_EAX_encrypt_short_tag((TC_bytes){key, TC_AES_KEYLEN}, n, a, m,
                                                  (TC_buffer){output, sizeof(output)},
                                                  (TC_buffer){tag, length}),
                     ==, TC_ERROR);
    munit_assert_int(TC_AES_EAX_decrypt_short_tag((TC_bytes){key, TC_AES_KEYLEN}, n, a,
                                                  (TC_bytes){ciphertext, sizeof(ciphertext)},
                                                  (TC_bytes){full, length},
                                                  (TC_buffer){output, sizeof(output)}),
                     ==, TC_ERROR);
    munit_assert_true(tc_test_all_value(output, sizeof(output), 0xa5));
    munit_assert_true(tc_test_all_value(tag, sizeof(tag), 0xa5));
  }

  /* Short-tag entry: 4 and min - 1 produce the leading tag bytes. */
  munit_assert_int(TC_AES_EAX_encrypt_short_tag((TC_bytes){key, TC_AES_KEYLEN}, n, a, m,
                                                (TC_buffer){output, sizeof(output)},
                                                (TC_buffer){tag, 4}),
                   ==, TC_OK);
  munit_assert_memory_equal(4, tag, full);
  munit_assert_int(TC_AES_EAX_decrypt_short_tag((TC_bytes){key, TC_AES_KEYLEN}, n, a,
                                                (TC_bytes){ciphertext, sizeof(ciphertext)},
                                                (TC_bytes){full, 4},
                                                (TC_buffer){output, sizeof(output)}),
                   ==, TC_OK);
  munit_assert_int(TC_AES_EAX_encrypt_short_tag((TC_bytes){key, TC_AES_KEYLEN}, n, a, m,
                                                (TC_buffer){output, sizeof(output)},
                                                (TC_buffer){tag, below}),
                   ==, TC_OK);
  munit_assert_memory_equal(sizeof(ciphertext), output, ciphertext);
  munit_assert_memory_equal(below, tag, full);
  munit_assert_true(tc_test_all_value(tag + below, sizeof(tag) - below, 0xa5));
  munit_assert_int(TC_AES_EAX_decrypt_short_tag((TC_bytes){key, TC_AES_KEYLEN}, n, a,
                                                (TC_bytes){ciphertext, sizeof(ciphertext)},
                                                (TC_bytes){full, below},
                                                (TC_buffer){output, sizeof(output)}),
                   ==, TC_OK);
  munit_assert_memory_equal(sizeof(message), output, message);

  /* A short-tag mismatch wipes the output. */
  memcpy(tag, full, sizeof(tag));
  tag[below - 1u] ^= 0x01u;
  munit_assert_int(TC_AES_EAX_decrypt_short_tag((TC_bytes){key, TC_AES_KEYLEN}, n, a,
                                                (TC_bytes){ciphertext, sizeof(ciphertext)},
                                                (TC_bytes){tag, below},
                                                (TC_buffer){output, sizeof(output)}),
                   ==, TC_MISMATCH);
  munit_assert_true(tc_test_all_zero(output, sizeof(output)));
  return MUNIT_OK;
}

MunitResult test_eax(const MunitParameter params[], void* data)
{
  return test_eax_rfc(params, data) == MUNIT_OK && test_eax_wycheproof(params, data) == MUNIT_OK &&
                 test_eax_api(params, data) == MUNIT_OK &&
                 test_eax_tag_policy(params, data) == MUNIT_OK
             ? MUNIT_OK
             : MUNIT_FAIL;
}

#endif /* EAX */

#if TC_AES_ENABLE_EAX_PRIME

TC_TEST(test_eax_prime_worked)
{
  /* The four AES-128 vectors of the C12.22 EAX' description submitted to NIST
   * (tests/vectors/aes/eax/eax_prime_c12_22.json). */
  static const uint8_t keys[][16] = {{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x01, 0x02,
                                      0x03, 0x04, 0x05, 0x06, 0x07, 0x08},
                                     {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x01, 0x02,
                                      0x03, 0x04, 0x05, 0x06, 0x07, 0x08},
                                     {0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0,
                                      0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x00},
                                     {0x66, 0x24, 0xc7, 0xe2, 0x30, 0x34, 0xe4, 0x03, 0x6f, 0xe5,
                                      0xcb, 0x3a, 0x8b, 0x5d, 0xab, 0x44}};
  static const uint8_t cleartext[][68] = {
      {0xa2, 0x0c, 0x06, 0x0a, 0x60, 0x7c, 0x86, 0xf7, 0x54, 0x01, 0x16, 0x00, 0x17, 0x02,
       0xa7, 0x03, 0x02, 0x01, 0x04, 0xa8, 0x03, 0x02, 0x01, 0x02, 0xac, 0x0f, 0xa2, 0x0d,
       0xa0, 0x0b, 0xa1, 0x09, 0x80, 0x01, 0x02, 0x81, 0x04, 0x48, 0xe9, 0x93, 0x88, 0xbe,
       0x19, 0x28, 0x17, 0x81, 0x15, 0x9a, 0xa6, 0x0d, 0x06, 0x0b, 0x60, 0x7c, 0x86, 0xf7,
       0x54, 0x01, 0x16, 0x00, 0x17, 0x82, 0x11, 0x02, 0x48, 0xe9, 0x93, 0x88},
      {0xa2, 0x0c, 0x06, 0x0a, 0x60, 0x7c, 0x86, 0xf7, 0x54, 0x01, 0x16, 0x00, 0x7b, 0x02,
       0xa7, 0x03, 0x02, 0x01, 0x04, 0xa8, 0x03, 0x02, 0x01, 0x02, 0xac, 0x0f, 0xa2, 0x0d,
       0xa0, 0x0b, 0xa1, 0x09, 0x80, 0x01, 0x02, 0x81, 0x04, 0x48, 0xf3, 0xd2, 0xf8, 0xbe,
       0x19, 0x28, 0x17, 0x81, 0x15, 0x9a, 0xa6, 0x0d, 0x06, 0x0b, 0x60, 0x7c, 0x86, 0xf7,
       0x54, 0x01, 0x16, 0x00, 0x7b, 0x82, 0x11, 0x02, 0x48, 0xf3, 0xd2, 0xf8},
      {0xa2, 0x0e, 0x06, 0x0c, 0x60, 0x86, 0x48, 0x01, 0x86, 0xfc, 0x2f, 0x81, 0x1c,
       0xaa, 0x4e, 0x01, 0xa8, 0x06, 0x02, 0x04, 0x39, 0xa0, 0x0e, 0xbb, 0xac, 0x0f,
       0xa2, 0x0d, 0xa0, 0x0b, 0xa1, 0x09, 0x80, 0x01, 0x00, 0x81, 0x04, 0x4b, 0xce,
       0xe2, 0xc3, 0xbe, 0x25, 0x28, 0x23, 0x81, 0x21, 0x88, 0xa6, 0x0a, 0x06, 0x08,
       0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x85, 0x63, 0x00, 0x4b, 0xce, 0xe2, 0xc3},
      {0xa2, 0x11, 0x06, 0x0f, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x85, 0x63, 0x8e, 0x7f,
       0x85, 0xf1, 0xc2, 0x4e, 0x01, 0xa8, 0x06, 0x02, 0x04, 0x2b, 0xc8, 0x1a, 0xa1, 0xac,
       0x0f, 0xa2, 0x0d, 0xa0, 0x0b, 0xa1, 0x09, 0x80, 0x01, 0x00, 0x81, 0x04, 0x4b, 0x97,
       0xd2, 0xcc, 0xbe, 0x39, 0x28, 0x37, 0x81, 0x35, 0x88, 0xa6, 0x09, 0x06, 0x07, 0x2b,
       0x06, 0x01, 0x04, 0x82, 0x85, 0x63, 0x00, 0x4b, 0x97, 0xd2, 0xcc}};
  static const size_t cleartext_len[] = {68, 68, 65, 67};
  static const uint8_t plaintext[][48] = {
      {0x54, 0x45, 0x4d, 0x50, 0x0b, 0x40, 0x00, 0x07, 0x00, 0x05, 0x1a, 0x00, 0x00, 0x02, 0x00,
       0xe4},
      {0x54, 0x45, 0x4d, 0x50, 0x0b, 0x40, 0x00, 0x07, 0x00, 0x05, 0x1a, 0x00, 0x00, 0x02, 0x00,
       0xe4},
      {0x17, 0x51, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30,
       0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x00, 0x00, 0x03, 0x30, 0x00, 0x01},
      {0x17, 0x51, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30,
       0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x00, 0x00,
       0x03, 0x30, 0x00, 0x01, 0x03, 0x30, 0x00, 0x78, 0x03, 0x30, 0x00, 0x79,
       0x03, 0x30, 0x00, 0x7a, 0x03, 0x30, 0x00, 0x7b, 0x03, 0x30, 0x00, 0x7d}};
  static const size_t plaintext_len[] = {16, 16, 28, 48};
  static const uint8_t expected_ciphertext[][48] = {
      {0x40, 0x31, 0xcc, 0x95, 0x7d, 0x4e, 0xdf, 0x9a, 0x35, 0x7f, 0x3d, 0xb0, 0xfa, 0x9f, 0xe8,
       0x38},
      {0x8d, 0x2f, 0xbb, 0x7a, 0x0a, 0x8c, 0x4d, 0x40, 0xed, 0xaa, 0x10, 0xa4, 0x64, 0x31, 0xc9,
       0xb8},
      {0x9c, 0xf3, 0x2c, 0x7e, 0xc2, 0x4c, 0x25, 0x0b, 0xe7, 0xb0, 0x74, 0x9f, 0xee, 0xe7,
       0x1a, 0x22, 0x0d, 0x0e, 0xee, 0x97, 0x6e, 0xc2, 0x3d, 0xbf, 0x0c, 0xaa, 0x08, 0xea},
      {0xbe, 0xb0, 0x98, 0x9f, 0xad, 0xb0, 0x20, 0xeb, 0x72, 0xba, 0x46, 0x35,
       0x3c, 0xc0, 0xa2, 0xac, 0x2a, 0x00, 0x7a, 0x10, 0x1a, 0xfe, 0xba, 0xf9,
       0x68, 0x0d, 0x3b, 0x96, 0x59, 0xf9, 0x91, 0x12, 0x1b, 0x86, 0x5f, 0x25,
       0x4f, 0x6a, 0xc9, 0x2c, 0xdd, 0x21, 0x3d, 0x31, 0xe3, 0xc4, 0xd2, 0xca}};
  static const uint8_t expected_tag[][4] = {{0x65, 0x55, 0xc0, 0x29},
                                            {0xfe, 0xc6, 0xd9, 0xe8},
                                            {0x00, 0x54, 0x3e, 0x66},
                                            {0xe6, 0xf8, 0x9b, 0x6d}};
  uint8_t ciphertext[80], tag[4], output[80];
  uint8_t boundary_cleartext[80], boundary_plaintext[80];
  uint8_t boundary_ciphertext[80], boundary_output[80], boundary_tag[4];
  /* Cleartext and plaintext lengths. test_eax_prime_short_cleartext covers
   * the refused cleartext lengths of one block or less. */
  static const size_t boundary_lengths[][2] = {{17, 0},  {17, 1},  {18, 16}, {19, 15},
                                               {17, 17}, {31, 32}, {32, 31}, {33, 33},
                                               {47, 1},  {17, 47}, {64, 64}, {79, 65}};
  size_t i;

#if TC_AES_SBOX_RUNTIME_TABLES
  TC_AES_init_sbox();
#endif
  for (i = 0; i < sizeof(plaintext_len) / sizeof(plaintext_len[0]); ++i) {
    munit_assert_int(TC_AES_EAX_PRIME_encrypt((TC_bytes){keys[i], TC_AES_KEYLEN},
                                              (TC_bytes){cleartext[i], cleartext_len[i]},
                                              (TC_bytes){plaintext[i], plaintext_len[i]},
                                              (TC_buffer){ciphertext, plaintext_len[i]},
                                              (TC_buffer){tag, TC_AES_EAX_PRIME_TAG_LEN}),
                     ==, TC_OK);
    munit_assert_memory_equal(plaintext_len[i], ciphertext, expected_ciphertext[i]);
    munit_assert_memory_equal(sizeof(tag), tag, expected_tag[i]);
    munit_assert_int(TC_AES_EAX_PRIME_decrypt((TC_bytes){keys[i], TC_AES_KEYLEN},
                                              (TC_bytes){cleartext[i], cleartext_len[i]},
                                              (TC_bytes){ciphertext, plaintext_len[i]},
                                              (TC_bytes){tag, TC_AES_EAX_PRIME_TAG_LEN},
                                              (TC_buffer){output, plaintext_len[i]}),
                     ==, TC_OK);
    munit_assert_memory_equal(plaintext_len[i], output, plaintext[i]);
  }

  for (i = 0; i < sizeof(boundary_lengths) / sizeof(boundary_lengths[0]); ++i) {
    size_t j;
    const size_t boundary_cleartext_len = boundary_lengths[i][0];
    const size_t boundary_plaintext_len = boundary_lengths[i][1];
    for (j = 0; j < boundary_cleartext_len; ++j)
      boundary_cleartext[j] = (uint8_t)(j * 37u + i);
    for (j = 0; j < boundary_plaintext_len; ++j)
      boundary_plaintext[j] = (uint8_t)(0xffu - j * 19u - i);
    munit_assert_int(
        TC_AES_EAX_PRIME_encrypt((TC_bytes){keys[0], TC_AES_KEYLEN},
                                 (TC_bytes){boundary_cleartext, boundary_cleartext_len},
                                 (TC_bytes){boundary_plaintext, boundary_plaintext_len},
                                 (TC_buffer){boundary_ciphertext, boundary_plaintext_len},
                                 (TC_buffer){boundary_tag, TC_AES_EAX_PRIME_TAG_LEN}),
        ==, TC_OK);
    munit_assert_int(
        TC_AES_EAX_PRIME_decrypt((TC_bytes){keys[0], TC_AES_KEYLEN},
                                 (TC_bytes){boundary_cleartext, boundary_cleartext_len},
                                 (TC_bytes){boundary_ciphertext, boundary_plaintext_len},
                                 (TC_bytes){boundary_tag, TC_AES_EAX_PRIME_TAG_LEN},
                                 (TC_buffer){boundary_output, boundary_plaintext_len}),
        ==, TC_OK);
    munit_assert_memory_equal(boundary_plaintext_len, boundary_output, boundary_plaintext);
    memcpy(boundary_output, boundary_plaintext, boundary_plaintext_len);
    boundary_tag[0] ^= 1;
    munit_assert_int(
        TC_AES_EAX_PRIME_decrypt((TC_bytes){keys[0], TC_AES_KEYLEN},
                                 (TC_bytes){boundary_cleartext, boundary_cleartext_len},
                                 (TC_bytes){boundary_ciphertext, boundary_plaintext_len},
                                 (TC_bytes){boundary_tag, TC_AES_EAX_PRIME_TAG_LEN},
                                 (TC_buffer){boundary_output, boundary_plaintext_len}),
        ==, TC_MISMATCH);
    munit_assert_true(tc_test_all_zero(boundary_output, boundary_plaintext_len));
    boundary_tag[0] ^= 1;

    if (boundary_plaintext_len != 0) {
      memcpy(boundary_output, boundary_plaintext, boundary_plaintext_len);
      boundary_ciphertext[boundary_plaintext_len - 1] ^= 1;
      munit_assert_int(
          TC_AES_EAX_PRIME_decrypt((TC_bytes){keys[0], TC_AES_KEYLEN},
                                   (TC_bytes){boundary_cleartext, boundary_cleartext_len},
                                   (TC_bytes){boundary_ciphertext, boundary_plaintext_len},
                                   (TC_bytes){boundary_tag, TC_AES_EAX_PRIME_TAG_LEN},
                                   (TC_buffer){boundary_output, boundary_plaintext_len}),
          ==, TC_MISMATCH);
      munit_assert_true(tc_test_all_zero(boundary_output, boundary_plaintext_len));
      boundary_ciphertext[boundary_plaintext_len - 1] ^= 1;
    }
    memcpy(boundary_output, boundary_plaintext, boundary_plaintext_len);
    boundary_cleartext[boundary_cleartext_len - 1] ^= 1;
    munit_assert_int(
        TC_AES_EAX_PRIME_decrypt((TC_bytes){keys[0], TC_AES_KEYLEN},
                                 (TC_bytes){boundary_cleartext, boundary_cleartext_len},
                                 (TC_bytes){boundary_ciphertext, boundary_plaintext_len},
                                 (TC_bytes){boundary_tag, TC_AES_EAX_PRIME_TAG_LEN},
                                 (TC_buffer){boundary_output, boundary_plaintext_len}),
        ==, TC_MISMATCH);
    munit_assert_true(tc_test_all_zero(boundary_output, boundary_plaintext_len));
    boundary_cleartext[boundary_cleartext_len - 1] ^= 1;
  }
  return MUNIT_OK;
}

TC_TEST(test_eax_prime_c12_22)
{
  static const uint8_t key[16] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                                  0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
  static const uint8_t cleartext[] = {
      0xa2, 0x0c, 0x06, 0x0a, 0x60, 0x7c, 0x86, 0xf7, 0x54, 0x01, 0x16, 0x00, 0x7b, 0x02,
      0xa7, 0x03, 0x02, 0x01, 0x04, 0xa8, 0x03, 0x02, 0x01, 0x02, 0xac, 0x0f, 0xa2, 0x0d,
      0xa0, 0x0b, 0xa1, 0x09, 0x80, 0x01, 0x02, 0x81, 0x04, 0x48, 0xf3, 0xd2, 0xf8, 0xbe,
      0x19, 0x28, 0x17, 0x81, 0x15, 0x9a, 0xa6, 0x0d, 0x06, 0x0b, 0x60, 0x7c, 0x86, 0xf7,
      0x54, 0x01, 0x16, 0x00, 0x7b, 0x82, 0x11, 0x02, 0x48, 0xf3, 0xd2, 0xf8};
  static const uint8_t plaintext[16] = {0x54, 0x45, 0x4d, 0x50, 0x0b, 0x40, 0x00, 0x07,
                                        0x00, 0x05, 0x1a, 0x00, 0x00, 0x02, 0x00, 0xe4};
  static const uint8_t expected_ciphertext[16] = {0x8d, 0x2f, 0xbb, 0x7a, 0x0a, 0x8c, 0x4d, 0x40,
                                                  0xed, 0xaa, 0x10, 0xa4, 0x64, 0x31, 0xc9, 0xb8};
  static const uint8_t expected_tag[4] = {0xfe, 0xc6, 0xd9, 0xe8};
  uint8_t ciphertext[sizeof(plaintext)];
  uint8_t tag[TC_AES_EAX_PRIME_TAG_LEN];
  uint8_t decrypted[sizeof(plaintext)];
  uint8_t bad_tag[TC_AES_EAX_PRIME_TAG_LEN];
  uint8_t bad_cleartext[sizeof(cleartext)];

#if TC_AES_SBOX_RUNTIME_TABLES
  TC_AES_init_sbox();
#endif
  munit_assert_int(TC_AES_EAX_PRIME_encrypt((TC_bytes){key, TC_AES_KEYLEN},
                                            (TC_bytes){cleartext, sizeof(cleartext)},
                                            (TC_bytes){plaintext, sizeof(plaintext)},
                                            (TC_buffer){ciphertext, sizeof(plaintext)},
                                            (TC_buffer){tag, TC_AES_EAX_PRIME_TAG_LEN}),
                   ==, TC_OK);
  munit_assert_memory_equal(sizeof(expected_ciphertext), ciphertext, expected_ciphertext);
  munit_assert_memory_equal(sizeof(expected_tag), tag, expected_tag);

  munit_assert_int(TC_AES_EAX_PRIME_decrypt((TC_bytes){key, TC_AES_KEYLEN},
                                            (TC_bytes){cleartext, sizeof(cleartext)},
                                            (TC_bytes){ciphertext, sizeof(ciphertext)},
                                            (TC_bytes){tag, TC_AES_EAX_PRIME_TAG_LEN},
                                            (TC_buffer){decrypted, sizeof(ciphertext)}),
                   ==, TC_OK);
  munit_assert_memory_equal(sizeof(plaintext), decrypted, plaintext);

  memcpy(decrypted, plaintext, sizeof(plaintext));
  munit_assert_int(TC_AES_EAX_PRIME_encrypt((TC_bytes){key, TC_AES_KEYLEN},
                                            (TC_bytes){cleartext, sizeof(cleartext)},
                                            (TC_bytes){decrypted, sizeof(decrypted)},
                                            (TC_buffer){decrypted, sizeof(decrypted)},
                                            (TC_buffer){tag, TC_AES_EAX_PRIME_TAG_LEN}),
                   ==, TC_OK);
  munit_assert_memory_equal(sizeof(expected_ciphertext), decrypted, expected_ciphertext);
  munit_assert_int(TC_AES_EAX_PRIME_decrypt((TC_bytes){key, TC_AES_KEYLEN},
                                            (TC_bytes){cleartext, sizeof(cleartext)},
                                            (TC_bytes){decrypted, sizeof(decrypted)},
                                            (TC_bytes){tag, TC_AES_EAX_PRIME_TAG_LEN},
                                            (TC_buffer){decrypted, sizeof(decrypted)}),
                   ==, TC_OK);
  munit_assert_memory_equal(sizeof(plaintext), decrypted, plaintext);

  memcpy(bad_tag, tag, sizeof(bad_tag));
  bad_tag[0] ^= 1;
  memset(decrypted, 0xa5, sizeof(decrypted));
  munit_assert_int(TC_AES_EAX_PRIME_decrypt((TC_bytes){key, TC_AES_KEYLEN},
                                            (TC_bytes){cleartext, sizeof(cleartext)},
                                            (TC_bytes){ciphertext, sizeof(ciphertext)},
                                            (TC_bytes){bad_tag, TC_AES_EAX_PRIME_TAG_LEN},
                                            (TC_buffer){decrypted, sizeof(ciphertext)}),
                   ==, TC_MISMATCH);
  for (size_t i = 0; i < sizeof(decrypted); ++i)
    munit_assert_uint(decrypted[i], ==, i < sizeof(ciphertext) ? 0 : 0xa5);

  /* An in-place mismatch wipes the forged ciphertext. */
  memcpy(decrypted, ciphertext, sizeof(ciphertext));
  munit_assert_int(TC_AES_EAX_PRIME_decrypt((TC_bytes){key, TC_AES_KEYLEN},
                                            (TC_bytes){cleartext, sizeof(cleartext)},
                                            (TC_bytes){decrypted, sizeof(decrypted)},
                                            (TC_bytes){bad_tag, TC_AES_EAX_PRIME_TAG_LEN},
                                            (TC_buffer){decrypted, sizeof(decrypted)}),
                   ==, TC_MISMATCH);
  for (size_t i = 0; i < sizeof(decrypted); ++i)
    munit_assert_uint(decrypted[i], ==, 0);

  ciphertext[0] ^= 1;
  memset(decrypted, 0xa5, sizeof(decrypted));
  munit_assert_int(TC_AES_EAX_PRIME_decrypt((TC_bytes){key, TC_AES_KEYLEN},
                                            (TC_bytes){cleartext, sizeof(cleartext)},
                                            (TC_bytes){ciphertext, sizeof(ciphertext)},
                                            (TC_bytes){tag, TC_AES_EAX_PRIME_TAG_LEN},
                                            (TC_buffer){decrypted, sizeof(ciphertext)}),
                   ==, TC_MISMATCH);
  for (size_t i = 0; i < sizeof(decrypted); ++i)
    munit_assert_uint(decrypted[i], ==, i < sizeof(ciphertext) ? 0 : 0xa5);
  ciphertext[0] ^= 1;

  memcpy(bad_cleartext, cleartext, sizeof(cleartext));
  bad_cleartext[0] ^= 1;
  memset(decrypted, 0xa5, sizeof(decrypted));
  munit_assert_int(TC_AES_EAX_PRIME_decrypt((TC_bytes){key, TC_AES_KEYLEN},
                                            (TC_bytes){bad_cleartext, sizeof(bad_cleartext)},
                                            (TC_bytes){ciphertext, sizeof(ciphertext)},
                                            (TC_bytes){tag, TC_AES_EAX_PRIME_TAG_LEN},
                                            (TC_buffer){decrypted, sizeof(ciphertext)}),
                   ==, TC_MISMATCH);
  for (size_t i = 0; i < sizeof(decrypted); ++i)
    munit_assert_uint(decrypted[i], ==, i < sizeof(ciphertext) ? 0 : 0xa5);

  munit_assert_int(TC_AES_EAX_PRIME_encrypt((TC_bytes){key, TC_AES_KEYLEN},
                                            (TC_bytes){cleartext, sizeof(cleartext)},
                                            (TC_bytes){plaintext, sizeof(plaintext)},
                                            (TC_buffer){ciphertext, sizeof(plaintext)},
                                            (TC_buffer){NULL, TC_AES_EAX_PRIME_TAG_LEN}),
                   ==, TC_ERROR);
  munit_assert_int(TC_AES_EAX_PRIME_decrypt((TC_bytes){key, TC_AES_KEYLEN},
                                            (TC_bytes){cleartext, sizeof(cleartext)},
                                            (TC_bytes){ciphertext, sizeof(ciphertext)},
                                            (TC_bytes){NULL, TC_AES_EAX_PRIME_TAG_LEN},
                                            (TC_buffer){decrypted, sizeof(ciphertext)}),
                   ==, TC_ERROR);
  munit_assert_int(TC_AES_EAX_PRIME_encrypt((TC_bytes){NULL, TC_AES_KEYLEN},
                                            (TC_bytes){cleartext, sizeof(cleartext)},
                                            (TC_bytes){plaintext, sizeof(plaintext)},
                                            (TC_buffer){ciphertext, sizeof(plaintext)},
                                            (TC_buffer){tag, TC_AES_EAX_PRIME_TAG_LEN}),
                   ==, TC_ERROR);
  munit_assert_int(TC_AES_EAX_PRIME_encrypt((TC_bytes){key, TC_AES_KEYLEN},
                                            (TC_bytes){NULL, sizeof(cleartext)},
                                            (TC_bytes){plaintext, sizeof(plaintext)},
                                            (TC_buffer){ciphertext, sizeof(plaintext)},
                                            (TC_buffer){tag, TC_AES_EAX_PRIME_TAG_LEN}),
                   ==, TC_ERROR);
  munit_assert_int(TC_AES_EAX_PRIME_encrypt((TC_bytes){key, TC_AES_KEYLEN},
                                            (TC_bytes){cleartext, sizeof(cleartext)},
                                            (TC_bytes){NULL, 1}, (TC_buffer){ciphertext, 1},
                                            (TC_buffer){tag, TC_AES_EAX_PRIME_TAG_LEN}),
                   ==, TC_ERROR);
  /* An empty message is tagged by the header MAC alone. */
  munit_assert_int(TC_AES_EAX_PRIME_encrypt((TC_bytes){key, TC_AES_KEYLEN},
                                            (TC_bytes){cleartext, sizeof(cleartext)},
                                            (TC_bytes){NULL, 0}, (TC_buffer){NULL, 0},
                                            (TC_buffer){tag, TC_AES_EAX_PRIME_TAG_LEN}),
                   ==, TC_OK);
  munit_assert_int(
      TC_AES_EAX_PRIME_decrypt((TC_bytes){key, TC_AES_KEYLEN},
                               (TC_bytes){cleartext, sizeof(cleartext)}, (TC_bytes){NULL, 0},
                               (TC_bytes){tag, TC_AES_EAX_PRIME_TAG_LEN}, (TC_buffer){NULL, 0}),
      ==, TC_OK);
  return MUNIT_OK;
}

/* Forgery and length condition from Minematsu, Lucks, Morita and Iwata,
 * "Attacks and Security Proofs of EAX-Prime" (FSE 2013). With a cleartext N of
 * 16 bytes ending in 0x80, C = N without that byte and a zero tag verify under
 * every key, because the header and ciphertext MACs cancel. */
TC_TEST(test_eax_prime_short_cleartext)
{
  static const uint8_t key[TC_AES_KEYLEN] = {1, 2, 3};
  static const size_t lengths[] = {0, 1, 15, TC_AES_BLOCKLEN};
  uint8_t cleartext[TC_AES_BLOCKLEN], text[TC_AES_BLOCKLEN - 1], output[TC_AES_BLOCKLEN - 1];
  uint8_t tag[TC_AES_EAX_PRIME_TAG_LEN] = {0};
  size_t i, j;

#if TC_AES_SBOX_RUNTIME_TABLES
  TC_AES_init_sbox();
#endif
  memset(cleartext, 'A', sizeof(cleartext));
  cleartext[sizeof(cleartext) - 1] = 0x80;
  memset(text, 'A', sizeof(text));
  memset(output, 0x5a, sizeof(output));
  munit_assert_int(TC_AES_EAX_PRIME_decrypt(
                       (TC_bytes){key, sizeof(key)}, (TC_bytes){cleartext, sizeof(cleartext)},
                       (TC_bytes){text, sizeof(text)}, (TC_bytes){tag, sizeof(tag)},
                       (TC_buffer){output, sizeof(output)}),
                   ==, TC_ERROR);
  for (j = 0; j < sizeof(output); ++j)
    munit_assert_uint8(output[j], ==, 0x5a);

  for (i = 0; i < sizeof(lengths) / sizeof(lengths[0]); ++i) {
    const TC_bytes header = {cleartext, lengths[i]};
    munit_assert_int(TC_AES_EAX_PRIME_encrypt(
                         (TC_bytes){key, sizeof(key)}, header, (TC_bytes){text, sizeof(text)},
                         (TC_buffer){output, sizeof(output)}, (TC_buffer){tag, sizeof(tag)}),
                     ==, TC_ERROR);
    /* In place as well: a refused decryption leaves the ciphertext intact. */
    munit_assert_int(TC_AES_EAX_PRIME_decrypt(
                         (TC_bytes){key, sizeof(key)}, header, (TC_bytes){text, sizeof(text)},
                         (TC_bytes){tag, sizeof(tag)}, (TC_buffer){text, sizeof(text)}),
                     ==, TC_ERROR);
    for (j = 0; j < sizeof(output); ++j) {
      munit_assert_uint8(output[j], ==, 0x5a);
      munit_assert_uint8(text[j], ==, 'A');
    }
    for (j = 0; j < sizeof(tag); ++j)
      munit_assert_uint8(tag[j], ==, 0);
  }
  return MUNIT_OK;
}

MunitResult test_eax_prime(const MunitParameter params[], void* data)
{
  return test_eax_prime_worked(params, data) == MUNIT_OK &&
                 test_eax_prime_c12_22(params, data) == MUNIT_OK &&
                 test_eax_prime_short_cleartext(params, data) == MUNIT_OK
             ? MUNIT_OK
             : MUNIT_FAIL;
}

#endif /* EAX_PRIME */

#endif

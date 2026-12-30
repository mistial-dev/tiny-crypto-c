/* SPDX-FileCopyrightText: Mistial Dev */
/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "doctest.h"
#if TC_ENABLE_BLOWFISH
#include <tiny_crypto/blowfish.hpp>
#include <cstring>

TEST_CASE("Blowfish published block")
{
  tiny_crypto::Blowfish cipher;
  const uint8_t key[8] = {};
  uint8_t block[8] = {};
  CHECK(cipher.init({key, sizeof key}) == TC_OK);
  CHECK(cipher.encrypt({block, sizeof block}) == TC_OK);
  CHECK(block[0] == 0x4e);
  CHECK(cipher.decrypt({block, sizeof block}) == TC_OK);
  CHECK(block[0] == 0);
  cipher.clear();
  CHECK(cipher.encrypt({block, sizeof block}) == TC_RESULT_ARGUMENT);
}

TEST_CASE("Blowfish published CBC blocks")
{
  tiny_crypto::Blowfish cipher;
  const uint8_t key[] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
                         0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87};
  uint8_t iv[] = {0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10};
  uint8_t blocks[] = {0x6b, 0x77, 0xb4, 0xd6, 0x30, 0x06, 0xde, 0xe6,
                      0x05, 0xb1, 0x56, 0xe2, 0x74, 0x03, 0x97, 0x93};
  const uint8_t final_iv[] = {0x05, 0xb1, 0x56, 0xe2, 0x74, 0x03, 0x97, 0x93};
  REQUIRE(cipher.init({key, sizeof key}) == TC_OK);
  REQUIRE(cipher.cbc_decrypt({iv, sizeof iv}, {blocks, sizeof blocks}) == TC_OK);
  CHECK(std::memcmp(blocks, "7654321 Now is t", sizeof blocks) == 0);
  CHECK(std::memcmp(iv, final_iv, sizeof iv) == 0);
}
#endif

#if TC_ENABLE_LRP
#include <tiny_crypto/lrp.hpp>

TEST_CASE("LRP AN12304 empty CMAC")
{
  tiny_crypto::LRP lrp;
  const uint8_t key[16] = {0x63, 0xa0, 0x16, 0x9b, 0x4d, 0x9f, 0xe4, 0x2c,
                           0x72, 0xb2, 0x78, 0x4c, 0x80, 0x6e, 0xac, 0x21};
  uint8_t tag[16] = {};
  CHECK(lrp.init({key, sizeof key}, 0) == TC_OK);
  CHECK(lrp.cmac({nullptr, 0}, {tag, sizeof tag}) == TC_OK);
  CHECK(tag[0] == 0x0e);
  lrp.clear();
  CHECK(lrp.cmac({nullptr, 0}, {tag, sizeof tag}) == TC_RESULT_ARGUMENT);
}
#endif

#if TC_ENABLE_LRP
/* AN12304 rev. 1.1 sections 3.2 to 3.4. */
TEST_CASE("LRP AN12304 eval and LRICB known answers")
{
  const uint8_t eval_key[16] = {0x56, 0x78, 0x26, 0xb8, 0xda, 0x8e, 0x76, 0x84,
                                0x32, 0xa9, 0x54, 0x8d, 0xbe, 0x4a, 0xa3, 0xa0};
  const uint8_t nibbles[2] = {0x13, 0x59};
  const uint8_t evaluated[16] = {0x1b, 0xa2, 0xc0, 0xc5, 0x78, 0x99, 0x6b, 0xc4,
                                 0x97, 0xdd, 0x18, 0x1c, 0x68, 0x85, 0xa9, 0xdd};
  const uint8_t crypt_key[16] = {0xef, 0xa5, 0xb7, 0x42, 0x9c, 0xd1, 0x53, 0xbf,
                                 0x00, 0x86, 0xde, 0xf9, 0x00, 0xc0, 0xf2, 0x35};
  const uint8_t ciphertext[16] = {0xea, 0x6e, 0x09, 0xac, 0x2f, 0xb9, 0x7e, 0x10,
                                  0x2d, 0x8c, 0xa6, 0x4c, 0x1c, 0xbc, 0x0c, 0x0c};
  const uint8_t plaintext[16] = {0xe7, 0xf6, 0x1e, 0x01, 0x2f, 0x4f, 0x32, 0x55,
                                 0x31, 0x2b, 0xa6, 0x8b, 0x1d, 0x2f, 0xda, 0xbf};
  tiny_crypto::LRP lrp;
  uint8_t output[16] = {};
  REQUIRE(lrp.init({eval_key, sizeof eval_key}, 2) == TC_OK);
  REQUIRE(lrp.eval({nibbles, sizeof nibbles}, 4, true, {output, sizeof output}) == TC_OK);
  CHECK(std::memcmp(output, evaluated, sizeof output) == 0);
  CHECK(lrp.eval({nibbles, sizeof nibbles}, 5, true, {output, sizeof output}) ==
        TC_RESULT_ARGUMENT);
  CHECK(std::memcmp(output, evaluated, sizeof output) == 0);
  REQUIRE(lrp.init({crypt_key, sizeof crypt_key}, 0) == TC_OK);
  std::memcpy(output, plaintext, sizeof output);
  REQUIRE(lrp.crypt(0x9036ffffu, false, {output, sizeof output}) == TC_OK);
  CHECK(std::memcmp(output, ciphertext, sizeof output) == 0);
  /* The second block would need a counter above 2^32 - 1. */
  uint8_t blocks[32] = {};
  const uint8_t unchanged[32] = {};
  CHECK(lrp.crypt(UINT32_MAX, true, {blocks, sizeof blocks}) == TC_RESULT_LIMIT);
  CHECK(std::memcmp(blocks, unchanged, sizeof blocks) == 0);
  REQUIRE(lrp.crypt(0x9036ffffu, true, {output, sizeof output}) == TC_OK);
  CHECK(std::memcmp(output, plaintext, sizeof output) == 0);
}
#endif

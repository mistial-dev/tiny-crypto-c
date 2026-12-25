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

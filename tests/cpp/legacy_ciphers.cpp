/* SPDX-FileCopyrightText: Mistial Dev */
/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "doctest.h"
#if TC_ENABLE_BLOWFISH
#include <tiny_crypto/blowfish.hpp>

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
}
#endif

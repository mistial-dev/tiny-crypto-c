/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/tiny_crypto.hpp>
#include <doctest.h>
#include <cstring>

TEST_CASE("Dynamic AES wrappers and lifecycle")
{
  tiny_crypto::AESDynamic cipher;
  tiny_crypto::AESDynamicCMAC mac;
  uint8_t key[32] = {}, block[16] = {}, original[16] = {}, iv[16] = {};
  CHECK(cipher.encrypt(block) == TC_ERROR);
  CHECK(mac.finish(block) == TC_ERROR);
  for (size_t length = 16; length <= 32; length += 8) {
    REQUIRE(cipher.init({key, length}) == TC_OK);
    REQUIRE(cipher.encrypt(block) == TC_OK);
    REQUIRE(cipher.decrypt(block) == TC_OK);
    CHECK(std::memcmp(block, original, 16) == 0);
    std::memset(iv, 0, sizeof iv);
    REQUIRE(cipher.cbc_encrypt(iv, block) == TC_OK);
    std::memset(iv, 0, sizeof iv);
    REQUIRE(cipher.cbc_decrypt(iv, block) == TC_OK);
    CHECK(std::memcmp(block, original, 16) == 0);
    REQUIRE(mac.init({key, length}) == TC_OK);
    REQUIRE(mac.update({block, 16}) == TC_OK);
    REQUIRE(mac.finish(block) == TC_OK);
    CHECK(mac.finish(block) == TC_ERROR);
    std::memset(block, 0, sizeof block);
  }
  cipher.clear();
  CHECK(cipher.decrypt(block) == TC_ERROR);

  /* Array keys deduce their length, and a bad length leaves the object
   * unkeyed. */
  REQUIRE(cipher.init(key) == TC_OK);
  CHECK(cipher.init({key, 20}) == TC_ERROR);
  CHECK(cipher.encrypt(block) == TC_ERROR);
  const uint8_t message[16] = {};
  REQUIRE(mac.init(key) == TC_OK);
  CHECK(mac.update(message) == TC_OK);
  CHECK(mac.init({key, 20}) == TC_ERROR);
  CHECK(mac.update(message) == TC_ERROR);
  CHECK(mac.finish(block) == TC_ERROR);
}

#if TC_AES_DYNAMIC_CMAC_VERIFY_MASK
/* RFC 4493 section 4, empty message. */
TEST_CASE("Dynamic AES verifies a CMAC tag")
{
  const uint8_t key[16] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
                           0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};
  uint8_t tag[16] = {0xbb, 0x1d, 0x69, 0x29, 0xe9, 0x59, 0x37, 0x28,
                     0x7f, 0xa3, 0x7d, 0x12, 0x9b, 0x75, 0x67, 0x46};
  tiny_crypto::AESDynamic cipher;
  REQUIRE(cipher.init(key) == TC_OK);
  CHECK(cipher.verify_cmac({nullptr, 0}, {tag, sizeof tag}) == TC_OK);
  tag[0] ^= 1;
  CHECK(cipher.verify_cmac({nullptr, 0}, {tag, sizeof tag}) == TC_MISMATCH);
}
#endif

TEST_CASE("Dynamic AES span overloads require one block")
{
  tiny_crypto::AESDynamic cipher;
  const uint8_t key[16] = {};
  uint8_t block[16] = {}, expected[16] = {};
  REQUIRE(cipher.init(key) == TC_OK);
  REQUIRE(cipher.encrypt(expected) == TC_OK);
  CHECK(cipher.encrypt({block, sizeof block - 1}) == TC_ERROR);
  CHECK(block[0] == 0);
  REQUIRE(cipher.encrypt({block, sizeof block}) == TC_OK);
  CHECK(std::memcmp(block, expected, sizeof block) == 0);
  CHECK(cipher.decrypt({block, sizeof block - 1}) == TC_ERROR);
}

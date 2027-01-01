/*
 * SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * PlatformIO / Arduino example: DES-CTR encrypt then decrypt. Build with
 * -DTC_ENABLE_DES=1. Single DES has a 56-bit key. Use it only where a
 * protocol requires it.
 */

#include <tiny_crypto/des.hpp>
#include <string.h>

#include "arduino_main.h"

static int des_ctr_roundtrip(void)
{
  static const uint8_t key[8] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef};
  static const uint8_t iv[8] = {0};
  uint8_t buf[16] = "hello DES CTR!!";
  uint8_t orig[16];
  /* The destructor clears the key schedule on every path. */
  tiny_crypto::DES des;

  memcpy(orig, buf, sizeof(buf));
  /* Encrypt, then reset the IV and apply the same keystream to decrypt. */
  if (des.init(key, iv) != TC_OK || des.xcrypt_ctr(buf) != TC_OK || des.set_iv(iv) != TC_OK ||
      des.xcrypt_ctr(buf) != TC_OK)
    return 1;
  return memcmp(buf, orig, sizeof(buf)) == 0 ? 0 : 1;
}

TC_EXAMPLE_ENTRY(des_ctr_roundtrip)

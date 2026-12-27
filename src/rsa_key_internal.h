/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_RSA_KEY_INTERNAL_H_
#define TC_RSA_KEY_INTERNAL_H_
#include <tiny_crypto/common.h>
#include <string.h>

/* Modulus width bit for the native RSA operation selectors. */
static inline unsigned tc_rsa_modulus_mask(size_t length)
{
  switch (length) {
  case 128:
    return 1u;
  case 256:
    return 2u;
  case 384:
    return 4u;
  case 512:
    return 8u;
  case 1024:
    /* 0, as for any unknown size, when TC_RSA_ENABLE_VERIFY_8192 is off. */
    return TC_RSA_VERIFY_ONLY_WIDTHS;
  default:
    return 0;
  }
}

/* Whether only verification accepts this modulus length. A constant 0 when
 * no such width is built, so the callers' checks compile away. */
static inline int tc_rsa_verify_only_size(size_t length)
{
  return (TC_RSA_VERIFY_ONLY_WIDTHS & tc_rsa_modulus_mask(length)) != 0;
}

/* RSA public-key shape over minimal big-endian magnitudes (RFC 8017 section
 * 3.1): n and e odd and 3 <= e < n. Readers of X.509 SubjectPublicKeyInfo,
 * card-verifiable certificates and RSA keys share this rule. The RSA layer
 * adds its modulus size policy. */
static inline int tc_rsa_public_shape_valid(TC_bytes modulus, TC_bytes exponent)
{
  return modulus.length && exponent.length && exponent.length <= modulus.length &&
         (modulus.data[modulus.length - 1] & 1) && (exponent.data[exponent.length - 1] & 1) &&
         !(exponent.length == 1 && exponent.data[0] < 3) &&
         !(exponent.length == modulus.length &&
           memcmp(exponent.data, modulus.data, modulus.length) >= 0);
}
#endif

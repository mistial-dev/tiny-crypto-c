/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* Scratch for Ed25519 and Ed448 verification (RFC 8032, FIPS 186-5 section 7)
 * through the native X.509 signature provider.
 * Configuration: TC_ENABLE_ED25519 and TC_ENABLE_ED448, both off by default.
 * Contracts: docs/api.md. Guide: docs/x509-crypto.md. */
#ifndef TINY_CRYPTO_EDDSA_H_
#define TINY_CRYPTO_EDDSA_H_
#include <tiny_crypto/common.h>

/** Scratch for one verification, sized for the larger enabled curve. Members
 * are private. The caller owns it, and each concurrent call needs its own.
 * A verification that starts arithmetic wipes it before returning. The type is
 * incomplete when both curves are disabled. */
typedef struct TC_EdDSA_workspace TC_EdDSA_workspace;

#if TC_ENABLE_ED25519 || TC_ENABLE_ED448
#include <tiny_crypto/ec.h>
#if TC_ENABLE_ED25519
#include <tiny_crypto/hash.h>
#endif
#if TC_ENABLE_ED448
#include <tiny_crypto/keccak.h>
#endif

#if TC_ENABLE_ED448
#define TC_EDDSA_FIELD_BITS 448
#define TC_EDDSA_DIGEST_BYTES 114
#else
#define TC_EDDSA_FIELD_BITS 256
#define TC_EDDSA_DIGEST_BYTES 64
#endif
#define TC_EDDSA_WORDS (TC_EDDSA_FIELD_BITS / TC_EC_WORD_BITS)
/* Field elements: four of field constants, the curve constant d, four points,
 * seven temporaries and two scalars. */
#define TC_EDDSA_SLOTS 26

/* The hash of the curve being verified. Private. */
typedef union {
#if TC_ENABLE_ED25519
  struct TC_SHA512_ctx sha512;
#endif
#if TC_ENABLE_ED448
  TC_Keccak_state shake;
#endif
} TC_EdDSA_hash;

struct TC_EdDSA_workspace {
  TC_EC_word slots[TC_EDDSA_SLOTS][TC_EDDSA_WORDS];
  TC_EC_word product[2 * TC_EDDSA_WORDS + 2];
  TC_EdDSA_hash hash;
  uint8_t bytes[TC_EDDSA_DIGEST_BYTES];
};
#endif
#endif

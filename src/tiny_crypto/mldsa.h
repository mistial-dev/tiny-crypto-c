/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* Sizes and caller storage for ML-DSA-44, ML-DSA-65 and ML-DSA-87 signature
 * verification (FIPS 204, RFC 9881). The native X.509 provider verifies with
 * this scratch. Contracts: docs/api.md. Guide: docs/x509-crypto.md.
 * Configuration: TC_ENABLE_ML_DSA with TC_MLDSA_ENABLE_44, TC_MLDSA_ENABLE_65
 * and TC_MLDSA_ENABLE_87. */
#ifndef TINY_CRYPTO_MLDSA_H_
#define TINY_CRYPTO_MLDSA_H_
#include <tiny_crypto/common.h>
#include <tiny_crypto/keccak.h>

/** Verification scratch. Its members exist in builds with ML-DSA. */
typedef struct TC_MLDSA_workspace TC_MLDSA_workspace;

/* Encoded sizes in bytes (FIPS 204 section 4, Table 2). */
#define TC_MLDSA44_PUBLIC_KEY_BYTES 1312u
#define TC_MLDSA65_PUBLIC_KEY_BYTES 1952u
#define TC_MLDSA87_PUBLIC_KEY_BYTES 2592u
#define TC_MLDSA44_SIGNATURE_BYTES 2420u
#define TC_MLDSA65_SIGNATURE_BYTES 3309u
#define TC_MLDSA87_SIGNATURE_BYTES 4627u

#if TC_ENABLE_ML_DSA
/* Longest context string (FIPS 204 Algorithm 3). */
#define TC_MLDSA_MAX_CONTEXT_BYTES 255u
/* Coefficients of one polynomial (FIPS 204 section 2.3). */
#define TC_MLDSA_N 256u

/* Scratch for one verification, the same size for all parameter sets. The
 * caller owns it, passes it uninitialized and may reuse it after return. It
 * holds public values only. */
struct TC_MLDSA_workspace {
  uint32_t sum[TC_MLDSA_N];       /* one row of A*z - c*t1*2^d */
  uint32_t factor[TC_MLDSA_N];    /* NTT of z[j], then of t1[i]*2^d */
  uint32_t challenge[TC_MLDSA_N]; /* NTT of c */
  TC_Keccak_state expand;         /* H(pk), mu, SampleInBall and ExpandA */
  TC_Keccak_state commitment;     /* H(mu || w1Encode(w1)) */
};

#endif
#endif

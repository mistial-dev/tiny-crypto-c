/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* Ed25519 and Ed448 signature verification, pure variants (RFC 8032 sections
 * 5.1 and 5.2, FIPS 186-5 section 7). Signing is absent.
 *
 * Accepted signatures, for both curves:
 *  - The public key and R are canonical encodings (RFC 8032 sections 5.1.3 and
 *    5.2.3, FIPS 186-5 section 7.3): y < p, no negative zero, and zero in the
 *    unused bits of an Ed448 encoding.
 *  - 0 <= S < L (RFC 8032 section 8.4, FIPS 186-5 section 7.7 step 1).
 *  - [S]B = R + [k]A, the cofactorless equation. RFC 8032 sections 5.1.7 and
 *    5.2.7 step 3 and FIPS 186-5 section 7.7 step 3 give [2^c S]B = [2^c]R +
 *    [2^c k]A and allow this stricter form. k is the hash reduced modulo L.
 *    The computed point is encoded and compared with R, so R is never decoded
 *    and a non-canonical R cannot match.
 *  - A public key of order dividing the cofactor is rejected. Neither document
 *    asks for this. No private key produces such a key, and it lets one
 *    signature pass for many messages. Keys with a torsion component beside a
 *    point of order L are accepted. */
#ifndef TC_EDDSA_INTERNAL_H_
#define TC_EDDSA_INTERNAL_H_

#include <tiny_crypto/eddsa.h>

#if TC_ENABLE_ED25519 || TC_ENABLE_ED448
#if TC_ENABLE_ED448
#include "keccak_internal.h"
#endif

/* Encoded public key and signature lengths in bytes (RFC 8032 sections 5.1.5,
 * 5.1.6, 5.2.5 and 5.2.6). */
#define TC_ED25519_PUBLIC_KEY_BYTES 32u
#define TC_ED25519_SIGNATURE_BYTES 64u
#define TC_ED448_PUBLIC_KEY_BYTES 57u
#define TC_ED448_SIGNATURE_BYTES 114u
/* Longest Ed448 context (RFC 8032 section 5.2). */
#define TC_ED448_CONTEXT_BYTES 255u

/* Work units per verification, on the scale of TC_EC_operation_work: one unit
 * per field bit for each of two point decodings, two scalar multiplications
 * and the affine conversion, and one for the key checks. Hashing the message is
 * not counted. */
#define TC_ED25519_VERIFY_WORK (5u * 255u + 1u)
#define TC_ED448_VERIFY_WORK (5u * 448u + 1u)

#ifdef __cplusplus
extern "C" {
#endif

/* Verify signature over the concatenation of message_parts spans.
 *
 * public_key and signature are the RFC 8032 encodings. message may be NULL when
 * message_parts is 0, and each part may be empty. All inputs are borrowed for
 * the call and stay unchanged. workspace and work are disjoint from each other
 * and from every input, including the array of parts.
 *
 * TC_RESULT_OK        the signature verifies.
 * TC_RESULT_ARGUMENT  NULL pointer, invalid span, overlapping storage or an
 *                     Ed448 context over 255 bytes.
 * TC_RESULT_INVALID   wrong key or signature length, or, after the work
 *                     charge, a rejected key or signature.
 * TC_RESULT_LIMIT     work below the cost of the curve.
 * TC_RESULT_ERROR     the hash rejected the message length.
 *
 * ARGUMENT, a length INVALID and LIMIT leave work and workspace untouched.
 * Otherwise work loses the full cost, whatever the result. All inputs are
 * public, and the running time depends on them. */
#if TC_ENABLE_ED25519
TC_result tc_ed25519_verify(TC_bytes public_key, const TC_bytes* message, size_t message_parts,
                            TC_bytes signature, TC_EdDSA_workspace* workspace,
                            TC_work_budget* work);
#endif
#if TC_ENABLE_ED448
/* context is the RFC 8032 section 5.2 context string. X.509 and CMS use the
 * empty one (RFC 8410 section 3, RFC 8419 section 1). */
TC_result tc_ed448_verify(TC_bytes public_key, const TC_bytes* message, size_t message_parts,
                          TC_bytes signature, TC_bytes context, TC_EdDSA_workspace* workspace,
                          TC_work_budget* work);
#endif

#ifdef __cplusplus
}
#endif
#endif
#endif

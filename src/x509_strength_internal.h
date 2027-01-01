/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Default minimum strength for keys and signatures in path, CRL, OCSP and CMS
 * validation. The PKIX RFCs set no minimum. The defaults follow NIST
 * SP 800-131A Rev. 2, which limits these to legacy use when verifying:
 *
 * - Table 2: RSA below 2048 bits and curves below 224 bits, which give less
 *   than 112 bits of security. DSA has no rule here, because its signatures
 *   are unsupported at every size.
 * - Table 8: SHA-1 for digital signature verification.
 *
 * MD2, MD4 and MD5 signatures are always rejected (RFC 6149, RFC 6150,
 * RFC 6151). An algorithm the library does not list reaches the application's
 * provider, which owns its strength.
 *
 * TC_X509_PATH_ALLOW_WEAK_KEYS and TC_X509_PATH_ALLOW_SHA1 lift one rule each. */
#ifndef TC_X509_STRENGTH_INTERNAL_H_
#define TC_X509_STRENGTH_INTERNAL_H_
#include <tiny_crypto/x509_path.h>

/* 1 when flags allow the key's size. A size the parser could not determine
 * passes, so an unknown algorithm is left to the signature provider. */
int tc_x509_key_strength_accepted(const TC_X509_public_key* key, unsigned flags);

/* Signature provider that checks the key and signature hash before calling
 * provider. A rejected signature returns TC_X509_SIGNATURE_INVALID. Reserve
 * the guard for one operation at a time and keep it at a fixed address while
 * guarded is in use, because guarded.context points to it. */
typedef struct {
  const TC_X509_signature_provider* provider;
  unsigned flags;
  TC_X509_signature_provider guarded;
} tc_x509_strength_guard;

/* Bind guard to a borrowed provider and TC_X509_PATH_* flags. Callbacks that
 * provider lacks stay NULL. Returns &guard->guarded. */
const TC_X509_signature_provider*
tc_x509_strength_guard_bind(tc_x509_strength_guard* guard,
                            const TC_X509_signature_provider* provider, unsigned flags);
#endif

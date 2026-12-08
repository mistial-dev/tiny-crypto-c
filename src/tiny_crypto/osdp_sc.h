/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* Detached OSDP Secure Channel cryptography for ACU and PD.
 * Standards: SIA OSDP v2.2 Annex D. The caller handles framing and transport.
 * Configuration: TC_ENABLE_OSDP_SC uses private AES-128 and CBC helpers.
 * Contracts: docs/api.md. */
#ifndef TINY_CRYPTO_OSDP_SC_H_
#define TINY_CRYPTO_OSDP_SC_H_

#include <tiny_crypto/common.h>

#if TC_ENABLE_OSDP_SC
#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
  TC_OSDP_SC_OK,
  TC_OSDP_SC_ARGUMENT,
  TC_OSDP_SC_BUFFER,
  TC_OSDP_SC_STATE,
  TC_OSDP_SC_AUTH
} TC_OSDP_SC_result;

typedef enum { TC_OSDP_SC_PROVISIONED = 1, TC_OSDP_SC_INSTALLATION = 2 } TC_OSDP_SC_key_source;

/* Initialize with {0}. The fields of this storage are private. Treat a live
 * session as a single owner and call clear before reuse or release. */
typedef struct {
  uint8_t storage[546];
} TC_OSDP_SC_session;

/* Key selection for a cryptographic handshake. Installation mode uses
 * SCBK-D and an empty scbk. Provisioned mode uses a distinct 16-byte key. */
typedef struct {
  TC_OSDP_SC_key_source source;
  TC_bytes scbk;
} TC_OSDP_SC_key;

/* The application transports and validates the handshake fields. Supply
 * fresh eight-byte random values. Each output buffer must hold 16 bytes
 * and be disjoint from the session and all inputs. Authentication failure
 * clears the session. Clear explicitly if the peer rejects authentication. */
TC_OSDP_SC_result TC_OSDP_SC_acu_start(TC_OSDP_SC_session* session, const TC_OSDP_SC_key* key,
                                       TC_bytes acu_random);
TC_OSDP_SC_result TC_OSDP_SC_pd_start(TC_OSDP_SC_session* session, const TC_OSDP_SC_key* key,
                                      TC_bytes acu_random, TC_bytes pd_random, TC_buffer pd_proof);
TC_OSDP_SC_result TC_OSDP_SC_acu_verify(TC_OSDP_SC_session* session, TC_bytes pd_random,
                                        TC_bytes pd_proof, TC_buffer acu_proof);
TC_OSDP_SC_result TC_OSDP_SC_pd_complete(TC_OSDP_SC_session* session, TC_bytes acu_proof,
                                         TC_buffer initial_rmac);
TC_OSDP_SC_result TC_OSDP_SC_acu_complete(TC_OSDP_SC_session* session, TC_bytes initial_rmac);

/* Query the padded ciphertext size. Empty data needs zero bytes. */
TC_OSDP_SC_result TC_OSDP_SC_ciphertext_size(size_t plaintext, size_t* ciphertext);

/* Authenticate prefix followed by ciphertext. The prefix contains the
 * application-encoded bytes covered by the MAC. For authentication without
 * encryption, put all authenticated bytes in the prefix and pass empty data.
 * Seal writes the queried ciphertext length and four tag bytes. Open checks
 * the tag before decrypting and needs output capacity for the ciphertext.
 * The session, output buffers and length result must be mutually disjoint
 * and disjoint from the inputs. A failed authentication clears the session. */
TC_OSDP_SC_result TC_OSDP_SC_seal(TC_OSDP_SC_session* session, TC_bytes prefix, TC_bytes plaintext,
                                  TC_buffer ciphertext, TC_buffer tag);
TC_OSDP_SC_result TC_OSDP_SC_open(TC_OSDP_SC_session* session, TC_bytes prefix, TC_bytes ciphertext,
                                  TC_bytes tag, TC_buffer plaintext, size_t* written);

/* Return 1 when the established session uses the default installation key
 * SCBK-D. Return 0 for a provisioned, pending, cleared or NULL session. */
int TC_OSDP_SC_uses_installation_key(const TC_OSDP_SC_session* session);

/* Wipe the session. NULL is ignored. */
void TC_OSDP_SC_clear(TC_OSDP_SC_session* session);

#ifdef __cplusplus
}
#endif
#endif
#endif

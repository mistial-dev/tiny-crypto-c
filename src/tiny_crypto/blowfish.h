/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* Legacy Blowfish block operations and CBC decryption.
 * Configuration: TC_ENABLE_BLOWFISH. Contracts: docs/api.md. */
#ifndef TINY_CRYPTO_BLOWFISH_H_
#define TINY_CRYPTO_BLOWFISH_H_

#include <tiny_crypto/common.h>

#if TC_ENABLE_BLOWFISH
/** Caller-owned Blowfish schedule. Keep its fields private and clear after use. */
struct TC_Blowfish_ctx {
  uint32_t words[1042];
  uint8_t active;
};

#ifdef __cplusplus
extern "C" {
#endif
/** Prepare an 8- to 448-bit key in whole bytes. Key and context must be disjoint.
 * Invalid key lengths clear the context. Overlapping input leaves it unchanged. */
TC_result TC_Blowfish_init(struct TC_Blowfish_ctx* ctx, TC_bytes key);
/** Clear the caller-owned context. NULL is allowed. */
void TC_Blowfish_clear(struct TC_Blowfish_ctx* ctx);
/** Encrypt one 8-byte block in place. A rejected call leaves the block unchanged. */
TC_result TC_Blowfish_encrypt(const struct TC_Blowfish_ctx* ctx, TC_buffer block);
/** Decrypt one 8-byte block in place. A rejected call leaves the block unchanged. */
TC_result TC_Blowfish_decrypt(const struct TC_Blowfish_ctx* ctx, TC_buffer block);
/** Decrypt whole blocks in place with an 8-byte IV. On success the IV holds the
 * final ciphertext block. All spans must be disjoint. A rejected call changes neither. */
TC_result TC_Blowfish_CBC_decrypt(const struct TC_Blowfish_ctx* ctx, TC_buffer iv, TC_buffer data);
#ifdef __cplusplus
}
#endif
#endif
#endif

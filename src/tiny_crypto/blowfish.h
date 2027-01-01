/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* Legacy Blowfish block operations and CBC decryption for reading existing data.
 * Cipher: B. Schneier, "Description of a New Variable-Length Key, 64-Bit Block
 * Cipher (Blowfish)", Fast Software Encryption 1993. Words and blocks are
 * big-endian, as in the vectors published with it at schneier.com/academic/blowfish.
 * Configuration: TC_ENABLE_BLOWFISH, off by default.
 * Contracts: docs/api.md.
 *
 * Limits of this cipher:
 * - S-box lookups are indexed by secret data, so run time can leak it through a
 *   data cache.
 * - Weak keys (S. Vaudenay, "On the Weak Keys of Blowfish", FSE 1996) are
 *   accepted.
 * - The 64-bit block makes CBC ciphertext blocks start to repeat near 2^32
 *   blocks under one key.
 * - Nothing here authenticates data. Verify a MAC before using a plaintext. */
#ifndef TINY_CRYPTO_BLOWFISH_H_
#define TINY_CRYPTO_BLOWFISH_H_

#include <tiny_crypto/common.h>

#if TC_ENABLE_BLOWFISH
/** Block and CBC IV length in bytes. */
#define TC_BLOWFISH_BLOCKLEN 8
/** Longest key in bytes, 448 bits. */
#define TC_BLOWFISH_MAX_KEYLEN 56
/** Caller-owned Blowfish schedule, about 4 KiB. Keep the fields private and wipe
 * the object with TC_Blowfish_clear when its lifetime ends.
 * Deprecated: Blowfish is a 64-bit block cipher outside the approved algorithms (NIST SP
 * 800-131A Rev. 2 section 2). */
struct TC_Blowfish_ctx {
  uint32_t words[1042]; /**< 18 subkeys P, then four 256-entry S-boxes. */
  uint8_t active;       /**< 1 after a successful TC_Blowfish_init. */
};

#ifdef __cplusplus
extern "C" {
#endif
/**
 * @brief Expand a key into the context.
 *
 * Setup costs 521 block encryptions.
 * @param ctx Caller-owned context.
 * @param key 1 to 56 bytes (8 to 448 bits), borrowed for this call. The
 *        published set-key vectors start at 1 byte. Use 16 bytes or more for
 *        new data.
 * @return TC_OK, or TC_RESULT_ARGUMENT for a NULL ctx, a key inside ctx or an
 *         unusable key span. A NULL ctx or a key inside ctx leaves ctx
 *         unchanged. Every other failure wipes ctx, including the previous key.
 * Deprecated: Blowfish is a 64-bit block cipher outside the approved algorithms (NIST SP
 * 800-131A Rev. 2 section 2).
 */
TC_result TC_Blowfish_init(struct TC_Blowfish_ctx* ctx, TC_bytes key);
/** Wipe the context.
 * @param ctx Context to wipe. NULL is allowed.
 * Deprecated: Blowfish is a 64-bit block cipher outside the approved algorithms (NIST SP
 * 800-131A Rev. 2 section 2). */
void TC_Blowfish_clear(struct TC_Blowfish_ctx* ctx);
/**
 * @brief Encrypt one block in place.
 * @param ctx Initialized context.
 * @param block Exactly 8 bytes, disjoint from ctx.
 * @return TC_OK, or TC_RESULT_ARGUMENT for an uninitialized context, another
 *         length or overlap. A rejected call leaves the block unchanged.
 * Deprecated: Blowfish is a 64-bit block cipher outside the approved algorithms (NIST SP
 * 800-131A Rev. 2 section 2).
 */
TC_result TC_Blowfish_encrypt(const struct TC_Blowfish_ctx* ctx, TC_buffer block);
/**
 * @brief Decrypt one block in place.
 * @param ctx Initialized context.
 * @param block Exactly 8 bytes, disjoint from ctx.
 * @return TC_OK, or TC_RESULT_ARGUMENT for an uninitialized context, another
 *         length or overlap. A rejected call leaves the block unchanged.
 * Deprecated: Blowfish is a 64-bit block cipher outside the approved algorithms (NIST SP
 * 800-131A Rev. 2 section 2).
 */
TC_result TC_Blowfish_decrypt(const struct TC_Blowfish_ctx* ctx, TC_buffer block);
/**
 * @brief Decrypt whole blocks in place in CBC mode (SP 800-38A section 6.2).
 *
 * Padding is left in place for the caller. ctx, iv and data must be disjoint.
 * @param ctx Initialized context.
 * @param iv Exactly 8 bytes. On success it holds the last ciphertext block, so
 *        the next call continues the message.
 * @param data Ciphertext, replaced by plaintext. A multiple of 8 bytes. An empty
 *        span leaves iv unchanged.
 * @return TC_OK, or TC_RESULT_ARGUMENT for an uninitialized context, a wrong
 *         length or overlap. A rejected call changes neither iv nor data.
 * Deprecated: Blowfish is a 64-bit block cipher outside the approved algorithms (NIST SP
 * 800-131A Rev. 2 section 2).
 */
TC_result TC_Blowfish_CBC_decrypt(const struct TC_Blowfish_ctx* ctx, TC_buffer iv, TC_buffer data);
#ifdef __cplusplus
}
#endif
#endif
#endif

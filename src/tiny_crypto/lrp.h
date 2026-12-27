/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* NXP Leakage Resilient Primitive (LRP) over AES-128: evaluation, LRICB and
 * CMAC, as used by NTAG 424 DNA and DESFire EV3 secure messaging.
 * Specification: NXP AN12304, "Leakage Resilient Primitive (LRP) Specification",
 * algorithms 1 to 6.
 * Configuration: TC_ENABLE_LRP (requires TC_ENABLE_AES), off by default.
 * Contracts: docs/api.md.
 * The caller owns message framing, padding, tag truncation and counters. */
#ifndef TINY_CRYPTO_LRP_H_
#define TINY_CRYPTO_LRP_H_

#include <tiny_crypto/common.h>

#if TC_ENABLE_LRP
/** Caller-owned AN12304 state for one AES key and one updated key, 273 bytes.
 * It holds secrets. Keep the fields private and wipe the object with
 * TC_LRP_clear when its lifetime ends. */
struct TC_LRP_ctx {
  uint8_t plaintexts[16][16]; /**< Secret plaintexts, one per nibble value. */
  uint8_t updated_key[16];    /**< The selected updated key. */
  uint8_t active;             /**< 1 after a successful TC_LRP_init. */
};

#ifdef __cplusplus
extern "C" {
#endif
/**
 * @brief Generate the plaintexts and one updated key (AN12304 algorithms 1, 2).
 * @param ctx Caller-owned context.
 * @param key AES-128 key of exactly 16 bytes, borrowed for this call.
 * @param updated_key Updated key index, 0 to 3. The protocol chooses it: the
 *        AN12304 examples and known clients use 0 for CMAC.
 * @return TC_OK. TC_RESULT_ARGUMENT for a NULL ctx, a key inside ctx, another key
 *         length or index. TC_ERROR if the AES backend fails. A NULL ctx or a
 *         key inside ctx leaves ctx unchanged. Every other failure wipes ctx.
 */
TC_result TC_LRP_init(struct TC_LRP_ctx* ctx, TC_bytes key, unsigned updated_key);
/** Wipe the context.
 * @param ctx Context to wipe. NULL is allowed. */
void TC_LRP_clear(struct TC_LRP_ctx* ctx);
/**
 * @brief Evaluate LRP over packed nibbles (AN12304 algorithm 3).
 * @param ctx Initialized context.
 * @param input (nibbles + 1) / 2 bytes, high nibble first. For an odd count the
 *        low nibble of the last byte is ignored.
 * @param nibbles 0 to 32.
 * @param finalize 1 applies the final step, 0 omits it.
 * @param output Exactly 16 bytes. ctx, input and output must be disjoint.
 * @return TC_OK. TC_RESULT_ARGUMENT for invalid arguments, with output
 *         unchanged. TC_ERROR if the AES backend fails, with output unchanged.
 */
TC_result TC_LRP_eval(const struct TC_LRP_ctx* ctx, TC_bytes input, size_t nibbles, int finalize,
                      TC_buffer output);
/**
 * @brief LRICB over complete blocks in place (AN12304 algorithms 4 and 5).
 *
 * Block i uses counter + i as eight nibbles, most significant first. Keep the
 * counter for the next message: add payload.capacity / 16, and never reuse a
 * value under one key. Padding is the caller's.
 * @param ctx Initialized context.
 * @param counter Counter of the first block.
 * @param decrypt 0 encrypts, 1 decrypts.
 * @param payload A multiple of 16 bytes, disjoint from ctx. May be empty.
 * @return TC_OK. TC_RESULT_ARGUMENT for invalid arguments, or TC_RESULT_LIMIT
 *         when a block would need a counter above 2^32 - 1. Both leave payload
 *         unchanged. TC_ERROR if the AES backend fails, with payload wiped.
 */
TC_result TC_LRP_LRICB_crypt(const struct TC_LRP_ctx* ctx, uint32_t counter, int decrypt,
                             TC_buffer payload);
/**
 * @brief Full 16-byte CMAC with LRP as the block function (AN12304 algorithm 6).
 * @param ctx Initialized context.
 * @param message Bytes to authenticate, any length. May be empty.
 * @param output Exactly 16 bytes. ctx, message and output must be disjoint.
 *        Truncate as the protocol requires and compare tags with TC_ct_equal.
 * @return TC_OK. TC_RESULT_ARGUMENT for invalid arguments, or TC_ERROR if the
 *         AES backend fails. A failure leaves output unchanged.
 */
TC_result TC_LRP_CMAC(const struct TC_LRP_ctx* ctx, TC_bytes message, TC_buffer output);
#ifdef __cplusplus
}
#endif
#endif
#endif

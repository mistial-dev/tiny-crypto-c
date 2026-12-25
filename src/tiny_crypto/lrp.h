/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* NXP AN12304 evaluation, LRICB and CMAC.
 * Configuration: TC_ENABLE_LRP. Contracts: docs/api.md. */
#ifndef TINY_CRYPTO_LRP_H_
#define TINY_CRYPTO_LRP_H_

#include <tiny_crypto/common.h>

#if TC_ENABLE_LRP
/** Caller-owned AN12304 state. Keep the fields private and clear after use. */
struct TC_LRP_ctx {
  uint8_t plaintexts[16][16];
  uint8_t updated_key[16];
  uint8_t active;
};

#ifdef __cplusplus
extern "C" {
#endif
/** Prepare a 16-byte AES key and updated key index 0 through 3. Key and
 * context must be disjoint. A rejected nonoverlapping key clears the context. */
TC_result TC_LRP_init(struct TC_LRP_ctx* ctx, TC_bytes key, unsigned updated_key);
/** Clear the prepared key. NULL is allowed. */
void TC_LRP_clear(struct TC_LRP_ctx* ctx);
/** Evaluate packed nibbles, high nibble first, up to 32 nibbles. Finalize
 * selects the final whitening step. For an odd count, the unused low nibble
 * of the final byte is ignored. Output is exactly 16 bytes. Input and
 * output must be disjoint from each other and from ctx. */
TC_result TC_LRP_eval(const struct TC_LRP_ctx* ctx, TC_bytes input, size_t nibbles, int finalize,
                      TC_buffer output);
/** Apply LRICB to complete 16-byte blocks in place. The first block uses
 * the supplied 32-bit counter in big-endian order. The caller owns padding
 * and counter allocation. A range that would wrap returns TC_RESULT_LIMIT.
 * A cipher failure wipes the payload. */
TC_result TC_LRP_LRICB_crypt(const struct TC_LRP_ctx* ctx, uint32_t counter, int decrypt,
                             TC_buffer payload);
/** Write the full 16-byte AN12304 CMAC. The context, message and output
 * must be disjoint. A failure leaves the output unchanged. */
TC_result TC_LRP_CMAC(const struct TC_LRP_ctx* ctx, TC_bytes message, TC_buffer output);
#ifdef __cplusplus
}
#endif
#endif
#endif

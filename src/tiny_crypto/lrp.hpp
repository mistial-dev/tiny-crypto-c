/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* C++ context for lrp.h with automatic cleanup.
 * Conventions: docs/cpp.md. Contracts: docs/api.md. */
#ifndef TINY_CRYPTO_LRP_HPP_
#define TINY_CRYPTO_LRP_HPP_

#ifndef __cplusplus
#error Do not include lrp.hpp in a C project, include lrp.h instead
#endif

#include <tiny_crypto/common.hpp>
#include <tiny_crypto/lrp.h>

#if TC_ENABLE_LRP
namespace tiny_crypto {
/** Prepared AN12304 key with automatic cleanup. */
class LRP {
  TC_LRP_ctx ctx_{};

public:
  LRP() noexcept = default;
  LRP(const LRP&) = delete;
  LRP& operator=(const LRP&) = delete;
  ~LRP() noexcept
  {
    clear();
  }
  /** Wipe the key material. Later operations fail until init succeeds again. */
  void clear() noexcept
  {
    TC_LRP_clear(&ctx_);
  }
  /** Prepare an AES-128 key and one updated key (AN12304 algorithms 1 and 2).
   * @param key Exactly 16 bytes, borrowed for this call.
   * @param index Updated key index, 0 to 3, chosen by the protocol.
   * @return TC_OK, TC_RESULT_ARGUMENT for another length or index, or TC_ERROR if AES
   *         fails. A failure wipes the previous key, except for a key inside this object. */
  TC_CPP_NODISCARD TC_result init(bytes key, unsigned index) noexcept
  {
    return TC_LRP_init(&ctx_, key, index);
  }
  /** Evaluate LRP over packed nibbles (AN12304 algorithm 3).
   * @param input (nibbles + 1) / 2 bytes, high nibble first.
   * @param nibbles 0 to 32.
   * @param finalize Apply the final step.
   * @param output Exactly 16 bytes, disjoint from input and this object.
   * @return TC_OK, TC_RESULT_ARGUMENT, or TC_ERROR if AES fails. A failure leaves output
   *         unchanged. */
  TC_CPP_NODISCARD TC_result eval(bytes input, size_t nibbles, bool finalize,
                                  buffer output) const noexcept
  {
    return TC_LRP_eval(&ctx_, input, nibbles, finalize, output);
  }
  /** LRICB over whole blocks in place (AN12304 algorithms 4 and 5).
   * @param counter Counter of the first block. Never reuse a value under one key.
   * @param decrypt false encrypts, true decrypts.
   * @param payload A multiple of 16 bytes, disjoint from this object. May be empty.
   * @return TC_OK, TC_RESULT_ARGUMENT, or TC_RESULT_LIMIT when a block would need a counter
   *         above 2^32 - 1. Both leave payload unchanged. TC_ERROR if AES fails, with
   *         payload wiped. */
  TC_CPP_NODISCARD TC_result crypt(uint32_t counter, bool decrypt, buffer payload) const noexcept
  {
    return TC_LRP_LRICB_crypt(&ctx_, counter, decrypt, payload);
  }
  /** Compute a full 16-byte LRP-CMAC (AN12304 algorithm 6).
   * @param message Bytes to authenticate, any length.
   * @param output Exactly 16 bytes, disjoint from message and this object.
   * @return TC_OK, TC_RESULT_ARGUMENT, or TC_ERROR if AES fails. A failure leaves output
   *         unchanged. */
  TC_CPP_NODISCARD TC_result cmac(bytes message, buffer output) const noexcept
  {
    return TC_LRP_CMAC(&ctx_, message, output);
  }
};
} // namespace tiny_crypto
#endif
#endif

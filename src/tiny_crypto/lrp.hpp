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
    TC_LRP_clear(&ctx_);
  }
  /** Prepare an AES-128 key and one updated key index. */
  TC_result init(bytes key, unsigned index) noexcept
  {
    return TC_LRP_init(&ctx_, key, index);
  }
  /** Evaluate packed nibbles to a 16-byte output. */
  TC_result eval(bytes input, size_t nibbles, bool finalize, buffer output) const noexcept
  {
    return TC_LRP_eval(&ctx_, input, nibbles, finalize, output);
  }
  /** Transform whole blocks in place, starting at the supplied counter. */
  TC_result crypt(uint32_t counter, bool decrypt, buffer payload) const noexcept
  {
    return TC_LRP_LRICB_crypt(&ctx_, counter, decrypt, payload);
  }
  /** Compute a full 16-byte LRP-CMAC. */
  TC_result cmac(bytes message, buffer output) const noexcept
  {
    return TC_LRP_CMAC(&ctx_, message, output);
  }
};
} // namespace tiny_crypto
#endif
#endif

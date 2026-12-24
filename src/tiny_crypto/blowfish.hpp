/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* C++ context for blowfish.h with automatic cleanup.
 * Conventions: docs/cpp.md. Contracts: docs/api.md. */
#ifndef TINY_CRYPTO_BLOWFISH_HPP_
#define TINY_CRYPTO_BLOWFISH_HPP_

#ifndef __cplusplus
#error Do not include blowfish.hpp in a C project, include blowfish.h instead
#endif

#include <tiny_crypto/blowfish.h>
#include <tiny_crypto/common.hpp>

#if TC_ENABLE_BLOWFISH
namespace tiny_crypto {
/** Caller-owned Blowfish schedule with automatic cleanup. */
class Blowfish {
  TC_Blowfish_ctx ctx_{};

public:
  Blowfish() noexcept = default;
  Blowfish(const Blowfish&) = delete;
  Blowfish& operator=(const Blowfish&) = delete;
  ~Blowfish() noexcept
  {
    TC_Blowfish_clear(&ctx_);
  }
  /** Prepare a legacy key in whole bytes. */
  TC_result init(bytes key) noexcept
  {
    return TC_Blowfish_init(&ctx_, key);
  }
  /** Encrypt one block in place. */
  TC_result encrypt(buffer block) const noexcept
  {
    return TC_Blowfish_encrypt(&ctx_, block);
  }
  /** Decrypt one block in place. */
  TC_result decrypt(buffer block) const noexcept
  {
    return TC_Blowfish_decrypt(&ctx_, block);
  }
  /** Decrypt complete blocks and advance the caller's IV. */
  TC_result cbc_decrypt(buffer iv, buffer data) const noexcept
  {
    return TC_Blowfish_CBC_decrypt(&ctx_, iv, data);
  }
};
} // namespace tiny_crypto
#endif
#endif

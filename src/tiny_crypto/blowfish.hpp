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
/** Caller-owned Blowfish schedule with automatic cleanup.
 * Deprecated: Blowfish is a 64-bit block cipher outside the approved algorithms (NIST SP
 * 800-131A Rev. 2 section 2). */
class Blowfish {
  TC_Blowfish_ctx ctx_{};

public:
  Blowfish() noexcept = default;
  Blowfish(const Blowfish&) = delete;
  Blowfish& operator=(const Blowfish&) = delete;
  ~Blowfish() noexcept
  {
    clear();
  }
  /** Wipe the key schedule. Later operations fail until init succeeds again. */
  void clear() noexcept
  {
    TC_Blowfish_clear(&ctx_);
  }
  /** Prepare a legacy key.
   * @param key 1 to 56 bytes, borrowed for this call. Use 16 or more for new data.
   * @return TC_OK, or TC_RESULT_ARGUMENT. A failure wipes the previous key,
   *         except for a key inside this object. */
  TC_CPP_NODISCARD TC_result init(bytes key) noexcept
  {
    return TC_Blowfish_init(&ctx_, key);
  }
  /** Encrypt one block in place.
   * @param block Exactly 8 bytes, outside this object.
   * @return TC_OK, or TC_RESULT_ARGUMENT before init, for another length or for overlap.
   *         A rejected call leaves block unchanged. */
  TC_CPP_NODISCARD TC_result encrypt(buffer block) const noexcept
  {
    return TC_Blowfish_encrypt(&ctx_, block);
  }
  /** Decrypt one block in place.
   * @param block Exactly 8 bytes, outside this object.
   * @return TC_OK, or TC_RESULT_ARGUMENT before init, for another length or for overlap.
   *         A rejected call leaves block unchanged. */
  TC_CPP_NODISCARD TC_result decrypt(buffer block) const noexcept
  {
    return TC_Blowfish_decrypt(&ctx_, block);
  }
  /** Decrypt complete blocks in place in CBC mode. Padding is left for the caller.
   * @param iv Exactly 8 bytes. On success it holds the last ciphertext block.
   * @param data A multiple of 8 bytes of ciphertext, replaced by plaintext.
   * @return TC_OK, or TC_RESULT_ARGUMENT before init, for a wrong length or for overlap.
   *         A rejected call changes neither iv nor data. */
  TC_CPP_NODISCARD TC_result cbc_decrypt(buffer iv, buffer data) const noexcept
  {
    return TC_Blowfish_CBC_decrypt(&ctx_, iv, data);
  }
};
} // namespace tiny_crypto
#endif
#endif

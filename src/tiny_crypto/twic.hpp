/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* TWIC NEXGEN identifiers and private objects. Storage and result contracts
 * follow twic_uuid.h, twic_tpk.h and docs/api.md. */
#ifndef TINY_CRYPTO_TWIC_HPP_
#define TINY_CRYPTO_TWIC_HPP_
#ifndef __cplusplus
#error Do not include twic.hpp in a C project, include twic_uuid.h or twic_tpk.h instead
#endif

#include <tiny_crypto/common.hpp>
#include <tiny_crypto/twic_uuid.h>
#include <tiny_crypto/twic_tpk.h>

namespace tiny_crypto {
namespace twic {

#if TC_ENABLE_TWIC_UUID
#if TC_FORMAT_SELECTED(TWIC_UUID_READ)
/** Read the 14-digit credential number after checking the namespace. */
TC_CPP_NODISCARD inline result uuid_read(bytes encoded, uint64_t& number) noexcept
{
  return ::TC_TWIC_uuid_read(encoded, &number);
}
#endif
#if TC_FORMAT_SELECTED(TWIC_UUID_WRITE)
/** Encode exactly TC_TWIC_UUID_BYTES. */
TC_CPP_NODISCARD inline result uuid_write(uint64_t number, buffer encoded) noexcept
{
  return ::TC_TWIC_uuid_write(number, encoded);
}
#endif
#if TC_FORMAT_SELECTED(TWIC_UUID_MATCH)
/** Only a successful comparison replaces matched. */
TC_CPP_NODISCARD inline result uuid_match(bytes encoded, const ::TC_FASCN& fields,
                                          bool& matched) noexcept
{
  int value = 0;
  const result rc = ::TC_TWIC_uuid_match(encoded, &fields, &value);
  if (rc == TC_TLV_OK)
    matched = value != 0;
  return rc;
}
#endif
#endif

#if TC_ENABLE_TWIC_TPK || TC_ENABLE_TWIC_OBJECT_CRYPTO
/** Holds one TWIC privacy key and wipes it at destruction. Clear the source
 * bytes of the key separately. */
class PrivacyKey {
  ::TC_TWIC_tpk key_{};

public:
  PrivacyKey() noexcept = default;
  ~PrivacyKey() noexcept
  {
    clear();
  }
  PrivacyKey(const PrivacyKey&) = delete;
  PrivacyKey& operator=(const PrivacyKey&) = delete;
  PrivacyKey(PrivacyKey&&) = delete;
  PrivacyKey& operator=(PrivacyKey&&) = delete;

  /** Wipe the key. */
  void clear() noexcept
  {
    ::TC_secure_zero(key_.key, sizeof key_.key);
  }
  /** Borrow the C key for the duration of this object. */
  TC_CPP_NODISCARD ::TC_TWIC_tpk* native() noexcept
  {
    return &key_;
  }
  TC_CPP_NODISCARD const ::TC_TWIC_tpk* native() const noexcept
  {
    return &key_;
  }
};
typedef PrivacyKey privacy_key;
#endif
#if TC_ENABLE_TWIC_TPK
#if TC_FORMAT_SELECTED(TWIC_TPK_CARD) || TC_FORMAT_SELECTED(TWIC_TPK_BARCODE) ||                   \
    TC_FORMAT_SELECTED(TWIC_TPK_CONTENTS)
/** On failure the previous key remains intact. */
TC_CPP_NODISCARD inline result read_key(bytes encoded, ::TC_TWIC_tpk_encoding encoding,
                                        privacy_key& key) noexcept
{
  return ::TC_TWIC_tpk_read(encoded, encoding, key.native());
}
#endif
#endif
#if TC_TWIC_OBJECT_ENCRYPT
/** Provide space for a full padding block on aligned plaintext. */
TC_CPP_NODISCARD inline result encrypt(const privacy_key& key, buffer storage,
                                       size_t plaintext_length, size_t& written) noexcept
{
  return ::TC_TWIC_object_encrypt(key.native(), storage, plaintext_length, &written);
}
#endif
#if TC_TWIC_OBJECT_DECRYPT
/** Pass the exact ciphertext length. Authenticate the recovered signed object. */
TC_CPP_NODISCARD inline result decrypt(const privacy_key& key, buffer ciphertext,
                                       size_t& written) noexcept
{
  return ::TC_TWIC_object_decrypt(key.native(), ciphertext, &written);
}
#endif

} // namespace twic
} // namespace tiny_crypto
#endif

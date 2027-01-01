/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* C++ interface to eac_cvc.h. See docs/api.md for shared storage contracts. */
#ifndef TINY_CRYPTO_EAC_CVC_HPP_
#define TINY_CRYPTO_EAC_CVC_HPP_
#ifndef __cplusplus
#error Do not include eac_cvc.hpp in a C project, include eac_cvc.h instead
#endif

#include <tiny_crypto/common.hpp>
#include <tiny_crypto/eac_cvc.h>
namespace tiny_crypto {
namespace eac {
#if TC_ENABLE_EAC_CVC_READ
/** Parsed fields borrow encoded. Check trust and signatures separately. */
TC_CPP_NODISCARD inline result read(bytes encoded, const TC_TLV_limits& limits,
                                    const TC_EAC_CVC_workspace& workspace, TC_EAC_CVC& out) noexcept
{
  return ::TC_EAC_CVC_read(encoded, &limits, &workspace, &out);
}
#endif
#if TC_ENABLE_EAC_CVC_PUBLIC_KEY
/** Borrow a public-key template from the original encoding. */
TC_CPP_NODISCARD inline result read_public_key(bytes encoded, const TC_TLV_limits& limits,
                                               TC_EAC_CVC_public_key& out) noexcept
{
  return ::TC_EAC_CVC_public_key_read(encoded, &limits, &out);
}
#endif
#if TC_ENABLE_EAC_CVC_CHECK_ENCODING
/** Supply inherited EC parameters when the subject omits its domain. */
TC_CPP_NODISCARD inline result
check_encoding(const TC_EAC_CVC& certificate, const TC_EAC_CVC_public_key& issuer,
               const TC_EAC_CVC_public_key* inherited = nullptr) noexcept
{
  return ::TC_EAC_CVC_check_encoding(&certificate, &issuer, inherited);
}
#endif
#if TC_ENABLE_EAC_CVC_EXTENSIONS
/** Keep encoded stable until the last extension view expires. */
class Extensions {
  TC_TLV_reader reader_{};
  bool ready_ = false;

public:
  /** Start reading the extension templates (BSI TR-03110 Part 3 appendix C.3) of
   * certificate.extensions, or pass {nullptr, 0} when absent to get an empty reader. A
   * failure leaves this reader unusable until the next successful init. */
  TC_CPP_NODISCARD result init(bytes encoded, const TC_TLV_limits& limits) noexcept
  {
    const result rc = ::TC_EAC_CVC_extensions_init(&reader_, encoded, &limits);
    ready_ = rc == TC_TLV_OK;
    return rc;
  }
  /** Read the next discretionary data template (tag 73): its OID and the context-specific
   * fields that follow. out borrows the reader input. An unusable reader returns
   * TC_TLV_ARGUMENT. */
  TC_CPP_NODISCARD result next(TC_EAC_CVC_extension& out) noexcept
  {
    return ready_ ? ::TC_EAC_CVC_extension_next(&reader_, &out) : TC_TLV_ARGUMENT;
  }
};
#endif
} // namespace eac
} // namespace tiny_crypto
#endif

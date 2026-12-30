/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* C++ wrappers for GlobalPlatform Secure Channel sessions. The caller owns
 * aligned session storage. Destruction wipes every initialized session.
 * Contracts: docs/api.md, docs/cpp.md, and docs/scp.md. */
#ifndef TINY_CRYPTO_SCP_HPP_
#define TINY_CRYPTO_SCP_HPP_

#ifndef __cplusplus
#error Do not include scp.hpp in a C project, include scp.h instead
#endif

#include <tiny_crypto/common.hpp>
#include <tiny_crypto/scp.h>

#if TC_ENABLE_SCP
namespace tiny_crypto {

typedef ::TC_SCP_result scp_result;
typedef ::TC_SCP03_mode scp03_mode;
typedef ::TC_SCP_command scp_command;

#if TC_SCP_ENABLE_03 || TC_SCP_ENABLE_11
namespace detail {

/* Bind each protocol's C session entry points at compile time. SCP03 and
 * SCP11 share the storage and message shapes below. */
#if TC_SCP_ENABLE_03
struct SCP03 {
  static constexpr auto size = ::TC_SCP03_session_size;
  static constexpr auto alignment = ::TC_SCP03_session_alignment;
  static constexpr auto abort = ::TC_SCP03_session_abort;
  static constexpr auto clear = ::TC_SCP03_session_clear;
#if TC_SCP03_ENABLE_HOST
  static constexpr auto command_protect = ::TC_SCP03_session_command_protect;
  static constexpr auto response_ne = ::TC_SCP03_session_response_ne;
  static constexpr auto response_unprotect = ::TC_SCP03_session_response_unprotect;
#endif
#if TC_SCP03_ENABLE_CARD
  static constexpr auto command_unprotect = ::TC_SCP03_session_command_unprotect;
  static constexpr auto response_protect = ::TC_SCP03_session_response_protect;
#endif
};
#endif

#if TC_SCP_ENABLE_11
struct SCP11 {
  static constexpr auto size = ::TC_SCP11_session_size;
  static constexpr auto alignment = ::TC_SCP11_session_alignment;
  static constexpr auto abort = ::TC_SCP11_session_abort;
  static constexpr auto clear = ::TC_SCP11_session_clear;
#if TC_SCP11_ENABLE_HOST
  static constexpr auto command_protect = ::TC_SCP11_session_command_protect;
  static constexpr auto response_ne = ::TC_SCP11_session_response_ne;
  static constexpr auto response_unprotect = ::TC_SCP11_session_response_unprotect;
#endif
#if TC_SCP11_ENABLE_CARD
  static constexpr auto command_unprotect = ::TC_SCP11_session_command_unprotect;
  static constexpr auto response_protect = ::TC_SCP11_session_response_protect;
#endif
};
#endif

/** Own the binding to caller-supplied session storage. Clear it before the backing buffer
 * expires. */
template <class Protocol> class SCPSessionStorage {
protected:
  buffer storage_{};

  SCPSessionStorage() noexcept = default;
  ~SCPSessionStorage() noexcept
  {
    clear();
  }
  SCPSessionStorage(const SCPSessionStorage&) = delete;
  SCPSessionStorage& operator=(const SCPSessionStorage&) = delete;

public:
  /** Opaque caller-owned session state. Query the exact size for the selected AES width. A
   * zero size means the width is unavailable. */
  TC_CPP_NODISCARD static size_t storage_size(size_t key_length) noexcept
  {
    return Protocol::size(key_length);
  }
  /** Return the required alignment of the session storage in bytes. */
  TC_CPP_NODISCARD static size_t storage_alignment() noexcept
  {
    return Protocol::alignment();
  }
  /** Abort an initialized session and wipe its keys. If its header is invalid, wipe the
   * supplied storage span. */
  void abort() noexcept
  {
    Protocol::abort(storage_);
  }
  /** Wipe the supplied storage span, including unused capacity. Leave a recognized session
   * for the other protocol intact. */
  void clear() noexcept
  {
    Protocol::clear(storage_);
    storage_ = buffer{};
  }
};

/** Protect host commands and recover card responses on an established session. */
template <class Protocol> class SCPHostMessaging : public SCPSessionStorage<Protocol> {
protected:
  ~SCPHostMessaging() noexcept = default;

public:
  /** Protect the outgoing command at the negotiated security level. Keep the resulting
   * session state for the next exchange. */
  TC_CPP_NODISCARD scp_result protect(const scp_command& command, buffer output,
                                      scp_command& protected_command, size_t& written) noexcept
  {
    return Protocol::command_protect(this->storage_, command, output, &protected_command, &written);
  }
  /** Compute the wire Ne for the requested clear response length. */
  TC_CPP_NODISCARD scp_result protected_response_ne(uint32_t clear_ne,
                                                    uint32_t& wire_ne) const noexcept
  {
    return Protocol::response_ne(this->storage_, clear_ne, &wire_ne);
  }
  /** Process the incoming response at the negotiated security level. Use the recovered data
   * only on success. */
  TC_CPP_NODISCARD scp_result unprotect_response(bytes protected_data, uint16_t status_word,
                                                 buffer clear_data, size_t& written) noexcept
  {
    return Protocol::response_unprotect(this->storage_, protected_data, status_word, clear_data,
                                        &written);
  }
};

/** Recover host commands and protect card responses on an established session. */
template <class Protocol> class SCPCardMessaging : public SCPSessionStorage<Protocol> {
protected:
  ~SCPCardMessaging() noexcept = default;

public:
  /** Process the incoming command at the negotiated security level. Use the recovered data
   * only on success. */
  TC_CPP_NODISCARD scp_result unprotect(const scp_command& protected_command, buffer clear_data,
                                        scp_command& command) noexcept
  {
    return Protocol::command_unprotect(this->storage_, protected_command, clear_data, &command);
  }
  /** Protect the outgoing response at the negotiated security level. Keep the resulting
   * session state for the next exchange. */
  TC_CPP_NODISCARD scp_result protect_response(bytes response_data, uint16_t status_word,
                                               buffer output, size_t& written) noexcept
  {
    return Protocol::response_protect(this->storage_, response_data, status_word, output, &written);
  }
};

#if TC_SCP_ENABLE_03
/** SCP03 adds explicit response authentication to either role. */
template <class Messaging> class SCP03Session : public Messaging {
protected:
  ~SCP03Session() noexcept = default;

public:
  /** Start response authentication with the selected response security level. */
  TC_CPP_NODISCARD scp_result begin_rmac(uint8_t response_security_level) noexcept
  {
    return ::TC_SCP03_session_begin_rmac(this->storage_, response_security_level);
  }
  /** End response authentication for the established session. */
  TC_CPP_NODISCARD scp_result end_rmac() noexcept
  {
    return ::TC_SCP03_session_end_rmac(this->storage_);
  }
};
#endif

} // namespace detail
#endif

#if TC_SCP_ENABLE_03 && TC_SCP03_ENABLE_HOST
/** Off-card SCP03 session. Storage stays borrowed until clear or destruction. */
class SCP03HostSession : public detail::SCP03Session<detail::SCPHostMessaging<detail::SCP03>> {
public:
  /** Verify the card cryptogram from INITIALIZE UPDATE and prepare the host for EXTERNAL
   * AUTHENTICATE. Challenges and configuration may be released after this call. */
  TC_CPP_NODISCARD scp_result begin(buffer storage, const ::TC_SCP03_configuration& configuration,
                                    ::TC_SCP03_challenges challenges,
                                    bytes card_cryptogram) noexcept
  {
    if (this->storage_.data != nullptr)
      return TC_SCP_INVALID;
    const scp_result rc =
        ::TC_SCP03_host_begin(storage, &configuration, challenges, card_cryptogram);
    if (rc == TC_SCP_OK)
      this->storage_ = storage;
    return rc;
  }
  /** Build EXTERNAL AUTHENTICATE after authenticating the card. The returned
   * command borrows output through transmission. */
  TC_CPP_NODISCARD scp_result external_authenticate(uint8_t cla, uint8_t security_level,
                                                    buffer output, scp_command& command) noexcept
  {
    return ::TC_SCP03_host_external_command(this->storage_, cla, security_level, output, &command);
  }
  /** Complete EXTERNAL AUTHENTICATE with the card's response status. */
  TC_CPP_NODISCARD scp_result finish_external_authentication(uint16_t status_word) noexcept
  {
    return ::TC_SCP03_host_external_finish(this->storage_, status_word);
  }
};
#endif

#if TC_SCP_ENABLE_03 && TC_SCP03_ENABLE_CARD
/** On-card SCP03 session. Storage stays borrowed until clear or destruction. */
class SCP03CardSession : public detail::SCP03Session<detail::SCPCardMessaging<detail::SCP03>> {
public:
  /** Prepare the card's INITIALIZE UPDATE cryptogram and the matching handshake state. The
   * returned cryptogram borrows output. */
  TC_CPP_NODISCARD scp_result begin(buffer storage, const ::TC_SCP03_configuration& configuration,
                                    ::TC_SCP03_challenges challenges, buffer output,
                                    bytes& card_cryptogram) noexcept
  {
    if (this->storage_.data != nullptr)
      return TC_SCP_INVALID;
    const scp_result rc =
        ::TC_SCP03_card_begin(storage, &configuration, challenges, output, &card_cryptogram);
    if (rc == TC_SCP_OK)
      this->storage_ = storage;
    return rc;
  }
  /** Verify EXTERNAL AUTHENTICATE and activate the card session. */
  TC_CPP_NODISCARD scp_result accept_external_authentication(const scp_command& command) noexcept
  {
    return ::TC_SCP03_card_external_accept(this->storage_, command);
  }
};
#endif

#if TC_SCP_ENABLE_11
namespace detail {

/** SCP11 adds keyed initialization and a capacity query to either role. */
template <class Messaging> class SCP11Session : public Messaging {
protected:
  ~SCP11Session() noexcept = default;

  TC_CPP_NODISCARD scp_result init_storage(buffer storage, ::TC_SCP_role role, scp03_mode mode,
                                           const ::TC_SCP11_auth_parameters& parameters,
                                           const ::TC_SCP11_session_keys& keys, bytes receipt,
                                           ::TC_SCP11_command_policy policy,
                                           void* policy_context) noexcept
  {
    if (this->storage_.data != nullptr)
      return TC_SCP_INVALID;
    const scp_result rc =
        !policy && !policy_context && parameters.variant != TC_SCP11_C
            ? ::TC_SCP11_messaging_init(storage, role, mode, &parameters, &keys, receipt)
            : ::TC_SCP11_messaging_init_with_policy(storage, role, mode, &parameters, &keys,
                                                    receipt, policy, policy_context);
    if (rc == TC_SCP_OK)
      this->storage_ = storage;
    return rc;
  }

public:
  /** Query the current session before allocating an output buffer. */
  TC_CPP_NODISCARD scp_result message_capacity(::TC_SCP_message_operation operation,
                                               uint16_t status_word, size_t input_length,
                                               size_t& required) const noexcept
  {
    return ::TC_SCP11_message_capacity(this->storage_, operation, status_word, input_length,
                                       &required);
  }
};

} // namespace detail

#if TC_SCP11_ENABLE_HOST
/** Host secure messaging after receipt verification. Clear before reusing the object. */
class SCP11HostSession final
    : public detail::SCP11Session<detail::SCPHostMessaging<detail::SCP11>> {
public:
  /** Initialize SCP11 messaging with the established keys and receipt. Keep the aligned
   * session buffer alive. */
  TC_CPP_NODISCARD scp_result init(buffer storage, scp03_mode mode,
                                   const ::TC_SCP11_auth_parameters& parameters,
                                   const ::TC_SCP11_session_keys& keys, bytes receipt) noexcept
  {
    return init_storage(storage, TC_SCP_ROLE_HOST, mode, parameters, keys, receipt, nullptr,
                        nullptr);
  }
};
#endif

#if TC_SCP11_ENABLE_CARD
/** Card secure messaging after generating the authentication reply.
 * SCP11c requires a policy. Its context is borrowed until clear or destruction. */
class SCP11CardSession final
    : public detail::SCP11Session<detail::SCPCardMessaging<detail::SCP11>> {
public:
  /** Initialize SCP11 messaging with the established keys and receipt. Keep the aligned
   * session buffer alive. */
  TC_CPP_NODISCARD scp_result init(buffer storage, scp03_mode mode,
                                   const ::TC_SCP11_auth_parameters& parameters,
                                   const ::TC_SCP11_session_keys& keys, bytes receipt,
                                   ::TC_SCP11_command_policy policy = nullptr,
                                   void* policy_context = nullptr) noexcept
  {
    return init_storage(storage, TC_SCP_ROLE_CARD, mode, parameters, keys, receipt, policy,
                        policy_context);
  }
};
#endif
#endif

} // namespace tiny_crypto
#endif
#endif

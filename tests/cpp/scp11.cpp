/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/tiny_crypto.hpp>
#include <doctest.h>
#include <cstddef>
#include <type_traits>

#if TC_SCP_ENABLE_11 && TC_SCP11_ENABLE_HOST && TC_SCP11_ENABLE_CARD
TEST_CASE("SCP11 C++ sessions exchange messages and wipe their storage")
{
  using tiny_crypto::SCP11CardSession;
  using tiny_crypto::SCP11HostSession;
  static_assert(!std::is_copy_constructible<SCP11HostSession>::value, "Host must own its session");
  static_assert(!std::is_move_constructible<SCP11CardSession>::value,
                "Card storage stays borrowed");

  uint8_t key_bytes[5][16] = {};
  TC_SCP11_session_keys keys;
  REQUIRE(TC_SCP11_session_keys_init(&keys, {key_bytes[0], 16}, {key_bytes[1], 16},
                                     {key_bytes[2], 16}, {key_bytes[3], 16},
                                     {key_bytes[4], 16}) == TC_SCP_OK);
  const TC_SCP11_auth_parameters parameters = {TC_SCP11_A, 0x3c, 16, 0x11, {}, {}};
  const uint8_t receipt[16] = {};
  const uint8_t payload[] = {1, 2, 3};
  const tiny_crypto::scp_command clear = {0x80, 0xca, 0, 0, {payload, sizeof payload}};
  alignas(std::max_align_t) uint8_t host_storage[256] = {}, card_storage[256] = {},
                                    rejected[256] = {};
  const size_t size = SCP11HostSession::storage_size(16);
  REQUIRE(size > 0);
  REQUIRE(size <= sizeof host_storage);
  const size_t alignment = SCP11CardSession::storage_alignment();
  REQUIRE(alignment > 0);
  REQUIRE(reinterpret_cast<uintptr_t>(card_storage) % alignment == 0);
  {
    SCP11HostSession host;
    SCP11CardSession card;
    tiny_crypto::scp_command protected_command{}, decoded{};
    uint8_t wire[40], output[40];
    size_t written = 0;
    REQUIRE(host.init({host_storage, size}, TC_SCP03_S8, parameters, keys, {receipt, 16}) ==
            TC_SCP_OK);
    CHECK(host.init({rejected, size}, TC_SCP03_S8, parameters, keys, {receipt, 16}) ==
          TC_SCP_INVALID);
    REQUIRE(card.init({card_storage, size}, TC_SCP03_S8, parameters, keys, {receipt, 16}) ==
            TC_SCP_OK);
    uint32_t response_ne = 0;
    REQUIRE(host.protected_response_ne(sizeof payload, response_ne) == TC_SCP_OK);
    REQUIRE(host.protect(clear, {wire, sizeof wire}, protected_command, written) == TC_SCP_OK);
    REQUIRE(card.unprotect(protected_command, {output, sizeof output}, decoded) == TC_SCP_OK);
    CHECK(TC_ct_equal(clear.data, decoded.data) == TC_OK);
    REQUIRE(card.protect_response(clear.data, 0x9000, {wire, sizeof wire}, written) == TC_SCP_OK);
    CHECK(response_ne == written);
    REQUIRE(host.unprotect_response({wire, written}, 0x9000, {output, sizeof output}, written) ==
            TC_SCP_OK);
    CHECK(TC_ct_equal(clear.data, {output, written}) == TC_OK);
    host.abort();
    CHECK(host.protect(clear, {wire, sizeof wire}, protected_command, written) == TC_SCP_INVALID);
  }
  for (size_t i = 0; i < size; ++i) {
    CHECK(host_storage[i] == 0);
    CHECK(card_storage[i] == 0);
    CHECK(rejected[i] == 0);
  }
  TC_SCP11_session_keys_clear(&keys);
}
#endif

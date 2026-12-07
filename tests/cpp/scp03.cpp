/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/tiny_crypto.hpp>
#include <doctest.h>
#include <cstddef>
#include <cstring>

#if TC_SCP_ENABLE_03 && TC_SCP03_ENABLE_S8
namespace {

/* Same published Gp4Net AES-128/S8 fixture as tests/scp/test.c. */
const uint8_t encryption_key[] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                                  0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
const uint8_t mac_key[] = {0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
                           0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};
const uint8_t host_challenge[] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07};
const uint8_t card_challenge[] = {0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
const TC_SCP03_configuration configuration = {
    0x60, {encryption_key, sizeof encryption_key}, {mac_key, sizeof mac_key}};
const TC_SCP03_challenges challenges = {{host_challenge, sizeof host_challenge},
                                        {card_challenge, sizeof card_challenge}};

#if TC_SCP03_ENABLE_HOST
TC_SCP_result start_handshake(tiny_crypto::SCP03HostSession& session, tiny_crypto::buffer storage)
{
  const uint8_t card_cryptogram[] = {0x6e, 0x3e, 0x56, 0x09, 0x16, 0x76, 0x3f, 0xaa};
  return session.begin(storage, configuration, challenges,
                       {card_cryptogram, sizeof card_cryptogram});
}
#endif

#if TC_SCP03_ENABLE_CARD
TC_SCP_result start_handshake(tiny_crypto::SCP03CardSession& session, tiny_crypto::buffer storage)
{
  uint8_t output[8];
  tiny_crypto::bytes cryptogram;
  return session.begin(storage, configuration, challenges, {output, sizeof output}, cryptogram);
}
#endif

template <typename Session> void check_storage_borrow()
{
  alignas(std::max_align_t) uint8_t original[256] = {}, rejected[256], saved[256];
  const size_t size = Session::storage_size(sizeof encryption_key);
  REQUIRE(size > 0);
  REQUIRE(size <= sizeof original);
  std::memset(rejected, 0xa5, sizeof rejected);
  {
    Session session;
    REQUIRE(start_handshake(session, {original, size}) == TC_SCP_OK);
    std::memcpy(saved, original, size);
    CHECK(start_handshake(session, {rejected, size}) == TC_SCP_INVALID);
    CHECK(std::memcmp(original, saved, size) == 0);
    for (size_t i = 0; i < size; ++i)
      CHECK(rejected[i] == 0xa5);
    session.clear();
    for (size_t i = 0; i < size; ++i)
      CHECK(original[i] == 0);
    REQUIRE(start_handshake(session, {rejected, size}) == TC_SCP_OK);
  }
  for (size_t i = 0; i < size; ++i)
    CHECK(rejected[i] == 0);
}

} // namespace

#if TC_SCP03_ENABLE_HOST
TEST_CASE("SCP03 host retains its original storage until clear")
{
  check_storage_borrow<tiny_crypto::SCP03HostSession>();
}
#endif

#if TC_SCP03_ENABLE_CARD
TEST_CASE("SCP03 card retains its original storage until clear")
{
  check_storage_borrow<tiny_crypto::SCP03CardSession>();
}
#endif

#if TC_SCP03_ENABLE_HOST && TC_SCP03_ENABLE_CARD
TEST_CASE("SCP03 C++ completes checked external authentication before exchanging messages")
{
  using tiny_crypto::SCP03CardSession;
  using tiny_crypto::SCP03HostSession;
  using tiny_crypto::scp_command;
  alignas(std::max_align_t) uint8_t host_storage[256] = {}, card_storage[256] = {};
  SCP03HostSession host;
  SCP03CardSession card;
  uint8_t card_cryptogram[8], auth_data[16], protected_data[40], clear_data[40];
  const uint8_t payload[] = {1, 2, 3};
  const scp_command clear = {0x80, 0xca, 0, 0, {payload, sizeof payload}};
  scp_command auth{}, protected_command{}, decoded{};
  size_t written = 0;
  tiny_crypto::bytes peer;
  REQUIRE(card.begin({card_storage, sizeof card_storage}, configuration, challenges,
                     {card_cryptogram, sizeof card_cryptogram}, peer) == TC_SCP_OK);
  REQUIRE(host.begin({host_storage, sizeof host_storage}, configuration, challenges, peer) ==
          TC_SCP_OK);
  CHECK(host.finish_external_authentication(0x9000) == TC_SCP_INVALID);
  REQUIRE(host.external_authenticate(0x84, 0x33, {auth_data, sizeof auth_data}, auth) == TC_SCP_OK);
  CHECK(auth.data.data == auth_data);
  REQUIRE(auth.data.length == sizeof auth_data);
  CHECK(host.protect(clear, {protected_data, sizeof protected_data}, protected_command, written) ==
        TC_SCP_INVALID);
  SUBCASE("A valid command and successful status activate both peers")
  {
    REQUIRE(card.accept_external_authentication(auth) == TC_SCP_OK);
    REQUIRE(host.finish_external_authentication(0x9000) == TC_SCP_OK);
    uint32_t response_ne = 0;
    REQUIRE(host.protected_response_ne(sizeof payload, response_ne) == TC_SCP_OK);
    CHECK(response_ne == 24);
    REQUIRE(host.protect(clear, {protected_data, sizeof protected_data}, protected_command,
                         written) == TC_SCP_OK);
    REQUIRE(card.unprotect(protected_command, {clear_data, sizeof clear_data}, decoded) ==
            TC_SCP_OK);
    CHECK(TC_ct_equal(clear.data, decoded.data) == TC_OK);
    REQUIRE(card.protect_response(clear.data, 0x9000, {protected_data, sizeof protected_data},
                                  written) == TC_SCP_OK);
    REQUIRE(host.unprotect_response({protected_data, written}, 0x9000,
                                    {clear_data, sizeof clear_data}, written) == TC_SCP_OK);
    CHECK(TC_ct_equal(clear.data, {clear_data, written}) == TC_SCP_OK);
  }
  SUBCASE("A rejected exchange aborts both peers")
  {
    auth_data[15] ^= 1;
    CHECK(card.accept_external_authentication(auth) == TC_SCP_INVALID);
    auth_data[15] ^= 1;
    CHECK(card.accept_external_authentication(auth) == TC_SCP_INVALID);
    CHECK(host.finish_external_authentication(0x6982) == TC_SCP_INVALID);
    CHECK(host.finish_external_authentication(0x9000) == TC_SCP_INVALID);
  }
}
#endif
#endif

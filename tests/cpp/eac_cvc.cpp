// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
#include <tiny_crypto/tiny_crypto.hpp>
#include <doctest.h>

TEST_CASE("EAC extension limits and framing")
{
  using namespace tiny_crypto;
  const uint8_t encoded[] = {0x65, 9, 0x73, 7, 6, 2, 0x2a, 3, 0x80, 1, 42};
  const bytes data{encoded, sizeof encoded};
  TC_TLV_limits limits{64, 64, 2, 3};
  eac::Extensions reader;
  TC_EAC_CVC_extension extension{};
  CHECK(reader.next(extension) == TC_TLV_ARGUMENT);
  REQUIRE(reader.init(data, limits) == TC_TLV_OK);
  CHECK(reader.next(extension) == TC_TLV_LIMIT);
  limits.max_elements = 3;
  REQUIRE(reader.init(data, limits) == TC_TLV_OK);
  CHECK(reader.next(extension) == TC_TLV_OK);
  CHECK(reader.next(extension) == TC_TLV_END);
  /* A rejected init drops the previous certificate's extensions. */
  REQUIRE(reader.init(data, limits) == TC_TLV_OK);
  CHECK(reader.init(bytes{encoded, sizeof encoded - 1}, limits) != TC_TLV_OK);
  extension = TC_EAC_CVC_extension{};
  CHECK(reader.next(extension) == TC_TLV_ARGUMENT);
  CHECK(extension.oid.data == nullptr);
  TC_TLV_frame frames[3];
  TC_EAC_CVC_workspace workspace{{frames, 3}};
  TC_EAC_CVC certificate{};
  TC_EAC_CVC_public_key key{};
  CHECK(eac::read(data, limits, workspace, certificate) == TC_TLV_INVALID);
  CHECK(eac::read_public_key(data, limits, key) == TC_TLV_INVALID);
  CHECK(eac::check_encoding(certificate, key) == TC_TLV_ARGUMENT);
}

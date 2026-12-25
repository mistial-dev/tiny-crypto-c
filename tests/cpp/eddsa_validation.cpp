/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Ed25519 and Ed448 certificate signatures through the C++ interface. */
#include <tiny_crypto/x509_validation.hpp>
#include <munit.h>
#include "doctest.h"
#include "eddsa_x509_fixtures.h"

namespace {
namespace x509 = tiny_crypto::x509;

template <size_t LeafSize, size_t IssuerSize>
void check_chain(const uint8_t (&leaf_der)[LeafSize], const uint8_t (&issuer_der)[IssuerSize])
{
  static TC_EdDSA_workspace eddsa;
  x509::native_workspace scratch{nullptr, nullptr, TC_X509_NATIVE_DEFAULT_SIGNATURE_WORK, &eddsa};
  const x509::signature_provider provider = x509::native_provider(scratch);
  TC_TLV_frame frames[16];
  tiny_crypto::bytes oids[16];
  x509::workspace parse = x509::make_workspace(frames, oids);
  const x509::limits bounds = {4096, 4096, 512, 16};
  x509::certificate leaf{}, issuer{};
  REQUIRE(x509::read_certificate({leaf_der, LeafSize}, bounds, parse, leaf) == TC_OK);
  REQUIRE(x509::read_certificate({issuer_der, IssuerSize}, bounds, parse, issuer) == TC_OK);
  size_t work = 2000000;
  CHECK(x509::verify_signature(leaf, issuer.public_key, provider, work) == TC_RESULT_OK);
  CHECK(x509::verify_signature(leaf, leaf.public_key, provider, work) != TC_RESULT_OK);
}
} // namespace

TEST_CASE("EdDSA certificate signatures verify through the C++ provider")
{
  check_chain(ed25519_leaf, ed25519_ca);
  check_chain(ed448_leaf, ed448_ca);
}

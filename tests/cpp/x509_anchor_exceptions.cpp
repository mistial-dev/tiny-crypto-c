/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * The exception and depth regression cases (issues 99 to 101, 103, 111 and 118) through
 * the C++ anchor conversion and path builder. tests/x509/flat_cases.py writes the input. */
#include "doctest.h"
#include <tiny_crypto/x509_crypto.h>
#include <tiny_crypto/x509_validation.hpp>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#ifndef TC_X509_ANCHOR_CASES
#error "TC_X509_ANCHOR_CASES must name the generated case file"
#endif

namespace x509 = tiny_crypto::x509;
using tiny_crypto::bytes;

namespace {
typedef std::vector<uint8_t> der;

std::vector<std::string> split(const std::string& line, char separator)
{
  std::vector<std::string> fields;
  std::istringstream input(line);
  for (std::string field; std::getline(input, field, separator);)
    fields.push_back(field);
  return fields;
}

der decode(const std::string& hex)
{
  REQUIRE(hex.size() % 2 == 0);
  der out;
  for (size_t i = 0; i < hex.size(); i += 2)
    out.push_back(static_cast<uint8_t>(std::strtoul(hex.substr(i, 2).c_str(), nullptr, 16)));
  return out;
}

std::vector<der> decode_list(const std::string& text)
{
  std::vector<der> out;
  if (text != "-")
    for (const std::string& hex : split(text, ','))
      out.push_back(decode(hex));
  return out;
}

bytes borrow(const der& value)
{
  return {value.data(), value.size()};
}

TC_X509_time instant(const std::string& text)
{
  REQUIRE(text.size() == 14);
  const auto part = [&](size_t at, size_t length) {
    return std::atoi(text.substr(at, length).c_str());
  };
  return {static_cast<uint16_t>(part(0, 4)), static_cast<uint8_t>(part(4, 2)),
          static_cast<uint8_t>(part(6, 2)),  static_cast<uint8_t>(part(8, 2)),
          static_cast<uint8_t>(part(10, 2)), static_cast<uint8_t>(part(12, 2))};
}
} // namespace

TEST_CASE("Certificate check exceptions and path depth from C++")
{
  const x509::limits bounds{4096, 4096, 512, 16};
  static x509::path_storage arena[4096];
  const x509::path_capacity capacity{16, 16, 64, 8, 16, 16, 16, 16, 16, 4};
  TC_TLV_frame frames[16];
  bytes oids[16];
  x509::workspace parser = x509::make_workspace(frames, oids);
  static TC_ECDSA_workspace ec;
  static TC_RSA_workspace rsa;
  static TC_RSA_word words[4096];
  rsa = {words, sizeof words / sizeof *words};
  x509::native_workspace native{&ec, &rsa, TC_X509_NATIVE_DEFAULT_SIGNATURE_WORK, nullptr, nullptr};

  std::ifstream input(TC_X509_ANCHOR_CASES);
  REQUIRE(input.is_open());
  size_t count = 0;
  for (std::string line; std::getline(input, line); ++count) {
    const std::vector<std::string> fields = split(line, '\t');
    REQUIRE(fields.size() == 13);
    CAPTURE(fields[0]);
    CAPTURE(fields[12]);
    if (fields[4] == "-")
      continue; // Path building takes no CRLs.
    const der target = decode(fields[6]);
    const std::vector<der> anchors = decode_list(fields[7]), candidates = decode_list(fields[8]);
    std::vector<x509::store_anchor> records(anchors.size());
    for (size_t i = 0; i < anchors.size(); ++i) {
      x509::certificate parsed{};
      REQUIRE(x509::read_certificate(borrow(anchors[i]), bounds, parser, parsed) == TC_OK);
      REQUIRE(x509::anchor_from_certificate(parsed, bounds, parser, records[i]) == TC_OK);
    }
    std::vector<bytes> pool;
    for (const der& value : candidates)
      pool.push_back(borrow(value));
    const x509::store_array array{pool.data(), pool.size(), records.data(), records.size()};
    x509::store_source source{};
    REQUIRE(x509::array_source(array, source) == TC_OK);
    x509::path_workspace validation{};
    REQUIRE(x509::init_path_workspace(capacity, arena, validation) == TC_OK);
    x509::path_options options{};
    options.at = instant(fields[3]);
    options.flags = static_cast<unsigned>(std::stoul(fields[1]));
    options.clock_skew_seconds = static_cast<uint32_t>(std::stoul(fields[2]));
    options.parsing = bounds;
    options.max_certificates = fields[10] == "-" ? 4 : static_cast<size_t>(std::stoul(fields[10]));
    if (fields[9] != "-") {
      options.max_depth = static_cast<size_t>(std::stoul(fields[9]));
      options.has_max_depth = 1;
    }
    options.max_input = 4096;
    options.max_work = 100000000;
    options.signatures = x509::native_provider(native);
    bytes path[4];
    TC_X509_search_frame search_frames[4];
    x509::search_workspace search{path, search_frames, 4};
    x509::search_report report{};
    CHECK(x509::build_path(borrow(target), source, options, validation, search, report) ==
          (fields[4] == "valid"   ? TC_X509_PATH_VALID
           : fields[4] == "limit" ? TC_X509_PATH_LIMIT
                                  : TC_X509_PATH_INVALID));
  }
  CHECK(count > 0);
}

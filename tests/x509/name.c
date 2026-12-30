/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/x509.h>
#include "../../src/pki_internal.h"
#include "../../src/pki_names_internal.h"
#include "munit.h"
#include "test_util.h"
#include <string.h>

static const uint8_t multi[] = {
#include "name_multi_rdn.inc"
};
static const TC_TLV_limits bounds = {1024, 1024, 32, 3};

TC_TEST(attributes)
{
  TC_bytes encoded = {multi, sizeof multi}, rdn;
  TC_TLV_reader name, values;
  TC_X509_name_attribute attribute;
  munit_assert_int(TC_X509_name_init(&name, encoded, &bounds), ==, TC_TLV_OK);
  munit_assert_size(name.elements, ==, 1);
  munit_assert_int(TC_X509_rdn_next(&name, &rdn), ==, TC_TLV_OK);
  munit_assert_size(name.elements, ==, 8);
  munit_assert_ptr_equal(rdn.data, multi + 4);
  munit_assert_size(rdn.length, ==, 20);
  munit_assert_int(TC_X509_rdn_attributes_init(&values, rdn, &bounds), ==, TC_TLV_OK);
  munit_assert_int(TC_X509_attribute_next(&values, &attribute), ==, TC_TLV_OK);
  munit_assert_size(values.elements, ==, 3);
  munit_assert_ptr_equal(attribute.encoded.data, multi + 4);
  munit_assert_ptr_equal(attribute.oid.data, multi + 8);
  munit_assert_ptr_equal(attribute.value.data, multi + 11);
  munit_assert_int(TC_X509_attribute_next(&values, &attribute), ==, TC_TLV_OK);
  munit_assert_uint8(attribute.oid.data[2], ==, 10);
  munit_assert_int(TC_X509_attribute_next(&values, &attribute), ==, TC_TLV_END);
  munit_assert_int(TC_X509_rdn_next(&name, &rdn), ==, TC_TLV_END);
  return MUNIT_OK;
}

TC_TEST(limits)
{
  TC_bytes encoded = {multi, sizeof multi}, rdn = {multi, 1};
  TC_TLV_reader reader = {0}, saved;
  TC_TLV_limits limited = bounds;
  size_t i;
  for (i = 1; i < 8; ++i) {
    limited.max_elements = i;
    munit_assert_int(TC_X509_name_init(&reader, encoded, &limited), ==, TC_TLV_OK);
    saved = reader;
    munit_assert_int(TC_X509_rdn_next(&reader, &rdn), ==, TC_TLV_LIMIT);
    munit_assert_memory_equal(sizeof reader, &reader, &saved);
    munit_assert_ptr_equal(rdn.data, multi);
    munit_assert_size(rdn.length, ==, 1);
  }
  limited = bounds;
  for (i = 1; i < 3; ++i) {
    limited.max_depth = i;
    munit_assert_int(TC_X509_name_init(&reader, encoded, &limited), ==, TC_TLV_OK);
    saved = reader;
    munit_assert_int(TC_X509_rdn_next(&reader, &rdn), ==, TC_TLV_LIMIT);
    munit_assert_memory_equal(sizeof reader, &reader, &saved);
  }
  limited = bounds;
  limited.max_elements = 0;
  saved = reader;
  munit_assert_int(TC_X509_name_init(&reader, encoded, &limited), ==, TC_TLV_LIMIT);
  munit_assert_memory_equal(sizeof reader, &reader, &saved);
  limited = bounds;
  limited.max_depth = 0;
  munit_assert_int(TC_X509_name_init(&reader, encoded, &limited), ==, TC_TLV_LIMIT);
  return MUNIT_OK;
}

TC_TEST(invalid)
{
  uint8_t bad[sizeof multi];
  TC_bytes encoded = {bad, sizeof bad}, rdn = {NULL, 0};
  TC_TLV_reader reader = {0}, saved;
  unsigned variant;
  for (variant = 0; variant < 4; ++variant) {
    memcpy(bad, multi, sizeof bad);
    if (variant == 0) {
      bad[10] = 10;
      bad[20] = 3;
    }
    if (variant == 1)
      bad[13] = 0xc0;
    if (variant == 2)
      bad[6] = 4;
    if (variant == 3)
      bad[11] = 4;
    munit_assert_int(TC_X509_name_init(&reader, encoded, &bounds), ==, TC_TLV_OK);
    saved = reader;
    munit_assert_int(TC_X509_rdn_next(&reader, &rdn), ==, TC_TLV_INVALID);
    munit_assert_memory_equal(sizeof reader, &reader, &saved);
    munit_assert_null(rdn.data);
  }
  return MUNIT_OK;
}

TC_TEST(matching)
{
  const uint8_t a[] = {0x30, 22,  0x31, 20, 0x30, 8, 6,    3, 0x55, 4,    3, 0x0c,
                       1,    'b', 0x30, 8,  6,    3, 0x55, 4, 3,    0x13, 1, 'A'};
  uint8_t b[sizeof a];
  uint32_t first[32], second[32];
  uint8_t used[2];
  TC_X509_name_workspace workspace = {first, second, 32, used, 2};
  TC_bytes left = {a, sizeof a}, right = {b, sizeof b};
  size_t work = 10000;
  int equal = 99;
  memcpy(b, a, sizeof b);
  b[13] = 'a';
  b[23] = 'B';
  munit_assert_int(TC_X509_name_equal(left, right, &bounds, &workspace, &work, &equal), ==,
                   TC_TLV_OK);
  munit_assert_int(equal, ==, 1);
  work = 10000;
  munit_assert_int(TC_X509_name_equal(right, left, &bounds, &workspace, &work, &equal), ==,
                   TC_TLV_OK);
  munit_assert_int(equal, ==, 1);
  b[13] = 'a';
  b[23] = 'A';
  work = 10000;
  munit_assert_int(TC_X509_name_equal(right, left, &bounds, &workspace, &work, &equal), ==,
                   TC_TLV_OK);
  munit_assert_int(equal, ==, 0);
  return MUNIT_OK;
}

TC_TEST(binary_attributes)
{
  static const uint8_t email[] = {0x30, 18,   0x31, 16,   0x30, 14, 0x06, 9,    0x2a, 0x86,
                                  0x48, 0x86, 0xf7, 0x0d, 1,    9,  1,    0x16, 1,    'A'};
  uint8_t changed[sizeof email];
  uint32_t first[32], second[32];
  uint8_t used[2];
  TC_X509_name_workspace workspace = {first, second, 32, used, 2};
  size_t work = 10000;
  int equal = 99;
  memcpy(changed, email, sizeof email);
  munit_assert_int(TC_X509_name_equal((TC_bytes){email, sizeof email},
                                      (TC_bytes){changed, sizeof changed}, &bounds, &workspace,
                                      &work, &equal),
                   ==, TC_TLV_OK);
  munit_assert_int(equal, ==, 1);
  /* RFC 2985 section 5.2.1: emailAddress uses pkcs9CaseIgnoreMatch. */
  changed[19] = 'a';
  work = 10000;
  munit_assert_int(TC_X509_name_equal((TC_bytes){email, sizeof email},
                                      (TC_bytes){changed, sizeof changed}, &bounds, &workspace,
                                      &work, &equal),
                   ==, TC_TLV_OK);
  munit_assert_int(equal, ==, 1);
  changed[19] = 'b';
  work = 10000;
  munit_assert_int(TC_X509_name_equal((TC_bytes){email, sizeof email},
                                      (TC_bytes){changed, sizeof changed}, &bounds, &workspace,
                                      &work, &equal),
                   ==, TC_TLV_OK);
  munit_assert_int(equal, ==, 0);
  return MUNIT_OK;
}

/* Values the library cannot prepare compare by exact encoding. Identical
 * encodings match. Different encodings are undetermined, because the
 * matching rule could still equate them, and return UNSUPPORTED unless
 * another attribute already decides the comparison. */
TC_TEST(undetermined_values)
{
  /* O=abc as PrintableString, and O as TeletexString. */
  static const uint8_t printable[] = {0x30, 14, 0x31, 12,   0x30, 10,  6,   3,
                                      0x55, 4,  10,   0x13, 3,    'a', 'b', 'c'};
  static const uint8_t teletex_upper[] = {0x30, 14, 0x31, 12,   0x30, 10,  6,   3,
                                          0x55, 4,  10,   0x14, 3,    'A', 'B', 'C'};
  static const uint8_t teletex_lower[] = {0x30, 14, 0x31, 12,   0x30, 10,  6,   3,
                                          0x55, 4,  10,   0x14, 3,    'a', 'b', 'c'};
  /* An attribute type without a known matching rule (2.5.4.99). */
  static const uint8_t unknown_a[] = {0x30, 12, 0x31, 10, 0x30, 8, 6, 3, 0x55, 4, 99, 0x0c, 1, 'A'};
  static const uint8_t unknown_b[] = {0x30, 12, 0x31, 10, 0x30, 8, 6, 3, 0x55, 4, 99, 0x0c, 1, 'B'};
  /* CN=A, O=<Teletex ABC> against CN=B, O=<Teletex abc>: CN decides. */
  static const uint8_t decided_left[] = {0x30, 26,   0x31, 10,   0x30, 8,   6,    3,  0x55, 4,
                                         3,    0x0c, 1,    'A',  0x31, 12,  0x30, 10, 6,    3,
                                         0x55, 4,    10,   0x14, 3,    'A', 'B',  'C'};
  static const uint8_t decided_right[] = {0x30, 26,   0x31, 10,   0x30, 8,   6,    3,  0x55, 4,
                                          3,    0x0c, 1,    'B',  0x31, 12,  0x30, 10, 6,    3,
                                          0x55, 4,    10,   0x14, 3,    'a', 'b',  'c'};
  static const struct {
    const uint8_t *left, *right;
    size_t left_length, right_length;
    TC_TLV_result status;
    int equal;
  } cases[] = {
      {printable, teletex_upper, sizeof printable, sizeof teletex_upper, TC_TLV_UNSUPPORTED, 99},
      {teletex_lower, teletex_upper, sizeof teletex_lower, sizeof teletex_upper, TC_TLV_UNSUPPORTED,
       99},
      {teletex_upper, teletex_upper, sizeof teletex_upper, sizeof teletex_upper, TC_TLV_OK, 1},
      {unknown_a, unknown_b, sizeof unknown_a, sizeof unknown_b, TC_TLV_UNSUPPORTED, 99},
      {unknown_a, unknown_a, sizeof unknown_a, sizeof unknown_a, TC_TLV_OK, 1},
      {decided_left, decided_right, sizeof decided_left, sizeof decided_right, TC_TLV_OK, 0},
  };
  uint32_t first[32], second[32];
  uint8_t used[2];
  TC_X509_name_workspace workspace = {first, second, 32, used, 2};
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
    const TC_bytes left = {cases[i].left, cases[i].left_length};
    const TC_bytes right = {cases[i].right, cases[i].right_length};
    size_t work = 10000;
    int equal = 99;
    munit_assert_int(TC_X509_name_equal(left, right, &bounds, &workspace, &work, &equal), ==,
                     cases[i].status);
    munit_assert_int(equal, ==, cases[i].equal);
    work = 10000;
    equal = 99;
    munit_assert_int(TC_X509_name_within(left, right, &bounds, &workspace, &work, &equal), ==,
                     cases[i].status);
    munit_assert_int(equal, ==, cases[i].equal);
  }
  return MUNIT_OK;
}

/* An excluded directoryName subtree that the library cannot compare must
 * fail closed. Reporting "outside the subtree" would admit the name. */
TC_TEST(undetermined_excluded_subtree)
{
  static const uint8_t subject[] = {0x30, 14, 0x31, 12,   0x30, 10,  6,   3,
                                    0x55, 4,  10,   0x13, 3,    'a', 'b', 'c'};
  static const uint8_t excluded[] = {0x30, 14, 0x31, 12,   0x30, 10,  6,   3,
                                     0x55, 4,  10,   0x14, 3,    'A', 'B', 'C'};
  uint32_t first[32], second[32];
  uint8_t used[2];
  TC_X509_name_workspace workspace = {first, second, 32, used, 2};
  TC_X509_general_name name = {4, {subject, sizeof subject}, {subject, sizeof subject}};
  TC_X509_general_subtree base;
  size_t work = 10000;
  int matched = 99;
  memset(&base, 0, sizeof base);
  base.base.type = 4;
  base.base.value = (TC_bytes){excluded, sizeof excluded};
  munit_assert_int(TC_X509_general_name_within(&name, &base, &bounds, &workspace, &work, &matched),
                   ==, TC_TLV_UNSUPPORTED);
  munit_assert_int(matched, ==, 99);

  /* The same subtree as the excluded list of a NameConstraints extension. */
  uint8_t list[4 + sizeof excluded] = {0x30, 2 + sizeof excluded, 0xa4, sizeof excluded};
  memcpy(list + 4, excluded, sizeof excluded);
  TC_TLV_frame frames[8];
  const TC_X509_constraint_workspace constraint_workspace = {{frames, 8}, &workspace};
  const TC_X509_name_constraints constraints = {{NULL, 0}, {list, sizeof list}};
  const TC_TLV_limits deep = {1024, 1024, 32, 8};
  int allowed = 99;
  work = 10000;
  munit_assert_int(TC_X509_name_constraints_check(&name, &constraints, &deep, &constraint_workspace,
                                                  &work, &allowed),
                   ==, TC_TLV_UNSUPPORTED);
  munit_assert_int(allowed, ==, 99);
  return MUNIT_OK;
}

TC_TEST(subtree)
{
  const uint8_t parent[] = {0x30, 12, 0x31, 10, 0x30, 8, 6, 3, 0x55, 4, 3, 0x0c, 1, 'A'};
  uint8_t child[] = {0x30, 24,   0x31, 10,   0x30, 8, 6, 3,    0x55, 4,  3,    0x0c, 1,
                     'a',  0x31, 10,   0x30, 8,    6, 3, 0x55, 4,    10, 0x0c, 1,    'Z'};
  const uint8_t empty[] = {0x30, 0};
  uint32_t first[32], second[32];
  uint8_t used[2];
  TC_X509_name_workspace workspace = {first, second, 32, used, 2};
  TC_bytes name = {child, sizeof child}, base = {parent, sizeof parent}, root = {empty, 2};
  size_t work = 10000;
  int equal = 99;
  munit_assert_int(TC_X509_name_within(name, base, &bounds, &workspace, &work, &equal), ==,
                   TC_TLV_OK);
  munit_assert_int(equal, ==, 1);
  work = 10000;
  munit_assert_int(TC_X509_name_equal(name, base, &bounds, &workspace, &work, &equal), ==,
                   TC_TLV_OK);
  munit_assert_int(equal, ==, 0);
  work = 10000;
  munit_assert_int(TC_X509_name_within(base, name, &bounds, &workspace, &work, &equal), ==,
                   TC_TLV_OK);
  munit_assert_int(equal, ==, 0);
  work = 10000;
  munit_assert_int(TC_X509_name_within(name, root, &bounds, &workspace, &work, &equal), ==,
                   TC_TLV_OK);
  munit_assert_int(equal, ==, 1);
  child[13] = 'B';
  child[25] = 0xc0;
  work = 10000;
  equal = 99;
  munit_assert_int(TC_X509_name_equal(name, base, &bounds, &workspace, &work, &equal), ==,
                   TC_TLV_INVALID);
  munit_assert_int(equal, ==, 99);
  return MUNIT_OK;
}

TC_TEST(match_limits)
{
  TC_bytes name = {multi, sizeof multi};
  uint32_t first[32], second[32];
  uint8_t used[2];
  TC_X509_name_workspace workspace = {first, second, 32, used, 2};
  size_t work = 10000, required, i;
  int equal = 99;
  munit_assert_int(TC_X509_name_equal(name, name, &bounds, &workspace, &work, &equal), ==,
                   TC_TLV_OK);
  munit_assert_int(equal, ==, 1);
  required = 10000 - work;
  for (i = 0; i < required; ++i) {
    work = i;
    equal = 99;
    munit_assert_int(TC_X509_name_equal(name, name, &bounds, &workspace, &work, &equal), ==,
                     TC_TLV_LIMIT);
    munit_assert_int(equal, ==, 99);
  }
  work = 10000;
  workspace.attribute_capacity = 1;
  munit_assert_int(TC_X509_name_equal(name, name, &bounds, &workspace, &work, &equal), ==,
                   TC_TLV_LIMIT);
  munit_assert_int(equal, ==, 99);
  workspace.attribute_capacity = 2;
  workspace.scalar_capacity = 2;
  work = 10000;
  munit_assert_int(TC_X509_name_equal(name, name, &bounds, &workspace, &work, &equal), ==,
                   TC_TLV_LIMIT);
  workspace.scalar_capacity = 32;
  workspace.right = first;
  work = 10000;
  munit_assert_int(TC_X509_name_equal(name, name, &bounds, &workspace, &work, &equal), ==,
                   TC_TLV_ARGUMENT);
  munit_assert_size(work, ==, 10000);
  munit_assert_int(equal, ==, 99);
  return MUNIT_OK;
}

TC_TEST(matching_rules)
{
  uint8_t name[] = {0x30, 12, 0x31, 10, 0x30, 8, 6, 3, 0x55, 4, 3, 0x14, 1, 'A'};
  const uint8_t domain[] = {0x30, 19,   0x31, 17,   0x30, 15, 6,  10,   9, 0x92, 0x26,
                            0x89, 0x93, 0xf2, 0x2c, 100,  1,  25, 0x16, 1, 'A'};
  uint8_t lower[sizeof domain];
  uint32_t first[32], second[32];
  uint8_t used[2];
  TC_X509_name_workspace workspace = {first, second, 32, used, 2};
  TC_bytes left = {name, sizeof name}, right = left;
  size_t work = 10000;
  int equal = 99;
  munit_assert_int(TC_X509_name_equal(left, right, &bounds, &workspace, &work, &equal), ==,
                   TC_TLV_OK);
  munit_assert_int(equal, ==, 1);
  name[11] = 0x0c;
  name[10] = 99;
  work = 10000;
  munit_assert_int(TC_X509_name_equal(left, right, &bounds, &workspace, &work, &equal), ==,
                   TC_TLV_OK);
  munit_assert_int(equal, ==, 1);
  memcpy(lower, domain, sizeof lower);
  lower[20] = 'a';
  left.data = domain;
  left.length = sizeof domain;
  right.data = lower;
  right.length = sizeof lower;
  work = 10000;
  munit_assert_int(TC_X509_name_equal(left, right, &bounds, &workspace, &work, &equal), ==,
                   TC_TLV_OK);
  munit_assert_int(equal, ==, 1);
  return MUNIT_OK;
}

TC_TEST(unicode_names)
{
  const uint8_t utf8[] = {0x30, 13, 0x31, 11, 0x30, 9, 6, 3, 0x55, 4, 3, 0x0c, 2, 0xc3, 0x85};
  const uint8_t bmp[] = {0x30, 13, 0x31, 11, 0x30, 9, 6, 3, 0x55, 4, 3, 0x1e, 2, 0, 0xe5};
  const uint8_t decomposed[] = {0x30, 14, 0x31, 12,   0x30, 10,  6,    3,
                                0x55, 4,  3,    0x0c, 3,    'A', 0xcc, 0x8a};
  uint32_t first[32], second[32];
  uint8_t used[2];
  TC_X509_name_workspace workspace = {first, second, 32, used, 2};
  TC_bytes left = {utf8, sizeof utf8}, right = {bmp, sizeof bmp};
  size_t work = 10000;
  int equal = 99;
  const uint8_t ascii[] = {0x30, 13, 0x31, 11, 0x30, 9, 6, 3, 0x55, 4, 3, 0x0c, 2, 'A', ' '};
  const uint8_t lower[] = {0x30, 13, 0x31, 11, 0x30, 9, 6, 3, 0x55, 4, 3, 0x1e, 2, 0, 'a'};
  const TC_bytes upper_name = {ascii, sizeof ascii}, lower_name = {lower, sizeof lower};
  munit_assert_int(TC_X509_name_equal(upper_name, lower_name, &bounds, &workspace, &work, &equal),
                   ==, TC_TLV_OK);
  munit_assert_int(equal, ==, 1);
  const TC_bytes variants[] = {left, right, {decomposed, sizeof decomposed}, upper_name};
  for (size_t i = 0; i < sizeof variants / sizeof *variants; ++i) {
    work = 10000;
    equal = 99;
    TC_TLV_result result =
        TC_X509_name_equal(variants[i], left, &bounds, &workspace, &work, &equal);
#if TC_X509_NAME_UNICODE
    munit_assert_int(result, ==, TC_TLV_OK);
    munit_assert_int(equal, ==, i != 3);
#else
    munit_assert_int(result, ==, TC_TLV_UNSUPPORTED);
    munit_assert_int(equal, ==, 99);
#endif
  }
  return MUNIT_OK;
}

typedef struct {
  const char *name, *base;
  TC_TLV_result status;
  int match;
} StringConstraint;

static void string_constraints(unsigned type, const StringConstraint* cases, size_t count)
{
  size_t i;
  for (i = 0; i < count; ++i) {
    TC_X509_general_name name = {0};
    TC_X509_general_subtree base = {0};
    uint8_t encoded[256] = {6, 8, 0x2b, 6, 1, 5, 5, 7, 8, 9, 0xa0, 0, 0x0c, 0};
    size_t work = 10000, required, budget;
    int matched = 99;
    name.type = base.base.type = type;
    name.value.data = (const uint8_t*)cases[i].name;
    name.value.length = strlen(cases[i].name);
    base.base.value.data = (const uint8_t*)cases[i].base;
    base.base.value.length = strlen(cases[i].base);
    if (!type) {
      munit_assert_size(name.value.length, <=, 125);
      encoded[11] = (uint8_t)(name.value.length + 2);
      encoded[13] = (uint8_t)name.value.length;
      memcpy(encoded + 14, name.value.data, name.value.length);
      name.value.data = encoded;
      name.value.length += 14;
      base.base.type = 1;
    }
    munit_assert_int(TC_X509_general_name_within(&name, &base, &bounds, NULL, &work, &matched), ==,
                     cases[i].status);
    munit_assert_int(matched, ==, cases[i].status == TC_TLV_OK ? cases[i].match : 99);
    if (cases[i].status != TC_TLV_OK)
      continue;
    required = 10000 - work;
    for (budget = 0; budget < required; ++budget) {
      work = budget;
      matched = 99;
      munit_assert_int(TC_X509_general_name_within(&name, &base, &bounds, NULL, &work, &matched),
                       ==, TC_TLV_LIMIT);
      munit_assert_int(matched, ==, 99);
    }
  }
}

TC_TEST(dns_constraints)
{
  static const StringConstraint cases[] = {
#define DNS_CASE(name, base, status, matched) {name, base, status, matched},
#include "name_dns_vectors.inc"
#undef DNS_CASE
  };
  string_constraints(2, cases, sizeof cases / sizeof cases[0]);
  return MUNIT_OK;
}

/* A leading-period dNSName constraint is malformed in either list (RFC 5280
 * section 4.2.1.10). The same bytes keep their meaning for rfc822Name. */
TC_TEST(dns_leading_period_lists)
{
  /* GeneralSubtree { base dNSName ".example.com" }. */
  static const uint8_t dns[] = {0x30, 14,  0x82, 12,  '.', 'e', 'x', 'a',
                                'm',  'p', 'l',  'e', '.', 'c', 'o', 'm'};
  static const uint8_t host[] = "a.example.com";
  const TC_X509_general_name name = {2, {NULL, 0}, {host, sizeof host - 1}};
  const TC_X509_name_constraints lists[] = {{{dns, sizeof dns}, {NULL, 0}},
                                            {{NULL, 0}, {dns, sizeof dns}}};
  TC_TLV_frame frames[4];
  const TC_X509_constraint_workspace scratch = {{frames, 4}, NULL};
  for (size_t i = 0; i < sizeof lists / sizeof *lists; ++i) {
    size_t work = 10000;
    int permitted = 99;
    munit_assert_int(
        TC_X509_name_constraints_check(&name, &lists[i], &bounds, &scratch, &work, &permitted), ==,
        TC_TLV_INVALID);
    munit_assert_int(permitted, ==, 99);
  }
  return MUNIT_OK;
}

/* Under TC_X509_PATH_ALLOW_PROFILE_VIOLATIONS, a malformed "." dNSName
 * constraint must still be rejected for wildcard names. Stripping it would leave
 * an empty "match everything" constraint. */
TC_TEST(dns_wildcard_dot_profile_violations)
{
  static const uint8_t dot[] = {0x30, 3, 0x82, 1, '.'};
  static const uint8_t san[] = {0x30, 15,  0x82, 13,  '*', '.', 'e', 'x', 'a',
                                'm',  'p', 'l',  'e', '.', 'c', 'o', 'm'};
  static const uint8_t empty[] = {0x30, 0};
  TC_X509_certificate certificate = {0};
  const TC_X509_name_constraints lists[] = {{{dot, sizeof dot}, {NULL, 0}},
                                            {{NULL, 0}, {dot, sizeof dot}}};
  TC_TLV_frame frames[4];
  const TC_X509_constraint_workspace scratch = {{frames, 4}, NULL};
  certificate.subject.data = empty;
  certificate.subject.length = sizeof empty;
  for (size_t i = 0; i < sizeof lists / sizeof *lists; ++i) {
    size_t work = 10000;
    int allowed = 99;
    munit_assert_int(tc_x509_certificate_names_check_san(&certificate, (TC_bytes){san, sizeof san},
                                                         &lists[i], &bounds, &scratch, &work, 1,
                                                         &allowed),
                     ==, TC_TLV_INVALID);
    munit_assert_int(allowed, ==, 99);
  }
  return MUNIT_OK;
}

/* A list of one GeneralSubtree { base dNSName text } written to out, or the
 * absent list {NULL, 0} for an empty text. */
static TC_bytes dns_list(uint8_t* out, const char* text)
{
  const size_t length = strlen(text);
  if (!length)
    return (TC_bytes){NULL, 0};
  out[0] = 0x30;
  out[1] = (uint8_t)(length + 2);
  out[2] = 0x82;
  out[3] = (uint8_t)length;
  memcpy(out + 4, text, length);
  return (TC_bytes){out, length + 4};
}

/* A wildcard SAN passes only when every name it stands for is permitted and
 * none of them is excluded. */
TC_TEST(dns_wildcard_lists)
{
  static const struct {
    const char *permitted, *excluded;
    int allowed;
  } cases[] = {
      {"example.com", "", 1},     {"com", "", 1},
      {"foo.example.com", "", 0}, {"other.com", "", 0},
      {"", "example.com", 0},     {"", "com", 0},
      {"", "bar.example.com", 0}, {"", "a.b.example.com", 1},
      {"", "other.com", 1},       {"example.com", "bar.example.com", 0},
  };
  static const uint8_t wildcard[] = "*.example.com";
  const TC_X509_general_name name = {2, {NULL, 0}, {wildcard, sizeof wildcard - 1}};
  TC_TLV_frame frames[4];
  const TC_X509_constraint_workspace scratch = {{frames, 4}, NULL};
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
    uint8_t permitted[64], excluded[64];
    const TC_X509_name_constraints constraints = {dns_list(permitted, cases[i].permitted),
                                                  dns_list(excluded, cases[i].excluded)};
    size_t work = 10000;
    int allowed = 99;
    munit_assert_int(
        TC_X509_name_constraints_check(&name, &constraints, &bounds, &scratch, &work, &allowed), ==,
        TC_TLV_OK);
    munit_assert_int(allowed, ==, cases[i].allowed);
  }
  return MUNIT_OK;
}

/* A zero-length dNSName base holds every DNS name (RFC 5280 section 4.2.1.10,
 * CA/Browser Forum TLS BR 2.3.2 section 7.1.2.5.2). A zero-length rfc822Name
 * base is no mailbox, host or domain, so it is malformed for an email name.
 * Neither applies to a name of another form. */
TC_TEST(empty_constraints)
{
  /* GeneralSubtree { base dNSName "" } and { base rfc822Name "" }. */
  static const uint8_t dns[] = {0x30, 2, 0x82, 0}, mail[] = {0x30, 2, 0x81, 0};
  static const uint8_t host[] = "a.example.com", wildcard[] = "*.example.com";
  static const uint8_t malformed[] = "a..example.com", mailbox[] = "a@example.com";
  static const uint8_t address[] = {192, 0, 2, 1};
  static const struct {
    const uint8_t* base;
    unsigned type;
    TC_bytes name;
    TC_TLV_result status;
    int permitted, excluded; /* whether each list alone allows the name */
  } cases[] = {
      {dns, 2, {host, sizeof host - 1}, TC_TLV_OK, 1, 0},
      {dns, 2, {wildcard, sizeof wildcard - 1}, TC_TLV_OK, 1, 0},
      {dns, 2, {malformed, sizeof malformed - 1}, TC_TLV_INVALID, 0, 0},
      {dns, 7, {address, sizeof address}, TC_TLV_OK, 1, 1},
      {dns, 1, {mailbox, sizeof mailbox - 1}, TC_TLV_OK, 1, 1},
      {mail, 1, {mailbox, sizeof mailbox - 1}, TC_TLV_INVALID, 0, 0},
      {mail, 2, {host, sizeof host - 1}, TC_TLV_OK, 1, 1},
      {mail, 7, {address, sizeof address}, TC_TLV_OK, 1, 1},
  };
  TC_TLV_frame frames[4];
  const TC_X509_constraint_workspace scratch = {{frames, 4}, NULL};
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i)
    for (int excluded = 0; excluded < 2; ++excluded) {
      TC_X509_name_constraints constraints = {{NULL, 0}, {NULL, 0}};
      const TC_X509_general_name name = {cases[i].type, {NULL, 0}, cases[i].name};
      size_t work = 10000;
      int allowed = 99;
      *(excluded ? &constraints.excluded : &constraints.permitted) =
          (TC_bytes){cases[i].base, sizeof dns};
      munit_assert_int(
          TC_X509_name_constraints_check(&name, &constraints, &bounds, &scratch, &work, &allowed),
          ==, cases[i].status);
      if (cases[i].status == TC_TLV_OK)
        munit_assert_int(allowed, ==, excluded ? cases[i].excluded : cases[i].permitted);
      else
        munit_assert_int(allowed, ==, 99);
    }
  return MUNIT_OK;
}

TC_TEST(mail_constraints)
{
  static const StringConstraint cases[] = {
      {"user@example.com", "EXAMPLE.com", TC_TLV_OK, 1},
      {"User@example.com", "example.com", TC_TLV_OK, 1},
      {"user@a.example.com", "example.com", TC_TLV_OK, 0},
      {"user@a.example.com", ".example.com", TC_TLV_OK, 1},
      {"user@example.com", ".example.com", TC_TLV_OK, 0},
      {"user@badexample.com", ".example.com", TC_TLV_OK, 0},
      {"user@example.com.evil", "example.com", TC_TLV_OK, 0},
      {"a.b+tag@example.com", "example.com", TC_TLV_OK, 1},
      {"!#$%&'*+-/=?^_`{|}~@example.com", "example.com", TC_TLV_OK, 1},
      {"\"a@evil.com\"@example.com", "example.com", TC_TLV_OK, 1},
      {"\"a\\@evil.com\"@example.com", "example.com", TC_TLV_OK, 1},
      {"\"a\\\"@evil.com\"@example.com", "example.com", TC_TLV_OK, 1},
      {"\"a b\"@example.com", "example.com", TC_TLV_OK, 1},
      {"\"\"@example.com", "example.com", TC_TLV_OK, 1},
      {"user@xn--bcher-kva.example", "XN--BCHER-KVA.example", TC_TLV_OK, 1},
      {"user@example.com", "user@example.com", TC_TLV_UNSUPPORTED, 0},
      {"user@[192.0.2.1]", "example.com", TC_TLV_UNSUPPORTED, 0},
      {"user@[IPv6:2001:db8::1]", "example.com", TC_TLV_UNSUPPORTED, 0},
      {"user", "example.com", TC_TLV_INVALID, 0},
      {"@example.com", "example.com", TC_TLV_INVALID, 0},
      {"a@", "example.com", TC_TLV_INVALID, 0},
      {".a@example.com", "example.com", TC_TLV_INVALID, 0},
      {"a.@example.com", "example.com", TC_TLV_INVALID, 0},
      {"a..b@example.com", "example.com", TC_TLV_INVALID, 0},
      {"a b@example.com", "example.com", TC_TLV_INVALID, 0},
      {"a@evil@example.com", "example.com", TC_TLV_INVALID, 0},
      {"\"a\"b@example.com", "example.com", TC_TLV_INVALID, 0},
      {"\"a@example.com", "example.com", TC_TLV_INVALID, 0},
      {"\"a\\", "example.com", TC_TLV_INVALID, 0},
      {"\"a\n\"@example.com", "example.com", TC_TLV_INVALID, 0},
      {"\"a\\\n\"@example.com", "example.com", TC_TLV_INVALID, 0},
      {"\xc3\xa9@example.com", "example.com", TC_TLV_INVALID, 0},
      {"user@b\xc3\xbc"
       "cher.example",
       "example", TC_TLV_INVALID, 0},
      {"<user@example.com>", "example.com", TC_TLV_INVALID, 0},
      {"user@example.com (name)", "example.com", TC_TLV_INVALID, 0},
      {"user@*.example.com", "example.com", TC_TLV_UNSUPPORTED, 0},
      {"user@a.example.com", "*.example.com", TC_TLV_INVALID, 0},
      /* RFC 9549 section 2.2 removed mailbox constraints. A well-formed one is
       * unsupported, and one that no RFC allows is malformed. */
      {"user@example.com", "other@example.org", TC_TLV_UNSUPPORTED, 0},
      {"user@example.com", "user*@example.com", TC_TLV_UNSUPPORTED, 0},
      {"user@example.com", "*@example.com", TC_TLV_UNSUPPORTED, 0},
      {"user@example.com", "\"a@b\"@example.com", TC_TLV_UNSUPPORTED, 0},
      {"user@example.com", "user@[192.0.2.1]", TC_TLV_UNSUPPORTED, 0},
      {"user@example.com", "invalid@invalid@example.com", TC_TLV_INVALID, 0},
      {"user@example.com", "@example.com", TC_TLV_INVALID, 0},
      {"user@example.com", "user@", TC_TLV_INVALID, 0},
      {"user@example.com", ".a@example.com", TC_TLV_INVALID, 0},
      {"user@example.com", "a b@example.com", TC_TLV_INVALID, 0},
      {"user@example.com", "user@.example.com", TC_TLV_INVALID, 0},
      {"user@example.com", "user@*.example.com", TC_TLV_INVALID, 0},
      {"user@example.com", "\xc3\xa9@example.com", TC_TLV_INVALID, 0}};
  string_constraints(1, cases, sizeof cases / sizeof cases[0]);
  return MUNIT_OK;
}

TC_TEST(uri_constraints)
{
  static const StringConstraint cases[] = {
      {"https://EXAMPLE.com", "example.com", TC_TLV_OK, 1},
      {"https://example.com:443/one?two=three#four", "example.com", TC_TLV_OK, 1},
      {"scheme+ext.1-2://user:pass@example.com:/a%20b?x=%2f?#a?b", "example.com", TC_TLV_OK, 1},
      {"https://evil.com@example.com", "example.com", TC_TLV_OK, 1},
      {"https://example.com@evil.com", "example.com", TC_TLV_OK, 0},
      {"https://user%40evil.com@example.com/", "example.com", TC_TLV_OK, 1},
      {"https://@example.com/", "example.com", TC_TLV_OK, 1},
      {"https://a.example.com/", "example.com", TC_TLV_OK, 0},
      {"https://a.example.com/", ".example.com", TC_TLV_OK, 1},
      {"https://example.com/", ".example.com", TC_TLV_OK, 0},
      {"https://badexample.com/", ".example.com", TC_TLV_OK, 0},
      {"https://example.com.evil/", "example.com", TC_TLV_OK, 0},
      {"https://evil.com/example.com", "example.com", TC_TLV_OK, 0},
      {"https://evil.com?host=example.com", "example.com", TC_TLV_OK, 0},
      {"https://evil.com#example.com", "example.com", TC_TLV_OK, 0},
      {"https://192.0.2.1/", "192.0.2.1", TC_TLV_INVALID, 0},
      {"https://[2001:db8::1]/", "example.com", TC_TLV_INVALID, 0},
      {"https://[v1.a]/", "example.com", TC_TLV_INVALID, 0},
      {"mailto:user@example.com", "example.com", TC_TLV_INVALID, 0},
      {"urn:example:thing", "example.com", TC_TLV_INVALID, 0},
      {"//example.com/", "example.com", TC_TLV_INVALID, 0},
      {"https:/example.com/", "example.com", TC_TLV_INVALID, 0},
      {"https:///example.com/", "example.com", TC_TLV_INVALID, 0},
      {"1https://example.com/", "example.com", TC_TLV_INVALID, 0},
      {"https://example.com:abc/", "example.com", TC_TLV_INVALID, 0},
      {"https://example.com:443:80/", "example.com", TC_TLV_INVALID, 0},
      {"https://user@evil@example.com/", "example.com", TC_TLV_INVALID, 0},
      {"https://user%4@example.com/", "example.com", TC_TLV_INVALID, 0},
      {"https://user%GG@example.com/", "example.com", TC_TLV_INVALID, 0},
      {"https://example.com/%", "example.com", TC_TLV_INVALID, 0},
      {"https://example.com/?x=%0", "example.com", TC_TLV_INVALID, 0},
      {"https://example.com/#%gg", "example.com", TC_TLV_INVALID, 0},
      {"https://example.com/#one#two", "example.com", TC_TLV_INVALID, 0},
      {"https://example.com/a b", "example.com", TC_TLV_INVALID, 0},
      {"https://example.com/\\evil", "example.com", TC_TLV_INVALID, 0},
      {"https://example.com/?[x]", "example.com", TC_TLV_INVALID, 0},
      {"https://%65xample.com/", "example.com", TC_TLV_OK, 1},
      {"https://%45xample%2ecom/", "example.com", TC_TLV_OK, 1},
      {"https://a%2eexample.com/", ".example.com", TC_TLV_OK, 1},
      {"https://a%2Eexample.com/", "example.com", TC_TLV_OK, 0},
      {"https://bad%65xample.com/", ".example.com", TC_TLV_OK, 0},
      {"https://example%2ecom.evil/", "example.com", TC_TLV_OK, 0},
      {"https://a%2Db.example.com/", ".example.com", TC_TLV_OK, 1},
      {"https://%2Da.example.com/", ".example.com", TC_TLV_INVALID, 0},
      {"https://a%2D.example.com/", ".example.com", TC_TLV_INVALID, 0},
      {"https://example.com%40evil.com/", "example.com", TC_TLV_INVALID, 0},
      {"https://example.com%2Fevil/", "example.com", TC_TLV_INVALID, 0},
      {"https://example.com%00/", "example.com", TC_TLV_INVALID, 0},
      {"https://example%252ecom/", "example.com", TC_TLV_INVALID, 0},
      {"https://%31%39%32%2e0%2e2%2e1/", "192.0.2.1", TC_TLV_INVALID, 0},
      {"https://example%2/", "example.com", TC_TLV_INVALID, 0},
      {"https://example%gg/", "example.com", TC_TLV_INVALID, 0},
      {"https://example%/", "example.com", TC_TLV_INVALID, 0},
      /* URI hosts take no wildcard, in the name or the constraint. */
      {"https://*.example.com/", "example.com", TC_TLV_UNSUPPORTED, 0},
      {"https://a.example.com/", "*.example.com", TC_TLV_INVALID, 0}};
  string_constraints(6, cases, sizeof cases / sizeof cases[0]);
  return MUNIT_OK;
}

TC_TEST(uri_host_lengths)
{
  static const size_t lengths[] = {63, 64, 253, 254};
  uint8_t uri[800], host[254];
  size_t test, i;
  for (test = 0; test < sizeof lengths / sizeof lengths[0]; ++test) {
    TC_X509_general_name name = {0};
    TC_X509_general_subtree base = {0};
    size_t length = lengths[test], work = 10000;
    int matched = 99, valid = length == 63 || length == 253;
    memcpy(uri, "https://", 8);
    for (i = 0; i < length; ++i) {
      int dot = length > 64 && i % 64 == 63;
      host[i] = dot ? '.' : 'a';
      uri[8 + i * 3] = '%';
      uri[9 + i * 3] = dot ? '2' : '6';
      uri[10 + i * 3] = dot ? 'e' : '1';
    }
    name.type = base.base.type = 6;
    name.value.data = uri;
    name.value.length = 8 + length * 3;
    base.base.value.data = host;
    base.base.value.length = length;
    munit_assert_int(TC_X509_general_name_within(&name, &base, &bounds, NULL, &work, &matched), ==,
                     valid ? TC_TLV_OK : TC_TLV_INVALID);
    munit_assert_int(matched, ==, valid ? 1 : 99);
  }
  return MUNIT_OK;
}

TC_TEST(utf8_mail_constraints)
{
  static const StringConstraint cases[] = {
      {"\xc3\xa9@example.com", "example.com", TC_TLV_OK, 1},
      {"\xc3\xa9@example.com", "EXAMPLE.COM", TC_TLV_OK, 1},
      {"e\xcc\x81@example.com", "example.com", TC_TLV_OK, 1},
      {"\xe5\xad\xa6\xe7\x94\x9f@school.example.com", ".example.com", TC_TLV_OK, 1},
      {"\xc3\xa9@example.com", ".example.com", TC_TLV_OK, 0},
      {"\xc3\xa9@a.example.com", "example.com", TC_TLV_OK, 0},
      {"\xc3\xa9@badexample.com", ".example.com", TC_TLV_OK, 0},
      {"\xc3\xa9@xn--bcher-kva.example", "xn--bcher-kva.example", TC_TLV_OK, 1},
      {"\"\xc3\xa9@evil\"@example.com", "example.com", TC_TLV_OK, 1},
      {"\"\xc3\xa9\\@evil\"@example.com", "example.com", TC_TLV_OK, 1},
      {"\"\\\xc3\xa9\"@example.com", "example.com", TC_TLV_INVALID, 0},
      {"user@example.com", "example.com", TC_TLV_INVALID, 0},
      {"\xc3\xa9@EXAMPLE.com", "example.com", TC_TLV_INVALID, 0},
      {"\xc3\xa9@ab--cd.example", "ab--cd.example", TC_TLV_INVALID, 0},
      {"\xc3\xa9@b\xc3\xbc"
       "cher.example",
       "example", TC_TLV_INVALID, 0},
      {"\xef\xbb\xbf\xc3\xa9@example.com", "example.com", TC_TLV_INVALID, 0},
      {"\xc3\xa9\xef\xbb\xbf@example.com", "example.com", TC_TLV_INVALID, 0},
      {"\xc0\xaf@example.com", "example.com", TC_TLV_INVALID, 0},
      {"\xed\xa0\x80@example.com", "example.com", TC_TLV_INVALID, 0},
      {"\xf4\x90\x80\x80@example.com", "example.com", TC_TLV_INVALID, 0},
      {"\xc3@example.com", "example.com", TC_TLV_INVALID, 0},
      {".\xc3\xa9@example.com", "example.com", TC_TLV_INVALID, 0},
      {"\xc3\xa9..a@example.com", "example.com", TC_TLV_INVALID, 0},
      {"\xc3\xa9@example.com", "user@example.com", TC_TLV_UNSUPPORTED, 0}};
  string_constraints(0, cases, sizeof cases / sizeof cases[0]);
  return MUNIT_OK;
}

/* id-on-dnsSRV (RFC 4985 section 2), the Microsoft user principal name and the
 * PIV FASC-N (FIPS 201-3) type identifiers. */
static const uint8_t srv_type[] = {0x2b, 6, 1, 5, 5, 7, 8, 7};
static const uint8_t upn_type[] = {0x2b, 6, 1, 4, 1, 0x82, 0x37, 20, 2, 3};
static const uint8_t fascn_type[] = {0x60, 0x86, 0x48, 1, 0x65, 3, 6, 6};
/* twicFASC-N, 1.3.6.1.4.1.29138.6.6 (TWIC Part 2 v5 section 6). */
static const uint8_t twic_fascn_type[] = {0x2b, 6, 1, 4, 1, 0x81, 0xe3, 0x52, 6, 6};
/* twicCardAuth, the TWIC arc beside it, has no otherName pair here. */
static const uint8_t twic_card_auth_type[] = {0x2b, 6, 1, 4, 1, 0x81, 0xe3, 0x52, 6, 8};

/* Write OtherName contents { type-id, value [0] EXPLICIT tag text }. */
static TC_bytes other_name_contents(uint8_t* out, const uint8_t* type, size_t type_length,
                                    uint8_t tag, const char* text)
{
  const size_t length = strlen(text);
  size_t used = 0;
  out[used++] = 6;
  out[used++] = (uint8_t)type_length;
  memcpy(out + used, type, type_length);
  used += type_length;
  out[used++] = 0xa0;
  out[used++] = (uint8_t)(length + 2);
  out[used++] = tag;
  out[used++] = (uint8_t)length;
  memcpy(out + used, text, length);
  return (TC_bytes){out, used + length};
}

typedef struct {
  const char *name, *base;
  TC_TLV_result status;
  int match;
} OtherConstraint;

static void srv_constraints(uint8_t tag, const OtherConstraint* cases, size_t count)
{
  for (size_t i = 0; i < count; ++i) {
    uint8_t name_bytes[128], base_bytes[128];
    TC_X509_general_name name = {0};
    TC_X509_general_subtree base = {0};
    size_t work = 10000, required, budget;
    int matched = 99;
    name.value = other_name_contents(name_bytes, srv_type, sizeof srv_type, 0x16, cases[i].name);
    base.base.value =
        other_name_contents(base_bytes, srv_type, sizeof srv_type, tag, cases[i].base);
    munit_assert_int(TC_X509_general_name_within(&name, &base, &bounds, NULL, &work, &matched), ==,
                     cases[i].status);
    munit_assert_int(matched, ==, cases[i].status == TC_TLV_OK ? cases[i].match : 99);
    if (cases[i].status != TC_TLV_OK)
      continue;
    required = 10000 - work;
    for (budget = 0; budget < required; ++budget) {
      work = budget;
      matched = 99;
      munit_assert_int(TC_X509_general_name_within(&name, &base, &bounds, NULL, &work, &matched),
                       ==, TC_TLV_LIMIT);
      munit_assert_int(matched, ==, 99);
    }
  }
}

/* The table of RFC 4985 section 4, then its syntax rules. */
TC_TEST(srv_name_constraints)
{
  static const OtherConstraint cases[] = {
      {"_mail.example.com", "example.com", TC_TLV_OK, 1},
      {"_ntp.example.com", "example.com", TC_TLV_OK, 1},
      {"_mail.1.example.com", "example.com", TC_TLV_OK, 1},
      {"_mail.1example.com", "example.com", TC_TLV_OK, 0},
      {"_mail.example.com", "_mail", TC_TLV_OK, 1},
      {"_mail.1example.com", "_mail", TC_TLV_OK, 1},
      {"_ntp.example.com", "_mail", TC_TLV_OK, 0},
      {"_mail.example.com", "_mail.example.com", TC_TLV_OK, 1},
      {"_mail.1.example.com", "_mail.example.com", TC_TLV_OK, 1},
      {"_mail.1example.com", "_mail.example.com", TC_TLV_OK, 0},
      {"_ntp.example.com", "_mail.example.com", TC_TLV_OK, 0},
      {"_MAIL.Example.COM", "_mail.example.com", TC_TLV_OK, 1},
      {"_mai.example.com", "_mail", TC_TLV_OK, 0},
      {"mail.example.com", "example.com", TC_TLV_INVALID, 0},
      {"_mail", "_mail", TC_TLV_INVALID, 0},
      {"_.example.com", "example.com", TC_TLV_INVALID, 0},
      {"_mail.", "_mail", TC_TLV_INVALID, 0},
      {"_mail.example.com", "", TC_TLV_INVALID, 0},
      {"_mail.example.com", "_", TC_TLV_INVALID, 0},
      {"_mail.example.com", "_mail.", TC_TLV_INVALID, 0},
      {"_mail.example.com", "_ma il", TC_TLV_INVALID, 0},
      {"_mail.example.com", ".example.com", TC_TLV_INVALID, 0},
      {"_mail.example.com", "_mail..example.com", TC_TLV_INVALID, 0},
      {"_mail.example.com", "*.example.com", TC_TLV_INVALID, 0},
      {"_mail.*.example.com", "example.com", TC_TLV_UNSUPPORTED, 0},
      {"_mail.*.example.com", "_mail", TC_TLV_UNSUPPORTED, 0}};
  static const OtherConstraint wrong_tag[] = {
      {"_mail.example.com", "example.com", TC_TLV_INVALID, 0}};
  srv_constraints(0x16, cases, sizeof cases / sizeof *cases);
  /* SRVName is an IA5String. A UTF8String base is malformed. */
  srv_constraints(0x0c, wrong_tag, sizeof wrong_tag / sizeof *wrong_tag);
  return MUNIT_OK;
}

/* A subtree speaks only about its own type-id. Types without a comparison
 * rule fail closed. */
TC_TEST(other_name_types)
{
  static const struct {
    const uint8_t *name_type, *base_type;
    size_t name_length, base_length;
    int excluded;
    TC_TLV_result status;
    int permitted;
  } cases[] = {
      /* The same type without a rule, in either list. */
      {upn_type, upn_type, sizeof upn_type, sizeof upn_type, 0, TC_TLV_UNSUPPORTED, 99},
      {upn_type, upn_type, sizeof upn_type, sizeof upn_type, 1, TC_TLV_UNSUPPORTED, 99},
      {fascn_type, fascn_type, sizeof fascn_type, sizeof fascn_type, 0, TC_TLV_UNSUPPORTED, 99},
      {fascn_type, fascn_type, sizeof fascn_type, sizeof fascn_type, 1, TC_TLV_UNSUPPORTED, 99},
      /* The PIV and TWIC FASC-N type-ids name the same form (TWIC Part 2 v5
       * section 6), so a subtree of either applies to both. */
      {fascn_type, twic_fascn_type, sizeof fascn_type, sizeof twic_fascn_type, 0,
       TC_TLV_UNSUPPORTED, 99},
      {fascn_type, twic_fascn_type, sizeof fascn_type, sizeof twic_fascn_type, 1,
       TC_TLV_UNSUPPORTED, 99},
      {twic_fascn_type, fascn_type, sizeof twic_fascn_type, sizeof fascn_type, 0,
       TC_TLV_UNSUPPORTED, 99},
      {twic_fascn_type, fascn_type, sizeof twic_fascn_type, sizeof fascn_type, 1,
       TC_TLV_UNSUPPORTED, 99},
      {twic_fascn_type, twic_fascn_type, sizeof twic_fascn_type, sizeof twic_fascn_type, 1,
       TC_TLV_UNSUPPORTED, 99},
      {twic_card_auth_type, fascn_type, sizeof twic_card_auth_type, sizeof fascn_type, 1, TC_TLV_OK,
       1},
      /* Another type leaves the name alone, so it restricts nothing. */
      {fascn_type, upn_type, sizeof fascn_type, sizeof upn_type, 0, TC_TLV_OK, 1},
      {fascn_type, upn_type, sizeof fascn_type, sizeof upn_type, 1, TC_TLV_OK, 1},
      {upn_type, srv_type, sizeof upn_type, sizeof srv_type, 0, TC_TLV_OK, 1},
  };
  TC_TLV_frame frames[8];
  const TC_X509_constraint_workspace scratch = {{frames, 8}, NULL};
  const TC_TLV_limits deep = {1024, 1024, 32, 8};
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
    uint8_t name_bytes[64], list[64];
    TC_X509_general_name name = {0};
    name.value =
        other_name_contents(name_bytes, cases[i].name_type, cases[i].name_length, 0x0c, "value");
    /* GeneralSubtree { base [0] otherName } */
    const TC_bytes base =
        other_name_contents(list + 4, cases[i].base_type, cases[i].base_length, 0x0c, "value");
    list[0] = 0x30;
    list[1] = (uint8_t)(base.length + 2);
    list[2] = 0xa0;
    list[3] = (uint8_t)base.length;
    const TC_bytes subtrees = {list, base.length + 4};
    const TC_X509_name_constraints constraints = {
        cases[i].excluded ? (TC_bytes){NULL, 0} : subtrees,
        cases[i].excluded ? subtrees : (TC_bytes){NULL, 0}};
    size_t work = 10000;
    int permitted = 99;
    munit_assert_int(
        TC_X509_name_constraints_check(&name, &constraints, &deep, &scratch, &work, &permitted), ==,
        cases[i].status);
    munit_assert_int(permitted, ==, cases[i].permitted);
  }
  return MUNIT_OK;
}

/* Reader init binds input and frames. A reader struct aliasing either would
 * be overwritten while next reads through it, so init rejects the overlap. */
typedef enum { INIT_NAMES, INIT_CONTENTS, INIT_SUBTREES } reader_init_kind;
static TC_TLV_result reader_init(reader_init_kind kind, void* reader, TC_bytes input,
                                 TC_TLV_frames frames)
{
  if (kind == INIT_NAMES)
    return TC_X509_general_names_init(reader, input, &bounds, frames);
  if (kind == INIT_CONTENTS)
    return TC_X509_general_names_contents_init(reader, input, &bounds, frames);
  return TC_X509_general_subtrees_init(reader, input, &bounds, frames);
}

TC_TEST(reader_init_overlap)
{
  static const uint8_t sequence[] = {0x30, 5, 0x30, 3, 0x82, 1, 'a'};
  union {
    TC_X509_general_names_reader names;
    TC_X509_general_subtrees_reader subtrees;
    TC_TLV_frame frames[2];
    uint8_t bytes[sizeof(TC_X509_general_names_reader) + sizeof sequence];
  } shared;
  uint8_t original[sizeof shared];
  TC_TLV_frame frames[2];
  reader_init_kind kind;
  for (kind = INIT_NAMES; kind <= INIT_SUBTREES; ++kind) {
    /* GeneralNames takes the SEQUENCE. The other readers take contents. */
    const size_t skip = kind == INIT_NAMES ? 0 : 2;
    const TC_bytes input = {sequence + skip, sizeof sequence - skip};
    const size_t offsets[] = {0, 1, sizeof(TC_X509_general_names_reader) - 1};
    size_t i;
    memset(&shared, 0x5a, sizeof shared);
    munit_assert_int(reader_init(kind, &shared, input, (TC_TLV_frames){frames, 2}), ==, TC_TLV_OK);
    for (i = 0; i < sizeof offsets / sizeof *offsets; ++i) {
      memset(&shared, 0x5a, sizeof shared);
      memcpy(shared.bytes + offsets[i], input.data, input.length);
      memcpy(original, &shared, sizeof original);
      munit_assert_int(reader_init(kind, &shared,
                                   (TC_bytes){shared.bytes + offsets[i], input.length},
                                   (TC_TLV_frames){frames, 2}),
                       ==, TC_TLV_ARGUMENT);
      munit_assert_memory_equal(sizeof original, original, &shared);
    }
    memset(&shared, 0x5a, sizeof shared);
    memcpy(original, &shared, sizeof original);
    munit_assert_int(reader_init(kind, &shared, input, (TC_TLV_frames){shared.frames, 2}), ==,
                     TC_TLV_ARGUMENT);
    munit_assert_memory_equal(sizeof original, original, &shared);
  }
  return MUNIT_OK;
}

TC_TEST(utf8_mail_structure)
{
  uint8_t encoded[] = {0xa0, 28,  6,    8,   0x2b, 6,   1,    5,    5,   7,
                       8,    9,   0xa0, 16,  0x0c, 14,  0xc3, 0xa9, '@', 'e',
                       'x',  'a', 'm',  'p', 'l',  'e', '.',  'c',  'o', 'm'};
  TC_X509_general_names_reader reader;
  TC_TLV_frame frames[4];
  TC_X509_general_name name;
  TC_X509_general_subtree base = {0};
  TC_TLV_limits small = bounds;
  size_t work = 10000, length;
  int matched = 99;
  base.base.type = 1;
  base.base.value.data = (const uint8_t*)"example.com";
  base.base.value.length = 11;
  munit_assert_int(TC_X509_general_names_contents_init(&reader, (TC_bytes){encoded, sizeof encoded},
                                                       &bounds, (TC_TLV_frames){frames, 4}),
                   ==, TC_TLV_OK);
  munit_assert_int(TC_X509_general_name_next(&reader, &name), ==, TC_TLV_OK);
  munit_assert_int(TC_X509_general_name_within(&name, &base, &bounds, NULL, &work, &matched), ==,
                   TC_TLV_OK);
  munit_assert_int(matched, ==, 1);
  {
    uint8_t permitted[] = {0x30, 13,  0x81, 11,  'e', 'x', 'a', 'm',
                           'p',  'l', 'e',  '.', 'c', 'o', 'm'};
    TC_X509_name_constraints constraints = {{permitted, sizeof permitted}, {NULL, 0}};
    TC_X509_constraint_workspace workspace = {{frames, 4}, NULL};
    work = 10000;
    matched = 99;
    munit_assert_int(
        TC_X509_name_constraints_check(&name, &constraints, &bounds, &workspace, &work, &matched),
        ==, TC_TLV_OK);
    munit_assert_int(matched, ==, 1);
    permitted[4] = 'z';
    work = 10000;
    munit_assert_int(
        TC_X509_name_constraints_check(&name, &constraints, &bounds, &workspace, &work, &matched),
        ==, TC_TLV_OK);
    munit_assert_int(matched, ==, 0);
    permitted[4] = 'e';
    constraints.excluded = constraints.permitted;
    work = 10000;
    munit_assert_int(
        TC_X509_name_constraints_check(&name, &constraints, &bounds, &workspace, &work, &matched),
        ==, TC_TLV_OK);
    munit_assert_int(matched, ==, 0);
  }
  for (length = 0; length < sizeof encoded - 2; ++length) {
    name.value.length = length;
    work = 10000;
    matched = 99;
    munit_assert_int(TC_X509_general_name_within(&name, &base, &bounds, NULL, &work, &matched), !=,
                     TC_TLV_OK);
    munit_assert_int(matched, ==, 99);
  }
  name.value.length = sizeof encoded - 2;
  encoded[14] = 0x16;
  work = 10000;
  munit_assert_int(TC_X509_general_name_within(&name, &base, &bounds, NULL, &work, &matched), ==,
                   TC_TLV_INVALID);
  munit_assert_int(matched, ==, 99);
  encoded[14] = 0x0c;
  encoded[11] = 8;
  work = 10000;
  munit_assert_int(TC_X509_general_name_within(&name, &base, &bounds, NULL, &work, &matched), ==,
                   TC_TLV_OK);
  munit_assert_int(matched, ==, 0);
  encoded[11] = 9;
  small.max_elements = 2;
  work = 10000;
  matched = 99;
  munit_assert_int(TC_X509_general_name_within(&name, &base, &small, NULL, &work, &matched), ==,
                   TC_TLV_LIMIT);
  munit_assert_int(matched, ==, 99);
  small = bounds;
  small.max_depth = 1;
  work = 10000;
  munit_assert_int(TC_X509_general_name_within(&name, &base, &small, NULL, &work, &matched), ==,
                   TC_TLV_LIMIT);
  munit_assert_int(matched, ==, 99);
  return MUNIT_OK;
}

TC_TEST(constraint_lists)
{
  uint8_t permit[] = {0x30, 13,   0x82, 11,   'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o',
                      'm',  0x30, 11,   0x82, 9,   'o', 't', 'h', 'e', 'r', '.', 'c', 'o', 'm'};
  const uint8_t exclude[] = {0x30, 17,  0x82, 15,  'b', 'a', 'd', '.', 'e', 'x',
                             'a',  'm', 'p',  'l', 'e', '.', 'c', 'o', 'm'};
  static const struct {
    const char* name;
    int allowed;
  } cases[] = {{"example.com", 1},     {"a.example.com", 1},     {"other.com", 1},
               {"bad.example.com", 0}, {"a.bad.example.com", 0}, {"unlisted.com", 0}};
  TC_TLV_frame frames[4];
  TC_X509_constraint_workspace workspace = {{frames, 4}, NULL};
  TC_X509_name_constraints constraints = {{permit, sizeof permit}, {exclude, sizeof exclude}};
  TC_X509_general_name name = {0};
  TC_TLV_limits small = bounds;
  size_t i, work, needed, budget;
  int allowed;
  name.type = 2;
  for (i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
    name.value.data = (const uint8_t*)cases[i].name;
    name.value.length = strlen(cases[i].name);
    work = 10000;
    allowed = 99;
    munit_assert_int(
        TC_X509_name_constraints_check(&name, &constraints, &bounds, &workspace, &work, &allowed),
        ==, TC_TLV_OK);
    munit_assert_int(allowed, ==, cases[i].allowed);
    needed = 10000 - work;
    for (budget = 0; budget < needed; ++budget) {
      work = budget;
      allowed = 99;
      munit_assert_int(
          TC_X509_name_constraints_check(&name, &constraints, &bounds, &workspace, &work, &allowed),
          ==, TC_TLV_LIMIT);
      munit_assert_int(allowed, ==, 99);
    }
  }
  name.value.data = (const uint8_t*)"example.com";
  name.value.length = 11;
  small.max_elements = 6;
  work = 10000;
  munit_assert_int(
      TC_X509_name_constraints_check(&name, &constraints, &small, &workspace, &work, &allowed), ==,
      TC_TLV_OK);
  small.max_elements = 5;
  work = 10000;
  allowed = 99;
  munit_assert_int(
      TC_X509_name_constraints_check(&name, &constraints, &small, &workspace, &work, &allowed), ==,
      TC_TLV_LIMIT);
  munit_assert_int(allowed, ==, 99);
  workspace.frames.capacity = 0;
  work = 10000;
  munit_assert_int(
      TC_X509_name_constraints_check(&name, &constraints, &bounds, &workspace, &work, &allowed), ==,
      TC_TLV_LIMIT);
  munit_assert_int(allowed, ==, 99);
  workspace.frames.capacity = 4;
  small = bounds;
  small.max_input = sizeof permit + sizeof exclude - 1;
  work = 10000;
  munit_assert_int(
      TC_X509_name_constraints_check(&name, &constraints, &small, &workspace, &work, &allowed), ==,
      TC_TLV_LIMIT);
  munit_assert_int(allowed, ==, 99);
  /* A matching first entry does not excuse a malformed later subtree. */
  permit[15] = 0x31;
  work = 10000;
  munit_assert_int(
      TC_X509_name_constraints_check(&name, &constraints, &bounds, &workspace, &work, &allowed), ==,
      TC_TLV_INVALID);
  munit_assert_int(allowed, ==, 99);
  permit[15] = 0x30;
  name.type = 1;
  name.value.data = (const uint8_t*)"user@example.com";
  name.value.length = 16;
  work = 10000;
  munit_assert_int(
      TC_X509_name_constraints_check(&name, &constraints, &bounds, &workspace, &work, &allowed), ==,
      TC_TLV_OK);
  munit_assert_int(allowed, ==, 1);
  constraints.permitted.data = NULL;
  constraints.permitted.length = 0;
  constraints.excluded = constraints.permitted;
  work = 10000;
  munit_assert_int(
      TC_X509_name_constraints_check(&name, &constraints, &bounds, &workspace, &work, &allowed), ==,
      TC_TLV_OK);
  munit_assert_int(allowed, ==, 1);
  return MUNIT_OK;
}

TC_TEST(certificate_names)
{
  uint8_t san[] = {0x30, 37, 0x30, 35,  6,   3,   0x55, 0x1d, 17,  4,   28,  0x30, 26,
                   0x82, 11, 'e',  'x', 'a', 'm', 'p',  'l',  'e', '.', 'c', 'o',  'm',
                   0x82, 11, 'e',  'x', 'a', 'm', 'p',  'l',  'e', '.', 'c', 'o',  'm'};
  uint8_t email[] = {0x30, 33,   0x31, 31,  0x30, 29,   6,   9,   0x2a, 0x86, 0x48, 0x86,
                     0xf7, 0x0d, 1,    9,   1,    0x16, 16,  'u', 's',  'e',  'r',  '@',
                     'e',  'x',  'a',  'm', 'p',  'l',  'e', '.', 'c',  'o',  'm'};
  uint8_t permit[] = {0x30, 13, 0x82, 11, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm'};
  const uint8_t empty[] = {0x30, 0};
  TC_X509_certificate certificate = {0};
  TC_X509_name_constraints constraints = {{permit, sizeof permit}, {NULL, 0}};
  TC_TLV_frame frames[4];
  TC_X509_constraint_workspace workspace = {{frames, 4}, NULL};
  size_t work = 10000, needed, budget;
  int allowed = 99;
  certificate.subject.data = multi;
  certificate.subject.length = sizeof multi;
  certificate.extensions.data = san;
  certificate.extensions.length = sizeof san;
  munit_assert_int(TC_X509_certificate_names_check(&certificate, &constraints, &bounds, &workspace,
                                                   &work, &allowed),
                   ==, TC_TLV_OK);
  munit_assert_int(allowed, ==, 1);
  needed = 10000 - work;
  for (budget = 0; budget < needed; ++budget) {
    work = budget;
    allowed = 99;
    munit_assert_int(TC_X509_certificate_names_check(&certificate, &constraints, &bounds,
                                                     &workspace, &work, &allowed),
                     ==, TC_TLV_LIMIT);
    munit_assert_int(allowed, ==, 99);
  }
  san[28] = 'z';
  work = 10000;
  munit_assert_int(TC_X509_certificate_names_check(&certificate, &constraints, &bounds, &workspace,
                                                   &work, &allowed),
                   ==, TC_TLV_OK);
  munit_assert_int(allowed, ==, 0);
  san[28] = 'e';
  san[26] = 0x80;
  work = 10000;
  allowed = 99;
  munit_assert_int(TC_X509_certificate_names_check(&certificate, &constraints, &bounds, &workspace,
                                                   &work, &allowed),
                   ==, TC_TLV_INVALID);
  munit_assert_int(allowed, ==, 99);
  san[26] = 0x82;
  certificate.subject.data = empty;
  certificate.subject.length = sizeof empty;
  work = 10000;
  munit_assert_int(TC_X509_certificate_names_check(&certificate, &constraints, &bounds, &workspace,
                                                   &work, &allowed),
                   ==, TC_TLV_OK);
  munit_assert_int(allowed, ==, 1);
  certificate.extensions.data = NULL;
  certificate.extensions.length = 0;
  work = 10000;
  allowed = 99;
  munit_assert_int(TC_X509_certificate_names_check(&certificate, &constraints, &bounds, &workspace,
                                                   &work, &allowed),
                   ==, TC_TLV_INVALID);
  munit_assert_int(allowed, ==, 99);
  certificate.subject.data = email;
  certificate.subject.length = sizeof email;
  permit[2] = 0x81;
  work = 10000;
  munit_assert_int(TC_X509_certificate_names_check(&certificate, &constraints, &bounds, &workspace,
                                                   &work, &allowed),
                   ==, TC_TLV_OK);
  munit_assert_int(allowed, ==, 1);
  email[24] = 'z';
  work = 10000;
  munit_assert_int(TC_X509_certificate_names_check(&certificate, &constraints, &bounds, &workspace,
                                                   &work, &allowed),
                   ==, TC_TLV_OK);
  munit_assert_int(allowed, ==, 0);
  certificate.extensions.data = san;
  certificate.extensions.length = sizeof san;
  work = 10000;
  munit_assert_int(TC_X509_certificate_names_check(&certificate, &constraints, &bounds, &workspace,
                                                   &work, &allowed),
                   ==, TC_TLV_OK);
  munit_assert_int(allowed, ==, 1);
  {
    uint8_t directory[sizeof multi + 4] = {0x30, sizeof multi + 2, 0xa4, sizeof multi};
    TC_TLV_frame deep_frames[8];
    uint32_t left[32], right[32];
    uint8_t used[2];
    TC_X509_name_workspace names = {left, right, 32, used, 2};
    TC_X509_constraint_workspace deep_workspace = {{deep_frames, 8}, &names};
    const TC_TLV_limits deep = {1024, 1024, 64, 8};
    memcpy(directory + 4, multi, sizeof multi);
    constraints.permitted.data = directory;
    constraints.permitted.length = sizeof directory;
    certificate.subject.data = multi;
    certificate.subject.length = sizeof multi;
    certificate.extensions.data = NULL;
    certificate.extensions.length = 0;
    work = 10000;
    munit_assert_int(TC_X509_certificate_names_check(&certificate, &constraints, &deep,
                                                     &deep_workspace, &work, &allowed),
                     ==, TC_TLV_OK);
    munit_assert_int(allowed, ==, 1);
    directory[sizeof directory - 1] = 'Y';
    work = 10000;
    munit_assert_int(TC_X509_certificate_names_check(&certificate, &constraints, &deep,
                                                     &deep_workspace, &work, &allowed),
                     ==, TC_TLV_OK);
    munit_assert_int(allowed, ==, 0);
    names.right = names.left;
    work = 10000;
    allowed = 99;
    munit_assert_int(TC_X509_certificate_names_check(&certificate, &constraints, &deep,
                                                     &deep_workspace, &work, &allowed),
                     ==, TC_TLV_ARGUMENT);
    munit_assert_int(allowed, ==, 99);
    munit_assert_size(work, ==, 10000);
  }
  return MUNIT_OK;
}

TC_TEST(constraint_arguments)
{
  TC_X509_general_name name = {0};
  TC_X509_general_subtree base = {0};
  uint32_t first[32], second[32];
  uint8_t used[2];
  TC_X509_name_workspace workspace = {first, second, 32, used, 2};
  TC_TLV_limits small = bounds;
  size_t work = 10000;
  int matched = 99;
  name.type = base.base.type = 4;
  name.value.data = base.base.value.data = multi;
  name.value.length = base.base.value.length = sizeof multi;
  munit_assert_int(TC_X509_general_name_within(&name, &base, &bounds, &workspace, &work, &matched),
                   ==, TC_TLV_OK);
  munit_assert_int(matched, ==, 1);
  work = 10000;
  matched = 99;
  munit_assert_int(TC_X509_general_name_within(&name, &base, &bounds, NULL, &work, &matched), ==,
                   TC_TLV_ARGUMENT);
  munit_assert_int(matched, ==, 99);
  base.minimum = 1;
  work = 10000;
  munit_assert_int(TC_X509_general_name_within(&name, &base, &bounds, &workspace, &work, &matched),
                   ==, TC_TLV_UNSUPPORTED);
  munit_assert_int(matched, ==, 99);
  base.minimum = 0;
  base.has_maximum = 1;
  work = 10000;
  munit_assert_int(TC_X509_general_name_within(&name, &base, &bounds, &workspace, &work, &matched),
                   ==, TC_TLV_UNSUPPORTED);
  munit_assert_int(matched, ==, 99);
  base.has_maximum = 0;
  small.max_value = sizeof multi - 1;
  work = 10000;
  munit_assert_int(TC_X509_general_name_within(&name, &base, &small, &workspace, &work, &matched),
                   ==, TC_TLV_LIMIT);
  munit_assert_int(matched, ==, 99);
  name.type = base.base.type = 8;
  work = 10000;
  munit_assert_int(TC_X509_general_name_within(&name, &base, &bounds, NULL, &work, &matched), ==,
                   TC_TLV_UNSUPPORTED);
  munit_assert_int(matched, ==, 99);
  base.base.type = 2;
  work = 10000;
  munit_assert_int(TC_X509_general_name_within(&name, &base, &bounds, NULL, &work, &matched), ==,
                   TC_TLV_OK);
  munit_assert_int(matched, ==, 0);
  name.type = 9;
  work = 10000;
  matched = 99;
  munit_assert_int(TC_X509_general_name_within(&name, &base, &bounds, NULL, &work, &matched), ==,
                   TC_TLV_ARGUMENT);
  munit_assert_int(matched, ==, 99);
  return MUNIT_OK;
}

TC_TEST(ip_constraints)
{
  uint8_t address[16], range[32];
  size_t width, prefix, i;
  for (width = 4; width <= 16; width += 12) {
    for (prefix = 0; prefix <= width * 8; ++prefix) {
      TC_X509_general_name name = {0};
      TC_X509_general_subtree base = {0};
      size_t work = 10000;
      int matched = 99;
      memset(address, 0xa5, sizeof address);
      memset(range, 0, sizeof range);
      memcpy(range, address, width);
      for (i = 0; i < prefix; ++i)
        range[width + i / 8] |= (uint8_t)(128u >> (i % 8));
      name.type = base.base.type = 7;
      name.value.data = address;
      name.value.length = width;
      base.base.value.data = range;
      base.base.value.length = width * 2;
      munit_assert_int(TC_X509_general_name_within(&name, &base, &bounds, NULL, &work, &matched),
                       ==, TC_TLV_OK);
      munit_assert_int(matched, ==, 1);
      if (prefix < width * 8) {
        address[prefix / 8] ^= (uint8_t)(128u >> (prefix % 8));
        work = 10000;
        munit_assert_int(TC_X509_general_name_within(&name, &base, &bounds, NULL, &work, &matched),
                         ==, TC_TLV_OK);
        munit_assert_int(matched, ==, 1);
      }
      if (prefix) {
        address[0] ^= 128;
        work = 10000;
        munit_assert_int(TC_X509_general_name_within(&name, &base, &bounds, NULL, &work, &matched),
                         ==, TC_TLV_OK);
        munit_assert_int(matched, ==, 0);
      }
      name.value.length = width == 4 ? 16 : 4;
      work = 10000;
      munit_assert_int(TC_X509_general_name_within(&name, &base, &bounds, NULL, &work, &matched),
                       ==, TC_TLV_OK);
      munit_assert_int(matched, ==, 0);
      range[width] = 0x7f;
      work = 10000;
      matched = 99;
      munit_assert_int(TC_X509_general_name_within(&name, &base, &bounds, NULL, &work, &matched),
                       ==, TC_TLV_INVALID);
      munit_assert_int(matched, ==, 99);
    }
  }
  return MUNIT_OK;
}

#if TC_X509_NEEDS_CRL_RESOLVE || TC_ENABLE_X509
TC_TEST(name_hash_semantics)
{
  /* CN=Alice (UTF8String) vs CN=alice (PrintableString) */
  static const uint8_t cn_upper[] = {0x30, 16, 0x31, 14, 0x30, 12,  6,   3,   0x55,
                                     4,    3,  0x0c, 5,  'A',  'l', 'i', 'c', 'e'};
  static const uint8_t cn_lower[] = {0x30, 16, 0x31, 14, 0x30, 12,  6,   3,   0x55,
                                     4,    3,  0x13, 5,  'a',  'l', 'i', 'c', 'e'};
  /* CN="A  B" vs CN="A B" */
  static const uint8_t ws_two[] = {0x30, 15, 0x31, 13, 0x30, 11,  6,   3,  0x55,
                                   4,    3,  0x0c, 4,  'A',  ' ', ' ', 'B'};
  static const uint8_t ws_one[] = {0x30, 14, 0x31, 12,   0x30, 10,  6,   3,
                                   0x55, 4,  3,    0x0c, 3,    'A', ' ', 'B'};
  /* Multi-valued RDN {CN=A, C=US}: DER requires SET OF sorted by encoding
   * (0x30 08 before 0x30 09). Swapped order is invalid DER. */
  static const uint8_t rdn_sorted[] = {0x30, 23, 0x31, 21,   0x30, 8,    6,  3, 0x55,
                                       4,    3,  0x0c, 1,    'A',  0x30, 9,  6, 3,
                                       0x55, 4,  6,    0x13, 2,    'U',  'S'};
  static const uint8_t rdn_unsorted[] = {0x30, 23,   0x31, 21, 0x30, 9,   6,    3, 0x55,
                                         4,    6,    0x13, 2,  'U',  'S', 0x30, 8, 6,
                                         3,    0x55, 4,    3,  0x0c, 1,   'A'};
  static const uint8_t rdn_other[] = {0x30, 23,   0x31, 21, 0x30, 8,    6, 3, 0x55, 4, 3,   0x0c, 1,
                                      'A',  0x30, 9,    6,  3,    0x55, 4, 6, 0x13, 2, 'G', 'B'};
  /* Distinct DNs with identical shape */
  static const uint8_t ca1[] = {0x30, 14, 0x31, 12,   0x30, 10,  6,   3,
                                0x55, 4,  3,    0x0c, 3,    'C', 'A', '1'};
  static const uint8_t ca2[] = {0x30, 14, 0x31, 12,   0x30, 10,  6,   3,
                                0x55, 4,  3,    0x0c, 3,    'C', 'A', '2'};
  /* Unknown OID 1.2.3.4 with distinct values must collide */
  static const uint8_t unk_x[] = {0x30, 12, 0x31, 10, 0x30, 8, 6, 3, 0x2a, 3, 4, 0x0c, 1, 'X'};
  static const uint8_t unk_y[] = {0x30, 12, 0x31, 10, 0x30, 8, 6, 3, 0x2a, 3, 4, 0x0c, 1, 'Y'};
  /* CN as TeletexString is comparable only by encoding. */
  static const uint8_t cn_teletex[] = {0x30, 16, 0x31, 14, 0x30, 12,  6,   3,   0x55,
                                       4,    3,  0x14, 5,  'a',  'l', 'i', 'c', 'e'};
  static const uint8_t bad_dn[] = {0x30, 2, 0x05, 0x00};
  TC_TLV_frame frames[16];
  uint32_t left[16], right[16];
  uint8_t used[4];
  const TC_X509_name_workspace names = {left, right, 16, used, 4};
  size_t work = 10000;
  const tc_pki_tree_workspace tree = {frames, 16, &work};
  uint32_t h1 = 0, h2 = 0, sentinel = UINT32_C(0x12345678);

  munit_assert_int(
      tc_x509_name_hash((TC_bytes){cn_upper, sizeof cn_upper}, &bounds, &names, &tree, &h1), ==,
      TC_TLV_OK);
  munit_assert_int(
      tc_x509_name_hash((TC_bytes){cn_lower, sizeof cn_lower}, &bounds, &names, &tree, &h2), ==,
      TC_TLV_OK);
  munit_assert_uint32(h1, ==, h2);

  munit_assert_int(
      tc_x509_name_hash((TC_bytes){ws_two, sizeof ws_two}, &bounds, &names, &tree, &h1), ==,
      TC_TLV_OK);
  munit_assert_int(
      tc_x509_name_hash((TC_bytes){ws_one, sizeof ws_one}, &bounds, &names, &tree, &h2), ==,
      TC_TLV_OK);
  munit_assert_uint32(h1, ==, h2);

  munit_assert_int(
      tc_x509_name_hash((TC_bytes){rdn_sorted, sizeof rdn_sorted}, &bounds, &names, &tree, &h1), ==,
      TC_TLV_OK);
  munit_assert_int(
      tc_x509_name_hash((TC_bytes){rdn_other, sizeof rdn_other}, &bounds, &names, &tree, &h2), ==,
      TC_TLV_OK);
  munit_assert_uint32(h1, !=, h2);
  munit_assert_int(tc_x509_name_hash((TC_bytes){rdn_unsorted, sizeof rdn_unsorted}, &bounds, &names,
                                     &tree, &sentinel),
                   ==, TC_TLV_INVALID);
  munit_assert_uint32(sentinel, ==, UINT32_C(0x12345678));

  munit_assert_int(tc_x509_name_hash((TC_bytes){ca1, sizeof ca1}, &bounds, &names, &tree, &h1), ==,
                   TC_TLV_OK);
  munit_assert_int(tc_x509_name_hash((TC_bytes){ca2, sizeof ca2}, &bounds, &names, &tree, &h2), ==,
                   TC_TLV_OK);
  munit_assert_uint32(h1, !=, h2);

  munit_assert_int(tc_x509_name_hash((TC_bytes){unk_x, sizeof unk_x}, &bounds, &names, &tree, &h1),
                   ==, TC_TLV_OK);
  munit_assert_int(tc_x509_name_hash((TC_bytes){unk_y, sizeof unk_y}, &bounds, &names, &tree, &h2),
                   ==, TC_TLV_OK);
  munit_assert_uint32(h1, ==, h2);

  munit_assert_int(tc_x509_name_hash((TC_bytes){cn_teletex, sizeof cn_teletex}, &bounds, &names,
                                     &tree, &sentinel),
                   ==, TC_TLV_UNSUPPORTED);
  munit_assert_uint32(sentinel, ==, UINT32_C(0x12345678));

  munit_assert_int(
      tc_x509_name_hash((TC_bytes){bad_dn, sizeof bad_dn}, &bounds, &names, &tree, &sentinel), ==,
      TC_TLV_INVALID);
  munit_assert_uint32(sentinel, ==, UINT32_C(0x12345678));
  return MUNIT_OK;
}
#endif

int main(int argc, char** argv)
{
  MunitTest tests[] = {
      {"/attributes", attributes, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/limits", limits, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/invalid", invalid, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/matching", matching, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/binary-attributes", binary_attributes, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/undetermined-values", undetermined_values, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/undetermined-excluded-subtree", undetermined_excluded_subtree, NULL, NULL,
       MUNIT_TEST_OPTION_NONE, NULL},
      {"/subtree", subtree, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/match-limits", match_limits, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/matching-rules", matching_rules, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/unicode-names", unicode_names, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/dns-constraints", dns_constraints, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/dns-leading-period-lists", dns_leading_period_lists, NULL, NULL, MUNIT_TEST_OPTION_NONE,
       NULL},
      {"/dns-wildcard-dot-profile-violations", dns_wildcard_dot_profile_violations, NULL, NULL,
       MUNIT_TEST_OPTION_NONE, NULL},
      {"/srv-name-constraints", srv_name_constraints, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/other-name-types", other_name_types, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/dns-wildcard-lists", dns_wildcard_lists, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/empty-constraints", empty_constraints, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/mail-constraints", mail_constraints, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/uri-constraints", uri_constraints, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/uri-host-lengths", uri_host_lengths, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/utf8-mail-constraints", utf8_mail_constraints, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/utf8-mail-structure", utf8_mail_structure, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/reader-init-overlap", reader_init_overlap, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/ip-constraints", ip_constraints, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/constraint-arguments", constraint_arguments, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/constraint-lists", constraint_lists, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/certificate-names", certificate_names, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#if TC_X509_NEEDS_CRL_RESOLVE || TC_ENABLE_X509
      {"/name-hash-semantics", name_hash_semantics, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#endif
      {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  MunitSuite suite = {"/x509/name", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, argc, argv);
}

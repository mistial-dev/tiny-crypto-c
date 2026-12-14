<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# X.509 extension values in C++

## Can this CA issue another CA certificate?

Start with Basic Constraints. A certificate authority (CA) with a path
length of zero can sign end-entity certificates. Its path permits no
additional non-self-issued intermediate CA below it. An absent path length
leaves that limit unset. Check the presence flag before reading the number.

The examples below use separate synthetic extension values. Pass the bytes
**inside** each extension's OCTET STRING. The first byte of a Basic
Constraints value is the SEQUENCE tag `30`. The decoder rejects a path
length attached to a certificate that lacks the CA flag.

## Read usage bits, identifiers and constraints

Use the [full build](/cpp/examples/) or select the seven X.509 extension
readers at build time. Each call gets its own limits of 64 input bytes,
64 bytes per value, 16 elements and four levels. The returned spans borrow
the input arrays. Keep those arrays alive and unchanged.

```cpp
#include <tiny_crypto/x509.hpp>
#include <stdio.h>
#include <string.h>

namespace x = tiny_crypto::x509;

template <size_t N> tiny_crypto::bytes view(const uint8_t (&data)[N])
{
  return {data, N};
}

int main()
{
  const uint8_t ca[] = {0x30, 6, 1, 1, 0xff, 2, 1, 0};
  const uint8_t leaf[] = {0x30, 0};
  const uint8_t malformed[] = {0x30, 3, 2, 1, 0};
  const uint8_t usage[] = {3, 2, 1, 6};
  const uint8_t subject[] = {4, 3, 0xaa, 0xbb, 0xcc};
  const uint8_t authority[] = {0x30, 5, 0x80, 3, 0xaa, 0xbb, 0xcc};
  const uint8_t policy[] = {0x30, 3, 0x80, 1, 0};
  const uint8_t names[] = {0x30, 15,  0xa0, 13,  0x30, 11,  0x82, 9,  '.',
                           't',  'e', 's',  't', '.',  'o', 'r',  'g'};
  const uint8_t purposes[] = {0x30, 15, 6, 8, 0x2b, 6, 1, 5, 5, 7, 3, 1, 6, 3, 0x2a, 3, 4};
  const x::limits limits = {64, 64, 16, 4};
  x::basic_constraints basic;
  x::policy_constraints counters;
  x::name_constraints subtrees;
  x::authority_key_identifier aki;
  tiny_crypto::bytes ski, oids[2];
  uint16_t mask;
  size_t count;

  if (x::read_basic_constraints(view(malformed), limits, basic) != TC_RESULT_INVALID)
    return 1;
  if (x::read_basic_constraints(view(leaf), limits, basic) != TC_RESULT_OK || basic.ca ||
      basic.has_path_length)
    return 1;
  if (x::read_basic_constraints(view(ca), limits, basic) != TC_RESULT_OK || !basic.ca ||
      !basic.has_path_length || basic.path_length != 0)
    return 1;
  if (x::read_key_usage(view(usage), limits, mask) != TC_RESULT_OK ||
      mask != (TC_KEY_USAGE_CERT_SIGN | TC_KEY_USAGE_CRL_SIGN))
    return 1;
  if (x::read_subject_key_identifier(view(subject), limits, ski) != TC_RESULT_OK || ski.length != 3)
    return 1;
  if (x::read_authority_key_identifier(view(authority), limits, aki) != TC_RESULT_OK ||
      !aki.has_key_identifier || aki.key_identifier.length != ski.length ||
      memcmp(aki.key_identifier.data, ski.data, ski.length) != 0)
    return 1;
  if (x::read_policy_constraints(view(policy), limits, counters) != TC_RESULT_OK ||
      !counters.has_require_explicit_policy || counters.require_explicit_policy != 0 ||
      counters.has_inhibit_policy_mapping)
    return 1;
  if (x::read_name_constraints(view(names), limits, subtrees) != TC_RESULT_OK ||
      subtrees.permitted.length != 13 || subtrees.excluded.data != nullptr)
    return 1;
  if (x::read_extended_key_usage(view(purposes), limits, oids, count) != TC_RESULT_OK ||
      count != 2 || oids[0].length != 8 || oids[1].length != 3 ||
      memcmp(oids[0].data, purposes + 4, 8) || memcmp(oids[1].data, purposes + 14, 3))
    return 1;
  printf("CA path %lu, usage %u, %zu purposes\n", static_cast<unsigned long>(basic.path_length),
         static_cast<unsigned>(mask), count);
  return 0;
}
```

Expect `CA path 0, usage 96, 2 purposes`.

## Interpret the fields

- **Key Usage** sets certificate signing (32) and CRL signing (64). Use the
  named masks because the encoded BIT STRING orders bits differently.
- **Extended Key Usage** contains server authentication and an unfamiliar
  purpose, `1.2.3.4`. Compare entire object identifiers. If the array fills,
  retry with more slots and check the result before using any entry.
- **Key identifiers** help select a candidate issuer. Compare the child's
  authority key identifier with the issuer's subject key identifier, then
  [verify the signature](/cpp/x509/).
- **Name Constraints** returns the permitted subtree bytes for `.test.org`.
  A path validator must still compare each applicable name to the constraints.
- **Policy Constraints** requires explicit policy immediately. The separate
  counter for inhibiting policy mapping is absent.

Continue with [certificate path validation](/cpp/x509-path/) to check the
chain against your trust anchors.

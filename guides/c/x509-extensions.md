<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# X.509 extension values in C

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

Use the [full build](/c/examples/) or select the seven X.509 extension
readers at build time. Each call gets its own limits of 64 input bytes,
64 bytes per value, 16 elements and four levels. The returned spans borrow
the input arrays. Keep those arrays alive and unchanged.

```c
#include <tiny_crypto/x509.h>
#include <stdio.h>
#include <string.h>

int main(void)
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
  const TC_TLV_limits limits = {64, 64, 16, 4};
  TC_X509_basic_constraints basic;
  TC_X509_policy_constraints counters;
  TC_X509_name_constraints subtrees;
  TC_X509_authority_key_identifier aki;
  TC_bytes ski, oids[2];
  uint16_t mask;
  size_t count;

  if (TC_X509_basic_constraints_read((TC_bytes){malformed, sizeof malformed}, &limits, &basic) !=
      TC_RESULT_INVALID)
    return 1;
  if (TC_X509_basic_constraints_read((TC_bytes){leaf, sizeof leaf}, &limits, &basic) !=
          TC_RESULT_OK ||
      basic.ca || basic.has_path_length)
    return 1;
  if (TC_X509_basic_constraints_read((TC_bytes){ca, sizeof ca}, &limits, &basic) != TC_RESULT_OK ||
      !basic.ca || !basic.has_path_length || basic.path_length != 0)
    return 1;
  if (TC_X509_key_usage_read((TC_bytes){usage, sizeof usage}, &limits, &mask) != TC_RESULT_OK ||
      mask != (TC_KEY_USAGE_CERT_SIGN | TC_KEY_USAGE_CRL_SIGN))
    return 1;
  if (TC_X509_subject_key_identifier_read((TC_bytes){subject, sizeof subject}, &limits, &ski) !=
          TC_RESULT_OK ||
      ski.length != 3)
    return 1;
  if (TC_X509_authority_key_identifier_read((TC_bytes){authority, sizeof authority}, &limits,
                                            &aki) != TC_RESULT_OK ||
      !aki.has_key_identifier || aki.key_identifier.length != ski.length ||
      memcmp(aki.key_identifier.data, ski.data, ski.length) != 0)
    return 1;
  if (TC_X509_policy_constraints_read((TC_bytes){policy, sizeof policy}, &limits, &counters) !=
          TC_RESULT_OK ||
      !counters.has_require_explicit_policy || counters.require_explicit_policy != 0 ||
      counters.has_inhibit_policy_mapping)
    return 1;
  if (TC_X509_name_constraints_read((TC_bytes){names, sizeof names}, &limits, &subtrees) !=
          TC_RESULT_OK ||
      subtrees.permitted.length != 13 || subtrees.excluded.data != NULL)
    return 1;
  if (TC_X509_extended_key_usage_read((TC_bytes){purposes, sizeof purposes}, &limits, oids, 2,
                                      &count) != TC_RESULT_OK ||
      count != 2 || oids[0].length != 8 || oids[1].length != 3 ||
      memcmp(oids[0].data, purposes + 4, 8) || memcmp(oids[1].data, purposes + 14, 3))
    return 1;
  printf("CA path %lu, usage %u, %zu purposes\n", (unsigned long)basic.path_length, (unsigned)mask,
         count);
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
  [verify the signature](/c/x509/).
- **Name Constraints** returns the permitted subtree bytes for `.test.org`.
  A path validator must still compare each applicable name to the constraints.
- **Policy Constraints** requires explicit policy immediately. The separate
  counter for inhibiting policy mapping is absent.

Continue with [certificate path validation](/c/x509-path/) to check the
chain against your trust anchors.

## Read names and extension lists

A certificate can contain several names and policies. Each example list
below has one entry so the program expects one successful read followed
by `TC_RESULT_END`. In a general reader, process each successful item
and keep reading until you reach `TC_RESULT_END`. Reject the list if a
later call returns an error. The duplicate policy at the end of this
example shows why the last call matters.

Use the full build for this second program. Each input is a separate
synthetic field. The name contains a single relative distinguished name
(RDN), a set containing a common name (CN). The attribute reader takes
the **contents** of that set. Its returned value still includes the UTF-8
string tag and length, so the three bytes `0C 01 41` represent the letter A.
The example checks that exact encoding before printing the third byte.
For arbitrary names, decode the string according to its tag and length.

```c
#include <tiny_crypto/x509.h>
#include <stdio.h>
#include <string.h>

static int same(TC_bytes value, const uint8_t* data, size_t size)
{
  return value.length == size && memcmp(value.data, data, size) == 0;
}

int main(void)
{
  const uint8_t name[] = {0x30, 12, 0x31, 10, 0x30, 8, 6, 3, 0x55, 4, 3, 12, 1, 'A'};
  const uint8_t extensions[] = {0x30, 17,   0x30, 15, 6,    3, 0x55, 0x1d, 19,  1,
                                1,    0xff, 4,    5,  0x30, 3, 1,    1,    0xff};
  const uint8_t policies[] = {0x30, 15, 0x30, 13, 6, 2, 42, 3, 0x30, 7, 0x30, 5, 6, 1, 42, 5, 0};
  const uint8_t duplicate[] = {0x30, 12, 0x30, 4, 6, 2, 42, 3, 0x30, 4, 6, 2, 42, 3};
  const uint8_t mappings[] = {0x30, 10, 0x30, 8, 6, 2, 42, 3, 6, 2, 42, 4};
  const uint8_t dns[] = {0x30, 8, 0x82, 6, 'a', '.', 't', 'e', 's', 't'};
  const uint8_t bases[] = {0x30, 11, 0x82, 9, '.', 't', 'e', 's', 't', '.', 'o', 'r', 'g'};
  const uint8_t common_name[] = {0x55, 4, 3}, basic_oid[] = {0x55, 0x1d, 19};
  const TC_TLV_limits limits = {64, 64, 32, 8};
  TC_TLV_frame storage[8];
  const TC_TLV_frames frames = {storage, 8};
  TC_bytes seen[2];
  TC_X509_basic_constraints ca;

  TC_TLV_reader rdns;
  TC_bytes rdn;
  if (TC_X509_name_init(&rdns, (TC_bytes){name, sizeof name}, &limits) != TC_RESULT_OK ||
      TC_X509_rdn_next(&rdns, &rdn) != TC_RESULT_OK || rdn.length != 10 ||
      TC_X509_rdn_next(&rdns, &rdn) != TC_RESULT_END)
    return 1;

  TC_TLV_reader attributes;
  TC_X509_name_attribute attribute;
  if (TC_X509_rdn_attributes_init(&attributes, rdn, &limits) != TC_RESULT_OK ||
      TC_X509_attribute_next(&attributes, &attribute) != TC_RESULT_OK ||
      !same(attribute.oid, common_name, sizeof common_name) ||
      !same(attribute.value, name + 11, 3) ||
      TC_X509_attribute_next(&attributes, &attribute) != TC_RESULT_END)
    return 1;

  TC_TLV_reader items;
  TC_X509_extension ext;
  if (TC_X509_extensions_init(&items, (TC_bytes){extensions, sizeof extensions}, &limits) !=
          TC_RESULT_OK ||
      TC_X509_extension_next(&items, &ext) != TC_RESULT_OK || !ext.critical ||
      !same(ext.oid, basic_oid, sizeof basic_oid) ||
      TC_X509_extension_next(&items, &ext) != TC_RESULT_END)
    return 1;
  if (TC_X509_basic_constraints_read(ext.value, &limits, &ca) != TC_RESULT_OK || !ca.ca)
    return 1;

  TC_X509_policy_reader policy_list;
  TC_X509_policy policy;
  if (TC_X509_policies_init(&policy_list, (TC_bytes){policies, sizeof policies}, &limits, seen,
                            2) != TC_RESULT_OK ||
      TC_X509_policy_next(&policy_list, &policy) != TC_RESULT_OK ||
      !same(policy.oid, policies + 6, 2) || !policy.qualifiers.data ||
      TC_X509_policy_next(&policy_list, &policy) != TC_RESULT_END)
    return 1;

  TC_TLV_reader qualifiers;
  TC_X509_policy_qualifier qualifier;
  if (TC_X509_policy_qualifiers_init(&qualifiers, policy.qualifiers, &limits) != TC_RESULT_OK ||
      TC_X509_policy_qualifier_next(&qualifiers, &qualifier) != TC_RESULT_OK ||
      !same(qualifier.oid, policies + 14, 1) || !same(qualifier.value, policies + 15, 2) ||
      TC_X509_policy_qualifier_next(&qualifiers, &qualifier) != TC_RESULT_END)
    return 1;

  TC_TLV_reader pairs;
  TC_X509_policy_mapping mapping;
  if (TC_X509_policy_mappings_init(&pairs, (TC_bytes){mappings, sizeof mappings}, &limits) !=
          TC_RESULT_OK ||
      TC_X509_policy_mapping_next(&pairs, &mapping) != TC_RESULT_OK ||
      !same(mapping.issuer_policy, policy.oid.data, policy.oid.length) ||
      !same(mapping.subject_policy, mappings + 10, 2) ||
      TC_X509_policy_mapping_next(&pairs, &mapping) != TC_RESULT_END)
    return 1;

  TC_X509_general_names_reader names;
  TC_X509_general_name host;
  if (TC_X509_general_names_init(&names, (TC_bytes){dns, sizeof dns}, &limits, frames) !=
          TC_RESULT_OK ||
      TC_X509_general_name_next(&names, &host) != TC_RESULT_OK || host.type != 2 ||
      !same(host.value, dns + 4, 6) || TC_X509_general_name_next(&names, &host) != TC_RESULT_END)
    return 1;

  TC_X509_general_names_reader contents;
  TC_X509_general_name bare;
  if (TC_X509_general_names_contents_init(&contents, host.encoded, &limits, frames) !=
          TC_RESULT_OK ||
      TC_X509_general_name_next(&contents, &bare) != TC_RESULT_OK || bare.type != host.type ||
      !same(bare.value, host.value.data, host.value.length) ||
      TC_X509_general_name_next(&contents, &bare) != TC_RESULT_END)
    return 1;

  TC_X509_general_subtrees_reader permitted;
  TC_X509_general_subtree subtree;
  if (TC_X509_general_subtrees_init(&permitted, (TC_bytes){bases, sizeof bases}, &limits, frames) !=
          TC_RESULT_OK ||
      TC_X509_general_subtree_next(&permitted, &subtree) != TC_RESULT_OK ||
      subtree.base.type != 2 || !same(subtree.base.value, bases + 4, 9) || subtree.minimum != 0 ||
      subtree.has_maximum || TC_X509_general_subtree_next(&permitted, &subtree) != TC_RESULT_END)
    return 1;

  if (TC_X509_policies_init(&policy_list, (TC_bytes){duplicate, sizeof duplicate}, &limits, seen,
                            2) != TC_RESULT_OK ||
      TC_X509_policy_next(&policy_list, &policy) != TC_RESULT_OK ||
      TC_X509_policy_next(&policy_list, &policy) != TC_RESULT_INVALID)
    return 1;
  printf("CN %c, critical CA, 1 policy, DNS ", attribute.value.data[2]);
  fwrite(host.value.data, 1, host.value.length, stdout);
  putchar('\n');
  return 0;
}
```

Expect `CN A, critical CA, 1 policy, DNS a.test`.

The extension reader gives you the bytes to pass to the Basic Constraints
decoder. Inspect the OID first. A critical extension needs an implementation
that understands and applies its rules.

The policy reader uses one slot in `seen` per policy to detect repeated
identifiers. Policy `1.2.3` has a synthetic qualifier with a DER NULL value.
The separate mapping pairs `1.2.3` with `1.2.4`. Application policy determines
which identifiers and qualifiers to accept.

The two DNS reads demonstrate different starting points. A subject
alternative name extension supplies the outer SEQUENCE. An issuer field
inside an authority key identifier supplies only its contents. Here the
single encoded name is the entire contents. The separate subtree uses
`.test.org` as a base. Parsing a subtree leaves the name comparison to
the [path validator](/c/x509/).

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Check certificate names and expiration

A rule that permits `.test.org` accepts `www.test.org` and rejects the
bare domain `test.org`. What happens when a certificate has no DNS names?
The DNS rule passes. To restrict the subject printed on the synthetic
card, use a directory name rule.

## Try both rules on the same certificate

Save this as `checks.c`. The first three byte arrays encode directory
names. The common names `A` and `a` compare equal. The longer name adds
a second component after `A`, so it falls within the `A` subtree.

The next two arrays are [Name Constraints extension values](/c/x509-extensions/).
The first permits the DNS suffix. The second excludes the exact subject
`CN=Synthetic NEXGEN card`. The stand-alone DNS tests use type 2 and
point directly at the name characters. Keep the certificate and extension
bytes alive while their parsed views are in use.

```c
#include <tiny_crypto/x509.h>
#include <stdio.h>
#include <inttypes.h>

static size_t load(const char* path, uint8_t data[4096])
{
  FILE* f = fopen(path, "rb");
  if (!f)
    return 0;
  const size_t n = fread(data, 1, 4096, f);
  const int complete = fgetc(f) == EOF && !ferror(f);
  fclose(f);
  return complete ? n : 0;
}

int main(void)
{
  const uint8_t upper[] = {0x30, 0x0c, 0x31, 0x0a, 0x30, 0x08, 0x06,
                           0x03, 0x55, 0x04, 0x03, 0x0c, 0x01, 0x41};
  const uint8_t lower[] = {0x30, 0x0c, 0x31, 0x0a, 0x30, 0x08, 0x06,
                           0x03, 0x55, 0x04, 0x03, 0x0c, 0x01, 0x61};
  const uint8_t child[] = {0x30, 0x18, 0x31, 0x0a, 0x30, 0x08, 0x06, 0x03, 0x55,
                           0x04, 0x03, 0x0c, 0x01, 0x41, 0x31, 0x0a, 0x30, 0x08,
                           0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x01, 0x42};
  const uint8_t permit[] = {0x30, 0x0f, 0xa0, 0x0d, 0x30, 0x0b, 0x82, 0x09, 0x2e,
                            0x74, 0x65, 0x73, 0x74, 0x2e, 0x6f, 0x72, 0x67};
  const uint8_t exclude[] = {0x30, 0x28, 0xa1, 0x26, 0x30, 0x24, 0xa4, 0x22, 0x30, 0x20, 0x31,
                             0x1e, 0x30, 0x1c, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x15, 0x53,
                             0x79, 0x6e, 0x74, 0x68, 0x65, 0x74, 0x69, 0x63, 0x20, 0x4e, 0x45,
                             0x58, 0x47, 0x45, 0x4e, 0x20, 0x63, 0x61, 0x72, 0x64};

  const uint8_t dns[] = "www.test.org", suffix[] = ".test.org";
  const TC_X509_general_name host = {2, {NULL, 0}, {dns, sizeof dns - 1}};
  const TC_X509_general_name bare = {2, {NULL, 0}, {suffix + 1, sizeof suffix - 2}};
  const TC_X509_general_subtree tree = {{2, {NULL, 0}, {suffix, sizeof suffix - 1}}, 0, 0, 0};

  uint8_t card[4096], flags[32];
  const size_t n = load("card.der", card);
  if (!n)
    return 1;
  TC_TLV_frame frames[16];
  TC_bytes oids[32];
  const TC_TLV_limits limits = {4096, 4096, 1024, 16};
  uint32_t left[256], right[256];
  TC_X509_name_workspace names = {left, right, 256, flags, 32};
  TC_X509_constraint_workspace scratch = {{frames, 16}, &names};
  TC_X509_certificate cert;
  TC_X509_name_constraints rules;
  size_t work = 2000000;
  int match;
  TC_X509_workspace parser = {{frames, 16}, oids, 32};
  if (TC_X509_read((TC_bytes){card, n}, &limits, &parser, &cert) != TC_RESULT_OK)
    return 2;
  if (TC_X509_name_equal((TC_bytes){upper, sizeof upper}, (TC_bytes){lower, sizeof lower}, &limits,
                         &names, &work, &match) != TC_RESULT_OK ||
      !match)
    return 3;
  if (TC_X509_name_within((TC_bytes){child, sizeof child}, (TC_bytes){upper, sizeof upper}, &limits,
                          &names, &work, &match) != TC_RESULT_OK ||
      !match)
    return 3;
  if (TC_X509_general_name_within(&host, &tree, &limits, &names, &work, &match) != TC_RESULT_OK ||
      !match)
    return 4;
  if (TC_X509_general_name_within(&bare, &tree, &limits, &names, &work, &match) != TC_RESULT_OK ||
      match)
    return 4;
  if (TC_X509_name_constraints_read((TC_bytes){permit, sizeof permit}, &limits, &rules) !=
      TC_RESULT_OK)
    return 5;
  if (TC_X509_name_constraints_check(&host, &rules, &limits, &scratch, &work, &match) !=
          TC_RESULT_OK ||
      !match)
    return 5;
  if (TC_X509_certificate_names_check(&cert, &rules, &limits, &scratch, &work, &match) !=
          TC_RESULT_OK ||
      !match)
    return 5;
  if (TC_X509_name_constraints_read((TC_bytes){exclude, sizeof exclude}, &limits, &rules) !=
      TC_RESULT_OK)
    return 6;
  if (TC_X509_certificate_names_check(&cert, &rules, &limits, &scratch, &work, &match) !=
          TC_RESULT_OK ||
      match)
    return 6;

  const TC_X509_time last = {2028, 1, 1, 0, 0, 0}, later = {2028, 1, 1, 0, 0, 1};
  int order;
  int64_t seconds;
  if (TC_X509_time_compare(&last, &later, &order) != TC_RESULT_OK || order != -1)
    return 7;
  if (TC_X509_time_to_unix(&last, &seconds) != TC_RESULT_OK || seconds != 1830297600)
    return 7;
  if (TC_X509_valid_at(&cert, &last, &match) != TC_RESULT_OK || !match)
    return 8;
  if (TC_X509_valid_at(&cert, &later, &match) != TC_RESULT_OK || match)
    return 8;
  printf("CN match, DNS permitted, valid through %" PRId64 "\n", seconds);
  return 0;
}
```

## Run the checks

From the repository root, build the full library and run the program
beside the synthetic `card.der` file.

```sh
cmake -S . -B build-cert -DTINY_CRYPTO_TARGET=full -DTINY_CRYPTO_BUILD_TESTS=OFF -DCMAKE_INSTALL_LIBDIR=lib
cmake --build build-cert
cmake --install build-cert --prefix "$PWD/build-cert/install"
cc -std=c99 -Ibuild-cert/install/include checks.c build-cert/install/lib/libtiny-crypto-c.a -o build-cert/checks
(cd tests/vectors/twic/synthetic/nexgen && ../../../../../build-cert/checks)
```

Expect `CN match, DNS permitted, valid through 1830297600`. The last
number counts seconds since the Unix epoch. The certificate expires at
midnight UTC on January 1, 2028. That second still counts. One second
later the call succeeds and returns a false result.

Exit codes 1 and 2 identify file and parsing errors. Codes 3 through 6
identify the directory, DNS, permit and exclusion checks. Codes 7 and 8
identify time conversion and validity checks. Read the result flag only
after `TC_RESULT_OK`. If the work budget runs out, the check is incomplete.
The name buffers hold 256 Unicode code points per side and flags for
32 attributes. Reuse them for sequential checks.

To decide whether to trust the card, [validate its certificate path](/c/x509/).

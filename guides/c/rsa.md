<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Verify RSA signatures in C

The four bytes of `Test` have two valid signatures here. Both use the same
RSA-2048 key and SHA-256 digest. One signer used PKCS #1 v1.5 padding and the
other used PSS. Your protocol tells you which verifier to call. If verification
fails, reject the message. Trying a second scheme could accept a signature
your protocol forbids.

## Verify both signatures and catch a one-bit change

Save this program as `verify.c`. It uses case 3 from each of the Wycheproof
files `rsa_signature_2048_sha256_test.json` and
`rsa_pss_2048_sha256_mgf1_32_test.json` in the repository. The public
modulus and each signature occupy 256 bytes. For these three byte strings,
`sizeof array - 1` excludes the C string terminator. Using `strlen` would
stop at the first zero byte inside the signature.

The example [hashes](/c/hash/) the message once. PSS also needs the hash
used by its mask generation function (MGF1) and the expected salt length.
Here both hash choices are SHA-256 and the signer used 32 bytes of salt.

First check the key size in bits. The public exponent is a big-endian
integer. The example checks 65537 and rejects its even neighbor 65536.
These two checks establish the size and exponent range. Obtain the key
itself from a trusted source.

## Inspect the encoded blocks

After verification, the example applies the raw public operation to each
signature. It compares the result with a fresh encoding of the same digest.
Reproducing the exact PSS block requires the test vector's salt. A verifier
only needs the salt length. A signer needs fresh random salt for each
signature. Use the verification functions for the acceptance decision.

The raw public operation needs the
[`TC_FOOTGUN_RSA_RAW` switch](/footguns-c/#raw-rsa), which is off by default
because RSA without a padding scheme gives no security. Applications decide
with the verification functions and leave the switch off. Add `-DTINY_CRYPTO_FOOTGUN_RSA_RAW=ON` to the CMake configure command and rebuild.

```c
#include <tiny_crypto/hash.h>
#include <tiny_crypto/rsa.h>
#include <stdio.h>
#include <string.h>

static const uint8_t modulus[] = "\xa2\xb4\x51\xa0\x7d\x0a\xa5\xf9\x6e\x45\x56\x71\x51\x35\x50\x51"
                                 "\x4a\x8a\x5b\x46\x2e\xbe\xf7\x17\x09\x4f\xa1\xfe\xe8\x22\x24\xe6"
                                 "\x37\xf9\x74\x6d\x3f\x7c\xaf\xd3\x18\x78\xd8\x03\x25\xb6\xef\x5a"
                                 "\x17\x00\xf6\x59\x03\xb4\x69\x42\x9e\x89\xd6\xea\xc8\x84\x50\x97"
                                 "\xb5\xab\x39\x31\x89\xdb\x92\x51\x2e\xd8\xa7\x71\x1a\x12\x53\xfa"
                                 "\xcd\x20\xf7\x9c\x15\xe8\x24\x7f\x3d\x3e\x42\xe4\x6e\x48\xc9\x8e"
                                 "\x25\x4a\x2f\xe9\x76\x53\x13\xa0\x3e\xff\x8f\x17\xe1\xa0\x29\x39"
                                 "\x7a\x1f\xa2\x6a\x8d\xce\x26\xf4\x90\xed\x81\x29\x96\x15\xd9\x81"
                                 "\x4c\x22\xda\x61\x04\x28\xe0\x9c\x7d\x96\x58\x59\x42\x66\xf5\xc0"
                                 "\x21\xd0\xfc\xec\xa0\x8d\x94\x5a\x12\xbe\x82\xde\x4d\x1e\xce\x6b"
                                 "\x4c\x03\x14\x5b\x5d\x34\x95\xd4\xed\x54\x11\xeb\x87\x8d\xaf\x05"
                                 "\xfd\x7a\xfc\x3e\x09\xad\xa0\xf1\x12\x64\x22\xf5\x90\x97\x5a\x19"
                                 "\x69\x81\x6f\x48\x69\x8b\xcb\xba\x1b\x4d\x9c\xae\x79\xd4\x60\xd8"
                                 "\xf9\xf8\x5e\x79\x75\x00\x5d\x9b\xc2\x2c\x4e\x5a\xc0\xf7\xc1\xa4"
                                 "\x5d\x12\x56\x9a\x62\x80\x7d\x3b\x9a\x02\xe5\xa5\x30\xe7\x73\x06"
                                 "\x6f\x45\x3d\x1f\x5b\x4c\x2e\x9c\xf7\x82\x02\x83\xf7\x42\xb9\xd5";

static const uint8_t v15_bytes[] =
    "\x26\x44\x91\xe8\x44\xc1\x19\xf1\x4e\x42\x5c\x03\x28\x21\x39\xa5"
    "\x58\xdc\xda\xeb\x82\xa4\x62\x81\x73\xcd\x40\x7f\xd3\x19\xf9\x07"
    "\x6e\xae\xbc\x0d\xd8\x7a\x1c\x22\xe4\xd1\x78\x39\x09\x68\x86\xd5"
    "\x8a\x9d\x5b\x7f\x7a\xeb\x63\xef\xec\x56\xc4\x5a\xc7\xbe\xad\x42"
    "\x03\xb6\x88\x6e\x1f\xaa\x90\xe0\x28\xec\x0a\xe0\x94\xd4\x6b\xf3"
    "\xf9\x7e\xfd\xd1\x90\x45\xcf\xbc\x25\xa1\xab\xda\x24\x32\x63\x9f"
    "\x98\x76\x40\x5c\x0d\x68\xf8\xed\xbf\x04\x7c\x12\xa4\x54\xf7\x68"
    "\x1d\x5d\x5a\x2b\x54\xbd\x37\x23\xd1\x93\xdb\xad\x43\x38\xba\xad"
    "\x75\x32\x64\x00\x6e\x2d\x08\x93\x1c\x4b\x8b\xb7\x9a\xa1\xc9\xca"
    "\xd1\x0e\xb6\x60\x5f\x87\xc5\x83\x1f\x6e\x2b\x08\xe0\x02\xf9\xc6"
    "\xf2\x11\x41\xf5\x84\x1d\x92\x72\x7d\xd3\xe1\xd9\x9c\x36\xbc\x56"
    "\x0d\xa3\xc9\x06\x7d\xf9\x9f\xca\xf8\x18\x94\x1f\x72\x58\x8b\xe3"
    "\x30\x32\xba\xd2\x2c\xaf\x67\x04\x22\x3b\xb1\x14\xd5\x75\xb6\xd0"
    "\x2d\x9d\x22\x2b\x58\x00\x05\xd9\x30\xe8\xf4\x0c\xce\x9f\x67\x2e"
    "\xeb\xb6\x34\xa2\x01\x77\xd8\x43\x51\x62\x79\x64\xb8\x3f\x20\x53"
    "\xd7\x36\xa8\x4a\xb1\xa0\x05\xf6\x3b\xd5\xba\x94\x3d\xe6\x20\x5c";

static const uint8_t pss_bytes[] =
    "\x40\x1e\xb0\x3c\xdb\x47\xca\x88\x03\x3e\x30\x30\xf6\xbd\xec\xba"
    "\xc8\xf5\xc8\xfc\x1d\xd6\xa1\x3d\x23\xd3\x79\xed\x9a\x2b\x30\x98"
    "\x91\xd1\x3d\x74\xfe\xa9\xd2\x1d\x15\x9b\x9e\x6d\x8f\x37\xef\xa2"
    "\x48\x99\x62\xe2\x45\x55\xf5\x6d\xd4\x34\xff\x1d\x31\xce\x4f\x9f"
    "\x5a\xbd\x3f\x22\xcb\xea\x8b\x69\x1d\x6a\x11\xe4\x4e\xfb\x83\xe2"
    "\xbc\xa1\x55\xe6\xa1\x64\x32\x5e\x0f\xde\x2a\x88\x65\xaf\xd5\xc9"
    "\xf5\x11\x61\xa9\xd6\x15\xf6\x2a\xf7\xec\x2e\x31\xb3\xe5\xab\x64"
    "\x9c\x16\x44\x90\xd3\x1d\x88\xcf\xae\x35\xb8\x4a\xea\x79\x25\x69"
    "\x0f\x92\x9a\x14\x4b\x6d\x2f\x48\xe8\xfb\x89\x4a\x52\xde\xec\xd1"
    "\xb9\xa6\x49\x69\x90\xc4\xec\xf1\x58\x86\x99\xa4\x2c\xac\xd1\x0c"
    "\x53\xaf\x35\x05\x14\xe4\x29\x1e\xa9\xa0\x58\xe7\x7f\x10\x1e\x32"
    "\xc1\xc0\xce\xfa\x61\xd9\x45\xf7\xbc\x93\x1f\x8b\xd1\x9e\x7b\xa3"
    "\x16\x93\x58\xa6\x0e\x5a\x8b\x01\x23\xbc\x31\x99\xb9\xfd\xca\xfe"
    "\x8e\x51\x9c\x41\xba\x67\x54\x91\xa2\x7b\x85\xe4\x4e\xf2\xd7\x72"
    "\x77\xc1\x0f\xe1\x07\x29\x3c\x82\x90\x18\x69\x13\xbc\x9a\x99\xb6"
    "\x40\xd8\xda\x04\x1b\x64\xf3\x1e\xab\x1d\x35\x92\x09\x85\xf4\xa5";

int main(void)
{
  static const uint8_t exponent[] = {0x01, 0x00, 0x01};
  static const uint8_t message[] = {'T', 'e', 's', 't'};
  const TC_RSA_public_key key = {{modulus, sizeof modulus - 1}, {exponent, sizeof exponent}};
  const TC_RSA_v15_options v15 = {TC_HASH_SHA256};
  const TC_RSA_pss_options pss = {TC_HASH_SHA256, TC_HASH_SHA256, 32};
  const TC_bytes v15_sig = {v15_bytes, sizeof v15_bytes - 1};
  const TC_bytes pss_sig = {pss_bytes, sizeof pss_bytes - 1};
  uint8_t hash[TC_SHA256_DIGESTLEN];
  const TC_bytes digest = {hash, sizeof hash};
  TC_RSA_word words[TC_RSA_VERIFY_WORKSPACE_WORDS(2048)];
  const TC_RSA_workspace scratch = {words, sizeof words / sizeof words[0]};
  const size_t required = TC_RSA_workspace_words(TC_RSA_OPERATION_VERIFY, key.modulus.length * 8);
  if (!required || required > scratch.capacity)
    return 1;
  const uint32_t v15_cost = TC_RSA_verify_v15_work(&key, &v15);
  const uint32_t pss_cost = TC_RSA_verify_pss_work(&key, &pss);
  TC_work_budget work = {v15_cost};

  const uint8_t even[] = {1, 0, 0};
  if (!TC_RSA_modulus_supported(2048) || !TC_RSA_exponent_in_fips_range(key.exponent) ||
      TC_RSA_exponent_in_fips_range((TC_bytes){even, sizeof even}))
    return 1;
  if (!v15_cost || !pss_cost)
    return 1;
  if (TC_SHA256_digest((TC_bytes){message, sizeof message}, hash) != TC_OK)
    return 1;

  if (TC_RSA_verify_v15_digest(&key, &v15, digest, v15_sig, &scratch, &work) != TC_RSA_OK)
    return 1;
  work.remaining = pss_cost;
  if (TC_RSA_verify_pss_digest(&key, &pss, digest, pss_sig, &scratch, &work) != TC_RSA_OK)
    return 1;

  static const uint8_t salt[] = {0x9b, 0x0e, 0xd6, 0x4f, 0x30, 0x8e, 0xd9, 0x7f, 0xc9, 0xf1, 0x45,
                                 0x6a, 0x17, 0xaa, 0xcb, 0x2e, 0xed, 0xba, 0x98, 0xa6, 0xff, 0x72,
                                 0x1b, 0x4e, 0x8d, 0x50, 0x4b, 0x0d, 0x0a, 0xd4, 0x9a, 0x52};
  uint8_t encoded[256], recovered[256];
  const TC_buffer block = {encoded, sizeof encoded}, result = {recovered, sizeof recovered};
  const TC_bytes test_salt = {salt, sizeof salt};
  const uint32_t public_cost = TC_RSA_public_work(&key);
  work.remaining = TC_RSA_encode_v15_work(&v15, sizeof encoded);
  if (TC_RSA_encode_v15_digest(&v15, digest, block, &work) != TC_RSA_OK)
    return 1;
  work.remaining = public_cost;
  if (TC_RSA_raw_public(&key, v15_sig, result, &scratch, &work) != TC_RSA_OK ||
      memcmp(encoded, recovered, sizeof encoded))
    return 1;
  work.remaining = TC_RSA_encode_pss_work(&pss, sizeof encoded);
  if (TC_RSA_encode_pss_digest(&pss, digest, test_salt, block, &work) != TC_RSA_OK)
    return 1;
  work.remaining = public_cost;
  if (TC_RSA_raw_public(&key, pss_sig, result, &scratch, &work) != TC_RSA_OK ||
      memcmp(encoded, recovered, sizeof encoded))
    return 1;

  hash[0] ^= 1;
  work.remaining = v15_cost;
  if (TC_RSA_verify_v15_digest(&key, &v15, digest, v15_sig, &scratch, &work) != TC_RSA_INVALID)
    return 1;
  work.remaining = pss_cost;
  if (TC_RSA_verify_pss_digest(&key, &pss, digest, pss_sig, &scratch, &work) != TC_RSA_INVALID)
    return 1;
  /* The preceding negative test changed hash[0]. Restore the original digest. */
  hash[0] ^= 1;
  TC_RSA_word cache_words[TC_RSA_PREPARE_CACHE_WORDS(2048)];
  const TC_RSA_workspace cache = {cache_words, sizeof cache_words / sizeof cache_words[0]};
  TC_RSA_prepared_public_key prepared;
  work.remaining = TC_RSA_PREPARE_WORK(2048);
  if (TC_RSA_prepare_public_key(&prepared, &key, &cache, &scratch, &work) != TC_RSA_OK)
    return 1;
  const uint32_t units = TC_RSA_prepared_public_work(&prepared);
  const uint32_t cached_v15 = TC_RSA_verify_v15_prepared_work(&prepared, &v15);
  const uint32_t cached_pss = TC_RSA_verify_pss_prepared_work(&prepared, &pss);
  int passed = units == 52 && cached_v15 && cached_pss;
  for (unsigned trial = 0; passed && trial < 3; ++trial) {
    const TC_RSA_result expected = trial == 1 ? TC_RSA_INVALID : TC_RSA_OK;
    work.remaining = cached_v15;
    const TC_RSA_result first =
        TC_RSA_verify_v15_prepared(&prepared, &v15, digest, v15_sig, &scratch, &work);
    work.remaining = cached_pss;
    const TC_RSA_result second =
        TC_RSA_verify_pss_prepared(&prepared, &pss, digest, pss_sig, &scratch, &work);
    passed = first == expected && second == expected;
    if (trial < 2)
      hash[0] ^= 1;
  }
  TC_RSA_prepared_public_key_clear(&prepared);
  if (!passed)
    return 1;
  puts("RSA-2048: both encodings match");
  printf("Prepared key: %lu public work units\n", (unsigned long)units);
  return 0;
}
```

Set `PREFIX` to your full installation directory, including the matching
headers and static library. Compile and run the program.

```sh
cc -std=c99 -I"$PREFIX/include" verify.c "$PREFIX/lib/libtiny-crypto-c.a" -o verify
./verify
```

## Interpret a rejection

The `digest` view points at `hash`, so flipping a bit changes the bytes
both verifiers read. Each call gets a fresh work allowance. Checking
specifically for `TC_RSA_INVALID` catches a mistake that a general failure
check would miss. For example, `TC_RSA_LIMIT` means the verifier ran short
of scratch space or work. It tells you nothing about the signature.

For a key you load at run time, pass the modulus size in bits to
`TC_RSA_workspace_words`. A zero result means the build lacks that
operation or key size. Compare the result with the number of
`TC_RSA_word` elements in your array. Reuse that array across
sequential calls and give concurrent verifications separate arrays. A work
query that returns zero means verification is unavailable for those inputs.

## Use a trusted key for several messages

Obtain the public key from a source your application trusts. Supply the
modulus and exponent as minimal unsigned big-endian integers. If a
[DER integer](/c/der/) has a leading zero to keep the value positive, drop
that sign byte when converting it. Keep all 256 bytes of each RSA-2048
signature, including any leading zeros.

If several records share a signer, prepare the key once. The last loop
checks the original digest, changes one bit and then restores it. Both
schemes must accept the first and third attempts and reject the second.
A rejected signature leaves the cache usable.

The prepared key borrows the modulus, exponent and cache. Keep all three
alive and unchanged until you clear it. The example uses a separate array
for scratch and reuses it across calls. The public exponent 65537 takes
three bytes. Its cached exponentiation costs 52 work units. Use each
scheme's prepared work query for the total cost, including padding checks.

The program prints both lines after clearing the prepared key.

```text
RSA-2048: both encodings match
Prepared key: 52 public work units
```

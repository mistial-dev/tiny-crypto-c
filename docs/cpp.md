<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# C++ wrappers

The C++11 wrappers live in namespace `tiny_crypto`. Include `<tiny_crypto/tiny_crypto.hpp>` for
every wrapper enabled by your build. Follow the same rules as the C API for results, failures,
wiping, input stability, and work budgets. [Working with the API](api.md)

## Quick start

```cpp
#include <tiny_crypto/hash.hpp>

/* Check an HMAC-SHA-256 tag received with a message, then hash the message
 * for a log record. */
TC_status accept_message(tiny_crypto::bytes key, tiny_crypto::bytes message,
                         tiny_crypto::bytes received_tag,
                         uint8_t (&digest)[tiny_crypto::SHA256::digest_size])
{
  /* verify compares received_tag.length bytes in constant time. */
  TC_status status = tiny_crypto::HMAC_SHA256::verify(key, message, received_tag);
  if (status != TC_OK)
    return status; /* TC_MISMATCH for a wrong tag, TC_ERROR for bad arguments */

  tiny_crypto::SHA256 hash;
  status = hash.update(message);
  if (status == TC_OK)
    status = hash.finish(digest);
  return status; /* The destructor wipes the hash context on every path. */
}
```

The Arduino-style examples [`aes_ctr.cpp`](../examples/aes_ctr.cpp),
[`sha256.cpp`](../examples/sha256.cpp), [`des_ctr.cpp`](../examples/des_ctr.cpp) and
[`kbkdf.cpp`](../examples/kbkdf.cpp) build and run on the host as `test_example_*`.

## Conventions

- Calls are `noexcept`, allocate nothing, throw nothing and need no standard library.
- Every call that returns a status, result enumerator, size or work value is `TC_CPP_NODISCARD`:
  `[[nodiscard]]` in C++17 and `warn_unused_result` on GCC and Clang in C++11. Keep
  `-Wunused-result` on, the GCC and Clang default, so a discarded verification or cipher result is
  reported.
- Results are the C [result types](api.md#result-model). `tiny_crypto::result` and
  `tiny_crypto::status` name the shared `TC_result` in the namespace.
- `tiny_crypto::bytes` is `TC_bytes` and `tiny_crypto::buffer` is `TC_buffer`. Keys, IVs, AAD,
  messages and received tags are `bytes`. Outputs are `buffer` spans or fixed-size C arrays whose
  size is part of the type. Array overloads deduce the span length or capacity.
- In-place block-mode calls (`encrypt_cbc`, `xcrypt_ctr` and the others), `AESDynamic` CBC and
  `GCM::encrypt_update` take a `buffer`. Give `encrypt_ecb` and `decrypt_ecb` a buffer or array of
  exactly one block. For a block in a larger array, pass a buffer covering that block.
- Length checks follow the C contracts. A wrong key or IV length, or a digest buffer whose
  capacity differs from the digest size, returns `TC_ERROR` before an output write.

`tiny_crypto::ct_equal(a, b)` compares two `bytes` spans. It returns `TC_OK` for equal contents and
lengths, `TC_MISMATCH` when the contents or lengths differ, and `TC_ERROR` for a span with NULL
data and a nonzero length. Lengths are public. Timing depends on the shorter length and is
independent of content.

## Object lifecycle

Cipher, hash, MAC, DRBG, GZIP, APDU, PIV SM and PIV link classes own their C state and clear it on
destruction. They delete their copy operations, so key material and generator state are never
duplicated. `DRBG`, `APDUChannel`, `PIVSM`, `PIVLink` and `PIVInventory` also delete their move
operations. `TLVReader` holds only a cursor over borrowed input, so a copy acts as a saved
position.

Stateful classes use `init`, `update`, `finish` and `clear` where those stages apply. More specific
operations keep a descriptive verb, such as `encrypt_finish`, `decode`, `transceive` and
`unprotect`.

| Class            | Key                                                | finish                                                            |
| ---------------- | -------------------------------------------------- | ----------------------------------------------------------------- |
| `AES`            | `TC_AES_KEYLEN` bytes, optional 16-byte IV         | none                                                              |
| `GCM`            | `TC_AES_KEYLEN` bytes and an IV                    | `encrypt_finish` writes `tag_length()` bytes and consumes the key |
| `AESCMAC`        | `TC_AES_KEYLEN` bytes                              | writes a 16-byte tag and consumes the key                         |
| `AESDynamic`     | 16, 24 or 32 bytes                                 | none                                                              |
| `AESDynamicCMAC` | 16, 24 or 32 bytes                                 | writes a 16-byte tag and consumes the key                         |
| `DES`            | 8 bytes, or 16 or 24 with TDEA, optional 8-byte IV | none                                                              |
| `DESCMAC`        | 8, 16 or 24 bytes                                  | writes an 8-byte tag and consumes the key                         |
| `DESISO9797`     | 16 for ALG3, 24 for the three-key extension        | writes the 8-byte MAC and consumes the key                        |
| `HMAC_SHA*`      | any length                                         | writes `tag_size` bytes and consumes the key                      |
| `KMAC256`        | any length, optional customization                 | writes `out.capacity` bytes and consumes the key                  |
| `SHA*`, `MD5`    | none                                               | writes the digest and starts the next message                     |

A default-constructed object, a failed `init`, a completed finish and `clear` all leave a keyed
object unkeyed. Later update and finish calls return `TC_ERROR` until the next successful `init`.
`clear` wipes the key schedule early, for example after an abandoned message. A hash object starts
a message at construction, and `reset` discards a partial message. Compare a received tag with a
`*_verify` wrapper or `tiny_crypto::ct_equal`, which run in constant time.

The [cipher direction options](configuration.md#aes-and-destdea-cipher-directions) select
which block and feedback methods are available. `DES::encrypt_cbc_inverse` and
`DES::decrypt_cbc_inverse` swap the block primitive for protocols that require it.
`AESDynamic::verify_cmac` checks a full 16-byte tag using the object's loaded key.

### Ownership of other classes

- `DRBG` uninstantiates on destruction. `random_source()` returns a `TC_random_source` for the C
  APIs, and the `DRBG` must outlive it.
- `TLVReader::init` and `init_child` leave the reader unusable on failure. `next` on an unusable
  reader returns `TC_TLV_ARGUMENT`.
- `GZIPDecoder` owns reusable decoding scratch, leaves it uninitialized until the first decode and
  wipes it after each decode. Input and output stay caller-owned.
- `APDUChannel` owns a `TC_APDU_channel`. `init`, `restrict` and `transceive` forward to the
  bounded C channel, and `exchanges_left` reports the remaining budget. The destructor clears the
  channel and wipes the borrowed scratch, so the transport context and scratch must outlive it.
- `PIVLink` follows init, commands and clear. `init`, `select`, `get_data`, `verify_status` and
  `pin_verify` forward to the C functions. `status` and `info` report the link state, and `native`
  returns the `TC_PIV_link` for the C layers built on it. The destructor calls
  `TC_PIV_link_clear`, which wipes the borrowed command scratch, so the scratch and the transport
  context must outlive it.
- `piv_sm_key_request`, `piv_link_secure` and `piv_link_unsecure` in `piv_sm_apdu.hpp` take a
  `PIVLink` and a `PIVSM` by reference. A secured link borrows the session, the workspace and the
  secure messaging scratch. Declare the `PIVSM` before the `PIVLink`, so the link is destroyed
  first and clears the bound session while it exists. `PIVSM::native` returns the `TC_PIV_SM`.
  `piv_discovery_get` and `piv_vci_establish` in `piv_vci.hpp` take the `PIVLink` by reference
  under the same lifetime rule.
- `piv_catalog_count`, `piv_catalog_at` and `piv_catalog_find` in `piv_catalog.hpp` are available
  with the selected catalog tables. `PIVInventory` requires inventory support and wraps a
  `TC_PIV_inventory` over a caller object array. `read` takes the `PIVLink`, an optional plan,
  the pool and the work counter. `size` gives the entry count. `find` and `operator[]` return
  entries that borrow the pool. The destructor calls `TC_PIV_inventory_clear`, which wipes the
  pool bytes in use and the object array, so both must outlive the object.
- `piv_key_prove` in `piv_key_proof.hpp` takes the `PIVLink`, the request, a `TC_random_source` by
  value, and the workspace and work budget by reference. `piv_key_parameters_select` wraps the key
  policy. `twic_nexgen_key_prove` is available with `TC_ENABLE_TWIC_NEXGEN_KEY_PROOF` and takes a
  TWIC NEXGEN proof request.
- `piv_card_check` in `piv_card_check.hpp` takes the request, the workspace, the work counter and
  the report by reference. The report borrows the inventory pool and the workspace buffers.
  `piv_card_report_accepts` takes a requirement array, and `piv_card_prove_keys` takes the
  `PIVLink`.

## GCM streaming

`GCM` streams encryption only. Supply all AAD before the first `encrypt_update`, which encrypts
data in place. Give `encrypt_finish` at least `tag_length()` bytes of capacity. It writes exactly
`tag_length()` bytes, leaves spare capacity unchanged and consumes the key. Decrypt
with the one-shot `gcm_decrypt` or `gcm_decrypt_short_tag`, which verify the tag before releasing
any plaintext. A `GCM` object initialized with a short tag follows the `_short_tag` rules of
[tag lengths](api.md#tag-lengths).

## One-shot functions

For HMAC, choose one-shot generation for the static `mac` and `mac_short_tag`
methods, streaming generation for keyed objects, or verification for the static
`verify` and `verify_short_tag` methods. KMAC256 has its own one-shot, streaming,
and verification switches.

Hash, HMAC, MD5 and KMAC256 inputs are `bytes` spans. Fixed-length digests and full HMAC tags go to
digest-sized arrays. A one-shot HMAC writes `tag.capacity` bytes, from
`TC_HMAC_MIN_TAG_LEN_FOR(digest length)` to the digest length, and verification compares
`tag.length` bytes. KMAC256 writes `out.capacity` bytes, and that length is part of the MAC input.
The C call has the same shape:

```c
uint8_t tag[16];
TC_status status = TC_HMAC_SHA256_digest((TC_bytes){key, sizeof key},
                                         (TC_bytes){message, message_length},
                                         (TC_buffer){tag, sizeof tag});
if (status != TC_OK)
  return status; /* tag is unchanged */
```

The one-shot MAC wrappers `aes_cmac`, `des_cmac` and `des_iso9797_mac` each have `*_verify`,
`*_short_tag` and `*_verify_short_tag` forms. They take the key, message and tag as spans and
follow the [tag length](api.md#tag-lengths) rules of their C functions. The one-shot GCM, CCM, EAX,
EAX' and SIV wrappers take the key as `bytes` and accept the widths configured
for each operation. By default, GCM, CCM, EAX and EAX' use `TC_AES_KEYLEN`.
SIV takes two concatenated keys at the selected width.

The key wrap functions `aes_kw_wrap`, `aes_kw_unwrap`, `aes_kwp_wrap` and `aes_kwp_unwrap` take the
KEK, input and output as spans. `aes_kwp_unwrap` reports the key data length through a `size_t&`.
The KEK length follows the build policy that `TC_AES_KW_KEK_LENGTH_SUPPORTED` reports.

`apdu_command_size`, `apdu_command_encode`, `apdu_response_read` and `apdu_status_classify`
forward to the [APDU codec](apdu.md), with the C structures named `apdu_command` and
`apdu_response`. `piv_application_read` and `piv_status_classify` forward to the
[PIV card command](piv-card.md) functions.

The KDF wrappers `hkdf_sha*_extract`, `hkdf_sha*_expand` and `hkdf_sha*_derive`, the `sskdf_sha*`
functions and the KBKDF families take the same span arguments as their C functions. The EC and RSA
wrappers in `ec.hpp` and `rsa.hpp` take references in place of pointers and keep the C statuses,
execution descriptors and work rules. `ec.hpp` accepts both fixed-size arrays and `buffer` spans for
output keys, secrets and signatures.

A retail MAC check with the streaming `DESISO9797` class:

```cpp
#include <tiny_crypto/des.hpp>

/* Check a retail MAC (ISO/IEC 9797-1 algorithm 3) received with a message. */
bool retail_mac_valid(const uint8_t (&key)[16], tiny_crypto::bytes message,
                      const uint8_t (&received)[TC_DES_BLOCKLEN])
{
  tiny_crypto::DESISO9797 mac;
  uint8_t computed[TC_DES_BLOCKLEN];
  if (mac.init(TC_DES_ISO9797_ALG3, TC_DES_ISO9797_PAD2, key) != TC_OK ||
      mac.update(message) != TC_OK || mac.finish(computed) != TC_OK)
    return false; /* The destructor wipes the key schedule. */
  const bool valid = tiny_crypto::ct_equal({computed, sizeof computed},
                                           {received, sizeof received}) == TC_OK;
  TC_secure_zero(computed, sizeof computed);
  return valid;
}
```

For a single buffer, one call does the same and returns `TC_OK`, `TC_MISMATCH` or `TC_ERROR`:

```cpp
#include <tiny_crypto/des.hpp>

TC_status retail_mac_check(const uint8_t (&key)[16], tiny_crypto::bytes message,
                           const uint8_t (&received)[TC_DES_BLOCKLEN])
{
  return tiny_crypto::des_iso9797_verify(TC_DES_ISO9797_ALG3, TC_DES_ISO9797_PAD2, {key, 16},
                                         message, {received, 8});
}
```

## Using the C APIs from C++

Include the `.h` headers to use X.509, CRL, OCSP, CMS, credential validation, EAC CVC, PIV
object codecs, PIV biometrics, FASC-N, TWIC codecs, AAMVA, LDS, resource profiles, snapshots,
and streaming sources from C++. Higher-level C APIs use `der.h`. The hash wrappers in
`hash.hpp` include MD5.

## Testing

The doctest suites in `tests/cpp` run as `test_cpp_*`. The build compiles
`tests/cpp/header_compile.cpp`, which instantiates every wrapper, as C++17 with warnings as errors.
`tests/cpp/copy_contract.cpp` asserts the copy and move rules of
[Object lifecycle](#object-lifecycle) in C++11. `test_cpp_nodiscard` checks that a discarded result
is diagnosed.

```sh
ctest --test-dir build -R '^test_cpp_' --output-on-failure
```

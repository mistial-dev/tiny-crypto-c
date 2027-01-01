<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Native signature verification

The issuer signs the encoded `TBSCertificate` portion of the certificate. Use the issuer's
public key for this check. A successful signature check still leaves the issuer's trust and
the certificate's intended use to [path validation](x509-path.md) and application policy.

`<tiny_crypto/x509_crypto.h>` supplies a native signature provider for the X.509 message, digest,
certificate and path APIs. Enable X.509, the EC, RSA and EdDSA algorithms
you need, and the hashes your
certificates use.

```c
TC_ECDSA_workspace ec;
TC_RSA_word words[TC_RSA_VERIFY_WORKSPACE_WORDS(3072)];
const TC_RSA_workspace rsa = {words, sizeof words / sizeof *words};
const TC_X509_native_workspace scratch = {&ec, &rsa, TC_X509_NATIVE_DEFAULT_SIGNATURE_WORK, NULL, NULL};
TC_X509_signature_provider provider = TC_X509_native_provider(&scratch);
```

Pass `provider` to `TC_X509_signature_verify` or set it as the path options' `signatures` field.
Set an unused EC or RSA workspace pointer to NULL. Keep the workspace metadata alive for every call
and serialize calls that share scratch. Overlap rules follow
[Input stability and overlap](api.md#input-stability-and-overlap).

The provider hashes message segments in order without copying them. It verifies DER ECDSA
signatures on the enabled curves (P-192, P-256, P-384, P-521 and the Brainpool P256r1, P384r1 and
P512r1 curves) and RSA PKCS#1 v1.5 and PSS. Algorithms
missing from the build, and keys on a disabled or unidentified curve, return
`TC_X509_SIGNATURE_UNSUPPORTED`. A PSS-only key rejects v1.5
signatures. When PSS key parameters are present, the signature and MGF hashes must match them and
the salt length must meet the key's minimum.

For content already hashed, call `TC_X509_signature_verify_digest` with a `TC_signature_algorithm`
that names the scheme, the digest hash and, for PSS, the MGF hash and salt length in bytes. The
digest is used as supplied. PSS still needs its signature and MGF hash implementations to check the
encoding. ECDSA and v1.5 accept external digests without the matching hash implementation.

## Ed25519 and Ed448

`TC_ENABLE_ED25519` (with `TC_ENABLE_SHA512`) and `TC_ENABLE_ED448` add EdDSA verification. Both
are off by default in every resource profile and application target, `full` included. NSA
PP-26-4956 (December 2026) action 1 lists EdDSA as an example of an algorithm not approved in
CNSA 2.0 or CNSA 1.0. NIST IR 8547 Table 2 lists EdDSA as deprecated after 2030 and disallowed
after 2035.

```sh
cmake -S . -B build -DTINY_CRYPTO_TARGET=full -DTINY_CRYPTO_ENABLE_ED25519=ON -DTINY_CRYPTO_ENABLE_ED448=ON
```

Point the provider at a scratch for the keys it will see:

```c
static TC_EdDSA_workspace eddsa;
TC_X509_native_workspace scratch = {NULL, NULL, TC_X509_NATIVE_DEFAULT_SIGNATURE_WORK, &eddsa, NULL};
```

Certificates, CRLs, OCSP responses and CMS signers then verify through the same calls as the other
algorithms. The AlgorithmIdentifier parameters must be absent (RFC 8410 section 3). A NULL scratch
is a provider error, as a missing EC scratch is. Each attempt reserves `signature_work`, which must
be at least 1276 for Ed25519 and 2241 for Ed448.

EdDSA signs the message, so `provider.verify` serves it and `verify_digest` returns `UNSUPPORTED`.
Prepared CRLs keep a digest alone, so their EdDSA signatures are `UNSUPPORTED`.

CMS follows RFC 8419:

| SignerInfo                | Ed25519 digestAlgorithm | Ed448 digestAlgorithm      | Signed message               |
| ------------------------- | ----------------------- | -------------------------- | ---------------------------- |
| With signed attributes    | `id-sha512`             | `id-shake256-len`, 512     | DER of the signed attributes |
| Without signed attributes | `id-sha512`             | `id-shake256`, no argument | The content (section 3.2)    |

Ed448 signers with signed attributes that name `id-shake256`, as OpenSSL 3.6 writes them, are
`INVALID`. `TC_CMS_signer_verify_digest` verifies a signer with signed attributes from the content
digest, and returns `UNSUPPORTED` without them. Without signed attributes the content must be
available as whole parts: application bytes, detached parts or a primitive OCTET STRING.
Constructed BER content is `UNSUPPORTED`, because the signature cannot take its segments without a
copy. The message passes to the provider as ordered parts, so its size is bounded by the work budget
and parsing limits.

The host FFI, Python and .NET libraries verify these signatures when built with the options. In
Rust, select the `ed25519` or `ed448` feature.

## ML-DSA

`TC_ENABLE_ML_DSA` adds ML-DSA verification (FIPS 204). `TC_MLDSA_ENABLE_44`, `_65` and `_87`
select parameter sets and all three follow the first switch. The `full` target turns ML-DSA on. It
is off elsewhere. CNSA 2.0 approves only ML-DSA-87.

Without it, the readers treat ML-DSA keys and signature algorithms as unknown: the key type is
`TC_KEY_UNKNOWN`, no ML-DSA encoding or `keyUsage` rule applies, and the native provider returns
`UNSUPPORTED`.

```sh
cmake -S . -B build -DTINY_CRYPTO_ENABLE_ML_DSA=ON -DTINY_CRYPTO_MLDSA_ENABLE_44=OFF -DTINY_CRYPTO_MLDSA_ENABLE_65=OFF
```

```c
static TC_MLDSA_workspace mldsa; /* about 3.5 KB */
TC_X509_native_workspace scratch = {NULL, NULL, TC_X509_NATIVE_DEFAULT_SIGNATURE_WORK, NULL, &mldsa};
```

RFC 9881 gives certificates, CRLs and OCSP responses their rules: the AlgorithmIdentifier
parameters are absent, the context string is empty, and the public key and signature have the FIPS
204 lengths (public keys of 1312, 1952 and 2592 bytes, signatures of 2420, 3309 and 4627). A
`keyUsage` extension needs a signature bit and no encipherment or agreement bit (section 5). Each
attempt reserves `signature_work`, which must be at least 640, 1152 and 2048 for the three sets. A
NULL scratch is a provider error. A disabled set is `UNSUPPORTED`.

ML-DSA signs the message, so `provider.verify` serves it and `verify_digest` returns `UNSUPPORTED`.
Prepared CRLs keep a digest alone, so their ML-DSA signatures are `UNSUPPORTED`.

CMS follows RFC 9882. The signature algorithm parameters are absent. With signed attributes the
signature covers their DER encoding, and the digest must be one that table 1 allows for the set:
SHA-256 or longer for ML-DSA-44, SHA-384 or longer for ML-DSA-65 and SHA-512 or SHAKE256 for
ML-DSA-87, among the digests the build enables. Without signed attributes the signature covers the
content, and `digestAlgorithm` is ignored (section 3.3). Content rules match EdDSA: constructed BER
content is `UNSUPPORTED`. A signature split across BER chunks needs a workspace signature buffer
of its full length.

The host FFI, Python and .NET libraries verify these signatures when built with the option. In
Rust, select `ml-dsa` or one of `ml-dsa-44`, `ml-dsa-65` and `ml-dsa-87`.

## Custom providers

A custom provider supplies `verify`, `verify_digest` or both, with unused callbacks set to NULL. A
missing operation returns `UNSUPPORTED`, and digest verification never falls back to the message
callback. Each callback receives the message as ordered spans, which may be empty, and hashes them
in order. Callbacks enforce key restrictions and algorithm parameters, perform the cryptographic
check and only decrease `work`.

`signature_work` is reserved from the shared budget for each attempt. Parsing, input checks and
hashing charge work too. `TC_X509_NATIVE_DEFAULT_SIGNATURE_WORK` covers the supported curves and
RSA sizes with ordinary public exponents. See [Work budgets](api.md#work-budgets).

ECDSA verification needs 64 units for each bit of the coordinate field: 16384 for P-256, 24576 for
P-384 and 33792 for P-521, which is the default. PKI budgets are `size_t`, so a 16-bit target has
at most 65535 units for one call, less than two default reservations. Such a target lowers
`signature_work` to the widest curve it accepts. With 16384, a P-256 leaf and intermediate reserve
32768 units and leave the rest for parsing.

A valid signature authenticates bytes under a key. The provider and the single-signature functions
accept every algorithm the build enables, including RSA-1024 and SHA-1.
[Path validation](x509-path.md#key-and-signature-strength) rejects those by default. Path options and
application rules decide trusted issuers, permitted uses, validity and accepted algorithms.

Configure with `-DTINY_CRYPTO_TEST_OPENSSL=ON` to build the OpenSSL comparison test
`test_x509_native`, then run the provider tests:

```sh
ctest --test-dir build -R '^test_x509_(native|signature)$' --output-on-failure
```

# Cryptography standards and implementation guides

Start with the operation your protocol names. For example, an instruction
to wrap a key with AES still leaves a choice between KW and KWP. The two
formats have different integrity checks. Use the format the receiving
system expects, even when the key length fits both.

The references below identify the part of each specification used by the
linked examples. For each group, the build guide lists feature switches
and the test guide identifies the vectors used to check the implementation.

## Encryption and key wrap

| Specification | What to check | Examples |
| --- | --- | --- |
| [NIST SP 800-38D §§7–8](https://csrc.nist.gov/pubs/sp/800/38/d/final) | AES-GCM needs a unique IV for every encryption under the same key. Verify the tag before using the plaintext. | [C](/c/aead/) · [C++](/cpp/aead/) · [Rust](/rust/aead/) · [Python](/python/aead/) · [.NET](/dotnet/aead/) |
| [RFC 3394 §2.2](https://www.rfc-editor.org/rfc/rfc3394.html#section-2.2) | AES-KW wraps key material at least 16 bytes long in multiples of 8 bytes. | [C](/c/aes-kw/) · [C++](/cpp/aes-kw/) · [Rust](/rust/aes-kw/) · [Python](/python/aes-kw/) · [.NET](/dotnet/aes-kw/) |
| [RFC 5649 §4](https://www.rfc-editor.org/rfc/rfc5649.html#section-4) | AES-KWP encodes the original length and adds padding as needed. Test an input such as a 7-byte key to exercise the short form. | [C](/c/aes-kw/) · [C++](/cpp/aes-kw/) · [Rust](/rust/aes-kw/) · [Python](/python/aes-kw/) · [.NET](/dotnet/aes-kw/) |

Choose the [block cipher modes](/configuration/#block-cipher-modes).
The [symmetric cipher tests](/verification/#symmetric-ciphers-and-modes)
include NIST GCM and key wrap cases. For a packet format, try changing one
byte of authenticated header data while leaving the ciphertext untouched.

## Hashes and key derivation

| Specification | What to check | Examples |
| --- | --- | --- |
| [RFC 7693 §3](https://www.rfc-editor.org/rfc/rfc7693.html#section-3) | BLAKE2b and BLAKE2s use the requested digest length during initialization. Set that length before hashing. | [C](/c/hash/) · [C++](/cpp/hash/) · [Rust](/rust/hash/) · [Python](/python/hash/) · [.NET](/dotnet/hash/) |
| [RFC 5869 §2](https://www.rfc-editor.org/rfc/rfc5869.html#section-2) | HKDF extracts a pseudorandom key and expands it. Put the protocol's context bytes in `info` so different uses derive distinct keys. | [C](/c/hkdf/) · [C++](/cpp/hkdf/) · [Rust](/rust/hkdf/) · [Python](/python/hkdf/) · [.NET](/dotnet/hkdf/) |
| [RFC 8018 §5.2](https://www.rfc-editor.org/rfc/rfc8018.html#section-5.2) | PBKDF2 derives a key from a password and salt. Check the iteration count and output length against your work budget before starting. | [C](/c/pbkdf2/) · [C++](/cpp/pbkdf2/) · [Rust](/rust/pbkdf2/) · [Python](/python/pbkdf2/) · [.NET](/dotnet/pbkdf2/) |

Select the [hash and derivation features](/configuration/#algorithms).
Compare the [NIST derivation vectors](/verification/#nist-vectors) with
the [keyed BLAKE2 tests](/verification/#other-algorithm-and-encoding-tests).
When reproducing a test, distinguish hexadecimal text from the bytes it
represents.

## RSA encryption and signatures

| Specification | What to check | Examples |
| --- | --- | --- |
| [RFC 8017 §8.1](https://www.rfc-editor.org/rfc/rfc8017.html#section-8.1) | RSA-PSS signature verification depends on the message hash, mask generation function and salt length. | [C](/c/rsa/) · [C++](/cpp/rsa/) · [Rust](/rust/rsa/) · [Python](/python/rsa/) · [.NET](/dotnet/rsa/) |
| [RFC 8017 §8.2](https://www.rfc-editor.org/rfc/rfc8017.html#section-8.2) | For a PKCS #1 v1.5 signature, select the hash the signer used. Test that changing one bit in the digest causes verification to fail. | [C](/c/rsa/) · [C++](/cpp/rsa/) · [Rust](/rust/rsa/) · [Python](/python/rsa/) · [.NET](/dotnet/rsa/) |

For RSA encryption, [RFC 8017 §7.1](https://www.rfc-editor.org/rfc/rfc8017.html#section-7.1)
specifies OAEP. The C reference shows how to select the hash, mask generation
hash and label for [encryption](/c/rsa/#oaep-encryption) and
[decryption](/c/rsa/#oaep-decryption).

Match the [enabled RSA widths and hashes](/configuration/#algorithms)
to your data. The [RSA test inventory](/verification/#wycheproof) breaks
out the supported combinations. The [asymmetric tests](/verification/#asymmetric-cryptography)
also cover elliptic curve operations.

## Smart cards

| Specification | What to check | Examples |
| --- | --- | --- |
| [NXP AN10922 Rev. 2.2 §2.2](https://www.nxp.com/docs/en/application-note/AN10922.pdf) | For AES-128 diversification, assemble 1 to 31 input bytes in the issuer's order. Check your derived key against the worked example in §2.2.1. | [C](/c/an10922/) · [C++](/cpp/an10922/) · [Rust](/rust/an10922/) · [Python](/python/an10922/) · [.NET](/dotnet/an10922/) |
| [NIST SP 800-73-5 Part 2 §4](https://csrc.nist.gov/pubs/sp/800/73/pt2/5/final) | For PIV secure messaging, select CS2 or CS7 and check the card verifiable certificate before using its key. | [C](/c/piv-sm/) · [C++](/cpp/piv-sm/) · [Rust](/rust/piv-sm/) · [Python](/python/piv-sm/) · [.NET](/dotnet/piv-sm/) |
| [NIST SP 800-78-5 Tables 1 and 2](https://csrc.nist.gov/pubs/sp/800/78/5/final) | Select the [algorithms for each role](/targets/#piv) before checking card keys, certificates and signed objects. | [C](/c/piv/#piv-card-check) · [C++](/cpp/piv/#piv-card-check) · [Rust](/rust/piv/#piv-card-check) · [Python](/python/piv/#piv-card-check) · [.NET](/dotnet/piv/#piv-card-check) |
| [TSA TWIC Part 2 v5 §6](https://www.tsa.gov/sites/default/files/twic-nexgen-_-legacy-part-2-card-specification-v5.pdf) | Select the TWIC profile to recognize the listed PIV and TWIC object identifiers. Preserve the identifier encoded in the certificate for path validation. | [C](/c/credential-validation/) · [C++](/cpp/credential-validation/) · [Rust](/rust/credential-validation/) · [Python](/python/credential-validation/) · [.NET](/dotnet/credential-validation/) |

Pick the [DESFire](/targets/#desfire), [PIV](/targets/#piv) or
[TWIC](/targets/#twic) target for your reader. Check the
[diversification examples](/verification/#secure-channels-and-diversification)
or [TWIC replay](/twic-replay/). The [reader guide](/smart-cards/)
shows where each operation belongs in an exchange.

## Certificates and signed content

| Specification | What to check | Examples |
| --- | --- | --- |
| [RFC 5280 §6.1](https://www.rfc-editor.org/rfc/rfc5280.html#section-6.1) | X.509 path validation starts with a trust anchor and enforces constraints down to the target certificate. | [C](/c/x509/#x509-path) · [C++](/cpp/x509/#x509-path) · [Rust](/rust/x509/#x509-path) · [Python](/python/x509/#x509-path) · [.NET](/dotnet/x509/#x509-path) |
| [RFC 5280 §6.3](https://www.rfc-editor.org/rfc/rfc5280.html#section-6.3) | Check that a certificate revocation list covers the issuer and certificate in question. | [C](/c/revocation/#x509-crl) · [C++](/cpp/revocation/#x509-crl) · [Rust](/rust/revocation/#x509-crl) · [Python](/python/revocation/#x509-crl) · [.NET](/dotnet/revocation/#x509-crl) |
| [RFC 6960 §3.2](https://www.rfc-editor.org/rfc/rfc6960.html#section-3.2) | Match the OCSP response to the request and check the responder, signature and freshness. | [C](/c/revocation/#x509-ocsp) · [C++](/cpp/revocation/#x509-ocsp) · [Rust](/rust/revocation/#x509-ocsp) · [Python](/python/revocation/#x509-ocsp) · [.NET](/dotnet/revocation/#x509-ocsp) |
| [RFC 5652 §5](https://www.rfc-editor.org/rfc/rfc5652.html#section-5) | CMS SignedData binds a signer to content. Supply the exact original bytes when the content is detached. | [C](/c/cms/#validation) · [C++](/cpp/cms/#validation) · [Rust](/rust/cms/#validation) · [Python](/python/cms/#validation) · [.NET](/dotnet/cms/#validation) |

Review the [trust and format settings](/configuration/#formats-compression-and-trust)
for your revocation policy. The PIV target selects CRL checks. For OCSP,
choose the [full target](/targets/#full) or configure features individually.
Use the
[certificate test inventory](/verification/#certificates-and-card-credentials)
and the [PKI walkthrough](/pki/) to test both signed content and signer trust.

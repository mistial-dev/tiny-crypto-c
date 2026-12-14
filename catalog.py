# SPDX-License-Identifier: GPL-2.0-or-later
"""Group workflows by the job the developer is doing."""

# A chapter has one route and one or more source sections. Keep the workflow
# order here so language indexes, sidebars and cross-links agree.
CHAPTERS = {
    "Getting started": {
        "operations": ("Choose an operation", []),
        "constants": ("Protocol and ABI constants", []),
        "api": ("Buffers, errors and work limits", ["api"]),
        "examples": ("Build and run examples", ["examples"]),
    },
    "Data formats": {
        "crc": ("CRC checksums", ["crc"]),
        "tlv": ("TLV framing", ["tlv"]),
        "der": ("DER values and algorithms", ["der"]),
        "gzip": ("GZIP decompression", ["gzip"]),
    },
    "Keys and signatures": {
        "aes-kw": ("AES key wrap", ["aes-kw"]),
        "hkdf": ("HKDF", ["hkdf"]),
        "an10922": ("AN10922 key diversification", ["an10922"]),
        "drbg": ("Random byte generation", ["drbg"]),
        "ec": ("Elliptic curves", ["ec"]),
        "rsa": ("RSA", ["rsa"]),
        "md5": ("Legacy MD5 checksums", ["md5"]),
    },
    "Readers and secure channels": {
        "apdu": ("APDU commands and responses", ["apdu"]),
        "scp": ("GlobalPlatform secure channels", ["scp"]),
        "osdp-sc": ("OSDP Secure Channel", ["osdp-sc"]),
        "twic": ("TWIC", ["twic-barcode", "twic-ccl"]),
        "piv": ("PIV cards and identity checks", ["piv-card", "fascn", "piv-card-check"]),
        "piv-sm": ("PIV secure messaging", ["piv-cvc", "piv-sm"]),
        "lds": ("Travel document security objects", ["lds"]),
    },
    "Certificates and trust": {
        "cms": ("CMS signed content", ["cms", "validation"]),
        "x509": ("X.509 certificates and paths", ["x509-crypto", "x509-trust-anchors", "x509-store", "x509-path"]),
        "revocation": ("X.509 revocation", ["x509-crl", "x509-ocsp", "x509-revocation"]),
        "credential-validation": ("Credential validation", ["credential-validation"]),
    },
}

# Hands-on checks to run before wiring the operation into an application.
TASKS = {
    "crc": """A CRC catches accidental changes in transit. For authenticity, use a MAC.
Choose the profile before consuming the first byte. Feed the payload in wire
order, excluding its checksum trailer. Carry the register across fragments.
Apply the final transform once, after the last fragment.

| Profile | Seed | Final XOR | ASCII `123456789` | Low byte first |
| --- | --- | --- | --- | --- |
| IEEE CRC-32 | `ffffffff` | `ffffffff` | `cbf43926` | `26 39 f4 cb` |
| DESFire CRC-32 | `ffffffff` | `00000000` | `340bc6d9` | `d9 c6 0b 34` |
| CRC_A | `6363` | `0000` | `bf05` | `05 bf` |
| CRC_B | `ffff` | `ffff` | `906e` | `6e 90` |

DESFire and ISO 14443 transmit the low byte first. For IEEE CRC-32 follow
the enclosing format. If you obtain `340bc6d9` instead of `cbf43926`, check
the final XOR. If only fragmented data fails, check whether a chunk reset
or finalized the register.""",
    "scp": """This local SCP03 S8 exchange exercises both ends of the secure channel.
Use the public test keys only for this example. The encryption key spans
`00` through `0f`, the MAC key `10` through `1f`. The host challenge
spans `00` through `07` and the card challenge `08` through `0f`.

1. Start the card with option `0x60`. Check the eight-byte proof `6e3e560916763faa`.
2. Change one proof byte. The host must reject it before sending a command.
3. Start a fresh host with the original proof. Send EXTERNAL AUTHENTICATE
   with class `84` and level `33`. Complete authentication after status `9000`.
4. Protect `c7 ca 00 00` with the five ASCII bytes of `query`. Verify the
   header and payload recovered by the card.
5. Protect the response `01 02` with status `9000`. Verify both bytes at the host.

For this transcript the protected command data is
`c36a1f9512e7f6b0474ad571412843bac7b94333622a42bd` and the protected
response data is `98c298575bc31f53805af505dbe6404bf6e863aa20166927`.
On a transport error, abandon uncertain session state. Start the next
exchange with fresh challenges.""",
    "x509-crypto": """Use a signature check to answer one question. Did the issuer key sign
the exact bytes in this certificate? A successful verification still
requires a path to an independently configured anchor before trusting
the certificate. Check validity, permitted usage and revocation along that path.

| Observation | Next step |
| --- | --- |
| DER decoding failed | Check the file format, encoded length and parser limits. |
| Signature invalid | Reject the certificate. Check that the issuer key belongs to the candidate issuer. |
| Algorithm unavailable | Check the signing scheme, curve or RSA width, hash and build profile. |
| Work limit reached | Stop verification. Review the configured limit separately from the input. |
| Signature valid | Continue with the [path checks](x509-path.md). |""",
    "an10922": """For the NXP AES-128 test, concatenate UID `04782e21801d80`, application
identifier `3042f5` and ASCII `NXP Abu` in that order. The 17 input bytes
exclude a string terminator. The public master key
`00112233445566778899aabbccddeeff` produces
`a8dd63a3b89d54b37ca802473fda9175`. If the value differs, inspect the
application identifier byte order and avoid applying the padding twice.""",
    "hkdf": """Check the derivation with RFC 5869 Appendix A.1. Use 22 bytes of `0b`,
salt `000102030405060708090a0b0c` and context `f0f1f2f3f4f5f6f7f8f9`.
Request 42 bytes. The result must be
`3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865`.
Check the exact requested length before using the result. Distinguish key
purposes in the context bytes, since a shorter request alone gives a prefix
of the longer key.""",
    "tlv": """Encode tag `53` and the two bytes `01 02`. A definite-length writer
produces `53 02 01 02`. Reserve four bytes and check the reported count.
Repeat with three bytes of storage and handle the capacity error before
sending the buffer. At 128 value bytes the length grows from one byte to
two, so adding a fixed two-byte overhead to every value is unsafe.""",
    "der": """To identify SHA-256, decode the entire AlgorithmIdentifier
`30 0b 06 09 60 86 48 01 65 03 04 02 01`. The OID content is
`608648016503040201`. Adding `05 00` and increasing the sequence length
to `0d` supplies explicit NULL parameters. Preserve the distinction
between absent and explicit parameters for the consuming profile. Retain
the original signed bytes even when both encodings denote the same hash.""",
    "apdu": """Split a response into payload and status before handing data to an object
reader. For `53 00 90 00`, expect the two payload bytes `53 00` and success
status `9000`. A one-byte response is incomplete. A complete response
ending in `6c10` asks for a corrected expected length. Let the command
policy decide whether a retry is safe.""",
    "examples": """A quick installation check is SHA-256 over the three bytes `61 62 63`.
The digest is `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`.
Compare a single update with updates over `61` and `62 63`. A trailing
newline or a C string terminator changes the digest.""",
    "md5": """Use MD5 only where a legacy format calls for it. For the three ASCII
bytes `abc`, expect `900150983cd24fb0d6963f7d28e17f72`. A match against
an untrusted checksum cannot establish who published the file. Authenticate
the release manifest before accepting a download.""",
}


FAMILY_TOPICS = frozenset({
    "README", "benchmarking", "benchmarks", "credential-reader", "esp32-p4",
    "flipper", "flipper-resources", "migration-2.0", "migration-3.0", "targets",
    "twic-replay", "verification", "configuration", "building", "testing", "ffi",
})

# These are the binding-specific guides linked from shared articles.
LANGUAGE_TOPICS = frozenset({
    "README-C", "cpp", "cpp-cms", "cpp-piv-objects", "cpp-scp-tdea", "cpp-scp03",
    "cpp-x509-validation", "python", "rust", "rust-reference", "rust-scp03", "rust-testing",
})

CPP_SECTIONS = {
    "cms": ("cpp-cms", "Read and verify a message"),
    "credential-validation": ("cpp-cms", "Validate card evidence"),
    "validation": ("cpp-cms", "Require revocation evidence"),
    "piv-cvc": ("cpp-cms", "Validate card evidence"),
    "piv-card": ("cpp-piv-objects", "Reading a card"),
    "scp": ("cpp-scp03", "Checking a card cryptogram"),
    "x509-crl": ("cpp", "X.509 certificate and CRL readers"),
    "x509-crypto": ("cpp-x509-validation", "Signatures and names"),
    "x509-ocsp": ("cpp-x509-validation", "Revocation evidence"),
    "x509-path": ("cpp-x509-validation", "Validate an ordered path"),
    "x509-revocation": ("cpp-x509-validation", "Revocation evidence"),
    "x509-store": ("cpp-x509-validation", "Stores and discovery"),
    "x509-trust-anchors": ("cpp-x509-validation", "Stores and discovery"),
    **{s: (s, "C++") for s in ("drbg", "ec", "gzip", "piv-sm")},
    "rsa": ("rsa", "C++11"),
}

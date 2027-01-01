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
    "Encryption and authentication": {
        "aes": ("AES blocks, CBC, CTR and OFB", ["aes"]),
        "des": ("DES and Triple DES (3DES)", ["des"]),
        "aead": ("AES authenticated encryption", ["aead"]),
        "mac": ("Message authentication codes", ["mac"]),
        "hash": ("SHA-1, SHA-2 and BLAKE2 hashing", ["hash"]),
        "stream": ("ChaCha20 and Salsa20 streams", ["stream"]),
    },
    "Data formats": {
        "crc": ("CRC checksums", ["crc"]),
        "tlv": ("TLV framing", ["tlv"]),
        "der": ("DER values and algorithms", ["der"]),
        "gzip": ("GZIP decompression", ["gzip"]),
    },
    "Keys and signatures": {
        "aes-kw": ("AES key wrap", ["aes-kw"]),
        "kdf": ("Single-step and key-based derivation", ["kdf"]),
        "pbkdf2": ("PBKDF2 work limits", ["pbkdf2"]),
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
        "eac-cvc": ("EAC card verifiable certificates", ["eac-cvc"]),
        "lds": ("Travel document security objects", ["lds"]),
    },
    "Certificates and trust": {
        "cms": ("CMS signed content", ["cms", "validation"]),
        "x509": ("X.509 certificates and paths", ["x509-crypto", "x509-trust-anchors", "x509-store", "x509-path"]),
        "x509-checks": ("X.509 names and validity dates", ["x509-checks"]),
        "x509-extensions": ("X.509 extension values", ["x509-extensions"]),
        "revocation": ("X.509 revocation", ["x509-crl", "x509-ocsp", "x509-revocation"]),
        "credential-validation": ("Credential validation", ["credential-validation"]),
    },
}

# Hands-on checks to run before wiring the operation into an application.
TASKS = {
    "aes": """Choose the operation that fits your data. This guide covers raw blocks,
CBC, CTR and OFB. For a packet with an authenticated header, use
[AES-GCM or another authenticated mode](/{lang}/aead/). For a key that
you need to store or send under another key, see [AES-KW and KWP](/{lang}/aes-kw/).""",
    "des": """If your record ends in a check value, identify how the sender calculated
it before decrypting. The [MAC guide](/{lang}/mac/) covers Triple DES CMAC
and ISO 9797. The [key diversification guide](/{lang}/an10922/) covers
deriving a card key from a master key and the card's diversification data.""",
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
    "x509-crypto": """Start with a certificate and the public key of the issuer you think
signed it. A valid signature tells you the certificate matches that key.
An attacker can also create a key and sign a certificate. To decide whose
signatures you accept, follow the chain of issuers back to a key your
application already trusts. Check dates, allowed uses and revocation as
you go.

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
    "tlv": """A tag tells the reader what a field means. A length tells it how many
bytes to read. The value is the data itself. Together these three parts
make a tag-length-value (TLV) record.

For a field with tag `53` and value `01 02`, expect `53 02 01 02`. The
first `02` counts the two bytes that follow. The second belongs to the
value. Try writing that record into a three-byte buffer. The writer
should report insufficient space. Send the record only after a successful
write, using the count the writer returns.

For a larger record, ask the library for the encoded size first. A
128-byte value needs two length bytes, `81 80`, so reserving one byte
for the tag and one for the length would leave you a byte short.""",
    "der": """Suppose two signed messages both say they use SHA-256. When you look at
the bytes that name the hash, one message has two extra bytes. To find out
what changed, read the two fields separately.

The field to read is called `AlgorithmIdentifier`. It holds the name of
the algorithm and, optionally, some settings called *parameters*. The name
is a number called an object identifier (OID). For SHA-256 that number is
`2.16.840.1.101.3.4.2.1`.

## Read the two messages side by side

DER (Distinguished Encoding Rules) specifies how to write these fields as
bytes. Each pair of hexadecimal digits below represents one byte.

```text
Sequence   OID     SHA-256 identifier           Parameters
30 0b      06 09   60 86 48 01 65 03 04 02 01
30 0d      06 09   60 86 48 01 65 03 04 02 01   05 00
```

Read the first row from left to right. The `30` starts a sequence, a
group of fields. The next byte, `0b`, says that 11 bytes follow. Count
them. The first two, `06 09`, say “object identifier, nine bytes long.”
The next nine identify SHA-256. That accounts for all 11 bytes.

In the second row, the same nine bytes identify SHA-256. The extra
`05 00` means “NULL, zero bytes of content.” Even an empty value needs
a tag and a length. Those two bytes bring the sequence length to 13
(`0d` in hexadecimal).

## Decide what to accept

When reading the SHA-256 digest field of a CMS signed message, accept both
rows. When creating a new one, use the first row. Those are the rules for
this field in [RFC 5754 §2](https://www.rfc-editor.org/rfc/rfc5754.html#section-2).
Other algorithms can require different parameters.

If the field is part of the data covered by a signature, keep the original
bytes for verification. Replacing the second row with the first changes
the signed data even though both rows name SHA-256.""",
    "apdu": """A smart card returns a response packet called an APDU. The last two
bytes tell you how the command went. Everything before them is data.

For example, in `53 00 90 00`, the card returned `53 00` and reported
success (`90 00`). Pass only `53 00` to the reader for that object.
A single byte cannot hold a complete status. If you receive `6c 10`,
the card expects a request for 16 bytes. Check the command's retry
rules before sending it again.""",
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
    "embedded-sizes", "migration-4.0", "hardware-acceleration", "hash-benchmarks",
    "host-benchmarks", "nrf52840", "rp2350",
})

# Guides of the next release. The build accepts a library with or without them,
# so master and the pull request that adds them both pass. Move each name to
# FAMILY_TOPICS once master has it.
UPCOMING_TOPICS = frozenset({
    "migration-5.0", "footguns", "footguns-c", "footguns-rust", "footguns-rust-host",
    "footguns-python", "footguns-dotnet", "footguns-ffi",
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
    **{s: (s, "C++") for s in ("drbg", "gzip", "piv-sm")},
    "rsa": ("rsa", "C++11"),
}

# These sections have executable examples within a larger chapter.
TUTORIAL_SECTIONS = ("x509-crl", "x509-ocsp", "x509-trust-anchors")

# These chapters have executable examples in all five languages.
TUTORIALS = {**CHAPTERS["Encryption and authentication"],
             "drbg": CHAPTERS["Keys and signatures"]["drbg"],
             "cms": CHAPTERS["Certificates and trust"]["cms"],
             "lds": CHAPTERS["Readers and secure channels"]["lds"],
             "eac-cvc": CHAPTERS["Readers and secure channels"]["eac-cvc"],
             "x509-checks": CHAPTERS["Certificates and trust"]["x509-checks"],
             "x509-extensions": CHAPTERS["Certificates and trust"]["x509-extensions"],
             "rsa": CHAPTERS["Keys and signatures"]["rsa"],
             "ec": CHAPTERS["Keys and signatures"]["ec"],
             "hkdf": CHAPTERS["Keys and signatures"]["hkdf"],
             "kdf": CHAPTERS["Keys and signatures"]["kdf"],
             "pbkdf2": CHAPTERS["Keys and signatures"]["pbkdf2"]}

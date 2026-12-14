# SPDX-License-Identifier: GPL-2.0-or-later
"""C++ usage notes paired with the short operation examples."""

from topics import TOPICS

# Each pair describes caller setup and how to consume the result.
NOTES = {
    "apdu": ("Pass the response data and both status bytes in one byte span. Strip any transport framing before decoding.",
             "A successful decode can still carry a card error. Check the status word against the command contract and consume the data before reusing the receive buffer."),
    "api": ("Keep a SHA256 object on the stack and pass a byte span for each part of the message. Allocate a 32-byte digest array.",
            "Propagate the first error to the caller. Finish once after the final chunk and keep the destination in the caller’s scope."),
    "examples": ("Use the C++11 target and include the wrapper headers from the same build. Start with a three-byte message containing the ASCII bytes of abc.",
                 "The first four SHA-256 bytes are ba 78 16 bf. Split the message across two updates and compare the entire digest with the one-shot result to check chunk boundaries."),
    "crc": ("Initialize a uint32_t register with TC_CRC32_INIT and pass each chunk in order. The wrapper mutates the register through a reference.",
            "Complement the final register for IEEE CRC-32. DESFire uses the register directly. For the ASCII digits 123456789, expect 0xCBF43926 and 0x340BC6D9 respectively."),
    "der": ("Construct a tiny_crypto::der::algorithm result and give the reader the complete DER sequence, including its tag and length.",
            "The decoded views borrow the sequence. Resolve the algorithm and validate its parameters against the consuming protocol before dispatching to a verifier."),
    "fascn": ("Create tiny_crypto::fascn::fields and pass exactly 25 bytes. Preserve leading zeroes when presenting individual identifier fields.",
              "After TC_TLV_OK, use fascn::write with a uint8_t[TC_FASCN_BYTES] to encode the fields again. Authenticate the enclosing credential before making an identity decision."),
    "hkdf": ("Pass the salt, input key material and context as three independent byte spans. Give each purpose its own protocol-defined context.",
             "A larger output span requests more key material. Pass a slice of exactly the required size and wipe the derived bytes after use."),
    "lds": ("Set explicit parser limits, allocate frame storage and initialize a work counter. Use the DER payload for read and the encapsulated content for read_content.",
            "Keep the encoded bytes alive while matching data group hashes. Authenticate the signed content and validate the signer before trusting any digest."),
    "md5": ("Use a 16-byte output array for a legacy checksum. Pass the exact file bytes, including any line endings.",
            "Check TC_OK before formatting the digest. An authenticated release manifest should supply a stronger digest for integrity decisions."),
    "osdp-sc": ("Use size_t for the cleartext length and padded result. Calculate the encrypted size before filling in the packet length.",
                "Check the status and remaining frame capacity including the authentication code and trailer. Build the authenticated prefix using the final length."),
    "tlv": ("Keep the encoded tag and value outside the destination span. Pass the available capacity and a size_t for the number of bytes written.",
            "On TC_TLV_OK advance the enclosing writer by the reported count. Include the encoded tag and length when calculating the parent value length."),
    "twic-barcode": ("Pass the complete AAMVA payload and a two-character subfile designator. Keep the scan buffer alive across field lookups.",
                     "Check for TC_TLV_OK before calling aamva::find_field with the subfile and a field name such as DAQ. TC_TLV_END means the requested item is absent."),
    "twic-ccl": ("Authenticate the list and check its publication time. Choose a record limit large enough for the accepted feed and pass the decoded FASC-N.",
                 "Read listed only after a successful scan. If the work limit interrupts the scan, propagate the error. A missing match applies only to this list snapshot."),
    "piv-card-check": ("Build the request from a single inventory and select the profile explicitly. Keep the request data and workspace alive throughout the call.",
                       "Inspect the report for every check required by the application. Distinguish missing evidence from a failed signature when reporting a card decision."),
}
SECTIONS = {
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


def article(stem, docs):
    summary, reference, code = TOPICS[stem]["cpp"]
    if stem in SECTIONS:
        source, heading = SECTIONS[stem]
        body = docs[source].split("\n## " + heading + "\n", 1)[1].split("\n## ", 1)[0]
        return f"{summary}\n\n```cpp\n{code}\n```\n\n## {heading}\n{body}"
    setup, result = NOTES[stem]
    return f"""{setup}

## Call the wrapper

```cpp
{code}
```

{result}

See the [C++ reference]({reference}) for the surrounding API.
"""

# SPDX-License-Identifier: GPL-2.0-or-later
"""Editorial metadata shared by the Markdown generator and navigation."""
import html
import json

ORIGIN = "https://tiny-crypto.mistial.dev"
ARTICLES = ("embedded-cryptography", "smart-cards", "pki", "standards")
TITLES = {
    "index": "Embedded cryptography and smart card validation",
    "c": "Embedded cryptography in C99 and C++11",
    "python": "Tiny-Crypto-Python · Cryptography and smart card validation in Python",
    "configuration": "Configure cryptographic algorithms and resource limits",
    "testing": "Run native cryptography tests and hardware checks",
    "targets": "Choose a build target for your application",
    "flipper": "Build a cryptography app for Flipper Zero",
}
SHARED = {
    "index": "Choose a cryptography library for C, C++, Rust, Python or .NET. Build for microcontrollers, verify signed firmware or validate PIV and TWIC cards offline.",
    "guide": "Find the API, configuration and credential workflow that match your input, from a single signature to a complete card inventory.",
    "embedded-cryptography": "Choose a microcontroller build profile, measure linked flash and stack use and decide which algorithms your firmware needs.",
    "smart-cards": "Follow a smart card exchange from APDU framing to secure messaging. Find the guides for DESFire diversification, GlobalPlatform, PIV and TWIC.",
    "pki": "Decide what evidence you need to trust a certificate or a CMS signature. Follow the path from DER parsing to trust anchors, CRLs and OCSP.",
    "standards": "Look up a cryptographic standard by identifier and find the operations, configuration and test evidence for each supported implementation.",
    "c": "Compile a small C99 cryptography library with caller-owned buffers. Select algorithms for your firmware and measure flash, RAM and stack use.",
    "cpp": "Use C++11 wrappers for AES, hashes, signatures and smart card protocols. Match your C build settings and manage borrowed buffers and context lifetimes.",
    "rust": "Build no_std Rust firmware with Cargo features for individual cryptographic operations. Choose the safe crate or raw C bindings.",
    "python": "Install tiny-crypto-python, load the matching native library and use Python bytes to hash files, verify signatures and process smart card data.",
    "dotnet": "Install OpenPhysical.TinyCryptoNet for .NET 8. Load the native library and use C# spans to process messages and validate card credentials.",
    "benchmarking": "Rebuild Arduino Uno and Pico 2 programs to measure flash and static RAM. Reproduce Cortex-M4 instruction counts in the emulator.",
    "benchmarks": "Compare flash, RAM and Cortex-M4 instruction counts for AES and Triple DES. See how S-box selection affects a 256-byte CBC operation.",
    "building": "Build Tiny-Crypto-C with Make, CMake, PlatformIO or Arduino. Select source files, install headers and remove unused firmware sections.",
    "configuration": "Choose cryptographic features, set work limits and match context layouts across translation units using C macros and CMake options.",
    "cpp-cms": "Read signed CMS data in C++, check the message signature and decide what credential and revocation evidence the application needs.",
    "cpp-piv-objects": "Read PIV and TWIC objects in C++11. Distinguish a complete response container from its contents and keep the backing storage alive.",
    "cpp-scp-tdea": "Establish SCP01 and SCP02 sessions in C++11 with Triple DES keys. Handle session state and errors during a GlobalPlatform exchange.",
    "cpp-scp03": "Use C++ SCP03 primitives to derive AES session keys and verify the card cryptogram before authenticating the host.",
    "cpp-x509-validation": "Check certificate signatures and names in C++. Validate an ordered X.509 path and supply trust anchors and revocation evidence.",
    "credential-reader": "Run the credential reader example against PIV and TWIC applications. Supply trust material and follow a card-key authentication exchange.",
    "esp32-p4": "Build the ESP-IDF examples for ESP32-P4, check a signed update and inspect the linked firmware for a reduced AES build.",
    "ffi": "Load the native host ABI from .NET, Python or Rust. Match versions, manage buffer ownership and run the installed client tests.",
    "flipper": "Add the slim source package to a Flipper Zero app. Choose a uFBT preset, configure the manifest and budget the application thread stack.",
    "flipper-resources": "Compare flash, static RAM and measured stack frames for Flipper Zero presets. Reproduce Cortex-M4 probes with the Arm toolchain.",
    "migration-2-0": "Update applications for Tiny-Crypto 2.0. Review changes to configuration and existing calls before rebuilding consumers.",
    "migration-3-0": "Move C and C++ consumers to Tiny-Crypto 3.0. Rebuild matching layouts, update ECB calls and review cipher performance settings.",
    "migration-4-0": "Review the stricter certificate, CRL and OCSP checks in Tiny-Crypto 4.0. Each entry gives the reason and the option that restores the earlier behavior.",
    "embedded-sizes": "Compare flash, RAM and stack for complete programs on the RP2350 and STM32WB55, from a SHA-256 digest to a PIV card check.",
    "hardware-acceleration": "Route selected AES and hash operations to a hardware adapter and check which engine each build profile links.",
    "hash-benchmarks": "Measure hash and HMAC throughput at block boundaries on a host and compare two builds of the library.",
    "host-benchmarks": "Measure certificate, path and signature workloads on a host and compare paired runs between two revisions.",
    "nrf52840": "Build the nRF52840 CryptoCell adapter and choose which operations it handles for your application.",
    "rp2350": "Build the RP2350 adapters for SHA-256 and random numbers and check what each one links into firmware.",
    "footguns": "See which operations Tiny-Crypto leaves out of a build unless you name a switch, and find the page that covers each switch in your language.",
    "footguns-c": "Turn on a single footgun switch in a C or C++ build, and weigh the risk and the safer choice before a protocol requires it.",
    "footguns-rust": "Enable footgun Cargo features in the safe Rust and sys crates, with the gated items, the risk of each one and the safer choice.",
    "footguns-rust-host": "Match Rust host crate features to the switches of the native library before calling an operation that is off by default.",
    "footguns-python": "Call gated operations through tiny_crypto.footguns in Python, with a native library built with the matching switch.",
    "footguns-dotnet": "Use experimental .NET members behind TCFG diagnostics, with a native library built with the matching footgun switch.",
    "footguns-ffi": "Check which footgun switches a shared library was built with and handle unsupported requests through the C host ABI.",
    "migration-5-0": "Update an application from Tiny-Crypto 4.0 to 5.0, with the changed declarations and the checks to run afterward.",
    "rust-guide": "Configure Tiny-Crypto-Rust with Cargo and crypto.toml. Select native operations and compile the C code for the Rust target.",
    "rust-reference": "Match Rust APIs to their Cargo selectors and native operations. Look up the features needed for a specific algorithm or protocol.",
    "rust-scp03": "Derive and use SCP03 session material in Rust. Verify a card cryptogram and track the inputs to GlobalPlatform authentication.",
    "rust-testing": "Run Rust workspace tests, include extended vector replays and exercise embedded builds on a Raspberry Pi Pico.",
    "targets": "Pick a build target for your workload and inspect which algorithms and source files it brings into the application.",
    "testing": "Choose fast or full native tests, run external vectors and separate fixture results from hardware measurements.",
    "twic-replay": "Replay recorded TWIC SC QTL card exchanges offline. Compare standard validation with explicitly selected PMO test scenarios.",
    "verification": "See how many NIST and Wycheproof cases run, which inputs are selected, and how C, C++, Rust, Python and .NET share test data.",
}

PACKAGES = {
    "c": "For PlatformIO, add `mistial/tiny-crypto-c@5.0.0` to `lib_deps`. See the [registry](https://registry.platformio.org/libraries/mistial/tiny-crypto-c) or the [Flipper source package](/flipper/).",
    "cpp": "The C++11 headers ship with the C library. For PlatformIO, add [`mistial/tiny-crypto-c@5.0.0`](https://registry.platformio.org/libraries/mistial/tiny-crypto-c) to `lib_deps` and build the C sources with the same settings.",
    "rust": "For SHA-256, run `cargo add tiny-crypto-rust@5.0.0 --features sha256`. The [safe crate](https://crates.io/crates/tiny-crypto-rust) builds the C implementation through [tiny-crypto-c-sys](https://crates.io/crates/tiny-crypto-c-sys).",
    "python": "Install the [PyPI package](https://pypi.org/project/tiny-crypto-python/) with `python -m pip install tiny-crypto-python==5.0.0`. [Build the native library](#install) separately for host ABI 5.",
    "dotnet": "Run `dotnet add package OpenPhysical.TinyCryptoNet --version 5.0.0`. The [NuGet package](https://www.nuget.org/packages/OpenPhysical.TinyCryptoNet/) provides the managed assembly. Deploy the [native ABI 5 library](/ffi/) alongside it.",
}


def path(slug):
    return "/" if slug == "index" else f"/{slug}/"


def metadata(slug, title, description, languages, revision):
    url = ORIGIN + path(slug)
    image = ORIGIN + "/tiny-crypto.png"
    head = [
        {"tag": "meta", "attrs": attrs} for attrs in (
            {"name": "tc-revision", "content": revision},
            {"property": "og:image", "content": image},
            {"property": "og:image:alt", "content": "Tiny-Crypto · Embedded cryptography and smart cards"},
            {"name": "twitter:image", "content": image},
        )
    ]
    schema = {"@context": "https://schema.org", "url": url, "description": description}
    trail = ""
    if slug == "index":
        schema.update({"@type": "SoftwareSourceCode", "name": "Tiny-Crypto",
                       "codeRepository": "https://github.com/mistial-dev/tiny-crypto-c",
                       "programmingLanguage": ["C", "C++", "Rust", "Python", "C#"]})
    else:
        schema.update({"@type": "TechArticle", "headline": title})
        crumbs = [("Tiny-Crypto", "/")]
        lang, separator, _ = slug.partition("/")
        if separator and lang in languages:
            crumbs.append((languages[lang], path(lang)))
        crumbs.append((title, path(slug)))
        trail = '<nav aria-label="Breadcrumb" class="trail">' + " / ".join(
            f'<a href="{route}">{html.escape(label)}</a>' if route != path(slug)
            else f'<span aria-current="page">{html.escape(label)}</span>'
            for label, route in crumbs) + '</nav>'
        breadcrumbs = {"@context": "https://schema.org", "@type": "BreadcrumbList",
                       "itemListElement": [{"@type": "ListItem", "position": n,
                                            "name": label, "item": ORIGIN + route}
                                           for n, (label, route) in enumerate(crumbs, 1)]}
    for data in ([schema] if not trail else [schema, breadcrumbs]):
        head.append({"tag": "script", "attrs": {"type": "application/ld+json"},
                     "content": json.dumps(data).replace("<", r"\u003c")})
    fields = {"title": title, "description": description, "head": head}
    return "---\n" + "".join(f"{k}: {json.dumps(v)}\n" for k, v in fields.items()) + "---\n\n" + trail

# One practical exercise per task. The binding guides supply the language-specific API.
PRACTICE = {
    "operations": ("Choose by input", "Start with the bytes you already have. For a packet with a nonce, header and tag, look for authenticated encryption. For a signed document, start with CMS and find the bytes covered by the signature.", "aead"),
    "api": ("Check the input bytes", "Hash the three bytes of `abc` with SHA-256. The result is 32 bytes. Its hexadecimal representation starts with `ba7816bf` and takes 64 characters. If the first bytes differ, check whether your input includes a trailing newline.", "examples"),
    "examples": ("Check the input bytes", "If a known answer differs, dump the input length first. The text `abc` is three bytes. A trailing newline changes the digest, as does hashing the six characters `616263`.", "hash"),
    "constants": ("Interpret a return value", "Look up the operation’s result type before translating a number into a name. For a card command, keep the library result separate from the status word returned by the card.", "apdu"),
    "aes": ("Locate the first differing byte", "If CBC decryption gives a wrong first block and correct later blocks, compare the initial IV with the sender’s. Each later block uses the preceding ciphertext block. For a new packet format that needs tamper detection, choose authenticated encryption.", "aead"),
    "des": ("Check a legacy trace", "Separate the IV from the ciphertext before comparing with a test vector. Check the keying option, chaining direction and padding rule independently. A DES block holds eight bytes even when the key bundle occupies 24.", "mac"),
    "aead": ("Test tamper detection", "Keep the ciphertext and tag unchanged and flip a bit in the authenticated header. Opening must fail. If it succeeds, check that both sides actually pass the header as associated data. Discard output after any authentication failure.", "aes"),
    "mac": ("Check the message boundary", "Record the exact authenticated bytes, including any length or direction fields. Test a changed field and a shortened tag. A protocol that specifies a fixed tag size should reject any other size before verification.", "aead"),
    "hash": ("Reproduce a streaming digest", "Split a message just before a block boundary. Hash the pieces in order and compare the result with a one-shot digest. A mismatch often means the last update included unused capacity from the read buffer.", "mac"),
    "stream": ("Check stream position", "Encrypt a test message in one call, then start a fresh test context and split the same input at byte 63. The two outputs should match. Reinitializing on the second chunk loses the position within the 64-byte block.", "aead"),
    "crc": ("Compare register and wire values", "For ASCII `123456789`, a CRC-32 register of `340bc6d9` becomes `cbf43926` after the IEEE final XOR. Apply the protocol’s final operation once, after the last chunk, then serialize the result in wire order.", "mac"),
    "tlv": ("Find a truncated field", "For `53 02 aa bb`, the length declares two value bytes. Remove `bb` and the record is incomplete. A streaming parser can wait for the next chunk. At the end of a complete response, reject the truncated record.", "apdu"),
    "der": ("Check the length boundary", "A value of 127 bytes uses the length byte `7f`. A value of 128 bytes uses `81 80`. If a signature fails after encoding a parsed object again, compare the exact signed bytes with the original input.", "cms"),
    "gzip": ("Handle a compressed certificate", "Keep the compressed length, output capacity and actual decoded length separate. Pass only the decoded bytes to the certificate parser. A valid gzip checksum still leaves the issuer and trust path to verify.", "x509"),
    "aes-kw": ("Size the stored value", "KW adds eight bytes to a 32-byte key. KWP rounds a 21-byte input up to 24 bytes and adds eight, for 32 bytes total. Use the protocol’s format even when two formats produce the same length.", "aes"),
    "kdf": ("Compare derivation inputs", "If two implementations disagree, compare the encoded counter, label, context and requested bit length byte for byte. In a profile with a length field in bits, a 16-byte output uses the number 128.", "hkdf"),
    "pbkdf2": ("Reproduce a stored derivation", "Record the PRF, iterations, salt bytes, output length and password encoding. A non-ASCII password makes a useful interoperability test. Enforce an iteration limit before accepting parameters supplied by a file.", "kdf"),
    "hkdf": ("Isolate an expansion mismatch", "Compare the extract result for a public test vector first. If it agrees, check the exact info bytes and requested output length. Use different protocol labels for keys with different roles.", "kdf"),
    "an10922": ("Reconstruct the diversification input", "Write down the byte sequence before calling the derivation function. A UID displayed as hexadecimal must first become binary bytes. Check application identifier order and any protocol-specific fields against the issuer’s example.", "mac"),
    "drbg": ("Separate test inputs from production entropy", "Use the published entropy, nonce and personalization bytes to reproduce a known answer. In an application, obtain fresh entropy from the platform and propagate a source failure to the caller.", "ec"),
    "ec": ("Check signature encoding", "A raw P-256 signature stores two 32-byte integers. DER encodes them as signed integers and may add a leading zero. Identify the expected representation before deciding whether a signature has the wrong length.", "der"),
    "rsa": ("Diagnose a verification mismatch", "Check whether the API expects the original message or its digest. For PSS, compare the message hash, mask generation hash and salt length with the signer’s parameters. A modulus size alone cannot identify the signature scheme.", "x509"),
    "md5": ("Check a historical checksum", "Use the original file bytes, including line endings. If the checksum controls whether software can be installed, authenticate a signed manifest before trusting its file list.", "cms"),
    "apdu": ("Distinguish a card error from a framing error", "A reply of `6a 82` has a complete status word and no data. The command failed even though the reply parsed. A single byte `6a` cannot carry a complete status word.", "tlv"),
    "scp": ("Trace a session mismatch", "For a synthetic exchange, compare the two challenges, selected key version and security level before inspecting command protection. Stop the exchange if the card cryptogram fails verification.", "mac"),
    "osdp-sc": ("Check message order", "Capture the direction and sequence of each frame in a test exchange. Dropping a protected frame can change the chaining state for the next message. Reproduce the handshake from a known state before comparing MACs.", "mac"),
    "twic": ("Interpret a cancellation result", "Keep the list issue time with the lookup result. An identifier absent from a stale list cannot establish current card status. Check the signed identifier and certificate evidence separately.", "credential-validation"),
    "piv": ("Choose the credential evidence", "Reading a certificate tells you what the card returned. To establish possession of its private key, verify a fresh challenge with the corresponding public key. Also check the certificate’s path and intended use.", "credential-validation"),
    "piv-sm": ("Keep session state together", "Record the negotiated suite, command order and response status in a synthetic trace. If response authentication fails, discard the plaintext and end the session before retrying.", "apdu"),
    "eac-cvc": ("Match the issuer", "Use the authority reference to select a candidate issuer. Then verify the signature and check which authorization the issuer can delegate. Matching references alone cannot establish that delegation.", "ec"),
    "lds": ("Locate a changed data group", "Compare the hash of the original encoded data group with the entry for its group number. A matching hash only has meaning once the security object’s signature and signer are trusted.", "cms"),
    "cms": ("Diagnose detached content", "Hash the exact external content bytes, including line endings. When signed attributes are present, check their message digest against that content and verify the signature over the required attribute encoding.", "x509"),
    "x509": ("Test the trust boundary", "Repeat a successful path check with the trusted root removed from the configured anchors. Supplying that root in the untrusted chain must not restore trust unless another configured path exists.", "revocation"),
    "x509-checks": ("Test a boundary date", "Run the same certificate through the check at its expiry time and one second later with clock skew disabled. Keep the expected name fixed so that only time can change the outcome.", "x509"),
    "x509-extensions": ("Inspect a CA certificate", "Read basic constraints and key usage together. If key usage is present, a certificate used to sign certificates must permit that operation. Check path length constraints against the actual candidate path.", "x509"),
    "revocation": ("Interpret missing evidence", "Keep a revoked result distinct from an unavailable or stale response. Compare the issuer and serial number, then check the evidence time against the validation time before applying policy.", "x509"),
    "credential-validation": ("Explain a decision", "Record which check determined the outcome, the selected trust policy and the validation time. A signature failure, expired credential and missing revocation evidence require different follow-up actions.", "revocation"),
}

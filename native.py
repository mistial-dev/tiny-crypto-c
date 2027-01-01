# SPDX-License-Identifier: GPL-2.0-or-later
"""Native task index and examples from compiled C++ tests."""
import re
from pathlib import Path

MODULES = {
    "api": ("Manage buffers, compare tags and erase secrets", "common crypto_hal key source snapshot"),
    "hash": ("Hash a byte stream", "hash blake2 keccak"),
    "stream": ("Process a stream with ChaCha20 or Salsa20", "stream"),
    "aes": ("Use AES block ciphers and NXP LRP", "aes aes_dynamic lrp"),
    "des": ("Read legacy DES, TDEA and Blowfish records", "des blowfish"),
    "mac": ("Authenticate a message", "kmac"),
    "pbkdf2": ("Derive key bytes from a password", "pbkdf2"),
    "hkdf": ("Extract and expand key material", "hkdf"),
    "kdf": ("Derive keys from secrets and contexts", "kdf sskdf"),
    "aes-kw": ("Wrap and recover key material", "aes_kw"),
    "an10922": ("Diversify a card key", "an10922"),
    "md5": ("Check a legacy file digest", "md5"),
    "crc": ("Check a transmission", "crc"),
    "drbg": ("Generate random bytes", "drbg"),
    "ec": ("Perform elliptic-curve operations", "ec eddsa"),
    "rsa": ("Verify and sign with RSA", "rsa"),
    "gzip": ("Decompress a bounded object", "gzip"),
    "der": ("Read ASN.1 values", "der"),
    "tlv": ("Read and write tagged records", "tlv"),
    "apdu": ("Exchange commands with a card", "apdu"),
    "scp": ("Open a GlobalPlatform channel", "scp scp03 scp11 scp11_certificates scp_tdea"),
    "osdp-sc": ("Secure a reader link", "osdp_sc"),
    "piv": ("Read a PIV credential and check a key proof", "piv fascn key_challenge"),
    "piv-sm": ("Protect PIV messaging", "piv_sm piv_cvc piv_vci"),
    "twic": ("Check a TWIC and look up its cancellation status", "twic aamva"),
    "lds": ("Read travel document security objects", "lds"),
    "eac-cvc": ("Inspect an EAC card verifiable certificate", "eac_cvc"),
    "cms": ("Validate signed messages", "cms"),
    "x509": ("Select issuers and verify a certification path", "x509 mldsa"),
    "revocation": ("Check CRL or OCSP evidence", "x509_crl x509_ocsp x509_revocation"),
    "credential-validation": ("Apply credential trust policy", "credential validation"),
}


def key_wrap_guide(lib):
    """Publish the same KWP program that the library builds and tests."""
    text = (lib / "docs/aes-kw.md").read_text()
    program = (lib / "examples/aes_kw.c").read_text()
    section = """## Check the recovered key length

The next example wraps a 20-byte key with padding. The wrapped record
takes 32 bytes. Unwrapping needs 24 bytes of working space. Use only the
first `length` bytes after a successful return. The other four bytes are
padding. Changing one byte of the record makes the integrity check fail.

Use the [full build](/c/examples/). Save this program as `wrap.c` and run
`cc -std=c99 -I"$prefix/include" wrap.c "$prefix/lib/libtiny-crypto-c.a" -o wrap`,
then `./wrap`. It exits with status zero when both round trips and the
rejection check pass. The key bytes in this program are public test data.

```c
""" + program + "```\n\n"
    heading = "## Choosing KW or KWP"
    offset = text.index(heading)
    return text[:offset] + section + text[offset:]


def operations(lib, lang):
    extension = "h" if lang == "c" else "hpp"
    rows = {key: [] for key in MODULES}
    inventory = lib / "tests/bindings/public-api.txt"
    remaining = {line.split()[0] for line in inventory.read_text().splitlines()
                 if line.startswith("TC_") and not line.startswith("TC_FFI_")}
    index = []
    for path in sorted((lib / "src/tiny_crypto").glob("*." + extension)):
        stem = path.stem
        if stem.startswith(("config", "build_config", "resource_profile", "tiny_crypto")):
            continue
        matches = [(len(name), key) for key, (_, names) in MODULES.items()
                   for name in names.split() if stem == name or stem.startswith(name + "_")]
        if not matches:
            raise ValueError(f"Choose a task for {path}")
        rows[max(matches)[1]].append(f"[`{path.name}`](../src/tiny_crypto/{path.name})")
        if lang == "c":
            source = re.sub(r"//[^\n]*|/\*.*?\*/", "", path.read_text(), flags=re.S)
            names = set(re.findall(r"\b(TC_\w+)\s*\(", source))
            for step, bits in re.findall(r"TC_HKDF_DECLARE_(\w+)\((\d+)\)", source):
                names.add(f"TC_HKDF_SHA{bits}_{step.lower()}")
            for bits in re.findall(r"TC_PBKDF2_DECLARE\((\d+)\)", source):
                names.add(f"TC_PBKDF2_HMAC_SHA{bits}_derive_bounded")
            names &= remaining
            if names:
                remaining -= names
                task = max(matches)[1]
                related = [f"[{MODULES[task][0]}](/c/{task}/)"]
                if any(re.search(r"_(GCM|CCM|EAX|SIV)", n) for n in names):
                    related.append("[Authenticated encryption](/c/aead/)")
                if any(re.search(r"_(HMAC|CMAC|ISO9797)", n) for n in names):
                    related.append("[Message authentication](/c/mac/)")
                related.append(f"[Declarations](../src/tiny_crypto/{path.name})")
                index.append(f"### {path.name}\n\n" + " · ".join(related) + "\n\n"
                             + " · ".join(f"`{name}`" for name in sorted(names)))
    if lang == "c" and remaining:
        raise ValueError(f"Public functions missing from the C reference: {sorted(remaining)}")
    text = """Choose the operation first, then enable its features in the
[build configuration](/configuration/). The header links below point to the
exact revision used to build this guide. Use the installed headers and
library from the same build.

## Protect data

For a new packet format, use authenticated encryption. Allocate space for
the ciphertext and tag, assign a unique nonce per key and authenticate
the header as associated data. On decryption, release the result only
after tag verification. For a protocol with a separate MAC, enforce the
protocol's tag length before comparing the tag.

## Choose a public header

"""

    for key, headers in rows.items():
        if headers:
            text += f"- [{MODULES[key][0]}](/{lang}/{key}/) · " + ", ".join(headers) + "\n"
    if index:
        text += "\n## Functions by header\n\n" + "\n\n".join(index)
    return text


# Keep literals and comments out of the operation index. A function can
# also be passed as a callback or selected by a conditional expression.
C_NONCODE = re.compile(r"""//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'""", re.S)


def example_functions(code, names):
    code = C_NONCODE.sub(" ", code)
    calls = names.intersection(re.findall(r"\b(TC_\w+)\s*\(", code))
    callbacks = names.intersection(re.findall(r"[,?]\s*(TC_\w+)\s*(?=[:,)])", code))
    return calls, callbacks


# These calls exist only with TC_FOOTGUN_SHORT_TAGS, which the example build
# leaves off. The footgun pages document them. Every other call needs an example.
GATED_WITHOUT_EXAMPLES = frozenset({
    "TC_AES_CCM_encrypt_short_tag", "TC_AES_CMAC_short_tag", "TC_AES_CMAC_verify_short_tag",
    "TC_AES_EAX_decrypt_short_tag", "TC_AES_EAX_encrypt_short_tag", "TC_AES_GCM_decrypt_short_tag",
    "TC_AES_GCM_encrypt_short_tag", "TC_AES_GCM_init_short_tag",
})


def link_examples(directory):
    """Link indexed C names to the first example that calls each function."""
    index = directory / "operations.md"
    text = index.read_text()
    names = set(re.findall(r"`(TC_\w+)`", text.partition("## Functions by header")[2]))
    targets = {}
    references = {}
    for page in sorted(directory.glob("*.md")):
        if page == index:
            continue
        blocks = 0

        def anchor(match):
            nonlocal blocks
            blocks += 1
            calls, callbacks = example_functions(match[1], names)
            mentioned = calls | callbacks
            if not mentioned:
                return match[0]
            fragment = f"example-{blocks}"
            url = f"/c/{page.stem}/#{fragment}"
            for name in mentioned:
                references.setdefault(name, url)
            for name in calls:
                targets.setdefault(name, url)
            return f'<span id="{fragment}"></span>\n\n' + match[0]

        original = page.read_text()
        linked = re.sub(r"^```c\n(.*?)^```", anchor, original, flags=re.M | re.S)
        if linked != original:
            page.write_text(linked)

    def example(match):
        url = targets.get(match[1]) or references.get(match[1])
        return f"[{match[0]}]({url})" if url else match[0]

    # Drop a name from the list once it is gone or an example reaches it.
    stale = GATED_WITHOUT_EXAMPLES - (names - references.keys())
    if stale:
        raise ValueError(f"Remove from GATED_WITHOUT_EXAMPLES: {sorted(stale)}")
    # Keep every completed header covered when operations move or are added.
    for header in (
        "aes.h", "aes_dynamic.h", "aes_kw.h", "an10922.h", "blake2.h", "common.h",
        "crc.h", "des.h", "fascn.h", "gzip.h", "hash.h", "hkdf.h", "kdf.h", "kmac.h", "md5.h", "osdp_sc.h",
        "piv_chuid.h", "piv_discovery.h", "piv_sm.h", "piv_sm_authenticate.h",
        "piv_vci.h", "sskdf.h", "stream.h", "tlv.h", "twic_ccl.h", "twic_uuid.h", "x509_crl.h", "x509_crypto.h",
        "x509_store.h", "x509_trust_anchor.h",
    ):
        section = text.split(f"### {header}\n", 1)[1].split("### ", 1)[0]
        missing = set(re.findall(r"`(TC_\w+)`", section)) - references.keys() - GATED_WITHOUT_EXAMPLES
        if missing:
            raise ValueError(f"{header} needs C examples for {sorted(missing)}")
    intro, title, functions = text.partition("## Functions by header")
    if not names or not targets:
        raise ValueError("Missing C function index or example calls")
    intro += title + "\n\nSelect a linked function name to jump to a C example that uses it."
    index.write_text(intro + re.sub(r"`(TC_\w+)`", example, functions))
    print(f"C examples call {len(targets)} of {len(names)} functions directly "
          f"and reference {len(references) - len(targets)} others")


# Select checked examples with a specific outcome. Fail if a renamed test
# breaks a guide. The linked source supplies the fixture and test harness.
CASES = {
    "apdu": ("apdu", "APDU encoding"),
    "fascn": ("credentials", "FASC-N fields"),
    "gzip": ("gzip", "GZIP decoder reuse"),
    "md5": ("md5", "MD5 streaming"),
    "osdp-sc": ("osdp_sc", "OSDP C++ sessions"),
    "piv-card": ("piv_objects", "PIV object readers"),
    "piv-card-check": ("piv_card_check", "PIV card report"),
    "rsa": ("rsa", "RSA workspace view"),
    "twic-barcode": ("credentials", "AAMVA lookup"),
    "x509-path": ("x509_validation", "X.509 path building"),
}


def example(lib, stem):
    if stem not in CASES:
        return ""
    name, prefix = CASES[stem]
    file = f"tests/cpp/{name}.cpp"
    source = (lib / file).read_text()
    start = source.index('"' + prefix)
    start = source.rindex("TEST_CASE", 0, start)
    stop = source.index("\n}", start) + 2
    code = source[start:stop]
    title = code.split('"')[1]
    return f"""

## {title}

This example runs in the [C++ test suite](../{file}). The linked source
includes its fixtures. Each `REQUIRE` stops the test on failure. Each
`CHECK` records the expected result and continues.

```cpp
{code}
```
"""

FULL_INSTALL = r"""## Install the full library

Run these commands from the library root in a POSIX shell. The guides use
the same `prefix` for the installed headers and the static library.

```sh
prefix="$PWD/build-guide/install"
cmake -S . -B build-guide -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_LIBDIR=lib \
  -DTINY_CRYPTO_TARGET=full -DTINY_CRYPTO_BUILD_TESTS=OFF \
  -DTINY_CRYPTO_AES_DYNAMIC_CMAC_VERIFY_WIDTHS=128-192-256 \
  -DTINY_CRYPTO_AES_CMAC_KDF_COUNTER_WIDTHS=128-192-256 \
  -DTINY_CRYPTO_AES_CMAC_KDF_FEEDBACK_WIDTHS=128-192-256 \
  -DTINY_CRYPTO_AES_CMAC_KDF_PIPELINE_WIDTHS=128-192-256 \
  -DTINY_CRYPTO_AES_ENABLE_KW=ON -DTINY_CRYPTO_TLV_ENCODE_PROFILES=all-enabled
cmake --build build-guide --parallel
cmake --install build-guide --prefix "$prefix"
```

"""


def check_example_builds():
    """Check the feature choices in each full-build recipe against Pages CI."""
    def options(source):
        commands = source.replace("\\\n", " ").splitlines()
        command, = [line for line in commands if line.lstrip().startswith("cmake -S ")
                    and "-DTINY_CRYPTO_TARGET=full" in line]
        return set(re.findall(r"-DTINY_CRYPTO_\w+=[\w-]+", command))

    shared = options(Path(".github/workflows/pages.yml").read_text())
    # Reader recipes keep every footgun switch off. A guide that needs one says so.
    # README.md reproduces the Pages build, which turns on the switches it tests.
    recipe = {option for option in shared if "_FOOTGUN_" not in option}
    static = recipe - {"-DTINY_CRYPTO_BUILD_FFI=ON"}
    if static == recipe:
        raise ValueError("Pages examples need the shared library")
    expected = {"README.md": shared, "C and C++": static}
    for path in ("README.md", "guides/python/api.md", "guides/dotnet/examples.md",
                 "guides/rust/operations.md", "C and C++"):
        actual = options(FULL_INSTALL if path == "C and C++" else Path(path).read_text())
        difference = actual ^ expected.get(path, recipe)
        if difference:
            raise ValueError(f"{path} differs from the Pages example build: {sorted(difference)}")

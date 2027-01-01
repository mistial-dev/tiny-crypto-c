# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Operations that are actively dangerous, kept apart from the normal API.

Each function needs a native library built with its switch, and raises
NotImplementedError otherwise. Every function takes the Crypto instance first::

    from tiny_crypto import footguns
    tag = footguns.mac(crypto, Mac.HMAC_SHA256, key, data, 4)

One-key DES keys, weak DES keys and CITE test identifiers have no separate
operations. The native library accepts them only with TC_FOOTGUN_SINGLE_DES,
TC_FOOTGUN_DES_WEAK_KEYS and TC_FOOTGUN_CITE_TEST_OIDS.
"""
import ctypes as ffi
import enum
import os

from ._abi import _KMAC_MAX_BYTES
from ._core import _check
from ._session import Status, _Span, _aligned_workspace
from .asymmetric import RsaOperation, RsaOptions
from .ciphers import Aead, GcmSealer
from .identity import Chuid, ChuidProfile
from .mac import Iso9797Algorithm, Iso9797Padding, Kmac256Stream, Mac, MacOperation

class Switch(enum.IntFlag):
    """The footgun switches of a native library, as TC_FFI_footguns reports them."""

    NONE = 0
    SHORT_TAGS = 1
    SINGLE_DES = 2
    DES_WEAK_KEYS = 4
    RSA_RAW = 8
    EAX_PRIME = 16
    CITE_TEST_OIDS = 32
    UNSIGNED_CHUID = 64
    UNCHECKED_SIGNING_CERTIFICATE = 128


def enabled(crypto) -> Switch:
    """Return the switches the library was built with."""
    return Switch(crypto._ops["footguns"]())


def _require(crypto, switch):
    if not enabled(crypto) & switch:
        raise NotImplementedError(f"the library was built without TC_FOOTGUN_{switch.name}")


def mac(crypto, algorithm: Mac, key: bytes, data: bytes, length: int) -> bytes:
    """Compute a tag below the normal minimum.

    Footgun (TC_FOOTGUN_SHORT_TAGS): MAC and AEAD tags below 8 bytes can be forged by online guessing.
    See docs/footguns-python.md.
    """
    _require(crypto, Switch.SHORT_TAGS)
    return crypto._generate_tag("mac_generate", length, True,
                                crypto.mac_generate_size(algorithm), (algorithm,), key, data)


def verify_mac(crypto, algorithm: Mac, key: bytes, data: bytes, tag: bytes) -> bool:
    """Check a tag below the normal minimum. False means mismatch.

    Footgun (TC_FOOTGUN_SHORT_TAGS): MAC and AEAD tags below 8 bytes can be forged by online guessing.
    See docs/footguns-python.md.
    """
    _require(crypto, Switch.SHORT_TAGS)
    return crypto._verify_tag("mac_verify", tag, True,
                              crypto.mac_verify_size(algorithm), (algorithm,), key, data)


def mac_minimum_size(crypto, algorithm: Mac) -> int:
    """Minimum short-tag bytes, or zero when unavailable.

    Footgun (TC_FOOTGUN_SHORT_TAGS): MAC and AEAD tags below 8 bytes can be forged by online guessing.
    See docs/footguns-python.md.
    """
    _require(crypto, Switch.SHORT_TAGS)
    return crypto._ops["mac_minimum_size"](algorithm, True)


def kmac256(crypto, key: bytes, data: bytes, length: int, *, custom: bytes = b"") -> bytes:
    """Generate a KMAC256 tag below the normal minimum.

    Footgun (TC_FOOTGUN_SHORT_TAGS): MAC and AEAD tags below 8 bytes can be forged by online guessing.
    See docs/footguns-python.md.
    """
    _require(crypto, Switch.SHORT_TAGS)
    maximum = _KMAC_MAX_BYTES if crypto.kmac256_available(MacOperation.GENERATE) else 0
    return crypto._generate_tag("kmac256_generate", length, True, maximum, (), key, data, custom)


def verify_kmac256(crypto, key: bytes, data: bytes, tag: bytes, *, custom: bytes = b"") -> bool:
    """Check a KMAC256 tag below the normal minimum. False means mismatch.

    Footgun (TC_FOOTGUN_SHORT_TAGS): MAC and AEAD tags below 8 bytes can be forged by online guessing.
    See docs/footguns-python.md.
    """
    _require(crypto, Switch.SHORT_TAGS)
    return crypto._verify_tag("kmac256_verify", tag, True, _KMAC_MAX_BYTES, (), key, data,
                              custom)


def kmac256_minimum_size(crypto) -> int:
    """Minimum short KMAC256 tag bytes, or zero when unavailable.

    Footgun (TC_FOOTGUN_SHORT_TAGS): MAC and AEAD tags below 8 bytes can be forged by online guessing.
    See docs/footguns-python.md.
    """
    _require(crypto, Switch.SHORT_TAGS)
    return crypto._ops["kmac256_minimum_size"](True)


def kmac256_digest(stream: Kmac256Stream, length: int) -> bytes:
    """Finish a KMAC256 stream with a short tag.

    Footgun (TC_FOOTGUN_SHORT_TAGS): MAC and AEAD tags below 8 bytes can be forged by online guessing.
    See docs/footguns-python.md.
    """
    return stream._digest(length, True)


def kmac256_digest_into(stream: Kmac256Stream, output: bytearray) -> None:
    """Finish a KMAC256 stream with a short tag filling the destination.

    Footgun (TC_FOOTGUN_SHORT_TAGS): MAC and AEAD tags below 8 bytes can be forged by online guessing.
    See docs/footguns-python.md.
    """
    stream._digest_into(output, True)


def iso9797(crypto, algorithm: Iso9797Algorithm, padding: Iso9797Padding, key: bytes,
            data: bytes, length: int) -> bytes:
    """Generate the leading four to seven bytes of an ISO 9797 tag.

    Footgun (TC_FOOTGUN_SHORT_TAGS): MAC and AEAD tags below 8 bytes can be forged by online guessing.
    See docs/footguns-python.md.
    """
    _require(crypto, Switch.SHORT_TAGS)
    return crypto._generate_tag("iso9797_generate", length, True, 8, (algorithm, padding),
                                key, data)


def verify_iso9797(crypto, algorithm: Iso9797Algorithm, padding: Iso9797Padding, key: bytes,
                   data: bytes, tag: bytes) -> bool:
    """Check a short ISO 9797 tag. False means mismatch.

    Footgun (TC_FOOTGUN_SHORT_TAGS): MAC and AEAD tags below 8 bytes can be forged by online guessing.
    See docs/footguns-python.md.
    """
    _require(crypto, Switch.SHORT_TAGS)
    return crypto._verify_tag("iso9797_verify", tag, True, 8, (algorithm, padding), key, data)


def seal(crypto, mode: Aead, key: bytes, nonce: bytes, aad: bytes, plaintext: bytes, *,
         tag_length: int) -> "tuple[bytes, bytes]":
    """Seal with a tag below the normal minimum.

    Footgun (TC_FOOTGUN_SHORT_TAGS): MAC and AEAD tags below 8 bytes can be forged by online guessing.
    See docs/footguns-python.md.
    """
    _require(crypto, Switch.SHORT_TAGS)
    return crypto._seal(mode, key, nonce, aad, plaintext, tag_length, True)


def open(crypto, mode: Aead, key: bytes, nonce: bytes, aad: bytes, ciphertext: bytes,
         tag: bytes) -> bytes:
    """Open a message with a tag below the normal minimum.

    Footgun (TC_FOOTGUN_SHORT_TAGS): MAC and AEAD tags below 8 bytes can be forged by online guessing.
    See docs/footguns-python.md.
    """
    _require(crypto, Switch.SHORT_TAGS)
    return crypto._open(mode, key, nonce, aad, ciphertext, tag, True)


def open_into(crypto, mode: Aead, key: bytes, nonce: bytes, aad: bytes, ciphertext: bytes,
              tag: bytes, output: bytearray) -> int:
    """Like open(), writing the plaintext into output.

    Footgun (TC_FOOTGUN_SHORT_TAGS): MAC and AEAD tags below 8 bytes can be forged by online guessing.
    See docs/footguns-python.md.
    """
    _require(crypto, Switch.SHORT_TAGS)
    return crypto._open(mode, key, nonce, aad, ciphertext, tag, True, output)


def gcm_sealer(crypto, key: bytes, nonce: bytes, *, tag_length: int) -> GcmSealer:
    """Begin incremental GCM encryption with a 4-byte tag.

    Footgun (TC_FOOTGUN_SHORT_TAGS): MAC and AEAD tags below 8 bytes can be forged by online guessing.
    See docs/footguns-python.md.
    """
    _require(crypto, Switch.SHORT_TAGS)
    return GcmSealer(crypto, key, nonce, tag_length=tag_length, _short_tag=True)


def eax_prime_seal(crypto, key: bytes, header: bytes, plaintext: bytes) -> "tuple[bytes, bytes]":
    """Seal with ANSI C12.22 EAX' and its four-byte tag.

    Footgun (TC_FOOTGUN_EAX_PRIME): EAX' fixes a four-byte tag that can be forged.
    See docs/footguns-python.md.
    """
    _require(crypto, Switch.EAX_PRIME)
    return crypto._seal(Aead.EAX_PRIME, key, header, b"", plaintext, 4, True)


def eax_prime_open(crypto, key: bytes, header: bytes, ciphertext: bytes, tag: bytes) -> bytes:
    """Open an ANSI C12.22 EAX' message.

    Footgun (TC_FOOTGUN_EAX_PRIME): EAX' fixes a four-byte tag that can be forged.
    See docs/footguns-python.md.
    """
    _require(crypto, Switch.EAX_PRIME)
    return crypto._open(Aead.EAX_PRIME, key, header, b"", ciphertext, tag, True)


def unsigned_chuid(crypto, encoded: bytes, *, wrapped: bool = True) -> Chuid:
    """Read a TWIC unsigned CHUID that nothing authenticates.

    Footgun (TC_FOOTGUN_UNSIGNED_CHUID): an unsigned CHUID is unauthenticated data.
    See docs/footguns-python.md.
    """
    _require(crypto, Switch.UNSIGNED_CHUID)
    return crypto._chuid(encoded, ChuidProfile.TWIC_UNSIGNED, wrapped)


def _unchecked_signer(crypto, operation, args, kwargs):
    _require(crypto, Switch.UNCHECKED_SIGNING_CERTIFICATE)
    return operation(*args, _unchecked_signing_certificate=True, **kwargs)


def cms_signer_verify_unchecked_signing_certificate(crypto, *args, **kwargs):
    """Call Crypto.cms_signer_verify() without the signing-certificate comparison.

    Footgun (TC_FOOTGUN_UNCHECKED_SIGNING_CERTIFICATE): a skipped signing-certificate
    comparison accepts another certificate for the signing key. See docs/footguns-python.md.
    """
    return _unchecked_signer(crypto, crypto.cms_signer_verify, args, kwargs)


def build_cms_path_unchecked_signing_certificate(crypto, *args, **kwargs):
    """Call Crypto.build_cms_path() without the signing-certificate comparison.

    Footgun (TC_FOOTGUN_UNCHECKED_SIGNING_CERTIFICATE): a skipped signing-certificate
    comparison accepts another certificate for the signing key. See docs/footguns-python.md.
    """
    return _unchecked_signer(crypto, crypto.build_cms_path, args, kwargs)


def validate_cms_unchecked_signing_certificate(crypto, *args, **kwargs):
    """Call Crypto.validate_cms() without the signing-certificate comparison.

    Footgun (TC_FOOTGUN_UNCHECKED_SIGNING_CERTIFICATE): a skipped signing-certificate
    comparison accepts another certificate for the signing key. See docs/footguns-python.md.
    """
    return _unchecked_signer(crypto, crypto.validate_cms, args, kwargs)


def validate_piv_credential_unchecked_signing_certificate(crypto, *args, **kwargs):
    """Call Crypto.validate_piv_credential() without the signing-certificate comparison.

    Footgun (TC_FOOTGUN_UNCHECKED_SIGNING_CERTIFICATE): a skipped signing-certificate
    comparison accepts another certificate for the signing key. See docs/footguns-python.md.
    """
    return _unchecked_signer(crypto, crypto.validate_piv_credential, args, kwargs)


def check_piv_card_unchecked_signing_certificate(crypto, *args, **kwargs):
    """Call Crypto.check_piv_card() without the signing-certificate comparison.

    Footgun (TC_FOOTGUN_UNCHECKED_SIGNING_CERTIFICATE): a skipped signing-certificate
    comparison accepts another certificate for the signing key. See docs/footguns-python.md.
    """
    return _unchecked_signer(crypto, crypto.check_piv_card, args, kwargs)


def prove_keys_unchecked_signing_certificate(link, *args, **kwargs):
    """Call prove_keys() on a PIV link without the signing-certificate comparison.

    Footgun (TC_FOOTGUN_UNCHECKED_SIGNING_CERTIFICATE): a skipped signing-certificate
    comparison accepts another certificate for the signing key. See docs/footguns-python.md.
    """
    return _unchecked_signer(link._crypto, link.prove_keys, args, kwargs)


def rsa_raw_private_cost(crypto, key) -> int:
    """Work units of rsa_raw_private() for the components n, e and d.

    Footgun (TC_FOOTGUN_RSA_RAW): an RSA primitive gives no security apart from a padding scheme.
    See docs/footguns-python.md.
    """
    _require(crypto, Switch.RSA_RAW)
    return crypto._rsa_cost(RsaOptions(RsaOperation.PRIVATE), key)


def rsa_raw_private(crypto, key, representative: bytes, work, *, entropy=os.urandom) -> bytes:
    """Apply the private exponent to a modulus-width integer. Use rsa_execute() to sign or decrypt.

    Footgun (TC_FOOTGUN_RSA_RAW): an RSA primitive gives no security apart from a padding scheme.
    See docs/footguns-python.md.
    """
    _require(crypto, Switch.RSA_RAW)
    return crypto._rsa_execute(RsaOptions(RsaOperation.PRIVATE), key, representative, work,
                               entropy, None)


def rsa_raw_public(crypto, modulus: bytes, exponent: bytes, representative: bytes) -> bytes:
    """Apply the public operation to a modulus-width integer. Use verify_rsa_* for signatures.

    Footgun (TC_FOOTGUN_RSA_RAW): an RSA primitive gives no security apart from a padding scheme.
    See docs/footguns-python.md.
    """
    _require(crypto, Switch.RSA_RAW)
    key = _Span.consume(modulus)
    public_exponent = _Span.consume(exponent)
    value = _Span.consume(representative)
    size = crypto._ops["rsa_public_workspace_size"](key.length)
    alignment = crypto._ops["rsa_public_workspace_alignment"](key.length)
    if not size or not alignment:
        raise NotImplementedError("raw RSA public operation unavailable for this width")
    output = (ffi.c_uint8 * key.length)()
    storage, workspace = _aligned_workspace(size, alignment)
    try:
        status = crypto._ops["rsa_raw_public"](key, public_exponent, value, output, key.length,
                                               ffi.byref(workspace))
        if status == Status.INVALID:
            raise ValueError("invalid RSA key or representative")
        _check(status, "raw RSA public operation")
        return bytes(output)
    finally:
        ffi.memset(storage, 0, ffi.sizeof(storage))

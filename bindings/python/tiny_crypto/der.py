# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""DER value types and readers."""
import ctypes as ffi
from dataclasses import dataclass
from enum import IntEnum
from typing import NamedTuple, Optional

from tiny_crypto_constants import Host as _Host
from ._session import _strict_enums, _Span
from ._abi import _DER_LAYOUT_ENTRIES
from ._core import Digest, _CryptoBase, _borrowed_fields, _check_encoding, _digest_id, _uint32


class _DerOperation(IntEnum):
    INTEGER = 1
    POSITIVE_INTEGER = 2
    INTEGER_CONTENTS = 3
    UINT32 = 4
    UINT32_CONTENTS = 5
    BIT_STRING = 6
    OID = 7
    OID_CONTENTS = 8
    BOOLEAN = 9
    NULL = 10
    SEQUENCE = 11
    SET = 12
    ALGORITHM_IDENTIFIER = 13
    SUBJECT_PUBLIC_KEY = 14
    PRIVATE_KEY_INFO = 15
    RSA_PUBLIC = 16
    RSA_PRIVATE = 17
    ECDSA_SIGNATURE = 18
    RSA_PKCS8 = _Host.DER_RSA_PKCS8


class DerInteger(NamedTuple):
    """Borrowed two's-complement bytes including any sign octet, with the decoded sign."""

    twos_complement: memoryview
    negative: bool


class DerBitString(NamedTuple):
    """Borrowed payload and the count of unused low bits in its final byte."""

    bits: memoryview
    unused: int
    """Count of low-order padding bits in the final byte of bits."""


class DerAlgorithmIdentifier(NamedTuple):
    """OID contents and the complete encoded parameters, if present.

    An omitted parameter gives None. An explicit ASN.1 NULL gives a two-byte
    view equal to bytes.fromhex("05 00"). Keep this distinction when applying
    an algorithm profile or checking a signature.
    """

    oid: memoryview
    parameters: Optional[memoryview]
    """Complete parameter encoding, or None if the parameters were omitted."""


class DerSubjectPublicKey(NamedTuple):
    """Parsed SubjectPublicKeyInfo with a borrowed, byte-aligned BIT STRING payload."""

    algorithm: DerAlgorithmIdentifier
    key: memoryview


@dataclass(frozen=True, repr=False)
class DerPrivateKeyInfo:
    """Borrowed PKCS #8 fields. The original immutable input retains the private key."""

    algorithm: DerAlgorithmIdentifier
    key: memoryview
    attributes: Optional[memoryview]
    public_key: Optional[DerBitString]


class DerRsaPublicKey(NamedTuple):
    """Unsigned big-endian modulus and exponent borrowed from a PKCS #1 public key."""

    modulus: memoryview
    exponent: memoryview


@dataclass(frozen=True, repr=False)
class DerRsaPrivateKey:
    """Borrowed PKCS #1 magnitudes. The original immutable input retains the private key."""

    modulus: memoryview
    public_exponent: memoryview
    private_exponent: memoryview
    prime1: memoryview
    prime2: memoryview
    exponent1: memoryview
    exponent2: memoryview
    coefficient: memoryview
    pss_only: bool = False
    """True when the enclosing algorithm restricts use to RSASSA-PSS."""


class DerSignaturePair(NamedTuple):
    """Borrowed unsigned r and s magnitudes. Left-pad each to the curve width for P1363."""

    r: memoryview
    s: memoryview


@_strict_enums
class _DerMethods(_CryptoBase):
    """Crypto methods for dER value types and readers."""

    def _der_read(self, operation, encoded, fields=0):
        row = (ffi.c_size_t * _DER_LAYOUT_ENTRIES)()
        status = self._ops["der_read"](operation, _Span.borrow(encoded), row, len(row))
        _check_encoding(status, "DER")
        return row[0], tuple(_borrowed_fields(encoded, row[1:1 + 2 * fields])) if fields else ()

    def _der_span(self, operation, encoded):
        _, (value,) = self._der_read(operation, encoded, 1)
        return value

    def der_integer(self, encoded: bytes) -> DerInteger:
        """Retain the exact two's-complement contents, including a required sign octet."""
        negative, (value,) = self._der_read(_DerOperation.INTEGER, encoded, 1)
        return DerInteger(value, bool(negative))

    def der_positive_integer(self, encoded: bytes) -> memoryview:
        """Borrow the unsigned magnitude of a strictly positive INTEGER."""
        return self._der_span(_DerOperation.POSITIVE_INTEGER, encoded)

    def der_integer_contents(self, contents: bytes) -> None:
        """Check IMPLICIT INTEGER contents of any width or sign."""
        self._der_read(_DerOperation.INTEGER_CONTENTS, contents)

    def der_uint32(self, encoded: bytes) -> int:
        """Read a nonnegative INTEGER through UINT32_MAX."""
        return self._der_read(_DerOperation.UINT32, encoded)[0]

    def der_uint32_contents(self, contents: bytes) -> int:
        """Read IMPLICIT INTEGER contents through UINT32_MAX."""
        return self._der_read(_DerOperation.UINT32_CONTENTS, contents)[0]

    def der_bit_string(self, encoded: bytes) -> DerBitString:
        """Borrow the payload and return the number of unused low bits."""
        unused, (bits,) = self._der_read(_DerOperation.BIT_STRING, encoded, 1)
        return DerBitString(bits, unused)

    def der_oid(self, encoded: bytes) -> memoryview:
        """Borrow the encoded OID contents."""
        return self._der_span(_DerOperation.OID, encoded)

    def der_oid_contents(self, contents: bytes) -> None:
        """Check IMPLICIT OBJECT IDENTIFIER contents."""
        self._der_read(_DerOperation.OID_CONTENTS, contents)

    def der_boolean(self, encoded: bytes) -> bool:
        """Read a canonical BOOLEAN."""
        return bool(self._der_read(_DerOperation.BOOLEAN, encoded)[0])

    def der_null(self, encoded: bytes) -> None:
        """Check a complete NULL encoding."""
        self._der_read(_DerOperation.NULL, encoded)

    def der_sequence(self, encoded: bytes) -> memoryview:
        """Borrow the unparsed SEQUENCE contents."""
        return self._der_span(_DerOperation.SEQUENCE, encoded)

    def der_set(self, encoded: bytes) -> memoryview:
        """Borrow the unparsed SET contents. The caller checks member order."""
        return self._der_span(_DerOperation.SET, encoded)

    def der_algorithm_identifier(self, encoded: bytes) -> DerAlgorithmIdentifier:
        """Decode a complete DER AlgorithmIdentifier and borrow its fields.

        The oid contains only the OID value bytes. The parameters field retains
        its tag and length when present. An omitted field gives None.
        """
        return DerAlgorithmIdentifier(*self._der_read(_DerOperation.ALGORITHM_IDENTIFIER, encoded, 2)[1])

    def der_subject_public_key(self, encoded: bytes) -> DerSubjectPublicKey:
        """Read SubjectPublicKeyInfo and borrow the byte-aligned key payload."""
        _, (oid, parameters, key) = self._der_read(_DerOperation.SUBJECT_PUBLIC_KEY, encoded, 3)
        return DerSubjectPublicKey(DerAlgorithmIdentifier(oid, parameters), key)

    def der_private_key_info(self, encoded: bytes) -> DerPrivateKeyInfo:
        """Read PKCS #8 or OneAsymmetricKey. Check key consistency separately."""
        unused, fields = self._der_read(_DerOperation.PRIVATE_KEY_INFO, encoded, 5)
        oid, parameters, key, attributes, public = fields
        bits = None if public is None else DerBitString(public, unused)
        return DerPrivateKeyInfo(DerAlgorithmIdentifier(oid, parameters), key, attributes, bits)

    def der_rsa_public(self, encoded: bytes) -> DerRsaPublicKey:
        """Borrow positive modulus and exponent magnitudes from PKCS #1."""
        return DerRsaPublicKey(*self._der_read(_DerOperation.RSA_PUBLIC, encoded, 2)[1])

    def der_rsa_private(self, encoded: bytes) -> DerRsaPrivateKey:
        """Borrow two-prime PKCS #1 fields. Check key mathematics separately."""
        return DerRsaPrivateKey(*self._der_read(_DerOperation.RSA_PRIVATE, encoded, 8)[1])

    def der_rsa_pkcs8(self, encoded: bytes) -> DerRsaPrivateKey:
        """Borrow RSA components and identify PSS-only keys in PKCS #8."""
        pss_only, fields = self._der_read(_DerOperation.RSA_PKCS8, encoded, 8)
        return DerRsaPrivateKey(*fields, pss_only=bool(pss_only))  # type: ignore[misc]

    def check_rsa_signature_scheme(self, encoded: bytes, algorithm: Digest, *,
                                   mgf_hash: Optional[Digest] = None, salt_length: int = 0) -> None:
        """Check PKCS #8 restrictions. Supply mgf_hash and salt_length for PSS."""
        scheme = _Host.RSA_V15 if mgf_hash is None else _Host.RSA_PSS
        mgf = 0 if mgf_hash is None else _digest_id(mgf_hash)
        status = self._ops["rsa_pkcs8_check"](_Span.borrow(encoded), scheme, _digest_id(algorithm),
                                              mgf, _uint32(salt_length))
        _check_encoding(status, "RSA signature scheme")

    def der_ecdsa_signature(self, encoded: bytes) -> DerSignaturePair:
        """Borrow positive r and s magnitudes. The verifier checks group bounds."""
        return DerSignaturePair(*self._der_read(_DerOperation.ECDSA_SIGNATURE, encoded, 2)[1])

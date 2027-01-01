# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""EAC and PIV card verifiable certificates."""
import ctypes as ffi
from datetime import date
from enum import IntEnum
from typing import NamedTuple, Optional, Union

from tiny_crypto_constants import Host as _Host, Native as _Native
from ._session import _strict_enums, _Span
from ._abi import _CVC_LAYOUT
from ._core import (
    Curve, ParseLimits, _CryptoBase, _borrowed_fields, _check_encoding, _parse_limits, _uint32,
    _verified,
)
from .der import DerAlgorithmIdentifier, DerSignaturePair
from .x509 import _bounded_layout


class EacAlgorithm(IntEnum):
    """Interpret an EAC public key as a signature or key agreement key according to its OID."""

    RSA_V15 = _Native.EAC_RSA_V15
    RSA_PSS = _Native.EAC_RSA_PSS
    ECDSA = _Native.EAC_ECDSA
    ECDH = _Native.EAC_ECDH


class EacRole(IntEnum):
    """Position in the EAC chain, from the country authority through a verifier to a terminal."""

    TERMINAL = _Native.EAC_TERMINAL
    DV_FOREIGN = _Native.EAC_DV_FOREIGN
    DV_DOMESTIC = _Native.EAC_DV_DOMESTIC
    CVCA = _Native.EAC_CVCA


class EacTerminalType(IntEnum):
    """Terminal category that determines how to interpret the certificate's access rights."""

    IS = _Native.EAC_IS
    AT = _Native.EAC_AT
    ST = _Native.EAC_ST


class EacCvcPublicKey(NamedTuple):
    """Borrowed key components. Absent fields, including omitted EC parameters, are None."""

    oid: memoryview
    modulus: Optional[memoryview]
    exponent: Optional[memoryview]
    p: Optional[memoryview]
    a: Optional[memoryview]
    b: Optional[memoryview]
    generator: Optional[memoryview]
    order: Optional[memoryview]
    point: Optional[memoryview]
    cofactor: Optional[memoryview]
    algorithm: EacAlgorithm
    hash_bits: int
    has_domain: bool

    @classmethod
    def _from_layout(cls, encoded, row):
        return cls(*_borrowed_fields(encoded, row[:-3]), EacAlgorithm(row[-3]), row[-2], bool(row[-1]))


class EacCvc(NamedTuple):
    """One EAC certificate, including the exact encoded body covered by the signature."""

    encoded: memoryview
    signed_data: memoryview
    issuer: memoryview
    holder: memoryview
    authorization_oid: memoryview
    authorization: memoryview
    extensions: Optional[memoryview]
    signature: memoryview
    effective: date
    expiration: date
    role: EacRole
    terminal_type: EacTerminalType
    public_key: EacCvcPublicKey


class EacCvcExtension(NamedTuple):
    """Borrowed OID contents and the encoded fields following the OID."""

    oid: memoryview
    fields: memoryview


class PivCvcRole(IntEnum):
    """Identify the card application certificate or its intermediate in the PIV CVC chain."""

    CARD_APPLICATION = _Native.PIV_CVC_CARD_APPLICATION
    INTERMEDIATE = _Native.PIV_CVC_INTERMEDIATE


class PivCvc(NamedTuple):
    """Fields borrow the original 7F21 certificate, including the exact signed bytes."""

    signed_data: memoryview
    issuer: memoryview
    subject: memoryview
    curve_oid: memoryview
    public_key: memoryview
    signature_algorithm: DerAlgorithmIdentifier
    signature: memoryview
    ecdsa: DerSignaturePair
    key_bits: int
    role: PivCvcRole

    @classmethod
    def _from_layout(cls, encoded, layout):
        signed, issuer, subject, curve, key, oid, params, signature, r, s = _borrowed_fields(encoded, layout[:-2])
        return cls(signed, issuer, subject, curve, key, DerAlgorithmIdentifier(oid, params),
                   signature, DerSignaturePair(r, s), layout[-2], PivCvcRole(layout[-1]))


class PivCvcReport(NamedTuple):
    """Validated card certificate and remaining work units. Keep the original certificate bytes
    stable.
    """

    card: PivCvc
    remaining: int


def _cvc_chain(card, signer, curve, intermediate, expected_uuid):
    if not isinstance(curve, Curve):
        raise TypeError("expected a Curve")
    return (_Span.borrow(card), _Span.borrow(intermediate), _Span.borrow(expected_uuid),
            _Span.borrow(signer), curve)


@_strict_enums
class _CvcMethods(_CryptoBase):
    """Crypto methods for eAC and PIV card verifiable certificates."""

    def eac_cvc_public_key(self, encoded: Union[bytes, memoryview],
                           limits: ParseLimits) -> EacCvcPublicKey:
        """Parse one standalone 7F49 key template, including EC key-agreement keys."""
        row = _bounded_layout(self._ops["eac_cvc_public_key_read"], encoded, limits,
                              _Host.EAC_CVC_KEY_ENTRIES, "EAC CVC public key")
        return EacCvcPublicKey._from_layout(encoded, row)

    def eac_cvc(self, encoded: Union[bytes, memoryview], limits: ParseLimits) -> EacCvc:
        """Parse one complete EAC 7F21 certificate. Check trust, dates and signature separately."""
        row = _bounded_layout(self._ops["eac_cvc_read"], encoded, limits, _Host.EAC_CVC_ENTRIES,
                              "EAC CVC")
        return EacCvc(memoryview(encoded), *_borrowed_fields(encoded, row[:14]),  # type: ignore[call-arg]
                      date(*row[14:17]), date(*row[17:20]), EacRole(row[20]), EacTerminalType(row[21]),
                      EacCvcPublicKey._from_layout(encoded, row[22:]))

    def eac_cvc_extensions(self, encoded: Optional[Union[bytes, memoryview]],
                           limits: ParseLimits) -> tuple[EacCvcExtension, ...]:
        """Read all templates in tag 65. Absent extensions give an empty tuple."""
        bounds, _ = _parse_limits(limits)
        data = _Span.borrow(b"" if encoded is None else encoded)
        read = self._ops["eac_cvc_extensions"]
        count = ffi.c_size_t()
        _check_encoding(read(data, bounds, None, 0, ffi.byref(count)), "EAC CVC extensions")
        if not count.value:
            return ()
        if count.value > min(bounds.max_elements, data.length):
            raise RuntimeError("invalid native EAC extension count")
        stride = _Host.EAC_CVC_EXTENSION_ENTRIES
        rows = (ffi.c_size_t * (stride * count.value))()
        _check_encoding(read(data, bounds, rows, len(rows), ffi.byref(count)), "EAC CVC extensions")
        if count.value * stride != len(rows):
            raise RuntimeError("inconsistent native EAC extension count")
        return tuple(EacCvcExtension(*_borrowed_fields(encoded, rows[i:i + stride]))
                     for i in range(0, len(rows), stride))

    def eac_cvc_check_encoding(self, certificate: EacCvc, issuer: EacCvcPublicKey, *,
                               inherited_prime: Optional[Union[bytes, memoryview]] = None) -> None:
        """Raise ValueError for inconsistent EC point or signature widths. Supply a resolved issuer key."""
        if not isinstance(certificate, EacCvc) or not isinstance(issuer, EacCvcPublicKey):
            raise TypeError("expected an EacCvc and an EacCvcPublicKey")
        subject = certificate.public_key

        def optional(value):
            return _Span.borrow(b"" if value is None else value)

        status = self._ops["eac_cvc_check_encoding"](
            _uint32(subject.algorithm), optional(subject.point), optional(subject.p),
            _Span.borrow(certificate.signature), _uint32(issuer.algorithm), optional(issuer.modulus),
            optional(issuer.order), optional(inherited_prime))
        _check_encoding(status, "EAC CVC field widths")

    def piv_cvc(self, encoded: bytes) -> PivCvc:
        """Read a complete 7F21 certificate. Use validate_piv_cvc to establish trust."""
        row = _CVC_LAYOUT()
        _check_encoding(self._ops["piv_cvc_read"](_Span.borrow(encoded), row, len(row)), "PIV CVC")
        return PivCvc._from_layout(encoded, row)

    def verify_piv_cvc_chain(self, card: bytes, signer: bytes, curve: Curve, limits: ParseLimits, *,
                             intermediate: bytes = b"", expected_uuid: bytes = b"") -> Optional[PivCvcReport]:
        """Check a chain under a previously validated signer. Return None on rejection."""
        args = _cvc_chain(card, signer, curve, intermediate, expected_uuid)
        bounds, work = _parse_limits(limits)
        row = _CVC_LAYOUT()
        status = self._ops["piv_cvc_chain_verify"](*args, bounds, ffi.byref(work), row, len(row))
        if not _verified(status, "PIV CVC chain"):
            return None
        return PivCvcReport(PivCvc._from_layout(card, row), work.value)

# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Proof of possession of PIV private keys."""
from collections.abc import Callable
import ctypes as ffi
import os
from dataclasses import dataclass
from datetime import datetime
from enum import IntEnum
from typing import Any, NamedTuple, Optional

from tiny_crypto_constants import Native as _Native
from ._session import _CallbackGuard, _Span, _strict_enums, EntropySource
from ._core import (
    Digest, ParseLimits, _CryptoBase, _check_encoding, _entropy_source, _parse_limits, _uint32,
    _utc_fields,
)
from .asymmetric import ChallengeScheme
from .trust import CardProfile


class PivRsaPadding(IntEnum):
    """RSA signature encoding used for a card proof. Select it from the card's profile."""

    PKCS1_V15 = _Native.PIV_RSA_PKCS1_V15
    PSS = _Native.PIV_RSA_PSS


@dataclass(frozen=True)
class PivKeyPolicy:
    """RSA-1024 requires explicit selection and a legacy TWIC profile."""

    at: datetime
    profile: CardProfile
    rsa_padding: PivRsaPadding = PivRsaPadding.PKCS1_V15
    allow_rsa1024: bool = False

    def _fields(self):
        if not isinstance(self.profile, CardProfile) or not isinstance(self.rsa_padding, PivRsaPadding):
            raise TypeError("expected CardProfile and PivRsaPadding")
        if not isinstance(self.allow_rsa1024, bool):
            raise TypeError("expected a boolean for allow_rsa1024")
        return (ffi.c_uint32 * 9)(*_utc_fields(self.at), self.profile, self.rsa_padding, self.allow_rsa1024)


class PivProofKey(IntEnum):
    """Single key slot whose possession the live card will prove."""

    PIV_AUTHENTICATION = _Native.PIV_KEY_PIV_AUTHENTICATION
    DIGITAL_SIGNATURE = _Native.PIV_KEY_DIGITAL_SIGNATURE
    CARD_AUTHENTICATION = _Native.PIV_KEY_CARD_AUTHENTICATION


class NexgenProofRoute(IntEnum):
    """Select the TWIC application or the PIV alternate after validating the TWIC identity."""

    TWIC_APPLICATION = _Native.TWIC_NEXGEN_PROOF_TWIC_APPLICATION
    PIV_ALTERNATE = _Native.TWIC_NEXGEN_PROOF_PIV_ALTERNATE


class NexgenProofAlgorithm(IntEnum):
    """Card Authentication signature scheme agreed for a TWIC NEXGEN proof."""

    ECDSA_P384 = _Native.TWIC_NEXGEN_PROOF_ECDSA_P384
    RSA_2048_PKCS1_V15 = _Native.TWIC_NEXGEN_PROOF_RSA_2048_PKCS1_V15
    RSA_2048_PSS = _Native.TWIC_NEXGEN_PROOF_RSA_2048_PSS


class PivKeyParameters(NamedTuple):
    """Selected proof scheme and digest. For PSS, salt_length is in bytes."""

    algorithm: int
    scheme: "ChallengeScheme"
    digest: Digest
    mgf_hash: Optional[Digest]
    salt_length: int
    remaining: int


@_strict_enums
class _PivProofMixin:
    _guard: _CallbackGuard
    _call: Callable[..., Any]

    def prove_key(self, certificate: bytes, policy: PivKeyPolicy, key: PivProofKey,
                  limits: ParseLimits, *, entropy: EntropySource = os.urandom) -> bool:
        """Verify a fresh signature with the validated certificate for the selected key."""
        if not isinstance(policy, PivKeyPolicy) or not isinstance(key, PivProofKey):
            raise TypeError("expected PivKeyPolicy and PivProofKey")
        bounds, _ = _parse_limits(limits)
        budget = ffi.c_uint32(_uint32(limits.work))
        source = _entropy_source(entropy, self._guard)
        return self._call("piv_key_prove", _Span.borrow(certificate), policy._fields(), key,
                          bounds, ffi.byref(source), ffi.byref(budget), allow_invalid=True)

    def prove_nexgen_key(self, certificate: bytes, route: NexgenProofRoute,
                         algorithm: NexgenProofAlgorithm, limits: ParseLimits, *,
                         entropy: EntropySource = os.urandom) -> bool:
        """Verify NEXGEN card authentication. The alternate route requires validated TWIC identity."""
        if not isinstance(route, NexgenProofRoute) or not isinstance(algorithm, NexgenProofAlgorithm):
            raise TypeError("expected NexgenProofRoute and NexgenProofAlgorithm")
        bounds, _ = _parse_limits(limits)
        budget = ffi.c_uint32(_uint32(limits.work))
        source = _entropy_source(entropy, self._guard)
        return self._call("twic_nexgen_key_prove", _Span.borrow(certificate), route, algorithm,
                          bounds, ffi.byref(source), ffi.byref(budget), allow_invalid=True)


@_strict_enums
class _ProofMethods(_CryptoBase):
    """Crypto methods for proof of possession of PIV private keys."""

    def piv_key_parameters(self, certificate: bytes, policy: PivKeyPolicy,
                           limits: ParseLimits) -> PivKeyParameters:
        """Select proof parameters from certificate usage, key type and policy time."""
        if not isinstance(policy, PivKeyPolicy):
            raise TypeError("expected PivKeyPolicy")
        bounds, work = _parse_limits(limits)
        row = (ffi.c_uint32 * 5)()
        status = self._ops["piv_key_parameters_select"](
            _Span.borrow(certificate), policy._fields(), bounds, ffi.byref(work), row, len(row))
        _check_encoding(status, "PIV key parameters")
        return PivKeyParameters(row[0], ChallengeScheme(row[1]), Digest(row[2]),
                                Digest(row[3]) if row[3] else None, row[4], work.value)

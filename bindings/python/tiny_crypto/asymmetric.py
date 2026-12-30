# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Elliptic curves, RSA, key challenges and the DRBG."""
import ctypes as ffi
import os
import sys
from collections.abc import Sequence
from contextlib import nullcontext
from dataclasses import dataclass
from enum import IntEnum
from typing import Optional, Any

from tiny_crypto_constants import Host as _Host, Native as _Native
from ._session import (
    Status, _BytesLike, _CallbackGuard, _NativeSession, _Span, _Workspace, _aligned_workspace,
    _buffer_view, _input, _strict_enums, _temporary_output, _unsigned, EntropySource,
)
from ._core import (
    Curve, Digest, WorkBudget, _CryptoBase, _check, _check_encoding, _destination, _digest_id,
    _entropy_source, _native_error, _result, _room, _uint32, _verified,
)
from .identity import _ordered_parts


class DrbgMechanism(IntEnum):
    """Generator construction. HASH and HMAC take a digest. CTR takes an AES key size."""

    HASH = 1
    HMAC = 2
    CTR = 3


class EcPointOperation(IntEnum):
    """Select a point operation for Crypto.ec_point_work() before allocating a WorkBudget."""

    ADD = _Host.EC_POINT_ADD
    MULTIPLY = _Host.EC_POINT_MULTIPLY
    PUBLIC_KEY = _Host.EC_PUBLIC_KEY
    VALIDATE = _Host.EC_VALIDATE
    ECDH = _Host.EC_ECDH


class Drbg(_NativeSession):
    """Create with Crypto.drbg(). Close the generator before releasing its entropy source.

    os.fork() copies the generator state into the child. reseed(), fill() and
    generate_into() raise RuntimeError in any process other than the one that
    created the generator. Create a new generator in the child.
    """

    _protocol = "DRBG"
    _clear_operation = "drbg_clear"

    def __init__(self, crypto: "_CryptoBase", source: EntropySource, *config: Any) -> None:
        if not callable(source):
            raise TypeError("expected an entropy source")
        size = crypto._ops["drbg_size"]()
        alignment = crypto._ops["drbg_alignment"]()
        if not size or not alignment:
            raise NotImplementedError("DRBG is unavailable in this build")
        self._allocate(crypto._ops, size, alignment)

        self._process = os.getpid()
        self._entropy = _entropy_source(source, self._guard)
        try:
            self._call("drbg_instantiate", ffi.byref(self._entropy), *config)
        except BaseException:
            self._release()
            raise

    def _error(self, operation, status):
        if status == Status.ENTROPY:
            return RuntimeError("DRBG entropy source failed")
        return _native_error(status, operation)

    def _require_process(self):
        # A fork duplicates the working state, and both copies would repeat output.
        if os.getpid() != self._process:
            raise RuntimeError("DRBG state was inherited through fork; create a new generator")

    def reseed(self, additional: bytes = b"") -> None:
        """Request fresh entropy and mix in optional additional input."""
        self._require_process()
        self._call("drbg_reseed", ffi.byref(self._entropy), _Span.consume(additional))

    def generate_into(self, output: bytearray, *, prediction_resistance: bool = False,
                      additional: bytes = b"") -> None:
        """Generate at most 65536 bytes, requesting fresh entropy only if enabled at creation."""
        self._require_process()
        if type(prediction_resistance) is not bool:
            raise TypeError("expected a boolean prediction_resistance")
        buf = _destination(output, allow_empty=True)
        self._call("drbg_generate", ffi.byref(self._entropy), _Workspace(ffi.addressof(buf), len(buf)),
                   prediction_resistance, _Span.consume(additional))

    def fill(self, output: bytearray) -> None:
        """Fill a buffer in bounded requests without forcing a reseed or adding input."""
        self._require_process()
        buf = _destination(output, allow_empty=True)
        self._call("drbg_random", ffi.byref(self._entropy), _Workspace(ffi.addressof(buf), len(buf)))


def _pss_options(mgf_hash, salt_length):
    if not isinstance(mgf_hash, Digest) or type(salt_length) is not int:
        raise TypeError("expected a Digest and an integer salt length")
    if not 0 <= salt_length <= sys.maxsize:
        raise ValueError("invalid salt length")
    return mgf_hash, salt_length


class RsaOperation(IntEnum):
    """RSA operation for rsa_cost() and rsa_execute(). Use the same options for both calls."""

    VALIDATE = _Host.RSA_VALIDATE
    VALIDATE_CRT = _Host.RSA_VALIDATE_CRT
    DERIVE_CRT = _Host.RSA_DERIVE_CRT
    PRIVATE = _Host.RSA_PRIVATE
    SIGN_V15 = _Host.RSA_SIGN_V15
    SIGN_PSS = _Host.RSA_SIGN_PSS
    ENCRYPT = _Host.RSA_ENCRYPT
    DECRYPT = _Host.RSA_DECRYPT
    PADDING = _Host.RSA_PADDING


@dataclass(frozen=True)
class RsaOptions:
    """Use PADDING for the OAEP padding cost alone. Salt length is in bytes."""

    operation: RsaOperation
    hash: Optional[Digest] = None
    mgf: Optional[Digest] = None
    """Digest used by MGF1, which can differ from the message digest."""
    salt_length: int = 0
    """Exact salt length in bytes for PSS."""
    label: bytes = b""
    """OAEP label bytes. Use the same label during encryption and decryption."""
    attempts: int = 256
    any_odd: bool = False

    def _arguments(self, key):
        if not isinstance(self.operation, RsaOperation) or type(self.any_odd) is not bool:
            raise TypeError("expected an RSA operation and exponent policy")
        parts = _ordered_parts(key, 8)
        return (self.operation, parts, len(parts), 0 if self.hash is None else _digest_id(self.hash),
                0 if self.mgf is None else _digest_id(self.mgf), _uint32(self.salt_length),
                _Span.consume(self.label), _uint32(self.attempts))


class RsaKeyGeneration(_NativeSession):
    """Resumable RSA generation. Close the job to discard unfinished candidates."""

    _protocol = "RSA key generation"
    _clear_operation = "rsa_keygen_clear"
    _callback_stream = True

    def __init__(self, crypto: "_CryptoBase", bits: int, candidates: int, requests: int) -> None:
        if hasattr(self, "_storage"):
            raise RuntimeError("cannot replace an RSA generation job")
        bits = _uint32(bits)
        size = crypto._ops["rsa_keygen_size"](bits)
        if not size:
            raise NotImplementedError("unsupported RSA generation width")
        self._width = bits // 8
        self.step_work = crypto._ops["rsa_keygen_step_work"](bits)
        self._allocate(crypto._ops, size, 1)
        try:
            self._call("rsa_keygen_init", bits, _uint32(candidates), _uint32(requests))
        except BaseException:
            self._release()
            raise

    @staticmethod
    def _error(operation, status):
        return _native_error(status, operation)

    @property
    def output_size(self) -> int:
        """Bytes step_into() needs for all five components."""
        return 3 * self._width + 3

    def step(self, work: WorkBudget, *, entropy: EntropySource = os.urandom) -> Optional[tuple[bytes, ...]]:
        """Return n,e,d,p,q on completion or None when another step is needed."""
        with _temporary_output(self.output_size) as output:
            parts = self._step(work, entropy, output)
            return None if parts is None else tuple(
                ffi.string_at(ffi.addressof(output) + start, end - start) for start, end in parts)

    def step_into(self, work: WorkBudget, output: bytearray, *,
                  entropy: EntropySource = os.urandom) -> Optional[tuple[memoryview, ...]]:
        """Like step(), writing the components into output_size bytes of a caller buffer.

        The views of n,e,d,p,q borrow output. Wipe it after use. It is unchanged
        until the job completes.
        """
        buffer = _room(output, self.output_size)
        with _temporary_output(self.output_size) as scratch:
            parts = self._step(work, entropy, scratch)
            if parts is None:
                return None
            ffi.memmove(buffer, scratch, len(scratch))
        view = memoryview(output)
        return tuple(view[start:end] for start, end in parts)

    def _step(self, work, entropy, output):
        k = self._width
        source = _entropy_source(entropy, self._guard)
        with self._lock, work._lock:
            self._require_available()
            self._calling = True
            try:
                status = self._operations["rsa_keygen_step"](
                    ffi.byref(self._workspace), ffi.byref(source),
                    _Workspace(ffi.addressof(output), len(output)), ffi.byref(work._counter))
            finally:
                self._calling = False
            self._guard.raise_pending()
            if status == Status.IN_PROGRESS:
                return None
            _check(status, "RSA key generation")
            offsets = (0, k, k + 3, 2 * k + 3, 2 * k + 3 + k // 2, len(output))
            return tuple(zip(offsets, offsets[1:]))


@_strict_enums
class PreparedRsaPublicKey(_NativeSession):
    """Reuse a key and scratch across checks. Use a context manager or call close() to release them."""

    _protocol = "prepared RSA public key"
    _clear_operation = "rsa_prepared_clear"

    def __init__(self, crypto: "_CryptoBase", modulus: _BytesLike, exponent: _BytesLike) -> None:
        if hasattr(self, "_storage"):
            raise RuntimeError("cannot replace a prepared RSA key")
        n, e = _Span.consume(modulus), _Span.consume(exponent)
        size = crypto._ops["rsa_prepared_size"](n.length)
        alignment = crypto._ops["rsa_prepared_alignment"](n.length)
        if not size or not alignment:
            raise NotImplementedError("RSA preparation unavailable for this width")
        self._allocate(crypto._ops, size, alignment)
        try:
            self._call("rsa_prepare_public_key", n, e)
        except BaseException:
            self._release()
            raise

    def _error(self, operation, status):
        if status == Status.INVALID:
            return ValueError("invalid RSA public key")
        return _native_error(status, operation)

    @property
    def public_work(self) -> int:
        """Return public arithmetic work units per check. Padding costs are additional."""
        work = ffi.c_uint32()
        self._call("rsa_prepared_public_work", ffi.byref(work))
        return work.value

    def verify_v15(self, algorithm: Digest, digest: bytes, signature: bytes) -> bool:
        """Check a PKCS #1 v1.5 signature over a precomputed digest."""
        return self._call("rsa_verify_prepared", _Host.RSA_V15, _digest_id(algorithm), 0, 0,
                          _Span.consume(digest), _Span.consume(signature), allow_invalid=True)

    def verify_pss(self, algorithm: Digest, digest: bytes, signature: bytes, *,
                   mgf_hash: Digest, salt_length: int) -> bool:
        """Check a PSS signature with the protocol's MGF1 hash and salt length in bytes."""
        return self._call("rsa_verify_prepared", _Host.RSA_PSS, _digest_id(algorithm),
                          *_pss_options(mgf_hash, salt_length), _Span.consume(digest),
                          _Span.consume(signature), allow_invalid=True)


class ChallengeScheme(IntEnum):
    """Signature encoding expected for the proof of key possession."""

    ECDSA = _Native.SIGNATURE_ECDSA
    RSA_V15 = _Native.SIGNATURE_RSA_V15
    RSA_PSS = _Native.SIGNATURE_RSA_PSS


@_strict_enums
class KeyChallenge(_NativeSession):
    """One attempt to verify a proof under an already validated public key."""

    _clear_operation = "key_challenge_clear"
    _protocol = "key challenge"
    _callback_stream = True

    def __init__(self, crypto: "_CryptoBase", spki: bytes, scheme: ChallengeScheme, digest: Digest, work: WorkBudget, mgf_hash: Optional[Digest], salt_length: int, entropy: EntropySource) -> None:
        if hasattr(self, "_storage"):
            raise RuntimeError("cannot replace challenge storage")
        if not isinstance(scheme, ChallengeScheme) or not isinstance(work, WorkBudget):
            raise TypeError("expected ChallengeScheme and WorkBudget")
        if not callable(entropy):
            raise TypeError("expected a cryptographic entropy source")
        key = _Span.consume(spki)
        if not key.length:
            raise ValueError("expected SubjectPublicKeyInfo")
        size = crypto._ops["key_challenge_size"](key.length)
        alignment = crypto._ops["key_challenge_alignment"]()
        if not size or not alignment:
            raise NotImplementedError("key challenges unavailable")
        self._allocate(crypto._ops, size, alignment)
        try:
            source = _entropy_source(entropy, self._guard)
            output = _Span()
            mask = 0 if mgf_hash is None else _digest_id(mgf_hash)
            with work._lock:
                self._call("key_challenge_prepare", key, scheme, _digest_id(digest), mask,
                           _uint32(salt_length), ffi.byref(source), ffi.byref(work._counter),
                           ffi.byref(output))
            self._challenge = ffi.string_at(output.data, output.length)
        except BaseException:
            self.close()
            raise

    @staticmethod
    def _error(operation, status):
        if status == Status.INVALID:
            return ValueError("invalid challenge public key")
        return _native_error(status, operation)

    @property
    def challenge(self) -> bytes:
        """RSA encoded message or ECDSA digest for the signing operation."""
        with self._lock:
            self._require_available()
            return self._challenge

    def _release(self):
        self._challenge = b""
        super()._release()

    def verify(self, signature: bytes, work: WorkBudget) -> bool:
        """Consume one RSA or DER ECDSA signature and release this challenge."""
        with self._lock:
            self._require_available()
            try:
                if not isinstance(work, WorkBudget):
                    raise TypeError("expected WorkBudget")
                with work._lock:
                    return self._call("key_challenge_verify", _Span.consume(signature),
                                      ffi.byref(work._counter), allow_invalid=True)
            finally:
                self.close()


@_strict_enums
class _AsymmetricMethods(_CryptoBase):
    """Crypto methods for elliptic curves, RSA, key challenges and the DRBG."""

    def key_challenge(self, spki: bytes, scheme: ChallengeScheme, digest: Digest,
                      work: WorkBudget, *, mgf_hash: Optional[Digest] = None,
                      salt_length: int = 0, entropy: EntropySource = os.urandom) -> KeyChallenge:
        """Generate a fresh proof challenge. Use a context manager to clear abandoned attempts."""
        return KeyChallenge(self, spki, scheme, digest, work, mgf_hash, salt_length, entropy)

    def drbg(self, mechanism: DrbgMechanism = DrbgMechanism.HMAC, *, digest: Optional[Digest] = None,
             aes_key_bytes: Optional[int] = None, derivation_function: Optional[bool] = None,
             prediction_resistance: bool = False, entropy_bytes: int = 0, reseed_interval: int = 0,
             nonce: bytes = b"", personalization: bytes = b"", entropy: EntropySource = os.urandom) -> Drbg:
        """Create a deterministic random bit generator seeded from the OS by default.

        HASH and HMAC default to SHA-256. CTR defaults to a 32-byte AES key with
        the derivation function enabled. Supplying AES settings for a hash
        construction or a digest for CTR raises ValueError.

        A custom entropy(count) provider must return exactly count fresh bytes.
        Keep the provider alive for reseeds and close the generator after use.
        """
        if not isinstance(mechanism, DrbgMechanism) or type(prediction_resistance) is not bool:
            raise TypeError("expected a DRBG mechanism and boolean prediction_resistance")
        if mechanism == DrbgMechanism.CTR:
            if digest is not None:
                raise ValueError("CTR uses AES")
            key = 32 if aes_key_bytes is None else _unsigned(aes_key_bytes, 255)
            df = True if derivation_function is None else derivation_function
            if type(df) is not bool:
                raise TypeError("expected a boolean derivation_function")
            algorithm = 0
        else:
            if aes_key_bytes is not None or derivation_function is not None:
                raise ValueError("AES options require CTR")
            key, df = 0, False
            algorithm = Digest.SHA256 if digest is None else digest
            if not isinstance(algorithm, Digest):
                raise TypeError("expected a Digest")
        return Drbg(self, entropy, mechanism, algorithm, key, df, prediction_resistance,
                    _unsigned(entropy_bytes, ffi.c_size_t(-1).value), _unsigned(reseed_interval, (1 << 48)),
                    _Span.consume(nonce), _Span.consume(personalization))

    def _verify_digest(self, operation, size, alignment, parameters, *inputs):
        args = list(parameters)
        for value in inputs:
            args.extend(_input(value))
        if not size or not alignment:
            raise NotImplementedError("verification unavailable in this build")
        storage, workspace = _aligned_workspace(size, alignment)
        try:
            status = self._ops[operation](*args, ffi.byref(workspace))
            # INVALID includes malformed keys and signatures.
            return _verified(status, operation)
        finally:
            ffi.memset(storage, 0, ffi.sizeof(storage))

    def _ec_private(self, operation, curve, args, attempts, work, guard=None):
        if not isinstance(curve, Curve) or not isinstance(work, WorkBudget):
            raise TypeError("expected a Curve and WorkBudget")
        attempts = _unsigned(attempts, ffi.c_size_t(-1).value)
        with work._lock:
            status = self._ops[operation](curve, *args, attempts, ffi.byref(work._counter))
        if guard is not None:
            guard.raise_pending()
        if status == Status.INVALID:
            raise ValueError("invalid EC key")
        _check(status, operation)

    def ec_generate_key_pair_into(self, curve: Curve, private: bytearray, public: bytearray, *,
                                  work: WorkBudget, attempts: int = 64, entropy: EntropySource = os.urandom) -> None:
        """Write a big-endian private scalar and an uncompressed SEC 1 point.

        Use separate bytearrays for private and public. For an enabled curve,
        the point occupies ec_point_size(curve) bytes and the scalar occupies
        half that length rounded down. Keep both buffers exclusively owned
        during the call and clear the scalar after use.
        """
        if not callable(entropy):
            raise TypeError("expected a callable entropy source")
        scalar, point = _destination(private), _destination(public)
        guard = _CallbackGuard()
        source = _entropy_source(entropy, guard)
        args = (_buffer_view(scalar), _buffer_view(point), ffi.byref(source))
        self._ec_private("ec_generate_key_pair", curve, args, attempts, work, guard)

    def _sign_ecdsa(self, curve, private, public, digest, work, attempts, algorithm, entropy):
        key = _Span.consume(private)
        if not 0 < key.length <= 66:
            raise ValueError("invalid EC private key length")
        output = (ffi.c_uint8 * (2 * key.length))()
        args = (key, _Span.consume(public), _Span.consume(digest), _buffer_view(output))
        if entropy is None:
            if not isinstance(algorithm, Digest):
                raise TypeError("expected a Digest")
            self._ec_private("ecdsa_sign_digest", curve, (algorithm, *args), attempts, work)
        else:
            guard = _CallbackGuard()
            source = _entropy_source(entropy, guard)
            self._ec_private("ecdsa_sign_digest_external_random", curve, (*args, ffi.byref(source)),
                             attempts, work, guard)
        return bytes(output)

    def sign_ecdsa(self, curve: Curve, algorithm: Digest, private: _BytesLike, public: _BytesLike,
                   digest: _BytesLike, *, work: WorkBudget, attempts: int = 64) -> bytes:
        """Sign the digest using RFC 6979 and return the fixed-width r and s concatenated."""
        return self._sign_ecdsa(curve, private, public, digest, work, attempts, algorithm, None)

    def sign_ecdsa_random(self, curve: Curve, private: _BytesLike, public: _BytesLike,
                          digest: _BytesLike, *, work: WorkBudget, attempts: int = 64,
                          entropy: EntropySource = os.urandom) -> bytes:
        """Sign with a fresh nonce. The entropy source must supply fresh cryptographic bytes."""
        if not callable(entropy):
            raise TypeError("expected a callable entropy source")
        return self._sign_ecdsa(curve, private, public, digest, work, attempts, None, entropy)

    def ec_point_size(self, curve: Curve) -> int:
        """Return the uncompressed point length in bytes, or zero when unavailable."""
        if not isinstance(curve, Curve):
            raise TypeError("expected a Curve")
        return self._ops["ec_point_size"](curve)

    def ec_point_work(self, curve: Curve, operation: EcPointOperation) -> int:
        """Return the operation cost, or zero when unavailable."""
        if not isinstance(curve, Curve) or not isinstance(operation, EcPointOperation):
            raise TypeError("expected a Curve and an EcPointOperation")
        return self._ops["ec_point_work"](curve, operation)

    def _ec_point(self, curve, operation, first, second, work, destination=None):
        cost = self.ec_point_work(curve, operation)
        if not cost:
            raise NotImplementedError(f"{operation.name} unavailable for this curve")
        length = self.ec_point_size(curve)
        if operation == EcPointOperation.VALIDATE:
            length = 0
        elif operation == EcPointOperation.ECDH:
            length = (length - 1) // 2
        if work is None:
            work = WorkBudget(cost)
        if not isinstance(work, WorkBudget):
            raise TypeError("expected a WorkBudget")
        if destination is not None and ffi.sizeof(destination) < length:
            raise ValueError("destination too small for EC result")
        left, right = _Span.consume(first), _Span.consume(second)
        storage, workspace = _aligned_workspace(self._ops["ec_point_workspace_size"](curve),
                                                self._ops["ec_point_workspace_alignment"](curve))
        try:
            target = _temporary_output(length) if destination is None else nullcontext(destination)
            with target as output:
                with work._lock:
                    status = self._ops["ec_point"](curve, operation, left, right,
                                                   _buffer_view(output), ffi.byref(workspace),
                                                   ffi.byref(work._counter))
                if operation == EcPointOperation.VALIDATE:
                    return _verified(status, "EC public key validation")
                if status == Status.ARGUMENT:
                    raise ValueError("EC output overlaps an input")
                if status == Status.INVALID:
                    raise ValueError("invalid EC input or infinite result")
                if status == Status.LIMIT:
                    raise OverflowError("insufficient EC work")
                _check(status)
                return bytes(output) if destination is None else None
        finally:
            ffi.memset(storage, 0, ffi.sizeof(storage))

    def ec_point_add(self, curve: Curve, left: _BytesLike, right: _BytesLike, *,
                     work: Optional[WorkBudget] = None) -> bytes:
        """Add uncompressed SEC 1 points. An optional budget tracks charged arithmetic,
        including invalid points and infinite results. By default fund one operation.
        """
        return self._ec_point(curve, EcPointOperation.ADD, left, right, work)

    def ec_point_add_into(self, curve: Curve, left: _BytesLike, right: _BytesLike, output: bytearray,
                          *, work: Optional[WorkBudget] = None) -> None:
        """Write the sum into the first ec_point_size(curve) bytes of a separate buffer."""
        self._ec_point(curve, EcPointOperation.ADD, left, right, work, _destination(output))

    def ec_point_multiply(self, curve: Curve, scalar: _BytesLike, base: _BytesLike, *,
                          work: Optional[WorkBudget] = None) -> bytes:
        """Multiply an uncompressed point by a fixed-width big-endian scalar.
        An optional budget tracks charged arithmetic, including invalid operands.
        """
        return self._ec_point(curve, EcPointOperation.MULTIPLY, scalar, base, work)

    def ec_point_multiply_into(self, curve: Curve, scalar: _BytesLike, base: _BytesLike,
                               output: bytearray, *, work: Optional[WorkBudget] = None) -> None:
        """Write the product into the first ec_point_size(curve) bytes of a separate buffer."""
        self._ec_point(curve, EcPointOperation.MULTIPLY, scalar, base, work, _destination(output))

    def ec_public_key(self, curve: Curve, scalar: _BytesLike, *,
                      work: Optional[WorkBudget] = None) -> bytes:
        """Derive an uncompressed SEC 1 public key from a fixed-width big-endian scalar."""
        return self._ec_point(curve, EcPointOperation.PUBLIC_KEY, scalar, b"", work)

    def ec_public_key_into(self, curve: Curve, scalar: _BytesLike, output: bytearray, *,
                           work: Optional[WorkBudget] = None) -> None:
        """Write ec_point_size(curve) bytes into a separate public key buffer."""
        self._ec_point(curve, EcPointOperation.PUBLIC_KEY, scalar, b"", work, _destination(output))

    def ec_validate_public_key(self, curve: Curve, public_key: _BytesLike, *,
                               work: Optional[WorkBudget] = None) -> bool:
        """Check the uncompressed encoding and curve membership. Authenticate the peer separately."""
        return self._ec_point(curve, EcPointOperation.VALIDATE, public_key, b"", work)

    def ecdh(self, curve: Curve, scalar: _BytesLike, peer_public_key: _BytesLike, *,
             work: Optional[WorkBudget] = None) -> bytes:
        """Return the fixed-width shared X coordinate for the protocol's key derivation step."""
        return self._ec_point(curve, EcPointOperation.ECDH, scalar, peer_public_key, work)

    def ecdh_into(self, curve: Curve, scalar: _BytesLike, peer_public_key: _BytesLike,
                  output: bytearray, *, work: Optional[WorkBudget] = None) -> None:
        """Write (ec_point_size(curve) - 1) // 2 shared secret bytes into a separate buffer."""
        self._ec_point(curve, EcPointOperation.ECDH, scalar, peer_public_key, work, _destination(output))

    def verify_ecdsa(self, curve: Curve, public_key: bytes, digest: bytes,
                     signature: bytes) -> bool:
        """Verify a precomputed digest against an uncompressed SEC 1 public key.

        Supply fixed-width big-endian r followed by s. For a DER signature,
        decode it with der_ecdsa_signature() and left-pad each magnitude to the
        curve width. An invalid key or signature returns False. Establish trust
        in the supplied public key separately.
        """
        if not isinstance(curve, Curve):
            raise TypeError("expected a Curve")
        return self._verify_digest("ecdsa_verify", self._ops["ecdsa_workspace_size"](curve),
                                   self._ops["ecdsa_workspace_alignment"](curve), (curve,),
                                   public_key, digest, signature)

    def begin_rsa_keygen(self, bits: int, *, candidates: int, requests: int) -> RsaKeyGeneration:
        """Start a resumable RSA generator for a modulus width in bits.

        The candidate and entropy request limits span the entire operation.
        Call step() with a work allowance and check for None before consuming the
        key components. Use a with block to clear unfinished state.
        """
        return RsaKeyGeneration(self, bits, candidates, requests)

    def rsa_cost(self, options: RsaOptions, key: Sequence[bytes]) -> int:
        """Work units for the key, scheme, label and randomness limits."""
        cost = ffi.c_uint32()
        _check_encoding(self._ops["rsa_cost"](*options._arguments(key), ffi.byref(cost)), "RSA cost")
        return cost.value

    def rsa_execute(self, options: RsaOptions, key: Sequence[bytes], data: bytes,
                    work: WorkBudget, *, entropy: EntropySource = os.urandom) -> bytes:
        """Run the selected RSA operation against a shared work allowance.

        Pass unsigned big-endian components in n, e order for public operations.
        For private keys append d, p, q and, when required, dP, dQ, qInv. Size
        the work allowance with rsa_cost() using the same options and components.

        Validation returns empty bytes on success. DERIVE_CRT returns the three
        fixed-width CRT components concatenated in order. Invalid encodings raise
        ValueError and a work limit raises OverflowError.
        """
        return self._rsa_execute(options, key, data, work, entropy, None)

    def rsa_execute_into(self, options: RsaOptions, key: Sequence[_BytesLike], data: _BytesLike,
                         work: WorkBudget, output: bytearray, *, entropy: EntropySource = os.urandom) -> int:
        """Like rsa_execute(), writing the result into output and returning its length.

        Size output for the modulus, or three half-width values for DERIVE_CRT.
        A failed operation leaves it unchanged.
        """
        return self._rsa_execute(options, key, data, work, entropy, output)

    def _rsa_execute(self, options, key, data, work, entropy, destination):
        args = options._arguments(key)
        width = args[1][0].length if args[2] else 0
        if width > 512:
            raise NotImplementedError("RSA width exceeds 4096 bits")
        if options.operation in (RsaOperation.VALIDATE, RsaOperation.VALIDATE_CRT):
            width = 0
        elif options.operation == RsaOperation.DERIVE_CRT:
            width = 3 * (width // 2)
        length = ffi.c_size_t()
        guard = _CallbackGuard()
        source = _entropy_source(entropy, guard)
        target = None if destination is None else _room(destination, width)
        with _temporary_output(width) as output, work._lock:
            status = self._ops["rsa_execute"](
                *args, options.any_odd, _Span.consume(data), _Workspace(ffi.addressof(output), width),
                ffi.byref(length), ffi.byref(source), ffi.byref(work._counter))
            guard.raise_pending()
            _check_encoding(status, "RSA")
            return _result(output, length.value, target)

    def rsa_modulus_supported(self, bits: int) -> bool:
        """Check a modulus width in bits. Each operation also has its own build settings."""
        supported = ffi.c_uint32()
        _check(self._ops["rsa_modulus_supported"](_unsigned(bits, sys.maxsize),
                                                  ffi.byref(supported)), "RSA modulus check")
        return bool(supported.value)

    def rsa_exponent_in_fips_range(self, exponent: bytes) -> bool:
        """Check an unsigned big-endian exponent against FIPS 186-5 A.1.1."""
        accepted = ffi.c_uint32()
        _check(self._ops["rsa_exponent_in_fips_range"](_Span.consume(exponent),
                                                       ffi.byref(accepted)), "RSA exponent check")
        return bool(accepted.value)

    def rsa_raw_public(self, modulus: bytes, exponent: bytes, representative: bytes) -> bytes:
        """Apply the public operation to a modulus-width integer. Use verify_rsa_* for signatures."""
        key = _Span.consume(modulus)
        public_exponent = _Span.consume(exponent)
        value = _Span.consume(representative)
        size = self._ops["rsa_public_workspace_size"](key.length)
        alignment = self._ops["rsa_public_workspace_alignment"](key.length)
        if not size or not alignment:
            raise NotImplementedError("raw RSA public operation unavailable for this width")
        output = (ffi.c_uint8 * key.length)()
        storage, workspace = _aligned_workspace(size, alignment)
        try:
            status = self._ops["rsa_raw_public"](key, public_exponent, value, output, key.length,
                                                ffi.byref(workspace))
            if status == Status.INVALID:
                raise ValueError("invalid RSA key or representative")
            _check(status, "raw RSA public operation")
            return bytes(output)
        finally:
            ffi.memset(storage, 0, ffi.sizeof(storage))

    def _encode_rsa(self, scheme, algorithm, digest, modulus_length, mgf, salt):
        algorithm = _digest_id(algorithm)
        if type(modulus_length) is not int:
            raise TypeError("expected an integer modulus length")
        length = _unsigned(modulus_length, sys.maxsize // 8)
        if not self.rsa_modulus_supported(length * 8):
            raise NotImplementedError("unsupported RSA modulus length")
        output = (ffi.c_uint8 * length)()
        status = self._ops["rsa_encode_digest"](scheme, algorithm, mgf, _Span.consume(digest),
                                                _Span.consume(salt), output, length)
        _check_encoding(status, "RSA signature")
        return bytes(output)

    def encode_rsa_v15(self, algorithm: Digest, digest: bytes, modulus_length: int) -> bytes:
        """Encode a digest for PKCS #1 v1.5. Supply the modulus length in bytes."""
        return self._encode_rsa(_Host.RSA_V15, algorithm, digest, modulus_length, 0, b"")

    def encode_rsa_pss(self, algorithm: Digest, digest: bytes, modulus_length: int, *,
                       mgf_hash: Digest, salt: bytes) -> bytes:
        """Encode PSS with caller-supplied salt. Supply the modulus length in bytes."""
        return self._encode_rsa(_Host.RSA_PSS, algorithm, digest, modulus_length,
                                _digest_id(mgf_hash), salt)

    def prepare_rsa_public_key(self, modulus: _BytesLike, exponent: _BytesLike) -> PreparedRsaPublicKey:
        """Copy minimal unsigned big-endian key components. Keep both stable during this call."""
        return PreparedRsaPublicKey(self, modulus, exponent)

    def _verify_rsa(self, scheme, algorithm, modulus, exponent, digest, signature, mgf, salt):
        algorithm = _digest_id(algorithm)
        length = _input(modulus)[1]
        size = self._ops["rsa_workspace_size"](scheme, length)
        alignment = self._ops["rsa_workspace_alignment"](scheme, length)
        return self._verify_digest("rsa_verify_digest", size, alignment,
                                   (scheme, algorithm, mgf, salt), modulus, exponent, digest, signature)

    def verify_rsa_v15(self, algorithm: Digest, modulus: bytes, exponent: bytes,
                       digest: bytes, signature: bytes) -> bool:
        """Verify a PKCS #1 v1.5 digest using minimal unsigned big-endian key components.

        Raises NotImplementedError for a modulus size the library build lacks,
        such as 8192 bits without TC_RSA_ENABLE_VERIFY_8192.
        """
        return self._verify_rsa(_Host.RSA_V15, algorithm, modulus, exponent, digest, signature, 0, 0)

    def verify_rsa_pss(self, algorithm: Digest, modulus: bytes, exponent: bytes, digest: bytes,
                       signature: bytes, *, mgf_hash: Digest, salt_length: int) -> bool:
        """Verify a PSS digest with the protocol's MGF1 hash and exact salt length in bytes.

        Raises NotImplementedError for a modulus size the library build lacks,
        such as 8192 bits without TC_RSA_ENABLE_VERIFY_8192.
        """
        return self._verify_rsa(_Host.RSA_PSS, algorithm, modulus, exponent, digest, signature,
                                *_pss_options(mgf_hash, salt_length))

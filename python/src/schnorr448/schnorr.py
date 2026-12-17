"""Hedged deterministic SHA-256 Schnorr signatures over Decaf448 (32-byte digests)."""

from __future__ import annotations

import ctypes
from typing import Any

from . import _ffi as ffi
from .decaf448 import ELEMENT_LEN, SCALAR_LEN, Element, Scalar
from .error import InvalidSignatureError, from_proto_status
from .keys import PUBLIC_KEY_LEN, PublicKey, SecretKey
from .util import (
    BytesLike,
    decode_hex,
    fmt_hex_lower,
    fmt_hex_upper,
    require_bytes_like,
    zeroize,
)

SIGNATURE_LEN: int = ffi.SCHNORR448_SIG_LEN
DIGEST_LEN: int = ffi.SCHNORR448_DIGEST_LEN
AUX_RAND_LEN: int = ffi.SCHNORR448_AUX_RAND_LEN

Digest = bytes
AuxRand = bytes


class Signature:
    """Canonical 112-byte Schnorr signature ``(R || s)`` over Decaf448."""

    __slots__ = ("_raw",)

    def __init__(self, _raw: ffi.schnorr448_sig_t) -> None:
        if not isinstance(_raw, ffi.schnorr448_sig_t):
            raise TypeError(
                "use Signature.from_bytes(), Signature.from_components(), or Signature.from_hex()"
            )
        self._raw = _raw

    @classmethod
    def _from_raw_copy(cls, raw: ffi.schnorr448_sig_t) -> Signature:
        return cls(ffi.schnorr448_sig_t.from_buffer_copy(raw))

    @classmethod
    def from_bytes(cls, data: BytesLike) -> Signature:
        """Validate and construct a canonical 112-byte ``(R || s)`` Schnorr signature."""
        mv = require_bytes_like(data, SIGNATURE_LEN)
        r = ffi.decaf448_element_t.from_buffer_copy(mv[:ELEMENT_LEN])
        s = ffi.decaf448_scalar_t.from_buffer_copy(mv[ELEMENT_LEN:])
        r_ok = ffi.decaf448_element_validate(ctypes.byref(r)) == ffi.DECAF448_OK
        s_ok = ffi.decaf448_scalar_validate(ctypes.byref(s)) == ffi.DECAF448_OK
        if not r_ok or not s_ok:
            raise InvalidSignatureError()
        return cls(ffi.schnorr448_sig_t.from_buffer_copy(mv))

    from_slice = from_bytes

    @classmethod
    def from_components(cls, r: BytesLike, s: BytesLike) -> Signature:
        """Construct a signature from raw 56-byte ``R`` and ``s`` components."""
        mv_r = require_bytes_like(r, ELEMENT_LEN)
        mv_s = require_bytes_like(s, SCALAR_LEN)
        combined = bytearray(SIGNATURE_LEN)
        combined[:ELEMENT_LEN] = mv_r
        combined[ELEMENT_LEN:] = mv_s
        return cls.from_bytes(combined)

    @classmethod
    def from_hex(cls, s: str) -> Signature:
        """Validate and construct a signature from a 224-character hex string."""
        return cls.from_bytes(decode_hex(s, SIGNATURE_LEN, wipe_on_err=False))

    from_str = from_hex

    def to_bytes(self) -> bytes:
        """Return the canonical 112-byte ``(R || s)`` signature encoding."""
        return bytes(self._raw.bytes)

    def to_hex(self, upper: bool = False) -> str:
        """Return the canonical 224-character hexadecimal encoding."""
        return fmt_hex_upper(self._raw.bytes) if upper else fmt_hex_lower(self._raw.bytes)

    def r_bytes(self) -> bytes:
        """Return the 56-byte canonical nonce commitment ``R`` (``bytes[0:56]``)."""
        return bytes(self._raw.bytes)[:ELEMENT_LEN]

    def s_bytes(self) -> bytes:
        """Return the 56-byte canonical response scalar ``s`` (``bytes[56:112]``)."""
        return bytes(self._raw.bytes)[ELEMENT_LEN:]

    def r_element(self) -> Element:
        """Return the nonce commitment ``R`` as a validated Decaf448 ``Element``."""
        return Element(ffi.decaf448_element_t.from_buffer_copy(self.r_bytes()))

    def s_scalar(self) -> Scalar:
        """Return the response scalar ``s`` as a validated ``Scalar``."""
        return Scalar(ffi.decaf448_scalar_t.from_buffer_copy(self.s_bytes()))

    def __copy__(self) -> Signature:
        return Signature._from_raw_copy(self._raw)

    def __deepcopy__(self, memo: dict[int, Any]) -> Signature:
        return Signature._from_raw_copy(self._raw)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Signature):
            return NotImplemented
        return self.to_bytes() == other.to_bytes()

    def __lt__(self, other: Signature) -> bool:
        if not isinstance(other, Signature):
            return NotImplemented
        return self.to_bytes() < other.to_bytes()

    def __le__(self, other: Signature) -> bool:
        if not isinstance(other, Signature):
            return NotImplemented
        return self.to_bytes() <= other.to_bytes()

    def __gt__(self, other: Signature) -> bool:
        if not isinstance(other, Signature):
            return NotImplemented
        return self.to_bytes() > other.to_bytes()

    def __ge__(self, other: Signature) -> bool:
        if not isinstance(other, Signature):
            return NotImplemented
        return self.to_bytes() >= other.to_bytes()

    def __hash__(self) -> int:
        return hash(self.to_bytes())

    def __bytes__(self) -> bytes:
        return self.to_bytes()

    def __str__(self) -> str:
        return self.to_hex(upper=False)

    def __repr__(self) -> str:
        return f"Signature({self})"

    def __format__(self, format_spec: str) -> str:
        if format_spec in ("", "s", "x"):
            return self.to_hex(upper=False)
        if format_spec == "X":
            return self.to_hex(upper=True)
        return super().__format__(format_spec)


def _sign_seckey_raw(
    sk_raw: ffi.decaf448_seckey_t,
    digest: BytesLike,
    aux_rand: BytesLike | None = None,
) -> Signature:
    mv_digest = require_bytes_like(digest, DIGEST_LEN)
    raw_digest = ffi.schnorr448_digest_t.from_buffer_copy(mv_digest)

    raw_aux: ffi.schnorr448_aux_rand_t | None = None
    if aux_rand is not None:
        mv_aux = require_bytes_like(aux_rand, AUX_RAND_LEN)
        raw_aux = ffi.schnorr448_aux_rand_t.from_buffer_copy(mv_aux)

    out_sig = ffi.schnorr448_sig_t()
    try:
        rc = ffi.schnorr448_sign(
            ctypes.byref(out_sig),
            ctypes.byref(sk_raw),
            ctypes.byref(raw_digest),
            ctypes.byref(raw_aux) if raw_aux is not None else None,
        )
    finally:
        if raw_aux is not None:
            zeroize(raw_aux)

    if rc != ffi.SCHNORR448_OK:
        raise from_proto_status(rc, key_is_public=False)
    return Signature(out_sig)


def sign(
    sk: SecretKey,
    digest: BytesLike,
    aux_rand: BytesLike | None = None,
) -> Signature:
    """Produce a 112-byte hedged deterministic Schnorr ``Signature`` over ``digest``."""
    if not isinstance(sk, SecretKey):
        raise TypeError(f"expected SecretKey, got {type(sk).__name__}")
    return _sign_seckey_raw(sk._raw, digest, aux_rand)


def verify(pk: PublicKey, digest: BytesLike, sig: Signature) -> None:
    """Strictly verify a 112-byte ``(R || s)`` Schnorr ``Signature`` over ``digest``."""
    if not isinstance(pk, PublicKey):
        raise TypeError(f"expected PublicKey, got {type(pk).__name__}")
    if not isinstance(sig, Signature):
        raise TypeError(f"expected Signature, got {type(sig).__name__}")
    mv_digest = require_bytes_like(digest, DIGEST_LEN)
    raw_digest = ffi.schnorr448_digest_t.from_buffer_copy(mv_digest)
    rc = ffi.schnorr448_verify(
        ctypes.byref(pk._raw),
        ctypes.byref(raw_digest),
        ctypes.byref(sig._raw),
    )
    if rc != ffi.SCHNORR448_OK:
        raise from_proto_status(rc, key_is_public=True)


def verify_raw(pk: BytesLike, digest: BytesLike, sig: BytesLike) -> None:
    """Verify raw unparsed public key (56 B) and signature (112 B) bytes in one C call."""
    mv_pk = require_bytes_like(pk, PUBLIC_KEY_LEN)
    mv_digest = require_bytes_like(digest, DIGEST_LEN)
    mv_sig = require_bytes_like(sig, SIGNATURE_LEN)

    raw_pk = ffi.decaf448_pubkey_t.from_buffer_copy(mv_pk)
    raw_digest = ffi.schnorr448_digest_t.from_buffer_copy(mv_digest)
    raw_sig = ffi.schnorr448_sig_t.from_buffer_copy(mv_sig)

    rc = ffi.schnorr448_verify(
        ctypes.byref(raw_pk),
        ctypes.byref(raw_digest),
        ctypes.byref(raw_sig),
    )
    if rc != ffi.SCHNORR448_OK:
        raise from_proto_status(rc, key_is_public=True)


__all__ = [
    "AUX_RAND_LEN",
    "DIGEST_LEN",
    "SIGNATURE_LEN",
    "AuxRand",
    "Digest",
    "Signature",
    "sign",
    "verify",
    "verify_raw",
]

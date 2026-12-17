"""Decaf448 secret keys, public keys, keypairs, and homomorphic additive tweaks."""

from __future__ import annotations

import ctypes
from typing import TYPE_CHECKING, Any
import weakref

from . import _ffi as ffi
from .decaf448 import Element, Scalar
from .error import (
    DerivationFailedError,
    InvalidPublicKeyError,
    InvalidSecretKeyError,
    InvalidTweakError,
    from_proto_status,
)
from .util import (
    BytesLike,
    ct_eq,
    decode_hex,
    fmt_hex_lower,
    fmt_hex_upper,
    require_bytes_like,
    zeroize,
)

if TYPE_CHECKING:
    from .schnorr import Signature

SECRET_KEY_LEN: int = ffi.DECAF448_SCALAR_LEN
PUBLIC_KEY_LEN: int = ffi.DECAF448_PUBKEY_LEN
TWEAK_LEN: int = ffi.DECAF448_SCALAR_LEN


class Tweak:
    """Canonical 56-byte additive tweak scalar in ``[0, l - 1]``.

    Unlike ``SecretKey``, a ``Tweak`` may equal ``0`` (identity no-op tweak).
    Secret tweak bytes are automatically wiped via ``decaf448_zeroize`` on
    garbage collection or context-manager exit, and ``__repr__`` redacts the value.
    """

    __slots__ = ("_raw", "_finalizer", "__weakref__")

    def __init__(self, _raw: ffi.decaf448_tweak_t) -> None:
        if not isinstance(_raw, ffi.decaf448_tweak_t):
            raise TypeError(
                "use Tweak.zero(), Tweak.from_bytes(), Tweak.from_wide_bytes(), "
                "Tweak.from_scalar(), or Tweak.from_hex()"
            )
        self._raw = _raw
        self._finalizer = weakref.finalize(self, zeroize, self._raw)

    @classmethod
    def _from_raw_copy(cls, raw: ffi.decaf448_tweak_t) -> Tweak:
        return cls(ffi.decaf448_tweak_t.from_buffer_copy(raw))

    @classmethod
    def zero(cls) -> Tweak:
        """Return the zero tweak (``0``), which leaves keys unchanged under tweaking."""
        return cls(ffi.decaf448_tweak_t())

    @classmethod
    def from_bytes(cls, data: BytesLike) -> Tweak:
        """Validate and construct a canonical tweak in ``[0, l - 1]`` from 56 bytes."""
        mv = require_bytes_like(data, TWEAK_LEN)
        raw = ffi.decaf448_tweak_t.from_buffer_copy(mv)
        as_scalar = ffi.decaf448_scalar_t.from_buffer_copy(raw)
        try:
            rc = ffi.decaf448_scalar_validate(ctypes.byref(as_scalar))
        finally:
            zeroize(as_scalar)
        if rc != ffi.DECAF448_OK:
            zeroize(raw)
            raise InvalidTweakError()
        return cls(raw)

    from_slice = from_bytes

    @classmethod
    def from_wide_bytes(cls, wide: BytesLike) -> Tweak:
        """Derive a canonical tweak by reducing 112 little-endian bytes modulo ``l``."""
        with Scalar.from_wide_bytes(wide) as scalar:
            return cls.from_scalar(scalar)

    @classmethod
    def from_scalar(cls, scalar: Scalar) -> Tweak:
        """Convert a canonical ``Scalar`` into a ``Tweak``."""
        if not isinstance(scalar, Scalar):
            raise TypeError(f"expected Scalar, got {type(scalar).__name__}")
        return cls(ffi.decaf448_tweak_t.from_buffer_copy(scalar._raw))

    @classmethod
    def from_hex(cls, s: str) -> Tweak:
        """Parse a canonical 56-byte tweak from a 112-character hex string."""
        buf = decode_hex(s, TWEAK_LEN, wipe_on_err=True)
        try:
            return cls.from_bytes(buf)
        finally:
            zeroize(buf)

    from_str = from_hex

    def to_scalar(self) -> Scalar:
        """Convert this ``Tweak`` into a ``Scalar``."""
        return Scalar(ffi.decaf448_scalar_t.from_buffer_copy(self._raw))

    def to_bytes(self) -> bytes:
        """Return a copy of the canonical 56-byte little-endian tweak encoding."""
        return bytes(self._raw.bytes)

    def zeroize(self) -> None:
        """Explicitly overwrite internal tweak bytes with zeros."""
        zeroize(self._raw)

    def clone(self) -> Tweak:
        """Return an independent copy with its own zeroizing buffer."""
        return Tweak._from_raw_copy(self._raw)

    def __copy__(self) -> Tweak:
        return self.clone()

    def __deepcopy__(self, memo: dict[int, Any]) -> Tweak:
        return self.clone()

    def __enter__(self) -> Tweak:
        return self

    def __exit__(self, exc_type: object, exc_val: object, exc_tb: object) -> None:
        self.zeroize()

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Tweak):
            return NotImplemented
        return ct_eq(self._raw.bytes, other._raw.bytes)

    def __repr__(self) -> str:
        return "Tweak([REDACTED])"

    def __str__(self) -> str:
        return "Tweak([REDACTED])"


class SecretKey:
    """Canonical 56-byte Decaf448 secret key encoding a non-zero scalar in ``[1, l - 1]``.

    Key material is automatically wiped via ``decaf448_zeroize`` on garbage collection
    or context-manager exit, compared in constant time, and redacted in ``__repr__``.
    """

    __slots__ = ("_raw", "_finalizer", "__weakref__")

    def __init__(self, _raw: ffi.decaf448_seckey_t) -> None:
        if not isinstance(_raw, ffi.decaf448_seckey_t):
            raise TypeError(
                "use SecretKey.from_bytes(), SecretKey.from_scalar(), or SecretKey.from_hex()"
            )
        self._raw = _raw
        self._finalizer = weakref.finalize(self, zeroize, self._raw)

    @classmethod
    def _from_raw_copy(cls, raw: ffi.decaf448_seckey_t) -> SecretKey:
        return cls(ffi.decaf448_seckey_t.from_buffer_copy(raw))

    @classmethod
    def from_bytes(cls, data: BytesLike) -> SecretKey:
        """Validate and construct a secret key from 56 little-endian bytes."""
        mv = require_bytes_like(data, SECRET_KEY_LEN)
        raw = ffi.decaf448_seckey_t.from_buffer_copy(mv)
        rc = ffi.decaf448_seckey_validate(ctypes.byref(raw))
        if rc != ffi.DECAF448_OK:
            zeroize(raw)
            raise InvalidSecretKeyError()
        return cls(raw)

    from_slice = from_bytes

    @classmethod
    def from_scalar(cls, scalar: Scalar) -> SecretKey:
        """Construct a ``SecretKey`` from a non-zero ``Scalar``."""
        if not isinstance(scalar, Scalar):
            raise TypeError(f"expected Scalar, got {type(scalar).__name__}")
        raw = ffi.decaf448_seckey_t.from_buffer_copy(scalar._raw)
        rc = ffi.decaf448_seckey_validate(ctypes.byref(raw))
        if rc != ffi.DECAF448_OK:
            zeroize(raw)
            raise InvalidSecretKeyError()
        return cls(raw)

    @classmethod
    def from_hex(cls, s: str) -> SecretKey:
        """Parse a canonical 56-byte secret key from a 112-character hex string."""
        buf = decode_hex(s, SECRET_KEY_LEN, wipe_on_err=True)
        try:
            return cls.from_bytes(buf)
        finally:
            zeroize(buf)

    from_str = from_hex

    def to_scalar(self) -> Scalar:
        """Return this secret key as a canonical ``Scalar``."""
        return Scalar(ffi.decaf448_scalar_t.from_buffer_copy(self._raw))

    def to_bytes(self) -> bytes:
        """Return a copy of the 56-byte little-endian secret key encoding."""
        return bytes(self._raw.bytes)

    def public_key(self) -> PublicKey:
        """Derive the corresponding canonical Decaf448 ``PublicKey`` (``self * G``)."""
        return PublicKey.from_secret_key(self)

    def keypair(self) -> Keypair:
        """Bundle this secret key together with its precomputed ``PublicKey``."""
        return Keypair.from_secret_key(self)

    def tweak_add(self, tweak: Tweak) -> SecretKey:
        """Compute the additively tweaked secret key ``(self + tweak) mod l``."""
        if not isinstance(tweak, Tweak):
            raise TypeError(f"expected Tweak, got {type(tweak).__name__}")
        out = ffi.decaf448_seckey_t()
        rc = ffi.decaf448_seckey_tweak_add(
            ctypes.byref(out), ctypes.byref(self._raw), ctypes.byref(tweak._raw)
        )
        if rc != ffi.DECAF448_OK:
            zeroize(out)
            if rc == ffi.DECAF448_ERR_INVALID_KEY:
                raise DerivationFailedError()
            raise from_proto_status(rc, key_is_public=False)
        return SecretKey(out)

    def sign(
        self, digest: BytesLike, aux_rand: BytesLike | None = None
    ) -> Signature:
        """Sign a 32-byte pre-hashed ``digest`` using hedged deterministic Schnorr signing."""
        from . import schnorr as _schnorr

        return _schnorr.sign(self, digest, aux_rand)

    def sign_deterministic(self, digest: BytesLike) -> Signature:
        """Sign a 32-byte ``digest`` deterministically (``aux_rand=None``)."""
        return self.sign(digest, None)

    def sign_hedged(self, digest: BytesLike, aux_rand: BytesLike) -> Signature:
        """Sign a 32-byte ``digest`` hedged with 32 bytes of ``aux_rand``."""
        if aux_rand is None:
            raise TypeError("aux_rand must not be None for sign_hedged")
        return self.sign(digest, aux_rand)

    def zeroize(self) -> None:
        """Explicitly overwrite internal secret key bytes with zeros."""
        zeroize(self._raw)

    def clone(self) -> SecretKey:
        """Return an independent copy with its own zeroizing buffer."""
        return SecretKey._from_raw_copy(self._raw)

    def __copy__(self) -> SecretKey:
        return self.clone()

    def __deepcopy__(self, memo: dict[int, Any]) -> SecretKey:
        return self.clone()

    def __enter__(self) -> SecretKey:
        return self

    def __exit__(self, exc_type: object, exc_val: object, exc_tb: object) -> None:
        self.zeroize()

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, SecretKey):
            return NotImplemented
        return ct_eq(self._raw.bytes, other._raw.bytes)

    def __repr__(self) -> str:
        return "SecretKey([REDACTED])"

    def __str__(self) -> str:
        return "SecretKey([REDACTED])"


class PublicKey:
    """Canonical 56-byte RFC 9496 Decaf448 public key encoding a non-identity element."""

    __slots__ = ("_raw",)

    def __init__(self, _raw: ffi.decaf448_pubkey_t) -> None:
        if not isinstance(_raw, ffi.decaf448_pubkey_t):
            raise TypeError(
                "use PublicKey.from_secret_key(), PublicKey.from_bytes(), "
                "PublicKey.from_element(), or PublicKey.from_hex()"
            )
        self._raw = _raw

    @classmethod
    def _from_raw_copy(cls, raw: ffi.decaf448_pubkey_t) -> PublicKey:
        return cls(ffi.decaf448_pubkey_t.from_buffer_copy(raw))

    @classmethod
    def from_secret_key(cls, sk: SecretKey) -> PublicKey:
        """Derive the canonical public key ``sk * G`` corresponding to ``sk``."""
        if not isinstance(sk, SecretKey):
            raise TypeError(f"expected SecretKey, got {type(sk).__name__}")
        out = ffi.decaf448_pubkey_t()
        rc = ffi.decaf448_pubkey_from_seckey(ctypes.byref(out), ctypes.byref(sk._raw))
        if rc != ffi.DECAF448_OK:
            raise from_proto_status(rc, key_is_public=False)
        return cls(out)

    @classmethod
    def from_bytes(cls, data: BytesLike) -> PublicKey:
        """Validate and construct a public key from 56 canonical RFC 9496 bytes."""
        mv = require_bytes_like(data, PUBLIC_KEY_LEN)
        raw = ffi.decaf448_pubkey_t.from_buffer_copy(mv)
        rc = ffi.decaf448_pubkey_validate(ctypes.byref(raw))
        if rc != ffi.DECAF448_OK:
            raise InvalidPublicKeyError()
        return cls(raw)

    from_slice = from_bytes

    @classmethod
    def from_hex(cls, s: str) -> PublicKey:
        """Validate and construct a public key from a 112-character hex string."""
        return cls.from_bytes(decode_hex(s, PUBLIC_KEY_LEN, wipe_on_err=False))

    from_str = from_hex

    @classmethod
    def try_from_element(cls, elem: Element) -> PublicKey:
        """Convert a non-identity ``Element`` into a ``PublicKey``."""
        if not isinstance(elem, Element):
            raise TypeError(f"expected Element, got {type(elem).__name__}")
        raw = ffi.decaf448_pubkey_t.from_buffer_copy(elem._raw)
        rc = ffi.decaf448_pubkey_validate(ctypes.byref(raw))
        if rc != ffi.DECAF448_OK:
            raise InvalidPublicKeyError()
        return cls(raw)

    from_element = try_from_element

    def to_element(self) -> Element:
        """Convert this public key into its underlying Decaf448 group ``Element``."""
        return Element(ffi.decaf448_element_t.from_buffer_copy(self._raw))

    def to_bytes(self) -> bytes:
        """Return the canonical 56-byte RFC 9496 public key encoding."""
        return bytes(self._raw.bytes)

    def to_hex(self, upper: bool = False) -> str:
        """Return the canonical 112-character hexadecimal encoding."""
        return fmt_hex_upper(self._raw.bytes) if upper else fmt_hex_lower(self._raw.bytes)

    def tweak_add(self, tweak: Tweak) -> PublicKey:
        """Compute the additively tweaked public key ``self + tweak * G``."""
        if not isinstance(tweak, Tweak):
            raise TypeError(f"expected Tweak, got {type(tweak).__name__}")
        out = ffi.decaf448_pubkey_t()
        rc = ffi.decaf448_pubkey_tweak_add(
            ctypes.byref(out), ctypes.byref(self._raw), ctypes.byref(tweak._raw)
        )
        if rc != ffi.DECAF448_OK:
            if rc == ffi.DECAF448_ERR_INVALID_KEY:
                raise DerivationFailedError()
            raise from_proto_status(rc, key_is_public=True)
        return PublicKey(out)

    def verify(self, digest: BytesLike, signature: Signature) -> None:
        """Strictly verify a 112-byte Schnorr ``Signature`` over a 32-byte ``digest``."""
        from . import schnorr as _schnorr

        _schnorr.verify(self, digest, signature)

    def __copy__(self) -> PublicKey:
        return PublicKey._from_raw_copy(self._raw)

    def __deepcopy__(self, memo: dict[int, Any]) -> PublicKey:
        return PublicKey._from_raw_copy(self._raw)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, PublicKey):
            return NotImplemented
        return self.to_bytes() == other.to_bytes()

    def __lt__(self, other: PublicKey) -> bool:
        if not isinstance(other, PublicKey):
            return NotImplemented
        return self.to_bytes() < other.to_bytes()

    def __le__(self, other: PublicKey) -> bool:
        if not isinstance(other, PublicKey):
            return NotImplemented
        return self.to_bytes() <= other.to_bytes()

    def __gt__(self, other: PublicKey) -> bool:
        if not isinstance(other, PublicKey):
            return NotImplemented
        return self.to_bytes() > other.to_bytes()

    def __ge__(self, other: PublicKey) -> bool:
        if not isinstance(other, PublicKey):
            return NotImplemented
        return self.to_bytes() >= other.to_bytes()

    def __hash__(self) -> int:
        return hash(self.to_bytes())

    def __bytes__(self) -> bytes:
        return self.to_bytes()

    def __str__(self) -> str:
        return self.to_hex(upper=False)

    def __repr__(self) -> str:
        return f"PublicKey({self})"

    def __format__(self, format_spec: str) -> str:
        if format_spec in ("", "s", "x"):
            return self.to_hex(upper=False)
        if format_spec == "X":
            return self.to_hex(upper=True)
        return super().__format__(format_spec)


class Keypair:
    """Paired Decaf448 ``SecretKey`` and precomputed ``PublicKey``."""

    __slots__ = ("_secret", "_public", "__weakref__")

    def __init__(self, secret: SecretKey, public: PublicKey) -> None:
        if not isinstance(secret, SecretKey) or not isinstance(public, PublicKey):
            raise TypeError(
                "use Keypair.from_secret_key(), Keypair.from_bytes(), or Keypair.from_hex()"
            )
        self._secret = secret
        self._public = public

    @classmethod
    def from_secret_key(cls, secret: SecretKey) -> Keypair:
        """Construct a keypair from a validated ``SecretKey``."""
        if not isinstance(secret, SecretKey):
            raise TypeError(f"expected SecretKey, got {type(secret).__name__}")
        cloned = secret.clone()
        return cls(cloned, cloned.public_key())

    @classmethod
    def from_bytes(cls, data: BytesLike) -> Keypair:
        """Validate 56 secret key bytes and derive the paired ``PublicKey``."""
        sk = SecretKey.from_bytes(data)
        return cls(sk, sk.public_key())

    from_slice = from_bytes

    @classmethod
    def from_hex(cls, s: str) -> Keypair:
        """Parse a 112-character hex secret key and derive the paired ``PublicKey``."""
        sk = SecretKey.from_hex(s)
        return cls(sk, sk.public_key())

    from_str = from_hex

    def secret_key(self) -> SecretKey:
        """Return the ``SecretKey``."""
        return self._secret

    def public_key(self) -> PublicKey:
        """Return the ``PublicKey``."""
        return self._public

    def tweak_add(self, tweak: Tweak) -> Keypair:
        """Additively tweak the keypair by ``tweak``."""
        tweaked_sk = self._secret.tweak_add(tweak)
        return Keypair(tweaked_sk, tweaked_sk.public_key())

    def sign(
        self, digest: BytesLike, aux_rand: BytesLike | None = None
    ) -> Signature:
        """Sign a 32-byte ``digest`` with optional 32-byte ``aux_rand``."""
        return self._secret.sign(digest, aux_rand)

    def sign_deterministic(self, digest: BytesLike) -> Signature:
        """Sign a 32-byte ``digest`` deterministically (``aux_rand=None``)."""
        return self._secret.sign_deterministic(digest)

    def sign_hedged(self, digest: BytesLike, aux_rand: BytesLike) -> Signature:
        """Sign a 32-byte ``digest`` hedged with ``aux_rand``."""
        return self._secret.sign_hedged(digest, aux_rand)

    def verify(self, digest: BytesLike, signature: Signature) -> None:
        """Verify a Schnorr ``signature`` over ``digest`` against this keypair."""
        self._public.verify(digest, signature)

    def zeroize(self) -> None:
        """Explicitly zeroize the underlying secret key."""
        self._secret.zeroize()

    def clone(self) -> Keypair:
        """Return an independent copy with its own zeroizing secret key."""
        return Keypair.from_secret_key(self._secret)

    def __copy__(self) -> Keypair:
        return self.clone()

    def __deepcopy__(self, memo: dict[int, Any]) -> Keypair:
        return self.clone()

    def __enter__(self) -> Keypair:
        return self

    def __exit__(self, exc_type: object, exc_val: object, exc_tb: object) -> None:
        self.zeroize()

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Keypair):
            return NotImplemented
        sk_eq = self._secret == other._secret
        pk_eq = self._public == other._public
        return bool(sk_eq and pk_eq)

    def __repr__(self) -> str:
        return f"Keypair(secret={self._secret!r}, public={self._public!r})"


__all__ = [
    "PUBLIC_KEY_LEN",
    "SECRET_KEY_LEN",
    "TWEAK_LEN",
    "Keypair",
    "PublicKey",
    "SecretKey",
    "Tweak",
]

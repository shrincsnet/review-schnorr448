"""HMAC-SHA256 BIP-32-like hierarchical key derivation over Decaf448."""

from __future__ import annotations

import ctypes
from typing import Any, Iterable, Tuple, Union, overload
import weakref

from . import _ffi as ffi
from .error import (
    InvalidChildIndexError,
    InvalidSecretKeyError,
    from_proto_status,
)
from .keys import (
    PUBLIC_KEY_LEN,
    SECRET_KEY_LEN,
    TWEAK_LEN,
    PublicKey,
    SecretKey,
    Tweak,
)
from .schnorr import Signature, _sign_seckey_raw
from .util import (
    BytesLike,
    ct_eq,
    decode_hex,
    fmt_hex_lower,
    fmt_hex_upper,
    require_bytes_like,
    zeroize,
)

CHAIN_CODE_LEN: int = ffi.SCHNORR448_CHAINCODE_LEN
EXTENDED_KEY_LEN: int = SECRET_KEY_LEN + CHAIN_CODE_LEN
MIN_SEED_LEN: int = 16
HARDENED_BIT: int = ffi.SCHNORR448_HARDENED_BIT

_U32_MAX: int = 0xFFFF_FFFF


class ChainCode:
    """32-byte HMAC-SHA256 chain code bound to an extended key."""

    __slots__ = ("_raw",)

    def __init__(self, _raw: ffi.schnorr448_chaincode_t) -> None:
        if not isinstance(_raw, ffi.schnorr448_chaincode_t):
            raise TypeError("use ChainCode.from_bytes() or ChainCode.from_hex()")
        self._raw = _raw

    @classmethod
    def _from_raw_copy(cls, raw: ffi.schnorr448_chaincode_t) -> ChainCode:
        return cls(ffi.schnorr448_chaincode_t.from_buffer_copy(raw))

    @classmethod
    def from_bytes(cls, data: BytesLike) -> ChainCode:
        """Construct a chain code from 32 bytes."""
        mv = require_bytes_like(data, CHAIN_CODE_LEN)
        return cls(ffi.schnorr448_chaincode_t.from_buffer_copy(mv))

    from_slice = from_bytes

    @classmethod
    def from_hex(cls, s: str) -> ChainCode:
        """Construct a chain code from a 64-character hex string."""
        return cls.from_bytes(decode_hex(s, CHAIN_CODE_LEN, wipe_on_err=False))

    from_str = from_hex

    def to_bytes(self) -> bytes:
        """Return the 32-byte chain code."""
        return bytes(self._raw.bytes)

    def to_hex(self, upper: bool = False) -> str:
        """Return the 64-character hexadecimal encoding."""
        return fmt_hex_upper(self._raw.bytes) if upper else fmt_hex_lower(self._raw.bytes)

    def __copy__(self) -> ChainCode:
        return ChainCode._from_raw_copy(self._raw)

    def __deepcopy__(self, memo: dict[int, Any]) -> ChainCode:
        return ChainCode._from_raw_copy(self._raw)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, ChainCode):
            return NotImplemented
        return self.to_bytes() == other.to_bytes()

    def __lt__(self, other: ChainCode) -> bool:
        if not isinstance(other, ChainCode):
            return NotImplemented
        return self.to_bytes() < other.to_bytes()

    def __le__(self, other: ChainCode) -> bool:
        if not isinstance(other, ChainCode):
            return NotImplemented
        return self.to_bytes() <= other.to_bytes()

    def __gt__(self, other: ChainCode) -> bool:
        if not isinstance(other, ChainCode):
            return NotImplemented
        return self.to_bytes() > other.to_bytes()

    def __ge__(self, other: ChainCode) -> bool:
        if not isinstance(other, ChainCode):
            return NotImplemented
        return self.to_bytes() >= other.to_bytes()

    def __hash__(self) -> int:
        return hash(self.to_bytes())

    def __bytes__(self) -> bytes:
        return self.to_bytes()

    def __str__(self) -> str:
        return self.to_hex(upper=False)

    def __repr__(self) -> str:
        return f"ChainCode({self})"

    def __format__(self, format_spec: str) -> str:
        if format_spec in ("", "s", "x"):
            return self.to_hex(upper=False)
        if format_spec == "X":
            return self.to_hex(upper=True)
        return super().__format__(format_spec)


class ChildIndex:
    """BIP-32 child derivation index (normal ``0..2^31`` or hardened ``2^31..2^32``)."""

    __slots__ = ("_raw",)

    def __init__(self, _raw: int) -> None:
        if isinstance(_raw, bool) or not isinstance(_raw, int) or _raw < 0 or _raw > _U32_MAX:
            raise InvalidChildIndexError()
        self._raw = _raw

    @classmethod
    def normal(cls, index: int) -> ChildIndex:
        """Construct a non-hardened child index in ``0..0x8000_0000``."""
        if isinstance(index, bool) or not isinstance(index, int) or index < 0 or index >= HARDENED_BIT:
            raise InvalidChildIndexError()
        return cls(index)

    @classmethod
    def hardened(cls, index: int) -> ChildIndex:
        """Construct a hardened child index (``HARDENED_BIT | index``) for ``index`` in ``0..0x8000_0000``."""
        if isinstance(index, bool) or not isinstance(index, int) or index < 0 or index >= HARDENED_BIT:
            raise InvalidChildIndexError()
        return cls(HARDENED_BIT | index)

    @classmethod
    def from_raw(cls, raw: int) -> ChildIndex:
        """Wrap a raw 32-bit BIP-32 index (``>= 0x8000_0000`` is hardened)."""
        return cls(raw)

    @classmethod
    def parse(cls, s: str) -> ChildIndex:
        """Parse a BIP-32 child index segment such as ``\"7\"``, ``\"44'\"``, ``\"44h\"``, or ``\"44H\"``."""
        if not isinstance(s, str) or not s:
            raise InvalidChildIndexError()
        if s.endswith(("'", "h", "H")):
            digits = s[:-1]
            is_hardened = True
        else:
            digits = s
            is_hardened = False

        if not digits or not digits.isascii() or not digits.isdigit():
            raise InvalidChildIndexError()

        value = int(digits, 10)
        return cls.hardened(value) if is_hardened else cls.normal(value)

    from_str = parse

    def to_raw(self) -> int:
        """Return the raw 32-bit BIP-32 index (including ``HARDENED_BIT`` if hardened)."""
        return self._raw

    def index(self) -> int:
        """Return the 31-bit index value with ``HARDENED_BIT`` cleared."""
        return self._raw & (~HARDENED_BIT & _U32_MAX)

    def is_hardened(self) -> bool:
        """Return True if this child index is hardened (``>= 0x8000_0000``)."""
        return (self._raw & HARDENED_BIT) != 0

    def is_normal(self) -> bool:
        """Return True if this child index is non-hardened (``< 0x8000_0000``)."""
        return not self.is_hardened()

    def __int__(self) -> int:
        return self._raw

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, ChildIndex):
            return NotImplemented
        return self._raw == other._raw

    def __lt__(self, other: ChildIndex) -> bool:
        if not isinstance(other, ChildIndex):
            return NotImplemented
        return self._raw < other._raw

    def __le__(self, other: ChildIndex) -> bool:
        if not isinstance(other, ChildIndex):
            return NotImplemented
        return self._raw <= other._raw

    def __gt__(self, other: ChildIndex) -> bool:
        if not isinstance(other, ChildIndex):
            return NotImplemented
        return self._raw > other._raw

    def __ge__(self, other: ChildIndex) -> bool:
        if not isinstance(other, ChildIndex):
            return NotImplemented
        return self._raw >= other._raw

    def __hash__(self) -> int:
        return hash(self._raw)

    def __str__(self) -> str:
        return f"{self.index()}'" if self.is_hardened() else f"{self.index()}"

    def __repr__(self) -> str:
        return f"ChildIndex({self._raw:#x})"


ChildIndexLike = Union[ChildIndex, int]


def _coerce_child_index(index: ChildIndexLike) -> ChildIndex:
    if isinstance(index, ChildIndex):
        return index
    return ChildIndex.from_raw(index)


def _validate_and_strip_path_prefix(path: str) -> str | None:
    if not isinstance(path, str) or not path:
        raise InvalidChildIndexError()
    if path in ("m", "M"):
        return None
    if path.startswith(("m/", "M/")):
        rest = path[2:]
        if not rest:
            raise InvalidChildIndexError()
        return rest
    return path


class ExtendedSecretKey:
    """Extended private key (``xprv``: 56-byte ``SecretKey`` + 32-byte ``ChainCode`` = 88 B).

    Both the secret key and chain code are wiped via ``decaf448_zeroize`` on
    garbage collection or context-manager exit, compared in constant time, and
    redacted in ``__repr__``.
    """

    __slots__ = ("_raw", "_finalizer", "__weakref__")

    def __init__(self, _raw: ffi.schnorr448_xprv_t) -> None:
        if not isinstance(_raw, ffi.schnorr448_xprv_t):
            raise TypeError(
                "use ExtendedSecretKey.master_from_seed(), ExtendedSecretKey.from_parts(), "
                "ExtendedSecretKey.from_bytes(), or ExtendedSecretKey.from_hex()"
            )
        self._raw = _raw
        self._finalizer = weakref.finalize(self, zeroize, self._raw)

    @classmethod
    def _from_raw_copy(cls, raw: ffi.schnorr448_xprv_t) -> ExtendedSecretKey:
        return cls(ffi.schnorr448_xprv_t.from_buffer_copy(raw))

    @classmethod
    def master_from_seed(cls, seed: BytesLike) -> ExtendedSecretKey:
        """Derive a master extended secret key from ``seed`` (``len(seed) >= 16``)."""
        mv = require_bytes_like(seed)
        out = ffi.schnorr448_xprv_t()
        if mv.nbytes == 0:
            dummy = (ctypes.c_uint8 * 1)(0)
            rc = ffi.schnorr448_bip32_master_from_seed(ctypes.byref(out), dummy, 0)
        else:
            seed_buf = (ctypes.c_uint8 * mv.nbytes).from_buffer_copy(mv)
            try:
                rc = ffi.schnorr448_bip32_master_from_seed(
                    ctypes.byref(out), seed_buf, mv.nbytes
                )
            finally:
                zeroize(seed_buf)

        if rc != ffi.SCHNORR448_OK:
            zeroize(out)
            raise from_proto_status(rc, key_is_public=False)
        return cls(out)

    @classmethod
    def from_parts(cls, seckey: SecretKey, chain_code: ChainCode) -> ExtendedSecretKey:
        """Combine a validated ``SecretKey`` and ``ChainCode`` into an ``ExtendedSecretKey``."""
        if not isinstance(seckey, SecretKey):
            raise TypeError(f"expected SecretKey, got {type(seckey).__name__}")
        if not isinstance(chain_code, ChainCode):
            raise TypeError(f"expected ChainCode, got {type(chain_code).__name__}")
        raw = ffi.schnorr448_xprv_t(
            seckey=ffi.decaf448_seckey_t.from_buffer_copy(seckey._raw),
            chain_code=ffi.schnorr448_chaincode_t.from_buffer_copy(chain_code._raw),
        )
        return cls(raw)

    @classmethod
    def from_bytes(cls, data: BytesLike) -> ExtendedSecretKey:
        """Parse an 88-byte serialized extended secret key (``seckey[56] || chain_code[32]``)."""
        mv = require_bytes_like(data, EXTENDED_KEY_LEN)
        raw = ffi.schnorr448_xprv_t.from_buffer_copy(mv)
        rc = ffi.decaf448_seckey_validate(ctypes.byref(raw.seckey))
        if rc != ffi.DECAF448_OK:
            zeroize(raw)
            raise InvalidSecretKeyError()
        return cls(raw)

    from_slice = from_bytes

    @classmethod
    def from_hex(cls, s: str) -> ExtendedSecretKey:
        """Parse an 88-byte extended secret key from a 176-character hex string."""
        buf = decode_hex(s, EXTENDED_KEY_LEN, wipe_on_err=True)
        try:
            return cls.from_bytes(buf)
        finally:
            zeroize(buf)

    from_str = from_hex

    def to_bytes(self) -> bytes:
        """Serialize this extended secret key into 88 bytes (``seckey[56] || chain_code[32]``)."""
        return bytes(self._raw)

    def secret_key(self) -> SecretKey:
        """Return an independent ``SecretKey`` for this extended key."""
        return SecretKey._from_raw_copy(self._raw.seckey)

    def secret_key_bytes(self) -> bytes:
        """Return the 56-byte secret key encoding."""
        return bytes(self._raw.seckey.bytes)

    def chain_code(self) -> ChainCode:
        """Return the 32-byte ``ChainCode``."""
        return ChainCode._from_raw_copy(self._raw.chain_code)

    def public_key(self) -> PublicKey:
        """Derive the standalone ``PublicKey`` corresponding to this extended secret key."""
        return self.to_extended_public().public_key()

    def to_extended_public(self) -> ExtendedPublicKey:
        """Derive the ``ExtendedPublicKey`` (``xpub``) corresponding to this extended secret key."""
        return ExtendedPublicKey.from_extended_secret(self)

    def derive_child(self, index: ChildIndexLike) -> ExtendedSecretKey:
        """Derive a hardened or non-hardened child ``ExtendedSecretKey`` at ``index``."""
        idx = _coerce_child_index(index)
        out = ffi.schnorr448_xprv_t()
        rc = ffi.schnorr448_bip32_derive_xprv(
            ctypes.byref(out), ctypes.byref(self._raw), idx.to_raw()
        )
        if rc != ffi.SCHNORR448_OK:
            zeroize(out)
            raise from_proto_status(rc, key_is_public=False)
        return ExtendedSecretKey(out)

    def derive_path(self, path: Iterable[ChildIndexLike]) -> ExtendedSecretKey:
        """Iteratively derive a descendant ``ExtendedSecretKey`` along ``path``."""
        current = self.clone()
        try:
            for step in path:
                nxt = current.derive_child(step)
                current.zeroize()
                current = nxt
            return current
        except BaseException:
            current.zeroize()
            raise

    def derive_path_str(self, path: str) -> ExtendedSecretKey:
        """Derive a descendant ``ExtendedSecretKey`` along a BIP-32 path string."""
        rest = _validate_and_strip_path_prefix(path)
        if rest is None:
            return self.clone()
        current = self.clone()
        try:
            for segment in rest.split("/"):
                idx = ChildIndex.parse(segment)
                nxt = current.derive_child(idx)
                current.zeroize()
                current = nxt
            return current
        except BaseException:
            current.zeroize()
            raise

    def sign(
        self, digest: BytesLike, aux_rand: BytesLike | None = None
    ) -> Signature:
        """Sign a 32-byte ``digest`` with this extended key's secret key."""
        return _sign_seckey_raw(self._raw.seckey, digest, aux_rand)

    def sign_deterministic(self, digest: BytesLike) -> Signature:
        """Sign a 32-byte ``digest`` deterministically (``aux_rand=None``)."""
        return self.sign(digest, None)

    def sign_hedged(self, digest: BytesLike, aux_rand: BytesLike) -> Signature:
        """Sign a 32-byte ``digest`` hedged with ``aux_rand``."""
        if aux_rand is None:
            raise TypeError("aux_rand must not be None for sign_hedged")
        return self.sign(digest, aux_rand)

    def zeroize(self) -> None:
        """Explicitly overwrite internal secret key and chain code with zeros."""
        zeroize(self._raw)

    def clone(self) -> ExtendedSecretKey:
        """Return an independent copy with its own zeroizing buffer."""
        return ExtendedSecretKey._from_raw_copy(self._raw)

    def __copy__(self) -> ExtendedSecretKey:
        return self.clone()

    def __deepcopy__(self, memo: dict[int, Any]) -> ExtendedSecretKey:
        return self.clone()

    def __enter__(self) -> ExtendedSecretKey:
        return self

    def __exit__(self, exc_type: object, exc_val: object, exc_tb: object) -> None:
        self.zeroize()

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, ExtendedSecretKey):
            return NotImplemented
        sk_eq = ct_eq(self._raw.seckey.bytes, other._raw.seckey.bytes)
        cc_eq = ct_eq(self._raw.chain_code.bytes, other._raw.chain_code.bytes)
        return bool(sk_eq & cc_eq)

    def __repr__(self) -> str:
        return "ExtendedSecretKey([REDACTED])"

    def __str__(self) -> str:
        return "ExtendedSecretKey([REDACTED])"


Xprv = ExtendedSecretKey


class ExtendedPublicKey:
    """Extended public key (``xpub``: 56-byte ``PublicKey`` + 32-byte ``ChainCode`` = 88 B)."""

    __slots__ = ("_raw",)

    def __init__(self, _raw: ffi.schnorr448_xpub_t) -> None:
        if not isinstance(_raw, ffi.schnorr448_xpub_t):
            raise TypeError(
                "use ExtendedPublicKey.from_extended_secret(), ExtendedPublicKey.from_parts(), "
                "ExtendedPublicKey.from_bytes(), or ExtendedPublicKey.from_hex()"
            )
        self._raw = _raw

    @classmethod
    def _from_raw_copy(cls, raw: ffi.schnorr448_xpub_t) -> ExtendedPublicKey:
        return cls(ffi.schnorr448_xpub_t.from_buffer_copy(raw))

    @classmethod
    def from_extended_secret(cls, xprv: ExtendedSecretKey) -> ExtendedPublicKey:
        """Derive the extended public key corresponding to ``xprv``."""
        if not isinstance(xprv, ExtendedSecretKey):
            raise TypeError(f"expected ExtendedSecretKey, got {type(xprv).__name__}")
        out = ffi.schnorr448_xpub_t()
        rc = ffi.schnorr448_bip32_xpub_from_xprv(
            ctypes.byref(out), ctypes.byref(xprv._raw)
        )
        if rc != ffi.SCHNORR448_OK:
            raise from_proto_status(rc, key_is_public=False)
        return cls(out)

    @classmethod
    def from_parts(cls, pubkey: PublicKey, chain_code: ChainCode) -> ExtendedPublicKey:
        """Combine a validated ``PublicKey`` and ``ChainCode`` into an ``ExtendedPublicKey``."""
        if not isinstance(pubkey, PublicKey):
            raise TypeError(f"expected PublicKey, got {type(pubkey).__name__}")
        if not isinstance(chain_code, ChainCode):
            raise TypeError(f"expected ChainCode, got {type(chain_code).__name__}")
        raw = ffi.schnorr448_xpub_t(
            pubkey=ffi.decaf448_pubkey_t.from_buffer_copy(pubkey._raw),
            chain_code=ffi.schnorr448_chaincode_t.from_buffer_copy(chain_code._raw),
        )
        return cls(raw)

    @classmethod
    def from_bytes(cls, data: BytesLike) -> ExtendedPublicKey:
        """Parse an 88-byte serialized extended public key (``pubkey[56] || chain_code[32]``)."""
        mv = require_bytes_like(data, EXTENDED_KEY_LEN)
        pk = PublicKey.from_bytes(mv[:PUBLIC_KEY_LEN])
        cc = ChainCode.from_bytes(mv[PUBLIC_KEY_LEN:])
        return cls.from_parts(pk, cc)

    from_slice = from_bytes

    @classmethod
    def from_hex(cls, s: str) -> ExtendedPublicKey:
        """Parse an 88-byte extended public key from a 176-character hex string."""
        return cls.from_bytes(decode_hex(s, EXTENDED_KEY_LEN, wipe_on_err=False))

    from_str = from_hex

    def to_bytes(self) -> bytes:
        """Serialize this extended public key into 88 bytes (``pubkey[56] || chain_code[32]``)."""
        return bytes(self._raw)

    def to_hex(self, upper: bool = False) -> str:
        """Return the 176-character hexadecimal encoding."""
        raw = self.to_bytes()
        return raw.hex().upper() if upper else raw.hex()

    def public_key(self) -> PublicKey:
        """Return the 56-byte ``PublicKey``."""
        return PublicKey._from_raw_copy(self._raw.pubkey)

    def public_key_bytes(self) -> bytes:
        """Return the canonical 56-byte public key encoding."""
        return bytes(self._raw.pubkey.bytes)

    def chain_code(self) -> ChainCode:
        """Return the 32-byte ``ChainCode``."""
        return ChainCode._from_raw_copy(self._raw.chain_code)

    def derive_child(self, index: ChildIndexLike) -> ExtendedPublicKey:
        """Derive a non-hardened child ``ExtendedPublicKey`` at ``index``."""
        idx = _coerce_child_index(index)
        out = ffi.schnorr448_xpub_t()
        rc = ffi.schnorr448_bip32_derive_xpub(
            ctypes.byref(out), ctypes.byref(self._raw), idx.to_raw()
        )
        if rc != ffi.SCHNORR448_OK:
            raise from_proto_status(rc, key_is_public=True)
        return ExtendedPublicKey(out)

    def derive_child_with_tweak(
        self, index: ChildIndexLike
    ) -> Tuple[ExtendedPublicKey, Tweak]:
        """Derive a non-hardened child ``ExtendedPublicKey`` and its additive ``Tweak``."""
        idx = _coerce_child_index(index)
        out_xpub = ffi.schnorr448_xpub_t()
        out_tweak = ffi.decaf448_tweak_t()
        rc = ffi.schnorr448_bip32_derive_xpub_tweak(
            ctypes.byref(out_xpub),
            ctypes.byref(out_tweak),
            ctypes.byref(self._raw),
            idx.to_raw(),
        )
        if rc != ffi.SCHNORR448_OK:
            zeroize(out_tweak)
            raise from_proto_status(rc, key_is_public=True)
        return ExtendedPublicKey(out_xpub), Tweak(out_tweak)

    def derive_path(self, path: Iterable[ChildIndexLike]) -> ExtendedPublicKey:
        """Iteratively derive a descendant ``ExtendedPublicKey`` along ``path``."""
        current = ExtendedPublicKey._from_raw_copy(self._raw)
        for step in path:
            current = current.derive_child(step)
        return current

    def derive_path_str(self, path: str) -> ExtendedPublicKey:
        """Derive a descendant ``ExtendedPublicKey`` along a non-hardened BIP-32 path string."""
        rest = _validate_and_strip_path_prefix(path)
        if rest is None:
            return ExtendedPublicKey._from_raw_copy(self._raw)
        current = ExtendedPublicKey._from_raw_copy(self._raw)
        for segment in rest.split("/"):
            idx = ChildIndex.parse(segment)
            current = current.derive_child(idx)
        return current

    def verify(self, digest: BytesLike, signature: Signature) -> None:
        """Verify a Schnorr ``signature`` over ``digest`` against this extended public key."""
        self.public_key().verify(digest, signature)

    def __copy__(self) -> ExtendedPublicKey:
        return ExtendedPublicKey._from_raw_copy(self._raw)

    def __deepcopy__(self, memo: dict[int, Any]) -> ExtendedPublicKey:
        return ExtendedPublicKey._from_raw_copy(self._raw)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, ExtendedPublicKey):
            return NotImplemented
        return self.to_bytes() == other.to_bytes()

    def __lt__(self, other: ExtendedPublicKey) -> bool:
        if not isinstance(other, ExtendedPublicKey):
            return NotImplemented
        return self.to_bytes() < other.to_bytes()

    def __le__(self, other: ExtendedPublicKey) -> bool:
        if not isinstance(other, ExtendedPublicKey):
            return NotImplemented
        return self.to_bytes() <= other.to_bytes()

    def __gt__(self, other: ExtendedPublicKey) -> bool:
        if not isinstance(other, ExtendedPublicKey):
            return NotImplemented
        return self.to_bytes() > other.to_bytes()

    def __ge__(self, other: ExtendedPublicKey) -> bool:
        if not isinstance(other, ExtendedPublicKey):
            return NotImplemented
        return self.to_bytes() >= other.to_bytes()

    def __hash__(self) -> int:
        return hash(self.to_bytes())

    def __bytes__(self) -> bytes:
        return self.to_bytes()

    def __str__(self) -> str:
        return self.to_hex(upper=False)

    def __repr__(self) -> str:
        return (
            f"ExtendedPublicKey(pubkey={self.public_key()!r}, "
            f"chain_code={self.chain_code()!r})"
        )

    def __format__(self, format_spec: str) -> str:
        if format_spec in ("", "s", "x"):
            return self.to_hex(upper=False)
        if format_spec == "X":
            return self.to_hex(upper=True)
        return super().__format__(format_spec)


Xpub = ExtendedPublicKey


def master_from_seed(seed: BytesLike) -> ExtendedSecretKey:
    """Derive a master ``ExtendedSecretKey`` from ``seed`` (``len(seed) >= 16``)."""
    return ExtendedSecretKey.master_from_seed(seed)


def to_extended_public(xprv: ExtendedSecretKey) -> ExtendedPublicKey:
    """Extract the ``ExtendedPublicKey`` corresponding to ``xprv``."""
    return xprv.to_extended_public()


def derive_child_secret(
    parent: ExtendedSecretKey, index: ChildIndexLike
) -> ExtendedSecretKey:
    """Derive a hardened or non-hardened child ``ExtendedSecretKey`` from ``parent``."""
    return parent.derive_child(index)


def derive_child_public(
    parent: ExtendedPublicKey, index: ChildIndexLike
) -> ExtendedPublicKey:
    """Derive a non-hardened child ``ExtendedPublicKey`` from ``parent``."""
    return parent.derive_child(index)


def derive_child_public_with_tweak(
    parent: ExtendedPublicKey, index: ChildIndexLike
) -> Tuple[ExtendedPublicKey, Tweak]:
    """Derive a non-hardened child ``ExtendedPublicKey`` and its additive ``Tweak``."""
    return parent.derive_child_with_tweak(index)


@overload
def derive_path(
    key: ExtendedSecretKey, path: Iterable[ChildIndexLike]
) -> ExtendedSecretKey: ...


@overload
def derive_path(
    key: ExtendedPublicKey, path: Iterable[ChildIndexLike]
) -> ExtendedPublicKey: ...


def derive_path(
    key: Union[ExtendedSecretKey, ExtendedPublicKey],
    path: Iterable[ChildIndexLike],
) -> Union[ExtendedSecretKey, ExtendedPublicKey]:
    """Iteratively derive a descendant extended key along ``path``."""
    if not isinstance(key, (ExtendedSecretKey, ExtendedPublicKey)):
        raise TypeError(
            f"expected ExtendedSecretKey or ExtendedPublicKey, got {type(key).__name__}"
        )
    return key.derive_path(path)


@overload
def derive_path_str(key: ExtendedSecretKey, path: str) -> ExtendedSecretKey: ...


@overload
def derive_path_str(key: ExtendedPublicKey, path: str) -> ExtendedPublicKey: ...


def derive_path_str(
    key: Union[ExtendedSecretKey, ExtendedPublicKey], path: str
) -> Union[ExtendedSecretKey, ExtendedPublicKey]:
    """Derive a descendant extended key along a BIP-32 path string."""
    if not isinstance(key, (ExtendedSecretKey, ExtendedPublicKey)):
        raise TypeError(
            f"expected ExtendedSecretKey or ExtendedPublicKey, got {type(key).__name__}"
        )
    return key.derive_path_str(path)


__all__ = [
    "CHAIN_CODE_LEN",
    "EXTENDED_KEY_LEN",
    "HARDENED_BIT",
    "MIN_SEED_LEN",
    "ChainCode",
    "ChildIndex",
    "ExtendedPublicKey",
    "ExtendedSecretKey",
    "Xprv",
    "Xpub",
    "derive_child_public",
    "derive_child_public_with_tweak",
    "derive_child_secret",
    "derive_path",
    "derive_path_str",
    "master_from_seed",
    "to_extended_public",
]

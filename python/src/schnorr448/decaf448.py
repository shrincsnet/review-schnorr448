"""Safe Python wrappers for the underlying RFC 9496 Decaf448 scalar and group primitives."""

from __future__ import annotations

import ctypes
from typing import Any, overload
import weakref

from . import _ffi as ffi
from .error import InvalidElementError, InvalidScalarError
from .util import (
    BytesLike,
    ct_eq,
    decode_hex,
    fmt_hex_lower,
    fmt_hex_upper,
    require_bytes_like,
    zeroize,
)

SCALAR_LEN: int = ffi.DECAF448_SCALAR_LEN
WIDE_SCALAR_LEN: int = ffi.DECAF448_WIDE_SCALAR_LEN
ELEMENT_LEN: int = ffi.DECAF448_ELEMENT_LEN

_ZERO_SCALAR_BYTES = bytes(SCALAR_LEN)


class Scalar:
    """Canonical scalar in ``Z_l`` (``[0, l - 1]``).

    Secret scalar bytes are automatically wiped via ``decaf448_zeroize`` on
    garbage collection or context-manager exit, and ``__repr__`` redacts the value.
    """

    __slots__ = ("_raw", "_finalizer", "__weakref__")

    def __init__(self, _raw: ffi.decaf448_scalar_t) -> None:
        if not isinstance(_raw, ffi.decaf448_scalar_t):
            raise TypeError(
                "use Scalar.zero(), Scalar.one(), Scalar.from_bytes(), "
                "Scalar.from_wide_bytes(), or Scalar.from_hex()"
            )
        self._raw = _raw
        self._finalizer = weakref.finalize(self, zeroize, self._raw)

    @classmethod
    def _from_raw_copy(cls, raw: ffi.decaf448_scalar_t) -> Scalar:
        return cls(ffi.decaf448_scalar_t.from_buffer_copy(raw))

    @classmethod
    def zero(cls) -> Scalar:
        """Return the additive identity scalar ``0``."""
        return cls(ffi.decaf448_scalar_t())

    @classmethod
    def one(cls) -> Scalar:
        """Return the multiplicative identity scalar ``1``."""
        raw = ffi.decaf448_scalar_t()
        raw.bytes[0] = 1
        return cls(raw)

    @classmethod
    def from_bytes(cls, data: BytesLike) -> Scalar:
        """Parse a canonical 56-byte little-endian scalar strictly in ``[0, l - 1]``."""
        mv = require_bytes_like(data, SCALAR_LEN)
        raw = ffi.decaf448_scalar_t.from_buffer_copy(mv)
        rc = ffi.decaf448_scalar_validate(ctypes.byref(raw))
        if rc != ffi.DECAF448_OK:
            zeroize(raw)
            raise InvalidScalarError()
        return cls(raw)

    from_slice = from_bytes

    @classmethod
    def from_wide_bytes(cls, wide: BytesLike) -> Scalar:
        """Reduce a 112-byte little-endian integer modulo ``l``."""
        mv = require_bytes_like(wide, WIDE_SCALAR_LEN)
        raw_wide = ffi.decaf448_wide_scalar_t.from_buffer_copy(mv)
        out = ffi.decaf448_scalar_t()
        try:
            rc = ffi.decaf448_scalar_reduce_wide(
                ctypes.byref(out), ctypes.byref(raw_wide)
            )
            if rc != ffi.DECAF448_OK:
                zeroize(out)
                raise InvalidScalarError()
        finally:
            zeroize(raw_wide)
        return cls(out)

    @classmethod
    def from_hex(cls, s: str) -> Scalar:
        """Parse a canonical 56-byte scalar from a 112-character hex string."""
        buf = decode_hex(s, SCALAR_LEN, wipe_on_err=True)
        try:
            return cls.from_bytes(buf)
        finally:
            zeroize(buf)

    from_str = from_hex

    def is_zero(self) -> bool:
        """Return True if this scalar equals ``0`` (evaluated in constant time)."""
        return ct_eq(self._raw.bytes, _ZERO_SCALAR_BYTES)

    def to_bytes(self) -> bytes:
        """Return a copy of the canonical 56-byte little-endian scalar encoding."""
        return bytes(self._raw.bytes)

    def add_mod(self, rhs: Scalar) -> Scalar:
        """Compute ``(self + rhs) mod l`` in constant time."""
        if not isinstance(rhs, Scalar):
            raise TypeError(f"expected Scalar, got {type(rhs).__name__}")
        out = ffi.decaf448_scalar_t()
        rc = ffi.decaf448_scalar_add(
            ctypes.byref(out), ctypes.byref(self._raw), ctypes.byref(rhs._raw)
        )
        assert rc == ffi.DECAF448_OK
        return Scalar(out)

    def sub_mod(self, rhs: Scalar) -> Scalar:
        """Compute ``(self - rhs) mod l`` in constant time."""
        if not isinstance(rhs, Scalar):
            raise TypeError(f"expected Scalar, got {type(rhs).__name__}")
        out = ffi.decaf448_scalar_t()
        rc = ffi.decaf448_scalar_sub(
            ctypes.byref(out), ctypes.byref(self._raw), ctypes.byref(rhs._raw)
        )
        assert rc == ffi.DECAF448_OK
        return Scalar(out)

    def mul_mod(self, rhs: Scalar) -> Scalar:
        """Compute ``(self * rhs) mod l`` in constant time."""
        if not isinstance(rhs, Scalar):
            raise TypeError(f"expected Scalar, got {type(rhs).__name__}")
        out = ffi.decaf448_scalar_t()
        rc = ffi.decaf448_scalar_mul(
            ctypes.byref(out), ctypes.byref(self._raw), ctypes.byref(rhs._raw)
        )
        assert rc == ffi.DECAF448_OK
        return Scalar(out)

    def neg_mod(self) -> Scalar:
        """Compute ``(-self) mod l`` in constant time."""
        out = ffi.decaf448_scalar_t()
        rc = ffi.decaf448_scalar_neg(ctypes.byref(out), ctypes.byref(self._raw))
        assert rc == ffi.DECAF448_OK
        return Scalar(out)

    def zeroize(self) -> None:
        """Explicitly overwrite internal scalar bytes with zeros."""
        zeroize(self._raw)

    def clone(self) -> Scalar:
        """Return an independent copy with its own zeroizing buffer."""
        return Scalar._from_raw_copy(self._raw)

    def __copy__(self) -> Scalar:
        return self.clone()

    def __deepcopy__(self, memo: dict[int, Any]) -> Scalar:
        return self.clone()

    def __enter__(self) -> Scalar:
        return self

    def __exit__(self, exc_type: object, exc_val: object, exc_tb: object) -> None:
        self.zeroize()

    def __add__(self, rhs: Scalar) -> Scalar:
        if isinstance(rhs, Scalar):
            return self.add_mod(rhs)
        return NotImplemented

    def __sub__(self, rhs: Scalar) -> Scalar:
        if isinstance(rhs, Scalar):
            return self.sub_mod(rhs)
        return NotImplemented

    @overload
    def __mul__(self, rhs: Scalar) -> Scalar: ...

    @overload
    def __mul__(self, rhs: Element) -> Element: ...

    def __mul__(self, rhs: Scalar | Element) -> Scalar | Element:
        if isinstance(rhs, Scalar):
            return self.mul_mod(rhs)
        if isinstance(rhs, Element):
            return rhs.scalar_mul(self)
        return NotImplemented

    def __neg__(self) -> Scalar:
        return self.neg_mod()

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Scalar):
            return NotImplemented
        return ct_eq(self._raw.bytes, other._raw.bytes)

    def __repr__(self) -> str:
        return "Scalar([REDACTED])"

    def __str__(self) -> str:
        return "Scalar([REDACTED])"


class Element:
    """Canonical 56-byte RFC 9496 Decaf448 prime-order group element."""

    __slots__ = ("_raw",)

    def __init__(self, _raw: ffi.decaf448_element_t) -> None:
        if not isinstance(_raw, ffi.decaf448_element_t):
            raise TypeError(
                "use Element.identity(), Element.generator(), Element.from_bytes(), "
                "or Element.from_hex()"
            )
        self._raw = _raw

    @classmethod
    def _from_raw_copy(cls, raw: ffi.decaf448_element_t) -> Element:
        return cls(ffi.decaf448_element_t.from_buffer_copy(raw))

    @classmethod
    def identity(cls) -> Element:
        """Return the group identity element (``00..00``)."""
        out = ffi.decaf448_element_t()
        rc = ffi.decaf448_element_identity(ctypes.byref(out))
        assert rc == ffi.DECAF448_OK
        return cls(out)

    @classmethod
    def generator(cls) -> Element:
        """Return the RFC 9496 Section 5 Decaf448 base generator ``G``."""
        out = ffi.decaf448_element_t()
        rc = ffi.decaf448_element_generator(ctypes.byref(out))
        assert rc == ffi.DECAF448_OK
        return cls(out)

    @classmethod
    def from_bytes(cls, data: BytesLike) -> Element:
        """Validate and construct a canonical Decaf448 element from 56 bytes."""
        mv = require_bytes_like(data, ELEMENT_LEN)
        raw = ffi.decaf448_element_t.from_buffer_copy(mv)
        rc = ffi.decaf448_element_validate(ctypes.byref(raw))
        if rc != ffi.DECAF448_OK:
            raise InvalidElementError()
        return cls(raw)

    from_slice = from_bytes

    @classmethod
    def from_hex(cls, s: str) -> Element:
        """Validate and construct a canonical Decaf448 element from 112 hex chars."""
        return cls.from_bytes(decode_hex(s, ELEMENT_LEN, wipe_on_err=False))

    from_str = from_hex

    def is_identity(self) -> bool:
        """Return True if ``self`` is the group identity element."""
        return self == Element.identity()

    def to_bytes(self) -> bytes:
        """Return the canonical 56-byte RFC 9496 encoding."""
        return bytes(self._raw.bytes)

    def to_hex(self, upper: bool = False) -> str:
        """Return the canonical 112-character hexadecimal encoding."""
        return fmt_hex_upper(self._raw.bytes) if upper else fmt_hex_lower(self._raw.bytes)

    @classmethod
    def scalar_mul_base(cls, scalar: Scalar) -> Element:
        """Compute ``scalar * G`` in constant time with respect to ``scalar``."""
        if not isinstance(scalar, Scalar):
            raise TypeError(f"expected Scalar, got {type(scalar).__name__}")
        out = ffi.decaf448_element_t()
        rc = ffi.decaf448_element_scalarmul_base(
            ctypes.byref(out), ctypes.byref(scalar._raw)
        )
        assert rc == ffi.DECAF448_OK
        return cls(out)

    def scalar_mul(self, scalar: Scalar) -> Element:
        """Compute ``scalar * self`` in constant time with respect to ``scalar``."""
        if not isinstance(scalar, Scalar):
            raise TypeError(f"expected Scalar, got {type(scalar).__name__}")
        out = ffi.decaf448_element_t()
        rc = ffi.decaf448_element_scalarmul(
            ctypes.byref(out), ctypes.byref(self._raw), ctypes.byref(scalar._raw)
        )
        assert rc == ffi.DECAF448_OK
        return Element(out)

    def add_elem(self, rhs: Element) -> Element:
        """Compute ``self + rhs`` in the Decaf448 group."""
        if not isinstance(rhs, Element):
            raise TypeError(f"expected Element, got {type(rhs).__name__}")
        out = ffi.decaf448_element_t()
        rc = ffi.decaf448_element_add(
            ctypes.byref(out), ctypes.byref(self._raw), ctypes.byref(rhs._raw)
        )
        assert rc == ffi.DECAF448_OK
        return Element(out)

    def sub_elem(self, rhs: Element) -> Element:
        """Compute ``self - rhs`` in the Decaf448 group."""
        if not isinstance(rhs, Element):
            raise TypeError(f"expected Element, got {type(rhs).__name__}")
        out = ffi.decaf448_element_t()
        rc = ffi.decaf448_element_sub(
            ctypes.byref(out), ctypes.byref(self._raw), ctypes.byref(rhs._raw)
        )
        assert rc == ffi.DECAF448_OK
        return Element(out)

    def neg_elem(self) -> Element:
        """Compute ``-self`` in the Decaf448 group."""
        out = ffi.decaf448_element_t()
        rc = ffi.decaf448_element_neg(ctypes.byref(out), ctypes.byref(self._raw))
        assert rc == ffi.DECAF448_OK
        return Element(out)

    def __copy__(self) -> Element:
        return Element._from_raw_copy(self._raw)

    def __deepcopy__(self, memo: dict[int, Any]) -> Element:
        return Element._from_raw_copy(self._raw)

    def __add__(self, rhs: Element) -> Element:
        if isinstance(rhs, Element):
            return self.add_elem(rhs)
        return NotImplemented

    def __sub__(self, rhs: Element) -> Element:
        if isinstance(rhs, Element):
            return self.sub_elem(rhs)
        return NotImplemented

    def __neg__(self) -> Element:
        return self.neg_elem()

    def __mul__(self, rhs: Scalar) -> Element:
        if isinstance(rhs, Scalar):
            return self.scalar_mul(rhs)
        return NotImplemented

    def __rmul__(self, lhs: Scalar) -> Element:
        if isinstance(lhs, Scalar):
            return self.scalar_mul(lhs)
        return NotImplemented

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Element):
            return NotImplemented
        return (
            ffi.decaf448_element_equal(
                ctypes.byref(self._raw), ctypes.byref(other._raw)
            )
            == ffi.DECAF448_OK
        )

    def __lt__(self, other: Element) -> bool:
        if not isinstance(other, Element):
            return NotImplemented
        return self.to_bytes() < other.to_bytes()

    def __le__(self, other: Element) -> bool:
        if not isinstance(other, Element):
            return NotImplemented
        return self.to_bytes() <= other.to_bytes()

    def __gt__(self, other: Element) -> bool:
        if not isinstance(other, Element):
            return NotImplemented
        return self.to_bytes() > other.to_bytes()

    def __ge__(self, other: Element) -> bool:
        if not isinstance(other, Element):
            return NotImplemented
        return self.to_bytes() >= other.to_bytes()

    def __hash__(self) -> int:
        return hash(self.to_bytes())

    def __bytes__(self) -> bytes:
        return self.to_bytes()

    def __str__(self) -> str:
        return self.to_hex(upper=False)

    def __repr__(self) -> str:
        return f"Element({self})"

    def __format__(self, format_spec: str) -> str:
        if format_spec in ("", "s", "x"):
            return self.to_hex(upper=False)
        if format_spec == "X":
            return self.to_hex(upper=True)
        return super().__format__(format_spec)


__all__ = [
    "ELEMENT_LEN",
    "SCALAR_LEN",
    "WIDE_SCALAR_LEN",
    "Element",
    "Scalar",
]

"""Constant-time byte comparison, secure zeroization, and hex helpers."""

from __future__ import annotations

import ctypes
import hmac
from typing import Any, Union

from . import _ffi as ffi
from .error import InvalidHexError, InvalidLengthError

BytesLike = Union[bytes, bytearray, memoryview]
ZeroizableBuffer = Union[bytearray, memoryview, ctypes.Structure, "ctypes.Array[Any]"]


def zeroize(buf: ZeroizableBuffer) -> None:
    """Securely overwrite ``buf`` with zeros via ``decaf448_zeroize``."""
    if isinstance(buf, (ctypes.Structure, ctypes.Array)):
        size = ctypes.sizeof(buf)
        if size > 0:
            ffi.decaf448_zeroize(ctypes.byref(buf), size)
        return

    if isinstance(buf, bytearray):
        size = len(buf)
        if size > 0:
            raw = (ctypes.c_char * size).from_buffer(buf)
            ffi.decaf448_zeroize(ctypes.byref(raw), size)
        return

    if isinstance(buf, memoryview):
        if buf.readonly:
            raise TypeError("cannot zeroize read-only memoryview")
        if not buf.c_contiguous:
            raise ValueError("cannot zeroize non-contiguous memoryview")
        size = buf.nbytes
        if size > 0:
            raw = (ctypes.c_char * size).from_buffer(buf)
            ffi.decaf448_zeroize(ctypes.byref(raw), size)
        return

    raise TypeError(
        f"expected bytearray, writable memoryview, or ctypes buffer, got {type(buf).__name__}"
    )


def ct_eq(
    a: Union[BytesLike, "ctypes.Array[Any]"],
    b: Union[BytesLike, "ctypes.Array[Any]"],
) -> bool:
    """Compare two byte buffers in constant time via ``hmac.compare_digest``."""
    mv_a = memoryview(a).cast("B")
    mv_b = memoryview(b).cast("B")
    return hmac.compare_digest(mv_a, mv_b)


def require_bytes_like(
    data: BytesLike, expected_len: int | None = None
) -> memoryview:
    """Validate a bytes-like input and optional exact byte length."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError(f"expected bytes-like object, got {type(data).__name__}")
    mv = memoryview(data).cast("B")
    if expected_len is not None and mv.nbytes != expected_len:
        raise InvalidLengthError(expected=expected_len, actual=mv.nbytes)
    return mv


def _decode_nibble(ch: int) -> int:
    if 0x30 <= ch <= 0x39:
        return ch - 0x30
    if 0x61 <= ch <= 0x66:
        return ch - 0x61 + 10
    if 0x41 <= ch <= 0x46:
        return ch - 0x41 + 10
    return -1


def decode_hex(s: str, expected_len: int, *, wipe_on_err: bool = False) -> bytearray:
    """Decode an exact-length hexadecimal string into a mutable ``bytearray``.

    When ``wipe_on_err`` is True, any partially decoded secret bytes are securely
    zeroized before raising ``InvalidHexError``.
    """
    if not isinstance(s, str) or not s.isascii() or len(s) != expected_len * 2:
        raise InvalidHexError()
    raw = s.encode("ascii")
    out = bytearray(expected_len)
    for i in range(expected_len):
        hi = _decode_nibble(raw[2 * i])
        lo = _decode_nibble(raw[2 * i + 1])
        if hi < 0 or lo < 0:
            if wipe_on_err:
                zeroize(out)
            raise InvalidHexError()
        out[i] = (hi << 4) | lo
    return out


def fmt_hex_lower(buf: Union[BytesLike, "ctypes.Array[Any]"]) -> str:
    """Format a byte buffer as lowercase hexadecimal."""
    return memoryview(buf).cast("B").tobytes().hex()


def fmt_hex_upper(buf: Union[BytesLike, "ctypes.Array[Any]"]) -> str:
    """Format a byte buffer as uppercase hexadecimal."""
    return memoryview(buf).cast("B").tobytes().hex().upper()


__all__ = [
    "BytesLike",
    "ZeroizableBuffer",
    "ct_eq",
    "decode_hex",
    "fmt_hex_lower",
    "fmt_hex_upper",
    "require_bytes_like",
    "zeroize",
]

"""MuSig2* (n-of-n two-round Schnorr multi-signatures modeled on BIP-0327) over Decaf448."""

from __future__ import annotations

from collections.abc import MutableSequence
import ctypes
from dataclasses import dataclass
from typing import Any, List, Sequence, Tuple
import weakref

from . import _ffi as ffi
from .decaf448 import ELEMENT_LEN, SCALAR_LEN, Scalar
from .error import (
    InvalidContextError,
    InvalidExtraInputError,
    InvalidNonceError,
    InvalidPartialSigError,
    InvalidSignerCountError,
    InvalidTweakError,
    from_proto_status,
)
from .keys import PUBLIC_KEY_LEN, TWEAK_LEN, PublicKey, SecretKey, Tweak
from .schnorr import AUX_RAND_LEN, DIGEST_LEN, Signature
from .util import (
    BytesLike,
    decode_hex,
    fmt_hex_lower,
    fmt_hex_upper,
    require_bytes_like,
    zeroize,
)

SESSION_RAND_LEN: int = ffi.SCHNORR448_MUSIG2_SESSION_RAND_LEN
SECNONCE_LEN: int = ffi.SCHNORR448_MUSIG2_SECNONCE_LEN
PUBNONCE_LEN: int = ffi.SCHNORR448_MUSIG2_PUBNONCE_LEN
AGGNONCE_LEN: int = ffi.SCHNORR448_MUSIG2_AGGNONCE_LEN
PARTIAL_SIG_LEN: int = ffi.SCHNORR448_MUSIG2_PSIG_LEN
KEYAGG_CTX_LEN: int = ffi.SCHNORR448_MUSIG2_KEYAGG_CTX_LEN
SESSION_LEN: int = ffi.SCHNORR448_MUSIG2_SESSION_LEN

SessionRand = bytes

_U32_MAX: int = 0xFFFF_FFFF
_U64_MAX: int = 0xFFFF_FFFF_FFFF_FFFF
_SECNONCE_TOKEN = object()


class SecNonce:
    """Single-use MuSig2* secret nonce ``(k1, k2, pk)`` bound to a signer's public key.

    Security invariants:
    - Single-use: ``copy``, ``deepcopy``, and ``pickle`` are forbidden.
    - Unconditionally wiped via ``decaf448_zeroize`` inside ``Session.partial_sign``
      on BOTH success and error paths, as well as on ``zeroize()``, context-manager
      exit, and garbage collection.
    - Any second use raises ``InvalidNonceError``.
    """

    __slots__ = ("_raw", "_consumed", "_finalizer", "__weakref__")

    def __init__(self, _raw: ffi.schnorr448_musig2_secnonce_t, _token: object = None) -> None:
        if _token is not _SECNONCE_TOKEN or not isinstance(
            _raw, ffi.schnorr448_musig2_secnonce_t
        ):
            raise TypeError("use nonce_gen() or counter_nonce_gen() to create a SecNonce")
        self._raw = _raw
        self._consumed = False
        self._finalizer = weakref.finalize(self, zeroize, self._raw)

    def public_key(self) -> PublicKey:
        """Return the signer ``PublicKey`` bound to this secret nonce at generation time."""
        if self._consumed:
            raise InvalidNonceError()
        return PublicKey._from_raw_copy(self._raw.pk)

    def zeroize(self) -> None:
        """Explicitly wipe all 168 secret nonce bytes and mark this nonce as consumed."""
        self._consumed = True
        zeroize(self._raw)

    def __enter__(self) -> SecNonce:
        return self

    def __exit__(self, exc_type: object, exc_val: object, exc_tb: object) -> None:
        self.zeroize()

    def __copy__(self) -> SecNonce:
        raise TypeError("SecNonce is single-use and cannot be copied")

    def __deepcopy__(self, memo: dict[int, Any]) -> SecNonce:
        raise TypeError("SecNonce is single-use and cannot be copied")

    def __reduce__(self) -> Any:
        raise TypeError("SecNonce is single-use and cannot be pickled")

    def __reduce_ex__(self, protocol: Any) -> Any:
        raise TypeError("SecNonce is single-use and cannot be pickled")

    def __repr__(self) -> str:
        return "SecNonce([REDACTED])"

    def __str__(self) -> str:
        return "SecNonce([REDACTED])"


class PubNonce:
    """Individual signer 112-byte MuSig2* public nonce ``R1 || R2``."""

    __slots__ = ("_raw",)

    def __init__(self, _raw: ffi.schnorr448_musig2_pubnonce_t) -> None:
        if not isinstance(_raw, ffi.schnorr448_musig2_pubnonce_t):
            raise TypeError("use PubNonce.from_bytes() or PubNonce.from_hex()")
        self._raw = _raw

    @classmethod
    def _from_raw_copy(cls, raw: ffi.schnorr448_musig2_pubnonce_t) -> PubNonce:
        return cls(ffi.schnorr448_musig2_pubnonce_t.from_buffer_copy(raw))

    @classmethod
    def from_bytes(cls, data: BytesLike) -> PubNonce:
        """Validate and construct a ``PubNonce`` from 112 bytes (``R1 || R2``)."""
        mv = require_bytes_like(data, PUBNONCE_LEN)
        r1 = ffi.decaf448_pubkey_t.from_buffer_copy(mv[:PUBLIC_KEY_LEN])
        r2 = ffi.decaf448_pubkey_t.from_buffer_copy(mv[PUBLIC_KEY_LEN:])
        r1_ok = ffi.decaf448_pubkey_validate(ctypes.byref(r1)) == ffi.DECAF448_OK
        r2_ok = ffi.decaf448_pubkey_validate(ctypes.byref(r2)) == ffi.DECAF448_OK
        if not r1_ok or not r2_ok:
            raise InvalidNonceError()
        return cls(ffi.schnorr448_musig2_pubnonce_t.from_buffer_copy(mv))

    from_slice = from_bytes

    @classmethod
    def from_hex(cls, s: str) -> PubNonce:
        """Validate and construct a ``PubNonce`` from a 224-character hex string."""
        return cls.from_bytes(decode_hex(s, PUBNONCE_LEN, wipe_on_err=False))

    from_str = from_hex

    def to_bytes(self) -> bytes:
        """Return the canonical 112-byte ``(R1 || R2)`` encoding."""
        return bytes(self._raw.bytes)

    def to_hex(self, upper: bool = False) -> str:
        """Return the canonical 224-character hexadecimal encoding."""
        return fmt_hex_upper(self._raw.bytes) if upper else fmt_hex_lower(self._raw.bytes)

    def __copy__(self) -> PubNonce:
        return PubNonce._from_raw_copy(self._raw)

    def __deepcopy__(self, memo: dict[int, Any]) -> PubNonce:
        return PubNonce._from_raw_copy(self._raw)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, PubNonce):
            return NotImplemented
        return self.to_bytes() == other.to_bytes()

    def __lt__(self, other: PubNonce) -> bool:
        if not isinstance(other, PubNonce):
            return NotImplemented
        return self.to_bytes() < other.to_bytes()

    def __le__(self, other: PubNonce) -> bool:
        if not isinstance(other, PubNonce):
            return NotImplemented
        return self.to_bytes() <= other.to_bytes()

    def __gt__(self, other: PubNonce) -> bool:
        if not isinstance(other, PubNonce):
            return NotImplemented
        return self.to_bytes() > other.to_bytes()

    def __ge__(self, other: PubNonce) -> bool:
        if not isinstance(other, PubNonce):
            return NotImplemented
        return self.to_bytes() >= other.to_bytes()

    def __hash__(self) -> int:
        return hash(self.to_bytes())

    def __bytes__(self) -> bytes:
        return self.to_bytes()

    def __str__(self) -> str:
        return self.to_hex(upper=False)

    def __repr__(self) -> str:
        return f"PubNonce({self})"

    def __format__(self, format_spec: str) -> str:
        if format_spec in ("", "s", "x"):
            return self.to_hex(upper=False)
        if format_spec == "X":
            return self.to_hex(upper=True)
        return super().__format__(format_spec)


class AggNonce:
    """Aggregated 112-byte MuSig2* public nonce ``R1 || R2`` (identity permitted)."""

    __slots__ = ("_raw",)

    def __init__(self, _raw: ffi.schnorr448_musig2_aggnonce_t) -> None:
        if not isinstance(_raw, ffi.schnorr448_musig2_aggnonce_t):
            raise TypeError("use AggNonce.from_bytes() or AggNonce.from_hex()")
        self._raw = _raw

    @classmethod
    def _from_raw_copy(cls, raw: ffi.schnorr448_musig2_aggnonce_t) -> AggNonce:
        return cls(ffi.schnorr448_musig2_aggnonce_t.from_buffer_copy(raw))

    @classmethod
    def from_bytes(cls, data: BytesLike) -> AggNonce:
        """Validate and construct an ``AggNonce`` from 112 bytes (``R1 || R2``)."""
        mv = require_bytes_like(data, AGGNONCE_LEN)
        r1 = ffi.decaf448_element_t.from_buffer_copy(mv[:ELEMENT_LEN])
        r2 = ffi.decaf448_element_t.from_buffer_copy(mv[ELEMENT_LEN:])
        r1_ok = ffi.decaf448_element_validate(ctypes.byref(r1)) == ffi.DECAF448_OK
        r2_ok = ffi.decaf448_element_validate(ctypes.byref(r2)) == ffi.DECAF448_OK
        if not r1_ok or not r2_ok:
            raise InvalidNonceError()
        return cls(ffi.schnorr448_musig2_aggnonce_t.from_buffer_copy(mv))

    from_slice = from_bytes

    @classmethod
    def from_hex(cls, s: str) -> AggNonce:
        """Validate and construct an ``AggNonce`` from a 224-character hex string."""
        return cls.from_bytes(decode_hex(s, AGGNONCE_LEN, wipe_on_err=False))

    from_str = from_hex

    def to_bytes(self) -> bytes:
        """Return the canonical 112-byte ``(R1 || R2)`` encoding."""
        return bytes(self._raw.bytes)

    def to_hex(self, upper: bool = False) -> str:
        """Return the canonical 224-character hexadecimal encoding."""
        return fmt_hex_upper(self._raw.bytes) if upper else fmt_hex_lower(self._raw.bytes)

    def __copy__(self) -> AggNonce:
        return AggNonce._from_raw_copy(self._raw)

    def __deepcopy__(self, memo: dict[int, Any]) -> AggNonce:
        return AggNonce._from_raw_copy(self._raw)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, AggNonce):
            return NotImplemented
        return self.to_bytes() == other.to_bytes()

    def __lt__(self, other: AggNonce) -> bool:
        if not isinstance(other, AggNonce):
            return NotImplemented
        return self.to_bytes() < other.to_bytes()

    def __le__(self, other: AggNonce) -> bool:
        if not isinstance(other, AggNonce):
            return NotImplemented
        return self.to_bytes() <= other.to_bytes()

    def __gt__(self, other: AggNonce) -> bool:
        if not isinstance(other, AggNonce):
            return NotImplemented
        return self.to_bytes() > other.to_bytes()

    def __ge__(self, other: AggNonce) -> bool:
        if not isinstance(other, AggNonce):
            return NotImplemented
        return self.to_bytes() >= other.to_bytes()

    def __hash__(self) -> int:
        return hash(self.to_bytes())

    def __bytes__(self) -> bytes:
        return self.to_bytes()

    def __str__(self) -> str:
        return self.to_hex(upper=False)

    def __repr__(self) -> str:
        return f"AggNonce({self})"

    def __format__(self, format_spec: str) -> str:
        if format_spec in ("", "s", "x"):
            return self.to_hex(upper=False)
        if format_spec == "X":
            return self.to_hex(upper=True)
        return super().__format__(format_spec)


class PartialSignature:
    """Canonical 56-byte MuSig2* partial signature scalar ``s_i`` in ``[0, l - 1]``."""

    __slots__ = ("_raw",)

    def __init__(self, _raw: ffi.schnorr448_musig2_psig_t) -> None:
        if not isinstance(_raw, ffi.schnorr448_musig2_psig_t):
            raise TypeError("use PartialSignature.from_bytes() or PartialSignature.from_hex()")
        self._raw = _raw

    @classmethod
    def _from_raw_copy(cls, raw: ffi.schnorr448_musig2_psig_t) -> PartialSignature:
        return cls(ffi.schnorr448_musig2_psig_t.from_buffer_copy(raw))

    @classmethod
    def from_bytes(cls, data: BytesLike) -> PartialSignature:
        """Validate and construct a ``PartialSignature`` from 56 little-endian bytes."""
        mv = require_bytes_like(data, PARTIAL_SIG_LEN)
        s = ffi.decaf448_scalar_t.from_buffer_copy(mv)
        if ffi.decaf448_scalar_validate(ctypes.byref(s)) != ffi.DECAF448_OK:
            raise InvalidPartialSigError()
        return cls(ffi.schnorr448_musig2_psig_t.from_buffer_copy(mv))

    from_slice = from_bytes

    @classmethod
    def from_hex(cls, s: str) -> PartialSignature:
        """Validate and construct a ``PartialSignature`` from a 112-character hex string."""
        return cls.from_bytes(decode_hex(s, PARTIAL_SIG_LEN, wipe_on_err=False))

    from_str = from_hex

    def to_bytes(self) -> bytes:
        """Return the canonical 56-byte little-endian scalar encoding."""
        return bytes(self._raw.bytes)

    def to_hex(self, upper: bool = False) -> str:
        """Return the canonical 112-character hexadecimal encoding."""
        return fmt_hex_upper(self._raw.bytes) if upper else fmt_hex_lower(self._raw.bytes)

    def __copy__(self) -> PartialSignature:
        return PartialSignature._from_raw_copy(self._raw)

    def __deepcopy__(self, memo: dict[int, Any]) -> PartialSignature:
        return PartialSignature._from_raw_copy(self._raw)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, PartialSignature):
            return NotImplemented
        return self.to_bytes() == other.to_bytes()

    def __lt__(self, other: PartialSignature) -> bool:
        if not isinstance(other, PartialSignature):
            return NotImplemented
        return self.to_bytes() < other.to_bytes()

    def __le__(self, other: PartialSignature) -> bool:
        if not isinstance(other, PartialSignature):
            return NotImplemented
        return self.to_bytes() <= other.to_bytes()

    def __gt__(self, other: PartialSignature) -> bool:
        if not isinstance(other, PartialSignature):
            return NotImplemented
        return self.to_bytes() > other.to_bytes()

    def __ge__(self, other: PartialSignature) -> bool:
        if not isinstance(other, PartialSignature):
            return NotImplemented
        return self.to_bytes() >= other.to_bytes()

    def __hash__(self) -> int:
        return hash(self.to_bytes())

    def __bytes__(self) -> bytes:
        return self.to_bytes()

    def __str__(self) -> str:
        return self.to_hex(upper=False)

    def __repr__(self) -> str:
        return f"PartialSignature({self})"

    def __format__(self, format_spec: str) -> str:
        if format_spec in ("", "s", "x"):
            return self.to_hex(upper=False)
        if format_spec == "X":
            return self.to_hex(upper=True)
        return super().__format__(format_spec)


class KeyAggContext:
    """Cached 200-byte MuSig2* key-aggregation context."""

    __slots__ = ("_raw",)

    def __init__(self, _raw: ffi.schnorr448_musig2_keyagg_ctx_t) -> None:
        if not isinstance(_raw, ffi.schnorr448_musig2_keyagg_ctx_t):
            raise TypeError(
                "use KeyAggContext.aggregate() or KeyAggContext.from_bytes()"
            )
        self._raw = _raw

    @classmethod
    def _from_raw_copy(
        cls, raw: ffi.schnorr448_musig2_keyagg_ctx_t
    ) -> KeyAggContext:
        return cls(ffi.schnorr448_musig2_keyagg_ctx_t.from_buffer_copy(raw))

    @classmethod
    def aggregate(cls, pubkeys: Sequence[PublicKey]) -> KeyAggContext:
        """Non-interactively aggregate ``pubkeys`` into a ``KeyAggContext``."""
        return key_agg(pubkeys)

    def apply_tweak(self, tweak: Tweak) -> KeyAggContext:
        """Apply a plain additive ``Tweak`` (``Q' = Q + t * G``, ``tacc' = (tacc + t) mod l``)."""
        if not isinstance(tweak, Tweak):
            raise TypeError(f"expected Tweak, got {type(tweak).__name__}")
        out = ffi.schnorr448_musig2_keyagg_ctx_t()
        rc = ffi.schnorr448_musig2_apply_tweak(
            ctypes.byref(out), ctypes.byref(self._raw), ctypes.byref(tweak._raw)
        )
        if rc != ffi.SCHNORR448_OK:
            zeroize(out.tweak_acc)
            raise from_proto_status(rc, key_is_public=True)
        return KeyAggContext(out)

    def aggregate_public_key(self) -> PublicKey:
        """Return the current (possibly tweaked) aggregate ``PublicKey`` ``Q``."""
        return PublicKey._from_raw_copy(self._raw.agg_pubkey)

    def tweak_acc(self) -> Tweak:
        """Return the accumulated additive ``Tweak`` scalar ``tacc`` mod ``l``."""
        return Tweak._from_raw_copy(self._raw.tweak_acc)

    def keyagg_list_hash(self) -> bytes:
        """Return the 32-byte tagged SHA-256 hash ``L`` of the participant public-key list."""
        return bytes(self._raw.keyagg_list_hash)

    def second_key_bytes(self) -> bytes:
        """Return the 56-byte second distinct public key (or 56 zero bytes if all equal)."""
        return bytes(self._raw.second_key)

    def start_session(self, aggnonce: AggNonce, digest: BytesLike) -> Session:
        """Initialize a cached MuSig2* signing ``Session``."""
        return Session.new(self, aggnonce, digest)

    def to_bytes(self) -> bytes:
        """Serialize this context into its canonical 200-byte C ABI representation."""
        return bytes(self._raw)

    @classmethod
    def from_bytes(cls, data: BytesLike) -> KeyAggContext:
        """Validate and deserialize a ``KeyAggContext`` from 200 bytes."""
        mv = require_bytes_like(data, KEYAGG_CTX_LEN)
        raw = ffi.schnorr448_musig2_keyagg_ctx_t.from_buffer_copy(mv)

        pk_ok = (
            ffi.decaf448_pubkey_validate(ctypes.byref(raw.agg_pubkey))
            == ffi.DECAF448_OK
        )
        tacc_scalar = ffi.decaf448_scalar_t.from_buffer_copy(raw.tweak_acc)
        tacc_ok = (
            ffi.decaf448_scalar_validate(ctypes.byref(tacc_scalar)) == ffi.DECAF448_OK
        )
        zeroize(tacc_scalar)

        second_bytes = bytes(raw.second_key)
        if second_bytes == bytes(PUBLIC_KEY_LEN):
            second_ok = True
        else:
            sk2 = ffi.decaf448_pubkey_t.from_buffer_copy(second_bytes)
            second_ok = (
                ffi.decaf448_pubkey_validate(ctypes.byref(sk2)) == ffi.DECAF448_OK
            )

        if not pk_ok or not tacc_ok or not second_ok:
            zeroize(raw.tweak_acc)
            raise InvalidContextError()
        return cls(raw)

    from_slice = from_bytes

    def __copy__(self) -> KeyAggContext:
        return KeyAggContext._from_raw_copy(self._raw)

    def __deepcopy__(self, memo: dict[int, Any]) -> KeyAggContext:
        return KeyAggContext._from_raw_copy(self._raw)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, KeyAggContext):
            return NotImplemented
        return self.to_bytes() == other.to_bytes()

    def __hash__(self) -> int:
        return hash(self.to_bytes())

    def __bytes__(self) -> bytes:
        return self.to_bytes()

    def __repr__(self) -> str:
        return f"KeyAggContext(agg_pubkey={self.aggregate_public_key()!r}, ...)"


class Session:
    """Cached 368-byte MuSig2* signing session."""

    __slots__ = ("_raw",)

    def __init__(
        self,
        ctx: KeyAggContext,
        aggnonce: AggNonce,
        digest: BytesLike,
    ) -> None:
        if not isinstance(ctx, KeyAggContext):
            raise TypeError(f"expected KeyAggContext, got {type(ctx).__name__}")
        if not isinstance(aggnonce, AggNonce):
            raise TypeError(f"expected AggNonce, got {type(aggnonce).__name__}")
        mv_digest = require_bytes_like(digest, DIGEST_LEN)
        raw_digest = ffi.schnorr448_digest_t.from_buffer_copy(mv_digest)
        out = ffi.schnorr448_musig2_session_t()
        rc = ffi.schnorr448_musig2_session_init(
            ctypes.byref(out),
            ctypes.byref(ctx._raw),
            ctypes.byref(aggnonce._raw),
            ctypes.byref(raw_digest),
        )
        if rc != ffi.SCHNORR448_OK:
            raise from_proto_status(rc, key_is_public=True)
        self._raw = out

    @classmethod
    def _from_raw_copy(cls, raw: ffi.schnorr448_musig2_session_t) -> Session:
        inst = cls.__new__(cls)
        inst._raw = ffi.schnorr448_musig2_session_t.from_buffer_copy(raw)
        return inst

    @classmethod
    def new(
        cls,
        ctx: KeyAggContext,
        aggnonce: AggNonce,
        digest: BytesLike,
    ) -> Session:
        """Initialize a cached MuSig2* signing ``Session`` from ``ctx``, ``aggnonce``, and ``digest``."""
        return cls(ctx, aggnonce, digest)

    def keyagg_context(self) -> KeyAggContext:
        """Return the cached ``KeyAggContext`` bound to this signing session."""
        return KeyAggContext._from_raw_copy(self._raw.keyagg_ctx)

    def nonce_coeff(self) -> Scalar:
        """Return the nonce binding coefficient ``b`` as a ``Scalar``."""
        return Scalar._from_raw_copy(self._raw.nonce_coeff)

    def nonce_coeff_bytes(self) -> bytes:
        """Return the 56-byte canonical nonce binding coefficient ``b``."""
        return bytes(self._raw.nonce_coeff.bytes)

    def final_nonce(self) -> PublicKey:
        """Return the final effective nonce commitment ``R`` for this signing session."""
        return PublicKey._from_raw_copy(self._raw.final_nonce)

    def challenge(self) -> Scalar:
        """Return the Schnorr challenge scalar ``e`` as a ``Scalar``."""
        return Scalar._from_raw_copy(self._raw.challenge)

    def challenge_bytes(self) -> bytes:
        """Return the 56-byte canonical Schnorr challenge scalar ``e``."""
        return bytes(self._raw.challenge.bytes)

    def to_bytes(self) -> bytes:
        """Serialize this signing session into 368 bytes."""
        return bytes(self._raw)

    def partial_sign(self, secnonce: SecNonce, sk: SecretKey) -> PartialSignature:
        """Produce a 56-byte ``PartialSignature``, unconditionally consuming & wiping ``secnonce``."""
        if not isinstance(secnonce, SecNonce):
            raise TypeError(f"expected SecNonce, got {type(secnonce).__name__}")
        was_consumed = secnonce._consumed
        try:
            if not isinstance(sk, SecretKey):
                raise TypeError(f"expected SecretKey, got {type(sk).__name__}")
            if was_consumed:
                raise InvalidNonceError()
            out = ffi.schnorr448_musig2_psig_t()
            rc = ffi.schnorr448_musig2_partial_sign(
                ctypes.byref(out),
                ctypes.byref(secnonce._raw),
                ctypes.byref(sk._raw),
                ctypes.byref(self._raw),
            )
            if rc != ffi.SCHNORR448_OK:
                raise from_proto_status(rc, key_is_public=False)
            return PartialSignature(out)
        finally:
            secnonce.zeroize()

    def partial_verify(
        self,
        psig: PartialSignature,
        pubnonce: PubNonce,
        pk: PublicKey,
    ) -> None:
        """Verify an individual signer's ``PartialSignature`` against ``pubnonce`` and ``pk``."""
        if not isinstance(psig, PartialSignature):
            raise TypeError(f"expected PartialSignature, got {type(psig).__name__}")
        if not isinstance(pubnonce, PubNonce):
            raise TypeError(f"expected PubNonce, got {type(pubnonce).__name__}")
        if not isinstance(pk, PublicKey):
            raise TypeError(f"expected PublicKey, got {type(pk).__name__}")
        rc = ffi.schnorr448_musig2_partial_verify(
            ctypes.byref(psig._raw),
            ctypes.byref(pubnonce._raw),
            ctypes.byref(pk._raw),
            ctypes.byref(self._raw),
        )
        if rc != ffi.SCHNORR448_OK:
            raise from_proto_status(rc, key_is_public=True)

    def aggregate_partial_sigs(
        self, psigs: Sequence[PartialSignature]
    ) -> Signature:
        """Aggregate ``psigs`` for this session into a 112-byte Schnorr ``Signature``."""
        count = len(psigs)
        if count == 0 or count > _U32_MAX:
            raise InvalidSignerCountError()
        arr = (ffi.schnorr448_musig2_psig_t * count)()
        for i, psig in enumerate(psigs):
            if not isinstance(psig, PartialSignature):
                raise TypeError(
                    f"expected PartialSignature at index {i}, got {type(psig).__name__}"
                )
            arr[i] = ffi.schnorr448_musig2_psig_t.from_buffer_copy(psig._raw)

        out = ffi.schnorr448_sig_t()
        rc = ffi.schnorr448_musig2_partial_sig_agg(
            ctypes.byref(out), arr, count, ctypes.byref(self._raw)
        )
        if rc != ffi.SCHNORR448_OK:
            raise from_proto_status(rc, key_is_public=True)
        return Signature(out)

    def __copy__(self) -> Session:
        return Session._from_raw_copy(self._raw)

    def __deepcopy__(self, memo: dict[int, Any]) -> Session:
        return Session._from_raw_copy(self._raw)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Session):
            return NotImplemented
        return self.to_bytes() == other.to_bytes()

    def __hash__(self) -> int:
        return hash(self.to_bytes())

    def __bytes__(self) -> bytes:
        return self.to_bytes()

    def __repr__(self) -> str:
        return (
            f"Session(agg_pubkey={self.keyagg_context().aggregate_public_key()!r}, "
            f"final_nonce={self.final_nonce()!r}, ...)"
        )


@dataclass
class NonceGenOptions:
    """Optional defense-in-depth inputs bound into ``nonce_gen``'s transcript."""

    seckey: SecretKey | None = None
    agg_pubkey: PublicKey | None = None
    digest: BytesLike | None = None
    extra_in: BytesLike | None = None


def sort_pubkeys(pubkeys: Sequence[PublicKey]) -> List[PublicKey]:
    """Sort ``pubkeys`` in ascending unsigned lexicographical byte order (BIP-0327 ``KeySort``).

    If ``pubkeys`` is a mutable sequence (such as ``list[PublicKey]``), it is sorted
    in-place matching Rust's ``sort_pubkeys(&mut [PublicKey])``, and the sorted list
    is also returned.
    """
    count = len(pubkeys)
    if count == 0 or count > _U32_MAX:
        raise InvalidSignerCountError()
    arr = (ffi.decaf448_pubkey_t * count)()
    for i, pk in enumerate(pubkeys):
        if not isinstance(pk, PublicKey):
            raise TypeError(f"expected PublicKey at index {i}, got {type(pk).__name__}")
        arr[i] = ffi.decaf448_pubkey_t.from_buffer_copy(pk._raw)

    rc = ffi.schnorr448_musig2_key_sort(arr, count)
    if rc != ffi.SCHNORR448_OK:
        raise from_proto_status(rc, key_is_public=True)

    sorted_list = [PublicKey._from_raw_copy(arr[i]) for i in range(count)]
    if isinstance(pubkeys, MutableSequence):
        pubkeys[:] = sorted_list
    return sorted_list


def key_agg(pubkeys: Sequence[PublicKey]) -> KeyAggContext:
    """Non-interactively aggregate ``pubkeys`` into a cached ``KeyAggContext``."""
    count = len(pubkeys)
    if count == 0 or count > _U32_MAX:
        raise InvalidSignerCountError()
    arr = (ffi.decaf448_pubkey_t * count)()
    for i, pk in enumerate(pubkeys):
        if not isinstance(pk, PublicKey):
            raise TypeError(f"expected PublicKey at index {i}, got {type(pk).__name__}")
        arr[i] = ffi.decaf448_pubkey_t.from_buffer_copy(pk._raw)

    out = ffi.schnorr448_musig2_keyagg_ctx_t()
    rc = ffi.schnorr448_musig2_key_agg(ctypes.byref(out), arr, count)
    if rc != ffi.SCHNORR448_OK:
        raise from_proto_status(rc, key_is_public=True)
    return KeyAggContext(out)


def nonce_gen(
    session_rand: BytesLike,
    pk: PublicKey,
    opts: NonceGenOptions | None = None,
) -> Tuple[SecNonce, PubNonce]:
    """Generate a fresh single-use MuSig2* ``(SecNonce, PubNonce)`` pair bound to ``pk``."""
    if not isinstance(pk, PublicKey):
        raise TypeError(f"expected PublicKey, got {type(pk).__name__}")
    mv_rand = require_bytes_like(session_rand, SESSION_RAND_LEN)
    options = opts if opts is not None else NonceGenOptions()

    if options.seckey is not None and not isinstance(options.seckey, SecretKey):
        raise TypeError(
            f"expected SecretKey for opts.seckey, got {type(options.seckey).__name__}"
        )
    if options.agg_pubkey is not None and not isinstance(options.agg_pubkey, PublicKey):
        raise TypeError(
            f"expected PublicKey for opts.agg_pubkey, got {type(options.agg_pubkey).__name__}"
        )

    raw_digest: ffi.schnorr448_digest_t | None = None
    if options.digest is not None:
        mv_digest = require_bytes_like(options.digest, DIGEST_LEN)
        raw_digest = ffi.schnorr448_digest_t.from_buffer_copy(mv_digest)

    extra_buf: ctypes.Array[ctypes.c_uint8] | None = None
    extra_len = 0
    if options.extra_in is not None:
        mv_extra = require_bytes_like(options.extra_in)
        extra_len = mv_extra.nbytes
        if extra_len > _U32_MAX:
            raise InvalidExtraInputError()
        if extra_len > 0:
            extra_buf = (ctypes.c_uint8 * extra_len).from_buffer_copy(mv_extra)

    raw_rand = ffi.schnorr448_musig2_session_rand_t.from_buffer_copy(mv_rand)
    out_sn = ffi.schnorr448_musig2_secnonce_t()
    out_pn = ffi.schnorr448_musig2_pubnonce_t()
    try:
        rc = ffi.schnorr448_musig2_nonce_gen(
            ctypes.byref(out_sn),
            ctypes.byref(out_pn),
            ctypes.byref(raw_rand),
            ctypes.byref(options.seckey._raw) if options.seckey is not None else None,
            ctypes.byref(pk._raw),
            ctypes.byref(options.agg_pubkey._raw)
            if options.agg_pubkey is not None
            else None,
            ctypes.byref(raw_digest) if raw_digest is not None else None,
            extra_buf,
            extra_len,
        )
    finally:
        zeroize(raw_rand)

    if rc != ffi.SCHNORR448_OK:
        zeroize(out_sn)
        raise from_proto_status(rc, key_is_public=True)
    return SecNonce(out_sn, _SECNONCE_TOKEN), PubNonce(out_pn)


def counter_nonce_gen(
    counter: int,
    sk: SecretKey,
    pk: PublicKey,
    agg_pubkey: PublicKey | None = None,
    digest: BytesLike | None = None,
    extra_in: BytesLike | None = None,
) -> Tuple[SecNonce, PubNonce]:
    """Generate a deterministic counter-mode MuSig2* ``(SecNonce, PubNonce)`` pair."""
    if isinstance(counter, bool) or not isinstance(counter, int) or counter < 0 or counter > _U64_MAX:
        raise ValueError("counter must be an integer in [0, 2^64 - 1]")
    if not isinstance(sk, SecretKey):
        raise TypeError(f"expected SecretKey, got {type(sk).__name__}")
    if not isinstance(pk, PublicKey):
        raise TypeError(f"expected PublicKey, got {type(pk).__name__}")
    if agg_pubkey is not None and not isinstance(agg_pubkey, PublicKey):
        raise TypeError(f"expected PublicKey, got {type(agg_pubkey).__name__}")

    raw_digest: ffi.schnorr448_digest_t | None = None
    if digest is not None:
        mv_digest = require_bytes_like(digest, DIGEST_LEN)
        raw_digest = ffi.schnorr448_digest_t.from_buffer_copy(mv_digest)

    extra_buf: ctypes.Array[ctypes.c_uint8] | None = None
    extra_len = 0
    if extra_in is not None:
        mv_extra = require_bytes_like(extra_in)
        extra_len = mv_extra.nbytes
        if extra_len > _U32_MAX:
            raise InvalidExtraInputError()
        if extra_len > 0:
            extra_buf = (ctypes.c_uint8 * extra_len).from_buffer_copy(mv_extra)

    out_sn = ffi.schnorr448_musig2_secnonce_t()
    out_pn = ffi.schnorr448_musig2_pubnonce_t()
    rc = ffi.schnorr448_musig2_counter_nonce_gen(
        ctypes.byref(out_sn),
        ctypes.byref(out_pn),
        counter,
        ctypes.byref(sk._raw),
        ctypes.byref(pk._raw),
        ctypes.byref(agg_pubkey._raw) if agg_pubkey is not None else None,
        ctypes.byref(raw_digest) if raw_digest is not None else None,
        extra_buf,
        extra_len,
    )
    if rc != ffi.SCHNORR448_OK:
        zeroize(out_sn)
        raise from_proto_status(rc, key_is_public=True)
    return SecNonce(out_sn, _SECNONCE_TOKEN), PubNonce(out_pn)


def nonce_agg(pubnonces: Sequence[PubNonce]) -> AggNonce:
    """Aggregate ``pubnonces`` from all participants into a 112-byte ``AggNonce``."""
    count = len(pubnonces)
    if count == 0 or count > _U32_MAX:
        raise InvalidSignerCountError()
    arr = (ffi.schnorr448_musig2_pubnonce_t * count)()
    for i, pn in enumerate(pubnonces):
        if not isinstance(pn, PubNonce):
            raise TypeError(f"expected PubNonce at index {i}, got {type(pn).__name__}")
        arr[i] = ffi.schnorr448_musig2_pubnonce_t.from_buffer_copy(pn._raw)

    out = ffi.schnorr448_musig2_aggnonce_t()
    rc = ffi.schnorr448_musig2_nonce_agg(ctypes.byref(out), arr, count)
    if rc != ffi.SCHNORR448_OK:
        raise from_proto_status(rc, key_is_public=True)
    return AggNonce(out)


def deterministic_sign(
    sk: SecretKey,
    agg_other_nonce: AggNonce,
    pubkeys: Sequence[PublicKey],
    tweaks: Sequence[Tweak] | None,
    digest: BytesLike,
    aux_rand: BytesLike | None = None,
) -> Tuple[PubNonce, PartialSignature]:
    """Stateless last-signer MuSig2* signing (BIP-0327 ``DeterministicSign``)."""
    if not isinstance(sk, SecretKey):
        raise TypeError(f"expected SecretKey, got {type(sk).__name__}")
    if not isinstance(agg_other_nonce, AggNonce):
        raise TypeError(f"expected AggNonce, got {type(agg_other_nonce).__name__}")
    if isinstance(pubkeys, (bytes, bytearray, memoryview, str)):
        raise TypeError("expected Sequence[PublicKey] for pubkeys")
    pk_count = len(pubkeys)
    if pk_count == 0 or pk_count > _U32_MAX:
        raise InvalidSignerCountError()
    pk_arr = (ffi.decaf448_pubkey_t * pk_count)()
    for i, pk in enumerate(pubkeys):
        if not isinstance(pk, PublicKey):
            raise TypeError(f"expected PublicKey at index {i}, got {type(pk).__name__}")
        pk_arr[i] = ffi.decaf448_pubkey_t.from_buffer_copy(pk._raw)

    tw_arr: ctypes.Array[ffi.decaf448_tweak_t] | None = None
    tw_count = 0
    if tweaks is not None:
        if isinstance(tweaks, (bytes, bytearray, memoryview, str)):
            raise TypeError("expected Sequence[Tweak] for tweaks")
        tw_count = len(tweaks)
        if tw_count > _U32_MAX:
            raise InvalidTweakError()
        if tw_count > 0:
            tw_arr = (ffi.decaf448_tweak_t * tw_count)()
            for i, tw in enumerate(tweaks):
                if not isinstance(tw, Tweak):
                    raise TypeError(f"expected Tweak at index {i}, got {type(tw).__name__}")
                tw_arr[i] = ffi.decaf448_tweak_t.from_buffer_copy(tw._raw)

    mv_digest = require_bytes_like(digest, DIGEST_LEN)
    raw_digest = ffi.schnorr448_digest_t.from_buffer_copy(mv_digest)

    raw_aux: ffi.schnorr448_aux_rand_t | None = None
    if aux_rand is not None:
        mv_aux = require_bytes_like(aux_rand, AUX_RAND_LEN)
        raw_aux = ffi.schnorr448_aux_rand_t.from_buffer_copy(mv_aux)

    out_pn = ffi.schnorr448_musig2_pubnonce_t()
    out_psig = ffi.schnorr448_musig2_psig_t()
    try:
        rc = ffi.schnorr448_musig2_deterministic_sign(
            ctypes.byref(out_pn),
            ctypes.byref(out_psig),
            ctypes.byref(sk._raw),
            ctypes.byref(agg_other_nonce._raw),
            pk_arr,
            pk_count,
            tw_arr,
            tw_count,
            ctypes.byref(raw_digest),
            ctypes.byref(raw_aux) if raw_aux is not None else None,
        )
    finally:
        if tw_arr is not None:
            zeroize(tw_arr)
        if raw_aux is not None:
            zeroize(raw_aux)

    if rc != ffi.SCHNORR448_OK:
        raise from_proto_status(rc, key_is_public=False)
    return PubNonce(out_pn), PartialSignature(out_psig)


__all__ = [
    "AGGNONCE_LEN",
    "KEYAGG_CTX_LEN",
    "PARTIAL_SIG_LEN",
    "PUBNONCE_LEN",
    "SECNONCE_LEN",
    "SESSION_LEN",
    "SESSION_RAND_LEN",
    "AggNonce",
    "KeyAggContext",
    "NonceGenOptions",
    "PartialSignature",
    "PubNonce",
    "SecNonce",
    "Session",
    "SessionRand",
    "counter_nonce_gen",
    "deterministic_sign",
    "key_agg",
    "nonce_agg",
    "nonce_gen",
    "sort_pubkeys",
]

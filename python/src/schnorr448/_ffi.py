"""Internal ``ctypes`` FFI bindings for ``include/schnorr448.h`` and ``include/decaf448.h``.

This module mirrors the C headers verbatim with C-shaped names, ``ctypes.Structure``
byte-wrapper structs, status code constants, and typed ``argtypes`` / ``restype``
bindings. Use the top-level ``schnorr448`` package for safe, zeroizing Python types.
"""

from __future__ import annotations

import ctypes

from ._build import load_shared_libraries, resolve_shared_libraries

# ============================================================================
# Encoded Byte Lengths & Protocol Constants (`decaf448.h` + `schnorr448.h`)
# ============================================================================

DECAF448_SCALAR_LEN: int = 56
DECAF448_WIDE_SCALAR_LEN: int = 112
DECAF448_ELEMENT_LEN: int = 56
DECAF448_PUBKEY_LEN: int = 56

SCHNORR448_SIG_LEN: int = 112
SCHNORR448_DIGEST_LEN: int = 32
SCHNORR448_AUX_RAND_LEN: int = 32
SCHNORR448_CHAINCODE_LEN: int = 32
SCHNORR448_HARDENED_BIT: int = 0x8000_0000

SCHNORR448_MUSIG2_SESSION_RAND_LEN: int = 32
SCHNORR448_MUSIG2_SECNONCE_LEN: int = 168
SCHNORR448_MUSIG2_PUBNONCE_LEN: int = 112
SCHNORR448_MUSIG2_AGGNONCE_LEN: int = 112
SCHNORR448_MUSIG2_PSIG_LEN: int = 56
SCHNORR448_MUSIG2_KEYAGG_CTX_LEN: int = 200
SCHNORR448_MUSIG2_SESSION_LEN: int = 368

# ============================================================================
# Status & Error Codes (`decaf448_status_t` + `schnorr448_status_t`)
# ============================================================================

decaf448_status_t = ctypes.c_int
schnorr448_status_t = ctypes.c_int

DECAF448_OK: int = 0
DECAF448_ERR_NULL_PTR: int = -1
DECAF448_ERR_INVALID_SCALAR: int = -2
DECAF448_ERR_INVALID_ELEMENT: int = -3
DECAF448_ERR_INVALID_KEY: int = -4
DECAF448_ERR_INVALID_TWEAK: int = -5
DECAF448_ERR_NOT_EQUAL: int = -6

SCHNORR448_OK: int = DECAF448_OK
SCHNORR448_ERR_NULL_PTR: int = DECAF448_ERR_NULL_PTR
SCHNORR448_ERR_INVALID_KEY: int = DECAF448_ERR_INVALID_KEY
SCHNORR448_ERR_INVALID_TWEAK: int = DECAF448_ERR_INVALID_TWEAK
SCHNORR448_ERR_INVALID_SIG: int = -100
SCHNORR448_ERR_VERIFY_FAILED: int = -101
SCHNORR448_ERR_INVALID_SEED: int = -102
SCHNORR448_ERR_HARDENED_PUB: int = -103
SCHNORR448_ERR_DERIVATION: int = -104
SCHNORR448_ERR_INVALID_SIGNER_COUNT: int = -105
SCHNORR448_ERR_INVALID_NONCE: int = -106
SCHNORR448_ERR_INVALID_CONTEXT: int = -107
SCHNORR448_ERR_INVALID_PARTIAL_SIG: int = -108
SCHNORR448_ERR_INVALID_EXTRA_IN: int = -109

# ============================================================================
# C ABI Fixed-Length Byte Wrappers (`ctypes.Structure`)
# ============================================================================


class decaf448_scalar_t(ctypes.Structure):
    """Canonical 56-byte little-endian scalar in ``[0, l - 1]``."""

    _fields_ = [("bytes", ctypes.c_uint8 * DECAF448_SCALAR_LEN)]


class decaf448_wide_scalar_t(ctypes.Structure):
    """Unreduced 112-byte little-endian wide scalar."""

    _fields_ = [("bytes", ctypes.c_uint8 * DECAF448_WIDE_SCALAR_LEN)]


class decaf448_element_t(ctypes.Structure):
    """Canonical 56-byte RFC 9496 Decaf448 group element."""

    _fields_ = [("bytes", ctypes.c_uint8 * DECAF448_ELEMENT_LEN)]


class decaf448_seckey_t(ctypes.Structure):
    """Canonical 56-byte non-zero secret key scalar in ``[1, l - 1]``."""

    _fields_ = [("bytes", ctypes.c_uint8 * DECAF448_SCALAR_LEN)]


class decaf448_pubkey_t(ctypes.Structure):
    """Canonical 56-byte non-identity Decaf448 public key."""

    _fields_ = [("bytes", ctypes.c_uint8 * DECAF448_PUBKEY_LEN)]


class decaf448_tweak_t(ctypes.Structure):
    """Canonical 56-byte additive tweak scalar in ``[0, l - 1]``."""

    _fields_ = [("bytes", ctypes.c_uint8 * DECAF448_SCALAR_LEN)]


class schnorr448_sig_t(ctypes.Structure):
    """Canonical 112-byte ``(R || s)`` Schnorr signature."""

    _fields_ = [("bytes", ctypes.c_uint8 * SCHNORR448_SIG_LEN)]


class schnorr448_digest_t(ctypes.Structure):
    """Fixed 32-byte pre-hashed message digest."""

    _fields_ = [("bytes", ctypes.c_uint8 * SCHNORR448_DIGEST_LEN)]


class schnorr448_aux_rand_t(ctypes.Structure):
    """Optional 32-byte auxiliary randomness for hedged signing."""

    _fields_ = [("bytes", ctypes.c_uint8 * SCHNORR448_AUX_RAND_LEN)]


class schnorr448_chaincode_t(ctypes.Structure):
    """32-byte BIP-32 chain code."""

    _fields_ = [("bytes", ctypes.c_uint8 * SCHNORR448_CHAINCODE_LEN)]


class schnorr448_xprv_t(ctypes.Structure):
    """Extended private key: 56-byte secret key + 32-byte chain code (88 bytes)."""

    _fields_ = [
        ("seckey", decaf448_seckey_t),
        ("chain_code", schnorr448_chaincode_t),
    ]


class schnorr448_xpub_t(ctypes.Structure):
    """Extended public key: 56-byte public key + 32-byte chain code (88 bytes)."""

    _fields_ = [
        ("pubkey", decaf448_pubkey_t),
        ("chain_code", schnorr448_chaincode_t),
    ]


class schnorr448_musig2_session_rand_t(ctypes.Structure):
    """32-byte caller-supplied fresh MuSig2* session randomness."""

    _fields_ = [("bytes", ctypes.c_uint8 * SCHNORR448_MUSIG2_SESSION_RAND_LEN)]


class schnorr448_musig2_pubnonce_t(ctypes.Structure):
    """112-byte individual signer MuSig2* public nonce ``R1 || R2``."""

    _fields_ = [("bytes", ctypes.c_uint8 * SCHNORR448_MUSIG2_PUBNONCE_LEN)]


class schnorr448_musig2_aggnonce_t(ctypes.Structure):
    """112-byte aggregated MuSig2* public nonce ``R1 || R2``."""

    _fields_ = [("bytes", ctypes.c_uint8 * SCHNORR448_MUSIG2_AGGNONCE_LEN)]


class schnorr448_musig2_psig_t(ctypes.Structure):
    """56-byte canonical MuSig2* partial signature scalar."""

    _fields_ = [("bytes", ctypes.c_uint8 * SCHNORR448_MUSIG2_PSIG_LEN)]


class schnorr448_musig2_secnonce_t(ctypes.Structure):
    """Single-use 168-byte MuSig2* secret nonce ``(k1, k2, pk)``."""

    _fields_ = [
        ("k1", decaf448_scalar_t),
        ("k2", decaf448_scalar_t),
        ("pk", decaf448_pubkey_t),
    ]


class schnorr448_musig2_keyagg_ctx_t(ctypes.Structure):
    """Cached 200-byte MuSig2* key-aggregation context."""

    _fields_ = [
        ("agg_pubkey", decaf448_pubkey_t),
        ("tweak_acc", decaf448_tweak_t),
        ("keyagg_list_hash", ctypes.c_uint8 * 32),
        ("second_key", ctypes.c_uint8 * 56),
    ]


class schnorr448_musig2_session_t(ctypes.Structure):
    """Cached 368-byte MuSig2* signing session."""

    _fields_ = [
        ("keyagg_ctx", schnorr448_musig2_keyagg_ctx_t),
        ("nonce_coeff", decaf448_scalar_t),
        ("final_nonce", decaf448_pubkey_t),
        ("challenge", decaf448_scalar_t),
    ]


# Import-time ABI layout assertions mirroring `rust/schnorr448-ffi/src/lib.rs`.
assert ctypes.sizeof(decaf448_scalar_t) == 56 and ctypes.alignment(decaf448_scalar_t) == 1
assert decaf448_scalar_t.bytes.offset == 0
assert (
    ctypes.sizeof(decaf448_wide_scalar_t) == 112
    and ctypes.alignment(decaf448_wide_scalar_t) == 1
)
assert decaf448_wide_scalar_t.bytes.offset == 0
assert ctypes.sizeof(decaf448_element_t) == 56 and ctypes.alignment(decaf448_element_t) == 1
assert decaf448_element_t.bytes.offset == 0
assert ctypes.sizeof(decaf448_seckey_t) == 56 and ctypes.alignment(decaf448_seckey_t) == 1
assert decaf448_seckey_t.bytes.offset == 0
assert ctypes.sizeof(decaf448_pubkey_t) == 56 and ctypes.alignment(decaf448_pubkey_t) == 1
assert decaf448_pubkey_t.bytes.offset == 0
assert ctypes.sizeof(decaf448_tweak_t) == 56 and ctypes.alignment(decaf448_tweak_t) == 1
assert decaf448_tweak_t.bytes.offset == 0

assert ctypes.sizeof(schnorr448_sig_t) == 112 and ctypes.alignment(schnorr448_sig_t) == 1
assert schnorr448_sig_t.bytes.offset == 0
assert ctypes.sizeof(schnorr448_digest_t) == 32 and ctypes.alignment(schnorr448_digest_t) == 1
assert schnorr448_digest_t.bytes.offset == 0
assert (
    ctypes.sizeof(schnorr448_aux_rand_t) == 32
    and ctypes.alignment(schnorr448_aux_rand_t) == 1
)
assert schnorr448_aux_rand_t.bytes.offset == 0
assert (
    ctypes.sizeof(schnorr448_chaincode_t) == 32
    and ctypes.alignment(schnorr448_chaincode_t) == 1
)
assert schnorr448_chaincode_t.bytes.offset == 0

assert ctypes.sizeof(schnorr448_xprv_t) == 88 and ctypes.alignment(schnorr448_xprv_t) == 1
assert schnorr448_xprv_t.seckey.offset == 0
assert schnorr448_xprv_t.chain_code.offset == 56

assert ctypes.sizeof(schnorr448_xpub_t) == 88 and ctypes.alignment(schnorr448_xpub_t) == 1
assert schnorr448_xpub_t.pubkey.offset == 0
assert schnorr448_xpub_t.chain_code.offset == 56

assert (
    ctypes.sizeof(schnorr448_musig2_session_rand_t) == 32
    and ctypes.alignment(schnorr448_musig2_session_rand_t) == 1
)
assert schnorr448_musig2_session_rand_t.bytes.offset == 0
assert (
    ctypes.sizeof(schnorr448_musig2_pubnonce_t) == 112
    and ctypes.alignment(schnorr448_musig2_pubnonce_t) == 1
)
assert schnorr448_musig2_pubnonce_t.bytes.offset == 0
assert (
    ctypes.sizeof(schnorr448_musig2_aggnonce_t) == 112
    and ctypes.alignment(schnorr448_musig2_aggnonce_t) == 1
)
assert schnorr448_musig2_aggnonce_t.bytes.offset == 0
assert (
    ctypes.sizeof(schnorr448_musig2_psig_t) == 56
    and ctypes.alignment(schnorr448_musig2_psig_t) == 1
)
assert schnorr448_musig2_psig_t.bytes.offset == 0

assert (
    ctypes.sizeof(schnorr448_musig2_secnonce_t) == 168
    and ctypes.alignment(schnorr448_musig2_secnonce_t) == 1
)
assert schnorr448_musig2_secnonce_t.k1.offset == 0
assert schnorr448_musig2_secnonce_t.k2.offset == 56
assert schnorr448_musig2_secnonce_t.pk.offset == 112

assert (
    ctypes.sizeof(schnorr448_musig2_keyagg_ctx_t) == 200
    and ctypes.alignment(schnorr448_musig2_keyagg_ctx_t) == 1
)
assert schnorr448_musig2_keyagg_ctx_t.agg_pubkey.offset == 0
assert schnorr448_musig2_keyagg_ctx_t.tweak_acc.offset == 56
assert schnorr448_musig2_keyagg_ctx_t.keyagg_list_hash.offset == 112
assert schnorr448_musig2_keyagg_ctx_t.second_key.offset == 144

assert (
    ctypes.sizeof(schnorr448_musig2_session_t) == 368
    and ctypes.alignment(schnorr448_musig2_session_t) == 1
)
assert schnorr448_musig2_session_t.keyagg_ctx.offset == 0
assert schnorr448_musig2_session_t.nonce_coeff.offset == 200
assert schnorr448_musig2_session_t.final_nonce.offset == 256
assert schnorr448_musig2_session_t.challenge.offset == 312

# ============================================================================
# External C Symbols (`libdecaf448` + `libschnorr448`)
# ============================================================================

_libdecaf448, _libschnorr448 = load_shared_libraries()

_P_SCALAR = ctypes.POINTER(decaf448_scalar_t)
_P_WIDE_SCALAR = ctypes.POINTER(decaf448_wide_scalar_t)
_P_ELEMENT = ctypes.POINTER(decaf448_element_t)
_P_SECKEY = ctypes.POINTER(decaf448_seckey_t)
_P_PUBKEY = ctypes.POINTER(decaf448_pubkey_t)
_P_TWEAK = ctypes.POINTER(decaf448_tweak_t)
_P_SIG = ctypes.POINTER(schnorr448_sig_t)
_P_DIGEST = ctypes.POINTER(schnorr448_digest_t)
_P_AUX_RAND = ctypes.POINTER(schnorr448_aux_rand_t)
_P_XPRV = ctypes.POINTER(schnorr448_xprv_t)
_P_XPUB = ctypes.POINTER(schnorr448_xpub_t)
_P_SESSION_RAND = ctypes.POINTER(schnorr448_musig2_session_rand_t)
_P_PUBNONCE = ctypes.POINTER(schnorr448_musig2_pubnonce_t)
_P_AGGNONCE = ctypes.POINTER(schnorr448_musig2_aggnonce_t)
_P_PSIG = ctypes.POINTER(schnorr448_musig2_psig_t)
_P_SECNONCE = ctypes.POINTER(schnorr448_musig2_secnonce_t)
_P_KEYAGG_CTX = ctypes.POINTER(schnorr448_musig2_keyagg_ctx_t)
_P_SESSION = ctypes.POINTER(schnorr448_musig2_session_t)
_P_U8 = ctypes.POINTER(ctypes.c_uint8)

# Core Decaf448 Scalar Arithmetic mod l (`decaf448.h`) — 6 functions
decaf448_scalar_validate = _libdecaf448.decaf448_scalar_validate
decaf448_scalar_validate.argtypes = [_P_SCALAR]
decaf448_scalar_validate.restype = ctypes.c_int

decaf448_scalar_reduce_wide = _libdecaf448.decaf448_scalar_reduce_wide
decaf448_scalar_reduce_wide.argtypes = [_P_SCALAR, _P_WIDE_SCALAR]
decaf448_scalar_reduce_wide.restype = ctypes.c_int

decaf448_scalar_add = _libdecaf448.decaf448_scalar_add
decaf448_scalar_add.argtypes = [_P_SCALAR, _P_SCALAR, _P_SCALAR]
decaf448_scalar_add.restype = ctypes.c_int

decaf448_scalar_sub = _libdecaf448.decaf448_scalar_sub
decaf448_scalar_sub.argtypes = [_P_SCALAR, _P_SCALAR, _P_SCALAR]
decaf448_scalar_sub.restype = ctypes.c_int

decaf448_scalar_mul = _libdecaf448.decaf448_scalar_mul
decaf448_scalar_mul.argtypes = [_P_SCALAR, _P_SCALAR, _P_SCALAR]
decaf448_scalar_mul.restype = ctypes.c_int

decaf448_scalar_neg = _libdecaf448.decaf448_scalar_neg
decaf448_scalar_neg.argtypes = [_P_SCALAR, _P_SCALAR]
decaf448_scalar_neg.restype = ctypes.c_int

# Core Decaf448 Prime-Order Group Operations (`decaf448.h`) — 9 functions
decaf448_element_identity = _libdecaf448.decaf448_element_identity
decaf448_element_identity.argtypes = [_P_ELEMENT]
decaf448_element_identity.restype = ctypes.c_int

decaf448_element_generator = _libdecaf448.decaf448_element_generator
decaf448_element_generator.argtypes = [_P_ELEMENT]
decaf448_element_generator.restype = ctypes.c_int

decaf448_element_validate = _libdecaf448.decaf448_element_validate
decaf448_element_validate.argtypes = [_P_ELEMENT]
decaf448_element_validate.restype = ctypes.c_int

decaf448_element_equal = _libdecaf448.decaf448_element_equal
decaf448_element_equal.argtypes = [_P_ELEMENT, _P_ELEMENT]
decaf448_element_equal.restype = ctypes.c_int

decaf448_element_add = _libdecaf448.decaf448_element_add
decaf448_element_add.argtypes = [_P_ELEMENT, _P_ELEMENT, _P_ELEMENT]
decaf448_element_add.restype = ctypes.c_int

decaf448_element_sub = _libdecaf448.decaf448_element_sub
decaf448_element_sub.argtypes = [_P_ELEMENT, _P_ELEMENT, _P_ELEMENT]
decaf448_element_sub.restype = ctypes.c_int

decaf448_element_neg = _libdecaf448.decaf448_element_neg
decaf448_element_neg.argtypes = [_P_ELEMENT, _P_ELEMENT]
decaf448_element_neg.restype = ctypes.c_int

decaf448_element_scalarmul = _libdecaf448.decaf448_element_scalarmul
decaf448_element_scalarmul.argtypes = [_P_ELEMENT, _P_ELEMENT, _P_SCALAR]
decaf448_element_scalarmul.restype = ctypes.c_int

decaf448_element_scalarmul_base = _libdecaf448.decaf448_element_scalarmul_base
decaf448_element_scalarmul_base.argtypes = [_P_ELEMENT, _P_SCALAR]
decaf448_element_scalarmul_base.restype = ctypes.c_int

# Core Private / Public Keys, Tweaking & Zeroization (`decaf448.h`) — 6 functions
decaf448_seckey_validate = _libdecaf448.decaf448_seckey_validate
decaf448_seckey_validate.argtypes = [_P_SECKEY]
decaf448_seckey_validate.restype = ctypes.c_int

decaf448_pubkey_validate = _libdecaf448.decaf448_pubkey_validate
decaf448_pubkey_validate.argtypes = [_P_PUBKEY]
decaf448_pubkey_validate.restype = ctypes.c_int

decaf448_pubkey_from_seckey = _libdecaf448.decaf448_pubkey_from_seckey
decaf448_pubkey_from_seckey.argtypes = [_P_PUBKEY, _P_SECKEY]
decaf448_pubkey_from_seckey.restype = ctypes.c_int

decaf448_seckey_tweak_add = _libdecaf448.decaf448_seckey_tweak_add
decaf448_seckey_tweak_add.argtypes = [_P_SECKEY, _P_SECKEY, _P_TWEAK]
decaf448_seckey_tweak_add.restype = ctypes.c_int

decaf448_pubkey_tweak_add = _libdecaf448.decaf448_pubkey_tweak_add
decaf448_pubkey_tweak_add.argtypes = [_P_PUBKEY, _P_PUBKEY, _P_TWEAK]
decaf448_pubkey_tweak_add.restype = ctypes.c_int

decaf448_zeroize = _libdecaf448.decaf448_zeroize
decaf448_zeroize.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
decaf448_zeroize.restype = None

# Hedged Deterministic SHA-256 Schnorr Signatures (`schnorr448.h`) — 2 functions
schnorr448_sign = _libschnorr448.schnorr448_sign
schnorr448_sign.argtypes = [_P_SIG, _P_SECKEY, _P_DIGEST, _P_AUX_RAND]
schnorr448_sign.restype = ctypes.c_int

schnorr448_verify = _libschnorr448.schnorr448_verify
schnorr448_verify.argtypes = [_P_PUBKEY, _P_DIGEST, _P_SIG]
schnorr448_verify.restype = ctypes.c_int

# HMAC-SHA256 BIP-32-Like Hierarchical Key Derivation (`schnorr448.h`) — 5 functions
schnorr448_bip32_master_from_seed = _libschnorr448.schnorr448_bip32_master_from_seed
schnorr448_bip32_master_from_seed.argtypes = [_P_XPRV, _P_U8, ctypes.c_size_t]
schnorr448_bip32_master_from_seed.restype = ctypes.c_int

schnorr448_bip32_xpub_from_xprv = _libschnorr448.schnorr448_bip32_xpub_from_xprv
schnorr448_bip32_xpub_from_xprv.argtypes = [_P_XPUB, _P_XPRV]
schnorr448_bip32_xpub_from_xprv.restype = ctypes.c_int

schnorr448_bip32_derive_xprv = _libschnorr448.schnorr448_bip32_derive_xprv
schnorr448_bip32_derive_xprv.argtypes = [_P_XPRV, _P_XPRV, ctypes.c_uint32]
schnorr448_bip32_derive_xprv.restype = ctypes.c_int

schnorr448_bip32_derive_xpub = _libschnorr448.schnorr448_bip32_derive_xpub
schnorr448_bip32_derive_xpub.argtypes = [_P_XPUB, _P_XPUB, ctypes.c_uint32]
schnorr448_bip32_derive_xpub.restype = ctypes.c_int

schnorr448_bip32_derive_xpub_tweak = _libschnorr448.schnorr448_bip32_derive_xpub_tweak
schnorr448_bip32_derive_xpub_tweak.argtypes = [_P_XPUB, _P_TWEAK, _P_XPUB, ctypes.c_uint32]
schnorr448_bip32_derive_xpub_tweak.restype = ctypes.c_int

# MuSig2* (BIP-0327) n-of-n Two-Round Schnorr Multi-Signatures (`schnorr448.h`) — 11 functions
schnorr448_musig2_key_sort = _libschnorr448.schnorr448_musig2_key_sort
schnorr448_musig2_key_sort.argtypes = [_P_PUBKEY, ctypes.c_size_t]
schnorr448_musig2_key_sort.restype = ctypes.c_int

schnorr448_musig2_key_agg = _libschnorr448.schnorr448_musig2_key_agg
schnorr448_musig2_key_agg.argtypes = [_P_KEYAGG_CTX, _P_PUBKEY, ctypes.c_size_t]
schnorr448_musig2_key_agg.restype = ctypes.c_int

schnorr448_musig2_apply_tweak = _libschnorr448.schnorr448_musig2_apply_tweak
schnorr448_musig2_apply_tweak.argtypes = [_P_KEYAGG_CTX, _P_KEYAGG_CTX, _P_TWEAK]
schnorr448_musig2_apply_tweak.restype = ctypes.c_int

schnorr448_musig2_nonce_gen = _libschnorr448.schnorr448_musig2_nonce_gen
schnorr448_musig2_nonce_gen.argtypes = [
    _P_SECNONCE,
    _P_PUBNONCE,
    _P_SESSION_RAND,
    _P_SECKEY,
    _P_PUBKEY,
    _P_PUBKEY,
    _P_DIGEST,
    _P_U8,
    ctypes.c_size_t,
]
schnorr448_musig2_nonce_gen.restype = ctypes.c_int

schnorr448_musig2_counter_nonce_gen = _libschnorr448.schnorr448_musig2_counter_nonce_gen
schnorr448_musig2_counter_nonce_gen.argtypes = [
    _P_SECNONCE,
    _P_PUBNONCE,
    ctypes.c_uint64,
    _P_SECKEY,
    _P_PUBKEY,
    _P_PUBKEY,
    _P_DIGEST,
    _P_U8,
    ctypes.c_size_t,
]
schnorr448_musig2_counter_nonce_gen.restype = ctypes.c_int

schnorr448_musig2_nonce_agg = _libschnorr448.schnorr448_musig2_nonce_agg
schnorr448_musig2_nonce_agg.argtypes = [_P_AGGNONCE, _P_PUBNONCE, ctypes.c_size_t]
schnorr448_musig2_nonce_agg.restype = ctypes.c_int

schnorr448_musig2_session_init = _libschnorr448.schnorr448_musig2_session_init
schnorr448_musig2_session_init.argtypes = [
    _P_SESSION,
    _P_KEYAGG_CTX,
    _P_AGGNONCE,
    _P_DIGEST,
]
schnorr448_musig2_session_init.restype = ctypes.c_int

schnorr448_musig2_partial_sign = _libschnorr448.schnorr448_musig2_partial_sign
schnorr448_musig2_partial_sign.argtypes = [_P_PSIG, _P_SECNONCE, _P_SECKEY, _P_SESSION]
schnorr448_musig2_partial_sign.restype = ctypes.c_int

schnorr448_musig2_partial_verify = _libschnorr448.schnorr448_musig2_partial_verify
schnorr448_musig2_partial_verify.argtypes = [_P_PSIG, _P_PUBNONCE, _P_PUBKEY, _P_SESSION]
schnorr448_musig2_partial_verify.restype = ctypes.c_int

schnorr448_musig2_partial_sig_agg = _libschnorr448.schnorr448_musig2_partial_sig_agg
schnorr448_musig2_partial_sig_agg.argtypes = [_P_SIG, _P_PSIG, ctypes.c_size_t, _P_SESSION]
schnorr448_musig2_partial_sig_agg.restype = ctypes.c_int

schnorr448_musig2_deterministic_sign = _libschnorr448.schnorr448_musig2_deterministic_sign
schnorr448_musig2_deterministic_sign.argtypes = [
    _P_PUBNONCE,
    _P_PSIG,
    _P_SECKEY,
    _P_AGGNONCE,
    _P_PUBKEY,
    ctypes.c_size_t,
    _P_TWEAK,
    ctypes.c_size_t,
    _P_DIGEST,
    _P_AUX_RAND,
]
schnorr448_musig2_deterministic_sign.restype = ctypes.c_int

__all__ = [
    "DECAF448_ELEMENT_LEN",
    "DECAF448_ERR_INVALID_ELEMENT",
    "DECAF448_ERR_INVALID_KEY",
    "DECAF448_ERR_INVALID_SCALAR",
    "DECAF448_ERR_INVALID_TWEAK",
    "DECAF448_ERR_NOT_EQUAL",
    "DECAF448_ERR_NULL_PTR",
    "DECAF448_OK",
    "DECAF448_PUBKEY_LEN",
    "DECAF448_SCALAR_LEN",
    "DECAF448_WIDE_SCALAR_LEN",
    "SCHNORR448_AUX_RAND_LEN",
    "SCHNORR448_CHAINCODE_LEN",
    "SCHNORR448_DIGEST_LEN",
    "SCHNORR448_ERR_DERIVATION",
    "SCHNORR448_ERR_HARDENED_PUB",
    "SCHNORR448_ERR_INVALID_CONTEXT",
    "SCHNORR448_ERR_INVALID_EXTRA_IN",
    "SCHNORR448_ERR_INVALID_KEY",
    "SCHNORR448_ERR_INVALID_NONCE",
    "SCHNORR448_ERR_INVALID_PARTIAL_SIG",
    "SCHNORR448_ERR_INVALID_SEED",
    "SCHNORR448_ERR_INVALID_SIG",
    "SCHNORR448_ERR_INVALID_SIGNER_COUNT",
    "SCHNORR448_ERR_INVALID_TWEAK",
    "SCHNORR448_ERR_NULL_PTR",
    "SCHNORR448_ERR_VERIFY_FAILED",
    "SCHNORR448_HARDENED_BIT",
    "SCHNORR448_MUSIG2_AGGNONCE_LEN",
    "SCHNORR448_MUSIG2_KEYAGG_CTX_LEN",
    "SCHNORR448_MUSIG2_PSIG_LEN",
    "SCHNORR448_MUSIG2_PUBNONCE_LEN",
    "SCHNORR448_MUSIG2_SECNONCE_LEN",
    "SCHNORR448_MUSIG2_SESSION_LEN",
    "SCHNORR448_MUSIG2_SESSION_RAND_LEN",
    "SCHNORR448_OK",
    "SCHNORR448_SIG_LEN",
    "decaf448_element_add",
    "decaf448_element_equal",
    "decaf448_element_generator",
    "decaf448_element_identity",
    "decaf448_element_neg",
    "decaf448_element_scalarmul",
    "decaf448_element_scalarmul_base",
    "decaf448_element_sub",
    "decaf448_element_t",
    "decaf448_element_validate",
    "decaf448_pubkey_from_seckey",
    "decaf448_pubkey_t",
    "decaf448_pubkey_tweak_add",
    "decaf448_pubkey_validate",
    "decaf448_scalar_add",
    "decaf448_scalar_mul",
    "decaf448_scalar_neg",
    "decaf448_scalar_reduce_wide",
    "decaf448_scalar_sub",
    "decaf448_scalar_t",
    "decaf448_scalar_validate",
    "decaf448_seckey_t",
    "decaf448_seckey_tweak_add",
    "decaf448_seckey_validate",
    "decaf448_status_t",
    "decaf448_tweak_t",
    "decaf448_wide_scalar_t",
    "decaf448_zeroize",
    "load_shared_libraries",
    "resolve_shared_libraries",
    "schnorr448_aux_rand_t",
    "schnorr448_bip32_derive_xprv",
    "schnorr448_bip32_derive_xpub",
    "schnorr448_bip32_derive_xpub_tweak",
    "schnorr448_bip32_master_from_seed",
    "schnorr448_bip32_xpub_from_xprv",
    "schnorr448_chaincode_t",
    "schnorr448_digest_t",
    "schnorr448_musig2_aggnonce_t",
    "schnorr448_musig2_apply_tweak",
    "schnorr448_musig2_counter_nonce_gen",
    "schnorr448_musig2_deterministic_sign",
    "schnorr448_musig2_key_agg",
    "schnorr448_musig2_key_sort",
    "schnorr448_musig2_keyagg_ctx_t",
    "schnorr448_musig2_nonce_agg",
    "schnorr448_musig2_nonce_gen",
    "schnorr448_musig2_partial_sig_agg",
    "schnorr448_musig2_partial_sign",
    "schnorr448_musig2_partial_verify",
    "schnorr448_musig2_psig_t",
    "schnorr448_musig2_pubnonce_t",
    "schnorr448_musig2_secnonce_t",
    "schnorr448_musig2_session_init",
    "schnorr448_musig2_session_rand_t",
    "schnorr448_musig2_session_t",
    "schnorr448_sig_t",
    "schnorr448_sign",
    "schnorr448_status_t",
    "schnorr448_verify",
    "schnorr448_xprv_t",
    "schnorr448_xpub_t",
]

# `schnorr448` Python Bindings

Zero-dependency Python 3.9+ bindings for **`schnorr448.zig`**, providing **hedged deterministic SHA-256 Schnorr signatures**, **HMAC-SHA256 BIP-32-like hierarchical key derivation**, and **MuSig2\*** ($n$-of-$n$ two-round Schnorr multi-signatures) over the RFC 9496 **Decaf448** prime-order elliptic curve group.

All scalar, curve, encoding, transcript hashing, and constant-time secret wiping operations delegate 100% to the freestanding Zig C ABI (`libschnorr448` + `libdecaf448`).

## Installation & Layout

Install from PyPI (uses prebuilt shared libraries — no Zig compiler required):

```sh
pip install schnorr448
```

Or install directly from the repository root:

```sh
pip install ./python
```

- `src/schnorr448/`: Safe, idiomatic, zeroizing Python package (`schnorr448`) with redacted secret representations, constant-time equality, context-manager/finalizer secret wiping, linear single-use `SecNonce` enforcement, and internal `ctypes` C ABI bindings (`_ffi`, `_build`) with automatic on-demand Zig shared-library compilation cached in the system temporary directory (or prebuilt loading via `SCHNORR448_LIB_DIR` / `DECAF448_LIB_DIR`).
- `tests/`: Unit, RFC 9496, BIP-32, Schnorr, MuSig2\*, C ABI, and `profile.txt` conformance test suites.

## Usage Example

```python
from schnorr448 import (
    ChildIndex,
    ExtendedSecretKey,
    KeyAggContext,
    NonceGenOptions,
    nonce_agg,
    nonce_gen,
    sort_pubkeys,
    verify,
)

seed = bytes([0x42]) * 32
with ExtendedSecretKey.master_from_seed(seed) as master:
    account = master.derive_child(ChildIndex.hardened(44))
    account_xpub = account.to_extended_public()

    child_xprv = account.derive_child(ChildIndex.normal(7))
    child_xpub = account_xpub.derive_child(ChildIndex.normal(7))
    assert child_xprv.to_extended_public() == child_xpub

    digest = bytes([0x11]) * 32
    sig = child_xprv.sign_hedged(digest, bytes([0xA5]) * 32)
    child_xpub.verify(digest, sig)

# 2-of-2 MuSig2* multi-signature
sk0 = ExtendedSecretKey.master_from_seed(b"musig2-signer-0-seed-0123456789").secret_key()
sk1 = ExtendedSecretKey.master_from_seed(b"musig2-signer-1-seed-0123456789").secret_key()
pks = [sk0.public_key(), sk1.public_key()]
sort_pubkeys(pks)

ctx = KeyAggContext.aggregate(pks)
sn0, pn0 = nonce_gen(bytes([0x11]) * 32, sk0.public_key(), NonceGenOptions(seckey=sk0))
sn1, pn1 = nonce_gen(bytes([0x22]) * 32, sk1.public_key(), NonceGenOptions(seckey=sk1))

# Order nonces to match sorted participant list
ordered = sorted([(sk0, pn0, sn0), (sk1, pn1, sn1)], key=lambda item: item[0].public_key())
session = ctx.start_session(nonce_agg([item[1] for item in ordered]), digest)
psigs = [session.partial_sign(item[2], item[0]) for item in ordered]
agg_sig = session.aggregate_partial_sigs(psigs)
verify(ctx.aggregate_public_key(), digest, agg_sig)
```

## Environment Variables

- `SCHNORR448_LIB_DIR`: Load prebuilt `libschnorr448.{dylib,so,dll}` (and `libdecaf448.{dylib,so,dll}` unless `DECAF448_LIB_DIR` is also set) instead of invoking `zig`.
- `DECAF448_LIB_DIR`: Optional directory override for `libdecaf448.{dylib,so,dll}` when `SCHNORR448_LIB_DIR` is set.
- `ZIG`: Path to the Zig 0.17.1+ compiler binary (defaults to `"zig"`).
- `SCHNORR448_ZIG_OPTIMIZE`: Zig optimization mode when compiling from source (defaults to `"ReleaseFast"`).
- `SCHNORR448_ZIG_TARGET`: Optional explicit Zig target triple.

## Running Tests & Building Distributions

From the repository root:

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=python/src python3 -m unittest discover -s python/tests -v

# Build sdist + all 8 platform wheels into python/dist/
./python/scripts/build_dist.py
```

See [`docs/publishing.md`](../docs/publishing.md#2-python--pypi-schnorr448) for PyPI publication instructions.

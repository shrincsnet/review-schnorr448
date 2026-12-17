# Schnorr448.zig and libschnorr448

*__NB: The library has not undergone a full audit yet; use it at your own risks.
It is strictly advised against using the library in any production system.__*

A minimal, human-auditable, native Zig implementation of **hedged deterministic SHA-256 Schnorr signatures**, **HMAC-SHA256 BIP-32-like hierarchical key derivation**, and **MuSig2*** (adapted from [BIP-0327](https://github.com/bitcoin/bips/blob/master/bip-0327.mediawiki)) over the **Decaf448** prime-order elliptic curve group ([RFC 9496](https://www.rfc-editor.org/rfc/rfc9496)), built strictly on top of [`decaf448.zig`](https://github.com/cyphernet-labs/decaf448.zig). Exports a pure Zig module (`schnorr448`), a freestanding static C library (`libschnorr448.a` + `include/schnorr448.h`), and zero-dependency wrappers for **Rust** (`rust/`), **Swift** (`swift/`), **Kotlin** (`kotlin/`), **Python** (`python/`), and **JavaScript / TypeScript** (`js/`).

This library uses its own Decaf448 signature, key derivation and multisignature formats. Bitcoin implementations of BIPs 340, 32 and 327 use different keys and transcripts. See the [standards review and test results](docs/audit-astra6.3max-361113.md) for the differences and the limits of the checks.

Designed for security-critical systems, hardware wallets, and bare-metal embedded targets:

- **Small & auditable**: 1,671 non-comment lines of production Zig across 6 focused files (plus 186 non-comment lines in `include/schnorr448.h`) — readable end-to-end by a single human reviewer, with all field, scalar, curve, group encoding, key validation, and homomorphic tweak math delegated to `decaf448.zig`.
- **Zero `libc`, zero allocator**: Pure freestanding Zig (`Zig 0.17.1`), fixed-size stack structs, no OS syscalls, no heap allocation, no OS RNG, and a single pinned git-submodule dependency (`deps/decaf448.zig`).
- **Wide scalar expansion** takes the first 112 bytes of four domain-separated SHA-256 or HMAC-SHA256 blocks and reduces the little-endian integer modulo $\ell$. This profile uses a wider input than the 64-byte example in RFC 9496 §5.4.
- **MuSig2 aggregation** produces the same 112-byte `(R || s)` format as single-signer signatures. Verify the result with `schnorr448_verify` or `schnorr448::verify`. The library supports plain additive tweaks, watch-only child derivation, partial verification, counter-mode nonces and a stateless last signer.
- **Secret handling** uses explicit zeroization for sensitive buffers, including the single-use MuSig2 secret nonce. See [caller responsibilities](#5-secret-memory-wiping-protocol-pitfalls-threat-model--known-limitations) for the limits of this protection.

### Scope

| In Scope | Out of Scope |
| --- | --- |
| Domain-separated BIP-340-style tagged SHA-256 & zeroizing HMAC-SHA256 | Re-implementing Goldilocks $\mathbb{F}_p$, $\mathbb{Z}_\ell$, Edwards448, or Decaf448 math (delegated to `decaf448.zig`) |
| 112-byte counter-mode scalar expansion mod $\ell$ | EdDSA / Ed448 (RFC 8032) signing or 57-byte Edwards448 point encodings |
| Hedged deterministic Schnorr sign & strict non-malleable verify (32-byte digests) | Arbitrary-length streaming message signing (callers pre-hash to 32 bytes) |
| HMAC-SHA256 BIP-32-like `xprv`/`xpub` derivation + non-hardened child tweak export | X448 Diffie-Hellman, ECIES, or encryption schemes |
| MuSig2* adapted from BIP-0327, $n$-of-$n$ multi-signatures, tweaking, blame, counter & stateless modes | Threshold ($t$-of-$n$) signatures (FROST), interactive DKG, or batch verification |
| Freestanding typed C99/C11/C++ static library & zero-dependency Rust, Swift, Kotlin, Python & JS/Wasm wrappers | BIP-39 mnemonics, Base58/Bech32 serialization, OS RNG, or heap allocation |

---

## Protocol Specification

All protocol hashes use 12 pairwise-distinct domain-separation tags centralized in `src/hash.zig`:

| Constant | Tag String | Primitive | Counter / Width | Purpose |
| --- | --- | --- | --- | --- |
| `schnorr_aux` | `"decaf448/schnorr/aux"` | Tagged SHA-256 | `0..1` (56 B) | Single-signer auxiliary randomness mask XORed with `sk` |
| `schnorr_nonce` | `"decaf448/schnorr/nonce"` | Tagged SHA-256 | `0..3` (112 B → mod $\ell$) | Single-signer Schnorr nonce $k$ |
| `schnorr_challenge` | `"decaf448/schnorr/challenge"` | Tagged SHA-256 | `0..3` (112 B → mod $\ell$) | Schnorr & MuSig2* challenge $e$ |
| `bip32_master` | `"decaf448/bip32/master"` | HMAC-SHA256 key | — | Master `PRK` extraction from seed ($\ge 16$ B) |
| `bip32_tweak` | `"decaf448/bip32/tweak"` | HMAC-SHA256 | `1..4` (112 B → mod $\ell$) | Master secret key and child additive tweak |
| `bip32_chain` | `"decaf448/bip32/chain"` | HMAC-SHA256 | `0x01` (32 B) | Master and child 32-byte chain code |
| `musig_keyagg_list` | `"decaf448/musig2/keyagg-list"` | Tagged SHA-256 | 32 B | Participant public key list hash $L$ |
| `musig_keyagg_coeff` | `"decaf448/musig2/keyagg-coeff"` | Tagged SHA-256 | `0..3` (112 B → mod $\ell$) | Per-signer MuSig2* key aggregation coefficient $a_i$ |
| `musig_aux` | `"decaf448/musig2/aux"` | Tagged SHA-256 | `0..1` (56 B) | MuSig2* `session_rand` / `aux_rand` mask XORed with `sk` |
| `musig_nonce` | `"decaf448/musig2/nonce"` | Tagged SHA-256 | `0..3` (112 B → mod $\ell$) | MuSig2* nonce scalars $k_1$ (`0x00`), $k_2$ (`0x01`) |
| `musig_noncecoef` | `"decaf448/musig2/noncecoef"` | Tagged SHA-256 | `0..3` (112 B → mod $\ell$) | MuSig2* aggregated nonce binding coefficient $b$ |
| `musig_det_nonce` | `"decaf448/musig2/deterministic-nonce"` | Tagged SHA-256 | `0..3` (112 B → mod $\ell$) | Stateless `DeterministicSign` nonce scalars $k_1, k_2$ |

### Core Primitives & Single-Signer Protocols

- **Tagged SHA-256 (`taggedSha256`)**: $\text{SHA-256}(\text{SHA-256}(\text{tag}) \parallel \text{SHA-256}(\text{tag}) \parallel \text{chunks}\dots)$, with the 64-byte prefix precomputed at `comptime`.
- **Wide scalar expansion**
  - `expandTaggedToScalar(tag, chunks)`: concatenates `taggedSha256(tag, chunks || counter)` for `counter = 0..3`, truncates to the first 112 bytes, and reduces via `decaf448.Scalar.fromBytesWide` (little-endian mod $\ell$).
  - `expandHmacToScalar(prk, domain)`: concatenates `HMAC-SHA256(prk, domain || counter)` for `counter = 1..4`, truncates to the first 112 bytes, and reduces via `decaf448.Scalar.fromBytesWide`.
- **Schnorr signatures (`112` bytes: `R || s`) over 32-byte `digest`**:
  - `sign(sk, digest, aux_rand)`: validates canonical $x \in [1, \ell - 1]$, computes canonical `pk = (x * G).encode()`, masks `masked_x = sk XOR expandTagged56(schnorr_aux, aux_rand orelse zero32)`, derives $k = \text{expandTaggedToScalar}(\text{schnorr\_nonce}, \text{masked\_x} \parallel \text{pk} \parallel \text{digest})$ (rejecting $k = 0$), computes `R = (k * G).encode()`, derives $e = \text{expandTaggedToScalar}(\text{schnorr\_challenge}, R \parallel \text{pk} \parallel \text{digest})$, computes $s = (k + e \cdot x) \bmod \ell$, and outputs `R || s.toBytes()`.
  - `verify(pk, digest, sig)`: decodes canonical non-identity $P$, canonical $R = \text{sig}[0..56]$, and canonical $s = \text{sig}[56..112] < \ell$, recomputes $e$, and checks $s \cdot G = R + e \cdot P$ via `decaf448.Element.eql`.
- **BIP-32-like extended keys (`88` bytes: 56-byte key + 32-byte `chain_code`)**:
  - `masterFromSeed(seed)` (`seed.len >= 16`): `PRK = HMAC-SHA256(bip32_master, seed)`, `seckey = expandHmacToScalar(PRK, bip32_tweak)` (rejecting $0$), `chain_code = HMAC-SHA256(PRK, bip32_chain || 0x01)`.
  - `deriveChildSecret(parent, index)`: hardened (`index >= 0x8000_0000`) hashes `0x00 || parent.seckey || be32(index)`; non-hardened (`index < 0x8000_0000`) hashes `0x01 || derivePublicKey(parent.seckey) || be32(index)` under `HMAC-SHA256(parent.chain_code, ...)`, expands `tweak` and `child_cc`, and adds `tweak` via `decaf448.tweakAddSecret` (mapping zero cancellation to `DerivationFailed`).
  - `deriveChildPublic` / `deriveChildPublicWithTweak(parent, index)`: rejects hardened indices (`HardenedPublicDerivation`), validates canonical non-identity `parent.pubkey`, evaluates the identical non-hardened `PRK`/`tweak`/`child_cc`, adds `tweak * G` via `decaf448.tweakAddPublic`, and (`WithTweak`) returns `{ xpub, tweak }` so callers can feed `tweak` directly into MuSig2* `applyTweak`.

### MuSig2* over Decaf448

The protocol adapts [BIP 327](https://github.com/bitcoin/bips/blob/master/bip-0327.mediawiki) to full, canonical Decaf448 encodings. Only plain additive tweaks are supported. The x-only parity state in BIP 327 has no role here.

Each signer should build its own context from the agreed ordered keys and tweaks, check its membership, and match every nonce and partial to its signer. Treat `KeyAggContext` and `Session` strictly as local caches and never deserialize or accept them from an untrusted party — their field encodings alone cannot authenticate a participant list or a session.

- **Key Sorting (`sortPubkeys`) & Aggregation (`keyAgg`)**:
  - `sortPubkeys` sorts $1 \le u < 2^{32}$ public keys in-place in ascending unsigned lexicographical byte order with zero allocation.
  - `keyAgg` validates every `pk_i` as a canonical non-identity Decaf448 point (supporting duplicates), hashes $L = \text{taggedSha256}(\text{musig\_keyagg\_list}, \text{pk}_1 \parallel \dots \parallel \text{pk}_u)$, selects `second_key` as the first $\text{pk}_j \ne \text{pk}_0$ (or `[0; 56]` if all keys are equal), assigns $a_i = 1$ whenever $\text{pk}_i = \text{second\_key}$ and $a_i = \text{expandTaggedToScalar}(\text{musig\_keyagg\_coeff}, L \parallel \text{pk}_i)$ otherwise, computes $Q = \sum a_i \cdot P_i$ (rejecting $Q = \mathcal{I}$ with `DerivationFailed`), and initializes `KeyAggContext` (`200` B) with `tweak_acc = 0`.
- **Additive Key Tweaking (`applyTweak`)**:
  - Accepts any canonical tweak $t \in [0, \ell - 1]$ and updates $Q' = Q + t \cdot G$ (rejecting $Q' = \mathcal{I}$ with `DerivationFailed`) and $\text{tacc}' = (\text{tacc} + t) \bmod \ell$. Chains of arbitrary length commute and compose directly with `deriveChildPublicWithTweak`.
- **Nonce Generation (`nonceGen`, `counterNonceGen`)**:
  - `nonceGen` binds canonical non-identity `pk` into `SecNonce` (`168` B). If `sk` is provided, sets `rand_len = 56` and `rand_bytes = sk XOR expandTagged56(musig_aux, session_rand)`; otherwise sets `rand_len = 32` and `rand_bytes = session_rand`. Expands $k_1$ (`0x00`) and $k_2$ (`0x01`) under `musig_nonce` over the unambiguous prefix-free transcript `rand_len (1 B) || rand_bytes || pk (56 B) || aggpk_flag (1 B) || aggpk? || digest_flag (1 B) || digest? || be32(extra_in.len) (4 B) || extra_in || nonce_idx (1 B)`, rejecting $k_1 = 0$ or $k_2 = 0$, and outputs `PubNonce = (k1 * G).encode() || (k2 * G).encode()` (`112` B).
  - `counterNonceGen` encodes `counter: u64` as `[0; 24] || be64(counter)` and delegates to `nonceGen` with mandatory `sk`.
- **Nonce Aggregation (`nonceAgg`) & Session Initialization (`sessionInit`)**:
  - `nonceAgg` rejects non-canonical or identity components in individual `PubNonce`s, sums $R_1 = \sum R_{i,1}$ and $R_2 = \sum R_{i,2}$, and encodes `AggNonce` (`112` B) allowing identity components (`[0; 56]`) per BIP-0327 `cbytes_ext`.
  - `sessionInit` decodes `AggNonce` via `cpoint_ext` (identity allowed, non-canonical rejected), computes $b = \text{expandTaggedToScalar}(\text{musig\_noncecoef}, \text{aggnonce} \parallel Q \parallel \text{digest})$, computes $R' = R_1 + b \cdot R_2$ with constant-time `Element.ctSelect` fallback $R = G$ when $R' = \mathcal{I}$, and computes the standard Schnorr challenge $e = \text{expandTaggedToScalar}(\text{schnorr\_challenge}, R \parallel Q \parallel \text{digest})$, populating `Session` (`368` B).
- **Partial Signing, Verification, Aggregation & Stateless Last Signer**:
  - `partialSign` copies `*SecNonce` to a `defer`-wiped stack local and **immediately wipes the caller's `*SecNonce`** before any fallible check (in C, even if another required pointer is `NULL`). Checks `derivePublicKey(sk) == secnonce.pk` in constant time, computes $s_i = (k_1 + b \cdot k_2 + e \cdot a_i \cdot x_i) \bmod \ell$, and performs BIP-0327 footnote-13 fault-detection self-verification $s_i \cdot G = (k_1 \cdot G) + b \cdot (k_2 \cdot G) + (e \cdot a_i) \cdot P_i$ before returning.
  - `partialVerify` verifies $s_i \cdot G = (R_{i,1} + b \cdot R_{i,2}) + (e \cdot a_i) \cdot P_i$ for identifiable aborts.
  - `partialSigAgg` sums $s = (\sum s_i + e \cdot \text{tacc}) \bmod \ell$ and outputs the library's 112-byte `(R || s)` verifiable directly by `schnorr448_verify`.
  - `deterministicSign` recomputes `KeyAggContext` internally from the ordered `pubkeys` and plain additive `tweaks`, verifies signer membership (`derivePublicKey(sk)` in `pubkeys`) without early exit, masks `sk` via `expandTagged56(musig_aux, aux_rand orelse zero32)`, expands $k_1, k_2$ under `musig_det_nonce` over `masked_sk || aggothernonce || Q || digest || idx` (accepting identity components in `aggothernonce` via `cpoint_ext`), forms `pubnonce` and `aggnonce`, initializes `Session`, and delegates to `partialSign`.

---

## Architecture & Code Layout

All protocol logic sits strictly above the public `decaf448` Zig module, with all hashing and secret-state wiping centralized in `src/hash.zig`:

```text
deps/decaf448.zig (decaf448 module) ──┬──▶ src/hash.zig ──┬──▶ src/schnorr.zig ──┐
                                      │                   ├──▶ src/bip32.zig   ──┼──▶ src/root.zig ──▶ src/c_api.zig ──▶ include/schnorr448.h
                                      │                   └──▶ src/musig2.zig  ──┘                                                ▲
                                      └───────────────────────(direct imports)───┘                                                │
deps/decaf448.zig/include/decaf448.h ─────────────────────────────────────────────────────────────────────────────────────────────┘
```

| File | Prod Lines | Prod SLOC* | Purpose |
| --- | ---: | ---: | --- |
| `src/hash.zig` | 154 | 110 | 12 domain tags, comptime-prehashed tagged SHA-256, 112-byte expansion, zeroizing RFC 2104 HMAC-SHA256 |
| `src/schnorr.zig` | 130 | 54 | Hedged deterministic 112-byte `(R \|\| s)` `sign` and strict non-malleable `verify` |
| `src/bip32.zig` | 212 | 105 | `masterFromSeed`, `toExtendedPublic`, `deriveChildSecret`, `deriveChildPublic`, `deriveChildPublicWithTweak` |
| `src/musig2.zig` | 1,140 | 765 | Cached-context MuSig2* multi-signatures, tweaking, blame, counter & stateless modes |
| `src/root.zig` | 114 | 45 | Pure-Zig public module re-exports (zero C `export fn` symbols) |
| `src/c_api.zig` | 844 | 592 | 18 `callconv(.c)` `schnorr448_*` exports, ABI layout assertions, null & aliasing guards, secret wiping |
| `include/schnorr448.h` | 663 | 186 | Freestanding C99/C11/C++ header (`<stddef.h>`, `<stdint.h>`, `"decaf448.h"` only) |
| **Total (`src/*.zig`)** | **2,594** | **1,671** | *(Plus inline unit, RFC 4231, MuSig2*, C ABI parity, and taint tests)* |

*\*Non-comment, non-blank production source lines (excluding inline `test` sections).*

---

## Building & Testing

Requires **Zig `0.17.1`** (`minimum_zig_version` in `build.zig.zon`) and the `deps/decaf448.zig` git submodule:

```sh
# Clone with submodule (or initialize in an existing checkout)
git submodule update --init --recursive

# Build static library and install C header into zig-out/
zig build -Doptimize=ReleaseFast
# Produces:
#   zig-out/lib/libschnorr448.a
#   zig-out/include/schnorr448.h

# Run the native Zig, C ABI, dual-library and conformance suites,
# including the pinned decaf448 dependency's Zig and C ABI tests.
zig build test --summary all
zig build test -Doptimize=ReleaseSafe --summary all
zig build test -Doptimize=ReleaseFast --summary all
zig build test -Doptimize=ReleaseSmall --summary all

# Run just the independent vectors, field checks and dependency suites.
zig build test-conformance --summary all

# Optionally reproduce the checked-in profile fixtures with Python 3.8+.
python3 tests/reference.py

# Verify freestanding 32-bit MCU cross-compilation (ARM Cortex-M4, zero libc)
zig build check-embedded -Doptimize=ReleaseFast
zig build check-embedded -Doptimize=ReleaseSmall

# Build and test Rust crates (`rust/schnorr448-ffi` and `rust/schnorr448`, including `no_std`)
cargo test --workspace
cargo test --workspace --no-default-features
cargo clippy --workspace --all-targets

# Build and test Swift 6 package (`swift/`)
swift test --package-path swift

# Build and test Kotlin/JVM Panama FFM module (`kotlin/`, requires JDK 22+ & kotlinc)
./kotlin/scripts/test.sh

# Test Python 3.9+ ctypes package (`python/`)
PYTHONPATH=python/src python3 -m unittest discover -s python/tests -v

# Build Wasm & test JavaScript / TypeScript ESM package (`js/`)
node --test js/test/*.test.js
```

---

## Usage

### Native Zig Module

`src/root.zig` exports zero C symbols, so downstream Zig packages can safely import `"schnorr448"` even when `libdecaf448.a` and `libschnorr448.a` are also linked in the same binary.

Add the package to your `build.zig.zon` and import the `"schnorr448"` module in `build.zig`:

```zig
const schnorr448 = @import("schnorr448");

pub fn example(seed: []const u8, digest: schnorr448.Digest, aux_rand: ?schnorr448.AuxRand) !void {
    // Derive master extended secret key (seed must be >= 16 bytes)
    var master = try schnorr448.masterFromSeed(seed);
    defer {
        schnorr448.decaf448.zeroize(&master.seckey);
        schnorr448.decaf448.zeroize(&master.chain_code);
    }

    // Hardened account derivation: m / 44'
    var account = try schnorr448.deriveChildSecret(master, schnorr448.HARDENED_BIT | 44);
    defer {
        schnorr448.decaf448.zeroize(&account.seckey);
        schnorr448.decaf448.zeroize(&account.chain_code);
    }
    const account_xpub = try schnorr448.toExtendedPublic(account);

    // Non-hardened homomorphic derivation: m / 44' / 7
    var child = try schnorr448.deriveChildSecret(account, 7);
    defer {
        schnorr448.decaf448.zeroize(&child.seckey);
        schnorr448.decaf448.zeroize(&child.chain_code);
    }
    const child_xpub = try schnorr448.deriveChildPublic(account_xpub, 7);

    // Sign with private key (hedged if aux_rand != null, deterministic if null)
    // and verify against the publicly derived extended public key
    const sig = try schnorr448.sign(child.seckey, digest, aux_rand);
    try schnorr448.verify(child_xpub.pubkey, digest, sig);
}

pub fn musig2Example(
    sk0: schnorr448.SecretKey,
    sk1: schnorr448.SecretKey,
    rand0: schnorr448.SessionRand,
    rand1: schnorr448.SessionRand,
    shared_cc: schnorr448.ChainCode,
    digest: schnorr448.Digest,
) !void {
    const pk0 = try schnorr448.decaf448.derivePublicKey(sk0);
    const pk1 = try schnorr448.decaf448.derivePublicKey(sk1);

    // Aggregate public keys and derive a BIP-32 non-hardened watch-only child at / 0
    const ctx0 = try schnorr448.keyAgg(&.{ pk0, pk1 });
    const derived = try schnorr448.deriveChildPublicWithTweak(
        .{ .pubkey = ctx0.agg_pubkey, .chain_code = shared_cc },
        0,
    );
    const ctx = try schnorr448.applyTweak(ctx0, derived.tweak);

    // Round 1: generate and aggregate nonces
    var np0 = try schnorr448.nonceGen(rand0, pk0, .{ .sk = sk0, .aggpk = ctx.agg_pubkey, .digest = digest });
    defer np0.secnonce.zeroize();
    var np1 = try schnorr448.nonceGen(rand1, pk1, .{ .sk = sk1, .aggpk = ctx.agg_pubkey, .digest = digest });
    defer np1.secnonce.zeroize();
    const aggnonce = try schnorr448.nonceAgg(&.{ np0.pubnonce, np1.pubnonce });

    // Round 2: sign, verify partial signatures, aggregate, and verify with standard Schnorr
    const session = try schnorr448.sessionInit(ctx, aggnonce, digest);
    const psig0 = try schnorr448.partialSign(&np0.secnonce, sk0, session);
    const psig1 = try schnorr448.partialSign(&np1.secnonce, sk1, session);
    try schnorr448.partialVerify(psig0, np0.pubnonce, pk0, session);
    try schnorr448.partialVerify(psig1, np1.pubnonce, pk1, session);
    const sig = try schnorr448.partialSigAgg(&.{ psig0, psig1 }, session);
    try schnorr448.verify(derived.xpub.pubkey, digest, sig);
}
```

### C / C++ Static Library

`include/schnorr448.h` includes `"decaf448.h"` directly and reuses `decaf448_scalar_t`, `decaf448_seckey_t`, `decaf448_pubkey_t`, `decaf448_tweak_t`, `DECAF448_OK`, `DECAF448_ERR_NULL_PTR`, `DECAF448_ERR_INVALID_KEY`, and `DECAF448_ERR_INVALID_TWEAK`. Compile with include paths for both headers and link `libschnorr448.a` alongside `libdecaf448.a` (if you also call core functions such as `decaf448_zeroize` or `decaf448_pubkey_validate`; zero symbol collisions, no `-lm`, no libc runtime dependency):

```c
#include "schnorr448.h"

int derive_and_sign(
    schnorr448_sig_t *out_sig,
    schnorr448_xpub_t *out_child_xpub,
    const uint8_t *seed,
    size_t seed_len,
    const schnorr448_digest_t *digest,
    const schnorr448_aux_rand_t *aux_rand /* may be NULL for pure determinism */
) {
    schnorr448_xprv_t xprv;
    int rc = schnorr448_bip32_master_from_seed(&xprv, seed, seed_len);
    if (rc != SCHNORR448_OK) {
        return rc;
    }

    /* In-place aliasing (out_child == parent) is safe on all derive functions */
    rc = schnorr448_bip32_derive_xprv(&xprv, &xprv, SCHNORR448_HARDENED_BIT | 44u);
    if (rc == SCHNORR448_OK) {
        rc = schnorr448_bip32_derive_xprv(&xprv, &xprv, 7u);
    }
    if (rc == SCHNORR448_OK) {
        rc = schnorr448_bip32_xpub_from_xprv(out_child_xpub, &xprv);
    }
    if (rc == SCHNORR448_OK) {
        rc = schnorr448_sign(out_sig, &xprv.seckey, digest, aux_rand);
    }

    decaf448_zeroize(&xprv, sizeof(xprv));
    return rc;
}

int musig2_two_of_two(
    schnorr448_sig_t *out_sig,
    const decaf448_seckey_t *sk0,
    const decaf448_seckey_t *sk1,
    const schnorr448_musig2_session_rand_t *rand0,
    const schnorr448_digest_t *digest
) {
    decaf448_pubkey_t pks[2];
    schnorr448_musig2_keyagg_ctx_t ctx;
    schnorr448_musig2_secnonce_t sn0;
    schnorr448_musig2_pubnonce_t pns[2];
    schnorr448_musig2_aggnonce_t agg_other, aggnonce;
    schnorr448_musig2_session_t session;
    schnorr448_musig2_psig_t psigs[2];
    int rc;

    if ((rc = decaf448_pubkey_from_seckey(&pks[0], sk0)) != DECAF448_OK) return rc;
    if ((rc = decaf448_pubkey_from_seckey(&pks[1], sk1)) != DECAF448_OK) return rc;
    if ((rc = schnorr448_musig2_key_agg(&ctx, pks, 2)) != SCHNORR448_OK) return rc;

    /* Signer 0 uses nonce_gen; Signer 1 acts as stateless last signer (deterministic_sign) */
    rc = schnorr448_musig2_nonce_gen(&sn0, &pns[0], rand0, sk0, &pks[0], &ctx.agg_pubkey, digest, NULL, 0);
    if (rc != SCHNORR448_OK) return rc;

    if ((rc = schnorr448_musig2_nonce_agg(&agg_other, &pns[0], 1)) == SCHNORR448_OK)
        rc = schnorr448_musig2_deterministic_sign(&pns[1], &psigs[1], sk1, &agg_other, pks, 2, NULL, 0, digest, NULL);
    if (rc == SCHNORR448_OK)
        rc = schnorr448_musig2_nonce_agg(&aggnonce, pns, 2);
    if (rc == SCHNORR448_OK)
        rc = schnorr448_musig2_session_init(&session, &ctx, &aggnonce, digest);
    if (rc == SCHNORR448_OK)
        rc = schnorr448_musig2_partial_sign(&psigs[0], &sn0, sk0, &session); /* wipes sn0 unconditionally */
    if (rc == SCHNORR448_OK)
        rc = schnorr448_musig2_partial_sig_agg(out_sig, psigs, 2, &session);
    if (rc == SCHNORR448_OK)
        rc = schnorr448_verify(&ctx.agg_pubkey, digest, out_sig);

    decaf448_zeroize(&sn0, sizeof(sn0));
    return rc;
}
```

#### C API Summary

All 18 exported `schnorr448_*` symbols use typed wrapper structs (`schnorr448_sig_t` 112 B, `schnorr448_digest_t` 32 B, `schnorr448_aux_rand_t` 32 B, `schnorr448_chaincode_t` 32 B, `schnorr448_xprv_t` 88 B, `schnorr448_xpub_t` 88 B, `schnorr448_musig2_session_rand_t` 32 B, `schnorr448_musig2_pubnonce_t` 112 B, `schnorr448_musig2_aggnonce_t` 112 B, `schnorr448_musig2_psig_t` 56 B, `schnorr448_musig2_secnonce_t` 168 B, `schnorr448_musig2_keyagg_ctx_t` 200 B, `schnorr448_musig2_session_t` 368 B), check all required pointers for `NULL`, stage results on the stack so in-place pointer aliasing (`out == in`) is always safe and error paths leave outputs untouched, unconditionally zeroize non-NULL `secnonce` in `schnorr448_musig2_partial_sign`, and return `0` (`SCHNORR448_OK`) or a negative status code:

- **Schnorr signatures (2)**: `schnorr448_sign`, `schnorr448_verify`
- **BIP-32-like derivation (5)**: `schnorr448_bip32_master_from_seed`, `schnorr448_bip32_xpub_from_xprv`, `schnorr448_bip32_derive_xprv`, `schnorr448_bip32_derive_xpub`, `schnorr448_bip32_derive_xpub_tweak`
- **MuSig2* multi-signatures (11)**: `schnorr448_musig2_key_sort`, `schnorr448_musig2_key_agg`, `schnorr448_musig2_apply_tweak`, `schnorr448_musig2_nonce_gen`, `schnorr448_musig2_counter_nonce_gen`, `schnorr448_musig2_nonce_agg`, `schnorr448_musig2_session_init`, `schnorr448_musig2_partial_sign`, `schnorr448_musig2_partial_verify`, `schnorr448_musig2_partial_sig_agg`, `schnorr448_musig2_deterministic_sign`

Status codes (`schnorr448_status_t`):
- Shared aliases from `decaf448.h`: `SCHNORR448_OK (0)`, `SCHNORR448_ERR_NULL_PTR (-1)`, `SCHNORR448_ERR_INVALID_KEY (-4)`, `SCHNORR448_ERR_INVALID_TWEAK (-5)`
- Protocol codes: `SCHNORR448_ERR_INVALID_SIG (-100)`, `SCHNORR448_ERR_VERIFY_FAILED (-101)`, `SCHNORR448_ERR_INVALID_SEED (-102)`, `SCHNORR448_ERR_HARDENED_PUB (-103)`, `SCHNORR448_ERR_DERIVATION (-104)`, `SCHNORR448_ERR_INVALID_SIGNER_COUNT (-105)`, `SCHNORR448_ERR_INVALID_NONCE (-106)`, `SCHNORR448_ERR_INVALID_CONTEXT (-107)`, `SCHNORR448_ERR_INVALID_PARTIAL_SIG (-108)`, `SCHNORR448_ERR_INVALID_EXTRA_IN (-109)`

### Rust Crates (`schnorr448` & `schnorr448-ffi`)

The workspace under `rust/` provides two `#![no_std]`-compatible crates with zero external Rust dependencies:

- `rust/schnorr448-ffi`: Raw `#[repr(C)]` FFI bindings for `include/schnorr448.h` and `include/decaf448.h` (`links = "schnorr448"`). Compiles `libschnorr448.a` and `libdecaf448.a` automatically into Cargo's `OUT_DIR` via `zig build-lib` (or links prebuilt archives when `SCHNORR448_LIB_DIR` is set).
- `rust/schnorr448`: Safe, zero-allocation native Rust API (`SecretKey`, `PublicKey`, `Keypair`, `Tweak`, `Signature`, `ExtendedSecretKey` / `Xprv`, `ExtendedPublicKey` / `Xpub`, `ChildIndex`, `decaf448::{Scalar, Element}`, and `musig2::{SecNonce, PubNonce, AggNonce, PartialSignature, KeyAggContext, Session, NonceGenOptions}`) with compile-time linear (move-only) `SecNonce`, automatic `Drop` zeroization (`decaf448_zeroize`), constant-time secret comparisons, and redacted `Debug` formatting.

```rust
use schnorr448::{
    AuxRand, ChainCode, ChildIndex, Digest, Error, ExtendedPublicKey, KeyAggContext,
    NonceGenOptions, SecretKey, SessionRand, Xprv, musig2,
};

pub fn example(seed: &[u8], digest: &Digest, aux_rand: Option<&AuxRand>) -> Result<(), Error> {
    let master = Xprv::master_from_seed(seed)?;
    let account = master.derive_child(ChildIndex::hardened(44)?)?;
    let account_xpub = account.to_extended_public();

    let child = account.derive_child(ChildIndex::normal(7)?)?;
    let child_xpub = account_xpub.derive_child(ChildIndex::normal(7)?)?;

    let sig = child.sign(digest, aux_rand)?;
    child_xpub.verify(digest, &sig)
}

pub fn musig2_example(
    sk0: &SecretKey,
    sk1: &SecretKey,
    rand0: &SessionRand,
    shared_cc: ChainCode,
    digest: &Digest,
) -> Result<(), Error> {
    let pks = [sk0.public_key(), sk1.public_key()];
    let ctx0 = KeyAggContext::aggregate(&pks)?;

    // Derive a watch-only BIP-32 non-hardened child at / 0 and apply its tweak to KeyAggContext
    let agg_xpub = ExtendedPublicKey::from_parts(ctx0.aggregate_public_key(), shared_cc);
    let (child_xpub, tweak) = agg_xpub.derive_child_with_tweak(ChildIndex::normal(0)?)?;
    let ctx = ctx0.apply_tweak(&tweak)?;

    // Signer 0 uses nonce_gen; Signer 1 signs statelessly with deterministic_sign
    let (sn0, pn0) = musig2::nonce_gen(
        rand0,
        &pks[0],
        NonceGenOptions {
            seckey: Some(sk0),
            agg_pubkey: Some(&ctx.aggregate_public_key()),
            digest: Some(digest),
            extra_in: None,
        },
    )?;
    let agg_other = musig2::nonce_agg(&[pn0])?;
    let (pn1, psig1) = musig2::deterministic_sign(sk1, &agg_other, &pks, &[tweak], digest, None)?;

    let aggnonce = musig2::nonce_agg(&[pn0, pn1])?;
    let session = ctx.start_session(&aggnonce, digest)?;
    // `sn0` is moved by value into `partial_sign` (compile-time single-use) and zeroized.
    let psig0 = session.partial_sign(sn0, sk0)?;
    session.partial_verify(&psig0, &pn0, &pks[0])?;
    session.partial_verify(&psig1, &pn1, &pks[1])?;

    let sig = session.aggregate_partial_sigs(&[psig0, psig1])?;
    child_xpub.verify(digest, &sig)
}
```

### Swift, Kotlin, Python & JavaScript Wrappers

Matching the Rust wrapper's zero-dependency design, four single-package language bindings delegate 100% of field/curve/protocol arithmetic and secret wiping (`decaf448_zeroize`) to the compiled Zig C ABI while keeping their raw FFI / Wasm plumbing internal:

| Directory | Package / Module | Mechanism & Security Invariants |
| --- | --- | --- |
| [`swift/`](swift/README.md) | `schnorr448` (`import Schnorr448`) | Swift 6 package with multi-platform `staticLibrary` `.artifactbundle` (release) / `ZigBuildPlugin` (dev); compile-time noncopyable (`~Copyable`) `SecNonce`, zeroizing heap `SecretBox` (`deinit`), typed `throws(Schnorr448Error)`, redacted `debugDescription`. |
| [`kotlin/`](kotlin/README.md) | `schnorr448` (`org.lnpbp:schnorr448`) | JDK 22+ `java.lang.foreign` (Panama FFM, zero JNI, `internal` FFI + embedded JAR natives); off-heap `Arena` + `Cleaner` single-use `SecNonce`, `AutoCloseable` secrets, confined staging wipe, redacted `toString()`. |
| [`python/`](python/README.md) | `schnorr448` | Python 3.9+ stdlib `ctypes` (`py3-none-<platform>` wheels + `_ffi` `Structure` ABI layout checks); non-copyable/non-picklable single-use `SecNonce`, `weakref.finalize` + context-manager zeroization, redacted `__repr__`. |
| [`js/`](js/README.md) | `schnorr448` | Zero-import `wasm32-freestanding` WebAssembly (~66 KB bundled in npm package, ESM + `.d.ts` types); isolated linear-memory `ScratchArena` wiped in `finally`, `[Symbol.dispose]` + `FinalizationRegistry`, single-use `#consumed` `SecNonce`. |

See [`docs/publishing.md`](docs/publishing.md) for instructions on building release distributions and publishing all `schnorr448` packages to Swift Package Registry / Swift Package Index, PyPI, Maven Central, and npm.

---

## Human Audit Guide

This repository was intentionally structured so that **one experienced cryptographer or systems engineer can audit every line of protocol code by eye** without wading through finite-field limbs, curve formulas, code generators, or deep dependency trees.

A complete manual audit of `schnorr448.zig` — including line-by-line transcript review, MuSig2* nonce-consumption & infinity-handling review, zeroization inspection, independent Python cross-verification, side-channel checks, and disassembly inspection — should take **~2–3 hours**.

> **Important dependency boundary**: This library delegates all Goldilocks $\mathbb{F}_p$, scalar $\mathbb{Z}_\ell$, Edwards448, RFC 9496 Decaf448 encoding/decoding, key validation, and homomorphic tweak arithmetic to `deps/decaf448.zig`. A production-grade security review **must also complete the separate audit of `deps/decaf448.zig`** following its own [Human Audit Guide](deps/decaf448.zig/README.md#human-audit-guide) (~2–4 hours).

Follow the bottom-up methodology below rather than reading files in random order.

### 1. Preparation: Pin Commits, Submodule, Compiler & Trust Boundary

1. **Pin exact revisions & compiler**: Record both the top-level commit (`git rev-parse HEAD`), the pinned `deps/decaf448.zig` submodule commit (`git submodule status`), and the exact Zig compiler version (`zig version`, expected `0.17.1`), because compiler codegen directly affects constant-time lowering and dead-store elimination of zeroization calls.
2. **Verify the dependency & import surface**:
   - Inspect `build.zig.zon`: confirm `.name = .schnorr448` and `.dependencies` contains **only** `.decaf448` (`deps/decaf448.zig`).
   - Scan all `@import(...)` statements across `src/*.zig`: confirm production code imports only `"std"`, `"decaf448"`, and sibling files (`hash.zig`, `schnorr.zig`, `bip32.zig`, `musig2.zig`, `root.zig`), and that `@import("c_header")` appears **strictly inside `test` blocks** of `src/c_api.zig`.
   - Confirm RFC 9496 §6 encapsulation: `schnorr448.zig` only uses public `decaf448` abstractions (`Scalar`, `Element`, `SecretKey`, `PublicKey`, `Tweak`, `validateSecretKey`, `validatePublicKey`, `derivePublicKey`, `tweakAddSecret`, `tweakAddPublic`) and never inspects internal projective coordinates or field limbs.
3. **Inspect Zig's `Sha256` primitive**: Locate `<lib_dir>` from `zig env` and open `<lib_dir>/std/crypto/sha2.zig` for your pinned `Zig 0.17.1` toolchain to verify that `std.crypto.hash.sha2.Sha256` uses purely constant-time ARX operations (or constant-time SHA-NI/ARMv8-Crypto instructions) with no secret-indexed lookup tables. Note why `src/hash.zig` implements RFC 2104 `HMAC-SHA256` directly over `Sha256` rather than calling `std.crypto.auth.hmac.sha2.HmacSha256`: Zig's standard `Hmac` does not zeroize its `o_key_pad` or internal hash states on `final()`.

### 2. Recommended Bottom-Up Code Audit Order

Audit strictly from the bottom of the dependency graph upward, checking every concrete invariant below.

#### Phase 1 — Transcripts, Tagged Hashing & HMAC: `src/hash.zig` (110 SLOC)

Check these five high-risk areas line-by-line:

1. **Domain-separation table (`tags`)**:
   - Confirm all **12** tag strings are pairwise distinct, human-readable, and used in non-overlapping cryptographic roles:
     - Single-signer Schnorr: `schnorr_aux`, `schnorr_nonce`, `schnorr_challenge` (shared with MuSig2* final challenge $e$)
     - BIP-32 HMAC: `bip32_master`, `bip32_tweak` (counters `1..4`), `bip32_chain` (counter `0x01`)
     - MuSig2*: `musig_keyagg_list`, `musig_keyagg_coeff`, `musig_aux`, `musig_nonce`, `musig_noncecoef`, `musig_det_nonce`
   - Confirm no call site passes raw untagged SHA-256 or reuses a tag across different transcript shapes.
2. **BIP-340-style tagged SHA-256 (`tagHash`, `taggedInit`, `taggedSha256`)**:
   - Confirm `taggedInit` hashes `SHA256(tag) || SHA256(tag)` (exact 64-byte SHA-256 block) at `comptime` and matches a runtime evaluation.
   - Confirm `taggedSha256` wipes its `Sha256` state via `defer std.crypto.secureZero(u8, std.mem.asBytes(&h))`.
3. **Wide scalar expansion** uses `expandTaggedBlocks`, `expandTaggedToScalar` and `expandTagged56`.
   - Confirm `expandTaggedToScalar` takes the first 112 bytes of the four tagged blocks with counters `0..3`. For uniformly random input to the reduction, the statistical distance from uniform is at most $\ell / (4 \cdot 2^{896}) < 2^{-452}$. This bounds only the reduction step. Expansion preserves the entropy limits of its inputs.
   - Confirm `expandTagged56` evaluates **2** counter blocks (`0, 1`, 64 bytes) and slices `buf[0..56]`.
   - Confirm `base`, every per-iteration `h`, and `buf` all have immediate `defer std.crypto.secureZero(...)`.
4. **RFC 2104 HMAC-SHA256 (`hmacSha256`)**:
   - Verify exact RFC 2104 compliance and confirm **all 7** secret stack buffers have immediate `defer std.crypto.secureZero`: `key_block`, `key_hash`, `i_key_pad`, `o_key_pad`, `inner_hash`, `inner_digest`, and `outer_hash`.
5. **HMAC scalar expansion (`expandHmacToScalar`)**:
   - Confirm 1-based counters `1..4` over `HMAC-SHA256(prk, domain || counter)`, taking `buf[0..112]` into `Scalar.fromBytesWide`, and `defer std.crypto.secureZero(u8, &buf)`.

#### Phase 2 — Hedged Deterministic Schnorr Signatures: `src/schnorr.zig` (54 SLOC)

Check these six cryptographic invariants line-by-line:

1. **Key parsing & mandatory public-key binding (`sign`)**: Confirm canonical $x \in [1, \ell - 1]$ (`InvalidSecretKey`) and that `pk = (x * G).encode()` is always derived internally and hashed into both nonce and challenge.
2. Confirm that `sign` substitutes 32 zero bytes when `aux_rand` is omitted and that both inputs give the same signature.
3. **Nonce derivation & zero rejection**: Confirm fixed-length `masked_x (56) || pk (56) || digest (32)` and `if (k.isZero()) return error.DerivationFailed`.
4. **Challenge & signature equation consistency**: Confirm `e` hashes `R || pk || digest` in identical order in both `sign` and `verify`, with $s = (k + e \cdot x) \bmod \ell$ matching $s \cdot G = R + e \cdot P$.
5. **Strict non-malleable verification (`verify`)**: Confirm canonical non-identity `pk`, canonical `R`, canonical $s < \ell$, and RFC 9496 group equality `lhs.eql(rhs)`.
6. **Complete secret zeroization**: Confirm all 7 secret stack locals (`x`, `effective_aux`, `mask`, `masked_x`, `k`, `ex`, `s`) are wiped via `defer`.

#### Phase 3 — HMAC-SHA256 BIP-32 Derivation: `src/bip32.zig` (105 SLOC)

Check these five invariants line-by-line:

1. **Master key derivation (`masterFromSeed`)**: `seed.len >= 16`, `PRK = HMAC-SHA256(bip32_master, seed)`, `sk` under `bip32_tweak` (rejecting $0$), `chain_code` under `bip32_chain || 0x01`.
2. **Hardened vs. non-hardened separation**: `0x00 || parent.seckey || be32(index)` vs. `0x01 || pk || be32(index)` (61 bytes each).
3. **Exact public/private homomorphism & tweak export (`deriveChildPublicWithTweak`, `deriveChildPublic`)**: Confirm `deriveChildPublic` delegates directly to `deriveChildPublicWithTweak` and wipes the discarded tweak via `defer std.crypto.secureZero`, and that `decaf448.tweakAddPublic(parent.pubkey, derived.tweak) == derived.xpub.pubkey`.
4. **Hardened public rejection**: Confirm `index >= HARDENED_BIT` returns `error.HardenedPublicDerivation`.
5. **Constant-time & secret wiping**: Confirm branches depend strictly on public `index` and all `prk`, `sk_scalar`, `tweak`, and `tweak_bytes` buffers are wiped via `defer`.

#### Phase 4 — MuSig2* Multi-Signatures: `src/musig2.zig` (765 SLOC)

Check these eight high-risk MuSig2* invariants line-by-line:

1. **Key aggregation & second-distinct-key sentinel (`keyAgg`, `keyAggCoeff`)**:
   - Confirm `pubkeys.len` is bounded to $1 \le u \le \text{maxInt}(u32)$, every `pk_i` is validated as canonical non-identity (duplicates permitted), and `second_key` is the first $\text{pk}_j \ne \text{pk}_0$ or `[0; 56]` when all keys match (`[0; 56]` encodes identity and is therefore disjoint from all valid non-identity keys).
   - Confirm `keyAggCoeff` selects between $a = 1$ and $a = H_{\text{coeff}}(L \parallel \text{pk})$ without secret-dependent branches.
   - Confirm `Q.isIdentity()` returns `error.DerivationFailed`.
2. **Additive key tweaking (`applyTweak`)**:
   - Confirm `validateKeyAggContext` checks canonical non-identity `agg_pubkey`, canonical `tweak_acc < l`, and valid `second_key` (`[0; 56]` or canonical non-identity).
   - Confirm `Q' = Q + t * G` rejects identity with `DerivationFailed` and `tacc' = (tacc + t) mod l`.
3. **Unambiguous `nonceGen` & `counterNonceGen` transcript**:
   - Confirm `rand_len` (`56` when `sk` present, `32` otherwise), explicit 1-byte boolean presence flags (`0x00`/`0x01`) for `aggpk` and `digest`, 4-byte `be32(extra_in.len)`, and 1-byte `nonce_idx` (`0x00`/`0x01`) eliminate all prefix collisions.
   - Confirm `k1 == 0` or `k2 == 0` returns `DerivationFailed`, `pk` is bound into `SecNonce`, and `counterNonceGen` encodes `counter: u64` as `[0; 24] || be64(counter)` with mandatory `sk`.
4. **BIP-0327 infinity handling (`nonceAgg`, `sessionInit`, `deterministicSign`)**:
   - Confirm `nonceAgg` and `partialVerify` reject identity components in individual `PubNonce`s (`InvalidNonce`), whereas `AggNonce` permits identity components (`[0; 56]`, `cbytes_ext`).
   - Confirm `sessionInit` decodes `AggNonce` with `cpoint_ext` and uses constant-time `Element.ctSelect` to substitute `final_nonce = G` whenever `R1 + b * R2 == I`.
   - Confirm `deterministicSign` decodes `aggothernonce` via `cpoint_ext` (never routing `aggothernonce` through `nonceAgg`'s non-identity check).
5. **Unconditional `SecNonce` consumption & key binding (`partialSign`)**:
   - Confirm `partialSign` copies `secnonce.*` to a `defer`-wiped local and **immediately calls `secnonce.zeroize()`** before any fallible check so reuse fails immediately with `InvalidNonce` on both success and error paths.
   - Confirm `std.crypto.timing_safe.eql([56]u8, derived_pk, sn.pk)` enforces `sk`/`secnonce.pk` binding in constant time (defending against tweaked-individual-key attacks).
6. **BIP-0327 footnote-13 fault-detection self-verification (`partialSign`)**:
   - Confirm `partialSign` verifies $s_i \cdot G = (k_1 \cdot G) + b \cdot (k_2 \cdot G) + (e \cdot a_i) \cdot P_i$ before returning `s_i`.
7. Check compatibility with this library’s Schnorr verifier.
   - Confirm `sessionInit` reuses `tags.schnorr_challenge` over exact `R || agg_pubkey || digest` and `partialSigAgg` outputs `final_nonce || (sum(s_i) + e * tacc) mod l`.
8. Check `deterministicSign` BIP-0327 context recomputation, membership, hedging, and zeroization.
   - Confirm `deterministicSign` recomputes `KeyAggContext` internally from `(pubkeys, tweaks)` (never accepting a pre-built cached context), verifies `derivePublicKey(sk)` appears in `pubkeys` without early exit, produces identical public nonces and partial signatures for `aux_rand == null` and `[0; 32]`, and wipes all sensitive local buffers (`x`, `effective_aux`, `mask`, `masked_sk`, `k1`, `k2`, `tweak_acc`, temporary `SecNonce`).

#### Phase 5 — Pure-Zig Module Boundary: `src/root.zig` (45 SLOC)

1. Confirm **zero** `export fn` or `extern` declarations so importing `"schnorr448"` never injects C ABI symbols into downstream binaries.
2. Confirm unified `Error = schnorr.Error || bip32.Error || musig2.Error` and all re-exported types and functions match `schnorr.zig`, `bip32.zig`, and `musig2.zig`.

#### Phase 6 — C ABI, Header Parity & Aliasing Safety: `include/schnorr448.h` (186 SLOC) & `src/c_api.zig` (592 SLOC)

1. **Freestanding header hygiene (`include/schnorr448.h`)**:
   - Confirm only `<stddef.h>`, `<stdint.h>`, and `"decaf448.h"` are included, wrapped in `#ifndef SCHNORR448_H` and `extern "C"`.
   - Confirm `schnorr448_status_t` aliases shared `decaf448.h` codes and defines protocol codes in `-100 .. -109` without colliding with `decaf448_status_t` (`0 .. -6`).
   - Confirm all macros, all 13 `schnorr448_*_t` struct definitions, and all 18 `schnorr448_*` function prototypes match `src/c_api.zig` and `rust/schnorr448-ffi/src/lib.rs` verbatim.
2. **Exact 18-symbol export surface & layout assertions (`src/c_api.zig`)**:
   - Confirm only the 18 protocol `schnorr448_*` functions have `pub export fn ... callconv(.c)` (zero duplicated core `decaf448_*` symbols).
   - Confirm `comptime` `@sizeOf`/`@alignOf`/`@offsetOf` checks cover every C struct and match `root.KeyAggContext`, `root.Session`, and `root.SecNonce` byte-for-byte.
   - Confirm `statusFromError(err: root.Error)` exhaustively maps all 13 `root.Error` variants.
3. **Null-pointer discipline & unconditional `secnonce` wipe**:
   - Confirm every required pointer parameter is nullable (`?*`) and returns `SCHNORR448_ERR_NULL_PTR` before mutating outputs.
   - Confirm `extra_in == NULL` succeeds iff `extra_in_len == 0` (and returns `SCHNORR448_ERR_NULL_PTR` when `extra_in_len > 0`) and `tweaks == NULL` in `schnorr448_musig2_deterministic_sign` succeeds iff `tweak_count == 0`; array pointers (`seed`, `pubkeys`, `pubnonces`, `psigs`) always reject `NULL` regardless of count.
   - Confirm `schnorr448_musig2_partial_sign` unconditionally wipes non-NULL `secnonce` even when `out_psig`, `sk`, or `session` is `NULL`.
4. **In-place aliasing, error atomicity & wiping**:
   - Confirm every output-writing function stages inputs/outputs on the stack before writing `out.*` and wipes all staged secrets (`sk`, `chain_code`, `aux_rand`, `session_rand`, `tweak`, `secnonce`) via `defer`.

#### Phase 7 — Build Graph & Language FFI Verification: `build.zig`, `build.zig.zon`, `rust/`, `swift/`, `kotlin/`, `python/`, `js/`

1. Confirm `libschnorr448.a` and `check-embedded` use `.link_libc = false` and are rooted at `src/c_api.zig` (while the public Zig module `schnorr448` is rooted at `src/root.zig`).
2. Confirm `dual_lib_tests` in `build.zig` links **both** `libdecaf448.a` and `libschnorr448.a` through translated headers and exercises BIP-32 tweak + MuSig2* + `schnorr448_verify`.
3. Confirm `PublicKey`, `Tweak`, and all `rust/schnorr448/src/musig2.rs` newtypes are `#[repr(transparent)]` with compile-time layout assertions, `SecNonce` is single-use across all language wrappers (move-only in Rust and Swift `~Copyable`; unconditionally zeroized and invalidated in Kotlin, Python, and JavaScript) and wipes on drop/close/finalization, and empty slices never pass dangling pointers across FFI.

---

### 3. Independent Protocol & Cross-Implementation Verification

Never rely solely on tests written alongside the implementation.

#### A. Independent Pure-Python 3 End-to-End Oracle (Schnorr + BIP-32 + MuSig2*)

The self-contained Python 3 script below (zero third-party packages — only `hashlib`, `hmac`, `struct`, `ctypes`) re-implements RFC 9496 Decaf448, BIP-340 tagged SHA-256, 112-byte counter-mode scalar expansion, HMAC-SHA256 BIP-32 (`m / 44' / 7`), hedged Schnorr signing, and 3-of-3 BIP-0327 MuSig2* with BIP-32 watch-only tweaking, `counter_nonce_gen`, and `deterministic_sign` from scratch, then compares every intermediate and output byte-for-byte against the compiled Zig library:

```sh
python3 - <<'EOF'
import ctypes, hashlib, hmac, os, struct, subprocess, sys, tempfile

p = 2**448 - 2**224 - 1
l = 2**446 - 13818066809895115352007386748515426880336692474882178609894547503885
d = -39081 % p
sqrt_md = pow(39081, (p + 1) // 4, p)
if sqrt_md & 1:
    sqrt_md = p - sqrt_md
invsqrt_md = pow(sqrt_md, -1, p)

def ct_abs(x):
    x %= p
    return (p - x) if (x & 1) else x

def sqrt_ratio_m1(u, v):
    r = (u * pow((u * v) % p, (p - 3) // 4, p)) % p
    return ((v * r * r) % p == u % p), ct_abs(r)

def ed_add(P, Q):
    x1, y1 = P; x2, y2 = Q
    dxxyy = (d * x1 * x2 * y1 * y2) % p
    x3 = ((x1 * y2 + y1 * x2) * pow((1 + dxxyy) % p, -1, p)) % p
    y3 = ((y1 * y2 - x1 * x2) * pow((1 - dxxyy) % p, -1, p)) % p
    return (x3, y3)

def ed_mul(P, k):
    R, Q = (0, 1), P
    while k:
        if k & 1: R = ed_add(R, Q)
        Q = ed_add(Q, Q)
        k >>= 1
    return R

def decaf_decode(b: bytes):
    s = int.from_bytes(b, "little")
    assert s < p and (s & 1) == 0
    ss = (s * s) % p
    u1 = (1 + ss) % p
    u2 = (u1 * u1 - 4 * d * ss) % p
    ok, invsqrt = sqrt_ratio_m1(1, (u2 * u1 * u1) % p)
    assert ok
    u3 = ct_abs(2 * s * invsqrt * u1 * sqrt_md)
    x = (u3 * invsqrt * u2 * invsqrt_md) % p
    y = ((1 - ss) * invsqrt * u1) % p
    return (x, y)

def decaf_encode(P) -> bytes:
    x, y = P
    t = (x * y) % p
    u1 = ((x + t) * (x - t)) % p
    _, invsqrt = sqrt_ratio_m1(1, u1 * (1 - d) * x * x)
    ratio = ct_abs(invsqrt * u1 * sqrt_md)
    u2 = (invsqrt_md * ratio - t) % p
    s = ct_abs(invsqrt * (1 - d) * x * u2)
    return s.to_bytes(56, "little")

G = decaf_decode(bytes([0x66] * 28 + [0x33] * 28))

def tagged_sha256(tag: str, *chunks: bytes) -> bytes:
    th = hashlib.sha256(tag.encode()).digest()
    h = hashlib.sha256(th + th)
    for c in chunks:
        h.update(c)
    return h.digest()

def expand_tagged_scalar(tag: str, *chunks: bytes) -> int:
    raw = b"".join(tagged_sha256(tag, *chunks, bytes([i])) for i in range(4))[:112]
    return int.from_bytes(raw, "little") % l

def expand_tagged_56(tag: str, *chunks: bytes) -> bytes:
    return b"".join(tagged_sha256(tag, *chunks, bytes([i])) for i in range(2))[:56]

def hmac_sha256(key: bytes, *chunks: bytes) -> bytes:
    return hmac.new(key, b"".join(chunks), hashlib.sha256).digest()

def expand_hmac_scalar(prk: bytes, domain: str) -> int:
    raw = b"".join(hmac_sha256(prk, domain.encode(), bytes([i])) for i in range(1, 5))[:112]
    return int.from_bytes(raw, "little") % l

# 1. Independently compute BIP-32 path m / 44' / 7 and hedged Schnorr signature
seed = bytes(range(32))
prk = hmac_sha256(b"decaf448/bip32/master", seed)
sk = expand_hmac_scalar(prk, "decaf448/bip32/tweak")
cc = hmac_sha256(prk, b"decaf448/bip32/chain\x01")
prk = hmac_sha256(cc, b"\x00" + sk.to_bytes(56, "little") + struct.pack(">I", 0x80000000 | 44))
sk = (sk + expand_hmac_scalar(prk, "decaf448/bip32/tweak")) % l
cc = hmac_sha256(prk, b"decaf448/bip32/chain\x01")
pk = decaf_encode(ed_mul(G, sk))
prk = hmac_sha256(cc, b"\x01" + pk + struct.pack(">I", 7))
sk = (sk + expand_hmac_scalar(prk, "decaf448/bip32/tweak")) % l
cc = hmac_sha256(prk, b"decaf448/bip32/chain\x01")
pk = decaf_encode(ed_mul(G, sk))

digest = hashlib.sha256(b"decaf448-audit-vector").digest()
aux = bytes([0xA5] * 32)
mask = expand_tagged_56("decaf448/schnorr/aux", aux)
masked_x = bytes(a ^ b for a, b in zip(sk.to_bytes(56, "little"), mask))
k = expand_tagged_scalar("decaf448/schnorr/nonce", masked_x, pk, digest)
R_bytes = decaf_encode(ed_mul(G, k))
e = expand_tagged_scalar("decaf448/schnorr/challenge", R_bytes, pk, digest)
s = (k + e * sk) % l
sig = R_bytes + s.to_bytes(56, "little")

# 2. Independently compute 3-of-3 MuSig2* + BIP-32 watch-only child tweak
sks, pks = [], []
for i in range(3):
    prk_i = hmac_sha256(b"decaf448/bip32/master", f"oracle-musig2-signer-{i}-seed-00000".encode())
    sk_i = expand_hmac_scalar(prk_i, "decaf448/bip32/tweak")
    sks.append(sk_i); pks.append(decaf_encode(ed_mul(G, sk_i)))
pairs = sorted(zip(pks, sks), key=lambda x: x[0])
pks = [x[0] for x in pairs]; sks = [x[1] for x in pairs]

L = tagged_sha256("decaf448/musig2/keyagg-list", b"".join(pks))
second_key = next((p_i for p_i in pks if p_i != pks[0]), b"\x00" * 56)
coeff = lambda pk_i: 1 if pk_i == second_key else expand_tagged_scalar("decaf448/musig2/keyagg-coeff", L, pk_i)
Q = (0, 1)
for pk_i in pks:
    Q = ed_add(Q, ed_mul(decaf_decode(pk_i), coeff(pk_i)))
Q_bytes = decaf_encode(Q)

shared_cc = bytes([0x5A] * 32)
prk_tw = hmac_sha256(shared_cc, b"\x01" + Q_bytes + struct.pack(">I", 9))
tw = expand_hmac_scalar(prk_tw, "decaf448/bip32/tweak")
Q_tw_bytes = decaf_encode(ed_add(Q, ed_mul(G, tw)))

def py_nonce_gen(rand32, sk_opt, pk_b, aggpk_opt, digest_opt, extra):
    m = expand_tagged_56("decaf448/musig2/aux", rand32)
    rb = bytes(a ^ b for a, b in zip(sk_opt.to_bytes(56, "little"), m)) if sk_opt is not None else rand32
    chunks = [b"\x38" if sk_opt is not None else b"\x20", rb, pk_b]
    chunks += [b"\x01", aggpk_opt] if aggpk_opt is not None else [b"\x00"]
    chunks += [b"\x01", digest_opt] if digest_opt is not None else [b"\x00"]
    chunks += [struct.pack(">I", len(extra)), extra]
    k1 = expand_tagged_scalar("decaf448/musig2/nonce", *chunks, b"\x00")
    k2 = expand_tagged_scalar("decaf448/musig2/nonce", *chunks, b"\x01")
    return (k1, k2), decaf_encode(ed_mul(G, k1)) + decaf_encode(ed_mul(G, k2))

rand0 = bytes([0x11] * 32)
(k1_0, k2_0), pn0 = py_nonce_gen(rand0, sks[0], pks[0], Q_tw_bytes, digest, b"oracle")
(k1_1, k2_1), pn1 = py_nonce_gen(b"\x00" * 24 + struct.pack(">Q", 7), sks[1], pks[1], Q_tw_bytes, digest, b"")
agg_other = (
    decaf_encode(ed_add(decaf_decode(pn0[:56]), decaf_decode(pn1[:56])))
    + decaf_encode(ed_add(decaf_decode(pn0[56:]), decaf_decode(pn1[56:])))
)
m2 = expand_tagged_56("decaf448/musig2/aux", aux)
masked_sk2 = bytes(a ^ b for a, b in zip(sks[2].to_bytes(56, "little"), m2))
k1_2 = expand_tagged_scalar("decaf448/musig2/deterministic-nonce", masked_sk2, agg_other, Q_tw_bytes, digest, b"\x00")
k2_2 = expand_tagged_scalar("decaf448/musig2/deterministic-nonce", masked_sk2, agg_other, Q_tw_bytes, digest, b"\x01")
pn2 = decaf_encode(ed_mul(G, k1_2)) + decaf_encode(ed_mul(G, k2_2))
R1_all = ed_add(ed_add(decaf_decode(pn0[:56]), decaf_decode(pn1[:56])), decaf_decode(pn2[:56]))
R2_all = ed_add(ed_add(decaf_decode(pn0[56:]), decaf_decode(pn1[56:])), decaf_decode(pn2[56:]))
aggnonce = decaf_encode(R1_all) + decaf_encode(R2_all)
b_coeff = expand_tagged_scalar("decaf448/musig2/noncecoef", aggnonce, Q_tw_bytes, digest)
R_final_bytes = decaf_encode(ed_add(R1_all, ed_mul(R2_all, b_coeff)))
e_ms = expand_tagged_scalar("decaf448/schnorr/challenge", R_final_bytes, Q_tw_bytes, digest)
s_ms = (
    (k1_0 + b_coeff * k2_0 + e_ms * coeff(pks[0]) * sks[0])
    + (k1_1 + b_coeff * k2_1 + e_ms * coeff(pks[1]) * sks[1])
    + (k1_2 + b_coeff * k2_2 + e_ms * coeff(pks[2]) * sks[2])
    + e_ms * tw
) % l
musig_sig = R_final_bytes + s_ms.to_bytes(56, "little")

# 3. Cross-check byte-for-byte against compiled src/c_api.zig (`libschnorr448`)
ext = ".dylib" if sys.platform == "darwin" else ".so"
with tempfile.TemporaryDirectory() as td:
    so_path = os.path.join(td, "libaudit" + ext)
    subprocess.check_call([
        "zig", "build-lib", "-dynamic", "-OReleaseFast",
        f"-femit-bin={so_path}",
        "--dep", "decaf448",
        "-Mroot=src/c_api.zig",
        "-Mdecaf448=deps/decaf448.zig/src/root.zig",
    ])
    lib = ctypes.CDLL(so_path)
    lib.schnorr448_musig2_counter_nonce_gen.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint64,
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
    ]
    lib.schnorr448_musig2_nonce_gen.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
    ]
    lib.schnorr448_musig2_deterministic_sign.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
        ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t,
        ctypes.c_void_p, ctypes.c_void_p,
    ]
    xprv = ctypes.create_string_buffer(88)
    assert lib.schnorr448_bip32_master_from_seed(xprv, seed, len(seed)) == 0
    assert lib.schnorr448_bip32_derive_xprv(xprv, xprv, 0x80000000 | 44) == 0
    assert lib.schnorr448_bip32_derive_xprv(xprv, xprv, 7) == 0
    xpub = ctypes.create_string_buffer(88)
    assert lib.schnorr448_bip32_xpub_from_xprv(xpub, xprv) == 0
    c_sig = ctypes.create_string_buffer(112)
    assert lib.schnorr448_sign(c_sig, xprv, digest, aux) == 0
    assert c_sig.raw == sig and lib.schnorr448_verify(xpub, digest, c_sig) == 0

    ctx = ctypes.create_string_buffer(200)
    assert lib.schnorr448_musig2_key_agg(ctx, b"".join(pks), 3) == 0
    agg_xpub = ctypes.create_string_buffer(Q_bytes + shared_cc, 88)
    c_tw = ctypes.create_string_buffer(56)
    assert lib.schnorr448_bip32_derive_xpub_tweak(agg_xpub, c_tw, agg_xpub, 9) == 0
    assert lib.schnorr448_musig2_apply_tweak(ctx, ctx, c_tw) == 0
    c_sk0 = sks[0].to_bytes(56, "little"); c_sk1 = sks[1].to_bytes(56, "little"); c_sk2 = sks[2].to_bytes(56, "little")
    c_sn0 = ctypes.create_string_buffer(168); c_pn0 = ctypes.create_string_buffer(112)
    assert lib.schnorr448_musig2_nonce_gen(c_sn0, c_pn0, rand0, c_sk0, pks[0], Q_tw_bytes, digest, b"oracle", 6) == 0
    c_sn1 = ctypes.create_string_buffer(168); c_pn1 = ctypes.create_string_buffer(112)
    assert lib.schnorr448_musig2_counter_nonce_gen(c_sn1, c_pn1, 7, c_sk1, pks[1], Q_tw_bytes, digest, None, 0) == 0
    c_other = ctypes.create_string_buffer(112)
    assert lib.schnorr448_musig2_nonce_agg(c_other, c_pn0.raw + c_pn1.raw, 2) == 0
    c_pn2 = ctypes.create_string_buffer(112); c_psig2 = ctypes.create_string_buffer(56)
    assert lib.schnorr448_musig2_deterministic_sign(c_pn2, c_psig2, c_sk2, c_other, b"".join(pks), 3, c_tw, 1, digest, aux) == 0
    c_agg = ctypes.create_string_buffer(112)
    assert lib.schnorr448_musig2_nonce_agg(c_agg, c_pn0.raw + c_pn1.raw + c_pn2.raw, 3) == 0
    c_ses = ctypes.create_string_buffer(368)
    assert lib.schnorr448_musig2_session_init(c_ses, ctx, c_agg, digest) == 0
    c_psig0 = ctypes.create_string_buffer(56); c_psig1 = ctypes.create_string_buffer(56)
    assert lib.schnorr448_musig2_partial_sign(c_psig0, c_sn0, c_sk0, c_ses) == 0
    assert lib.schnorr448_musig2_partial_sign(c_psig1, c_sn1, c_sk1, c_ses) == 0
    assert c_sn0.raw == b"\x00" * 168 and c_sn1.raw == b"\x00" * 168
    c_msig = ctypes.create_string_buffer(112)
    assert lib.schnorr448_musig2_partial_sig_agg(c_msig, c_psig0.raw + c_psig1.raw + c_psig2.raw, 3, c_ses) == 0
    assert c_msig.raw == musig_sig and lib.schnorr448_verify(Q_tw_bytes, digest, c_msig) == 0
    print("OK: independent Python oracle matches libschnorr448 byte-for-byte")
EOF
```

#### B. Differential Fuzzing & Strict Header Compliance

1. **Differential fuzzing**: Extend the oracle above to fuzz hundreds of random seeds (lengths 16..128), hardened and non-hardened derivation paths (including boundary indices `0`, `0x7FFF_FFFF`, `0x8000_0000`, `0xFFFF_FFFF`), duplicate public keys, arbitrary tweak chains, cancelling nonces, null and random `aux_rand`, and adversarial malformed signatures.
2. Compare all seven HMAC-SHA256 cases in `src/hash.zig` with RFC 4231, including the 128-bit prefix in case 5. The BIP 340 vector 0 check covers only tagged hashing.
3. **Strict freestanding C99/C11/C++11 header check**:
   ```sh
   zig cc  -std=c99   -ffreestanding -Iinclude -Ideps/decaf448.zig/include -Wall -Wextra -Wpedantic -Werror -c -x c   include/schnorr448.h -o /tmp/schnorr448_hdr.o
   zig cc  -std=c11   -ffreestanding -Iinclude -Ideps/decaf448.zig/include -Wall -Wextra -Wpedantic -Werror -c -x c   include/schnorr448.h -o /tmp/schnorr448_hdr.o
   zig c++ -std=c++11 -ffreestanding -Iinclude -Ideps/decaf448.zig/include -Wall -Wextra -Wpedantic -Werror -c -x c++ include/schnorr448.h -o /tmp/schnorr448_hdr.o
   rm -f /tmp/schnorr448_hdr.o
   ```

---

### 4. Side-Channel, Symbol & Compiled-Binary Verification

Source-level constant-time code and `secureZero` calls are **necessary but not sufficient** — an optimizing compiler can still introduce secret-dependent branches or elide cleanup stores during lowering. Always audit the compiled archive built with your exact production flags and target CPU.

#### A. Symbol & Dual-Library Link Audit

```sh
# Native release archive
zig build -Doptimize=ReleaseFast
nm -g --defined-only zig-out/lib/libschnorr448.a
nm -u zig-out/lib/libschnorr448.a

# Freestanding ARM Cortex-M4 archive
zig build -Dtarget=thumb-freestanding-none -Dcpu=cortex_m4 -Doptimize=ReleaseSmall
nm -g --defined-only zig-out/lib/libschnorr448.a
nm -u zig-out/lib/libschnorr448.a
```

Verify:
- **Exactly the 18** global text (`T`) symbols are exported (`schnorr448_sign`, `schnorr448_verify`, 5 `schnorr448_bip32_*`, and 11 `schnorr448_musig2_*`).
- **Zero** duplicated core `decaf448_*` symbols (ensuring clean linking alongside `libdecaf448.a`).
- **Zero** `u128` compiler-rt symbols (`__multi3`, `__udivti3`), zero allocator/OS symbols, and zero `libc` runtime dependencies beyond standard compiler intrinsics (`memcpy`/`memset`/`bzero`) if emitted.

#### B. Disassembly, Zeroization & Stack-Budget Audit

Disassemble the release archive for your target architecture (`llvm-objdump -d` or `arm-none-eabi-objdump -d`):

```sh
llvm-objdump -d zig-out/lib/libschnorr448.a > /tmp/schnorr448.asm
```

Inspect `schnorr448_sign`, `schnorr448_bip32_master_from_seed`, `schnorr448_bip32_derive_xprv`, `schnorr448_musig2_nonce_gen`, `schnorr448_musig2_partial_sign`, and `schnorr448_musig2_deterministic_sign`:
- **Constant-time lowering**: Confirm no secret-dependent conditional branches inside SHA-256 compression, HMAC padding, `aux_rand` masking, `keyAggCoeff`, 112-byte scalar reduction, or Decaf448 scalar multiplication.
- **Verify zeroization survived optimization**: Confirm volatile zero-fill loops / `secureZero` stores remain present in lowered epilogues (on both success and error paths) for `Sha256` states, `key_block`, `i_key_pad`, `o_key_pad`, `prk`, `masked_x`, `k`, `k1`, `k2`, `x`, `tweak`, `secnonce`, and C ABI staging buffers.
- **Stack footprint on embedded MCUs**: Sum the stack-frame allocations (`sub sp, #...`) along the deepest call paths in the Cortex-M4 disassembly to confirm peak stack usage fits within your firmware's stack budget.

#### C. Dynamic Constant-Time Taint & Timing Tests

An ordinary `zig build test` run checks functional results. The `classify` and `declassify` annotations require active instrumentation to provide any information about secret-dependent execution. Test success alone cannot establish constant-time behavior.

- **Valgrind / `ctgrind` taint check**: `src/schnorr.zig`, `src/bip32.zig`, `src/musig2.zig`, `src/root.zig`, and `src/c_api.zig` include dedicated tests wrapping secret inputs (`sk`, `aux_rand`, `seed`, `parent.seckey`, `parent.chain_code`, `session_rand`, `secnonce`) with `std.crypto.timing_safe.classify` and `declassify` (which emit Valgrind memcheck client requests). On a Valgrind-supported Linux host (`x86_64-linux-gnu` / `aarch64-linux-gnu`), build the release test binary with `-fvalgrind` and run under Valgrind to confirm zero `"Conditional jump or move depends on uninitialised value(s)"` diagnostics on secret paths:
  ```sh
  zig test -fvalgrind -OReleaseFast --test-no-exec -femit-bin=/tmp/schnorr448-test \
      --dep decaf448 -Mroot=src/root.zig -Mdecaf448=deps/decaf448.zig/src/root.zig
  valgrind --error-exitcode=1 --track-origins=yes /tmp/schnorr448-test
  rm -f /tmp/schnorr448-test
  ```
- **Statistical timing test (`dudect`)**: On real target hardware, run a Welch's *t*-test harness comparing:
  1. Treat the presence of optional auxiliary data in `schnorr448_sign` and `schnorr448_musig2_deterministic_sign` as public. Equality of results for omitted and zero auxiliary data implies no timing guarantee.
  2. `schnorr448_musig2_partial_sign` & `schnorr448_bip32_derive_xprv`: fixed vs. random secrets (`sk`, `secnonce`, `parent.seckey`, `parent.chain_code`).

---

### 5. Secret Memory Wiping, Protocol Pitfalls, Threat Model & Known Limitations

Auditors and integrators should evaluate these exact security boundaries:

- **Design goals and functional checks**
  - Constant-time arithmetic for valid secret values is a design goal. Assurance depends on the exact build, compiler and hardware.
  - Wide scalar reduction with a quantified bound for uniform input, as described in the [review](docs/audit-astra6.3max-361113.md).
  - Canonical encodings and range checks for keys, signatures, nonce components and cached context fields. Callers must also verify that the context matches the agreed signing inputs.
  - Unconditional `SecNonce` consumption on `partialSign` (compile-time move-only in Rust and Swift; immediate unconditional zeroization and single-use invalidation in Zig, C, Kotlin, Python, and JavaScript) plus BIP-0327 footnote-13 self-verification.
  - Explicit `defer` zeroization (`std.crypto.secureZero` / `Scalar.zeroize`) of all internal hash states, HMAC key pads, `PRK`s, nonces, masked keys, tweaks, and C ABI staging buffers on both success and error paths.
- **Caller responsibilities & inherent protocol/ABI limits**:
  - **MuSig2* `SecNonce` single-use**: Never serialize, clone, back up, or reuse a `SecNonce` across two signing sessions (even across VM snapshots or power-loss rollbacks) — reusing a `SecNonce` with distinct challenges leaks the signer's secret key.
  - **MuSig2* `CounterNonceGen` strict monotonicity**: Callers using `counterNonceGen` MUST persist and strictly increment `counter` atomically before releasing any `PubNonce`; repeating `(counter, sk)` across sessions leaks `sk`.
  - Use `deterministicSign` for a single designated last signer after collecting the public nonces of all other signers.
  - The API signs 32-byte digests. If messages are prehashed with SHA-256, generic collision resistance is about 128 bits. Use application-level domain separation and a canonical encoding for the signed message.
  - **BIP-32 non-hardened parent recovery (inherent to BIP-32)**: Knowing a parent `xpub` (`pubkey` + `chain_code`) together with **any single** non-hardened child private key (`child_xprv.seckey`) recovers `parent.seckey = (child_seckey - tweak) mod l` and compromises all sibling keys. Always place hardened derivation (`index >= HARDENED_BIT`) across trust or isolation boundaries.
  - Lengths, option presence, derivation indices and returned validation outcomes are public in this API. Do not assume indistinguishable execution across different options or error cases.
  - **Caller buffers & register spills**: In Zig and C, callers must wipe their own `seed`, `ExtendedSecretKey`, `SecretKey`, `SessionRand`, unused `SecNonce`, and `AuxRand` buffers using `decaf448.zeroize` / `decaf448_zeroize`. Passing or returning structs by value can leave secret copies in CPU registers or caller stack spill slots outside `secureZero`; high-assurance enclaves should scrub caller stack frames and volatile registers at enclave/interrupt boundaries.
- **Out-of-scope threats**:
  - Physical side-channel attacks (SPA/DPA power analysis, electromagnetic emanations) — while fresh `aux_rand` / `session_rand` hedges nonce derivation, `decaf448.zig` does not include randomized projective coordinates or scalar blinding.
  - Fault resistance depends on platform countermeasures. The partial-signature self-check covers the signing equation only.
  - Entropy generation / RNG quality for `seed`, `aux_rand`, and `session_rand`.

---

## References

- [decaf448.zig](https://github.com/cyphernet-labs/decaf448.zig) — Underlying RFC 9496 Decaf448 core math library & [Human Audit Guide](deps/decaf448.zig/README.md#human-audit-guide)
- [RFC 9496: The ristretto255 and decaf448 Groups](https://www.rfc-editor.org/rfc/rfc9496)
- [RFC 2104: HMAC: Keyed-Hashing for Message Authentication](https://www.rfc-editor.org/rfc/rfc2104) & [RFC 4231 Test Vectors](https://www.rfc-editor.org/rfc/rfc4231)
- [BIP-340: Schnorr Signatures for secp256k1](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki) (tagged hashing & hedged deterministic nonce design)
- [BIP-32: Hierarchical Deterministic Wallets](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki)
- [BIP-0327: MuSig2 for BIP340-compatible Multi-Signatures](https://github.com/bitcoin/bips/blob/master/bip-0327.mediawiki)
- [Architecture & Implementation Plan](docs/plan.md)

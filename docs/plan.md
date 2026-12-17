# Decaf448 Schnorr & BIP-32 Library — Implementation Plan

- **Core Dependency**: `decaf448.zig` (Zig module `decaf448` and C header `include/decaf448.h`)
- **Target Toolchain**: Zig `0.17.1`
- **Hash Primitive**: SHA-256 / HMAC-SHA256
- **Constraints**: No `libc`, no heap allocator, constant-time private-key operations, freestanding embedded compatible

## Table of Contents

1. [Requirements](#1-requirements)
2. [Technical Design](#2-technical-design)
3. [Testing](#3-testing)
4. [Delivery Plan](#4-delivery-plan)

---

## 1. Requirements

### Overview & Goals

Build a minimal, human-auditable, native Zig 0.17.1 protocol library implementing **hedged deterministic SHA-256 Schnorr signatures** and **HMAC-SHA256 BIP-32-like hierarchical key derivation** on top of the `decaf448.zig` core math library, exposing both a clean Zig module and a freestanding static C library (`libschnorr448.a` + `include/schnorr448.h`).

All finite-field, scalar, Edwards448, RFC 9496 group encoding, key validation, and homomorphic additive-tweak math is delegated to `decaf448.zig`, keeping this repository small, protocol-focused, and easy to audit end-to-end by eye.

### Scope

#### In Scope

- **SHA-256 Transcript & KDF Layer (`src/hash.zig`)**: Centralized domain-separation tags, BIP-340-style comptime-prehashed tagged SHA-256, 112-byte counter-mode uniform scalar expansion via `decaf448.Scalar.fromBytesWide`, and explicitly zeroizing HMAC-SHA256 helpers.
- **Schnorr Signatures (SHA-256, `src/schnorr.zig`)**: Hedged deterministic Schnorr signing and strict non-malleable verification over fixed 32-byte message digests, producing 112-byte `(R || s)` signatures.
- **BIP-32-like Key Derivation (HMAC-SHA256, `src/bip32.zig`)**: Extended-key (`xprv`/`xpub`) master generation from seed, extended public key extraction (`toExtendedPublic`), and hardened/non-hardened child derivation layered on top of `decaf448.tweakAddSecret` and `decaf448.tweakAddPublic`.
- **C ABI & Header**: Freestanding C99/C11 header (`include/schnorr448.h`, including `"decaf448.h"`) with typed byte-wrapper structs and non-overlapping status codes; static library artifact (`libschnorr448.a`) that links cleanly alongside `libdecaf448.a` without duplicate symbols.
- **Build & Embedded Verification**: Zig package depending on `decaf448.zig` via `build.zig.zon`, unit/integration tests, dual-library C ABI `@cImport` verification tests, and freestanding 32-bit MCU cross-compilation check.

#### Out of Scope

- Re-implementing Goldilocks field arithmetic, scalar arithmetic, Edwards448 curve operations, RFC 9496 `encode`/`decode`/`eql`, key validation, or raw `tweak_add` (all provided by `decaf448.zig`).
- EdDSA / Ed448 (RFC 8032) signing or 57-byte Edwards448 point encoding.
- X448 Diffie-Hellman key exchange, ECIES, or any encryption scheme.
- Arbitrary-length streaming message signing (messages are pre-hashed 32-byte digests).
- Batch verification, multi-signatures (MuSig2), threshold schemes, BIP-39 mnemonics, or Base58/Bech32 serialization.

### User Stories

- **As a firmware developer**, I want to link `libdecaf448.a` and `libschnorr448.a` on a 32-bit bare-metal microcontroller without `libc` or `malloc` so that I can derive BIP-32 keys and sign/verify 32-byte digests with bounded stack usage.
- **As a security auditor**, I want all SHA-256 domain tags, 256-to-446-bit nonce/tweak expansions, Schnorr transcripts, and BIP-32 HMAC derivations isolated in three small, single-purpose Zig files completely separate from low-level field and curve math.
- **As a wallet / protocol engineer**, I want HMAC-SHA256 BIP-32-style derivation (`xprv`/`xpub`) and hedged deterministic Schnorr signatures over Decaf448's prime-order group so that watch-only public derivation matches private derivation without cofactor or y-parity edge cases.
- **As a C/FFI consumer**, I want typed C structs (`schnorr448_sig_t`, `schnorr448_digest_t`, `schnorr448_aux_rand_t`, `schnorr448_chaincode_t`, `schnorr448_xprv_t`, `schnorr448_xpub_t`) that reuse `decaf448_seckey_t` and `decaf448_pubkey_t` directly from `decaf448.h` with zero casting.

### Functional Requirements

1. **Core Dependency Boundary (`decaf448.zig`)**:
   - MUST consume only the public `decaf448` Zig module (`Scalar`, `Element`, `SecretKey`, `PublicKey`, `Tweak`, `validateSecretKey`, `validatePublicKey`, `derivePublicKey`, `tweakAddSecret`, `tweakAddPublic`) without inspecting or duplicating internal field/curve representations (preserving RFC 9496 §6 encapsulation).
2. **Domain-Separated SHA-256 & Uniform Scalar Expansion**:
   - All protocol hashes MUST use distinct domain-separation tags defined in a single auditable table.
   - Nonce $k$, challenge $e$, master secret keys, and child tweaks MUST be expanded via counter-mode SHA-256 / HMAC-SHA256 to 112 bytes and reduced via `decaf448.Scalar.fromBytesWide` (statistical bias $< 2^{-448}$) so 256-bit hash outputs never create biased-nonce lattice key-recovery attacks.
3. **Schnorr Signatures (32-byte Digest, SHA-256, Hedged Deterministic)**:
   - `sign` accepts a 56-byte private key, a 32-byte message digest, and an optional 32-byte `aux_rand` (`null`/`NULL` behaves as 32 zero bytes for pure determinism).
   - Signatures are 112 bytes: canonical 56-byte `R` followed by canonical 56-byte little-endian `s`.
   - `verify` rejects non-canonical `pk`, identity `pk`, non-canonical `R`, and $s \ge \ell$, checking $s \cdot G = R + e \cdot P$ via `decaf448.Element.eql`.
4. **BIP-32-like Derivation (HMAC-SHA256)**:
   - `masterFromSeed` derives an extended private key (`xprv`: 56-byte key + 32-byte chain code) from a caller-provided seed ($\ge 16$ bytes) via HMAC-SHA256.
   - `toExtendedPublic` derives `xpub` (`pubkey` + `chain_code`) from `xprv`.
   - `deriveChildSecret` supports both hardened (`index >= 0x80000000`) and non-hardened (`index < 0x80000000`) child derivation; `deriveChildPublic` supports non-hardened derivation only and rejects hardened indices.
   - For any non-hardened `index`, `toExtendedPublic(deriveChildSecret(xprv, index))` MUST equal `deriveChildPublic(toExtendedPublic(xprv), index)` byte-for-byte (both `pubkey` and `chain_code`).
5. **C API Ergonomics & Link Compatibility**:
   - Header `#include "decaf448.h"` to share key structs and common status codes (`DECAF448_OK`, `DECAF448_ERR_NULL_PTR`, `DECAF448_ERR_INVALID_KEY`), defining protocol-specific negative status codes in a non-overlapping range (`-100 .. -104`).
   - Every C function validates non-null pointers (except nullable `aux_rand`), returns `0` (`SCHNORR448_OK`) on success or a negative error code on failure, and supports in-place output/input pointer aliasing (`out == in`).
   - Exports ONLY Schnorr and BIP-32 C symbols so `libschnorr448.a` links cleanly alongside `libdecaf448.a` with zero symbol collisions.

### Non-Functional Requirements

- **Auditability & Documentation**: Target ~350–500 lines of clean production Zig (excluding tests) split across `hash.zig`, `schnorr.zig`, `bip32.zig`, `root.zig`, and `c_api.zig`, with thorough doc comments describing every transcript layout, domain tag, and zeroization invariant.
- **Freestanding / Embedded Compatibility**: Zero dependency on `libc`, OS syscalls, OS RNG, or `std.mem.Allocator`. Fixed, small stack footprint (target $< 4\text{ KiB}$ peak stack per call). Header depends only on `<stddef.h>`, `<stdint.h>`, and `"decaf448.h"`.
- **Constant-Time & Side-Channel Hardening**:
  - All operations touching private keys, nonces, tweaks derived from private keys, or seeds MUST execute with zero secret-dependent branches and zero secret-dependent memory lookups/tables (identical branchless `aux_rand` masking whether `aux_rand` is null or non-null; constant-time curve/scalar arithmetic delegated to `decaf448.zig`).
  - All stack temporaries holding secret scalars, nonces, PRKs, or hash/HMAC states MUST be wiped via `std.crypto.secureZero` / `Scalar.zeroize` before returning (on both success and error paths).
- **Toolchain**: Targets Zig `0.17.1`.

---

## 2. Technical Design

### Repository Setup & Dependency Integration

This library lives in a dedicated Zig `0.17.1` repository that depends on `decaf448.zig` through `build.zig.zon`:

- `build.zig.zon` declares `.decaf448` in `.dependencies` (using `.path = "../decaf448.zig"` during local development or `.url` + `.hash` for pinned releases) and includes `"include"` in `.paths`.
- `build.zig` obtains the pure Zig module via `decaf448_dep.module("decaf448")` (which has no `export fn` C symbols) and obtains `include/decaf448.h` via `decaf448_dep.path("include")` for C header tests.
- Zig `0.17.1`'s standard library (`std.crypto`) provides freestanding `std.crypto.hash.sha2.Sha256`, `std.crypto.auth.hmac.sha2.HmacSha256`, `std.crypto.timing_safe`, and `std.crypto.secureZero`. Notably, `std.crypto.auth.hmac.Hmac` does **not** zeroize its `o_key_pad` or scratch pads on `final()`, so `src/hash.zig` must wipe every `Sha256` and `HmacSha256` context explicitly via `defer std.crypto.secureZero`.

### Key Decisions

1. **Layered Architecture on Top of `decaf448.zig`**: Keep all field, scalar, curve, key, and additive-tweak math in `decaf448.zig` and implement only SHA-256 transcripts, Schnorr signatures, and BIP-32 derivation here. *Rationale*: Decouples hash/protocol auditing from RFC 9496 group math and keeps both repositories minimal and independently versionable.
2. **Dedicated Hash Layer (`src/hash.zig`)**: Centralize all SHA-256 domain-separation tags, BIP-340-style tagged hashing, 112-byte uniform scalar expansion, and zeroizing HMAC-SHA256 helpers in one module. *Rationale*: Allows auditing domain separation, 256-to-446-bit reduction, and secret state wiping in one place.
3. **112-Byte Uniform SHA-256 Scalar Expansion**: Expand SHA-256 / HMAC-SHA256 via 4 counter-mode blocks (truncated to 112 bytes, matching RFC 9496 §5.4 wide scalar width) and reduce via `decaf448.Scalar.fromBytesWide`. *Rationale*: Statistical bias is $< 2^{-448}$, preventing biased-nonce lattice key-recovery attacks that would break a raw 256-bit nonce in a 446-bit group.
4. **Hedged Deterministic Nonces**: Mask the private key with `expandTagged56("decaf448/schnorr/aux", aux_rand orelse zero32)` along an identical branchless path whether `aux_rand` is supplied or null. *Rationale*: Resists both broken/absent RNGs on embedded hardware and fault/power side-channel attacks when auxiliary entropy is available.
5. **Composable Typed C Header (`include/schnorr448.h`)**: `#include "decaf448.h"` to share `decaf448_seckey_t`, `decaf448_pubkey_t`, and common status codes, exporting only protocol `schnorr448_*` symbols from `src/c_api.zig`. *Rationale*: C callers can link `libdecaf448.a` and `libschnorr448.a` together with zero duplicate symbol errors and full compile-time type safety.

### Proposed Changes

#### 1. Dedicated SHA-256 Transcript & KDF Layer (`src/hash.zig`)

- **Domain tags** (single auditable table):
  - `"decaf448/schnorr/aux"`
  - `"decaf448/schnorr/nonce"`
  - `"decaf448/schnorr/challenge"`
  - `"decaf448/bip32/master"`
  - `"decaf448/bip32/tweak"`
  - `"decaf448/bip32/chain"`
- **Tagged SHA-256**: Precomputes `tag_hash = SHA256(tag)` at `comptime`, hashes `tag_hash || tag_hash || payload...`, and `defer std.crypto.secureZero`s the `Sha256` state.
- **Uniform Scalar Expansion**:
  - `expandTaggedToScalar(comptime tag, chunks)`: evaluates 4 counter blocks (`counter = 0..3`, 128 bytes total), takes the first 112 bytes, returns `decaf448.Scalar.fromBytesWide(buf[0..112])`, and wipes `buf` via `defer std.crypto.secureZero`.
  - `expandTagged56(comptime tag, chunks)`: evaluates 2 counter blocks (`0..1`), returns first 56 bytes (used for hedged `aux_rand` masking), and wipes scratch buffers.
  - `expandHmacToScalar(prk, comptime domain)`: evaluates `HMAC-SHA256(prk, domain || counter)` for `counter = 1..4`, takes first 112 bytes, returns `decaf448.Scalar.fromBytesWide(buf[0..112])`, wiping every `HmacSha256` context and `buf` via `defer std.crypto.secureZero`.
  - `hmacSha256(key, chunks)`: streaming HMAC-SHA256 wrapper that explicitly wipes its `HmacSha256` context (`o_key_pad` + inner hash state) via `defer std.crypto.secureZero`.

#### 2. Schnorr Signatures (`src/schnorr.zig`)

- **Signing (`sign(sk, digest, aux_rand)`)**:
  1. Parse canonical non-zero scalar $x$ via `decaf448.Scalar.fromBytesCanonical(sk)` (rejecting $x = 0$); compute canonical 56-byte `pk = decaf448.Element.scalarMulBase(x).encode()`.
  2. Compute 56-byte `mask = expandTagged56("decaf448/schnorr/aux", aux_rand orelse zero32)` and `masked_x = sk XOR mask` (identical branchless path whether `aux_rand` is supplied or null).
  3. Derive nonce `k = expandTaggedToScalar("decaf448/schnorr/nonce", masked_x || pk || digest)`; reject if $k = 0$.
  4. Compute `R_bytes = decaf448.Element.scalarMulBase(k).encode()`.
  5. Compute challenge `e = expandTaggedToScalar("decaf448/schnorr/challenge", R_bytes || pk || digest)`.
  6. Compute `s = k.add(e.mul(x))` and return `R_bytes || s.toBytes()`.
  7. Wipe `x`, `k`, `masked_x`, `mask`, and all hash buffers via `defer` (`Scalar.zeroize` / `std.crypto.secureZero`).
- **Verification (`verify(pk, digest, sig)`)**:
  1. Decode canonical non-identity $P$ via `decaf448.Element.decode(pk)` (rejecting `P.isIdentity()`), canonical $R$ via `decaf448.Element.decode(sig[0..56])`, and canonical scalar $s < \ell$ via `decaf448.Scalar.fromBytesCanonical(sig[56..112])`.
  2. Compute `e = expandTaggedToScalar("decaf448/schnorr/challenge", sig[0..56] || pk || digest)`.
  3. Check `decaf448.Element.eql(decaf448.Element.scalarMulBase(s), R.add(P.scalarMul(e)))`.

#### 3. BIP-32-like Derivation (`src/bip32.zig`)

- `masterFromSeed(seed)`: requires `seed.len >= 16`; extracts `PRK = hmacSha256("decaf448/bip32/master", seed)`, expands `sk = expandHmacToScalar(PRK, "decaf448/bip32/tweak")` (rejecting $sk = 0$ with `DerivationFailed`) and `cc = hmacSha256(PRK, "decaf448/bip32/chain" || 0x01)`.
- `toExtendedPublic(xprv)`: derives `{ .pubkey = try decaf448.derivePublicKey(xprv.seckey), .chain_code = xprv.chain_code }`.
- `deriveChildSecret(parent, index)`:
  - Hardened (`index >= 0x8000_0000`): validate `parent.seckey` via `decaf448.validateSecretKey`, then compute `PRK = hmacSha256(parent.chain_code, 0x00 || parent.seckey || be32(index))`.
  - Non-hardened (`index < 0x8000_0000`): compute `pk = try decaf448.derivePublicKey(parent.seckey)`, then `PRK = hmacSha256(parent.chain_code, 0x01 || pk || be32(index))`.
  - Expand `tweak = expandHmacToScalar(PRK, "decaf448/bip32/tweak")` and `child_cc = hmacSha256(PRK, "decaf448/bip32/chain" || 0x01)`, then compute `child_sk = decaf448.tweakAddSecret(parent.seckey, tweak.toBytes())` (mapping zero cancellation to `Error.DerivationFailed`).
- `deriveChildPublic(parent, index)`:
  - Rejects hardened indices (`index >= 0x8000_0000`) with `Error.HardenedPublicDerivation`.
  - Validates `parent.pubkey` via `decaf448.validatePublicKey`, computes the identical non-hardened `PRK = hmacSha256(parent.chain_code, 0x01 || parent.pubkey || be32(index))`, expands `tweak` and `child_cc`, and computes `child_pk = decaf448.tweakAddPublic(parent.pubkey, tweak.toBytes())` (mapping identity cancellation to `Error.DerivationFailed`).
- All secret intermediates (`PRK`, `tweak`, `tweak_bytes`, `HmacSha256` states) are wiped via `defer std.crypto.secureZero` / `Scalar.zeroize`.

#### 4. Public Zig Root, C ABI, Build Artifacts & Freestanding Setup (`src/root.zig`, `src/c_api.zig`, `include/schnorr448.h`, `build.zig`, `build.zig.zon`)

- `src/root.zig` re-exports `decaf448`, `Error`, `SecretKey`, `PublicKey`, `Signature`, `Digest`, `AuxRand`, `ChainCode`, `ExtendedSecretKey`, `ExtendedPublicKey`, `HARDENED_BIT`, and all Schnorr/BIP-32 functions (with zero `export fn` symbols).
- `src/c_api.zig` bridges all 6 exported C functions with null-pointer checks (permitting `aux_rand == NULL`), `comptime` layout assertions (`@sizeOf`/`@offsetOf`), local stack output staging (`out == in` safe), and secret temporary zeroization.
- `build.zig` configures:
  - Exposed Zig module `schnorr448` (`src/root.zig`), importing `decaf448_dep.module("decaf448")`.
  - Static C library `libschnorr448.a` via `b.addLibrary(.{ .linkage = .static, .name = "schnorr448", .root_module = ... })` rooted at `src/c_api.zig` with `.link_libc = false` and installed header `include/schnorr448.h`.
  - `test` step running Zig unit/integration tests plus dual-library `@cImport` tests including both `decaf448.h` and `schnorr448.h` and linking both `libdecaf448.a` and `libschnorr448.a`.
  - `check-embedded` step cross-compiling `libschnorr448.a` for `thumb-freestanding-none` (ARM Cortex-M4) with `.link_libc = false`.

### Data Models / Contracts

#### Native Zig Public API (`src/root.zig`)

```zig
pub const decaf448 = @import("decaf448");

pub const SecretKey = decaf448.SecretKey;
pub const PublicKey = decaf448.PublicKey;

pub const Error = error{
    InvalidSecretKey,
    InvalidPublicKey,
    InvalidSignature,
    VerificationFailed,
    InvalidSeed,
    HardenedPublicDerivation,
    DerivationFailed,
};

pub const Signature = [112]u8;
pub const Digest = [32]u8;
pub const AuxRand = [32]u8;
pub const ChainCode = [32]u8;

pub const ExtendedSecretKey = struct { seckey: SecretKey, chain_code: ChainCode };
pub const ExtendedPublicKey = struct { pubkey: PublicKey, chain_code: ChainCode };
pub const HARDENED_BIT: u32 = 0x8000_0000;

pub fn sign(sk: SecretKey, digest: Digest, aux_rand: ?AuxRand) Error!Signature;
pub fn verify(pk: PublicKey, digest: Digest, sig: Signature) Error!void;

pub fn masterFromSeed(seed: []const u8) Error!ExtendedSecretKey;
pub fn toExtendedPublic(xprv: ExtendedSecretKey) Error!ExtendedPublicKey;
pub fn deriveChildSecret(parent: ExtendedSecretKey, index: u32) Error!ExtendedSecretKey;
pub fn deriveChildPublic(parent: ExtendedPublicKey, index: u32) Error!ExtendedPublicKey;
```

#### C Header Contract (`include/schnorr448.h`)

Includes standard header guards (`SCHNORR448_H`) and `extern "C"` wrappers for C++ compatibility.

```c
#include <stddef.h>
#include <stdint.h>
#include "decaf448.h"

#define SCHNORR448_SIG_LEN        112u
#define SCHNORR448_DIGEST_LEN      32u
#define SCHNORR448_AUX_RAND_LEN    32u
#define SCHNORR448_CHAINCODE_LEN   32u
#define SCHNORR448_HARDENED_BIT    0x80000000u

/* Protocol status codes aliasing shared core codes from decaf448.h plus
 * non-overlapping protocol codes (-100 .. -104). */
typedef enum {
    SCHNORR448_OK                = DECAF448_OK,
    SCHNORR448_ERR_NULL_PTR      = DECAF448_ERR_NULL_PTR,
    SCHNORR448_ERR_INVALID_KEY   = DECAF448_ERR_INVALID_KEY,
    SCHNORR448_ERR_INVALID_TWEAK = DECAF448_ERR_INVALID_TWEAK,
    SCHNORR448_ERR_INVALID_SIG   = -100,
    SCHNORR448_ERR_VERIFY_FAILED = -101,
    SCHNORR448_ERR_INVALID_SEED  = -102,
    SCHNORR448_ERR_HARDENED_PUB  = -103,
    SCHNORR448_ERR_DERIVATION    = -104
} schnorr448_status_t;

typedef struct { uint8_t bytes[112]; } schnorr448_sig_t;
typedef struct { uint8_t bytes[32];  } schnorr448_digest_t;
typedef struct { uint8_t bytes[32];  } schnorr448_aux_rand_t;
typedef struct { uint8_t bytes[32];  } schnorr448_chaincode_t;

typedef struct {
    decaf448_seckey_t      seckey;
    schnorr448_chaincode_t chain_code;
} schnorr448_xprv_t;

typedef struct {
    decaf448_pubkey_t      pubkey;
    schnorr448_chaincode_t chain_code;
} schnorr448_xpub_t;

int schnorr448_sign(
    schnorr448_sig_t *out_sig,
    const decaf448_seckey_t *sk,
    const schnorr448_digest_t *digest,
    const schnorr448_aux_rand_t *aux_rand /* nullable */
);
int schnorr448_verify(
    const decaf448_pubkey_t *pk,
    const schnorr448_digest_t *digest,
    const schnorr448_sig_t *sig
);

int schnorr448_bip32_master_from_seed(
    schnorr448_xprv_t *out_xprv,
    const uint8_t *seed,
    size_t seed_len
);
int schnorr448_bip32_xpub_from_xprv(
    schnorr448_xpub_t *out_xpub,
    const schnorr448_xprv_t *xprv
);
int schnorr448_bip32_derive_xprv(
    schnorr448_xprv_t *out_child,
    const schnorr448_xprv_t *parent,
    uint32_t index
);
int schnorr448_bip32_derive_xpub(
    schnorr448_xpub_t *out_child,
    const schnorr448_xpub_t *parent,
    uint32_t index
);
```

### File Structure

- `build.zig` — **added**: configure Zig module, static C library (`libschnorr448.a`), header install, dual-library test suite, and freestanding embedded check.
- `build.zig.zon` — **added**: declare `decaf448` package dependency and include `"include"` in `.paths`.
- `src/hash.zig` — **added**: domain tags, comptime-prehashed tagged SHA-256, 112-byte uniform scalar expansion, and zeroizing HMAC-SHA256 helpers.
- `src/schnorr.zig` — **added**: hedged deterministic Schnorr sign/verify over 32-byte digests.
- `src/bip32.zig` — **added**: HMAC-SHA256 BIP-32-style `xprv`/`xpub` master and child derivation layered on `decaf448` additive tweaking.
- `src/root.zig` — **added**: public Zig API re-exports (no C exports) and end-to-end tests.
- `src/c_api.zig` — **added**: `callconv(.c)` exported symbols, struct layout assertions, and null/aliasing guards.
- `include/schnorr448.h` — **added**: freestanding C99/C11 protocol header including `"decaf448.h"`.

### Architecture Diagram

This library sits strictly on top of the `decaf448` Zig module (and composes its C header on top of `decaf448.h`). All SHA-256 / HMAC-SHA256 domain separation and 446-bit uniform expansion lives in `hash.zig`, consumed by `schnorr.zig` and `bip32.zig`, re-exported by `root.zig`, and exposed via a zero-allocation C ABI layer (`c_api.zig`, `include/schnorr448.h`).

```mermaid
graph LR
  D[decaf448.zig module] --> H[hash.zig]
  D --> P[schnorr.zig]
  D --> B[bip32.zig]
  H --> P
  H --> B
  P --> R[root.zig]
  B --> R
  R --> C[c_api.zig]
  C --> I[schnorr448.h]
  IH[decaf448.h] --> I
```

### Risks

- **Secret Data Remanence in `std.crypto` Hash/HMAC Structs**: `std.crypto.auth.hmac.Hmac` retains `o_key_pad` and `Sha256` retains internal buffer blocks after `final()`. *Mitigation*: Encapsulate all secret-bearing hashing inside `src/hash.zig` with mandatory `defer std.crypto.secureZero(...)` on every `Sha256`, `HmacSha256`, `PRK`, and scalar buffer.
- **Weak/Fixed RNG or Faults During Signing**: Embedded devices frequently lack reliable hardware entropy. *Mitigation*: Hedged deterministic nonces expand `(sk XOR H(aux_rand)) || pk || digest` to 112 bytes via SHA-256, remaining secure even if `aux_rand` is `NULL`, zero, or low-entropy.
- **Nonce / Tweak Bias from 256-Bit Hash Outputs**: Raw 256-bit SHA-256 outputs used directly in a 446-bit group would enable lattice key-recovery attacks. *Mitigation*: Always expand via 4 counter-mode blocks (112 bytes) and reduce via `decaf448.Scalar.fromBytesWide` (bias $< 2^{-448}$).
- **Duplicate C Symbols or ABI Mismatch When Linking Both Static Libraries**: Exporting core symbols twice or diverging struct definitions would break C firmware builds. *Mitigation*: Import only the pure Zig `decaf448` module (`src/root.zig`, no C exports), `#include "decaf448.h"` directly, enforce `comptime` `@sizeOf`/`@offsetOf` assertions in `src/c_api.zig`, and verify dual-library linking in `@cImport` tests.
- **C ABI Pointer Aliasing Bugs**: Caller passing `out_child == parent` could corrupt parent extended keys during derivation. *Mitigation*: Stage outputs in local stack variables before writing to `out_*`.

---

## 3. Testing

### Validation Approach

All verification runs automatically via Zig's build runner without external dependencies beyond `decaf448.zig`:

1. `zig build test` — executes unit tests across `hash.zig`, `schnorr.zig`, `bip32.zig`, `root.zig`, and `c_api.zig` (including dual-library `@cImport` ABI tests importing `decaf448.h` + `schnorr448.h` and linking both `libdecaf448.a` and `libschnorr448.a`) in both `Debug` and `ReleaseSafe`/`ReleaseFast` optimization modes.
2. `zig build` — produces `zig-out/lib/libschnorr448.a` and `zig-out/include/schnorr448.h`.
3. `zig build check-embedded` — cross-compiles `libschnorr448.a` for `thumb-freestanding-none` (Cortex-M4, `.link_libc = false`) and verifies zero undefined libc/OS/allocator symbols.

### Key Scenarios

- **Transcript & Scalar Expansion**:
  - Distinct domain tags produce distinct hashes/scalars for identical inputs; repeated calls are strictly deterministic.
  - 112-byte counter-mode SHA-256 and HMAC-SHA256 expansions always yield canonical scalars $< \ell$.
- **Schnorr Sign & Verify**:
  - Valid sign/verify round-trip with `aux_rand = null` (verify deterministic identical signatures across repeated calls) and with distinct non-null `aux_rand` values (verify distinct valid signatures).
  - Verify compatibility between native Zig API and C API (sign via Zig, verify via C, and vice versa).
- **BIP-32 Derivation & Homomorphism**:
  - Multi-level BIP-32 paths combining hardened and non-hardened segments: `toExtendedPublic(deriveChildSecret(xprv, i)) == deriveChildPublic(toExtendedPublic(xprv), i)` for every non-hardened `i`, matching both `pubkey` and `chain_code` byte-for-byte.
  - Derived child secret keys sign messages that verify under the corresponding publicly derived `xpub.pubkey`.
- **Dual-Library C API & Header Parity**:
  - Import both `decaf448.h` and `schnorr448.h` via `@cImport` in a Zig test linking both static archives to confirm zero duplicate symbols, exact struct sizes (`112`, `32`, `88`), field offsets, non-overlapping status codes, and full seed -> master -> derive -> sign -> verify -> zeroize workflows.

### Edge Cases

- **Non-canonical & Boundary Inputs**:
  - Secret keys $0$, $\ell$, $\ell+1$, $2^{448}-1$ rejected by `sign` and `toExtendedPublic` / `deriveChildSecret`.
  - Identity public key (`[56]u8{0...}`) and non-canonical encodings rejected by `verify` and `deriveChildPublic`.
- **Signature Forgery & Malleability**:
  - Flipping any single bit in `pk`, `digest`, `R`, or `s` causes `verify` to fail.
  - Replacing `s` with `s + l` (non-canonical) or negating `s` causes `verify` to fail.
- **BIP-32 Boundaries**:
  - Seed shorter than 16 bytes rejected by `masterFromSeed` (`InvalidSeed` / `SCHNORR448_ERR_INVALID_SEED`).
  - Hardened index (`0x80000000`, `0xFFFFFFFF`) succeeds in `deriveChildSecret` and returns `HardenedPublicDerivation` (`SCHNORR448_ERR_HARDENED_PUB`) in `deriveChildPublic`.
  - Zero-key / identity cancellation during child tweaking maps cleanly to `DerivationFailed` (`SCHNORR448_ERR_DERIVATION`).
- **C Pointer Safety**:
  - `NULL` passed for any required pointer returns `SCHNORR448_ERR_NULL_PTR`; `NULL` for `aux_rand` succeeds.
  - In-place pointer aliasing (`out_child == parent`) in `schnorr448_bip32_derive_xprv` and `schnorr448_bip32_derive_xpub` matches non-aliased results byte-for-byte.
- **Constant-Time Taint Checks**:
  - Wrap secret inputs (`sk`, `seed`, `parent.seckey`) in `std.crypto.timing_safe.classify` / `declassify` inside dedicated tests for `sign`, `masterFromSeed`, and `deriveChildSecret` so Valgrind/ctgrind verification is built into the test suite.

### Test Changes

- **Add**: Inline `test` blocks in `src/hash.zig`, `src/schnorr.zig`, `src/bip32.zig`, `src/root.zig`, and `src/c_api.zig` (wired through `zig build test` in `build.zig`).

---

## 4. Delivery Plan

### Milestone 1: Bootstrap package and implement SHA-256 transcript & KDF layer

The standalone Zig package builds against `decaf448.zig` and implements domain-separated SHA-256 / HMAC-SHA256 scalar expansion with guaranteed state zeroization.

- [ ] Initialize `build.zig.zon` (depending on `decaf448`, adding `"include"` to `.paths`) and initial `build.zig` wiring the `decaf448` module.
- [ ] Create `src/hash.zig` defining all 6 domain-separation tags in one auditable table, comptime-prehashed BIP-340-style tagged SHA-256, 112-byte counter-mode uniform scalar expansion (`expandTaggedToScalar`, `expandTagged56`, `expandHmacToScalar` delegating to `decaf448.Scalar.fromBytesWide`), and zeroizing `hmacSha256` helpers.
- [ ] Add unit tests in `src/hash.zig` verifying domain separation, determinism, counter-mode layout, and canonical scalar output bounds.

### Milestone 2: Implement Schnorr signatures and BIP-32 derivation

Native Zig APIs for hedged deterministic SHA-256 Schnorr signatures and HMAC-SHA256 BIP-32 extended-key derivation work end-to-end on top of `decaf448.zig` with secret zeroization.

- [ ] Create `src/schnorr.zig` implementing hedged deterministic `sign` over 32-byte digests with optional `aux_rand` (uniform 446-bit nonce `k`, challenge `e`, `s = k + e*x mod l`) and strict non-malleable `verify` (`s*G == R + e*P`) using `decaf448.Scalar` and `decaf448.Element`.
- [ ] Create `src/bip32.zig` implementing `masterFromSeed`, `toExtendedPublic`, `deriveChildSecret` (hardened and non-hardened), and `deriveChildPublic` (non-hardened only) layered on `decaf448.tweakAddSecret` and `decaf448.tweakAddPublic`, wiping all intermediate `PRK`, tweak, and HMAC states with `defer std.crypto.secureZero`.
- [ ] Create `src/root.zig` with clean, documented public Zig re-exports (no C exports) and unit tests covering Schnorr sign/verify, determinism vs. hedging, forgery/malleability rejection, BIP-32 private/public derivation equivalence, derived-key signing, and `std.crypto.timing_safe.classify`/`declassify` constant-time annotations.

### Milestone 3: Expose typed C ABI, header, dual-library tests, and freestanding embedded build

The static library `libschnorr448.a` and typed C header `include/schnorr448.h` build without libc or allocator, link cleanly alongside `libdecaf448.a`, pass C ABI integration tests, and cross-compile cleanly for 32-bit freestanding embedded targets.

- [ ] Create `include/schnorr448.h` (freestanding C99/C11 + `extern "C"`, `<stddef.h>`, `<stdint.h>`, and `"decaf448.h"` only) declaring typed byte-wrapper structs, non-overlapping `schnorr448_status_t`, documentation comments, and all 6 exported C functions.
- [ ] Create `src/c_api.zig` implementing `export fn ... callconv(.c)` wrappers with `comptime` struct size/layout assertions, null-pointer guards (permitting `aux_rand == NULL`), aliasing-safe stack temporaries (`out == in` support), status-code mapping, and secret temporary zeroization.
- [ ] Finalize `build.zig` to expose the `schnorr448` Zig module, install `libschnorr448.a` (`b.addLibrary` with `.linkage = .static`, `.link_libc = false`, rooted at `src/c_api.zig`) and `include/schnorr448.h`, add a `test` step including dual-library `@cImport` ABI verification tests, and add a `check-embedded` step compiling `libschnorr448.a` for `thumb-freestanding-none` (Cortex-M4) with zero libc.

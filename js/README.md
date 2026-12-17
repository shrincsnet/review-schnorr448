# `schnorr448` JavaScript / TypeScript Bindings

Zero-dependency ESM + TypeScript (`.d.ts`) package for **hedged deterministic SHA-256 Schnorr signatures**, **HMAC-SHA256 BIP-32 hierarchical key derivation**, and **MuSig2\*** ($n$-of-$n$ two-round Schnorr multi-signatures) over the RFC 9496 **Decaf448** prime-order elliptic curve group.

All finite-field, scalar, group, transcript hashing, and constant-time wiping operations delegate 100% to the freestanding Zig C ABI compiled to a zero-import WebAssembly module (`wasm32-freestanding`).

## Features

- **Decaf448 Primitives**: `Scalar` and `Element` arithmetic and canonical RFC 9496 validation.
- **Keys & Tweaks**: `SecretKey`, `PublicKey`, `Keypair`, and homomorphic `Tweak` with automatic redaction, `zeroize()`, `[Symbol.dispose]`, and `FinalizationRegistry` wiping.
- **Schnorr Signatures**: Deterministic and hedged (`aux_rand`) `Signature` generation and verification (`sign`, `verify`, `verifyRaw`).
- **BIP-32 HD Derivation**: `ExtendedSecretKey` (`Xprv`), `ExtendedPublicKey` (`Xpub`), `ChildIndex`, `ChainCode`, and path helpers (`derivePath`, `derivePathStr`, `deriveChildPublicWithTweak`).
- **MuSig2\* (BIP-0327)**: `sortPubkeys`, `KeyAggContext`, `Session`, `nonceGen`, `counterNonceGen`, `nonceAgg`, `deterministicSign`, and single-use `SecNonce` unconditionally wiped on both the JS and WebAssembly linear-memory sides.

## Installation

```bash
npm install schnorr448
```

Published npm tarballs ship the precompiled ~66 KB zero-import `wasm/schnorr448.wasm` binary (exported at `schnorr448/schnorr448.wasm`) — **no Zig compiler is needed at install or runtime**.

## Build & Test (Repository Checkout)

Building from a source checkout requires Node.js 20+ (or Deno / Bun) and Zig `0.17.1+` on `PATH` (or via `ZIG=/path/to/zig`). No `npm install` is required.

```bash
cd js

# Run all 5 test suites (auto-compiles & caches schnorr448.wasm in os.tmpdir())
npm test

# Emit ./wasm/schnorr448.wasm (also run automatically by `npm pack` / `npm publish` via prepack)
npm run build
```

Environment variables honored by the WebAssembly loader and build script:
- `SCHNORR448_WASM_PATH`: Path to a prebuilt `schnorr448.wasm` binary.
- `SCHNORR448_LIB_DIR`: Directory containing a prebuilt `schnorr448.wasm`.
- `ZIG`: Custom Zig compiler binary path (defaults to `zig`).
- `SCHNORR448_ZIG_OPTIMIZE`: Zig optimization mode (defaults to `ReleaseSmall`).

## Usage

### Node.js / Deno / Bun

In server runtimes (`Node.js`, `Deno`, `Bun`), `schnorr448` automatically loads a prebuilt `SCHNORR448_WASM_PATH` or compiles and caches `schnorr448.wasm` on first import:

```js
import { ChildIndex, ExtendedSecretKey } from 'schnorr448';

const seed = new Uint8Array(32).fill(0x42);
using master = ExtendedSecretKey.masterFromSeed(seed);

// Hardened account derivation: m / 44'
using account = master.deriveChild(ChildIndex.hardened(44));
const accountXpub = account.toExtendedPublic();

// Non-hardened homomorphic derivation: m / 44' / 7
using childXprv = account.deriveChild(ChildIndex.normal(7));
const childXpub = accountXpub.deriveChild(ChildIndex.normal(7));

const digest = new Uint8Array(32).fill(0x11);
const auxRand = new Uint8Array(32).fill(0xa5);
const sig = childXprv.signHedged(digest, auxRand);
childXpub.verify(digest, sig);
```

### Browsers & Edge Workers

Import or fetch the bundled `schnorr448/schnorr448.wasm` asset and pass its bytes to `initSync(wasmBytes)` once at startup:

```js
import { ExtendedSecretKey, initSync } from 'schnorr448';

const wasmUrl = new URL('schnorr448/schnorr448.wasm', import.meta.url);
const wasmBytes = await fetch(wasmUrl).then((r) => r.arrayBuffer());
initSync(wasmBytes);

const xprv = ExtendedSecretKey.masterFromSeed(new Uint8Array(32).fill(7));
```

See [`docs/publishing.md`](../docs/publishing.md#4-javascript--typescript--npm-registry-schnorr448) for npm publication instructions.

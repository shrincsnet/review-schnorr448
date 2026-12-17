# `schnorr448` Swift Package

Zero-dependency Swift 6 package (`schnorr448`, module `Schnorr448`) for `libschnorr448` and `libdecaf448`, delegating 100% of field, scalar, group, encoding, BIP-32, Schnorr, MuSig2*, and `decaf448_zeroize` operations to the compiled Zig C ABI:

- Uses a precompiled multi-platform Swift 6 `staticLibrary` `.artifactbundle` (`Artifacts/_CSchnorr448.artifactbundle`) in published releases (zero `zig` requirement for consumers, zero `.unsafeFlags`), or automatically compiles `libschnorr448.a` and `libdecaf448.a` via `ZigBuildPlugin` (`zig build-lib`) during in-repo development.
- Exposes `Scalar`, `Element`, `SecretKey`, `PublicKey`, `Keypair`, `Tweak`, `Signature`, `ChainCode`, `ChildIndex`, `ExtendedSecretKey` / `Xprv`, `ExtendedPublicKey` / `Xpub`, and MuSig2* (`SecNonce`, `NoncePair`, `PubNonce`, `AggNonce`, `PartialSignature`, `KeyAggContext`, `Session`, `NonceGenOptions`).
- Enforces compile-time noncopyable (`~Copyable`) single-use `SecNonce`, automatic heap-boxed `deinit` zeroization (`decaf448_zeroize`), constant-time secret comparisons, typed `throws(Schnorr448Error)`, and redacted `debugDescription`.

## Installation (`Package.swift`)

```swift
dependencies: [
    // Via Swift Package Registry (SE-0292):
    .package(id: "<scope>.schnorr448", from: "0.1.0"),
],
targets: [
    .target(
        name: "MyApp",
        dependencies: ["schnorr448"]
    ),
]
```

Then in Swift source files:

```swift
import Schnorr448
```

## Building, Testing & Publishing

```sh
# Run all 24 tests in-repo
swift test --package-path swift

# Stage a self-contained multi-platform release at swift/dist/schnorr448
./swift/scripts/package.sh --version 0.1.0
```

See [`docs/publishing.md`](../docs/publishing.md#1-swift--swift-package-registry--swift-package-index-schnorr448) for complete Swift Package Registry and Swift Package Index publication instructions.

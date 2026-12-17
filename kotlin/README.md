# `schnorr448` for Kotlin/JVM

Zero-dependency Kotlin/JVM wrapper for `libschnorr448` and `libdecaf448` built on the finalized OpenJDK 22+ **Project Panama Foreign Function & Memory API** (`java.lang.foreign.*`):

- **Hedged deterministic SHA-256 Schnorr signatures** (`112`-byte `R || s` over `32`-byte digests)
- **HMAC-SHA256 BIP-32-like hierarchical key derivation** (`88`-byte `ExtendedSecretKey` / `ExtendedPublicKey` with homomorphic non-hardened public derivation)
- **MuSig2\*** ($n$-of-$n$ two-round Schnorr multi-signatures modeled on BIP-0327, including BIP-32 aggregate key tweaking, counter-mode nonces, and stateless `deterministicSign`)
- **RFC 9496 Decaf448** prime-order scalar and group primitives (`Scalar`, `Element`)

All cryptographic arithmetic, encoding validation, transcript hashing, and dead-store-resistant wiping (`decaf448_zeroize`) execute in the freestanding Zig C ABI libraries with zero JNI glue, zero JNA, and zero third-party Maven dependencies.

## Architecture & Maven Coordinates

Single flat Kotlin/JVM module published as **`org.lnpbp:schnorr448:0.1.0`** (`artifactId = "schnorr448"`):

```kotlin
dependencies {
    implementation("org.lnpbp:schnorr448:0.1.0")
}
```

- **Public API (`org.lnpbp.schnorr448`)**: Safe, idiomatic Kotlin types (`Scalar`, `Element`, `Tweak`, `SecretKey`, `PublicKey`, `Keypair`, `Signature`, `ChainCode`, `ChildIndex`, `ExtendedSecretKey`/`Xprv`, `ExtendedPublicKey`/`Xpub`, `SecNonce`, `PubNonce`, `AggNonce`, `PartialSignature`, `KeyAggContext`, `Session`, and `Schnorr448Exception`).
- **Internal Panama FFM Layer (`Layouts`, `NativeLibrary`, `Schnorr448Ffi`)**: `internal` C ABI `StructLayout` definitions (verified at load time), status/length constants, downcall `MethodHandle`s, and `MemorySegment` wrappers for all 21 `decaf448_*` and 18 `schnorr448_*` C ABI functions, with cross-platform native libraries embedded directly in the JAR under `/org/lnpbp/schnorr448/native/<os>-<arch>/` so Maven consumers do not need `zig` installed.

## Requirements

- **OpenJDK 22+** (e.g., OpenJDK 25) with `--enable-native-access=ALL-UNNAMED` at runtime
- **Kotlin 2.1+**
- *(When building from source without embedded JAR natives)*: **Zig 0.17.1+** on `PATH` (or `ZIG=/path/to/zig`), *or* prebuilt `libdecaf448` + `libschnorr448` shared libraries pointed to by `SCHNORR448_LIB_DIR` (and optional `DECAF448_LIB_DIR`)

## Usage

```kotlin
import org.lnpbp.schnorr448.ChildIndex
import org.lnpbp.schnorr448.ExtendedSecretKey

val seed = ByteArray(32) { 0x42 }
ExtendedSecretKey.masterFromSeed(seed).use { master ->
    master.deriveChild(ChildIndex.hardened(44)).use { account ->
        val accountXpub = account.toExtendedPublic()

        account.deriveChild(ChildIndex.normal(7)).use { childXprv ->
            val childXpub = accountXpub.deriveChild(ChildIndex.normal(7))
            check(childXprv.toExtendedPublic() == childXpub)

            val digest = ByteArray(32) { 0x11 }
            val auxRand = ByteArray(32) { 0xA5.toByte() }
            val sig = childXprv.signHedged(digest, auxRand)
            childXpub.verify(digest, sig)
        }
    }
}
```

### Nonce & Secret Hygiene

- Secret-bearing types (`Scalar`, `Tweak`, `SecretKey`, `Keypair`, `ExtendedSecretKey`, `SecNonce`) implement `AutoCloseable`, wipe secret bytes via `decaf448_zeroize`, compare in constant time, and redact `toString()`.
- `SecNonce` stores its 168-byte state exclusively in off-heap memory (`Arena.ofShared()` + `Cleaner`), exposes neither `copy()` nor `toBytes()`, unconditionally wipes and releases its native buffer inside `Session.partialSign` on both success and failure paths, and rejects any reuse attempt with `Schnorr448Exception.InvalidNonce`.

## Build, Test & Maven Central Packaging

### Standalone Test & Packaging (Zero Network / No Gradle Daemon)

```bash
# Compile with -Werror and run all 24 tests
./kotlin/scripts/test.sh

# Build & sign a Sonatype Maven Central Portal deployment bundle
./kotlin/scripts/package-maven.sh --sign --gpg-key <GPG_KEY_ID>
```

### Gradle

```bash
gradle -p kotlin test
```

See [`docs/publishing.md`](../docs/publishing.md#3-kotlin--jvm--sonatype-maven-central-portal-schnorr448) for Maven Central Portal publication instructions.

## License

Apache-2.0

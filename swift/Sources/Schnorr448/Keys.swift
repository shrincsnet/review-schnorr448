internal import _CSchnorr448
import Foundation

/// Canonical encoded Decaf448 secret key length in bytes (`56`).
public let secretKeyLength: Int = Int(DECAF448_SCALAR_LEN)

/// Canonical encoded Decaf448 public key length in bytes (`56`).
public let publicKeyLength: Int = Int(DECAF448_PUBKEY_LEN)

/// Canonical encoded Decaf448 additive tweak length in bytes (`56`).
public let tweakLength: Int = Int(DECAF448_SCALAR_LEN)

/// Canonical 56-byte additive tweak scalar in `[0, l - 1]`.
///
/// Secret tweak bytes are wiped on `deinit` and redacted in `debugDescription`.
public struct Tweak: Equatable, Sendable, CustomDebugStringConvertible {
    internal let box: SecretBox<decaf448_tweak_t>

    internal init(box: SecretBox<decaf448_tweak_t>) {
        self.box = box
    }

    /// Returns the zero tweak (`0`), which leaves keys unchanged under additive tweaking.
    public static var zero: Tweak {
        let box = SecretBox<decaf448_tweak_t> { ptr in
            memset(UnsafeMutableRawPointer(ptr), 0, tweakLength)
        }
        return Tweak(box: box)
    }

    /// Validates and constructs a canonical tweak in `[0, l - 1]` from 56 little-endian bytes.
    public init(bytes: some ContiguousBytes) throws(Schnorr448Error) {
        var actualCount = 0
        var lengthOk = false
        let box = try SecretBox<decaf448_tweak_t> { (dst) throws(Schnorr448Error) in
            bytes.withUnsafeBytes { raw in
                actualCount = raw.count
                guard raw.count == tweakLength else { return }
                lengthOk = true
                if let base = raw.baseAddress {
                    memcpy(UnsafeMutableRawPointer(dst), base, tweakLength)
                }
            }
            guard lengthOk else {
                throw .invalidLength(expected: tweakLength, actual: actualCount)
            }
            let asScalarPtr = UnsafeRawPointer(dst).assumingMemoryBound(to: decaf448_scalar_t.self)
            if decaf448_scalar_validate(asScalarPtr) != DECAF448_OK.rawValue {
                throw .invalidTweak
            }
        }
        self.box = box
    }

    /// Parses a canonical tweak from a 112-character hex string.
    public init(hex: String) throws(Schnorr448Error) {
        var decoded = try decodeHex(hex, expectedByteLength: tweakLength, wipeOnError: true)
        defer { zeroize(&decoded) }
        try self.init(bytes: decoded)
    }

    /// Derives a canonical tweak by reducing 112 little-endian bytes modulo `l`.
    public static func fromWideBytes(_ wide: some ContiguousBytes) throws(Schnorr448Error) -> Tweak {
        let scalar = try Scalar.fromWideBytes(wide)
        return Tweak(scalar: scalar)
    }

    /// Converts a canonical `Scalar` into a `Tweak`.
    public init(scalar: Scalar) {
        let box = SecretBox<decaf448_tweak_t> { dst in
            memcpy(UnsafeMutableRawPointer(dst), UnsafeRawPointer(scalar.box.pointer), tweakLength)
        }
        self.box = box
    }

    /// Converts this `Tweak` into a `Scalar`.
    public func toScalar() -> Scalar {
        let out = SecretBox<decaf448_scalar_t> { dst in
            memcpy(UnsafeMutableRawPointer(dst), UnsafeRawPointer(self.box.pointer), scalarLength)
        }
        return Scalar(box: out)
    }

    /// Returns a copy of the canonical 56-byte little-endian tweak encoding.
    public var bytes: [UInt8] {
        box.toBytes()
    }

    public static func == (lhs: Tweak, rhs: Tweak) -> Bool {
        constantTimeEqualBytes(lhs.box, rhs.box)
    }

    public var debugDescription: String {
        "Tweak([REDACTED])"
    }
}

/// Canonical 56-byte Decaf448 secret key encoding a non-zero scalar strictly in `[1, l - 1]`.
///
/// Key material is automatically wiped via `decaf448_zeroize` on `deinit`, compared in
/// constant time, and redacted in `debugDescription`.
public struct SecretKey: Equatable, Sendable, CustomDebugStringConvertible {
    internal let box: SecretBox<decaf448_seckey_t>

    internal init(box: SecretBox<decaf448_seckey_t>) {
        self.box = box
    }

    /// Validates and constructs a secret key from 56 little-endian bytes.
    public init(bytes: some ContiguousBytes) throws(Schnorr448Error) {
        var actualCount = 0
        var lengthOk = false
        let box = try SecretBox<decaf448_seckey_t> { (dst) throws(Schnorr448Error) in
            bytes.withUnsafeBytes { raw in
                actualCount = raw.count
                guard raw.count == secretKeyLength else { return }
                lengthOk = true
                if let base = raw.baseAddress {
                    memcpy(UnsafeMutableRawPointer(dst), base, secretKeyLength)
                }
            }
            guard lengthOk else {
                throw .invalidLength(expected: secretKeyLength, actual: actualCount)
            }
            if decaf448_seckey_validate(dst) != DECAF448_OK.rawValue {
                throw .invalidSecretKey
            }
        }
        self.box = box
    }

    /// Parses a canonical secret key from a 112-character hex string.
    public init(hex: String) throws(Schnorr448Error) {
        var decoded = try decodeHex(hex, expectedByteLength: secretKeyLength, wipeOnError: true)
        defer { zeroize(&decoded) }
        try self.init(bytes: decoded)
    }

    /// Constructs a `SecretKey` from a non-zero `Scalar`, rejecting `0` with `.invalidSecretKey`.
    public init(scalar: Scalar) throws(Schnorr448Error) {
        let box = try SecretBox<decaf448_seckey_t> { (dst) throws(Schnorr448Error) in
            memcpy(UnsafeMutableRawPointer(dst), UnsafeRawPointer(scalar.box.pointer), secretKeyLength)
            if decaf448_seckey_validate(dst) != DECAF448_OK.rawValue {
                throw .invalidSecretKey
            }
        }
        self.box = box
    }

    /// Returns this secret key as a canonical `Scalar`.
    public func toScalar() -> Scalar {
        let out = SecretBox<decaf448_scalar_t> { dst in
            memcpy(UnsafeMutableRawPointer(dst), UnsafeRawPointer(self.box.pointer), scalarLength)
        }
        return Scalar(box: out)
    }

    /// Returns a copy of the 56-byte little-endian secret key encoding.
    public var bytes: [UInt8] {
        box.toBytes()
    }

    /// Derives the corresponding canonical Decaf448 `PublicKey` (`self * G`) in constant time.
    public var publicKey: PublicKey {
        PublicKey(secretKey: self)
    }

    /// Bundles this secret key together with its precomputed `PublicKey`.
    public var keypair: Keypair {
        Keypair(secretKey: self)
    }

    /// Computes the additively tweaked secret key `(self + tweak) mod l` in constant time.
    public func tweakAdd(_ tweak: Tweak) throws(Schnorr448Error) -> SecretKey {
        let out = try SecretBox<decaf448_seckey_t> { (dst) throws(Schnorr448Error) in
            let rc = decaf448_seckey_tweak_add(dst, self.box.pointer, tweak.box.pointer)
            if rc != DECAF448_OK.rawValue {
                if rc == DECAF448_ERR_INVALID_KEY.rawValue {
                    throw .derivationFailed
                }
                throw Schnorr448Error.fromProtoStatus(rc, keyIsPublic: false)
            }
        }
        return SecretKey(box: out)
    }

    /// Signs a 32-byte pre-hashed `digest` using hedged deterministic Schnorr signing.
    public func sign(digest: some ContiguousBytes, auxRand: (some ContiguousBytes)?) throws(Schnorr448Error) -> Signature {
        try signSecretKeyPointer(box.pointer, digest: digest, auxRand: auxRand)
    }

    /// Signs a 32-byte `digest` deterministically (`auxRand = nil`).
    public func signDeterministic(digest: some ContiguousBytes) throws(Schnorr448Error) -> Signature {
        try signSecretKeyPointer(box.pointer, digest: digest, auxRand: Optional<[UInt8]>.none)
    }

    /// Signs a 32-byte `digest` hedged with 32 bytes of auxiliary randomness `auxRand`.
    public func signHedged(digest: some ContiguousBytes, auxRand: some ContiguousBytes) throws(Schnorr448Error) -> Signature {
        try signSecretKeyPointer(box.pointer, digest: digest, auxRand: Optional(auxRand))
    }

    public static func == (lhs: SecretKey, rhs: SecretKey) -> Bool {
        constantTimeEqualBytes(lhs.box, rhs.box)
    }

    public var debugDescription: String {
        "SecretKey([REDACTED])"
    }
}

/// Canonical 56-byte RFC 9496 Decaf448 public key encoding a non-identity group element.
public struct PublicKey: Equatable, Hashable, Comparable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    internal var raw: decaf448_pubkey_t

    internal init(raw: decaf448_pubkey_t) {
        self.raw = raw
    }

    /// Derives the canonical public key `sk * G` corresponding to `secretKey`.
    public init(secretKey: SecretKey) {
        var out = decaf448_pubkey_t()
        let rc = decaf448_pubkey_from_seckey(&out, secretKey.box.pointer)
        assert(rc == DECAF448_OK.rawValue)
        self.raw = out
    }

    /// Validates and constructs a public key from 56 canonical RFC 9496 bytes.
    public init(bytes: some ContiguousBytes) throws(Schnorr448Error) {
        var pk = try bytesToCStruct(bytes, expectedLength: publicKeyLength, into: decaf448_pubkey_t.self)
        if decaf448_pubkey_validate(&pk) != DECAF448_OK.rawValue {
            throw .invalidPublicKey
        }
        self.raw = pk
    }

    /// Validates and constructs a public key from a 112-character hex string.
    public init(hex: String) throws(Schnorr448Error) {
        let decoded = try decodeHex(hex, expectedByteLength: publicKeyLength, wipeOnError: false)
        try self.init(bytes: decoded)
    }

    /// Converts a non-identity `Element` into a `PublicKey`, rejecting identity with `.invalidPublicKey`.
    public init(element: Element) throws(Schnorr448Error) {
        try self.init(bytes: element.bytes)
    }

    /// Converts this public key into its underlying Decaf448 group `Element`.
    public func toElement() -> Element {
        var elem = decaf448_element_t()
        withUnsafeBytes(of: raw) { src in
            withUnsafeMutableBytes(of: &elem) { dst in
                if let s = src.baseAddress, let d = dst.baseAddress {
                    memcpy(d, s, publicKeyLength)
                }
            }
        }
        return Element(raw: elem)
    }

    /// Returns the canonical 56-byte RFC 9496 public key encoding.
    public var bytes: [UInt8] {
        cStructToBytes(raw)
    }

    /// Formats the canonical encoding as lowercase (or uppercase) hexadecimal.
    public func hexString(uppercase: Bool = false) -> String {
        encodeHex(bytes, uppercase: uppercase)
    }

    /// Computes the additively tweaked public key `self + tweak * G` in constant time.
    public func tweakAdd(_ tweak: Tweak) throws(Schnorr448Error) -> PublicKey {
        var pk = raw
        var out = decaf448_pubkey_t()
        let rc = decaf448_pubkey_tweak_add(&out, &pk, tweak.box.pointer)
        if rc != DECAF448_OK.rawValue {
            if rc == DECAF448_ERR_INVALID_KEY.rawValue {
                throw .derivationFailed
            }
            throw Schnorr448Error.fromProtoStatus(rc, keyIsPublic: true)
        }
        return PublicKey(raw: out)
    }

    /// Strictly verifies a 112-byte Schnorr `Signature` over a 32-byte `digest`.
    public func verify(digest: some ContiguousBytes, signature: Signature) throws(Schnorr448Error) {
        try schnorrVerify(publicKey: self, digest: digest, signature: signature)
    }

    public static func == (lhs: PublicKey, rhs: PublicKey) -> Bool {
        lhs.bytes == rhs.bytes
    }

    public static func < (lhs: PublicKey, rhs: PublicKey) -> Bool {
        lhs.bytes.lexicographicallyPrecedes(rhs.bytes)
    }

    public func hash(into hasher: inout Hasher) {
        withUnsafeBytes(of: raw) { hasher.combine(bytes: $0) }
    }

    public var description: String {
        hexString(uppercase: false)
    }

    public var debugDescription: String {
        "PublicKey(\(description))"
    }
}

/// Paired Decaf448 `SecretKey` and precomputed `PublicKey`.
public struct Keypair: Equatable, Sendable, CustomDebugStringConvertible {
    public let secretKey: SecretKey
    public let publicKey: PublicKey

    public init(secretKey: SecretKey) {
        self.secretKey = secretKey
        self.publicKey = secretKey.publicKey
    }

    public init(bytes: some ContiguousBytes) throws(Schnorr448Error) {
        self.init(secretKey: try SecretKey(bytes: bytes))
    }

    public func tweakAdd(_ tweak: Tweak) throws(Schnorr448Error) -> Keypair {
        Keypair(secretKey: try secretKey.tweakAdd(tweak))
    }

    public func sign(digest: some ContiguousBytes, auxRand: (some ContiguousBytes)?) throws(Schnorr448Error) -> Signature {
        try secretKey.sign(digest: digest, auxRand: auxRand)
    }

    public func signDeterministic(digest: some ContiguousBytes) throws(Schnorr448Error) -> Signature {
        try secretKey.signDeterministic(digest: digest)
    }

    public func signHedged(digest: some ContiguousBytes, auxRand: some ContiguousBytes) throws(Schnorr448Error) -> Signature {
        try secretKey.signHedged(digest: digest, auxRand: auxRand)
    }

    public func verify(digest: some ContiguousBytes, signature: Signature) throws(Schnorr448Error) {
        try publicKey.verify(digest: digest, signature: signature)
    }

    public var debugDescription: String {
        "Keypair(secret: \(secretKey.debugDescription), public: \(publicKey.debugDescription))"
    }
}

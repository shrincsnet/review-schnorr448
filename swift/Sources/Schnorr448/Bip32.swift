internal import _CSchnorr448
import Foundation

/// BIP-32 chain code length in bytes (`32`).
public let chainCodeLength: Int = Int(SCHNORR448_CHAINCODE_LEN)

/// Serialized extended key (`xprv` / `xpub`) length in bytes (`88` = `56` + `32`).
public let extendedKeyLength: Int = secretKeyLength + chainCodeLength

/// Minimum permitted master seed length in bytes (`16` bytes = 128 bits).
public let minSeedLength: Int = 16

/// Bit 31 mask distinguishing hardened (`>= 0x8000_0000`) from normal (`< 0x8000_0000`) child indices.
public let hardenedBit: UInt32 = UInt32(SCHNORR448_HARDENED_BIT)

/// 32-byte HMAC-SHA256 chain code bound to an extended key.
public struct ChainCode: Equatable, Hashable, Comparable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    internal var raw: schnorr448_chaincode_t

    internal init(raw: schnorr448_chaincode_t) {
        self.raw = raw
    }

    public init(bytes: some ContiguousBytes) throws(Schnorr448Error) {
        self.raw = try bytesToCStruct(bytes, expectedLength: chainCodeLength, into: schnorr448_chaincode_t.self)
    }

    public init(hex: String) throws(Schnorr448Error) {
        let decoded = try decodeHex(hex, expectedByteLength: chainCodeLength, wipeOnError: false)
        try self.init(bytes: decoded)
    }

    public var bytes: [UInt8] {
        cStructToBytes(raw)
    }

    public func hexString(uppercase: Bool = false) -> String {
        encodeHex(bytes, uppercase: uppercase)
    }

    public static func == (lhs: ChainCode, rhs: ChainCode) -> Bool {
        lhs.bytes == rhs.bytes
    }

    public static func < (lhs: ChainCode, rhs: ChainCode) -> Bool {
        lhs.bytes.lexicographicallyPrecedes(rhs.bytes)
    }

    public func hash(into hasher: inout Hasher) {
        withUnsafeBytes(of: raw) { hasher.combine(bytes: $0) }
    }

    public var description: String {
        hexString(uppercase: false)
    }

    public var debugDescription: String {
        "ChainCode(\(description))"
    }
}

/// BIP-32 child derivation index (normal `0..<2^31` or hardened `2^31..<2^32`).
public struct ChildIndex: Equatable, Hashable, Comparable, Sendable, CustomStringConvertible {
    public let rawValue: UInt32

    public init(rawValue: UInt32) {
        self.rawValue = rawValue
    }

    /// Constructs a non-hardened child index in `0..<0x8000_0000`.
    public static func normal(_ index: UInt32) throws(Schnorr448Error) -> ChildIndex {
        guard index < hardenedBit else {
            throw .invalidChildIndex
        }
        return ChildIndex(rawValue: index)
    }

    /// Constructs a hardened child index (`hardenedBit | index`) for `index` in `0..<0x8000_0000`.
    public static func hardened(_ index: UInt32) throws(Schnorr448Error) -> ChildIndex {
        guard index < hardenedBit else {
            throw .invalidChildIndex
        }
        return ChildIndex(rawValue: hardenedBit | index)
    }

    /// Parses a BIP-32 child index segment such as `"44'"`, `"44h"`, `"44H"`, or `"7"`.
    public init(parsing segment: Substring) throws(Schnorr448Error) {
        let isHard: Bool
        let digits: Substring
        if let last = segment.last, last == "'" || last == "h" || last == "H" {
            isHard = true
            digits = segment.dropLast()
        } else {
            isHard = false
            digits = segment
        }
        guard !digits.isEmpty, digits.utf8.allSatisfy({ $0 >= UInt8(ascii: "0") && $0 <= UInt8(ascii: "9") }),
              let val = UInt32(digits)
        else {
            throw .invalidChildIndex
        }
        self = isHard ? try Self.hardened(val) : try Self.normal(val)
    }

    public init(parsing string: String) throws(Schnorr448Error) {
        try self.init(parsing: Substring(string))
    }

    /// Returns the 31-bit index value with `hardenedBit` cleared (`0..<0x8000_0000`).
    public var index: UInt32 {
        rawValue & ~hardenedBit
    }

    /// Returns `true` if this child index is hardened (`>= 0x8000_0000`).
    public var isHardened: Bool {
        (rawValue & hardenedBit) != 0
    }

    /// Returns `true` if this child index is non-hardened (`< 0x8000_0000`).
    public var isNormal: Bool {
        !isHardened
    }

    public static func < (lhs: ChildIndex, rhs: ChildIndex) -> Bool {
        lhs.rawValue < rhs.rawValue
    }

    public var description: String {
        isHardened ? "\(index)'" : "\(index)"
    }
}

private func validateAndStripPathPrefix(_ path: String) throws(Schnorr448Error) -> Substring? {
    guard !path.isEmpty else {
        throw .invalidChildIndex
    }
    if path == "m" || path == "M" {
        return nil
    }
    if path.hasPrefix("m/") || path.hasPrefix("M/") {
        let rest = path.dropFirst(2)
        guard !rest.isEmpty else {
            throw .invalidChildIndex
        }
        return rest
    }
    return Substring(path)
}

/// Convenience type alias matching `schnorr448::Xprv` in Rust.
public typealias Xprv = ExtendedSecretKey

/// Convenience type alias matching `schnorr448::Xpub` in Rust.
public typealias Xpub = ExtendedPublicKey

/// Extended private key (`xprv`: 56-byte `SecretKey` + 32-byte `ChainCode` = 88 bytes).
///
/// Both the secret key and chain code are wiped via `decaf448_zeroize` on `deinit`,
/// compared in constant time, and redacted in `debugDescription`.
public struct ExtendedSecretKey: Equatable, Sendable, CustomDebugStringConvertible {
    internal let box: SecretBox<schnorr448_xprv_t>

    internal init(box: SecretBox<schnorr448_xprv_t>) {
        self.box = box
    }

    /// Derives a master extended secret key from `seed` (`seed.count >= 16`).
    public static func masterFromSeed(_ seed: some ContiguousBytes) throws(Schnorr448Error) -> ExtendedSecretKey {
        let box = try SecretBox<schnorr448_xprv_t> { (outPtr) throws(Schnorr448Error) in
            let rc: Int32 = seed.withUnsafeBytes { buf in
                var dummy: UInt8 = 0
                return withUnsafePointer(to: &dummy) { nonNullDummy in
                    let ptr = buf.baseAddress?.assumingMemoryBound(to: UInt8.self) ?? nonNullDummy
                    return schnorr448_bip32_master_from_seed(outPtr, ptr, buf.count)
                }
            }
            if rc != SCHNORR448_OK.rawValue {
                throw Schnorr448Error.fromProtoStatus(rc, keyIsPublic: false)
            }
        }
        return ExtendedSecretKey(box: box)
    }

    /// Combines a validated `SecretKey` and `ChainCode` into an `ExtendedSecretKey`.
    public init(secretKey: SecretKey, chainCode: ChainCode) {
        let box = SecretBox<schnorr448_xprv_t> { dst in
            dst.pointee.seckey = secretKey.box.pointer.pointee
            dst.pointee.chain_code = chainCode.raw
        }
        self.box = box
    }

    /// Parses an 88-byte serialized extended secret key (`seckey[56] || chain_code[32]`).
    public init(bytes: some ContiguousBytes) throws(Schnorr448Error) {
        var actualCount = 0
        var lengthOk = false
        let box = try SecretBox<schnorr448_xprv_t> { (dst) throws(Schnorr448Error) in
            bytes.withUnsafeBytes { raw in
                actualCount = raw.count
                guard raw.count == extendedKeyLength else { return }
                lengthOk = true
                if let base = raw.baseAddress {
                    memcpy(UnsafeMutableRawPointer(dst), base, extendedKeyLength)
                }
            }
            guard lengthOk else {
                throw .invalidLength(expected: extendedKeyLength, actual: actualCount)
            }
            var skCopy = dst.pointee.seckey
            defer {
                withUnsafeMutableBytes(of: &skCopy) { buf in
                    decaf448_zeroize(buf.baseAddress, buf.count)
                }
            }
            if decaf448_seckey_validate(&skCopy) != DECAF448_OK.rawValue {
                throw .invalidSecretKey
            }
        }
        self.box = box
    }

    /// Parses an extended secret key from a 176-character hex string.
    public init(hex: String) throws(Schnorr448Error) {
        var decoded = try decodeHex(hex, expectedByteLength: extendedKeyLength, wipeOnError: true)
        defer { zeroize(&decoded) }
        try self.init(bytes: decoded)
    }

    /// Serializes this extended secret key into 88 bytes (`seckey[56] || chain_code[32]`).
    public var bytes: [UInt8] {
        box.toBytes()
    }

    /// Returns a copy of the 56-byte `SecretKey`.
    public var secretKey: SecretKey {
        let skBox = SecretBox<decaf448_seckey_t> { dst in
            dst.pointee = self.box.pointer.pointee.seckey
        }
        return SecretKey(box: skBox)
    }

    /// Returns a copy of the raw 56-byte secret key bytes.
    public var secretKeyBytes: [UInt8] {
        cStructToBytes(box.pointer.pointee.seckey)
    }

    /// Returns the 32-byte `ChainCode`.
    public var chainCode: ChainCode {
        ChainCode(raw: box.pointer.pointee.chain_code)
    }

    /// Derives the standalone `PublicKey` corresponding to this extended secret key.
    public var publicKey: PublicKey {
        toExtendedPublic().publicKey
    }

    /// Derives the `ExtendedPublicKey` (`xpub`) corresponding to this extended secret key.
    public func toExtendedPublic() -> ExtendedPublicKey {
        ExtendedPublicKey(extendedSecret: self)
    }

    /// Derives a hardened or non-hardened child `ExtendedSecretKey` at `index`.
    public func deriveChild(_ index: ChildIndex) throws(Schnorr448Error) -> ExtendedSecretKey {
        let out = try SecretBox<schnorr448_xprv_t> { (dst) throws(Schnorr448Error) in
            let rc = schnorr448_bip32_derive_xprv(dst, self.box.pointer, index.rawValue)
            if rc != SCHNORR448_OK.rawValue {
                throw Schnorr448Error.fromProtoStatus(rc, keyIsPublic: false)
            }
        }
        return ExtendedSecretKey(box: out)
    }

    /// Derives a hardened or non-hardened child `ExtendedSecretKey` at raw 32-bit `rawIndex`.
    public func deriveChild(_ rawIndex: UInt32) throws(Schnorr448Error) -> ExtendedSecretKey {
        try deriveChild(ChildIndex(rawValue: rawIndex))
    }

    /// Iteratively derives a descendant `ExtendedSecretKey` along a sequence of child indices.
    public func derivePath(_ path: some Sequence<ChildIndex>) throws(Schnorr448Error) -> ExtendedSecretKey {
        var current = self
        for step in path {
            current = try current.deriveChild(step)
        }
        return current
    }

    /// Iteratively derives a descendant `ExtendedSecretKey` along a sequence of raw 32-bit indices.
    public func derivePath(_ rawIndices: some Sequence<UInt32>) throws(Schnorr448Error) -> ExtendedSecretKey {
        var current = self
        for raw in rawIndices {
            current = try current.deriveChild(ChildIndex(rawValue: raw))
        }
        return current
    }

    /// Derives a descendant `ExtendedSecretKey` along a BIP-32 path string such as `"m/44'/0'/0/7"`.
    public func derivePath(_ path: String) throws(Schnorr448Error) -> ExtendedSecretKey {
        guard let rest = try validateAndStripPathPrefix(path) else {
            return self
        }
        var current = self
        for segment in rest.split(separator: "/", omittingEmptySubsequences: false) {
            let idx = try ChildIndex(parsing: segment)
            current = try current.deriveChild(idx)
        }
        return current
    }

    /// Signs a 32-byte `digest` with this extended key's secret key and optional `auxRand`.
    public func sign(digest: some ContiguousBytes, auxRand: (some ContiguousBytes)?) throws(Schnorr448Error) -> Signature {
        var skCopy = box.pointer.pointee.seckey
        defer {
            withUnsafeMutableBytes(of: &skCopy) { buf in
                decaf448_zeroize(buf.baseAddress, buf.count)
            }
        }
        return try withUnsafePointer(to: &skCopy) { ptr throws(Schnorr448Error) in
            try signSecretKeyPointer(ptr, digest: digest, auxRand: auxRand)
        }
    }

    /// Signs a 32-byte `digest` deterministically (`auxRand = nil`).
    public func signDeterministic(digest: some ContiguousBytes) throws(Schnorr448Error) -> Signature {
        try sign(digest: digest, auxRand: Optional<[UInt8]>.none)
    }

    /// Signs a 32-byte `digest` hedged with `auxRand`.
    public func signHedged(digest: some ContiguousBytes, auxRand: some ContiguousBytes) throws(Schnorr448Error) -> Signature {
        try sign(digest: digest, auxRand: Optional(auxRand))
    }

    public static func == (lhs: ExtendedSecretKey, rhs: ExtendedSecretKey) -> Bool {
        constantTimeEqualBytes(lhs.box, rhs.box)
    }

    public var debugDescription: String {
        "ExtendedSecretKey([REDACTED])"
    }
}

/// Extended public key (`xpub`: 56-byte `PublicKey` + 32-byte `ChainCode` = 88 bytes).
public struct ExtendedPublicKey: Equatable, Hashable, Comparable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    internal var raw: schnorr448_xpub_t

    internal init(raw: schnorr448_xpub_t) {
        self.raw = raw
    }

    /// Derives the extended public key (`pubkey = xprv.seckey * G`, preserving `chain_code`).
    public init(extendedSecret xprv: ExtendedSecretKey) {
        var out = schnorr448_xpub_t()
        let rc = schnorr448_bip32_xpub_from_xprv(&out, xprv.box.pointer)
        assert(rc == SCHNORR448_OK.rawValue)
        self.raw = out
    }

    /// Combines a validated `PublicKey` and `ChainCode` into an `ExtendedPublicKey`.
    public init(publicKey: PublicKey, chainCode: ChainCode) {
        self.raw = schnorr448_xpub_t(pubkey: publicKey.raw, chain_code: chainCode.raw)
    }

    /// Parses an 88-byte serialized extended public key (`pubkey[56] || chain_code[32]`).
    public init(bytes: some ContiguousBytes) throws(Schnorr448Error) {
        let candidate = try bytesToCStruct(bytes, expectedLength: extendedKeyLength, into: schnorr448_xpub_t.self)
        let rawBytes = cStructToBytes(candidate)
        let pk = try PublicKey(bytes: Array(rawBytes[0..<publicKeyLength]))
        let cc = try ChainCode(bytes: Array(rawBytes[publicKeyLength..<extendedKeyLength]))
        self.init(publicKey: pk, chainCode: cc)
    }

    /// Parses an extended public key from a 176-character hex string.
    public init(hex: String) throws(Schnorr448Error) {
        let decoded = try decodeHex(hex, expectedByteLength: extendedKeyLength, wipeOnError: false)
        try self.init(bytes: decoded)
    }

    /// Serializes this extended public key into 88 bytes (`pubkey[56] || chain_code[32]`).
    public var bytes: [UInt8] {
        cStructToBytes(raw)
    }

    public var publicKey: PublicKey {
        PublicKey(raw: raw.pubkey)
    }

    public var publicKeyBytes: [UInt8] {
        cStructToBytes(raw.pubkey)
    }

    public var chainCode: ChainCode {
        ChainCode(raw: raw.chain_code)
    }

    public func hexString(uppercase: Bool = false) -> String {
        encodeHex(bytes, uppercase: uppercase)
    }

    /// Derives a non-hardened child `ExtendedPublicKey` at `index`.
    public func deriveChild(_ index: ChildIndex) throws(Schnorr448Error) -> ExtendedPublicKey {
        var parent = raw
        var out = schnorr448_xpub_t()
        let rc = schnorr448_bip32_derive_xpub(&out, &parent, index.rawValue)
        if rc != SCHNORR448_OK.rawValue {
            throw Schnorr448Error.fromProtoStatus(rc, keyIsPublic: true)
        }
        return ExtendedPublicKey(raw: out)
    }

    /// Derives a non-hardened child `ExtendedPublicKey` at raw 32-bit `rawIndex`.
    public func deriveChild(_ rawIndex: UInt32) throws(Schnorr448Error) -> ExtendedPublicKey {
        try deriveChild(ChildIndex(rawValue: rawIndex))
    }

    /// Derives a non-hardened child `ExtendedPublicKey` together with its intermediate additive `Tweak`.
    public func deriveChildWithTweak(_ index: ChildIndex) throws(Schnorr448Error) -> (ExtendedPublicKey, Tweak) {
        var parent = raw
        var outXpub = schnorr448_xpub_t()
        let tweakBox = try SecretBox<decaf448_tweak_t> { (outTweakPtr) throws(Schnorr448Error) in
            let rc = schnorr448_bip32_derive_xpub_tweak(&outXpub, outTweakPtr, &parent, index.rawValue)
            if rc != SCHNORR448_OK.rawValue {
                throw Schnorr448Error.fromProtoStatus(rc, keyIsPublic: true)
            }
        }
        return (ExtendedPublicKey(raw: outXpub), Tweak(box: tweakBox))
    }

    public func deriveChildWithTweak(_ rawIndex: UInt32) throws(Schnorr448Error) -> (ExtendedPublicKey, Tweak) {
        try deriveChildWithTweak(ChildIndex(rawValue: rawIndex))
    }

    public func derivePath(_ path: some Sequence<ChildIndex>) throws(Schnorr448Error) -> ExtendedPublicKey {
        var current = self
        for step in path {
            current = try current.deriveChild(step)
        }
        return current
    }

    public func derivePath(_ rawIndices: some Sequence<UInt32>) throws(Schnorr448Error) -> ExtendedPublicKey {
        var current = self
        for raw in rawIndices {
            current = try current.deriveChild(ChildIndex(rawValue: raw))
        }
        return current
    }

    public func derivePath(_ path: String) throws(Schnorr448Error) -> ExtendedPublicKey {
        guard let rest = try validateAndStripPathPrefix(path) else {
            return self
        }
        var current = self
        for segment in rest.split(separator: "/", omittingEmptySubsequences: false) {
            let idx = try ChildIndex(parsing: segment)
            current = try current.deriveChild(idx)
        }
        return current
    }

    /// Verifies a Schnorr `signature` over `digest` against this extended public key.
    public func verify(digest: some ContiguousBytes, signature: Signature) throws(Schnorr448Error) {
        try publicKey.verify(digest: digest, signature: signature)
    }

    public static func == (lhs: ExtendedPublicKey, rhs: ExtendedPublicKey) -> Bool {
        lhs.bytes == rhs.bytes
    }

    public static func < (lhs: ExtendedPublicKey, rhs: ExtendedPublicKey) -> Bool {
        lhs.bytes.lexicographicallyPrecedes(rhs.bytes)
    }

    public func hash(into hasher: inout Hasher) {
        withUnsafeBytes(of: raw) { hasher.combine(bytes: $0) }
    }

    public var description: String {
        hexString(uppercase: false)
    }

    public var debugDescription: String {
        "ExtendedPublicKey(pubkey: \(publicKey.debugDescription), chainCode: \(chainCode.debugDescription))"
    }
}

/// Derives a master `ExtendedSecretKey` from `seed` (`seed.count >= 16`).
public func masterFromSeed(_ seed: some ContiguousBytes) throws(Schnorr448Error) -> ExtendedSecretKey {
    try ExtendedSecretKey.masterFromSeed(seed)
}

/// Extracts the `ExtendedPublicKey` corresponding to `xprv`.
public func toExtendedPublic(_ xprv: ExtendedSecretKey) -> ExtendedPublicKey {
    xprv.toExtendedPublic()
}

/// Derives a hardened or non-hardened child `ExtendedSecretKey` from `parent` at `index`.
public func deriveChildSecret(_ parent: ExtendedSecretKey, index: ChildIndex) throws(Schnorr448Error) -> ExtendedSecretKey {
    try parent.deriveChild(index)
}

public func deriveChildSecret(_ parent: ExtendedSecretKey, index: UInt32) throws(Schnorr448Error) -> ExtendedSecretKey {
    try parent.deriveChild(index)
}

/// Derives a non-hardened child `ExtendedPublicKey` from `parent` at `index`.
public func deriveChildPublic(_ parent: ExtendedPublicKey, index: ChildIndex) throws(Schnorr448Error) -> ExtendedPublicKey {
    try parent.deriveChild(index)
}

public func deriveChildPublic(_ parent: ExtendedPublicKey, index: UInt32) throws(Schnorr448Error) -> ExtendedPublicKey {
    try parent.deriveChild(index)
}

/// Derives a non-hardened child `ExtendedPublicKey` and its intermediate additive `Tweak` scalar.
public func deriveChildPublicWithTweak(_ parent: ExtendedPublicKey, index: ChildIndex) throws(Schnorr448Error) -> (ExtendedPublicKey, Tweak) {
    try parent.deriveChildWithTweak(index)
}

public func deriveChildPublicWithTweak(_ parent: ExtendedPublicKey, index: UInt32) throws(Schnorr448Error) -> (ExtendedPublicKey, Tweak) {
    try parent.deriveChildWithTweak(index)
}

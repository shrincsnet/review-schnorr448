internal import _CSchnorr448
import Foundation

/// Caller-supplied fresh MuSig2* session randomness length in bytes (`32`).
public let sessionRandLength: Int = Int(SCHNORR448_MUSIG2_SESSION_RAND_LEN)
/// Single-use MuSig2* secret nonce length in bytes (`168`).
public let secNonceLength: Int = Int(SCHNORR448_MUSIG2_SECNONCE_LEN)
/// Individual signer MuSig2* public nonce length in bytes (`112`).
public let pubNonceLength: Int = Int(SCHNORR448_MUSIG2_PUBNONCE_LEN)
/// Aggregated MuSig2* public nonce length in bytes (`112`).
public let aggNonceLength: Int = Int(SCHNORR448_MUSIG2_AGGNONCE_LEN)
/// MuSig2* partial signature scalar length in bytes (`56`).
public let partialSigLength: Int = Int(SCHNORR448_MUSIG2_PSIG_LEN)
/// Cached MuSig2* key-aggregation context length in bytes (`200`).
public let keyAggContextLength: Int = Int(SCHNORR448_MUSIG2_KEYAGG_CTX_LEN)
/// Cached MuSig2* signing session length in bytes (`368`).
public let sessionLength: Int = Int(SCHNORR448_MUSIG2_SESSION_LEN)

/// Single-use MuSig2* secret nonce `(k1, k2, pk)` bound to a signer's public key.
///
/// `SecNonce` is **noncopyable (`~Copyable`)**: it cannot be copied or cloned, is consumed
/// by value in `Session.partialSign`, and is unconditionally wiped via `decaf448_zeroize`
/// both inside C and on `deinit`. This prevents accidental secret-nonce reuse at compile time.
public struct SecNonce: ~Copyable, @unchecked Sendable {
    internal let pointer: UnsafeMutablePointer<schnorr448_musig2_secnonce_t>

    internal init(pointer: UnsafeMutablePointer<schnorr448_musig2_secnonce_t>) {
        self.pointer = pointer
    }

    deinit {
        decaf448_zeroize(UnsafeMutableRawPointer(pointer), MemoryLayout<schnorr448_musig2_secnonce_t>.size)
        pointer.deinitialize(count: 1)
        pointer.deallocate()
    }

    /// Returns the signer `PublicKey` bound to this secret nonce at generation time.
    public var publicKey: PublicKey {
        PublicKey(raw: pointer.pointee.pk)
    }

    /// Redacted debug representation that never exposes secret nonce material.
    public var debugDescription: String {
        "SecNonce([REDACTED])"
    }
}

/// Pair of single-use `SecNonce` and shareable `PubNonce` returned by `nonceGen` / `counterNonceGen`.
@frozen
public struct NoncePair: ~Copyable, Sendable {
    public var secNonce: SecNonce
    public let pubNonce: PubNonce

    public init(secNonce: consuming SecNonce, pubNonce: PubNonce) {
        self.secNonce = secNonce
        self.pubNonce = pubNonce
    }

    /// Consumes this pair and returns the single-use `SecNonce`.
    public consuming func takeSecNonce() -> SecNonce {
        self.secNonce
    }
}

/// Individual signer 112-byte MuSig2* public nonce `R1 || R2`.
public struct PubNonce: Equatable, Hashable, Comparable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    internal var raw: schnorr448_musig2_pubnonce_t

    internal init(raw: schnorr448_musig2_pubnonce_t) {
        self.raw = raw
    }

    /// Validates and constructs a `PubNonce` from 112 bytes (`R1 || R2`), rejecting identity components.
    public init(bytes: some ContiguousBytes) throws(Schnorr448Error) {
        let pn = try bytesToCStruct(bytes, expectedLength: pubNonceLength, into: schnorr448_musig2_pubnonce_t.self)
        let rawBytes = cStructToBytes(pn)
        var r1 = try bytesToCStruct(Array(rawBytes[0..<publicKeyLength]), expectedLength: publicKeyLength, into: decaf448_pubkey_t.self)
        var r2 = try bytesToCStruct(Array(rawBytes[publicKeyLength..<pubNonceLength]), expectedLength: publicKeyLength, into: decaf448_pubkey_t.self)
        let r1Ok = decaf448_pubkey_validate(&r1) == DECAF448_OK.rawValue
        let r2Ok = decaf448_pubkey_validate(&r2) == DECAF448_OK.rawValue
        guard r1Ok && r2Ok else {
            throw .invalidNonce
        }
        self.raw = pn
    }

    public init(hex: String) throws(Schnorr448Error) {
        let decoded = try decodeHex(hex, expectedByteLength: pubNonceLength, wipeOnError: false)
        try self.init(bytes: decoded)
    }

    public var bytes: [UInt8] {
        cStructToBytes(raw)
    }

    public func hexString(uppercase: Bool = false) -> String {
        encodeHex(bytes, uppercase: uppercase)
    }

    public static func == (lhs: PubNonce, rhs: PubNonce) -> Bool {
        lhs.bytes == rhs.bytes
    }

    public static func < (lhs: PubNonce, rhs: PubNonce) -> Bool {
        lhs.bytes.lexicographicallyPrecedes(rhs.bytes)
    }

    public func hash(into hasher: inout Hasher) {
        withUnsafeBytes(of: raw) { hasher.combine(bytes: $0) }
    }

    public var description: String {
        hexString(uppercase: false)
    }

    public var debugDescription: String {
        "PubNonce(\(description))"
    }
}

/// Aggregated 112-byte MuSig2* public nonce `R1 || R2` (identity components allowed per BIP-0327).
public struct AggNonce: Equatable, Hashable, Comparable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    internal var raw: schnorr448_musig2_aggnonce_t

    internal init(raw: schnorr448_musig2_aggnonce_t) {
        self.raw = raw
    }

    /// Validates and constructs an `AggNonce` from 112 bytes (`R1 || R2`), permitting `[0; 56]` identity components.
    public init(bytes: some ContiguousBytes) throws(Schnorr448Error) {
        let an = try bytesToCStruct(bytes, expectedLength: aggNonceLength, into: schnorr448_musig2_aggnonce_t.self)
        let rawBytes = cStructToBytes(an)
        var r1 = try bytesToCStruct(Array(rawBytes[0..<elementLength]), expectedLength: elementLength, into: decaf448_element_t.self)
        var r2 = try bytesToCStruct(Array(rawBytes[elementLength..<aggNonceLength]), expectedLength: elementLength, into: decaf448_element_t.self)
        let r1Ok = decaf448_element_validate(&r1) == DECAF448_OK.rawValue
        let r2Ok = decaf448_element_validate(&r2) == DECAF448_OK.rawValue
        guard r1Ok && r2Ok else {
            throw .invalidNonce
        }
        self.raw = an
    }

    public init(hex: String) throws(Schnorr448Error) {
        let decoded = try decodeHex(hex, expectedByteLength: aggNonceLength, wipeOnError: false)
        try self.init(bytes: decoded)
    }

    public var bytes: [UInt8] {
        cStructToBytes(raw)
    }

    public func hexString(uppercase: Bool = false) -> String {
        encodeHex(bytes, uppercase: uppercase)
    }

    public static func == (lhs: AggNonce, rhs: AggNonce) -> Bool {
        lhs.bytes == rhs.bytes
    }

    public static func < (lhs: AggNonce, rhs: AggNonce) -> Bool {
        lhs.bytes.lexicographicallyPrecedes(rhs.bytes)
    }

    public func hash(into hasher: inout Hasher) {
        withUnsafeBytes(of: raw) { hasher.combine(bytes: $0) }
    }

    public var description: String {
        hexString(uppercase: false)
    }

    public var debugDescription: String {
        "AggNonce(\(description))"
    }
}

/// Canonical 56-byte MuSig2* partial signature scalar `s_i` strictly in `[0, l - 1]`.
public struct PartialSignature: Equatable, Hashable, Comparable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    internal var raw: schnorr448_musig2_psig_t

    internal init(raw: schnorr448_musig2_psig_t) {
        self.raw = raw
    }

    public init(bytes: some ContiguousBytes) throws(Schnorr448Error) {
        let psig = try bytesToCStruct(bytes, expectedLength: partialSigLength, into: schnorr448_musig2_psig_t.self)
        var s = try bytesToCStruct(bytes, expectedLength: scalarLength, into: decaf448_scalar_t.self)
        if decaf448_scalar_validate(&s) != DECAF448_OK.rawValue {
            throw .invalidPartialSig
        }
        self.raw = psig
    }

    public init(hex: String) throws(Schnorr448Error) {
        let decoded = try decodeHex(hex, expectedByteLength: partialSigLength, wipeOnError: false)
        try self.init(bytes: decoded)
    }

    public var bytes: [UInt8] {
        cStructToBytes(raw)
    }

    public func hexString(uppercase: Bool = false) -> String {
        encodeHex(bytes, uppercase: uppercase)
    }

    public static func == (lhs: PartialSignature, rhs: PartialSignature) -> Bool {
        lhs.bytes == rhs.bytes
    }

    public static func < (lhs: PartialSignature, rhs: PartialSignature) -> Bool {
        lhs.bytes.lexicographicallyPrecedes(rhs.bytes)
    }

    public func hash(into hasher: inout Hasher) {
        withUnsafeBytes(of: raw) { hasher.combine(bytes: $0) }
    }

    public var description: String {
        hexString(uppercase: false)
    }

    public var debugDescription: String {
        "PartialSignature(\(description))"
    }
}

/// Cached 200-byte MuSig2* key-aggregation context.
public struct KeyAggContext: Equatable, Hashable, Sendable, CustomDebugStringConvertible {
    internal var raw: schnorr448_musig2_keyagg_ctx_t

    internal init(raw: schnorr448_musig2_keyagg_ctx_t) {
        self.raw = raw
    }

    /// Non-interactively aggregates `pubkeys` into a `KeyAggContext`.
    public static func aggregate(_ pubkeys: [PublicKey]) throws(Schnorr448Error) -> KeyAggContext {
        try keyAgg(pubkeys)
    }

    /// Applies a plain additive `Tweak` (`Q' = Q + t * G`, `tacc' = (tacc + t) mod l`).
    public func applyTweak(_ tweak: Tweak) throws(Schnorr448Error) -> KeyAggContext {
        var ctx = raw
        var out = schnorr448_musig2_keyagg_ctx_t()
        let rc = schnorr448_musig2_apply_tweak(&out, &ctx, tweak.box.pointer)
        if rc != SCHNORR448_OK.rawValue {
            withUnsafeMutableBytes(of: &out.tweak_acc) { buf in
                decaf448_zeroize(buf.baseAddress, buf.count)
            }
            throw Schnorr448Error.fromProtoStatus(rc, keyIsPublic: true)
        }
        return KeyAggContext(raw: out)
    }

    /// Returns the current (possibly tweaked) aggregate `PublicKey` `Q`.
    public var aggregatePublicKey: PublicKey {
        PublicKey(raw: raw.agg_pubkey)
    }

    /// Returns the accumulated additive `Tweak` scalar `tacc` mod `l`.
    public var tweakAcc: Tweak {
        let box = SecretBox<decaf448_tweak_t> { dst in
            dst.pointee = self.raw.tweak_acc
        }
        return Tweak(box: box)
    }

    /// Returns the 32-byte tagged SHA-256 hash `L` of the participant public-key list.
    public var keyaggListHash: [UInt8] {
        cStructToBytes(raw.keyagg_list_hash)
    }

    /// Returns the 56-byte second distinct participant key sentinel (all zeros if all keys are equal).
    public var secondKeyBytes: [UInt8] {
        cStructToBytes(raw.second_key)
    }

    /// Initializes a cached MuSig2* signing `Session` from this context, `aggNonce`, and 32-byte `digest`.
    public func startSession(aggNonce: AggNonce, digest: some ContiguousBytes) throws(Schnorr448Error) -> Session {
        try Session(context: self, aggNonce: aggNonce, digest: digest)
    }

    /// Serializes this context into its canonical 200-byte C ABI representation.
    public var bytes: [UInt8] {
        cStructToBytes(raw)
    }

    /// Validates and deserializes a `KeyAggContext` from its 200-byte C ABI representation.
    public init(bytes: some ContiguousBytes) throws(Schnorr448Error) {
        let candidate = try bytesToCStruct(bytes, expectedLength: keyAggContextLength, into: schnorr448_musig2_keyagg_ctx_t.self)
        var aggPk = candidate.agg_pubkey
        var taccAsScalar = decaf448_scalar_t()
        withUnsafeBytes(of: candidate.tweak_acc) { src in
            withUnsafeMutableBytes(of: &taccAsScalar) { dst in
                if let s = src.baseAddress, let d = dst.baseAddress {
                    memcpy(d, s, scalarLength)
                }
            }
        }
        let pkOk = decaf448_pubkey_validate(&aggPk) == DECAF448_OK.rawValue
        let taccOk = decaf448_scalar_validate(&taccAsScalar) == DECAF448_OK.rawValue

        let secondBytes = cStructToBytes(candidate.second_key)
        let secondOk: Bool
        if secondBytes.allSatisfy({ $0 == 0 }) {
            secondOk = true
        } else {
            var sk2 = try bytesToCStruct(secondBytes, expectedLength: publicKeyLength, into: decaf448_pubkey_t.self)
            secondOk = decaf448_pubkey_validate(&sk2) == DECAF448_OK.rawValue
        }

        guard pkOk && taccOk && secondOk else {
            throw .invalidContext
        }
        self.raw = candidate
    }

    public static func == (lhs: KeyAggContext, rhs: KeyAggContext) -> Bool {
        lhs.bytes == rhs.bytes
    }

    public func hash(into hasher: inout Hasher) {
        withUnsafeBytes(of: raw) { hasher.combine(bytes: $0) }
    }

    public var debugDescription: String {
        "KeyAggContext(aggPubkey: \(aggregatePublicKey.debugDescription))"
    }
}

/// Cached 368-byte MuSig2* signing session.
public struct Session: Equatable, Hashable, Sendable, CustomDebugStringConvertible {
    internal var raw: schnorr448_musig2_session_t

    internal init(raw: schnorr448_musig2_session_t) {
        self.raw = raw
    }

    /// Initializes a cached MuSig2* signing `Session` from `context`, `aggNonce`, and 32-byte `digest`.
    public init(context: KeyAggContext, aggNonce: AggNonce, digest: some ContiguousBytes) throws(Schnorr448Error) {
        var rawCtx = context.raw
        var rawAgg = aggNonce.raw
        var rawDigest = try bytesToCStruct(digest, expectedLength: digestLength, into: schnorr448_digest_t.self)
        var out = schnorr448_musig2_session_t()
        let rc = schnorr448_musig2_session_init(&out, &rawCtx, &rawAgg, &rawDigest)
        if rc != SCHNORR448_OK.rawValue {
            throw Schnorr448Error.fromProtoStatus(rc, keyIsPublic: true)
        }
        self.raw = out
    }

    /// Returns the cached `KeyAggContext` bound to this signing session.
    public var keyaggContext: KeyAggContext {
        KeyAggContext(raw: raw.keyagg_ctx)
    }

    /// Returns the final effective nonce commitment `R` for this signing session.
    public var finalNonce: PublicKey {
        PublicKey(raw: raw.final_nonce)
    }

    /// Returns the 56-byte nonce binding coefficient `b` for this signing session.
    public var nonceCoeffBytes: [UInt8] {
        cStructToBytes(raw.nonce_coeff)
    }

    /// Returns the 56-byte Schnorr challenge scalar `e` for this signing session.
    public var challengeBytes: [UInt8] {
        cStructToBytes(raw.challenge)
    }

    /// Produces a 56-byte `PartialSignature` for this session, consuming `secNonce` by value.
    public func partialSign(_ secNonce: consuming SecNonce, secretKey: SecretKey) throws(Schnorr448Error) -> PartialSignature {
        var rawSession = raw
        var out = schnorr448_musig2_psig_t()
        let rc = schnorr448_musig2_partial_sign(&out, secNonce.pointer, secretKey.box.pointer, &rawSession)
        // `secNonce` goes out of scope here; C already wiped `secNonce.pointer` and `deinit` wipes & deallocates.
        if rc != SCHNORR448_OK.rawValue {
            throw Schnorr448Error.fromProtoStatus(rc, keyIsPublic: false)
        }
        return PartialSignature(raw: out)
    }

    /// Verifies an individual signer's `PartialSignature` against their `PubNonce` and `PublicKey`.
    public func partialVerify(
        partialSig: PartialSignature,
        pubNonce: PubNonce,
        publicKey: PublicKey
    ) throws(Schnorr448Error) {
        var rawPsig = partialSig.raw
        var rawPn = pubNonce.raw
        var rawPk = publicKey.raw
        var rawSession = raw
        let rc = schnorr448_musig2_partial_verify(&rawPsig, &rawPn, &rawPk, &rawSession)
        if rc != SCHNORR448_OK.rawValue {
            throw Schnorr448Error.fromProtoStatus(rc, keyIsPublic: true)
        }
    }

    /// Aggregates `partialSigs` for this session into a 112-byte Decaf448 Schnorr `Signature`.
    public func aggregatePartialSigs(_ partialSigs: [PartialSignature]) throws(Schnorr448Error) -> Signature {
        guard !partialSigs.isEmpty else {
            throw .invalidSignerCount
        }
        let rawPsigs = partialSigs.map(\.raw)
        var rawSession = raw
        var out = schnorr448_sig_t()
        let rc = rawPsigs.withUnsafeBufferPointer { buf in
            schnorr448_musig2_partial_sig_agg(&out, buf.baseAddress, buf.count, &rawSession)
        }
        if rc != SCHNORR448_OK.rawValue {
            throw Schnorr448Error.fromProtoStatus(rc, keyIsPublic: true)
        }
        return Signature(raw: out)
    }

    public static func == (lhs: Session, rhs: Session) -> Bool {
        cStructToBytes(lhs.raw) == cStructToBytes(rhs.raw)
    }

    public func hash(into hasher: inout Hasher) {
        withUnsafeBytes(of: raw) { hasher.combine(bytes: $0) }
    }

    public var debugDescription: String {
        "Session(aggPubkey: \(keyaggContext.aggregatePublicKey.debugDescription), finalNonce: \(finalNonce.debugDescription))"
    }
}

/// Optional defense-in-depth inputs bound into `nonceGen`'s transcript.
public struct NonceGenOptions: Sendable {
    public var secretKey: SecretKey?
    public var aggPubkey: PublicKey?
    public var digest: [UInt8]?
    public var extraIn: [UInt8]?

    public init(
        secretKey: SecretKey? = nil,
        aggPubkey: PublicKey? = nil,
        digest: [UInt8]? = nil,
        extraIn: [UInt8]? = nil
    ) {
        self.secretKey = secretKey
        self.aggPubkey = aggPubkey
        self.digest = digest
        self.extraIn = extraIn
    }
}

/// Sorts `pubkeys` in-place in ascending unsigned lexicographical byte order (BIP-0327 `KeySort`).
public func sortPubkeys(_ pubkeys: inout [PublicKey]) throws(Schnorr448Error) {
    guard !pubkeys.isEmpty else {
        throw .invalidSignerCount
    }
    var rawPks = pubkeys.map(\.raw)
    let rc = rawPks.withUnsafeMutableBufferPointer { buf in
        schnorr448_musig2_key_sort(buf.baseAddress, buf.count)
    }
    if rc != SCHNORR448_OK.rawValue {
        throw Schnorr448Error.fromProtoStatus(rc, keyIsPublic: true)
    }
    for i in 0..<pubkeys.count {
        pubkeys[i] = PublicKey(raw: rawPks[i])
    }
}

/// Non-interactively aggregates `pubkeys` into a cached `KeyAggContext`.
public func keyAgg(_ pubkeys: [PublicKey]) throws(Schnorr448Error) -> KeyAggContext {
    guard !pubkeys.isEmpty else {
        throw .invalidSignerCount
    }
    let rawPks = pubkeys.map(\.raw)
    var out = schnorr448_musig2_keyagg_ctx_t()
    let rc = rawPks.withUnsafeBufferPointer { buf in
        schnorr448_musig2_key_agg(&out, buf.baseAddress, buf.count)
    }
    if rc != SCHNORR448_OK.rawValue {
        throw Schnorr448Error.fromProtoStatus(rc, keyIsPublic: true)
    }
    return KeyAggContext(raw: out)
}

/// Generates a fresh single-use MuSig2* `NoncePair` (`SecNonce`, `PubNonce`) bound to `publicKey`.
public func nonceGen(
    sessionRand: some ContiguousBytes,
    publicKey: PublicKey,
    options: NonceGenOptions = NonceGenOptions()
) throws(Schnorr448Error) -> NoncePair {
    var rawRand = try bytesToCStruct(sessionRand, expectedLength: sessionRandLength, into: schnorr448_musig2_session_rand_t.self)
    defer {
        withUnsafeMutableBytes(of: &rawRand) { buf in
            decaf448_zeroize(buf.baseAddress, buf.count)
        }
    }

    var rawDigestOpt: schnorr448_digest_t? = nil
    if let d = options.digest {
        rawDigestOpt = try bytesToCStruct(d, expectedLength: digestLength, into: schnorr448_digest_t.self)
    }

    let snPtr = UnsafeMutablePointer<schnorr448_musig2_secnonce_t>.allocate(capacity: 1)
    snPtr.initialize(to: schnorr448_musig2_secnonce_t())
    var outPn = schnorr448_musig2_pubnonce_t()
    var rawPk = publicKey.raw
    var rawAggOpt = options.aggPubkey?.raw

    let skPtr: UnsafePointer<decaf448_seckey_t>? = options.secretKey.map { UnsafePointer($0.box.pointer) }

    let rc: Int32 = withOptionalPointer(&rawAggOpt) { aggPtr in
        withOptionalPointer(&rawDigestOpt) { digestPtr in
            if let extra = options.extraIn, !extra.isEmpty {
                return extra.withUnsafeBufferPointer { extraBuf in
                    schnorr448_musig2_nonce_gen(
                        snPtr,
                        &outPn,
                        &rawRand,
                        skPtr,
                        &rawPk,
                        aggPtr,
                        digestPtr,
                        extraBuf.baseAddress,
                        extraBuf.count
                    )
                }
            } else {
                return schnorr448_musig2_nonce_gen(
                    snPtr,
                    &outPn,
                    &rawRand,
                    skPtr,
                    &rawPk,
                    aggPtr,
                    digestPtr,
                    nil,
                    0
                )
            }
        }
    }

    if rc != SCHNORR448_OK.rawValue {
        decaf448_zeroize(UnsafeMutableRawPointer(snPtr), MemoryLayout<schnorr448_musig2_secnonce_t>.size)
        snPtr.deinitialize(count: 1)
        snPtr.deallocate()
        throw Schnorr448Error.fromProtoStatus(rc, keyIsPublic: true)
    }
    return NoncePair(secNonce: SecNonce(pointer: snPtr), pubNonce: PubNonce(raw: outPn))
}

/// Generates a deterministic counter-mode MuSig2* `NoncePair` (`SecNonce`, `PubNonce`).
public func counterNonceGen(
    counter: UInt64,
    secretKey: SecretKey,
    publicKey: PublicKey,
    aggPubkey: PublicKey? = nil,
    digest: [UInt8]? = nil,
    extraIn: [UInt8]? = nil
) throws(Schnorr448Error) -> NoncePair {
    var rawDigestOpt: schnorr448_digest_t? = nil
    if let d = digest {
        rawDigestOpt = try bytesToCStruct(d, expectedLength: digestLength, into: schnorr448_digest_t.self)
    }

    let snPtr = UnsafeMutablePointer<schnorr448_musig2_secnonce_t>.allocate(capacity: 1)
    snPtr.initialize(to: schnorr448_musig2_secnonce_t())
    var outPn = schnorr448_musig2_pubnonce_t()
    var rawPk = publicKey.raw
    var rawAggOpt = aggPubkey?.raw

    let rc: Int32 = withOptionalPointer(&rawAggOpt) { aggPtr in
        withOptionalPointer(&rawDigestOpt) { digestPtr in
            if let extra = extraIn, !extra.isEmpty {
                return extra.withUnsafeBufferPointer { extraBuf in
                    schnorr448_musig2_counter_nonce_gen(
                        snPtr,
                        &outPn,
                        counter,
                        secretKey.box.pointer,
                        &rawPk,
                        aggPtr,
                        digestPtr,
                        extraBuf.baseAddress,
                        extraBuf.count
                    )
                }
            } else {
                return schnorr448_musig2_counter_nonce_gen(
                    snPtr,
                    &outPn,
                    counter,
                    secretKey.box.pointer,
                    &rawPk,
                    aggPtr,
                    digestPtr,
                    nil,
                    0
                )
            }
        }
    }

    if rc != SCHNORR448_OK.rawValue {
        decaf448_zeroize(UnsafeMutableRawPointer(snPtr), MemoryLayout<schnorr448_musig2_secnonce_t>.size)
        snPtr.deinitialize(count: 1)
        snPtr.deallocate()
        throw Schnorr448Error.fromProtoStatus(rc, keyIsPublic: true)
    }
    return NoncePair(secNonce: SecNonce(pointer: snPtr), pubNonce: PubNonce(raw: outPn))
}

/// Aggregates `pubNonces` from all participants into a single 112-byte `AggNonce`.
public func nonceAgg(_ pubNonces: [PubNonce]) throws(Schnorr448Error) -> AggNonce {
    guard !pubNonces.isEmpty else {
        throw .invalidSignerCount
    }
    let rawPns = pubNonces.map(\.raw)
    var out = schnorr448_musig2_aggnonce_t()
    let rc = rawPns.withUnsafeBufferPointer { buf in
        schnorr448_musig2_nonce_agg(&out, buf.baseAddress, buf.count)
    }
    if rc != SCHNORR448_OK.rawValue {
        throw Schnorr448Error.fromProtoStatus(rc, keyIsPublic: true)
    }
    return AggNonce(raw: out)
}

/// Stateless last-signer MuSig2* signing (BIP-0327 `DeterministicSign`).
public func deterministicSign(
    secretKey: SecretKey,
    aggOtherNonce: AggNonce,
    pubkeys: [PublicKey],
    tweaks: [Tweak] = [],
    digest: some ContiguousBytes,
    auxRand: (some ContiguousBytes)? = Optional<[UInt8]>.none
) throws(Schnorr448Error) -> (PubNonce, PartialSignature) {
    guard !pubkeys.isEmpty else {
        throw .invalidSignerCount
    }
    var rawDigest = try bytesToCStruct(digest, expectedLength: digestLength, into: schnorr448_digest_t.self)
    var rawOther = aggOtherNonce.raw
    let rawPks = pubkeys.map(\.raw)
    var outPn = schnorr448_musig2_pubnonce_t()
    var outPsig = schnorr448_musig2_psig_t()

    var rawAuxOpt: schnorr448_aux_rand_t?
    if let aux = auxRand {
        rawAuxOpt = try bytesToCStruct(aux, expectedLength: auxRandLength, into: schnorr448_aux_rand_t.self)
    } else {
        rawAuxOpt = nil
    }
    defer {
        if rawAuxOpt != nil {
            withUnsafeMutableBytes(of: &rawAuxOpt!) { buf in
                decaf448_zeroize(buf.baseAddress, buf.count)
            }
        }
    }

    let tweaksPtr: UnsafeMutablePointer<decaf448_tweak_t>?
    if tweaks.isEmpty {
        tweaksPtr = nil
    } else {
        let buf = UnsafeMutablePointer<decaf448_tweak_t>.allocate(capacity: tweaks.count)
        for (i, tw) in tweaks.enumerated() {
            (buf + i).initialize(to: tw.box.pointer.pointee)
        }
        tweaksPtr = buf
    }
    defer {
        if let buf = tweaksPtr {
            decaf448_zeroize(UnsafeMutableRawPointer(buf), tweaks.count * MemoryLayout<decaf448_tweak_t>.stride)
            buf.deinitialize(count: tweaks.count)
            buf.deallocate()
        }
    }

    let rc: Int32 = rawPks.withUnsafeBufferPointer { pkBuf in
        withOptionalPointer(&rawAuxOpt) { auxPtr in
            schnorr448_musig2_deterministic_sign(
                &outPn,
                &outPsig,
                secretKey.box.pointer,
                &rawOther,
                pkBuf.baseAddress,
                pkBuf.count,
                tweaksPtr,
                tweaks.count,
                &rawDigest,
                auxPtr
            )
        }
    }

    if rc != SCHNORR448_OK.rawValue {
        throw Schnorr448Error.fromProtoStatus(rc, keyIsPublic: false)
    }
    return (PubNonce(raw: outPn), PartialSignature(raw: outPsig))
}

@inline(__always)
private func withOptionalPointer<T, R>(_ opt: inout T?, _ body: (UnsafePointer<T>?) -> R) -> R {
    if opt != nil {
        return withUnsafePointer(to: &opt!) { body($0) }
    } else {
        return body(nil)
    }
}

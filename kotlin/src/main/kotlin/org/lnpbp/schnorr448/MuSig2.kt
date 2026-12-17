package org.lnpbp.schnorr448

import java.lang.foreign.Arena
import java.lang.foreign.MemoryLayout
import java.lang.foreign.MemorySegment
import java.lang.foreign.ValueLayout.JAVA_BYTE
import java.lang.ref.Cleaner
import java.lang.ref.Reference
import java.util.concurrent.atomic.AtomicBoolean

/** Caller-supplied fresh MuSig2* session randomness length in bytes (`32`). */
const val SESSION_RAND_LEN: Int = SCHNORR448_MUSIG2_SESSION_RAND_LEN

/** Single-use MuSig2* secret nonce length in bytes (`168`). */
const val SECNONCE_LEN: Int = SCHNORR448_MUSIG2_SECNONCE_LEN

/** Individual signer MuSig2* public nonce length in bytes (`112`). */
const val PUBNONCE_LEN: Int = SCHNORR448_MUSIG2_PUBNONCE_LEN

/** Aggregated MuSig2* public nonce length in bytes (`112`). */
const val AGGNONCE_LEN: Int = SCHNORR448_MUSIG2_AGGNONCE_LEN

/** MuSig2* partial signature scalar length in bytes (`56`). */
const val PARTIAL_SIG_LEN: Int = SCHNORR448_MUSIG2_PSIG_LEN

/** Cached MuSig2* key-aggregation context length in bytes (`200`). */
const val KEYAGG_CTX_LEN: Int = SCHNORR448_MUSIG2_KEYAGG_CTX_LEN

/** Cached MuSig2* signing session length in bytes (`368`). */
const val SESSION_LEN: Int = SCHNORR448_MUSIG2_SESSION_LEN

private val SECNONCE_CLEANER: Cleaner = Cleaner.create()

/**
 * Single-use MuSig2* secret nonce `(k1, k2, pk)` bound to a signer's public key.
 *
 * Backed directly by an off-heap 168-byte native [MemorySegment] allocated from
 * [Arena.ofShared] with a [Cleaner] safety net. Exposes neither `copy()` nor
 * `toBytes()`, redacts [toString], and enforces single-use semantics:
 * [Session.partialSign] unconditionally wipes the native buffer via `decaf448_zeroize`
 * and closes its arena on BOTH success and error paths, and any subsequent attempt
 * to sign (including after [close]) fails immediately with [Schnorr448Exception.InvalidNonce].
 */
class SecNonce internal constructor(
    arena: Arena,
    internal val segment: MemorySegment,
    private val boundPublicKey: PublicKey,
) : AutoCloseable {
    private class CleanState(
        private val arena: Arena,
        private val segment: MemorySegment,
        val released: AtomicBoolean = AtomicBoolean(false),
    ) : Runnable {
        override fun run() {
            if (released.compareAndSet(false, true)) {
                try {
                    Schnorr448Ffi.decaf448_zeroize(segment, SECNONCE_LEN.toLong())
                } finally {
                    arena.close()
                }
            }
        }
    }

    private val state = CleanState(arena, segment)
    private val cleanable: Cleaner.Cleanable = SECNONCE_CLEANER.register(this, state)
    private val consumed = AtomicBoolean(false)

    /** Returns the signer [PublicKey] bound to this secret nonce at generation time. */
    fun publicKey(): PublicKey = boundPublicKey

    internal fun consumeForPartialSign(block: (MemorySegment) -> PartialSignature): PartialSignature {
        if (!consumed.compareAndSet(false, true) || state.released.get()) {
            throw Schnorr448Exception.InvalidNonce()
        }
        try {
            return block(segment)
        } finally {
            try {
                cleanable.clean()
            } finally {
                Reference.reachabilityFence(this)
            }
        }
    }

    override fun close() {
        consumed.set(true)
        cleanable.clean()
    }

    override fun toString(): String = "SecNonce([REDACTED])"
}

/**
 * Individual signer 112-byte MuSig2* public nonce `R1 || R2`.
 */
class PubNonce internal constructor(internal val rawBytes: ByteArray) : Comparable<PubNonce> {
    companion object {
        /**
         * Validates and constructs a [PubNonce] from 112 bytes (`R1 || R2`).
         * Rejects non-canonical encodings or identity components with [Schnorr448Exception.InvalidNonce].
         */
        fun fromBytes(bytes: ByteArray): PubNonce {
            requireExactLength(bytes, PUBNONCE_LEN)
            Arena.ofConfined().use { arena ->
                val r1Seg = arena.stageBytes(DECAF448_PUBKEY_LAYOUT, bytes, offset = 0)
                val r2Seg = arena.stageBytes(DECAF448_PUBKEY_LAYOUT, bytes, offset = PUBLIC_KEY_LEN)
                val r1Ok = Schnorr448Ffi.decaf448_pubkey_validate(r1Seg) == DECAF448_OK
                val r2Ok = Schnorr448Ffi.decaf448_pubkey_validate(r2Seg) == DECAF448_OK
                if (!r1Ok || !r2Ok) {
                    throw Schnorr448Exception.InvalidNonce()
                }
            }
            return PubNonce(bytes.copyOf())
        }

        /** Parses and validates a [PubNonce] from a 224-character hexadecimal string. */
        fun fromHex(hex: String): PubNonce =
            fromBytes(decodeHex(hex, PUBNONCE_LEN, wipeOnErr = false))
    }

    /** Returns a copy of the canonical 112-byte `(R1 || R2)` encoding. */
    fun toBytes(): ByteArray = rawBytes.copyOf()

    /** Returns the lowercase hexadecimal encoding of this public nonce. */
    fun toHex(): String = encodeHexLower(rawBytes)

    /** Returns the uppercase hexadecimal encoding of this public nonce. */
    fun toHexUpper(): String = encodeHexUpper(rawBytes)

    override fun equals(other: Any?): Boolean =
        other is PubNonce && rawBytes.contentEquals(other.rawBytes)

    override fun hashCode(): Int = rawBytes.contentHashCode()

    override fun compareTo(other: PubNonce): Int = compareUnsignedLex(rawBytes, other.rawBytes)

    override fun toString(): String = toHex()
}

/**
 * Aggregated 112-byte MuSig2* public nonce `R1 || R2`.
 *
 * Per BIP-0327 (`cbytes_ext` / `cpoint_ext`), either component may be the
 * canonical identity element (`ByteArray(56)`).
 */
class AggNonce internal constructor(internal val rawBytes: ByteArray) : Comparable<AggNonce> {
    companion object {
        /**
         * Validates and constructs an [AggNonce] from 112 bytes (`R1 || R2`),
         * permitting canonical identity components (`ByteArray(56)`).
         */
        fun fromBytes(bytes: ByteArray): AggNonce {
            requireExactLength(bytes, AGGNONCE_LEN)
            Arena.ofConfined().use { arena ->
                val r1Seg = arena.stageBytes(DECAF448_ELEMENT_LAYOUT, bytes, offset = 0)
                val r2Seg = arena.stageBytes(DECAF448_ELEMENT_LAYOUT, bytes, offset = ELEMENT_LEN)
                val r1Ok = Schnorr448Ffi.decaf448_element_validate(r1Seg) == DECAF448_OK
                val r2Ok = Schnorr448Ffi.decaf448_element_validate(r2Seg) == DECAF448_OK
                if (!r1Ok || !r2Ok) {
                    throw Schnorr448Exception.InvalidNonce()
                }
            }
            return AggNonce(bytes.copyOf())
        }

        /** Parses and validates an [AggNonce] from a 224-character hexadecimal string. */
        fun fromHex(hex: String): AggNonce =
            fromBytes(decodeHex(hex, AGGNONCE_LEN, wipeOnErr = false))
    }

    /** Returns a copy of the canonical 112-byte `(R1 || R2)` encoding. */
    fun toBytes(): ByteArray = rawBytes.copyOf()

    /** Returns the lowercase hexadecimal encoding of this aggregated nonce. */
    fun toHex(): String = encodeHexLower(rawBytes)

    /** Returns the uppercase hexadecimal encoding of this aggregated nonce. */
    fun toHexUpper(): String = encodeHexUpper(rawBytes)

    override fun equals(other: Any?): Boolean =
        other is AggNonce && rawBytes.contentEquals(other.rawBytes)

    override fun hashCode(): Int = rawBytes.contentHashCode()

    override fun compareTo(other: AggNonce): Int = compareUnsignedLex(rawBytes, other.rawBytes)

    override fun toString(): String = toHex()
}

/**
 * Canonical 56-byte MuSig2* partial signature scalar `s_i` strictly in `[0, l - 1]`.
 */
class PartialSignature internal constructor(internal val rawBytes: ByteArray) : Comparable<PartialSignature> {
    companion object {
        /**
         * Validates and constructs a [PartialSignature] from 56 little-endian bytes.
         * Rejects non-canonical scalars (`>= l`) with [Schnorr448Exception.InvalidPartialSig].
         */
        fun fromBytes(bytes: ByteArray): PartialSignature {
            requireExactLength(bytes, PARTIAL_SIG_LEN)
            Arena.ofConfined().use { arena ->
                val sSeg = arena.stageBytes(DECAF448_SCALAR_LAYOUT, bytes)
                val ok = Schnorr448Ffi.decaf448_scalar_validate(sSeg) == DECAF448_OK
                if (!ok) {
                    throw Schnorr448Exception.InvalidPartialSig()
                }
            }
            return PartialSignature(bytes.copyOf())
        }

        /** Parses and validates a [PartialSignature] from a 112-character hexadecimal string. */
        fun fromHex(hex: String): PartialSignature =
            fromBytes(decodeHex(hex, PARTIAL_SIG_LEN, wipeOnErr = false))
    }

    /** Returns a copy of the canonical 56-byte little-endian scalar encoding. */
    fun toBytes(): ByteArray = rawBytes.copyOf()

    /** Returns the lowercase hexadecimal encoding of this partial signature. */
    fun toHex(): String = encodeHexLower(rawBytes)

    /** Returns the uppercase hexadecimal encoding of this partial signature. */
    fun toHexUpper(): String = encodeHexUpper(rawBytes)

    override fun equals(other: Any?): Boolean =
        other is PartialSignature && rawBytes.contentEquals(other.rawBytes)

    override fun hashCode(): Int = rawBytes.contentHashCode()

    override fun compareTo(other: PartialSignature): Int = compareUnsignedLex(rawBytes, other.rawBytes)

    override fun toString(): String = toHex()
}

/**
 * Cached 200-byte MuSig2* key-aggregation context.
 */
class KeyAggContext internal constructor(internal val rawBytes: ByteArray) {
    companion object {
        private val ZERO_SECOND_KEY = ByteArray(PUBLIC_KEY_LEN)

        /** Non-interactively aggregates [pubkeys] into a [KeyAggContext]. */
        fun aggregate(pubkeys: List<PublicKey>): KeyAggContext = keyAgg(pubkeys)

        /** Non-interactively aggregates [pubkeys] into a [KeyAggContext]. */
        fun aggregate(pubkeys: Array<PublicKey>): KeyAggContext = keyAgg(pubkeys)

        /**
         * Validates and deserializes a [KeyAggContext] from its 200-byte C ABI representation.
         * Rejects non-canonical encodings with [Schnorr448Exception.InvalidContext].
         */
        fun fromBytes(bytes: ByteArray): KeyAggContext {
            requireExactLength(bytes, KEYAGG_CTX_LEN)
            Arena.ofConfined().use { arena ->
                val pkSeg = arena.stageBytes(DECAF448_PUBKEY_LAYOUT, bytes, offset = 0)
                val taccSeg = arena.stageBytes(DECAF448_SCALAR_LAYOUT, bytes, offset = 56)
                val pkOk = Schnorr448Ffi.decaf448_pubkey_validate(pkSeg) == DECAF448_OK
                val taccOk = try {
                    Schnorr448Ffi.decaf448_scalar_validate(taccSeg) == DECAF448_OK
                } finally {
                    zeroize(taccSeg)
                }
                val secondSlice = bytes.copyOfRange(144, 200)
                val secondOk = if (secondSlice.contentEquals(ZERO_SECOND_KEY)) {
                    true
                } else {
                    val sk2Seg = arena.stageBytes(DECAF448_PUBKEY_LAYOUT, secondSlice)
                    Schnorr448Ffi.decaf448_pubkey_validate(sk2Seg) == DECAF448_OK
                }
                if (!pkOk || !taccOk || !secondOk) {
                    throw Schnorr448Exception.InvalidContext()
                }
            }
            return KeyAggContext(bytes.copyOf())
        }
    }

    /**
     * Applies a plain additive [tweak] (`Q' = Q + t * G`, `tacc' = (tacc + t) mod l`),
     * returning the updated [KeyAggContext].
     */
    fun applyTweak(tweak: Tweak): KeyAggContext {
        Arena.ofConfined().use { arena ->
            val ctxSeg = arena.stageBytes(SCHNORR448_MUSIG2_KEYAGG_CTX_LAYOUT, rawBytes)
            val twSeg = arena.stageBytes(DECAF448_TWEAK_LAYOUT, tweak.rawBytes)
            val outSeg = arena.allocate(SCHNORR448_MUSIG2_KEYAGG_CTX_LAYOUT)
            try {
                val rc = Schnorr448Ffi.schnorr448_musig2_apply_tweak(outSeg, ctxSeg, twSeg)
                if (rc != SCHNORR448_OK) {
                    throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic = true)
                }
                return KeyAggContext(outSeg.readBytes(KEYAGG_CTX_LEN))
            } finally {
                zeroize(ctxSeg)
                zeroize(twSeg)
                zeroize(outSeg)
            }
        }
    }

    /** Returns the current (possibly tweaked) aggregate [PublicKey] `Q`. */
    fun aggregatePublicKey(): PublicKey = PublicKey(rawBytes.copyOfRange(0, 56))

    /** Returns the accumulated additive [Tweak] scalar `tacc` mod `l`. */
    fun tweakAcc(): Tweak = Tweak(rawBytes.copyOfRange(56, 112))

    /** Returns a copy of the 32-byte tagged SHA-256 hash `L` of the participant public-key list. */
    fun keyaggListHash(): ByteArray = rawBytes.copyOfRange(112, 144)

    /** Returns a copy of the 56-byte second distinct key (or 56 zero bytes if all keys are equal). */
    fun secondKeyBytes(): ByteArray = rawBytes.copyOfRange(144, 200)

    /** Initializes a cached MuSig2* signing [Session] from this context, [aggnonce], and [digest]. */
    fun startSession(aggnonce: AggNonce, digest: ByteArray): Session =
        Session.init(this, aggnonce, digest)

    /** Serializes this context into its canonical 200-byte C ABI representation. */
    fun toBytes(): ByteArray = rawBytes.copyOf()

    override fun equals(other: Any?): Boolean =
        other is KeyAggContext && ctEq(rawBytes, other.rawBytes)

    override fun hashCode(): Int = rawBytes.contentHashCode()

    override fun toString(): String = "KeyAggContext(aggPubkey=${aggregatePublicKey()})"
}

/**
 * Cached 368-byte MuSig2* signing session.
 */
class Session internal constructor(internal val rawBytes: ByteArray) {
    companion object {
        /** Initializes a cached MuSig2* signing [Session] from [ctx], [aggnonce], and 32-byte [digest]. */
        fun init(ctx: KeyAggContext, aggnonce: AggNonce, digest: ByteArray): Session {
            requireExactLength(digest, DIGEST_LEN)
            Arena.ofConfined().use { arena ->
                val ctxSeg = arena.stageBytes(SCHNORR448_MUSIG2_KEYAGG_CTX_LAYOUT, ctx.rawBytes)
                val aggSeg = arena.stageBytes(SCHNORR448_MUSIG2_AGGNONCE_LAYOUT, aggnonce.rawBytes)
                val digestSeg = arena.stageBytes(SCHNORR448_DIGEST_LAYOUT, digest)
                val outSeg = arena.allocate(SCHNORR448_MUSIG2_SESSION_LAYOUT)
                try {
                    val rc = Schnorr448Ffi.schnorr448_musig2_session_init(outSeg, ctxSeg, aggSeg, digestSeg)
                    if (rc != SCHNORR448_OK) {
                        throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic = true)
                    }
                    return Session(outSeg.readBytes(SESSION_LEN))
                } finally {
                    zeroize(ctxSeg)
                }
            }
        }

        /** Operator constructor alias matching `Session(ctx, aggnonce, digest)`. */
        operator fun invoke(ctx: KeyAggContext, aggnonce: AggNonce, digest: ByteArray): Session =
            init(ctx, aggnonce, digest)
    }

    /** Returns the cached [KeyAggContext] bound to this signing session. */
    fun keyaggContext(): KeyAggContext = KeyAggContext(rawBytes.copyOfRange(0, 200))

    /** Returns a copy of the 56-byte aggregated nonce binding coefficient `b`. */
    fun nonceCoeffBytes(): ByteArray = rawBytes.copyOfRange(200, 256)

    /** Returns the final effective nonce commitment `R` for this signing session. */
    fun finalNonce(): PublicKey = PublicKey(rawBytes.copyOfRange(256, 312))

    /** Returns a copy of the 56-byte Schnorr challenge scalar `e`. */
    fun challengeBytes(): ByteArray = rawBytes.copyOfRange(312, 368)

    /** Serializes this session into its 368-byte C ABI representation. */
    fun toBytes(): ByteArray = rawBytes.copyOf()

    /**
     * Produces a 56-byte [PartialSignature] for this session, consuming [secnonce].
     *
     * Unconditionally wipes [secnonce] via `decaf448_zeroize` on BOTH success and error
     * paths and rejects any second use of [secnonce] with [Schnorr448Exception.InvalidNonce].
     */
    fun partialSign(secnonce: SecNonce, sk: SecretKey): PartialSignature {
        return secnonce.consumeForPartialSign { snSeg ->
            Arena.ofConfined().use { arena ->
                val outPsigSeg = arena.allocate(SCHNORR448_MUSIG2_PSIG_LAYOUT)
                val skSeg = arena.stageBytes(DECAF448_SECKEY_LAYOUT, sk.rawBytes)
                val sessionSeg = arena.stageBytes(SCHNORR448_MUSIG2_SESSION_LAYOUT, rawBytes)
                try {
                    val rc = Schnorr448Ffi.schnorr448_musig2_partial_sign(
                        outPsigSeg,
                        snSeg,
                        skSeg,
                        sessionSeg,
                    )
                    if (rc != SCHNORR448_OK) {
                        throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic = false)
                    }
                    PartialSignature(outPsigSeg.readBytes(PARTIAL_SIG_LEN))
                } finally {
                    zeroize(skSeg)
                    zeroize(sessionSeg)
                }
            }
        }
    }

    /** Verifies an individual signer's [psig] against [pubnonce] and [pk] for this session. */
    fun partialVerify(psig: PartialSignature, pubnonce: PubNonce, pk: PublicKey) {
        Arena.ofConfined().use { arena ->
            val psigSeg = arena.stageBytes(SCHNORR448_MUSIG2_PSIG_LAYOUT, psig.rawBytes)
            val pnSeg = arena.stageBytes(SCHNORR448_MUSIG2_PUBNONCE_LAYOUT, pubnonce.rawBytes)
            val pkSeg = arena.stageBytes(DECAF448_PUBKEY_LAYOUT, pk.rawBytes)
            val sessionSeg = arena.stageBytes(SCHNORR448_MUSIG2_SESSION_LAYOUT, rawBytes)
            try {
                val rc = Schnorr448Ffi.schnorr448_musig2_partial_verify(psigSeg, pnSeg, pkSeg, sessionSeg)
                if (rc != SCHNORR448_OK) {
                    throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic = true)
                }
            } finally {
                zeroize(sessionSeg)
            }
        }
    }

    /** Aggregates [psigs] for this session into a 112-byte Decaf448 Schnorr [Signature]. */
    fun aggregatePartialSigs(psigs: List<PartialSignature>): Signature {
        if (psigs.isEmpty()) {
            throw Schnorr448Exception.InvalidSignerCount()
        }
        Arena.ofConfined().use { arena ->
            val arrLayout = MemoryLayout.sequenceLayout(psigs.size.toLong(), SCHNORR448_MUSIG2_PSIG_LAYOUT)
            val psigsSeg = arena.allocate(arrLayout)
            for (i in psigs.indices) {
                MemorySegment.copy(
                    psigs[i].rawBytes,
                    0,
                    psigsSeg,
                    JAVA_BYTE,
                    i.toLong() * PARTIAL_SIG_LEN,
                    PARTIAL_SIG_LEN,
                )
            }
            val sessionSeg = arena.stageBytes(SCHNORR448_MUSIG2_SESSION_LAYOUT, rawBytes)
            val outSigSeg = arena.allocate(SCHNORR448_SIG_LAYOUT)
            try {
                val rc = Schnorr448Ffi.schnorr448_musig2_partial_sig_agg(
                    outSigSeg,
                    psigsSeg,
                    psigs.size.toLong(),
                    sessionSeg,
                )
                if (rc != SCHNORR448_OK) {
                    throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic = true)
                }
                return Signature(outSigSeg.readBytes(SIGNATURE_LEN))
            } finally {
                zeroize(sessionSeg)
            }
        }
    }

    /** Aggregates [psigs] for this session into a 112-byte Decaf448 Schnorr [Signature]. */
    fun aggregatePartialSigs(psigs: Array<PartialSignature>): Signature =
        aggregatePartialSigs(psigs.asList())

    override fun equals(other: Any?): Boolean =
        other is Session && ctEq(rawBytes, other.rawBytes)

    override fun hashCode(): Int = rawBytes.contentHashCode()

    override fun toString(): String =
        "Session(aggPubkey=${keyaggContext().aggregatePublicKey()}, finalNonce=${finalNonce()})"
}

/**
 * Optional defense-in-depth inputs bound into [nonceGen]'s transcript.
 */
class NonceGenOptions(
    val seckey: SecretKey? = null,
    val aggPubkey: PublicKey? = null,
    val digest: ByteArray? = null,
    val extraIn: ByteArray? = null,
)

/**
 * Sorts [pubkeys] in-place in ascending unsigned lexicographical byte order (BIP-0327 `KeySort`).
 */
fun sortPubkeys(pubkeys: MutableList<PublicKey>) {
    if (pubkeys.isEmpty()) {
        throw Schnorr448Exception.InvalidSignerCount()
    }
    Arena.ofConfined().use { arena ->
        val arrLayout = MemoryLayout.sequenceLayout(pubkeys.size.toLong(), DECAF448_PUBKEY_LAYOUT)
        val seg = arena.allocate(arrLayout)
        for (i in pubkeys.indices) {
            MemorySegment.copy(
                pubkeys[i].rawBytes,
                0,
                seg,
                JAVA_BYTE,
                i.toLong() * PUBLIC_KEY_LEN,
                PUBLIC_KEY_LEN,
            )
        }
        val rc = Schnorr448Ffi.schnorr448_musig2_key_sort(seg, pubkeys.size.toLong())
        if (rc != SCHNORR448_OK) {
            throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic = true)
        }
        for (i in pubkeys.indices) {
            pubkeys[i] = PublicKey(seg.readBytes(PUBLIC_KEY_LEN, offset = i.toLong() * PUBLIC_KEY_LEN))
        }
    }
}

/**
 * Sorts [pubkeys] in-place in ascending unsigned lexicographical byte order (BIP-0327 `KeySort`).
 */
fun sortPubkeys(pubkeys: Array<PublicKey>) {
    if (pubkeys.isEmpty()) {
        throw Schnorr448Exception.InvalidSignerCount()
    }
    val list = pubkeys.toMutableList()
    sortPubkeys(list)
    for (i in pubkeys.indices) {
        pubkeys[i] = list[i]
    }
}

/**
 * Non-interactively aggregates [pubkeys] into a cached [KeyAggContext].
 */
fun keyAgg(pubkeys: List<PublicKey>): KeyAggContext {
    if (pubkeys.isEmpty()) {
        throw Schnorr448Exception.InvalidSignerCount()
    }
    Arena.ofConfined().use { arena ->
        val arrLayout = MemoryLayout.sequenceLayout(pubkeys.size.toLong(), DECAF448_PUBKEY_LAYOUT)
        val pksSeg = arena.allocate(arrLayout)
        for (i in pubkeys.indices) {
            MemorySegment.copy(
                pubkeys[i].rawBytes,
                0,
                pksSeg,
                JAVA_BYTE,
                i.toLong() * PUBLIC_KEY_LEN,
                PUBLIC_KEY_LEN,
            )
        }
        val outSeg = arena.allocate(SCHNORR448_MUSIG2_KEYAGG_CTX_LAYOUT)
        val rc = Schnorr448Ffi.schnorr448_musig2_key_agg(outSeg, pksSeg, pubkeys.size.toLong())
        if (rc != SCHNORR448_OK) {
            throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic = true)
        }
        return KeyAggContext(outSeg.readBytes(KEYAGG_CTX_LEN))
    }
}

/**
 * Non-interactively aggregates [pubkeys] into a cached [KeyAggContext].
 */
fun keyAgg(pubkeys: Array<PublicKey>): KeyAggContext = keyAgg(pubkeys.asList())

/**
 * Generates a fresh single-use MuSig2* `(SecNonce, PubNonce)` pair bound to [pk]
 * from caller-supplied 32-byte fresh [sessionRand] and optional defense-in-depth [opts].
 */
fun nonceGen(
    sessionRand: ByteArray,
    pk: PublicKey,
    opts: NonceGenOptions = NonceGenOptions(),
): Pair<SecNonce, PubNonce> {
    requireExactLength(sessionRand, SESSION_RAND_LEN)
    if (opts.digest != null) {
        requireExactLength(opts.digest, DIGEST_LEN)
    }

    val sharedArena = Arena.ofShared()
    val snSeg = sharedArena.allocate(SCHNORR448_MUSIG2_SECNONCE_LAYOUT)
    var succeeded = false
    try {
        Arena.ofConfined().use { arena ->
            val outPnSeg = arena.allocate(SCHNORR448_MUSIG2_PUBNONCE_LAYOUT)
            val randSeg = arena.stageBytes(SCHNORR448_MUSIG2_SESSION_RAND_LAYOUT, sessionRand)
            val skSeg = if (opts.seckey != null) {
                arena.stageBytes(DECAF448_SECKEY_LAYOUT, opts.seckey.rawBytes)
            } else {
                MemorySegment.NULL
            }
            val pkSeg = arena.stageBytes(DECAF448_PUBKEY_LAYOUT, pk.rawBytes)
            val aggpkSeg = if (opts.aggPubkey != null) {
                arena.stageBytes(DECAF448_PUBKEY_LAYOUT, opts.aggPubkey.rawBytes)
            } else {
                MemorySegment.NULL
            }
            val digestSeg = if (opts.digest != null) {
                arena.stageBytes(SCHNORR448_DIGEST_LAYOUT, opts.digest)
            } else {
                MemorySegment.NULL
            }
            val extraBytes = opts.extraIn
            val (extraSeg, extraLen) = if (extraBytes != null && extraBytes.isNotEmpty()) {
                val seg = arena.allocate(extraBytes.size.toLong())
                MemorySegment.copy(extraBytes, 0, seg, JAVA_BYTE, 0L, extraBytes.size)
                seg to extraBytes.size.toLong()
            } else {
                MemorySegment.NULL to 0L
            }

            try {
                val rc = Schnorr448Ffi.schnorr448_musig2_nonce_gen(
                    snSeg,
                    outPnSeg,
                    randSeg,
                    skSeg,
                    pkSeg,
                    aggpkSeg,
                    digestSeg,
                    extraSeg,
                    extraLen,
                )
                if (rc != SCHNORR448_OK) {
                    throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic = opts.seckey == null)
                }
                val boundPk = PublicKey(snSeg.readBytes(PUBLIC_KEY_LEN, offset = 112L))
                val pubNonce = PubNonce(outPnSeg.readBytes(PUBNONCE_LEN))
                val secNonce = SecNonce(sharedArena, snSeg, boundPk)
                succeeded = true
                return secNonce to pubNonce
            } finally {
                zeroize(randSeg)
                if (skSeg != MemorySegment.NULL) {
                    zeroize(skSeg)
                }
                if (extraSeg != MemorySegment.NULL) {
                    zeroize(extraSeg)
                }
            }
        }
    } finally {
        if (!succeeded) {
            try {
                zeroize(snSeg)
            } finally {
                sharedArena.close()
            }
        }
    }
}

/**
 * Generates a deterministic counter-mode MuSig2* `(SecNonce, PubNonce)` pair for
 * RNG-less embedded devices.
 */
fun counterNonceGen(
    counter: ULong,
    sk: SecretKey,
    pk: PublicKey,
    aggPubkey: PublicKey? = null,
    digest: ByteArray? = null,
    extraIn: ByteArray? = null,
): Pair<SecNonce, PubNonce> {
    if (digest != null) {
        requireExactLength(digest, DIGEST_LEN)
    }

    val sharedArena = Arena.ofShared()
    val snSeg = sharedArena.allocate(SCHNORR448_MUSIG2_SECNONCE_LAYOUT)
    var succeeded = false
    try {
        Arena.ofConfined().use { arena ->
            val outPnSeg = arena.allocate(SCHNORR448_MUSIG2_PUBNONCE_LAYOUT)
            val skSeg = arena.stageBytes(DECAF448_SECKEY_LAYOUT, sk.rawBytes)
            val pkSeg = arena.stageBytes(DECAF448_PUBKEY_LAYOUT, pk.rawBytes)
            val aggpkSeg = if (aggPubkey != null) {
                arena.stageBytes(DECAF448_PUBKEY_LAYOUT, aggPubkey.rawBytes)
            } else {
                MemorySegment.NULL
            }
            val digestSeg = if (digest != null) {
                arena.stageBytes(SCHNORR448_DIGEST_LAYOUT, digest)
            } else {
                MemorySegment.NULL
            }
            val (extraSeg, extraLen) = if (extraIn != null && extraIn.isNotEmpty()) {
                val seg = arena.allocate(extraIn.size.toLong())
                MemorySegment.copy(extraIn, 0, seg, JAVA_BYTE, 0L, extraIn.size)
                seg to extraIn.size.toLong()
            } else {
                MemorySegment.NULL to 0L
            }

            try {
                val rc = Schnorr448Ffi.schnorr448_musig2_counter_nonce_gen(
                    snSeg,
                    outPnSeg,
                    counter,
                    skSeg,
                    pkSeg,
                    aggpkSeg,
                    digestSeg,
                    extraSeg,
                    extraLen,
                )
                if (rc != SCHNORR448_OK) {
                    throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic = false)
                }
                val boundPk = PublicKey(snSeg.readBytes(PUBLIC_KEY_LEN, offset = 112L))
                val pubNonce = PubNonce(outPnSeg.readBytes(PUBNONCE_LEN))
                val secNonce = SecNonce(sharedArena, snSeg, boundPk)
                succeeded = true
                return secNonce to pubNonce
            } finally {
                zeroize(skSeg)
                if (extraSeg != MemorySegment.NULL) {
                    zeroize(extraSeg)
                }
            }
        }
    } finally {
        if (!succeeded) {
            try {
                zeroize(snSeg)
            } finally {
                sharedArena.close()
            }
        }
    }
}

/**
 * Aggregates [pubnonces] from all participants into a single 112-byte [AggNonce].
 */
fun nonceAgg(pubnonces: List<PubNonce>): AggNonce {
    if (pubnonces.isEmpty()) {
        throw Schnorr448Exception.InvalidSignerCount()
    }
    Arena.ofConfined().use { arena ->
        val arrLayout = MemoryLayout.sequenceLayout(pubnonces.size.toLong(), SCHNORR448_MUSIG2_PUBNONCE_LAYOUT)
        val pnsSeg = arena.allocate(arrLayout)
        for (i in pubnonces.indices) {
            MemorySegment.copy(
                pubnonces[i].rawBytes,
                0,
                pnsSeg,
                JAVA_BYTE,
                i.toLong() * PUBNONCE_LEN,
                PUBNONCE_LEN,
            )
        }
        val outSeg = arena.allocate(SCHNORR448_MUSIG2_AGGNONCE_LAYOUT)
        val rc = Schnorr448Ffi.schnorr448_musig2_nonce_agg(outSeg, pnsSeg, pubnonces.size.toLong())
        if (rc != SCHNORR448_OK) {
            throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic = true)
        }
        return AggNonce(outSeg.readBytes(AGGNONCE_LEN))
    }
}

/**
 * Aggregates [pubnonces] from all participants into a single 112-byte [AggNonce].
 */
fun nonceAgg(pubnonces: Array<PubNonce>): AggNonce = nonceAgg(pubnonces.asList())

/**
 * Stateless last-signer MuSig2* signing (BIP-0327 `DeterministicSign`) requiring no
 * persistent [SecNonce] state or RNG.
 */
fun deterministicSign(
    sk: SecretKey,
    aggOtherNonce: AggNonce,
    pubkeys: List<PublicKey>,
    tweaks: List<Tweak> = emptyList(),
    digest: ByteArray,
    auxRand: ByteArray? = null,
): Pair<PubNonce, PartialSignature> {
    if (pubkeys.isEmpty()) {
        throw Schnorr448Exception.InvalidSignerCount()
    }
    requireExactLength(digest, DIGEST_LEN)
    if (auxRand != null) {
        requireExactLength(auxRand, AUX_RAND_LEN)
    }

    Arena.ofConfined().use { arena ->
        val outPnSeg = arena.allocate(SCHNORR448_MUSIG2_PUBNONCE_LAYOUT)
        val outPsigSeg = arena.allocate(SCHNORR448_MUSIG2_PSIG_LAYOUT)
        val skSeg = arena.stageBytes(DECAF448_SECKEY_LAYOUT, sk.rawBytes)
        val aggOtherSeg = arena.stageBytes(SCHNORR448_MUSIG2_AGGNONCE_LAYOUT, aggOtherNonce.rawBytes)
        val pksLayout = MemoryLayout.sequenceLayout(pubkeys.size.toLong(), DECAF448_PUBKEY_LAYOUT)
        val pksSeg = arena.allocate(pksLayout)
        for (i in pubkeys.indices) {
            MemorySegment.copy(
                pubkeys[i].rawBytes,
                0,
                pksSeg,
                JAVA_BYTE,
                i.toLong() * PUBLIC_KEY_LEN,
                PUBLIC_KEY_LEN,
            )
        }
        val tweaksSeg = if (tweaks.isNotEmpty()) {
            val twLayout = MemoryLayout.sequenceLayout(tweaks.size.toLong(), DECAF448_TWEAK_LAYOUT)
            val seg = arena.allocate(twLayout)
            for (i in tweaks.indices) {
                MemorySegment.copy(
                    tweaks[i].rawBytes,
                    0,
                    seg,
                    JAVA_BYTE,
                    i.toLong() * TWEAK_LEN,
                    TWEAK_LEN,
                )
            }
            seg
        } else {
            MemorySegment.NULL
        }
        val digestSeg = arena.stageBytes(SCHNORR448_DIGEST_LAYOUT, digest)
        val auxSeg = if (auxRand != null) {
            arena.stageBytes(SCHNORR448_AUX_RAND_LAYOUT, auxRand)
        } else {
            MemorySegment.NULL
        }

        try {
            val rc = Schnorr448Ffi.schnorr448_musig2_deterministic_sign(
                outPnSeg,
                outPsigSeg,
                skSeg,
                aggOtherSeg,
                pksSeg,
                pubkeys.size.toLong(),
                tweaksSeg,
                tweaks.size.toLong(),
                digestSeg,
                auxSeg,
            )
            if (rc != SCHNORR448_OK) {
                throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic = false)
            }
            return PubNonce(outPnSeg.readBytes(PUBNONCE_LEN)) to
                PartialSignature(outPsigSeg.readBytes(PARTIAL_SIG_LEN))
        } finally {
            zeroize(skSeg)
            if (tweaksSeg != MemorySegment.NULL) {
                zeroize(tweaksSeg)
            }
            if (auxSeg != MemorySegment.NULL) {
                zeroize(auxSeg)
            }
        }
    }
}

/**
 * Stateless last-signer MuSig2* signing (BIP-0327 `DeterministicSign`) requiring no
 * persistent [SecNonce] state or RNG.
 */
fun deterministicSign(
    sk: SecretKey,
    aggOtherNonce: AggNonce,
    pubkeys: Array<PublicKey>,
    tweaks: Array<Tweak> = emptyArray(),
    digest: ByteArray,
    auxRand: ByteArray? = null,
): Pair<PubNonce, PartialSignature> = deterministicSign(
    sk,
    aggOtherNonce,
    pubkeys.asList(),
    tweaks.asList(),
    digest,
    auxRand,
)

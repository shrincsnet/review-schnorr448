package org.lnpbp.schnorr448

import java.lang.foreign.Arena

/** Canonical encoded Decaf448 secret key length in bytes (`56`). */
const val SECRET_KEY_LEN: Int = DECAF448_SCALAR_LEN

/** Canonical encoded Decaf448 public key length in bytes (`56`). */
const val PUBLIC_KEY_LEN: Int = DECAF448_PUBKEY_LEN

/** Canonical encoded Decaf448 additive tweak length in bytes (`56`). */
const val TWEAK_LEN: Int = DECAF448_SCALAR_LEN

private val ZERO_KEY_BYTES = ByteArray(SECRET_KEY_LEN)

/**
 * Canonical 56-byte additive tweak scalar in `[0, l - 1]`.
 *
 * Unlike [SecretKey], a [Tweak] may equal `0` (the identity no-op tweak).
 * Implements [AutoCloseable] to wipe bytes via `decaf448_zeroize`, compares in
 * constant time, and redacts [toString].
 */
class Tweak internal constructor(internal val rawBytes: ByteArray) : AutoCloseable {
    companion object {
        /** Returns the zero tweak (`0`), leaving keys unchanged under additive tweaking. */
        fun zero(): Tweak = Tweak(ByteArray(TWEAK_LEN))

        /** Validates and constructs a canonical tweak in `[0, l - 1]` from 56 little-endian bytes. */
        fun fromBytes(bytes: ByteArray): Tweak {
            requireExactLength(bytes, TWEAK_LEN)
            val copy = bytes.copyOf()
            Arena.ofConfined().use { arena ->
                val seg = arena.stageBytes(DECAF448_SCALAR_LAYOUT, copy)
                val rc = try {
                    Schnorr448Ffi.decaf448_scalar_validate(seg)
                } finally {
                    org.lnpbp.schnorr448.zeroize(seg)
                }
                if (rc != DECAF448_OK) {
                    org.lnpbp.schnorr448.zeroize(copy)
                    throw Schnorr448Exception.InvalidTweak()
                }
            }
            return Tweak(copy)
        }

        /** Derives a canonical tweak by reducing 112 little-endian bytes modulo `l`. */
        fun fromWideBytes(wide: ByteArray): Tweak {
            Scalar.fromWideBytes(wide).use { scalar ->
                return fromScalar(scalar)
            }
        }

        /** Converts a canonical [Scalar] into a [Tweak]. */
        fun fromScalar(scalar: Scalar): Tweak = Tweak(scalar.rawBytes.copyOf())

        /** Parses a canonical tweak from a 112-character hexadecimal string. */
        fun fromHex(hex: String): Tweak {
            val decoded = decodeHex(hex, TWEAK_LEN, wipeOnErr = true)
            return try {
                fromBytes(decoded)
            } finally {
                org.lnpbp.schnorr448.zeroize(decoded)
            }
        }
    }

    /** Converts this [Tweak] into a canonical [Scalar]. */
    fun toScalar(): Scalar = Scalar(rawBytes.copyOf())

    /** Returns a copy of the canonical 56-byte little-endian tweak encoding. */
    fun toBytes(): ByteArray = rawBytes.copyOf()

    /** Creates an independent copy of this tweak. */
    fun copy(): Tweak = Tweak(rawBytes.copyOf())

    /** Securely wipes this tweak's bytes via `decaf448_zeroize`. */
    fun zeroize() {
        org.lnpbp.schnorr448.zeroize(rawBytes)
    }

    override fun close() {
        zeroize()
    }

    override fun equals(other: Any?): Boolean =
        other is Tweak && ctEq(rawBytes, other.rawBytes)

    override fun hashCode(): Int = rawBytes.contentHashCode()

    override fun toString(): String = "Tweak([REDACTED])"
}

/**
 * Canonical 56-byte Decaf448 secret key encoding a non-zero scalar strictly in `[1, l - 1]`.
 *
 * Implements [AutoCloseable] to securely wipe key material via `decaf448_zeroize`,
 * compares in constant time, and redacts [toString].
 */
class SecretKey internal constructor(internal val rawBytes: ByteArray) : AutoCloseable {
    companion object {
        /**
         * Validates and constructs a secret key from 56 little-endian bytes.
         * Rejects `0` and values `>= l` with [Schnorr448Exception.InvalidSecretKey].
         */
        fun fromBytes(bytes: ByteArray): SecretKey {
            requireExactLength(bytes, SECRET_KEY_LEN)
            val copy = bytes.copyOf()
            Arena.ofConfined().use { arena ->
                val seg = arena.stageBytes(DECAF448_SECKEY_LAYOUT, copy)
                val rc = try {
                    Schnorr448Ffi.decaf448_seckey_validate(seg)
                } finally {
                    org.lnpbp.schnorr448.zeroize(seg)
                }
                if (rc != DECAF448_OK) {
                    org.lnpbp.schnorr448.zeroize(copy)
                    throw Schnorr448Exception.InvalidSecretKey()
                }
            }
            return SecretKey(copy)
        }

        /** Constructs a [SecretKey] from a non-zero [Scalar]. */
        fun fromScalar(scalar: Scalar): SecretKey = fromBytes(scalar.rawBytes)

        /** Parses a canonical secret key from a 112-character hexadecimal string. */
        fun fromHex(hex: String): SecretKey {
            val decoded = decodeHex(hex, SECRET_KEY_LEN, wipeOnErr = true)
            return try {
                fromBytes(decoded)
            } finally {
                org.lnpbp.schnorr448.zeroize(decoded)
            }
        }
    }

    /** Returns this secret key as a canonical [Scalar]. */
    fun toScalar(): Scalar = Scalar(rawBytes.copyOf())

    /** Returns a copy of the 56-byte little-endian secret key encoding. */
    fun toBytes(): ByteArray = rawBytes.copyOf()

    /** Derives the corresponding canonical Decaf448 [PublicKey] (`this * G`) in constant time. */
    fun publicKey(): PublicKey = PublicKey.fromSecretKey(this)

    /** Bundles a copy of this secret key together with its precomputed [PublicKey]. */
    fun keypair(): Keypair = Keypair.fromSecretKey(this)

    /**
     * Computes the additively tweaked secret key `(this + tweak) mod l` in constant time.
     *
     * Maps cancellation `(this + tweak) mod l == 0` to [Schnorr448Exception.DerivationFailed].
     */
    fun tweakAdd(tweak: Tweak): SecretKey {
        if (ctEq(rawBytes, ZERO_KEY_BYTES)) {
            throw Schnorr448Exception.InvalidSecretKey()
        }
        Arena.ofConfined().use { arena ->
            val skSeg = arena.stageBytes(DECAF448_SECKEY_LAYOUT, rawBytes)
            val twSeg = arena.stageBytes(DECAF448_TWEAK_LAYOUT, tweak.rawBytes)
            val outSeg = arena.allocate(DECAF448_SECKEY_LAYOUT)
            try {
                val rc = Schnorr448Ffi.decaf448_seckey_tweak_add(outSeg, skSeg, twSeg)
                if (rc != DECAF448_OK) {
                    throw when (rc) {
                        DECAF448_ERR_INVALID_KEY -> Schnorr448Exception.DerivationFailed()
                        else -> Schnorr448Exception.fromProtoStatus(rc, keyIsPublic = false)
                    }
                }
                return SecretKey(outSeg.readBytes(SECRET_KEY_LEN))
            } finally {
                org.lnpbp.schnorr448.zeroize(skSeg)
                org.lnpbp.schnorr448.zeroize(twSeg)
                org.lnpbp.schnorr448.zeroize(outSeg)
            }
        }
    }

    /** Signs a 32-byte pre-hashed [digest] with optional 32-byte auxiliary randomness [auxRand]. */
    fun sign(digest: ByteArray, auxRand: ByteArray? = null): Signature =
        org.lnpbp.schnorr448.sign(this, digest, auxRand)

    /** Signs a 32-byte [digest] deterministically (`auxRand = null`). */
    fun signDeterministic(digest: ByteArray): Signature =
        org.lnpbp.schnorr448.sign(this, digest, null)

    /** Signs a 32-byte [digest] hedged with 32 bytes of auxiliary randomness [auxRand]. */
    fun signHedged(digest: ByteArray, auxRand: ByteArray): Signature =
        org.lnpbp.schnorr448.sign(this, digest, auxRand)

    /** Creates an independent copy of this secret key. */
    fun copy(): SecretKey = SecretKey(rawBytes.copyOf())

    /** Securely wipes this secret key's bytes via `decaf448_zeroize`. */
    fun zeroize() {
        org.lnpbp.schnorr448.zeroize(rawBytes)
    }

    override fun close() {
        zeroize()
    }

    override fun equals(other: Any?): Boolean =
        other is SecretKey && ctEq(rawBytes, other.rawBytes)

    override fun hashCode(): Int = rawBytes.contentHashCode()

    override fun toString(): String = "SecretKey([REDACTED])"
}

/**
 * Canonical 56-byte RFC 9496 Decaf448 public key encoding a non-identity group element.
 */
class PublicKey internal constructor(internal val rawBytes: ByteArray) : Comparable<PublicKey> {
    companion object {
        /** Derives the canonical public key `sk * G` corresponding to [sk]. */
        fun fromSecretKey(sk: SecretKey): PublicKey {
            Arena.ofConfined().use { arena ->
                val skSeg = arena.stageBytes(DECAF448_SECKEY_LAYOUT, sk.rawBytes)
                val outSeg = arena.allocate(DECAF448_PUBKEY_LAYOUT)
                try {
                    val rc = Schnorr448Ffi.decaf448_pubkey_from_seckey(outSeg, skSeg)
                    if (rc != DECAF448_OK) {
                        throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic = false)
                    }
                    return PublicKey(outSeg.readBytes(PUBLIC_KEY_LEN))
                } finally {
                    zeroize(skSeg)
                }
            }
        }

        /** Validates and constructs a public key from 56 canonical RFC 9496 bytes. */
        fun fromBytes(bytes: ByteArray): PublicKey {
            requireExactLength(bytes, PUBLIC_KEY_LEN)
            Arena.ofConfined().use { arena ->
                val pkSeg = arena.stageBytes(DECAF448_PUBKEY_LAYOUT, bytes)
                val rc = Schnorr448Ffi.decaf448_pubkey_validate(pkSeg)
                if (rc != DECAF448_OK) {
                    throw Schnorr448Exception.InvalidPublicKey()
                }
            }
            return PublicKey(bytes.copyOf())
        }

        /** Converts a non-identity [Element] into a [PublicKey], rejecting identity with [Schnorr448Exception.InvalidPublicKey]. */
        fun fromElement(elem: Element): PublicKey = fromBytes(elem.rawBytes)

        /** Alias matching Rust's `PublicKey::try_from_element`. */
        fun tryFromElement(elem: Element): PublicKey = fromElement(elem)

        /** Parses and validates a public key from a 112-character hexadecimal string. */
        fun fromHex(hex: String): PublicKey =
            fromBytes(decodeHex(hex, PUBLIC_KEY_LEN, wipeOnErr = false))
    }

    /** Converts this public key into its underlying Decaf448 group [Element]. */
    fun toElement(): Element = Element(rawBytes.copyOf())

    /** Returns a copy of the canonical 56-byte RFC 9496 public key encoding. */
    fun toBytes(): ByteArray = rawBytes.copyOf()

    /** Returns the lowercase hexadecimal encoding of this public key. */
    fun toHex(): String = encodeHexLower(rawBytes)

    /** Returns the uppercase hexadecimal encoding of this public key. */
    fun toHexUpper(): String = encodeHexUpper(rawBytes)

    /**
     * Computes the additively tweaked public key `this + tweak * G` in constant time
     * with respect to [tweak].
     *
     * Maps cancellation to the identity element to [Schnorr448Exception.DerivationFailed].
     */
    fun tweakAdd(tweak: Tweak): PublicKey {
        Arena.ofConfined().use { arena ->
            val pkSeg = arena.stageBytes(DECAF448_PUBKEY_LAYOUT, rawBytes)
            val twSeg = arena.stageBytes(DECAF448_TWEAK_LAYOUT, tweak.rawBytes)
            val outSeg = arena.allocate(DECAF448_PUBKEY_LAYOUT)
            try {
                val rc = Schnorr448Ffi.decaf448_pubkey_tweak_add(outSeg, pkSeg, twSeg)
                if (rc != DECAF448_OK) {
                    throw when (rc) {
                        DECAF448_ERR_INVALID_KEY -> Schnorr448Exception.DerivationFailed()
                        else -> Schnorr448Exception.fromProtoStatus(rc, keyIsPublic = true)
                    }
                }
                return PublicKey(outSeg.readBytes(PUBLIC_KEY_LEN))
            } finally {
                zeroize(twSeg)
            }
        }
    }

    /** Strictly verifies a 112-byte Schnorr [signature] over a 32-byte [digest]. */
    fun verify(digest: ByteArray, signature: Signature) {
        org.lnpbp.schnorr448.verify(this, digest, signature)
    }

    override fun equals(other: Any?): Boolean =
        other is PublicKey && rawBytes.contentEquals(other.rawBytes)

    override fun hashCode(): Int = rawBytes.contentHashCode()

    override fun compareTo(other: PublicKey): Int = compareUnsignedLex(rawBytes, other.rawBytes)

    override fun toString(): String = toHex()
}

/**
 * Paired Decaf448 [SecretKey] and precomputed [PublicKey].
 */
class Keypair private constructor(
    private val secret: SecretKey,
    private val public: PublicKey,
) : AutoCloseable {
    companion object {
        /** Constructs a keypair from a validated [SecretKey] (making an owned copy). */
        fun fromSecretKey(secret: SecretKey): Keypair {
            val owned = secret.copy()
            val pub = try {
                owned.publicKey()
            } catch (e: Throwable) {
                owned.close()
                throw e
            }
            return Keypair(owned, pub)
        }

        /** Validates 56 secret key bytes and derives the paired [PublicKey]. */
        fun fromBytes(bytes: ByteArray): Keypair {
            val sk = SecretKey.fromBytes(bytes)
            val pk = try {
                sk.publicKey()
            } catch (e: Throwable) {
                sk.close()
                throw e
            }
            return Keypair(sk, pk)
        }

        /** Parses a 112-character hex secret key and derives the paired [PublicKey]. */
        fun fromHex(hex: String): Keypair {
            val sk = SecretKey.fromHex(hex)
            val pk = try {
                sk.publicKey()
            } catch (e: Throwable) {
                sk.close()
                throw e
            }
            return Keypair(sk, pk)
        }
    }

    /** Returns an independent copy of the secret key. */
    fun secretKey(): SecretKey = secret.copy()

    /** Returns the precomputed public key. */
    fun publicKey(): PublicKey = public

    /** Additively tweaks the keypair by [tweak]. */
    fun tweakAdd(tweak: Tweak): Keypair {
        val tweakedSk = secret.tweakAdd(tweak)
        val pub = try {
            tweakedSk.publicKey()
        } catch (e: Throwable) {
            tweakedSk.close()
            throw e
        }
        return Keypair(tweakedSk, pub)
    }

    /** Signs a 32-byte [digest] with optional 32-byte auxiliary randomness [auxRand]. */
    fun sign(digest: ByteArray, auxRand: ByteArray? = null): Signature =
        secret.sign(digest, auxRand)

    /** Signs a 32-byte [digest] deterministically (`auxRand = null`). */
    fun signDeterministic(digest: ByteArray): Signature =
        secret.signDeterministic(digest)

    /** Signs a 32-byte [digest] hedged with [auxRand]. */
    fun signHedged(digest: ByteArray, auxRand: ByteArray): Signature =
        secret.signHedged(digest, auxRand)

    /** Verifies a Schnorr [signature] over [digest] against this keypair's public key. */
    fun verify(digest: ByteArray, signature: Signature) {
        public.verify(digest, signature)
    }

    /** Creates an independent copy of this keypair. */
    fun copy(): Keypair = Keypair(secret.copy(), public)

    /** Securely wipes the underlying secret key via `decaf448_zeroize`. */
    fun zeroize() {
        secret.zeroize()
    }

    override fun close() {
        zeroize()
    }

    override fun equals(other: Any?): Boolean =
        other is Keypair && secret == other.secret && public == other.public

    override fun hashCode(): Int = 31 * secret.hashCode() + public.hashCode()

    override fun toString(): String = "Keypair(secret=SecretKey([REDACTED]), public=$public)"
}

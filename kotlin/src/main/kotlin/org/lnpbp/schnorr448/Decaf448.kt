package org.lnpbp.schnorr448

import java.lang.foreign.Arena

/** Canonical encoded Decaf448 scalar length in bytes (`56`). */
const val SCALAR_LEN: Int = DECAF448_SCALAR_LEN

/** Wide scalar input length in bytes (`112`). */
const val WIDE_SCALAR_LEN: Int = DECAF448_WIDE_SCALAR_LEN

/** Canonical encoded RFC 9496 Decaf448 group element length in bytes (`56`). */
const val ELEMENT_LEN: Int = DECAF448_ELEMENT_LEN

private val ZERO_SCALAR_BYTES = ByteArray(SCALAR_LEN)

/**
 * Canonical scalar in `Z_l` (`[0, l - 1]`), where
 * `l = 2^446 - 13818066809895115352007386748515426880336692474882178609894547503885`.
 *
 * Implements [AutoCloseable] to securely wipe underlying bytes via `decaf448_zeroize`,
 * compares in constant time, and redacts [toString].
 */
class Scalar internal constructor(internal val rawBytes: ByteArray) : AutoCloseable {
    companion object {
        /** Returns the additive identity scalar `0`. */
        fun zero(): Scalar = Scalar(ByteArray(SCALAR_LEN))

        /** Returns the multiplicative identity scalar `1`. */
        fun one(): Scalar = Scalar(ByteArray(SCALAR_LEN).also { it[0] = 1 })

        /** Parses a canonical 56-byte little-endian scalar strictly in `[0, l - 1]`. */
        fun fromBytes(bytes: ByteArray): Scalar {
            requireExactLength(bytes, SCALAR_LEN)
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
                    throw Schnorr448Exception.InvalidScalar()
                }
            }
            return Scalar(copy)
        }

        /** Reduces a 112-byte little-endian integer modulo `l` into a canonical scalar. */
        fun fromWideBytes(wide: ByteArray): Scalar {
            requireExactLength(wide, WIDE_SCALAR_LEN)
            Arena.ofConfined().use { arena ->
                val wideSeg = arena.stageBytes(DECAF448_WIDE_SCALAR_LAYOUT, wide)
                val outSeg = arena.allocate(DECAF448_SCALAR_LAYOUT)
                try {
                    val rc = Schnorr448Ffi.decaf448_scalar_reduce_wide(outSeg, wideSeg)
                    if (rc != DECAF448_OK) {
                        throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic = false)
                    }
                    return Scalar(outSeg.readBytes(SCALAR_LEN))
                } finally {
                    org.lnpbp.schnorr448.zeroize(wideSeg)
                    org.lnpbp.schnorr448.zeroize(outSeg)
                }
            }
        }

        /** Parses a canonical 56-byte scalar from a 112-character hex string. */
        fun fromHex(hex: String): Scalar {
            val decoded = decodeHex(hex, SCALAR_LEN, wipeOnErr = true)
            return try {
                fromBytes(decoded)
            } finally {
                org.lnpbp.schnorr448.zeroize(decoded)
            }
        }
    }

    /** Returns true if this scalar equals `0` (evaluated in constant time). */
    fun isZero(): Boolean = ctEq(rawBytes, ZERO_SCALAR_BYTES)

    /** Returns a defensive copy of the canonical 56-byte little-endian scalar encoding. */
    fun toBytes(): ByteArray = rawBytes.copyOf()

    /** Computes `(this + rhs) mod l` in constant time. */
    operator fun plus(rhs: Scalar): Scalar = binaryOp(rhs, Schnorr448Ffi::decaf448_scalar_add)

    /** Computes `(this - rhs) mod l` in constant time. */
    operator fun minus(rhs: Scalar): Scalar = binaryOp(rhs, Schnorr448Ffi::decaf448_scalar_sub)

    /** Computes `(this * rhs) mod l` in constant time. */
    operator fun times(rhs: Scalar): Scalar = binaryOp(rhs, Schnorr448Ffi::decaf448_scalar_mul)

    /** Computes `this * element` in the Decaf448 group in constant time. */
    operator fun times(element: Element): Element = element.scalarMul(this)

    /** Computes `(-this) mod l` in constant time. */
    operator fun unaryMinus(): Scalar {
        Arena.ofConfined().use { arena ->
            val aSeg = arena.stageBytes(DECAF448_SCALAR_LAYOUT, rawBytes)
            val outSeg = arena.allocate(DECAF448_SCALAR_LAYOUT)
            try {
                val rc = Schnorr448Ffi.decaf448_scalar_neg(outSeg, aSeg)
                if (rc != DECAF448_OK) {
                    throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic = false)
                }
                return Scalar(outSeg.readBytes(SCALAR_LEN))
            } finally {
                org.lnpbp.schnorr448.zeroize(aSeg)
                org.lnpbp.schnorr448.zeroize(outSeg)
            }
        }
    }

    private inline fun binaryOp(
        rhs: Scalar,
        op: (java.lang.foreign.MemorySegment, java.lang.foreign.MemorySegment, java.lang.foreign.MemorySegment) -> Int,
    ): Scalar {
        Arena.ofConfined().use { arena ->
            val aSeg = arena.stageBytes(DECAF448_SCALAR_LAYOUT, rawBytes)
            val bSeg = arena.stageBytes(DECAF448_SCALAR_LAYOUT, rhs.rawBytes)
            val outSeg = arena.allocate(DECAF448_SCALAR_LAYOUT)
            try {
                val rc = op(outSeg, aSeg, bSeg)
                if (rc != DECAF448_OK) {
                    throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic = false)
                }
                return Scalar(outSeg.readBytes(SCALAR_LEN))
            } finally {
                org.lnpbp.schnorr448.zeroize(aSeg)
                org.lnpbp.schnorr448.zeroize(bSeg)
                org.lnpbp.schnorr448.zeroize(outSeg)
            }
        }
    }

    /** Creates an independent copy of this scalar. */
    fun copy(): Scalar = Scalar(rawBytes.copyOf())

    /** Securely overwrites this scalar's bytes with zeros via `decaf448_zeroize`. */
    fun zeroize() {
        org.lnpbp.schnorr448.zeroize(rawBytes)
    }

    override fun close() {
        zeroize()
    }

    override fun equals(other: Any?): Boolean =
        other is Scalar && ctEq(rawBytes, other.rawBytes)

    override fun hashCode(): Int = rawBytes.contentHashCode()

    override fun toString(): String = "Scalar([REDACTED])"
}

/**
 * Canonical 56-byte RFC 9496 Decaf448 prime-order group element.
 */
class Element internal constructor(internal val rawBytes: ByteArray) : Comparable<Element> {
    companion object {
        /** Returns the group identity element (`00..00`). */
        fun identity(): Element {
            Arena.ofConfined().use { arena ->
                val outSeg = arena.allocate(DECAF448_ELEMENT_LAYOUT)
                val rc = Schnorr448Ffi.decaf448_element_identity(outSeg)
                check(rc == DECAF448_OK)
                return Element(outSeg.readBytes(ELEMENT_LEN))
            }
        }

        /** Returns the RFC 9496 Section 5 Decaf448 base generator `G`. */
        fun generator(): Element {
            Arena.ofConfined().use { arena ->
                val outSeg = arena.allocate(DECAF448_ELEMENT_LAYOUT)
                val rc = Schnorr448Ffi.decaf448_element_generator(outSeg)
                check(rc == DECAF448_OK)
                return Element(outSeg.readBytes(ELEMENT_LEN))
            }
        }

        /** Validates and constructs a canonical Decaf448 element from 56 bytes. */
        fun fromBytes(bytes: ByteArray): Element {
            requireExactLength(bytes, ELEMENT_LEN)
            Arena.ofConfined().use { arena ->
                val seg = arena.stageBytes(DECAF448_ELEMENT_LAYOUT, bytes)
                val rc = Schnorr448Ffi.decaf448_element_validate(seg)
                if (rc != DECAF448_OK) {
                    throw Schnorr448Exception.InvalidElement()
                }
            }
            return Element(bytes.copyOf())
        }

        /** Validates and constructs a canonical Decaf448 element from a 112-character hex string. */
        fun fromHex(hex: String): Element =
            fromBytes(decodeHex(hex, ELEMENT_LEN, wipeOnErr = false))

        /** Computes `scalar * G` in constant time with respect to [scalar]. */
        fun scalarMulBase(scalar: Scalar): Element {
            Arena.ofConfined().use { arena ->
                val scalarSeg = arena.stageBytes(DECAF448_SCALAR_LAYOUT, scalar.rawBytes)
                val outSeg = arena.allocate(DECAF448_ELEMENT_LAYOUT)
                try {
                    val rc = Schnorr448Ffi.decaf448_element_scalarmul_base(outSeg, scalarSeg)
                    if (rc != DECAF448_OK) {
                        throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic = false)
                    }
                    return Element(outSeg.readBytes(ELEMENT_LEN))
                } finally {
                    zeroize(scalarSeg)
                    zeroize(outSeg)
                }
            }
        }
    }

    /** Returns true if `this` is the group identity element. */
    fun isIdentity(): Boolean = this == identity()

    /** Returns a copy of the canonical 56-byte RFC 9496 encoding. */
    fun toBytes(): ByteArray = rawBytes.copyOf()

    /** Returns the lowercase hexadecimal encoding of this element. */
    fun toHex(): String = encodeHexLower(rawBytes)

    /** Returns the uppercase hexadecimal encoding of this element. */
    fun toHexUpper(): String = encodeHexUpper(rawBytes)

    /** Computes `scalar * this` in constant time with respect to [scalar]. */
    fun scalarMul(scalar: Scalar): Element {
        Arena.ofConfined().use { arena ->
            val pointSeg = arena.stageBytes(DECAF448_ELEMENT_LAYOUT, rawBytes)
            val scalarSeg = arena.stageBytes(DECAF448_SCALAR_LAYOUT, scalar.rawBytes)
            val outSeg = arena.allocate(DECAF448_ELEMENT_LAYOUT)
            try {
                val rc = Schnorr448Ffi.decaf448_element_scalarmul(outSeg, pointSeg, scalarSeg)
                if (rc != DECAF448_OK) {
                    throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic = false)
                }
                return Element(outSeg.readBytes(ELEMENT_LEN))
            } finally {
                zeroize(pointSeg)
                zeroize(scalarSeg)
                zeroize(outSeg)
            }
        }
    }

    /** Computes `scalar * this` in constant time with respect to [scalar]. */
    operator fun times(scalar: Scalar): Element = scalarMul(scalar)

    /** Computes `this + rhs` in the Decaf448 group. */
    operator fun plus(rhs: Element): Element {
        Arena.ofConfined().use { arena ->
            val aSeg = arena.stageBytes(DECAF448_ELEMENT_LAYOUT, rawBytes)
            val bSeg = arena.stageBytes(DECAF448_ELEMENT_LAYOUT, rhs.rawBytes)
            val outSeg = arena.allocate(DECAF448_ELEMENT_LAYOUT)
            val rc = Schnorr448Ffi.decaf448_element_add(outSeg, aSeg, bSeg)
            if (rc != DECAF448_OK) {
                throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic = true)
            }
            return Element(outSeg.readBytes(ELEMENT_LEN))
        }
    }

    /** Computes `this - rhs` in the Decaf448 group. */
    operator fun minus(rhs: Element): Element {
        Arena.ofConfined().use { arena ->
            val aSeg = arena.stageBytes(DECAF448_ELEMENT_LAYOUT, rawBytes)
            val bSeg = arena.stageBytes(DECAF448_ELEMENT_LAYOUT, rhs.rawBytes)
            val outSeg = arena.allocate(DECAF448_ELEMENT_LAYOUT)
            val rc = Schnorr448Ffi.decaf448_element_sub(outSeg, aSeg, bSeg)
            if (rc != DECAF448_OK) {
                throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic = true)
            }
            return Element(outSeg.readBytes(ELEMENT_LEN))
        }
    }

    /** Computes `-this` in the Decaf448 group. */
    operator fun unaryMinus(): Element {
        Arena.ofConfined().use { arena ->
            val aSeg = arena.stageBytes(DECAF448_ELEMENT_LAYOUT, rawBytes)
            val outSeg = arena.allocate(DECAF448_ELEMENT_LAYOUT)
            val rc = Schnorr448Ffi.decaf448_element_neg(outSeg, aSeg)
            if (rc != DECAF448_OK) {
                throw Schnorr448Exception.fromProtoStatus(rc, keyIsPublic = true)
            }
            return Element(outSeg.readBytes(ELEMENT_LEN))
        }
    }

    override fun equals(other: Any?): Boolean {
        if (other !is Element) return false
        Arena.ofConfined().use { arena ->
            val aSeg = arena.stageBytes(DECAF448_ELEMENT_LAYOUT, rawBytes)
            val bSeg = arena.stageBytes(DECAF448_ELEMENT_LAYOUT, other.rawBytes)
            return Schnorr448Ffi.decaf448_element_equal(aSeg, bSeg) == DECAF448_OK
        }
    }

    override fun hashCode(): Int = rawBytes.contentHashCode()

    override fun compareTo(other: Element): Int = compareUnsignedLex(rawBytes, other.rawBytes)

    override fun toString(): String = toHex()
}

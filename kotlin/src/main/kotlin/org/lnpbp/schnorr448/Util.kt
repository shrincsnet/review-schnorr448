package org.lnpbp.schnorr448

import java.lang.foreign.Arena
import java.lang.foreign.MemoryLayout
import java.lang.foreign.MemorySegment
import java.lang.foreign.ValueLayout.JAVA_BYTE
import java.security.MessageDigest
import java.util.Arrays
import java.util.HexFormat

/**
 * Securely overwrites [buf] with zeros using C `decaf448_zeroize`, resisting
 * dead-store elimination.
 */
fun zeroize(buf: ByteArray) {
    if (buf.isEmpty()) return
    Schnorr448Ffi.decaf448_zeroize(MemorySegment.ofArray(buf), buf.size.toLong())
}

/**
 * Securely overwrites [segment] with zeros using C `decaf448_zeroize`.
 * Safe no-op when [segment] is `MemorySegment.NULL` or zero-length.
 */
fun zeroize(segment: MemorySegment) {
    if (segment == MemorySegment.NULL) {
        Schnorr448Ffi.decaf448_zeroize(MemorySegment.NULL, 0L)
        return
    }
    val size = segment.byteSize()
    if (size == 0L) return
    Schnorr448Ffi.decaf448_zeroize(segment, size)
}

/**
 * Compares two byte arrays in constant time with respect to their contents
 * when their lengths match (`MessageDigest.isEqual`).
 */
fun ctEq(a: ByteArray, b: ByteArray): Boolean {
    if (a.size != b.size) return false
    return MessageDigest.isEqual(a, b)
}

private val HEX_LOWER_FORMAT: HexFormat = HexFormat.of()
private val HEX_UPPER_FORMAT: HexFormat = HexFormat.of().withUpperCase()

internal fun encodeHexLower(bytes: ByteArray): String = HEX_LOWER_FORMAT.formatHex(bytes)

internal fun encodeHexUpper(bytes: ByteArray): String = HEX_UPPER_FORMAT.formatHex(bytes)

private fun decodeNibble(ch: Char): Int = when (ch) {
    in '0'..'9' -> ch - '0'
    in 'a'..'f' -> ch - 'a' + 10
    in 'A'..'F' -> ch - 'A' + 10
    else -> -1
}

/**
 * Decodes an exact-length hexadecimal string into `ByteArray(expectedBytes)`.
 * If [wipeOnErr] is true, any partially decoded secret bytes are zeroized on failure.
 */
internal fun decodeHex(s: String, expectedBytes: Int, wipeOnErr: Boolean): ByteArray {
    if (s.length != expectedBytes * 2) {
        throw Schnorr448Exception.InvalidHex()
    }
    val out = ByteArray(expectedBytes)
    var i = 0
    while (i < expectedBytes) {
        val hi = decodeNibble(s[i * 2])
        val lo = decodeNibble(s[i * 2 + 1])
        if (hi < 0 || lo < 0) {
            if (wipeOnErr) {
                zeroize(out)
            }
            throw Schnorr448Exception.InvalidHex()
        }
        out[i] = ((hi shl 4) or lo).toByte()
        i++
    }
    return out
}

internal fun requireExactLength(bytes: ByteArray, expected: Int) {
    if (bytes.size != expected) {
        throw Schnorr448Exception.InvalidLength(expected, bytes.size)
    }
}

internal fun Arena.stageBytes(layout: MemoryLayout, src: ByteArray, offset: Int = 0): MemorySegment {
    val seg = allocate(layout)
    MemorySegment.copy(src, offset, seg, JAVA_BYTE, 0L, layout.byteSize().toInt())
    return seg
}

internal fun MemorySegment.readBytes(len: Int, offset: Long = 0L): ByteArray {
    val out = ByteArray(len)
    MemorySegment.copy(this, JAVA_BYTE, offset, out, 0, len)
    return out
}

internal fun compareUnsignedLex(a: ByteArray, b: ByteArray): Int =
    Arrays.compareUnsigned(a, b)

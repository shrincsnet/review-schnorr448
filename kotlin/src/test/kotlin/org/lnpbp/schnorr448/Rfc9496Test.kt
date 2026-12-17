package org.lnpbp.schnorr448

import java.nio.file.Files
import java.nio.file.Path
import java.util.HexFormat
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class Rfc9496Test {
    private fun locateRepoFile(relPath: String): Path {
        var cur: Path? = Path.of("").toAbsolutePath().normalize()
        while (cur != null) {
            val candidate = cur.resolve(relPath)
            if (Files.isRegularFile(candidate)) {
                return candidate
            }
            cur = cur.parent
        }
        throw IllegalStateException("Unable to locate repository file `$relPath`")
    }

    private fun vectors(section: String, expectedCount: Int): List<ByteArray> {
        val file = locateRepoFile("rust/schnorr448/tests/rfc9496.txt")
        val rows = Files.readAllLines(file)
            .filter { it.isNotBlank() }
            .map { line ->
                val idx = line.indexOf(' ')
                check(idx > 0) { "Malformed vector row: $line" }
                line.substring(0, idx) to line.substring(idx + 1).trim()
            }
            .filter { (label, _) -> label == section }
            .map { (_, hex) ->
                assertEquals(112, hex.length)
                HexFormat.of().parseHex(hex)
            }
        assertEquals(expectedCount, rows.size)
        return rows
    }

    private fun nonceEncodings(point: ByteArray): List<ByteArray> {
        val g = Element.generator().toBytes()
        val first = ByteArray(112).also {
            point.copyInto(it, 0)
            g.copyInto(it, 56)
        }
        val second = ByteArray(112).also {
            g.copyInto(it, 0)
            point.copyInto(it, 56)
        }
        return listOf(first, second)
    }

    @Test
    fun b1MultiplesOfTheGeneratorAndIdentityRules() {
        val g = Element.generator()
        var sum = Element.identity()
        for ((i, bytes) in vectors("B.1", 16).withIndex()) {
            val point = Element.fromBytes(bytes)
            val scalarBytes = ByteArray(56).also { it[0] = i.toByte() }
            val multiple = Scalar.fromBytes(scalarBytes).use { scalar ->
                Element.scalarMulBase(scalar)
            }
            assertEquals(sum, point)
            assertContentEquals(bytes, multiple.toBytes())
            assertEquals(i == 0, point.isIdentity())
            if (i == 0) {
                assertFailsWith<Schnorr448Exception.InvalidPublicKey> {
                    PublicKey.fromBytes(bytes)
                }
            } else {
                assertContentEquals(bytes, PublicKey.fromBytes(bytes).toBytes())
            }
            for (pair in nonceEncodings(bytes)) {
                assertContentEquals(pair, AggNonce.fromBytes(pair).toBytes())
                if (i == 0) {
                    assertFailsWith<Schnorr448Exception.InvalidNonce> {
                        PubNonce.fromBytes(pair)
                    }
                } else {
                    assertContentEquals(pair, PubNonce.fromBytes(pair).toBytes())
                }
            }
            sum += g
        }
    }

    @Test
    fun b2InvalidEncodingsInEachProtocolRole() {
        for (bad in vectors("B.2", 21)) {
            assertFailsWith<Schnorr448Exception.InvalidElement> {
                Element.fromBytes(bad)
            }
            assertFailsWith<Schnorr448Exception.InvalidPublicKey> {
                PublicKey.fromBytes(bad)
            }
            assertFailsWith<Schnorr448Exception.InvalidSignature> {
                Signature.fromComponents(bad, ByteArray(56))
            }
            for (pair in nonceEncodings(bad)) {
                assertFailsWith<Schnorr448Exception.InvalidNonce> {
                    PubNonce.fromBytes(pair)
                }
                assertFailsWith<Schnorr448Exception.InvalidNonce> {
                    AggNonce.fromBytes(pair)
                }
            }
        }
    }

    @Test
    fun b3EncodedOutputsRoundTripThroughGroupOperations() {
        val g = Element.generator()
        Scalar.one().use { one ->
            for (bytes in vectors("B.3", 7)) {
                val point = Element.fromBytes(bytes)
                assertContentEquals(bytes, ((point + g) - g).toBytes())
                assertContentEquals(bytes, (point * one).toBytes())
                assertContentEquals(bytes, PublicKey.fromBytes(bytes).toBytes())
            }
        }
    }

    @Test
    fun decafRequiresExactly56Bytes() {
        for (length in listOf(0, 32, 55, 57, 112)) {
            val input = ByteArray(length)
            val expected = Schnorr448Exception.InvalidLength(expected = 56, actual = length)
            assertEquals(expected, assertFailsWith<Schnorr448Exception.InvalidLength> { Element.fromBytes(input) })
            assertEquals(expected, assertFailsWith<Schnorr448Exception.InvalidLength> { Scalar.fromBytes(input) })
            assertEquals(expected, assertFailsWith<Schnorr448Exception.InvalidLength> { PublicKey.fromBytes(input) })
        }
    }
}

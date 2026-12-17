package org.lnpbp.schnorr448

import java.math.BigInteger
import java.nio.file.Files
import java.nio.file.Path
import java.util.HexFormat
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/**
 * Conformance test suite verifying all 33 reference fixtures in `tests/profile.txt`
 * (mirroring `tests/conformance.zig`).
 */
class ConformanceTest {
    private val order: BigInteger =
        BigInteger.ONE.shiftLeft(446) -
            BigInteger("13818066809895115352007386748515426880336692474882178609894547503885")

    private fun le56(n: BigInteger): ByteArray {
        check(n >= BigInteger.ZERO)
        val be = n.toByteArray()
        val out = ByteArray(56)
        // Strip optional sign byte in two's-complement big-endian encoding and reverse into little-endian.
        val start = if (be.isNotEmpty() && be[0] == 0.toByte()) 1 else 0
        val significant = be.size - start
        check(significant <= 56)
        for (i in 0 until significant) {
            out[i] = be[be.size - 1 - i]
        }
        return out
    }

    private fun le56(n: Long): ByteArray = le56(BigInteger.valueOf(n))

    private fun sequenceBytes(len: Int, start: Int): ByteArray =
        ByteArray(len) { i -> ((start + i) and 0xFF).toByte() }

    private fun loadProfileFixtures(): Map<String, ByteArray> {
        var cur: Path? = Path.of("").toAbsolutePath().normalize()
        var profilePath: Path? = null
        while (cur != null) {
            val candidate = cur.resolve("tests/profile.txt")
            if (Files.isRegularFile(candidate)) {
                profilePath = candidate
                break
            }
            cur = cur.parent
        }
        val file = profilePath ?: throw IllegalStateException("Unable to locate `tests/profile.txt`")
        val map = LinkedHashMap<String, ByteArray>()
        for (line in Files.readAllLines(file)) {
            if (line.isBlank()) continue
            val sep = line.indexOf(' ')
            check(sep > 0) { "Invalid profile.txt line: $line" }
            val name = line.substring(0, sep)
            val hex = line.substring(sep + 1).trim()
            check(!map.containsKey(name)) { "Duplicate fixture `$name`" }
            map[name] = HexFormat.of().parseHex(hex)
        }
        assertEquals(33, map.size, "Expected exactly 33 fixtures in tests/profile.txt")
        return map
    }

    @Test
    fun allThirtyThreeProfileFixturesMatchZigAndPythonReference() {
        val fixtures = loadProfileFixtures()
        val verified = LinkedHashSet<String>()

        fun fixture(len: Int, name: String): ByteArray {
            val bytes = fixtures[name] ?: error("Missing fixture `$name`")
            assertEquals(len, bytes.size, "Unexpected byte length for fixture `$name`")
            verified.add(name)
            return bytes
        }

        // 1..5 + 10: BIP-32 master, child0..child3, derived_pk
        var node = masterFromSeed(sequenceBytes(16, 0))
        try {
            assertContentEquals(fixture(88, "master"), node.toBytes())

            val path = listOf(0x8000_0000u, 0xFFFF_FFFFu, 0u, 0x7FFF_FFFFu)
            for ((i, index) in path.withIndex()) {
                val parentPub = toExtendedPublic(node)
                val nextNode = deriveChildSecret(node, index)
                node.close()
                node = nextNode
                assertContentEquals(fixture(88, "child$i"), node.toBytes())
                if (index < HARDENED_BIT) {
                    val childPub = deriveChildPublic(parentPub, index)
                    assertEquals(toExtendedPublic(node), childPub)
                } else {
                    assertFailsWith<Schnorr448Exception.HardenedPublicDerivation> {
                        deriveChildPublic(parentPub, index)
                    }
                }
            }
            assertContentEquals(fixture(56, "derived_pk"), toExtendedPublic(node).publicKeyBytes())
        } finally {
            node.close()
        }

        // 6..11: Schnorr known-answer vectors (`one`, `maximum`, `derived`)
        fun expectSignature(name: String, skBytes: ByteArray, digest: ByteArray, aux: ByteArray?) {
            val expectedPk = fixture(56, "${name}_pk")
            val expectedSig = fixture(112, "${name}_sig")
            SecretKey.fromBytes(skBytes).use { sk ->
                val pk = sk.publicKey()
                assertContentEquals(expectedPk, pk.toBytes())
                val sig = sign(sk, digest, aux)
                assertContentEquals(expectedSig, sig.toBytes())
                verify(pk, digest, sig)
                verifyRaw(expectedPk, digest, expectedSig)
            }
        }

        expectSignature("one", le56(1L), ByteArray(32), null)
        expectSignature("one", le56(1L), ByteArray(32), ByteArray(32))
        expectSignature("maximum", le56(order - BigInteger.ONE), sequenceBytes(32, 0), sequenceBytes(32, 32))
        val child3Sk = fixture(88, "child3").copyOfRange(0, 56)
        expectSignature(
            "derived",
            child3Sk,
            ByteArray(32) { 0xA5.toByte() },
            ByteArray(32) { 0x5A.toByte() },
        )
        zeroize(child3Sk)

        // 12..33: MuSig2* key aggregation, multi-tweak BIP-32 derivation, all nonce modes, partial & aggregate sigs
        val signerSecretBytes = listOf(
            le56(3L),
            le56(3L),
            le56(BigInteger.ONE.shiftLeft(445)),
            le56(11L),
        )
        val signerKeys = signerSecretBytes.map { SecretKey.fromBytes(it) }
        try {
            val keys = signerKeys.map { it.publicKey() }

            val allEqual = keyAgg(listOf(keys[0], keys[0], keys[0]))
            assertContentEquals(le56(0L), allEqual.secondKeyBytes())
            assertContentEquals(fixture(56, "equal_keys"), allEqual.aggregatePublicKey().toBytes())

            val repeated = keyAgg(listOf(keys[0], keys[3], keys[3]))
            assertContentEquals(keys[3].toBytes(), repeated.secondKeyBytes())
            assertContentEquals(fixture(56, "repeated_second"), repeated.aggregatePublicKey().toBytes())

            var ctx = keyAgg(keys)
            assertContentEquals(keys[2].toBytes(), ctx.secondKeyBytes())
            assertContentEquals(fixture(32, "keys_hash"), ctx.keyaggListHash())
            assertContentEquals(fixture(56, "untweaked"), ctx.aggregatePublicKey().toBytes())

            Tweak.fromBytes(le56(order - BigInteger.ONE)).use { t1 ->
                ctx = ctx.applyTweak(t1)
            }
            Tweak.fromBytes(le56(8L)).use { t2 ->
                ctx = ctx.applyTweak(t2)
            }
            ctx.tweakAcc().use { tacc ->
                assertContentEquals(le56(7L), tacc.toBytes())
            }

            val parentXpub = ExtendedPublicKey.fromParts(
                ctx.aggregatePublicKey(),
                ChainCode.fromBytes(ByteArray(32) { 0x5A.toByte() }),
            )
            val (childXpub, childTweak) = deriveChildPublicWithTweak(parentXpub, 0x0102_0304u)
            childTweak.use { tw ->
                assertContentEquals(fixture(56, "child_tweak"), tw.toBytes())
                assertContentEquals(fixture(32, "child_chain"), childXpub.chainCode().toBytes())
                ctx = ctx.applyTweak(tw)
            }
            ctx.tweakAcc().use { tacc ->
                assertContentEquals(fixture(56, "tweak_sum"), tacc.toBytes())
            }
            assertContentEquals(fixture(56, "aggregate"), ctx.aggregatePublicKey().toBytes())
            assertEquals(childXpub.publicKey(), ctx.aggregatePublicKey())

            val digest = sequenceBytes(32, 0)
            val extra257 = sequenceBytes(257, 0)
            val extraCtxNul = byteArrayOf('c'.code.toByte(), 't'.code.toByte(), 'x'.code.toByte(), 0)

            val pair0 = nonceGen(sequenceBytes(32, 0), keys[0], NonceGenOptions())
            val pair1 = nonceGen(
                sequenceBytes(32, 32),
                keys[1],
                NonceGenOptions(
                    seckey = signerKeys[1],
                    aggPubkey = ctx.aggregatePublicKey(),
                    digest = digest,
                    extraIn = extra257,
                ),
            )
            val pair2 = counterNonceGen(
                0x0102_0304_0506_0708uL,
                signerKeys[2],
                keys[2],
                ctx.aggregatePublicKey(),
                digest,
                extraCtxNul,
            )

            val others = nonceAgg(listOf(pair0.second, pair1.second, pair2.second))
            assertContentEquals(fixture(112, "others"), others.toBytes())

            val last = Tweak.fromBytes(le56(order - BigInteger.ONE)).use { t1 ->
                Tweak.fromBytes(le56(8L)).use { t2 ->
                    Tweak.fromBytes(fixture(56, "child_tweak")).use { t3 ->
                        deterministicSign(signerKeys[3], others, keys, listOf(t1, t2, t3), digest, null)
                    }
                }
            }
            val nonces = listOf(pair0.second, pair1.second, pair2.second, last.first)
            for (i in 0 until 4) {
                assertContentEquals(fixture(112, "pubnonce$i"), nonces[i].toBytes())
            }

            val agg = nonceAgg(nonces)
            assertContentEquals(fixture(112, "aggnonce"), agg.toBytes())

            val session = Session.init(ctx, agg, digest)
            assertContentEquals(fixture(56, "nonce_coeff"), session.nonceCoeffBytes())
            assertContentEquals(fixture(56, "final_nonce"), session.finalNonce().toBytes())
            assertContentEquals(fixture(56, "challenge"), session.challengeBytes())

            val parts = listOf(
                session.partialSign(pair0.first, signerKeys[0]),
                session.partialSign(pair1.first, signerKeys[1]),
                session.partialSign(pair2.first, signerKeys[2]),
                last.second,
            )
            for (i in 0 until 4) {
                assertContentEquals(fixture(56, "partial$i"), parts[i].toBytes())
                session.partialVerify(parts[i], nonces[i], keys[i])
            }

            val sig = session.aggregatePartialSigs(parts)
            assertContentEquals(fixture(112, "aggregate_sig"), sig.toBytes())
            verify(ctx.aggregatePublicKey(), digest, sig)
        } finally {
            signerKeys.forEach { it.close() }
        }

        // Confirm every single one of the 33 fixtures in tests/profile.txt was asserted.
        assertEquals(fixtures.keys, verified)
        assertEquals(33, verified.size)
    }
}

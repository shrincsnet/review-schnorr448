package org.lnpbp.schnorr448

import java.util.HexFormat
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class SchnorrBip32Test {
    private fun decodeHexClean(hex: String, expectedLen: Int): ByteArray {
        val clean = hex.filter { !it.isWhitespace() }
        assertEquals(expectedLen * 2, clean.length)
        return HexFormat.of().parseHex(clean)
    }

    private fun fillPattern(len: Int, mul: Int, bias: Int): ByteArray =
        ByteArray(len) { i -> ((i * mul + bias) and 0xFF).toByte() }

    private fun deterministicSkBytes(mulStep: Int, addBias: Int, msb: Int): ByteArray {
        val out = ByteArray(56)
        for (i in 0 until 55) {
            out[i] = ((i * mulStep + addBias) and 0xFF).toByte()
        }
        out[55] = msb.toByte()
        return out
    }

    private fun addBytes56(a: ByteArray, b: ByteArray): ByteArray {
        val out = ByteArray(56)
        var carry = 0
        for (i in 0 until 56) {
            val sum = (a[i].toInt() and 0xFF) + (b[i].toInt() and 0xFF) + carry
            out[i] = (sum and 0xFF).toByte()
            carry = sum ushr 8
        }
        assertEquals(0, carry)
        return out
    }

    private fun scalarLMinus1(): ByteArray = decodeHexClean(
        "f24458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c " +
            "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f",
        56,
    )

    private fun scalarL(): ByteArray = decodeHexClean(
        "f34458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c " +
            "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f",
        56,
    )

    private fun scalarLPlus1(): ByteArray = decodeHexClean(
        "f44458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c " +
            "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f",
        56,
    )

    private fun scalarPow446(): ByteArray = decodeHexClean(
        "00000000 00000000 00000000 00000000 00000000 00000000 00000000 " +
            "00000000 00000000 00000000 00000000 00000000 00000000 00000040",
        56,
    )

    private fun fieldP(): ByteArray = decodeHexClean(
        "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff " +
            "feffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
        56,
    )

    private fun fieldPPlus1(): ByteArray = decodeHexClean(
        "00000000 00000000 00000000 00000000 00000000 00000000 00000000 " +
            "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
        56,
    )

    private fun invalidElemNonCanonical(): ByteArray = decodeHexClean(
        "8e24f838 059ee9fe f1e20912 6defe53d cd74ef9b 6304601c 6966099e " +
            "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
        56,
    )

    private fun invalidElemNegativeLsb(): ByteArray = decodeHexClean(
        "15141bd2 121837ef 71a0016b d11be757 507221c2 6542244f 23806f3f " +
            "d3496b7d 4c368262 76f3bf5d eea2c60c 4fa4cec6 9946876d a497e795",
        56,
    )

    private fun invalidElemNonSquare(): ByteArray = decodeHexClean(
        "58ad4871 5c9a1025 69b68b88 362a4b06 45781f5a 19eb7e59 c6a4686f " +
            "d0f0750f f42e3d7a f1ab38c2 9d69b670 f3125891 9c9fdbf6 093d06c0",
        56,
    )

    @Test
    fun matchesIndependentPythonRfc9496Bip32SchnorrOracle() {
        val seed = ByteArray(32) { it.toByte() }
        Xprv.masterFromSeed(seed).use { master ->
            master.derivePathStr("m/44'/7").use { child ->
                val childXpub = child.toExtendedPublic()

                val expectedSk = decodeHexClean(
                    "690daa824dd6feec608b2c83bdadefc0999b06404e277dbe40779049b3f1e373" +
                        "5f922bef6e4042d7971eaf875f6941afdd179151c6738925",
                    56,
                )
                val expectedPk = decodeHexClean(
                    "2cae703a07e5630f22ea37dfc7faf0198cdb88c6e780a088b47b173dbef35546" +
                        "1ec210a275b7e4739a66c3ec41e7a89ee77879e7feca17c5",
                    56,
                )
                val expectedCc = decodeHexClean(
                    "54f4dfd4ea5b8fb1af315694ed01a41ebb14760e1cc748a73197b385ab061c65",
                    32,
                )
                val digest = decodeHexClean(
                    "6a946b351b37bd7b8ca6800318de5ae6a5a21372fc93c83814b38467590fbff8",
                    32,
                )
                val expectedSigHedged = decodeHexClean(
                    "7eef5118ce5fabfbdb190620de236b4f5a4b8dc0119020ae929696caad127c6e" +
                        "973062ffb1f7bdbf4e357ea40bf8b884603e5f071215eeb0669dd619ce8179a9" +
                        "b638c7f7c5942be857348eb1e7a0bbdf28bf8823647763bf98a01ea7ecbe5580" +
                        "6a8236791fbeee2defd0f8b44934111a",
                    112,
                )
                val expectedSigDet = decodeHexClean(
                    "d4d610a8f24f02cc78acf029128a09ee1422f9d1d3a2b6590c66557cb3691510" +
                        "ca552332fb9b5162b7c16741f8854f6964aed4e41d98e2a42f76a6e7daf15ce1" +
                        "51d888afd304d78bc110e2eef0831765685b495505db2a542507d273dc7358ed" +
                        "7592a071ae280213a6adc2bf86e24300",
                    112,
                )

                assertContentEquals(expectedSk, child.secretKeyBytes())
                assertContentEquals(expectedCc, child.chainCode().toBytes())
                assertContentEquals(expectedPk, childXpub.publicKeyBytes())
                assertContentEquals(expectedCc, childXpub.chainCode().toBytes())

                val sigHedged = child.signHedged(digest, ByteArray(32) { 0xA5.toByte() })
                val sigDet = child.signDeterministic(digest)
                val sigZeroAux = child.signHedged(digest, ByteArray(32))

                assertContentEquals(expectedSigHedged, sigHedged.toBytes())
                assertContentEquals(expectedSigDet, sigDet.toBytes())
                assertEquals(sigDet, sigZeroAux)

                childXpub.verify(digest, sigHedged)
                childXpub.verify(digest, sigDet)
            }
        }
    }

    @Test
    fun schnorrDeterminismHedgingAndKeypairRoundtrip() {
        SecretKey.fromBytes(deterministicSkBytes(37, 13, 0x2a)).use { sk ->
            Keypair.fromSecretKey(sk).use { kp ->
                kp.secretKey().use { kpSk -> assertEquals(sk, kpSk) }
                assertEquals(sk.publicKey(), kp.publicKey())

                val digest = fillPattern(32, 29, 7)
                val auxA = fillPattern(32, 17, 5)
                val auxB = fillPattern(32, 89, 23)

                val sDet1 = sign(sk, digest, null)
                val sDet2 = kp.signDeterministic(digest)
                val sZero = kp.signHedged(digest, ByteArray(32))
                assertEquals(sDet1, sDet2)
                assertEquals(sDet1, sZero)

                val sA1 = kp.signHedged(digest, auxA)
                val sA2 = sk.sign(digest, auxA)
                val sB = kp.signHedged(digest, auxB)
                assertEquals(sA1, sA2)
                assertNotEquals(sDet1, sA1)
                assertNotEquals(sDet1, sB)
                assertNotEquals(sA1, sB)
                assertFalse(sA1.rBytes().contentEquals(sB.rBytes()))

                for (sig in listOf(sDet1, sA1, sB)) {
                    kp.verify(digest, sig)
                    verify(kp.publicKey(), digest, sig)
                    verifyRaw(kp.publicKey().toBytes(), digest, sig.toBytes())
                    Schnorr448.verify(kp.publicKey(), digest, sig)
                    Schnorr448.verifyRaw(kp.publicKey().toBytes(), digest, sig.toBytes())
                }
            }
        }
    }

    @Test
    fun schnorrBoundaryKeysMalleabilityAndBitFlips() {
        val digest = fillPattern(32, 41, 9)
        val aux = fillPattern(32, 53, 11)

        for (badSk in listOf(
            ByteArray(56),
            scalarL(),
            scalarLPlus1(),
            scalarPow446(),
            ByteArray(56) { 0xFF.toByte() },
        )) {
            assertFailsWith<Schnorr448Exception.InvalidSecretKey> {
                SecretKey.fromBytes(badSk)
            }
        }

        val oneBytes = ByteArray(56).also { it[0] = 1 }
        for (extremeSkBytes in listOf(oneBytes, scalarLMinus1())) {
            SecretKey.fromBytes(extremeSkBytes).use { sk ->
                val pk = sk.publicKey()
                val sigD = sk.signDeterministic(digest)
                val sigH = sk.signHedged(digest, aux)
                pk.verify(digest, sigD)
                pk.verify(digest, sigH)
            }
        }

        SecretKey.fromBytes(deterministicSkBytes(71, 19, 0x2e)).use { sk ->
            val pk = sk.publicKey()
            val otherPk = SecretKey.fromBytes(deterministicSkBytes(89, 47, 0x2c)).use { it.publicKey() }
            val sig = sk.signHedged(digest, aux)

            val genNegLsb = Element.generator().toBytes().also { it[0] = (it[0].toInt() or 1).toByte() }
            for (badPk in listOf(
                ByteArray(56),
                fieldP(),
                fieldPPlus1(),
                ByteArray(56) { 0xFF.toByte() },
                invalidElemNonCanonical(),
                invalidElemNegativeLsb(),
                genNegLsb,
                invalidElemNonSquare(),
            )) {
                assertFailsWith<Schnorr448Exception.InvalidPublicKey> {
                    PublicKey.fromBytes(badPk)
                }
                assertFailsWith<Schnorr448Exception.InvalidPublicKey> {
                    verifyRaw(badPk, digest, sig.toBytes())
                }
            }

            val rNegLsb = sig.rBytes().also { it[0] = (it[0].toInt() or 1).toByte() }
            for (badR in listOf(
                fieldP(),
                fieldPPlus1(),
                ByteArray(56) { 0xFF.toByte() },
                invalidElemNonCanonical(),
                invalidElemNegativeLsb(),
                rNegLsb,
                invalidElemNonSquare(),
            )) {
                assertFailsWith<Schnorr448Exception.InvalidSignature> {
                    Signature.fromComponents(badR, sig.sBytes())
                }
                val raw = sig.toBytes()
                badR.copyInto(raw, 0)
                assertFailsWith<Schnorr448Exception.InvalidSignature> {
                    verifyRaw(pk.toBytes(), digest, raw)
                }
            }

            val sPlusL = addBytes56(sig.sBytes(), scalarL())
            for (badS in listOf(
                scalarL(),
                scalarLPlus1(),
                sPlusL,
                scalarPow446(),
                ByteArray(56) { 0xFF.toByte() },
            )) {
                assertFailsWith<Schnorr448Exception.InvalidSignature> {
                    Signature.fromComponents(sig.rBytes(), badS)
                }
                val raw = sig.toBytes()
                badS.copyInto(raw, 56)
                assertFailsWith<Schnorr448Exception.InvalidSignature> {
                    verifyRaw(pk.toBytes(), digest, raw)
                }
            }

            val negS = sig.sScalar().use { s -> (-s).use { it.toBytes() } }
            val negSSig = Signature.fromComponents(sig.rBytes(), negS)
            assertFailsWith<Schnorr448Exception.VerificationFailed> {
                pk.verify(digest, negSSig)
            }
            assertFailsWith<Schnorr448Exception.VerificationFailed> {
                otherPk.verify(digest, sig)
            }

            // Single-bit flips across pk, digest, R, and s.
            for (i in 0 until 56) {
                val flippedPk = pk.toBytes()
                flippedPk[i] = (flippedPk[i].toInt() xor (1 shl (i and 7))).toByte()
                val pkValid = runCatching { PublicKey.fromBytes(flippedPk) }.isSuccess
                val expected = if (pkValid) {
                    Schnorr448Exception.VerificationFailed()
                } else {
                    Schnorr448Exception.InvalidPublicKey()
                }
                val actual = assertFailsWith<Schnorr448Exception> {
                    verifyRaw(flippedPk, digest, sig.toBytes())
                }
                assertEquals(expected, actual)
            }

            for (i in 0 until 32) {
                val flippedDigest = digest.copyOf()
                flippedDigest[i] = (flippedDigest[i].toInt() xor (1 shl (i and 7))).toByte()
                assertFailsWith<Schnorr448Exception.VerificationFailed> {
                    pk.verify(flippedDigest, sig)
                }
            }

            for (i in 0 until 112) {
                val flippedSig = sig.toBytes()
                flippedSig[i] = (flippedSig[i].toInt() xor (1 shl (i and 7))).toByte()
                val sigValid = runCatching { Signature.fromBytes(flippedSig) }.isSuccess
                val expected = if (sigValid) {
                    Schnorr448Exception.VerificationFailed()
                } else {
                    Schnorr448Exception.InvalidSignature()
                }
                val actual = assertFailsWith<Schnorr448Exception> {
                    verifyRaw(pk.toBytes(), digest, flippedSig)
                }
                assertEquals(expected, actual)
            }
        }
    }

    @Test
    fun bip32SeedBoundsChildIndexParsingAndHomomorphism() {
        val seed = fillPattern(128, 67, 13)
        for (shortLen in listOf(0, 1, 15)) {
            assertFailsWith<Schnorr448Exception.InvalidSeed> {
                masterFromSeed(seed.copyOfRange(0, shortLen))
            }
        }

        val m16 = masterFromSeed(seed.copyOfRange(0, 16))
        val m32 = masterFromSeed(seed.copyOfRange(0, 32))
        val m64 = masterFromSeed(seed.copyOfRange(0, 64))
        val m128 = masterFromSeed(seed.copyOfRange(0, 128))
        try {
            assertNotEquals(m16, m32)
            assertNotEquals(m32, m64)
            assertNotEquals(m64, m128)

            assertFailsWith<Schnorr448Exception.InvalidChildIndex> { ChildIndex.normal(HARDENED_BIT) }
            assertFailsWith<Schnorr448Exception.InvalidChildIndex> { ChildIndex.hardened(HARDENED_BIT) }
            assertFailsWith<Schnorr448Exception.InvalidChildIndex> { ChildIndex.normal(-1) }
            assertFailsWith<Schnorr448Exception.InvalidChildIndex> { ChildIndex.hardened(-1) }

            val h44 = ChildIndex.hardened(44)
            assertTrue(h44.isHardened())
            assertFalse(h44.isNormal())
            assertEquals(44u, h44.index())
            assertEquals(HARDENED_BIT or 44u, h44.toRaw())
            assertEquals("44'", h44.toString())
            assertEquals(h44, ChildIndex.parse("44'"))
            assertEquals(h44, ChildIndex.parse("44h"))
            assertEquals(h44, ChildIndex.parse("44H"))

            val n7 = ChildIndex.normal(7)
            assertTrue(n7.isNormal())
            assertFalse(n7.isHardened())
            assertEquals(7u, n7.index())
            assertEquals("7", n7.toString())
            assertEquals(n7, ChildIndex.parse("7"))

            for (badIdx in listOf("", "'", "h", "+7", "-1", "2147483648", "2147483648'", "44x")) {
                assertFailsWith<Schnorr448Exception.InvalidChildIndex> {
                    ChildIndex.parse(badIdx)
                }
            }

            m64.derivePathStr("m/44'/0'/0'").use { acctXprv ->
                m64.derivePath(listOf(HARDENED_BIT or 44u, HARDENED_BIT, HARDENED_BIT)).use { acctXprvIter ->
                    assertEquals(acctXprv, acctXprvIter)
                }
                m64.derivePathStr("m").use { mSelf -> assertEquals(m64, mSelf) }

                val acctXpub: Xpub = toExtendedPublic(acctXprv)
                assertEquals(acctXpub, acctXpub.derivePathStr("M"))
                assertFailsWith<Schnorr448Exception.HardenedPublicDerivation> {
                    deriveChildPublic(acctXpub, HARDENED_BIT)
                }
                assertFailsWith<Schnorr448Exception.HardenedPublicDerivation> {
                    acctXpub.derivePathStr("0'/7")
                }

                for (badPath in listOf("", "m/", "M/", "m//0", "0/7/", "/0/7")) {
                    assertFailsWith<Schnorr448Exception.InvalidChildIndex> {
                        acctXprv.derivePathStr(badPath)
                    }
                    assertFailsWith<Schnorr448Exception.InvalidChildIndex> {
                        acctXpub.derivePathStr(badPath)
                    }
                }

                acctXprv.derivePathStr("0/7/42").use { leafXprv1 ->
                    m64.derivePathStr("m/44'/0'/0'/0/7/42").use { leafXprv2 ->
                        val leafXpub1 = acctXpub.derivePathStr("0/7/42")
                        val leafXpub2 = acctXpub.derivePathStr("M/0/7/42")
                        val leafXpub3 = acctXpub.derivePath(listOf(0u, 7u, 42u))

                        assertEquals(leafXprv1, leafXprv2)
                        assertEquals(leafXpub1, leafXprv1.toExtendedPublic())
                        assertEquals(leafXpub1, leafXpub2)
                        assertEquals(leafXpub1, leafXpub3)
                    }
                }

                val maxNorm = HARDENED_BIT - 1u
                deriveChildSecret(acctXprv, maxNorm).use { maxPrv ->
                    val maxPub = deriveChildPublic(acctXpub, maxNorm)
                    assertEquals(maxPub, maxPrv.toExtendedPublic())
                }
            }
        } finally {
            m16.close()
            m32.close()
            m64.close()
            m128.close()
        }
    }

    @Test
    fun homomorphicTweakingAndCancellation() {
        SecretKey.fromBytes(deterministicSkBytes(43, 17, 0x2d)).use { sk ->
            val pk = sk.publicKey()

            Tweak.zero().use { zeroTweak ->
                sk.tweakAdd(zeroTweak).use { assertEquals(sk, it) }
                assertEquals(pk, pk.tweakAdd(zeroTweak))
            }

            val wide = fillPattern(112, 73, 19)
            Tweak.fromWideBytes(wide).use { tweak ->
                sk.tweakAdd(tweak).use { tweakedSk ->
                    val tweakedPk = pk.tweakAdd(tweak)
                    assertEquals(tweakedPk, tweakedSk.publicKey())

                    val digest = fillPattern(32, 19, 3)
                    val sig = tweakedSk.signDeterministic(digest)
                    tweakedPk.verify(digest, sig)
                }
            }

            val cancelTweak = sk.toScalar().use { s -> (-s).use { neg -> Tweak.fromScalar(neg) } }
            cancelTweak.use { ct ->
                assertFailsWith<Schnorr448Exception.DerivationFailed> {
                    sk.tweakAdd(ct)
                }
                assertFailsWith<Schnorr448Exception.DerivationFailed> {
                    pk.tweakAdd(ct)
                }
            }

            assertFailsWith<Schnorr448Exception.InvalidTweak> {
                Tweak.fromBytes(scalarL())
            }
        }
    }

    @Test
    fun decaf448ScalarAndElementGroupLaws() {
        Scalar.fromWideBytes(fillPattern(112, 31, 7)).use { a ->
            Scalar.fromWideBytes(fillPattern(112, 59, 13)).use { b ->
                val g = Element.generator()
                val id = Element.identity()

                assertTrue(id.isIdentity())
                assertFalse(g.isIdentity())
                assertFailsWith<Schnorr448Exception.InvalidPublicKey> {
                    PublicKey.tryFromElement(id)
                }
                assertEquals(g, PublicKey.tryFromElement(g).toElement())

                Scalar.zero().use { z -> assertEquals(id, Element.scalarMulBase(z)) }
                Scalar.one().use { one -> assertEquals(g, Element.scalarMulBase(one)) }

                val ag = Element.scalarMulBase(a)
                val bg = Element.scalarMulBase(b)
                (a + b).use { sum -> assertEquals(ag + bg, Element.scalarMulBase(sum)) }
                (a - b).use { diff -> assertEquals(ag - bg, Element.scalarMulBase(diff)) }
                (-a).use { neg -> assertEquals(-ag, Element.scalarMulBase(neg)) }
                (a * b).use { prod -> assertEquals(bg * a, Element.scalarMulBase(prod)) }

                Scalar.fromBytes(scalarLMinus1()).use { lm1 ->
                    Scalar.one().use { one ->
                        (lm1 + one).use { zeroSum -> assertTrue(zeroSum.isZero()) }
                    }
                }
            }
        }
    }

    @Test
    fun serializationHexFormattingAndSecretRedaction() {
        val seed = fillPattern(32, 97, 29)
        ExtendedSecretKey.masterFromSeed(seed).use { xprv ->
            val xpub = xprv.toExtendedPublic()
            xprv.secretKey().use { sk ->
                val pk = xpub.publicKey()
                val cc = xpub.chainCode()
                sk.keypair().use { kp ->
                    val sig = sk.signDeterministic(ByteArray(32) { 0x55 })
                    Scalar.one().use { one ->
                        Tweak.fromScalar(one).use { tweak ->
                            sk.toScalar().use { skScalar ->
                                for (dbg in listOf(
                                    sk.toString(),
                                    xprv.toString(),
                                    kp.toString(),
                                    tweak.toString(),
                                    skScalar.toString(),
                                )) {
                                    assertTrue(dbg.contains("[REDACTED]"), "Unredacted secret string: $dbg")
                                }
                            }
                        }
                    }

                    val pkHex = pk.toString()
                    val pkUpper = pk.toHexUpper()
                    assertEquals(PUBLIC_KEY_LEN * 2, pkHex.length)
                    assertEquals(pk, PublicKey.fromHex(pkHex))
                    assertEquals(pk, PublicKey.fromHex(pkUpper))

                    val sigHex = sig.toString()
                    val sigUpper = sig.toHexUpper()
                    assertEquals(SIGNATURE_LEN * 2, sigHex.length)
                    assertEquals(sig, Signature.fromHex(sigHex))
                    assertEquals(sig, Signature.fromHex(sigUpper))

                    val ccHex = cc.toString()
                    assertEquals(CHAIN_CODE_LEN * 2, ccHex.length)
                    assertEquals(cc, ChainCode.fromHex(ccHex))

                    val xpubHex = xpub.toString()
                    val xpubUpper = xpub.toHexUpper()
                    assertEquals(EXTENDED_KEY_LEN * 2, xpubHex.length)
                    assertEquals(xpub, ExtendedPublicKey.fromHex(xpubHex))
                    assertEquals(xpub, ExtendedPublicKey.fromHex(xpubUpper))

                    SecretKey.fromBytes(sk.toBytes()).use { assertEquals(sk, it) }
                    ExtendedSecretKey.fromBytes(xprv.toBytes()).use { assertEquals(xprv, it) }
                    assertEquals(xpub, ExtendedPublicKey.fromBytes(xpub.toBytes()))
                    assertEquals(sig, Signature.fromBytes(sig.toBytes()))

                    assertEquals(
                        Schnorr448Exception.InvalidLength(SECRET_KEY_LEN, 55),
                        assertFailsWith<Schnorr448Exception.InvalidLength> { SecretKey.fromBytes(ByteArray(55) { 1 }) },
                    )
                    assertEquals(
                        Schnorr448Exception.InvalidLength(PUBLIC_KEY_LEN, 57),
                        assertFailsWith<Schnorr448Exception.InvalidLength> { PublicKey.fromBytes(ByteArray(57) { 1 }) },
                    )
                    assertEquals(
                        Schnorr448Exception.InvalidLength(SIGNATURE_LEN, 111),
                        assertFailsWith<Schnorr448Exception.InvalidLength> { Signature.fromBytes(ByteArray(111)) },
                    )
                    assertEquals(
                        Schnorr448Exception.InvalidLength(TWEAK_LEN, 10),
                        assertFailsWith<Schnorr448Exception.InvalidLength> { Tweak.fromBytes(ByteArray(10)) },
                    )
                    assertFailsWith<Schnorr448Exception.InvalidHex> { PublicKey.fromHex("deadbeef") }
                    assertFailsWith<Schnorr448Exception.InvalidHex> {
                        SecretKey.fromHex("zz".repeat(SECRET_KEY_LEN))
                    }

                    val secretBuf = ByteArray(64) { 0xAA.toByte() }
                    zeroize(secretBuf)
                    assertContentEquals(ByteArray(64), secretBuf)
                    zeroize(ByteArray(0))
                }
            }
        }

        // Verify AutoCloseable.close() wipes SecretKey bytes.
        val skToClose = SecretKey.fromBytes(deterministicSkBytes(31, 5, 0x11))
        skToClose.close()
        assertContentEquals(ByteArray(56), skToClose.toBytes())
    }
}

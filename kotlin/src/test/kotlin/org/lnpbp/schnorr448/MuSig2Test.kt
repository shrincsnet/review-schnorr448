package org.lnpbp.schnorr448

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.util.Arrays
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class MuSig2Test {
    private fun makeSigners(count: Int, tag: Int): MutableList<Pair<SecretKey, PublicKey>> {
        val list = ArrayList<Pair<SecretKey, PublicKey>>(count)
        for (i in 0 until count) {
            val seed = ByteArray(32) { j ->
                ((j * 37 + i * 13 + tag) and 0xFF).toByte()
            }
            val sk = ExtendedSecretKey.masterFromSeed(seed).use { it.secretKey() }
            val pk = sk.publicKey()
            list.add(sk to pk)
        }
        return list
    }

    private fun fillPattern(len: Int, mul: Int, bias: Int): ByteArray =
        ByteArray(len) { i -> ((i * mul + bias) and 0xFF).toByte() }

    private fun runStandardSession(
        signers: List<Pair<SecretKey, PublicKey>>,
        ctx: KeyAggContext,
        digest: ByteArray,
        sessionTag: Int,
    ): Signature {
        val secnonces = ArrayList<SecNonce>(signers.size)
        val pubnonces = ArrayList<PubNonce>(signers.size)
        for ((i, pair) in signers.withIndex()) {
            val (sk, pk) = pair
            val rand = fillPattern(32, (23 + i) and 0xFF, sessionTag)
            val (sn, pn) = nonceGen(
                rand,
                pk,
                NonceGenOptions(
                    seckey = sk,
                    aggPubkey = ctx.aggregatePublicKey(),
                    digest = digest,
                    extraIn = byteArrayOf(sessionTag.toByte(), i.toByte()),
                ),
            )
            secnonces.add(sn)
            pubnonces.add(pn)
        }

        val aggnonce = nonceAgg(pubnonces)
        val session = Session.init(ctx, aggnonce, digest)

        val psigs = ArrayList<PartialSignature>(signers.size)
        for (i in signers.indices) {
            val (sk, pk) = signers[i]
            val sn = secnonces[i]
            val pn = pubnonces[i]
            val psig = session.partialSign(sn, sk)
            session.partialVerify(psig, pn, pk)
            psigs.add(psig)
        }

        val sig = session.aggregatePartialSigs(psigs)
        verify(ctx.aggregatePublicKey(), digest, sig)
        return sig
    }

    @Test
    fun unitTwoOfTwoRoundtripAndSecnonceRedaction() {
        val sk0 = ExtendedSecretKey.masterFromSeed(
            "unit-musig2-signer-0-seed-0001".toByteArray(StandardCharsets.US_ASCII),
        ).use { it.secretKey() }
        val sk1 = ExtendedSecretKey.masterFromSeed(
            "unit-musig2-signer-1-seed-0002".toByteArray(StandardCharsets.US_ASCII),
        ).use { it.secretKey() }
        try {
            val pks = arrayOf(sk0.publicKey(), sk1.publicKey())
            val ctx = KeyAggContext.aggregate(pks)
            val digest = ByteArray(32) { 0x5A }

            val (sn0, pn0) = nonceGen(
                ByteArray(32) { 0x11 },
                pks[0],
                NonceGenOptions(
                    seckey = sk0,
                    aggPubkey = ctx.aggregatePublicKey(),
                    digest = digest,
                    extraIn = "unit".toByteArray(StandardCharsets.US_ASCII),
                ),
            )
            assertEquals(pks[0], sn0.publicKey())
            assertEquals("SecNonce([REDACTED])", sn0.toString())

            val (sn1, pn1) = counterNonceGen(
                1uL,
                sk1,
                pks[1],
                ctx.aggregatePublicKey(),
                digest,
                null,
            )

            val aggnonce = nonceAgg(arrayOf(pn0, pn1))
            val session = ctx.startSession(aggnonce, digest)

            val psig0 = session.partialSign(sn0, sk0)
            val psig1 = session.partialSign(sn1, sk1)
            session.partialVerify(psig0, pn0, pks[0])
            session.partialVerify(psig1, pn1, pks[1])

            val sig = session.aggregatePartialSigs(arrayOf(psig0, psig1))
            verify(ctx.aggregatePublicKey(), digest, sig)
        } finally {
            sk0.close()
            sk1.close()
        }
    }

    @Test
    fun musig2NOfNFlowsAndKeySorting() {
        val digest = fillPattern(32, 41, 7)

        for (n in listOf(1, 2, 3, 5)) {
            val signers = makeSigners(n, n * 11)
            try {
                val pks = signers.map { it.second }.toMutableList()
                sortPubkeys(pks)
                for (i in 0 until pks.size - 1) {
                    assertTrue(Arrays.compareUnsigned(pks[i].toBytes(), pks[i + 1].toBytes()) <= 0)
                }

                signers.sortWith { a, b -> Arrays.compareUnsigned(a.second.toBytes(), b.second.toBytes()) }
                val ctx = keyAgg(pks)
                runStandardSession(signers, ctx, digest, n)

                val revPks = pks.reversed().toMutableList()
                if (n >= 2) {
                    val ctxRev = keyAgg(revPks)
                    assertNotEquals(ctx.aggregatePublicKey(), ctxRev.aggregatePublicKey())
                }
                sortPubkeys(revPks)
                assertEquals(ctx, keyAgg(revPks))

                // Also verify Array<PublicKey> overload of sortPubkeys.
                val arrPks = pks.reversed().toTypedArray()
                sortPubkeys(arrPks)
                assertEquals(ctx, keyAgg(arrPks))
            } finally {
                signers.forEach { it.first.close() }
            }
        }
    }

    @Test
    fun musig2Bip32WatchOnlyAggregateKeyTweaking() {
        val signers = makeSigners(3, 0x31)
        try {
            signers.sortWith { a, b -> Arrays.compareUnsigned(a.second.toBytes(), b.second.toBytes()) }
            val pks = signers.map { it.second }

            val ctx0 = KeyAggContext.aggregate(pks)
            Tweak.zero().use { z ->
                ctx0.tweakAcc().use { tacc -> assertEquals(z, tacc) }
            }

            val sharedCc = ChainCode.fromBytes(fillPattern(32, 53, 19))
            val xpub0 = ExtendedPublicKey.fromParts(ctx0.aggregatePublicKey(), sharedCc)

            assertFailsWith<Schnorr448Exception.HardenedPublicDerivation> {
                xpub0.deriveChildWithTweak(HARDENED_BIT)
            }
            assertFailsWith<Schnorr448Exception.HardenedPublicDerivation> {
                deriveChildPublicWithTweak(xpub0, ChildIndex.hardened(0))
            }

            var curXpub = xpub0
            var curCtx = ctx0
            val levelXpubs = ArrayList<ExtendedPublicKey>()
            for (idx in listOf(0u, 7u, 42u)) {
                val plainChild = curXpub.deriveChild(idx)
                val (childXpub, tweak) = deriveChildPublicWithTweak(curXpub, idx)
                tweak.use { tw ->
                    assertEquals(plainChild, childXpub)
                    assertEquals(childXpub.publicKey(), curXpub.publicKey().tweakAdd(tw))

                    curCtx = curCtx.applyTweak(tw)
                    assertEquals(childXpub.publicKey(), curCtx.aggregatePublicKey())
                }
                curXpub = childXpub
                levelXpubs.add(curXpub)
            }

            val digest = fillPattern(32, 73, 5)
            val sig = runStandardSession(signers, curCtx, digest, 0x99)

            curXpub.verify(digest, sig)
            assertFailsWith<Schnorr448Exception.VerificationFailed> { xpub0.verify(digest, sig) }
            assertFailsWith<Schnorr448Exception.VerificationFailed> { levelXpubs[0].verify(digest, sig) }
            assertFailsWith<Schnorr448Exception.VerificationFailed> { levelXpubs[1].verify(digest, sig) }
            val sibling = levelXpubs[1].deriveChild(43u)
            assertFailsWith<Schnorr448Exception.VerificationFailed> { sibling.verify(digest, sig) }
        } finally {
            signers.forEach { it.first.close() }
        }
    }

    @Test
    fun musig2DuplicatePublicKeysTweakedAndUntweaked() {
        val base = makeSigners(2, 0x61)
        try {
            val digest = fillPattern(32, 29, 3)
            Tweak.fromWideBytes(fillPattern(112, 67, 17)).use { tweak ->
                val cases = listOf(
                    listOf(base[0], base[0], base[1]),
                    listOf(base[0], base[1], base[1]),
                    listOf(base[0], base[0]),
                )
                for ((idx, signers) in cases.withIndex()) {
                    val pks = signers.map { it.second }
                    val ctx = KeyAggContext.aggregate(pks)
                    runStandardSession(signers, ctx, digest, idx + 1)

                    val tweaked = ctx.applyTweak(tweak)
                    runStandardSession(signers, tweaked, digest, idx + 10)
                }
            }
        } finally {
            base.forEach { it.first.close() }
        }
    }

    @Test
    fun musig2CounterNonceGenAndDeterministicSign() {
        val signers = makeSigners(3, 0x77)
        try {
            signers.sortWith { a, b -> Arrays.compareUnsigned(a.second.toBytes(), b.second.toBytes()) }
            val pks = signers.map { it.second }
            val ctx = KeyAggContext.aggregate(pks)
            val digest = fillPattern(32, 83, 11)

            val ctr: ULong = 0x0102_0304_0506_0708uL
            val expectedRand = ByteArray(32)
            ByteBuffer.wrap(expectedRand, 24, 8).order(ByteOrder.BIG_ENDIAN).putLong(ctr.toLong())

            val extraCtr = "ctr".toByteArray(StandardCharsets.US_ASCII)
            val (snCtr, pnCtr) = counterNonceGen(
                ctr,
                signers[0].first,
                signers[0].second,
                ctx.aggregatePublicKey(),
                digest,
                extraCtr,
            )
            val (snRef, pnRef) = nonceGen(
                expectedRand,
                signers[0].second,
                NonceGenOptions(
                    seckey = signers[0].first,
                    aggPubkey = ctx.aggregatePublicKey(),
                    digest = digest,
                    extraIn = extraCtr,
                ),
            )
            assertEquals(pnRef, pnCtr)
            snRef.close()

            val (sn1, pn1) = counterNonceGen(
                ctr + 1uL,
                signers[1].first,
                signers[1].second,
                ctx.aggregatePublicKey(),
                digest,
                null,
            )
            assertNotEquals(pnCtr, pn1)

            val aggOther = nonceAgg(listOf(pnCtr, pn1))

            val (pn2Null, psig2Null) = deterministicSign(signers[2].first, aggOther, pks, emptyList(), digest, null)
            val (pn2Zero, psig2Zero) = deterministicSign(signers[2].first, aggOther, pks, emptyList(), digest, ByteArray(32))
            assertEquals(pn2Zero, pn2Null)
            assertEquals(psig2Zero, psig2Null)

            val aux = fillPattern(32, 59, 9)
            val (pn2Hedged, psig2Hedged) = deterministicSign(signers[2].first, aggOther, pks, emptyList(), digest, aux)
            assertNotEquals(pn2Null, pn2Hedged)

            assertFailsWith<Schnorr448Exception.InvalidSignerCount> {
                deterministicSign(signers[2].first, aggOther, emptyList(), emptyList(), digest, null)
            }
            assertFailsWith<Schnorr448Exception.InvalidSecretKey> {
                deterministicSign(signers[2].first, aggOther, pks.subList(0, 2), emptyList(), digest, null)
            }

            val aggnonce = nonceAgg(listOf(pnCtr, pn1, pn2Hedged))
            val session = ctx.startSession(aggnonce, digest)
            val psig0 = session.partialSign(snCtr, signers[0].first)
            val psig1 = session.partialSign(sn1, signers[1].first)

            session.partialVerify(psig0, pnCtr, signers[0].second)
            session.partialVerify(psig1, pn1, signers[1].second)
            session.partialVerify(psig2Hedged, pn2Hedged, signers[2].second)

            val sig = session.aggregatePartialSigs(listOf(psig0, psig1, psig2Hedged))
            verify(ctx.aggregatePublicKey(), digest, sig)

            // Single-signer deterministicSign accepts all-zero identity AggNonce (`cpoint_ext`) and tweaks.
            Tweak.fromWideBytes(fillPattern(112, 43, 7)).use { tw ->
                val singleCtx = KeyAggContext.aggregate(listOf(signers[0].second)).applyTweak(tw)
                val idAgg = AggNonce.fromBytes(ByteArray(AGGNONCE_LEN))
                val (pnSingle, psigSingle) = deterministicSign(
                    signers[0].first,
                    idAgg,
                    listOf(signers[0].second),
                    listOf(tw),
                    digest,
                    null,
                )
                val singleAgg = nonceAgg(listOf(pnSingle))
                val singleSession = singleCtx.startSession(singleAgg, digest)
                singleSession.partialVerify(psigSingle, pnSingle, signers[0].second)
                val singleSig = singleSession.aggregatePartialSigs(listOf(psigSingle))
                verify(singleCtx.aggregatePublicKey(), digest, singleSig)
            }
        } finally {
            signers.forEach { it.first.close() }
        }
    }

    @Test
    fun musig2IdentifiableAbortsKeyBindingAndInfinityFallback() {
        val signers = makeSigners(2, 0x45)
        try {
            val pks = listOf(signers[0].second, signers[1].second)
            val ctx = KeyAggContext.aggregate(pks)
            val digest = fillPattern(32, 97, 1)

            val (sn0, pn0) = nonceGen(ByteArray(32) { 0x10 }, pks[0])
            val (sn1, pn1) = nonceGen(ByteArray(32) { 0x20 }, pks[1])
            val aggnonce = nonceAgg(listOf(pn0, pn1))
            val session = ctx.startSession(aggnonce, digest)

            val (snWrong, _) = nonceGen(ByteArray(32) { 0x30 }, pks[0])
            assertFailsWith<Schnorr448Exception.InvalidNonce> {
                session.partialSign(snWrong, signers[1].first)
            }

            val psig0 = session.partialSign(sn0, signers[0].first)
            val psig1 = session.partialSign(sn1, signers[1].first)

            val badS = Scalar.fromBytes(psig0.toBytes()).use { s ->
                Scalar.one().use { one -> (s + one).use { it.toBytes() } }
            }
            val badPsig0 = PartialSignature.fromBytes(badS)
            assertFailsWith<Schnorr448Exception.VerificationFailed> {
                session.partialVerify(badPsig0, pn0, pks[0])
            }
            assertFailsWith<Schnorr448Exception.VerificationFailed> {
                session.partialVerify(psig0, pn1, pks[0])
            }
            assertFailsWith<Schnorr448Exception.VerificationFailed> {
                session.partialVerify(psig0, pn0, pks[1])
            }
            session.partialVerify(psig1, pn1, pks[1])

            val otherDigest = ByteArray(32) { 0xEE.toByte() }
            val otherSession = ctx.startSession(aggnonce, otherDigest)
            assertFailsWith<Schnorr448Exception.VerificationFailed> {
                otherSession.partialVerify(psig0, pn0, pks[0])
            }

            val pn0Bytes = pn0.toBytes()
            val r1 = Element.fromBytes(pn0Bytes.copyOfRange(0, 56))
            val r2 = Element.fromBytes(pn0Bytes.copyOfRange(56, 112))
            val negPnBytes = ByteArray(PUBNONCE_LEN)
            (-r1).toBytes().copyInto(negPnBytes, 0)
            (-r2).toBytes().copyInto(negPnBytes, 56)
            val negPn0 = PubNonce.fromBytes(negPnBytes)

            val cancelledAgg = nonceAgg(listOf(pn0, negPn0))
            assertContentEquals(ByteArray(AGGNONCE_LEN), cancelledAgg.toBytes())
            val infSession = ctx.startSession(cancelledAgg, digest)
            assertContentEquals(Element.generator().toBytes(), infSession.finalNonce().toBytes())
        } finally {
            signers.forEach { it.first.close() }
        }
    }

    @Test
    fun musig2ValidationSerializationAndEdgeCases() {
        val signers = makeSigners(2, 0x88)
        try {
            val pks = listOf(signers[0].second, signers[1].second)
            val ctx = KeyAggContext.aggregate(pks)

            assertFailsWith<Schnorr448Exception.InvalidSignerCount> { sortPubkeys(mutableListOf()) }
            assertFailsWith<Schnorr448Exception.InvalidSignerCount> { sortPubkeys(emptyArray()) }
            assertFailsWith<Schnorr448Exception.InvalidSignerCount> { keyAgg(emptyList()) }
            assertFailsWith<Schnorr448Exception.InvalidSignerCount> { nonceAgg(emptyList()) }

            val idAgg = AggNonce.fromBytes(ByteArray(AGGNONCE_LEN))
            val session = ctx.startSession(idAgg, ByteArray(32) { 0x12 })
            assertFailsWith<Schnorr448Exception.InvalidSignerCount> {
                session.aggregatePartialSigs(emptyList())
            }

            assertFailsWith<Schnorr448Exception.InvalidNonce> {
                PubNonce.fromBytes(ByteArray(PUBNONCE_LEN))
            }
            assertContentEquals(ByteArray(AGGNONCE_LEN), AggNonce.fromBytes(ByteArray(AGGNONCE_LEN)).toBytes())

            assertFailsWith<Schnorr448Exception.InvalidNonce> {
                AggNonce.fromBytes(ByteArray(AGGNONCE_LEN) { 0xFF.toByte() })
            }
            assertFailsWith<Schnorr448Exception.InvalidPartialSig> {
                PartialSignature.fromBytes(ByteArray(PARTIAL_SIG_LEN) { 0xFF.toByte() })
            }

            val singleCtx = KeyAggContext.aggregate(listOf(signers[0].second))
            val ctxBytes = singleCtx.toBytes()
            signers[0].second.toBytes().copyInto(ctxBytes, 0)
            val customCtx = KeyAggContext.fromBytes(ctxBytes)
            val cancelTweak = signers[0].first.toScalar().use { s -> (-s).use { Tweak.fromScalar(it) } }
            cancelTweak.use { ct ->
                assertFailsWith<Schnorr448Exception.DerivationFailed> {
                    customCtx.applyTweak(ct)
                }
            }

            val roundtrip = KeyAggContext.fromBytes(ctx.toBytes())
            assertEquals(ctx, roundtrip)

            val badCtxBytes = ctx.toBytes().also { it.fill(0, 0, 56) }
            assertFailsWith<Schnorr448Exception.InvalidContext> {
                KeyAggContext.fromBytes(badCtxBytes)
            }
            val badSecondBytes = ctx.toBytes().also { it.fill(0xFF.toByte(), 144, 200) }
            assertFailsWith<Schnorr448Exception.InvalidContext> {
                KeyAggContext.fromBytes(badSecondBytes)
            }
            assertEquals(
                Schnorr448Exception.InvalidLength(KEYAGG_CTX_LEN, 10),
                assertFailsWith<Schnorr448Exception.InvalidLength> { KeyAggContext.fromBytes(ByteArray(10)) },
            )

            val (sn, pn) = nonceGen(ByteArray(32) { 0x44 }, pks[0])
            val pnHex = pn.toString()
            assertEquals(pn, PubNonce.fromHex(pnHex))
            val an = nonceAgg(listOf(pn))
            assertEquals(an, AggNonce.fromHex(an.toString()))
            val ses = ctx.startSession(an, ByteArray(32) { 0x99.toByte() })
            val psig = ses.partialSign(sn, signers[0].first)
            assertEquals(psig, PartialSignature.fromHex(psig.toString()))
        } finally {
            signers.forEach { it.first.close() }
        }
    }

    @Test
    fun secNonceSingleUseConsumptionAndCloseSafety() {
        val signers = makeSigners(2, 0xAB)
        try {
            val pks = listOf(signers[0].second, signers[1].second)
            val ctx = KeyAggContext.aggregate(pks)
            val digest = ByteArray(32) { 0x3C }

            // 1. Reuse after successful partialSign must fail with InvalidNonce.
            val (sn0, pn0) = nonceGen(ByteArray(32) { 0x51 }, pks[0])
            val (sn1, pn1) = nonceGen(ByteArray(32) { 0x52 }, pks[1])
            val session = ctx.startSession(nonceAgg(listOf(pn0, pn1)), digest)
            session.partialSign(sn0, signers[0].first)
            assertFailsWith<Schnorr448Exception.InvalidNonce> {
                session.partialSign(sn0, signers[0].first)
            }
            session.partialSign(sn1, signers[1].first)

            // 2. Reuse after failed partialSign (key mismatch) must ALSO fail with InvalidNonce.
            val (snErr, _) = nonceGen(ByteArray(32) { 0x53 }, pks[0])
            assertFailsWith<Schnorr448Exception.InvalidNonce> {
                session.partialSign(snErr, signers[1].first)
            }
            assertFailsWith<Schnorr448Exception.InvalidNonce> {
                session.partialSign(snErr, signers[0].first)
            }

            // 3. Using SecNonce after explicit close() must fail with InvalidNonce; repeated close() is safe.
            val (snClosed, _) = nonceGen(ByteArray(32) { 0x54 }, pks[0])
            snClosed.close()
            snClosed.close()
            assertFailsWith<Schnorr448Exception.InvalidNonce> {
                session.partialSign(snClosed, signers[0].first)
            }
        } finally {
            signers.forEach { it.first.close() }
        }
    }
}

package org.lnpbp.schnorr448

import java.lang.foreign.Arena
import java.lang.foreign.MemoryLayout
import java.lang.foreign.MemoryLayout.PathElement.groupElement
import java.lang.foreign.MemorySegment
import java.lang.foreign.ValueLayout.JAVA_BYTE
import java.nio.charset.StandardCharsets
import java.util.HexFormat
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse

class Schnorr448FfiTest {
    private fun Arena.allocBytes(src: ByteArray): MemorySegment {
        val seg = allocate(src.size.toLong())
        MemorySegment.copy(src, 0, seg, JAVA_BYTE, 0L, src.size)
        return seg
    }

    private fun Arena.allocFilled(len: Int, byteVal: Int): MemorySegment {
        val seg = allocate(len.toLong())
        seg.fill(byteVal.toByte())
        return seg
    }

    private fun decodeHex(hex: String, expectedBytes: Int): ByteArray {
        val bytes = HexFormat.of().parseHex(hex)
        assertEquals(expectedBytes, bytes.size)
        return bytes
    }

    @Test
    fun cAbiLayoutsAndConstantsMatchHeaders() {
        assertEquals(56, DECAF448_SCALAR_LEN)
        assertEquals(112, DECAF448_WIDE_SCALAR_LEN)
        assertEquals(56, DECAF448_ELEMENT_LEN)
        assertEquals(56, DECAF448_SECKEY_LEN)
        assertEquals(56, DECAF448_PUBKEY_LEN)
        assertEquals(112, SCHNORR448_SIG_LEN)
        assertEquals(32, SCHNORR448_DIGEST_LEN)
        assertEquals(32, SCHNORR448_AUX_RAND_LEN)
        assertEquals(32, SCHNORR448_CHAINCODE_LEN)
        assertEquals(0x8000_0000u, SCHNORR448_HARDENED_BIT)

        assertEquals(32, SCHNORR448_MUSIG2_SESSION_RAND_LEN)
        assertEquals(168, SCHNORR448_MUSIG2_SECNONCE_LEN)
        assertEquals(112, SCHNORR448_MUSIG2_PUBNONCE_LEN)
        assertEquals(112, SCHNORR448_MUSIG2_AGGNONCE_LEN)
        assertEquals(56, SCHNORR448_MUSIG2_PSIG_LEN)
        assertEquals(200, SCHNORR448_MUSIG2_KEYAGG_CTX_LEN)
        assertEquals(368, SCHNORR448_MUSIG2_SESSION_LEN)

        assertEquals(0, DECAF448_OK)
        assertEquals(-1, DECAF448_ERR_NULL_PTR)
        assertEquals(-2, DECAF448_ERR_INVALID_SCALAR)
        assertEquals(-3, DECAF448_ERR_INVALID_ELEMENT)
        assertEquals(-4, DECAF448_ERR_INVALID_KEY)
        assertEquals(-5, DECAF448_ERR_INVALID_TWEAK)
        assertEquals(-6, DECAF448_ERR_NOT_EQUAL)

        assertEquals(0, SCHNORR448_OK)
        assertEquals(-1, SCHNORR448_ERR_NULL_PTR)
        assertEquals(-4, SCHNORR448_ERR_INVALID_KEY)
        assertEquals(-5, SCHNORR448_ERR_INVALID_TWEAK)
        assertEquals(-100, SCHNORR448_ERR_INVALID_SIG)
        assertEquals(-101, SCHNORR448_ERR_VERIFY_FAILED)
        assertEquals(-102, SCHNORR448_ERR_INVALID_SEED)
        assertEquals(-103, SCHNORR448_ERR_HARDENED_PUB)
        assertEquals(-104, SCHNORR448_ERR_DERIVATION)
        assertEquals(-105, SCHNORR448_ERR_INVALID_SIGNER_COUNT)
        assertEquals(-106, SCHNORR448_ERR_INVALID_NONCE)
        assertEquals(-107, SCHNORR448_ERR_INVALID_CONTEXT)
        assertEquals(-108, SCHNORR448_ERR_INVALID_PARTIAL_SIG)
        assertEquals(-109, SCHNORR448_ERR_INVALID_EXTRA_IN)

        val singleFieldLayouts = listOf(
            DECAF448_SCALAR_LAYOUT to 56L,
            DECAF448_WIDE_SCALAR_LAYOUT to 112L,
            DECAF448_ELEMENT_LAYOUT to 56L,
            DECAF448_SECKEY_LAYOUT to 56L,
            DECAF448_PUBKEY_LAYOUT to 56L,
            DECAF448_TWEAK_LAYOUT to 56L,
            SCHNORR448_SIG_LAYOUT to 112L,
            SCHNORR448_DIGEST_LAYOUT to 32L,
            SCHNORR448_AUX_RAND_LAYOUT to 32L,
            SCHNORR448_CHAINCODE_LAYOUT to 32L,
            SCHNORR448_MUSIG2_SESSION_RAND_LAYOUT to 32L,
            SCHNORR448_MUSIG2_PUBNONCE_LAYOUT to 112L,
            SCHNORR448_MUSIG2_AGGNONCE_LAYOUT to 112L,
            SCHNORR448_MUSIG2_PSIG_LAYOUT to 56L,
        )
        for ((layout, expectedSize) in singleFieldLayouts) {
            assertEquals(expectedSize, layout.byteSize())
            assertEquals(1L, layout.byteAlignment())
            assertEquals(0L, layout.byteOffset(groupElement("bytes")))
        }

        assertEquals(88L, SCHNORR448_XPRV_LAYOUT.byteSize())
        assertEquals(1L, SCHNORR448_XPRV_LAYOUT.byteAlignment())
        assertEquals(0L, SCHNORR448_XPRV_LAYOUT.byteOffset(groupElement("seckey")))
        assertEquals(56L, SCHNORR448_XPRV_LAYOUT.byteOffset(groupElement("chain_code")))

        assertEquals(88L, SCHNORR448_XPUB_LAYOUT.byteSize())
        assertEquals(1L, SCHNORR448_XPUB_LAYOUT.byteAlignment())
        assertEquals(0L, SCHNORR448_XPUB_LAYOUT.byteOffset(groupElement("pubkey")))
        assertEquals(56L, SCHNORR448_XPUB_LAYOUT.byteOffset(groupElement("chain_code")))

        assertEquals(168L, SCHNORR448_MUSIG2_SECNONCE_LAYOUT.byteSize())
        assertEquals(1L, SCHNORR448_MUSIG2_SECNONCE_LAYOUT.byteAlignment())
        assertEquals(0L, SCHNORR448_MUSIG2_SECNONCE_LAYOUT.byteOffset(groupElement("k1")))
        assertEquals(56L, SCHNORR448_MUSIG2_SECNONCE_LAYOUT.byteOffset(groupElement("k2")))
        assertEquals(112L, SCHNORR448_MUSIG2_SECNONCE_LAYOUT.byteOffset(groupElement("pk")))

        assertEquals(200L, SCHNORR448_MUSIG2_KEYAGG_CTX_LAYOUT.byteSize())
        assertEquals(1L, SCHNORR448_MUSIG2_KEYAGG_CTX_LAYOUT.byteAlignment())
        assertEquals(0L, SCHNORR448_MUSIG2_KEYAGG_CTX_LAYOUT.byteOffset(groupElement("agg_pubkey")))
        assertEquals(56L, SCHNORR448_MUSIG2_KEYAGG_CTX_LAYOUT.byteOffset(groupElement("tweak_acc")))
        assertEquals(112L, SCHNORR448_MUSIG2_KEYAGG_CTX_LAYOUT.byteOffset(groupElement("keyagg_list_hash")))
        assertEquals(144L, SCHNORR448_MUSIG2_KEYAGG_CTX_LAYOUT.byteOffset(groupElement("second_key")))

        assertEquals(368L, SCHNORR448_MUSIG2_SESSION_LAYOUT.byteSize())
        assertEquals(1L, SCHNORR448_MUSIG2_SESSION_LAYOUT.byteAlignment())
        assertEquals(0L, SCHNORR448_MUSIG2_SESSION_LAYOUT.byteOffset(groupElement("keyagg_ctx")))
        assertEquals(200L, SCHNORR448_MUSIG2_SESSION_LAYOUT.byteOffset(groupElement("nonce_coeff")))
        assertEquals(256L, SCHNORR448_MUSIG2_SESSION_LAYOUT.byteOffset(groupElement("final_nonce")))
        assertEquals(312L, SCHNORR448_MUSIG2_SESSION_LAYOUT.byteOffset(groupElement("challenge")))
    }

    @Test
    fun ffiNullGuardsAndDualLibraryEndToEnd() {
        val seedBytes = "decaf448-rust-ffi-dual-library-seed-0123456789".toByteArray(StandardCharsets.US_ASCII)

        Arena.ofConfined().use { arena ->
            val seedSeg = arena.allocBytes(seedBytes)
            val master = arena.allocate(SCHNORR448_XPRV_LAYOUT)

            assertEquals(
                SCHNORR448_ERR_NULL_PTR,
                Schnorr448Ffi.schnorr448_bip32_master_from_seed(
                    MemorySegment.NULL,
                    seedSeg,
                    seedBytes.size.toLong(),
                ),
            )
            assertEquals(
                SCHNORR448_ERR_NULL_PTR,
                Schnorr448Ffi.schnorr448_bip32_master_from_seed(master, MemorySegment.NULL, 0L),
            )
            assertEquals(
                SCHNORR448_ERR_INVALID_SEED,
                Schnorr448Ffi.schnorr448_bip32_master_from_seed(master, seedSeg, 15L),
            )
            assertEquals(
                SCHNORR448_OK,
                Schnorr448Ffi.schnorr448_bip32_master_from_seed(master, seedSeg, seedBytes.size.toLong()),
            )
            assertEquals(DECAF448_OK, Schnorr448Ffi.decaf448_seckey_validate(master.asSlice(0L, 56L)))

            // In-place hardened derivation m / 44' followed by non-hardened / 7.
            val acct = arena.allocate(SCHNORR448_XPRV_LAYOUT)
            acct.copyFrom(master)
            assertEquals(
                SCHNORR448_OK,
                Schnorr448Ffi.schnorr448_bip32_derive_xprv(acct, acct, SCHNORR448_HARDENED_BIT or 44u),
            )

            val acctXpub = arena.allocate(SCHNORR448_XPUB_LAYOUT)
            assertEquals(
                SCHNORR448_OK,
                Schnorr448Ffi.schnorr448_bip32_xpub_from_xprv(acctXpub, acct),
            )
            assertEquals(DECAF448_OK, Schnorr448Ffi.decaf448_pubkey_validate(acctXpub.asSlice(0L, 56L)))
            assertEquals(
                SCHNORR448_ERR_HARDENED_PUB,
                Schnorr448Ffi.schnorr448_bip32_derive_xpub(acctXpub, acctXpub, SCHNORR448_HARDENED_BIT),
            )

            val childXprv = arena.allocate(SCHNORR448_XPRV_LAYOUT).also { it.copyFrom(acct) }
            val childXpub = arena.allocate(SCHNORR448_XPUB_LAYOUT).also { it.copyFrom(acctXpub) }
            assertEquals(
                SCHNORR448_OK,
                Schnorr448Ffi.schnorr448_bip32_derive_xprv(childXprv, childXprv, 7u),
            )
            assertEquals(
                SCHNORR448_OK,
                Schnorr448Ffi.schnorr448_bip32_derive_xpub(childXpub, childXpub, 7u),
            )

            val directPk = arena.allocate(DECAF448_PUBKEY_LAYOUT)
            assertEquals(
                DECAF448_OK,
                Schnorr448Ffi.decaf448_pubkey_from_seckey(directPk, childXprv.asSlice(0L, 56L)),
            )
            assertContentEquals(directPk.readBytes(56), childXpub.readBytes(56, 0L))
            assertContentEquals(childXprv.readBytes(32, 56L), childXpub.readBytes(32, 56L))

            val digest = arena.allocFilled(32, 0x42)
            val zeroAux = arena.allocFilled(32, 0x00)
            val aux = arena.allocFilled(32, 0xA5)
            val sigNull = arena.allocate(SCHNORR448_SIG_LAYOUT)
            val sigZero = arena.allocate(SCHNORR448_SIG_LAYOUT)
            val sigHedged = arena.allocate(SCHNORR448_SIG_LAYOUT)

            val childSk = childXprv.asSlice(0L, 56L)
            val childPk = childXpub.asSlice(0L, 56L)
            assertEquals(
                SCHNORR448_OK,
                Schnorr448Ffi.schnorr448_sign(sigNull, childSk, digest, MemorySegment.NULL),
            )
            assertEquals(
                SCHNORR448_OK,
                Schnorr448Ffi.schnorr448_sign(sigZero, childSk, digest, zeroAux),
            )
            assertEquals(
                SCHNORR448_OK,
                Schnorr448Ffi.schnorr448_sign(sigHedged, childSk, digest, aux),
            )
            assertContentEquals(sigNull.readBytes(112), sigZero.readBytes(112))
            assertFalse(sigNull.readBytes(112).contentEquals(sigHedged.readBytes(112)))

            assertEquals(SCHNORR448_OK, Schnorr448Ffi.schnorr448_verify(childPk, digest, sigNull))
            assertEquals(SCHNORR448_OK, Schnorr448Ffi.schnorr448_verify(childPk, digest, sigHedged))

            Schnorr448Ffi.decaf448_zeroize(master, SCHNORR448_XPRV_LAYOUT.byteSize())
            Schnorr448Ffi.decaf448_zeroize(acct, SCHNORR448_XPRV_LAYOUT.byteSize())
            Schnorr448Ffi.decaf448_zeroize(childXprv, SCHNORR448_XPRV_LAYOUT.byteSize())
            Schnorr448Ffi.decaf448_zeroize(MemorySegment.NULL, 0L)
            Schnorr448Ffi.decaf448_zeroize(MemorySegment.NULL, 56L)
            assertContentEquals(ByteArray(56), master.readBytes(56, 0L))
            assertContentEquals(ByteArray(32), master.readBytes(32, 56L))
        }
    }

    @Test
    fun ffiMatchesIndependentPythonOracleVector() {
        val seed = ByteArray(32) { it.toByte() }
        val expectedSk = decodeHex(
            "690daa824dd6feec608b2c83bdadefc0999b06404e277dbe40779049b3f1e373" +
                "5f922bef6e4042d7971eaf875f6941afdd179151c6738925",
            56,
        )
        val expectedPk = decodeHex(
            "2cae703a07e5630f22ea37dfc7faf0198cdb88c6e780a088b47b173dbef35546" +
                "1ec210a275b7e4739a66c3ec41e7a89ee77879e7feca17c5",
            56,
        )
        val expectedCc = decodeHex(
            "54f4dfd4ea5b8fb1af315694ed01a41ebb14760e1cc748a73197b385ab061c65",
            32,
        )
        val digestBytes = decodeHex(
            "6a946b351b37bd7b8ca6800318de5ae6a5a21372fc93c83814b38467590fbff8",
            32,
        )
        val expectedSigHedged = decodeHex(
            "7eef5118ce5fabfbdb190620de236b4f5a4b8dc0119020ae929696caad127c6e" +
                "973062ffb1f7bdbf4e357ea40bf8b884603e5f071215eeb0669dd619ce8179a9" +
                "b638c7f7c5942be857348eb1e7a0bbdf28bf8823647763bf98a01ea7ecbe5580" +
                "6a8236791fbeee2defd0f8b44934111a",
            112,
        )

        Arena.ofConfined().use { arena ->
            val seedSeg = arena.allocBytes(seed)
            val xprv = arena.allocate(SCHNORR448_XPRV_LAYOUT)
            val xpub = arena.allocate(SCHNORR448_XPUB_LAYOUT)
            try {
                assertEquals(
                    SCHNORR448_OK,
                    Schnorr448Ffi.schnorr448_bip32_master_from_seed(xprv, seedSeg, seed.size.toLong()),
                )
                assertEquals(
                    SCHNORR448_OK,
                    Schnorr448Ffi.schnorr448_bip32_derive_xprv(xprv, xprv, SCHNORR448_HARDENED_BIT or 44u),
                )
                assertEquals(
                    SCHNORR448_OK,
                    Schnorr448Ffi.schnorr448_bip32_derive_xprv(xprv, xprv, 7u),
                )
                assertEquals(
                    SCHNORR448_OK,
                    Schnorr448Ffi.schnorr448_bip32_xpub_from_xprv(xpub, xprv),
                )

                assertContentEquals(expectedSk, xprv.readBytes(56, 0L))
                assertContentEquals(expectedCc, xprv.readBytes(32, 56L))
                assertContentEquals(expectedPk, xpub.readBytes(56, 0L))
                assertContentEquals(expectedCc, xpub.readBytes(32, 56L))

                val digest = arena.allocBytes(digestBytes)
                val aux = arena.allocFilled(32, 0xA5)
                val sig = arena.allocate(SCHNORR448_SIG_LAYOUT)
                assertEquals(
                    SCHNORR448_OK,
                    Schnorr448Ffi.schnorr448_sign(sig, xprv.asSlice(0L, 56L), digest, aux),
                )
                assertContentEquals(expectedSigHedged, sig.readBytes(112))
                assertEquals(
                    SCHNORR448_OK,
                    Schnorr448Ffi.schnorr448_verify(xpub.asSlice(0L, 56L), digest, sig),
                )
            } finally {
                Schnorr448Ffi.decaf448_zeroize(seedSeg, seedSeg.byteSize())
                Schnorr448Ffi.decaf448_zeroize(xprv, xprv.byteSize())
            }
        }
    }

    @Test
    fun ffiMusig2AndBip32TweakEndToEndAndNullGuards() {
        val seeds = arrayOf(
            "schnorr448-ffi-musig2-signer-0-001".toByteArray(StandardCharsets.US_ASCII),
            "schnorr448-ffi-musig2-signer-1-002".toByteArray(StandardCharsets.US_ASCII),
            "schnorr448-ffi-musig2-signer-2-003".toByteArray(StandardCharsets.US_ASCII),
        )

        Arena.ofConfined().use { arena ->
            val sks = arena.allocate(MemoryLayout.sequenceLayout(3L, DECAF448_SECKEY_LAYOUT))
            val pks = arena.allocate(MemoryLayout.sequenceLayout(3L, DECAF448_PUBKEY_LAYOUT))
            val sortedSks = arena.allocate(MemoryLayout.sequenceLayout(3L, DECAF448_SECKEY_LAYOUT))
            val sn0 = arena.allocate(SCHNORR448_MUSIG2_SECNONCE_LAYOUT)
            val sn1 = arena.allocate(SCHNORR448_MUSIG2_SECNONCE_LAYOUT)
            val snWipe = arena.allocate(SCHNORR448_MUSIG2_SECNONCE_LAYOUT)

            try {
                for (i in 0 until 3) {
                    val xprv = arena.allocate(SCHNORR448_XPRV_LAYOUT)
                    val seedSeg = arena.allocBytes(seeds[i])
                    assertEquals(
                        SCHNORR448_OK,
                        Schnorr448Ffi.schnorr448_bip32_master_from_seed(xprv, seedSeg, seeds[i].size.toLong()),
                    )
                    val skSlice = sks.asSlice(i.toLong() * 56L, 56L)
                    val pkSlice = pks.asSlice(i.toLong() * 56L, 56L)
                    skSlice.copyFrom(xprv.asSlice(0L, 56L))
                    assertEquals(
                        DECAF448_OK,
                        Schnorr448Ffi.decaf448_pubkey_from_seckey(pkSlice, skSlice),
                    )
                    Schnorr448Ffi.decaf448_zeroize(xprv, SCHNORR448_XPRV_LAYOUT.byteSize())
                    Schnorr448Ffi.decaf448_zeroize(seedSeg, seedSeg.byteSize())
                }

                // Null & count guards.
                assertEquals(
                    SCHNORR448_ERR_NULL_PTR,
                    Schnorr448Ffi.schnorr448_musig2_key_sort(MemorySegment.NULL, 0L),
                )
                assertEquals(
                    SCHNORR448_ERR_INVALID_SIGNER_COUNT,
                    Schnorr448Ffi.schnorr448_musig2_key_sort(pks, 0L),
                )

                val sortedPks = arena.allocate(MemoryLayout.sequenceLayout(3L, DECAF448_PUBKEY_LAYOUT))
                sortedPks.copyFrom(pks)
                assertEquals(
                    SCHNORR448_OK,
                    Schnorr448Ffi.schnorr448_musig2_key_sort(sortedPks, 3L),
                )

                for (i in 0 until 3) {
                    val sortedPkBytes = sortedPks.readBytes(56, i.toLong() * 56L)
                    for (j in 0 until 3) {
                        if (sortedPkBytes.contentEquals(pks.readBytes(56, j.toLong() * 56L))) {
                            sortedSks.asSlice(i.toLong() * 56L, 56L)
                                .copyFrom(sks.asSlice(j.toLong() * 56L, 56L))
                            break
                        }
                    }
                }

                val ctx = arena.allocate(SCHNORR448_MUSIG2_KEYAGG_CTX_LAYOUT)
                assertEquals(
                    SCHNORR448_ERR_NULL_PTR,
                    Schnorr448Ffi.schnorr448_musig2_key_agg(ctx, MemorySegment.NULL, 0L),
                )
                assertEquals(
                    SCHNORR448_OK,
                    Schnorr448Ffi.schnorr448_musig2_key_agg(ctx, sortedPks, 3L),
                )

                // Derive non-hardened BIP-32 child with tweak and apply in-place.
                val aggXpub = arena.allocate(SCHNORR448_XPUB_LAYOUT)
                aggXpub.asSlice(0L, 56L).copyFrom(ctx.asSlice(0L, 56L))
                aggXpub.asSlice(56L, 32L).fill(0x5A.toByte())
                val tw = arena.allocate(DECAF448_TWEAK_LAYOUT)
                assertEquals(
                    SCHNORR448_OK,
                    Schnorr448Ffi.schnorr448_bip32_derive_xpub_tweak(aggXpub, tw, aggXpub, 11u),
                )
                assertEquals(
                    SCHNORR448_OK,
                    Schnorr448Ffi.schnorr448_musig2_apply_tweak(ctx, ctx, tw),
                )
                assertContentEquals(ctx.readBytes(56, 0L), aggXpub.readBytes(56, 0L))

                val digest = arena.allocFilled(32, 0x7E)
                val rand0 = arena.allocFilled(32, 0x11)
                val aux2 = arena.allocFilled(32, 0x33)

                val pn0 = arena.allocate(SCHNORR448_MUSIG2_PUBNONCE_LAYOUT)
                assertEquals(
                    SCHNORR448_ERR_NULL_PTR,
                    Schnorr448Ffi.schnorr448_musig2_nonce_gen(
                        sn0,
                        pn0,
                        rand0,
                        sortedSks.asSlice(0L, 56L),
                        sortedPks.asSlice(0L, 56L),
                        ctx.asSlice(0L, 56L),
                        digest,
                        MemorySegment.NULL,
                        1L,
                    ),
                )
                val extraSeg = arena.allocBytes("ffi-extra".toByteArray(StandardCharsets.US_ASCII))
                assertEquals(
                    SCHNORR448_OK,
                    Schnorr448Ffi.schnorr448_musig2_nonce_gen(
                        sn0,
                        pn0,
                        rand0,
                        sortedSks.asSlice(0L, 56L),
                        sortedPks.asSlice(0L, 56L),
                        ctx.asSlice(0L, 56L),
                        digest,
                        extraSeg,
                        9L,
                    ),
                )

                val pn1 = arena.allocate(SCHNORR448_MUSIG2_PUBNONCE_LAYOUT)
                assertEquals(
                    SCHNORR448_OK,
                    Schnorr448Ffi.schnorr448_musig2_counter_nonce_gen(
                        sn1,
                        pn1,
                        42uL,
                        sortedSks.asSlice(56L, 56L),
                        sortedPks.asSlice(56L, 56L),
                        ctx.asSlice(0L, 56L),
                        digest,
                        MemorySegment.NULL,
                        0L,
                    ),
                )

                val otherPns = arena.allocate(MemoryLayout.sequenceLayout(2L, SCHNORR448_MUSIG2_PUBNONCE_LAYOUT))
                otherPns.asSlice(0L, 112L).copyFrom(pn0)
                otherPns.asSlice(112L, 112L).copyFrom(pn1)
                val aggOther = arena.allocate(SCHNORR448_MUSIG2_AGGNONCE_LAYOUT)
                assertEquals(
                    SCHNORR448_OK,
                    Schnorr448Ffi.schnorr448_musig2_nonce_agg(aggOther, otherPns, 2L),
                )

                val pn2 = arena.allocate(SCHNORR448_MUSIG2_PUBNONCE_LAYOUT)
                val psig2 = arena.allocate(SCHNORR448_MUSIG2_PSIG_LAYOUT)
                assertEquals(
                    SCHNORR448_ERR_NULL_PTR,
                    Schnorr448Ffi.schnorr448_musig2_deterministic_sign(
                        pn2,
                        psig2,
                        sortedSks.asSlice(112L, 56L),
                        aggOther,
                        sortedPks,
                        3L,
                        MemorySegment.NULL,
                        1L,
                        digest,
                        aux2,
                    ),
                )
                assertEquals(
                    SCHNORR448_OK,
                    Schnorr448Ffi.schnorr448_musig2_deterministic_sign(
                        pn2,
                        psig2,
                        sortedSks.asSlice(112L, 56L),
                        aggOther,
                        sortedPks,
                        3L,
                        tw,
                        1L,
                        digest,
                        aux2,
                    ),
                )

                val allPns = arena.allocate(MemoryLayout.sequenceLayout(3L, SCHNORR448_MUSIG2_PUBNONCE_LAYOUT))
                allPns.asSlice(0L, 112L).copyFrom(pn0)
                allPns.asSlice(112L, 112L).copyFrom(pn1)
                allPns.asSlice(224L, 112L).copyFrom(pn2)
                val aggnonce = arena.allocate(SCHNORR448_MUSIG2_AGGNONCE_LAYOUT)
                assertEquals(
                    SCHNORR448_OK,
                    Schnorr448Ffi.schnorr448_musig2_nonce_agg(aggnonce, allPns, 3L),
                )

                val session = arena.allocate(SCHNORR448_MUSIG2_SESSION_LAYOUT)
                assertEquals(
                    SCHNORR448_OK,
                    Schnorr448Ffi.schnorr448_musig2_session_init(session, ctx, aggnonce, digest),
                )

                // Unconditional secnonce wipe even on NULL required pointer.
                snWipe.copyFrom(sn0)
                assertEquals(
                    SCHNORR448_ERR_NULL_PTR,
                    Schnorr448Ffi.schnorr448_musig2_partial_sign(
                        MemorySegment.NULL,
                        snWipe,
                        sortedSks.asSlice(0L, 56L),
                        session,
                    ),
                )
                assertContentEquals(ByteArray(168), snWipe.readBytes(168))

                val psig0 = arena.allocate(SCHNORR448_MUSIG2_PSIG_LAYOUT)
                val psig1 = arena.allocate(SCHNORR448_MUSIG2_PSIG_LAYOUT)
                assertEquals(
                    SCHNORR448_OK,
                    Schnorr448Ffi.schnorr448_musig2_partial_sign(
                        psig0,
                        sn0,
                        sortedSks.asSlice(0L, 56L),
                        session,
                    ),
                )
                assertContentEquals(ByteArray(168), sn0.readBytes(168))

                // Reuse must fail with INVALID_NONCE.
                assertEquals(
                    SCHNORR448_ERR_INVALID_NONCE,
                    Schnorr448Ffi.schnorr448_musig2_partial_sign(
                        psig0,
                        sn0,
                        sortedSks.asSlice(0L, 56L),
                        session,
                    ),
                )
                assertEquals(
                    SCHNORR448_OK,
                    Schnorr448Ffi.schnorr448_musig2_partial_sign(
                        psig1,
                        sn1,
                        sortedSks.asSlice(56L, 56L),
                        session,
                    ),
                )

                assertEquals(
                    SCHNORR448_OK,
                    Schnorr448Ffi.schnorr448_musig2_partial_verify(
                        psig0,
                        pn0,
                        sortedPks.asSlice(0L, 56L),
                        session,
                    ),
                )
                assertEquals(
                    SCHNORR448_OK,
                    Schnorr448Ffi.schnorr448_musig2_partial_verify(
                        psig1,
                        pn1,
                        sortedPks.asSlice(56L, 56L),
                        session,
                    ),
                )
                assertEquals(
                    SCHNORR448_OK,
                    Schnorr448Ffi.schnorr448_musig2_partial_verify(
                        psig2,
                        pn2,
                        sortedPks.asSlice(112L, 56L),
                        session,
                    ),
                )

                val psigs = arena.allocate(MemoryLayout.sequenceLayout(3L, SCHNORR448_MUSIG2_PSIG_LAYOUT))
                psigs.asSlice(0L, 56L).copyFrom(psig0)
                psigs.asSlice(56L, 56L).copyFrom(psig1)
                psigs.asSlice(112L, 56L).copyFrom(psig2)
                val aggSig = arena.allocate(SCHNORR448_SIG_LAYOUT)
                assertEquals(
                    SCHNORR448_OK,
                    Schnorr448Ffi.schnorr448_musig2_partial_sig_agg(aggSig, psigs, 3L, session),
                )
                assertEquals(
                    SCHNORR448_OK,
                    Schnorr448Ffi.schnorr448_verify(aggXpub.asSlice(0L, 56L), digest, aggSig),
                )
            } finally {
                Schnorr448Ffi.decaf448_zeroize(sks, sks.byteSize())
                Schnorr448Ffi.decaf448_zeroize(sortedSks, sortedSks.byteSize())
                Schnorr448Ffi.decaf448_zeroize(sn0, sn0.byteSize())
                Schnorr448Ffi.decaf448_zeroize(sn1, sn1.byteSize())
                Schnorr448Ffi.decaf448_zeroize(snWipe, snWipe.byteSize())
            }
        }
    }
}

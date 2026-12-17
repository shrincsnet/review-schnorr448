package org.lnpbp.schnorr448

import java.lang.foreign.MemoryLayout
import java.lang.foreign.MemoryLayout.PathElement.groupElement
import java.lang.foreign.StructLayout
import java.lang.foreign.ValueLayout.JAVA_BYTE

/**
 * Exact C ABI `StructLayout` definitions for all 19 C structs declared in
 * `deps/decaf448.zig/include/decaf448.h` and `include/schnorr448.h`.
 *
 * Load-time `init` assertions verify `byteSize()`, `byteAlignment() == 1L`,
 * and `byteOffset(...)` of every field against the C/Zig/Rust ABI contracts.
 */
internal object Layouts {
    val DECAF448_SCALAR_LAYOUT: StructLayout = MemoryLayout.structLayout(
        MemoryLayout.sequenceLayout(DECAF448_SCALAR_LEN.toLong(), JAVA_BYTE).withName("bytes"),
    ).withName("decaf448_scalar_t")

    val DECAF448_WIDE_SCALAR_LAYOUT: StructLayout = MemoryLayout.structLayout(
        MemoryLayout.sequenceLayout(DECAF448_WIDE_SCALAR_LEN.toLong(), JAVA_BYTE).withName("bytes"),
    ).withName("decaf448_wide_scalar_t")

    val DECAF448_ELEMENT_LAYOUT: StructLayout = MemoryLayout.structLayout(
        MemoryLayout.sequenceLayout(DECAF448_ELEMENT_LEN.toLong(), JAVA_BYTE).withName("bytes"),
    ).withName("decaf448_element_t")

    val DECAF448_SECKEY_LAYOUT: StructLayout = MemoryLayout.structLayout(
        MemoryLayout.sequenceLayout(DECAF448_SCALAR_LEN.toLong(), JAVA_BYTE).withName("bytes"),
    ).withName("decaf448_seckey_t")

    val DECAF448_PUBKEY_LAYOUT: StructLayout = MemoryLayout.structLayout(
        MemoryLayout.sequenceLayout(DECAF448_PUBKEY_LEN.toLong(), JAVA_BYTE).withName("bytes"),
    ).withName("decaf448_pubkey_t")

    val DECAF448_TWEAK_LAYOUT: StructLayout = MemoryLayout.structLayout(
        MemoryLayout.sequenceLayout(DECAF448_SCALAR_LEN.toLong(), JAVA_BYTE).withName("bytes"),
    ).withName("decaf448_tweak_t")

    val SCHNORR448_SIG_LAYOUT: StructLayout = MemoryLayout.structLayout(
        MemoryLayout.sequenceLayout(SCHNORR448_SIG_LEN.toLong(), JAVA_BYTE).withName("bytes"),
    ).withName("schnorr448_sig_t")

    val SCHNORR448_DIGEST_LAYOUT: StructLayout = MemoryLayout.structLayout(
        MemoryLayout.sequenceLayout(SCHNORR448_DIGEST_LEN.toLong(), JAVA_BYTE).withName("bytes"),
    ).withName("schnorr448_digest_t")

    val SCHNORR448_AUX_RAND_LAYOUT: StructLayout = MemoryLayout.structLayout(
        MemoryLayout.sequenceLayout(SCHNORR448_AUX_RAND_LEN.toLong(), JAVA_BYTE).withName("bytes"),
    ).withName("schnorr448_aux_rand_t")

    val SCHNORR448_CHAINCODE_LAYOUT: StructLayout = MemoryLayout.structLayout(
        MemoryLayout.sequenceLayout(SCHNORR448_CHAINCODE_LEN.toLong(), JAVA_BYTE).withName("bytes"),
    ).withName("schnorr448_chaincode_t")

    val SCHNORR448_XPRV_LAYOUT: StructLayout = MemoryLayout.structLayout(
        DECAF448_SECKEY_LAYOUT.withName("seckey"),
        SCHNORR448_CHAINCODE_LAYOUT.withName("chain_code"),
    ).withName("schnorr448_xprv_t")

    val SCHNORR448_XPUB_LAYOUT: StructLayout = MemoryLayout.structLayout(
        DECAF448_PUBKEY_LAYOUT.withName("pubkey"),
        SCHNORR448_CHAINCODE_LAYOUT.withName("chain_code"),
    ).withName("schnorr448_xpub_t")

    val SCHNORR448_MUSIG2_SESSION_RAND_LAYOUT: StructLayout = MemoryLayout.structLayout(
        MemoryLayout.sequenceLayout(SCHNORR448_MUSIG2_SESSION_RAND_LEN.toLong(), JAVA_BYTE).withName("bytes"),
    ).withName("schnorr448_musig2_session_rand_t")

    val SCHNORR448_MUSIG2_PUBNONCE_LAYOUT: StructLayout = MemoryLayout.structLayout(
        MemoryLayout.sequenceLayout(SCHNORR448_MUSIG2_PUBNONCE_LEN.toLong(), JAVA_BYTE).withName("bytes"),
    ).withName("schnorr448_musig2_pubnonce_t")

    val SCHNORR448_MUSIG2_AGGNONCE_LAYOUT: StructLayout = MemoryLayout.structLayout(
        MemoryLayout.sequenceLayout(SCHNORR448_MUSIG2_AGGNONCE_LEN.toLong(), JAVA_BYTE).withName("bytes"),
    ).withName("schnorr448_musig2_aggnonce_t")

    val SCHNORR448_MUSIG2_PSIG_LAYOUT: StructLayout = MemoryLayout.structLayout(
        MemoryLayout.sequenceLayout(SCHNORR448_MUSIG2_PSIG_LEN.toLong(), JAVA_BYTE).withName("bytes"),
    ).withName("schnorr448_musig2_psig_t")

    val SCHNORR448_MUSIG2_SECNONCE_LAYOUT: StructLayout = MemoryLayout.structLayout(
        DECAF448_SCALAR_LAYOUT.withName("k1"),
        DECAF448_SCALAR_LAYOUT.withName("k2"),
        DECAF448_PUBKEY_LAYOUT.withName("pk"),
    ).withName("schnorr448_musig2_secnonce_t")

    val SCHNORR448_MUSIG2_KEYAGG_CTX_LAYOUT: StructLayout = MemoryLayout.structLayout(
        DECAF448_PUBKEY_LAYOUT.withName("agg_pubkey"),
        DECAF448_TWEAK_LAYOUT.withName("tweak_acc"),
        MemoryLayout.sequenceLayout(32L, JAVA_BYTE).withName("keyagg_list_hash"),
        MemoryLayout.sequenceLayout(56L, JAVA_BYTE).withName("second_key"),
    ).withName("schnorr448_musig2_keyagg_ctx_t")

    val SCHNORR448_MUSIG2_SESSION_LAYOUT: StructLayout = MemoryLayout.structLayout(
        SCHNORR448_MUSIG2_KEYAGG_CTX_LAYOUT.withName("keyagg_ctx"),
        DECAF448_SCALAR_LAYOUT.withName("nonce_coeff"),
        DECAF448_PUBKEY_LAYOUT.withName("final_nonce"),
        DECAF448_SCALAR_LAYOUT.withName("challenge"),
    ).withName("schnorr448_musig2_session_t")

    init {
        check(DECAF448_SCALAR_LAYOUT.byteSize() == 56L && DECAF448_SCALAR_LAYOUT.byteAlignment() == 1L)
        check(DECAF448_SCALAR_LAYOUT.byteOffset(groupElement("bytes")) == 0L)

        check(DECAF448_WIDE_SCALAR_LAYOUT.byteSize() == 112L && DECAF448_WIDE_SCALAR_LAYOUT.byteAlignment() == 1L)
        check(DECAF448_WIDE_SCALAR_LAYOUT.byteOffset(groupElement("bytes")) == 0L)

        check(DECAF448_ELEMENT_LAYOUT.byteSize() == 56L && DECAF448_ELEMENT_LAYOUT.byteAlignment() == 1L)
        check(DECAF448_ELEMENT_LAYOUT.byteOffset(groupElement("bytes")) == 0L)

        check(DECAF448_SECKEY_LAYOUT.byteSize() == 56L && DECAF448_SECKEY_LAYOUT.byteAlignment() == 1L)
        check(DECAF448_SECKEY_LAYOUT.byteOffset(groupElement("bytes")) == 0L)

        check(DECAF448_PUBKEY_LAYOUT.byteSize() == 56L && DECAF448_PUBKEY_LAYOUT.byteAlignment() == 1L)
        check(DECAF448_PUBKEY_LAYOUT.byteOffset(groupElement("bytes")) == 0L)

        check(DECAF448_TWEAK_LAYOUT.byteSize() == 56L && DECAF448_TWEAK_LAYOUT.byteAlignment() == 1L)
        check(DECAF448_TWEAK_LAYOUT.byteOffset(groupElement("bytes")) == 0L)

        check(SCHNORR448_SIG_LAYOUT.byteSize() == 112L && SCHNORR448_SIG_LAYOUT.byteAlignment() == 1L)
        check(SCHNORR448_SIG_LAYOUT.byteOffset(groupElement("bytes")) == 0L)

        check(SCHNORR448_DIGEST_LAYOUT.byteSize() == 32L && SCHNORR448_DIGEST_LAYOUT.byteAlignment() == 1L)
        check(SCHNORR448_DIGEST_LAYOUT.byteOffset(groupElement("bytes")) == 0L)

        check(SCHNORR448_AUX_RAND_LAYOUT.byteSize() == 32L && SCHNORR448_AUX_RAND_LAYOUT.byteAlignment() == 1L)
        check(SCHNORR448_AUX_RAND_LAYOUT.byteOffset(groupElement("bytes")) == 0L)

        check(SCHNORR448_CHAINCODE_LAYOUT.byteSize() == 32L && SCHNORR448_CHAINCODE_LAYOUT.byteAlignment() == 1L)
        check(SCHNORR448_CHAINCODE_LAYOUT.byteOffset(groupElement("bytes")) == 0L)

        check(SCHNORR448_XPRV_LAYOUT.byteSize() == 88L && SCHNORR448_XPRV_LAYOUT.byteAlignment() == 1L)
        check(SCHNORR448_XPRV_LAYOUT.byteOffset(groupElement("seckey")) == 0L)
        check(SCHNORR448_XPRV_LAYOUT.byteOffset(groupElement("chain_code")) == 56L)

        check(SCHNORR448_XPUB_LAYOUT.byteSize() == 88L && SCHNORR448_XPUB_LAYOUT.byteAlignment() == 1L)
        check(SCHNORR448_XPUB_LAYOUT.byteOffset(groupElement("pubkey")) == 0L)
        check(SCHNORR448_XPUB_LAYOUT.byteOffset(groupElement("chain_code")) == 56L)

        check(
            SCHNORR448_MUSIG2_SESSION_RAND_LAYOUT.byteSize() == 32L &&
                SCHNORR448_MUSIG2_SESSION_RAND_LAYOUT.byteAlignment() == 1L
        )
        check(SCHNORR448_MUSIG2_SESSION_RAND_LAYOUT.byteOffset(groupElement("bytes")) == 0L)

        check(
            SCHNORR448_MUSIG2_PUBNONCE_LAYOUT.byteSize() == 112L &&
                SCHNORR448_MUSIG2_PUBNONCE_LAYOUT.byteAlignment() == 1L
        )
        check(SCHNORR448_MUSIG2_PUBNONCE_LAYOUT.byteOffset(groupElement("bytes")) == 0L)

        check(
            SCHNORR448_MUSIG2_AGGNONCE_LAYOUT.byteSize() == 112L &&
                SCHNORR448_MUSIG2_AGGNONCE_LAYOUT.byteAlignment() == 1L
        )
        check(SCHNORR448_MUSIG2_AGGNONCE_LAYOUT.byteOffset(groupElement("bytes")) == 0L)

        check(
            SCHNORR448_MUSIG2_PSIG_LAYOUT.byteSize() == 56L &&
                SCHNORR448_MUSIG2_PSIG_LAYOUT.byteAlignment() == 1L
        )
        check(SCHNORR448_MUSIG2_PSIG_LAYOUT.byteOffset(groupElement("bytes")) == 0L)

        check(
            SCHNORR448_MUSIG2_SECNONCE_LAYOUT.byteSize() == 168L &&
                SCHNORR448_MUSIG2_SECNONCE_LAYOUT.byteAlignment() == 1L
        )
        check(SCHNORR448_MUSIG2_SECNONCE_LAYOUT.byteOffset(groupElement("k1")) == 0L)
        check(SCHNORR448_MUSIG2_SECNONCE_LAYOUT.byteOffset(groupElement("k2")) == 56L)
        check(SCHNORR448_MUSIG2_SECNONCE_LAYOUT.byteOffset(groupElement("pk")) == 112L)

        check(
            SCHNORR448_MUSIG2_KEYAGG_CTX_LAYOUT.byteSize() == 200L &&
                SCHNORR448_MUSIG2_KEYAGG_CTX_LAYOUT.byteAlignment() == 1L
        )
        check(SCHNORR448_MUSIG2_KEYAGG_CTX_LAYOUT.byteOffset(groupElement("agg_pubkey")) == 0L)
        check(SCHNORR448_MUSIG2_KEYAGG_CTX_LAYOUT.byteOffset(groupElement("tweak_acc")) == 56L)
        check(SCHNORR448_MUSIG2_KEYAGG_CTX_LAYOUT.byteOffset(groupElement("keyagg_list_hash")) == 112L)
        check(SCHNORR448_MUSIG2_KEYAGG_CTX_LAYOUT.byteOffset(groupElement("second_key")) == 144L)

        check(
            SCHNORR448_MUSIG2_SESSION_LAYOUT.byteSize() == 368L &&
                SCHNORR448_MUSIG2_SESSION_LAYOUT.byteAlignment() == 1L
        )
        check(SCHNORR448_MUSIG2_SESSION_LAYOUT.byteOffset(groupElement("keyagg_ctx")) == 0L)
        check(SCHNORR448_MUSIG2_SESSION_LAYOUT.byteOffset(groupElement("nonce_coeff")) == 200L)
        check(SCHNORR448_MUSIG2_SESSION_LAYOUT.byteOffset(groupElement("final_nonce")) == 256L)
        check(SCHNORR448_MUSIG2_SESSION_LAYOUT.byteOffset(groupElement("challenge")) == 312L)
    }
}

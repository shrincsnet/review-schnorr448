package org.lnpbp.schnorr448

import java.lang.foreign.FunctionDescriptor
import java.lang.foreign.Linker
import java.lang.foreign.MemoryLayout
import java.lang.foreign.MemorySegment
import java.lang.foreign.StructLayout
import java.lang.foreign.SymbolLookup
import java.lang.foreign.ValueLayout
import java.lang.foreign.ValueLayout.ADDRESS
import java.lang.foreign.ValueLayout.JAVA_INT
import java.lang.foreign.ValueLayout.JAVA_LONG
import java.lang.invoke.MethodHandle
import java.lang.invoke.MethodHandles

// ============================================================================
// Encoded Byte Lengths & Protocol Constants (`decaf448.h` + `schnorr448.h`)
// ============================================================================

/** Canonical encoded scalar length in bytes (`DECAF448_SCALAR_LEN`). */
internal const val DECAF448_SCALAR_LEN: Int = 56

/** Wide scalar input length in bytes for the decaf448 C API (`DECAF448_WIDE_SCALAR_LEN`). */
internal const val DECAF448_WIDE_SCALAR_LEN: Int = 112

/** Canonical encoded Decaf448 group element length in bytes (`DECAF448_ELEMENT_LEN`). */
internal const val DECAF448_ELEMENT_LEN: Int = 56

/** Canonical encoded Decaf448 secret key length in bytes (`DECAF448_SCALAR_LEN`). */
internal const val DECAF448_SECKEY_LEN: Int = 56

/** Canonical encoded Decaf448 public key length in bytes (`DECAF448_PUBKEY_LEN`). */
internal const val DECAF448_PUBKEY_LEN: Int = 56

/** Canonical `(R || s)` Schnorr signature length in bytes (`SCHNORR448_SIG_LEN`). */
internal const val SCHNORR448_SIG_LEN: Int = 112

/** Fixed pre-hashed Schnorr message digest length in bytes (`SCHNORR448_DIGEST_LEN`). */
internal const val SCHNORR448_DIGEST_LEN: Int = 32

/** Auxiliary randomness length in bytes (`SCHNORR448_AUX_RAND_LEN`). */
internal const val SCHNORR448_AUX_RAND_LEN: Int = 32

/** BIP-32 chain code length in bytes (`SCHNORR448_CHAINCODE_LEN`). */
internal const val SCHNORR448_CHAINCODE_LEN: Int = 32

/** Bit 31 flag distinguishing hardened (`>= 0x8000_0000`) BIP-32 child indices. */
internal const val SCHNORR448_HARDENED_BIT: UInt = 0x8000_0000u

/** MuSig2* caller-supplied session randomness length in bytes (`SCHNORR448_MUSIG2_SESSION_RAND_LEN`). */
internal const val SCHNORR448_MUSIG2_SESSION_RAND_LEN: Int = 32

/** MuSig2* single-use secret nonce length in bytes (`SCHNORR448_MUSIG2_SECNONCE_LEN`). */
internal const val SCHNORR448_MUSIG2_SECNONCE_LEN: Int = 168

/** MuSig2* individual signer public nonce length in bytes (`SCHNORR448_MUSIG2_PUBNONCE_LEN`). */
internal const val SCHNORR448_MUSIG2_PUBNONCE_LEN: Int = 112

/** MuSig2* aggregated public nonce length in bytes (`SCHNORR448_MUSIG2_AGGNONCE_LEN`). */
internal const val SCHNORR448_MUSIG2_AGGNONCE_LEN: Int = 112

/** MuSig2* partial signature scalar length in bytes (`SCHNORR448_MUSIG2_PSIG_LEN`). */
internal const val SCHNORR448_MUSIG2_PSIG_LEN: Int = 56

/** MuSig2* cached key-aggregation context length in bytes (`SCHNORR448_MUSIG2_KEYAGG_CTX_LEN`). */
internal const val SCHNORR448_MUSIG2_KEYAGG_CTX_LEN: Int = 200

/** MuSig2* cached signing session length in bytes (`SCHNORR448_MUSIG2_SESSION_LEN`). */
internal const val SCHNORR448_MUSIG2_SESSION_LEN: Int = 368

// ============================================================================
// Status & Error Codes (`decaf448_status_t` + `schnorr448_status_t`)
// ============================================================================

/** Operation succeeded (or compared group elements are equal). */
internal const val DECAF448_OK: Int = 0

/** A required pointer argument was `NULL`. */
internal const val DECAF448_ERR_NULL_PTR: Int = -1

/** Scalar is not canonical (`>= l`). */
internal const val DECAF448_ERR_INVALID_SCALAR: Int = -2

/** Element is not a valid canonical RFC 9496 Section 5.3.1 encoding. */
internal const val DECAF448_ERR_INVALID_ELEMENT: Int = -3

/** Secret/public key is invalid, zero, or the group identity element. */
internal const val DECAF448_ERR_INVALID_KEY: Int = -4

/** Tweak is not a canonical scalar (`>= l`). */
internal const val DECAF448_ERR_INVALID_TWEAK: Int = -5

/** Both Decaf448 elements are valid canonical encodings, but unequal. */
internal const val DECAF448_ERR_NOT_EQUAL: Int = -6

/** Operation succeeded (`SCHNORR448_OK`, aliases `DECAF448_OK`). */
internal const val SCHNORR448_OK: Int = DECAF448_OK

/** A required pointer argument was `NULL` (`SCHNORR448_ERR_NULL_PTR`). */
internal const val SCHNORR448_ERR_NULL_PTR: Int = DECAF448_ERR_NULL_PTR

/** Secret/public key is invalid, zero, or the group identity element (`SCHNORR448_ERR_INVALID_KEY`). */
internal const val SCHNORR448_ERR_INVALID_KEY: Int = DECAF448_ERR_INVALID_KEY

/** Additive tweak scalar is not canonical (`>= l`) (`SCHNORR448_ERR_INVALID_TWEAK`). */
internal const val SCHNORR448_ERR_INVALID_TWEAK: Int = DECAF448_ERR_INVALID_TWEAK

/** Signature has non-canonical `R` or scalar `s >= l`. */
internal const val SCHNORR448_ERR_INVALID_SIG: Int = -100

/** Schnorr or partial signature verification equation did not hold. */
internal const val SCHNORR448_ERR_VERIFY_FAILED: Int = -101

/** BIP-32 master seed length is shorter than 16 bytes. */
internal const val SCHNORR448_ERR_INVALID_SEED: Int = -102

/** Hardened index rejected for public child key derivation. */
internal const val SCHNORR448_ERR_HARDENED_PUB: Int = -103

/** Derived key, aggregate key, or nonce cancelled to zero/identity. */
internal const val SCHNORR448_ERR_DERIVATION: Int = -104

/** Signer, nonce, or partial-signature count is `0` or exceeds `UINT32_MAX`. */
internal const val SCHNORR448_ERR_INVALID_SIGNER_COUNT: Int = -105

/** Nonce is non-canonical, identity (where disallowed), zeroed, or mismatched. */
internal const val SCHNORR448_ERR_INVALID_NONCE: Int = -106

/** `KeyAggContext` or `Session` contains non-canonical or invalid fields. */
internal const val SCHNORR448_ERR_INVALID_CONTEXT: Int = -107

/** Partial signature scalar is non-canonical (`>= l`). */
internal const val SCHNORR448_ERR_INVALID_PARTIAL_SIG: Int = -108

/** `extra_in_len` exceeds `UINT32_MAX`. */
internal const val SCHNORR448_ERR_INVALID_EXTRA_IN: Int = -109

// ============================================================================
// Top-Level StructLayout Aliases
// ============================================================================

internal val DECAF448_SCALAR_LAYOUT: StructLayout = Layouts.DECAF448_SCALAR_LAYOUT
internal val DECAF448_WIDE_SCALAR_LAYOUT: StructLayout = Layouts.DECAF448_WIDE_SCALAR_LAYOUT
internal val DECAF448_ELEMENT_LAYOUT: StructLayout = Layouts.DECAF448_ELEMENT_LAYOUT
internal val DECAF448_SECKEY_LAYOUT: StructLayout = Layouts.DECAF448_SECKEY_LAYOUT
internal val DECAF448_PUBKEY_LAYOUT: StructLayout = Layouts.DECAF448_PUBKEY_LAYOUT
internal val DECAF448_TWEAK_LAYOUT: StructLayout = Layouts.DECAF448_TWEAK_LAYOUT
internal val SCHNORR448_SIG_LAYOUT: StructLayout = Layouts.SCHNORR448_SIG_LAYOUT
internal val SCHNORR448_DIGEST_LAYOUT: StructLayout = Layouts.SCHNORR448_DIGEST_LAYOUT
internal val SCHNORR448_AUX_RAND_LAYOUT: StructLayout = Layouts.SCHNORR448_AUX_RAND_LAYOUT
internal val SCHNORR448_CHAINCODE_LAYOUT: StructLayout = Layouts.SCHNORR448_CHAINCODE_LAYOUT
internal val SCHNORR448_XPRV_LAYOUT: StructLayout = Layouts.SCHNORR448_XPRV_LAYOUT
internal val SCHNORR448_XPUB_LAYOUT: StructLayout = Layouts.SCHNORR448_XPUB_LAYOUT
internal val SCHNORR448_MUSIG2_SESSION_RAND_LAYOUT: StructLayout = Layouts.SCHNORR448_MUSIG2_SESSION_RAND_LAYOUT
internal val SCHNORR448_MUSIG2_PUBNONCE_LAYOUT: StructLayout = Layouts.SCHNORR448_MUSIG2_PUBNONCE_LAYOUT
internal val SCHNORR448_MUSIG2_AGGNONCE_LAYOUT: StructLayout = Layouts.SCHNORR448_MUSIG2_AGGNONCE_LAYOUT
internal val SCHNORR448_MUSIG2_PSIG_LAYOUT: StructLayout = Layouts.SCHNORR448_MUSIG2_PSIG_LAYOUT
internal val SCHNORR448_MUSIG2_SECNONCE_LAYOUT: StructLayout = Layouts.SCHNORR448_MUSIG2_SECNONCE_LAYOUT
internal val SCHNORR448_MUSIG2_KEYAGG_CTX_LAYOUT: StructLayout = Layouts.SCHNORR448_MUSIG2_KEYAGG_CTX_LAYOUT
internal val SCHNORR448_MUSIG2_SESSION_LAYOUT: StructLayout = Layouts.SCHNORR448_MUSIG2_SESSION_LAYOUT

/**
 * Raw Project Panama Foreign Function & Memory bindings for `include/decaf448.h` (21 functions)
 * and `include/schnorr448.h` (18 functions).
 */
internal object Schnorr448Ffi {
    private val LINKER: Linker = Linker.nativeLinker()

    /** Platform-canonical `size_t` layout (4 bytes on 32-bit, 8 bytes on 64-bit). */
    val C_SIZE_T: ValueLayout = LINKER.canonicalLayouts()["size_t"] as? ValueLayout
        ?: JAVA_LONG

    private fun downcall(
        lookup: SymbolLookup,
        name: String,
        descriptor: FunctionDescriptor,
        sizeTArgIndices: IntArray = intArrayOf(),
        criticalAllowHeap: Boolean = false,
    ): MethodHandle {
        val addr = lookup.find(name).orElseThrow {
            UnsatisfiedLinkError("Missing C ABI symbol `$name`")
        }
        val raw = if (criticalAllowHeap) {
            LINKER.downcallHandle(addr, descriptor, Linker.Option.critical(true))
        } else {
            LINKER.downcallHandle(addr, descriptor)
        }
        if (C_SIZE_T.byteSize() == 8L || sizeTArgIndices.isEmpty()) {
            return raw
        }
        // Adapt 32-bit `size_t` (`int`) arguments to `long` so `invokeExact` uses `Long` uniformly.
        var adaptedType = raw.type()
        for (idx in sizeTArgIndices) {
            adaptedType = adaptedType.changeParameterType(idx, Long::class.javaPrimitiveType)
        }
        return MethodHandles.explicitCastArguments(raw, adaptedType)
    }

    private fun decafDowncall(
        name: String,
        ret: MemoryLayout?,
        vararg args: MemoryLayout,
        sizeTArgIndices: IntArray = intArrayOf(),
        criticalAllowHeap: Boolean = false,
    ): MethodHandle {
        val desc = if (ret == null) FunctionDescriptor.ofVoid(*args) else FunctionDescriptor.of(ret, *args)
        return downcall(NativeLibrary.decaf448Lookup, name, desc, sizeTArgIndices, criticalAllowHeap)
    }

    private fun protoDowncall(
        name: String,
        vararg args: MemoryLayout,
        sizeTArgIndices: IntArray = intArrayOf(),
    ): MethodHandle {
        val desc = FunctionDescriptor.of(JAVA_INT, *args)
        return downcall(NativeLibrary.schnorr448Lookup, name, desc, sizeTArgIndices, false)
    }

    init {
        // Ensure struct layouts are verified eagerly on FFI load.
        check(Layouts.SCHNORR448_MUSIG2_SESSION_LAYOUT.byteSize() == 368L)
    }

    // ------------------------------------------------------------------------
    // Downcall MethodHandles: 21 `decaf448_*` functions
    // ------------------------------------------------------------------------

    val MH_decaf448_scalar_validate: MethodHandle =
        decafDowncall("decaf448_scalar_validate", JAVA_INT, ADDRESS)
    val MH_decaf448_scalar_reduce_wide: MethodHandle =
        decafDowncall("decaf448_scalar_reduce_wide", JAVA_INT, ADDRESS, ADDRESS)
    val MH_decaf448_scalar_add: MethodHandle =
        decafDowncall("decaf448_scalar_add", JAVA_INT, ADDRESS, ADDRESS, ADDRESS)
    val MH_decaf448_scalar_sub: MethodHandle =
        decafDowncall("decaf448_scalar_sub", JAVA_INT, ADDRESS, ADDRESS, ADDRESS)
    val MH_decaf448_scalar_mul: MethodHandle =
        decafDowncall("decaf448_scalar_mul", JAVA_INT, ADDRESS, ADDRESS, ADDRESS)
    val MH_decaf448_scalar_neg: MethodHandle =
        decafDowncall("decaf448_scalar_neg", JAVA_INT, ADDRESS, ADDRESS)

    val MH_decaf448_element_identity: MethodHandle =
        decafDowncall("decaf448_element_identity", JAVA_INT, ADDRESS)
    val MH_decaf448_element_generator: MethodHandle =
        decafDowncall("decaf448_element_generator", JAVA_INT, ADDRESS)
    val MH_decaf448_element_validate: MethodHandle =
        decafDowncall("decaf448_element_validate", JAVA_INT, ADDRESS)
    val MH_decaf448_element_equal: MethodHandle =
        decafDowncall("decaf448_element_equal", JAVA_INT, ADDRESS, ADDRESS)
    val MH_decaf448_element_add: MethodHandle =
        decafDowncall("decaf448_element_add", JAVA_INT, ADDRESS, ADDRESS, ADDRESS)
    val MH_decaf448_element_sub: MethodHandle =
        decafDowncall("decaf448_element_sub", JAVA_INT, ADDRESS, ADDRESS, ADDRESS)
    val MH_decaf448_element_neg: MethodHandle =
        decafDowncall("decaf448_element_neg", JAVA_INT, ADDRESS, ADDRESS)
    val MH_decaf448_element_scalarmul: MethodHandle =
        decafDowncall("decaf448_element_scalarmul", JAVA_INT, ADDRESS, ADDRESS, ADDRESS)
    val MH_decaf448_element_scalarmul_base: MethodHandle =
        decafDowncall("decaf448_element_scalarmul_base", JAVA_INT, ADDRESS, ADDRESS)

    val MH_decaf448_seckey_validate: MethodHandle =
        decafDowncall("decaf448_seckey_validate", JAVA_INT, ADDRESS)
    val MH_decaf448_pubkey_validate: MethodHandle =
        decafDowncall("decaf448_pubkey_validate", JAVA_INT, ADDRESS)
    val MH_decaf448_pubkey_from_seckey: MethodHandle =
        decafDowncall("decaf448_pubkey_from_seckey", JAVA_INT, ADDRESS, ADDRESS)
    val MH_decaf448_seckey_tweak_add: MethodHandle =
        decafDowncall("decaf448_seckey_tweak_add", JAVA_INT, ADDRESS, ADDRESS, ADDRESS)
    val MH_decaf448_pubkey_tweak_add: MethodHandle =
        decafDowncall("decaf448_pubkey_tweak_add", JAVA_INT, ADDRESS, ADDRESS, ADDRESS)

    val MH_decaf448_zeroize: MethodHandle =
        decafDowncall(
            "decaf448_zeroize",
            null,
            ADDRESS,
            C_SIZE_T,
            sizeTArgIndices = intArrayOf(1),
            criticalAllowHeap = true,
        )

    // ------------------------------------------------------------------------
    // Downcall MethodHandles: 18 `schnorr448_*` functions
    // ------------------------------------------------------------------------

    val MH_schnorr448_sign: MethodHandle =
        protoDowncall("schnorr448_sign", ADDRESS, ADDRESS, ADDRESS, ADDRESS)
    val MH_schnorr448_verify: MethodHandle =
        protoDowncall("schnorr448_verify", ADDRESS, ADDRESS, ADDRESS)

    val MH_schnorr448_bip32_master_from_seed: MethodHandle =
        protoDowncall(
            "schnorr448_bip32_master_from_seed",
            ADDRESS,
            ADDRESS,
            C_SIZE_T,
            sizeTArgIndices = intArrayOf(2),
        )
    val MH_schnorr448_bip32_xpub_from_xprv: MethodHandle =
        protoDowncall("schnorr448_bip32_xpub_from_xprv", ADDRESS, ADDRESS)
    val MH_schnorr448_bip32_derive_xprv: MethodHandle =
        protoDowncall("schnorr448_bip32_derive_xprv", ADDRESS, ADDRESS, JAVA_INT)
    val MH_schnorr448_bip32_derive_xpub: MethodHandle =
        protoDowncall("schnorr448_bip32_derive_xpub", ADDRESS, ADDRESS, JAVA_INT)
    val MH_schnorr448_bip32_derive_xpub_tweak: MethodHandle =
        protoDowncall("schnorr448_bip32_derive_xpub_tweak", ADDRESS, ADDRESS, ADDRESS, JAVA_INT)

    val MH_schnorr448_musig2_key_sort: MethodHandle =
        protoDowncall(
            "schnorr448_musig2_key_sort",
            ADDRESS,
            C_SIZE_T,
            sizeTArgIndices = intArrayOf(1),
        )
    val MH_schnorr448_musig2_key_agg: MethodHandle =
        protoDowncall(
            "schnorr448_musig2_key_agg",
            ADDRESS,
            ADDRESS,
            C_SIZE_T,
            sizeTArgIndices = intArrayOf(2),
        )
    val MH_schnorr448_musig2_apply_tweak: MethodHandle =
        protoDowncall("schnorr448_musig2_apply_tweak", ADDRESS, ADDRESS, ADDRESS)
    val MH_schnorr448_musig2_nonce_gen: MethodHandle =
        protoDowncall(
            "schnorr448_musig2_nonce_gen",
            ADDRESS,
            ADDRESS,
            ADDRESS,
            ADDRESS,
            ADDRESS,
            ADDRESS,
            ADDRESS,
            ADDRESS,
            C_SIZE_T,
            sizeTArgIndices = intArrayOf(8),
        )
    val MH_schnorr448_musig2_counter_nonce_gen: MethodHandle =
        protoDowncall(
            "schnorr448_musig2_counter_nonce_gen",
            ADDRESS,
            ADDRESS,
            JAVA_LONG,
            ADDRESS,
            ADDRESS,
            ADDRESS,
            ADDRESS,
            ADDRESS,
            C_SIZE_T,
            sizeTArgIndices = intArrayOf(8),
        )
    val MH_schnorr448_musig2_nonce_agg: MethodHandle =
        protoDowncall(
            "schnorr448_musig2_nonce_agg",
            ADDRESS,
            ADDRESS,
            C_SIZE_T,
            sizeTArgIndices = intArrayOf(2),
        )
    val MH_schnorr448_musig2_session_init: MethodHandle =
        protoDowncall("schnorr448_musig2_session_init", ADDRESS, ADDRESS, ADDRESS, ADDRESS)
    val MH_schnorr448_musig2_partial_sign: MethodHandle =
        protoDowncall("schnorr448_musig2_partial_sign", ADDRESS, ADDRESS, ADDRESS, ADDRESS)
    val MH_schnorr448_musig2_partial_verify: MethodHandle =
        protoDowncall("schnorr448_musig2_partial_verify", ADDRESS, ADDRESS, ADDRESS, ADDRESS)
    val MH_schnorr448_musig2_partial_sig_agg: MethodHandle =
        protoDowncall(
            "schnorr448_musig2_partial_sig_agg",
            ADDRESS,
            ADDRESS,
            C_SIZE_T,
            ADDRESS,
            sizeTArgIndices = intArrayOf(2),
        )
    val MH_schnorr448_musig2_deterministic_sign: MethodHandle =
        protoDowncall(
            "schnorr448_musig2_deterministic_sign",
            ADDRESS,
            ADDRESS,
            ADDRESS,
            ADDRESS,
            ADDRESS,
            C_SIZE_T,
            ADDRESS,
            C_SIZE_T,
            ADDRESS,
            ADDRESS,
            sizeTArgIndices = intArrayOf(5, 7),
        )

    // ------------------------------------------------------------------------
    // Typed `MemorySegment` Wrapper Functions: 21 `decaf448_*` functions
    // ------------------------------------------------------------------------

    fun decaf448_scalar_validate(s: MemorySegment): Int =
        MH_decaf448_scalar_validate.invokeExact(s) as Int

    fun decaf448_scalar_reduce_wide(out: MemorySegment, wide: MemorySegment): Int =
        MH_decaf448_scalar_reduce_wide.invokeExact(out, wide) as Int

    fun decaf448_scalar_add(out: MemorySegment, a: MemorySegment, b: MemorySegment): Int =
        MH_decaf448_scalar_add.invokeExact(out, a, b) as Int

    fun decaf448_scalar_sub(out: MemorySegment, a: MemorySegment, b: MemorySegment): Int =
        MH_decaf448_scalar_sub.invokeExact(out, a, b) as Int

    fun decaf448_scalar_mul(out: MemorySegment, a: MemorySegment, b: MemorySegment): Int =
        MH_decaf448_scalar_mul.invokeExact(out, a, b) as Int

    fun decaf448_scalar_neg(out: MemorySegment, a: MemorySegment): Int =
        MH_decaf448_scalar_neg.invokeExact(out, a) as Int

    fun decaf448_element_identity(out: MemorySegment): Int =
        MH_decaf448_element_identity.invokeExact(out) as Int

    fun decaf448_element_generator(out: MemorySegment): Int =
        MH_decaf448_element_generator.invokeExact(out) as Int

    fun decaf448_element_validate(elem: MemorySegment): Int =
        MH_decaf448_element_validate.invokeExact(elem) as Int

    fun decaf448_element_equal(a: MemorySegment, b: MemorySegment): Int =
        MH_decaf448_element_equal.invokeExact(a, b) as Int

    fun decaf448_element_add(out: MemorySegment, a: MemorySegment, b: MemorySegment): Int =
        MH_decaf448_element_add.invokeExact(out, a, b) as Int

    fun decaf448_element_sub(out: MemorySegment, a: MemorySegment, b: MemorySegment): Int =
        MH_decaf448_element_sub.invokeExact(out, a, b) as Int

    fun decaf448_element_neg(out: MemorySegment, a: MemorySegment): Int =
        MH_decaf448_element_neg.invokeExact(out, a) as Int

    fun decaf448_element_scalarmul(out: MemorySegment, point: MemorySegment, scalar: MemorySegment): Int =
        MH_decaf448_element_scalarmul.invokeExact(out, point, scalar) as Int

    fun decaf448_element_scalarmul_base(out: MemorySegment, scalar: MemorySegment): Int =
        MH_decaf448_element_scalarmul_base.invokeExact(out, scalar) as Int

    fun decaf448_seckey_validate(sk: MemorySegment): Int =
        MH_decaf448_seckey_validate.invokeExact(sk) as Int

    fun decaf448_pubkey_validate(pk: MemorySegment): Int =
        MH_decaf448_pubkey_validate.invokeExact(pk) as Int

    fun decaf448_pubkey_from_seckey(outPk: MemorySegment, sk: MemorySegment): Int =
        MH_decaf448_pubkey_from_seckey.invokeExact(outPk, sk) as Int

    fun decaf448_seckey_tweak_add(outSk: MemorySegment, sk: MemorySegment, tweak: MemorySegment): Int =
        MH_decaf448_seckey_tweak_add.invokeExact(outSk, sk, tweak) as Int

    fun decaf448_pubkey_tweak_add(outPk: MemorySegment, pk: MemorySegment, tweak: MemorySegment): Int =
        MH_decaf448_pubkey_tweak_add.invokeExact(outPk, pk, tweak) as Int

    fun decaf448_zeroize(ptr: MemorySegment, len: Long) {
        MH_decaf448_zeroize.invokeExact(ptr, len)
    }

    // ------------------------------------------------------------------------
    // Typed `MemorySegment` Wrapper Functions: 18 `schnorr448_*` functions
    // ------------------------------------------------------------------------

    fun schnorr448_sign(
        outSig: MemorySegment,
        sk: MemorySegment,
        digest: MemorySegment,
        auxRand: MemorySegment,
    ): Int = MH_schnorr448_sign.invokeExact(outSig, sk, digest, auxRand) as Int

    fun schnorr448_verify(
        pk: MemorySegment,
        digest: MemorySegment,
        sig: MemorySegment,
    ): Int = MH_schnorr448_verify.invokeExact(pk, digest, sig) as Int

    fun schnorr448_bip32_master_from_seed(
        outXprv: MemorySegment,
        seed: MemorySegment,
        seedLen: Long,
    ): Int = MH_schnorr448_bip32_master_from_seed.invokeExact(outXprv, seed, seedLen) as Int

    fun schnorr448_bip32_xpub_from_xprv(
        outXpub: MemorySegment,
        xprv: MemorySegment,
    ): Int = MH_schnorr448_bip32_xpub_from_xprv.invokeExact(outXpub, xprv) as Int

    fun schnorr448_bip32_derive_xprv(
        outChild: MemorySegment,
        parent: MemorySegment,
        index: UInt,
    ): Int = MH_schnorr448_bip32_derive_xprv.invokeExact(outChild, parent, index.toInt()) as Int

    fun schnorr448_bip32_derive_xpub(
        outChild: MemorySegment,
        parent: MemorySegment,
        index: UInt,
    ): Int = MH_schnorr448_bip32_derive_xpub.invokeExact(outChild, parent, index.toInt()) as Int

    fun schnorr448_bip32_derive_xpub_tweak(
        outChild: MemorySegment,
        outTweak: MemorySegment,
        parent: MemorySegment,
        index: UInt,
    ): Int = MH_schnorr448_bip32_derive_xpub_tweak.invokeExact(outChild, outTweak, parent, index.toInt()) as Int

    fun schnorr448_musig2_key_sort(
        pubkeys: MemorySegment,
        count: Long,
    ): Int = MH_schnorr448_musig2_key_sort.invokeExact(pubkeys, count) as Int

    fun schnorr448_musig2_key_agg(
        outCtx: MemorySegment,
        pubkeys: MemorySegment,
        count: Long,
    ): Int = MH_schnorr448_musig2_key_agg.invokeExact(outCtx, pubkeys, count) as Int

    fun schnorr448_musig2_apply_tweak(
        outCtx: MemorySegment,
        ctx: MemorySegment,
        tweak: MemorySegment,
    ): Int = MH_schnorr448_musig2_apply_tweak.invokeExact(outCtx, ctx, tweak) as Int

    fun schnorr448_musig2_nonce_gen(
        outSecnonce: MemorySegment,
        outPubnonce: MemorySegment,
        sessionRand: MemorySegment,
        sk: MemorySegment,
        pk: MemorySegment,
        aggpk: MemorySegment,
        digest: MemorySegment,
        extraIn: MemorySegment,
        extraInLen: Long,
    ): Int = MH_schnorr448_musig2_nonce_gen.invokeExact(
        outSecnonce,
        outPubnonce,
        sessionRand,
        sk,
        pk,
        aggpk,
        digest,
        extraIn,
        extraInLen,
    ) as Int

    fun schnorr448_musig2_counter_nonce_gen(
        outSecnonce: MemorySegment,
        outPubnonce: MemorySegment,
        counter: ULong,
        sk: MemorySegment,
        pk: MemorySegment,
        aggpk: MemorySegment,
        digest: MemorySegment,
        extraIn: MemorySegment,
        extraInLen: Long,
    ): Int = MH_schnorr448_musig2_counter_nonce_gen.invokeExact(
        outSecnonce,
        outPubnonce,
        counter.toLong(),
        sk,
        pk,
        aggpk,
        digest,
        extraIn,
        extraInLen,
    ) as Int

    fun schnorr448_musig2_nonce_agg(
        outAggnonce: MemorySegment,
        pubnonces: MemorySegment,
        count: Long,
    ): Int = MH_schnorr448_musig2_nonce_agg.invokeExact(outAggnonce, pubnonces, count) as Int

    fun schnorr448_musig2_session_init(
        outSession: MemorySegment,
        keyaggCtx: MemorySegment,
        aggnonce: MemorySegment,
        digest: MemorySegment,
    ): Int = MH_schnorr448_musig2_session_init.invokeExact(outSession, keyaggCtx, aggnonce, digest) as Int

    fun schnorr448_musig2_partial_sign(
        outPsig: MemorySegment,
        secnonce: MemorySegment,
        sk: MemorySegment,
        session: MemorySegment,
    ): Int = MH_schnorr448_musig2_partial_sign.invokeExact(outPsig, secnonce, sk, session) as Int

    fun schnorr448_musig2_partial_verify(
        psig: MemorySegment,
        pubnonce: MemorySegment,
        pk: MemorySegment,
        session: MemorySegment,
    ): Int = MH_schnorr448_musig2_partial_verify.invokeExact(psig, pubnonce, pk, session) as Int

    fun schnorr448_musig2_partial_sig_agg(
        outSig: MemorySegment,
        psigs: MemorySegment,
        count: Long,
        session: MemorySegment,
    ): Int = MH_schnorr448_musig2_partial_sig_agg.invokeExact(outSig, psigs, count, session) as Int

    fun schnorr448_musig2_deterministic_sign(
        outPubnonce: MemorySegment,
        outPsig: MemorySegment,
        sk: MemorySegment,
        aggothernonce: MemorySegment,
        pubkeys: MemorySegment,
        pubkeyCount: Long,
        tweaks: MemorySegment,
        tweakCount: Long,
        digest: MemorySegment,
        auxRand: MemorySegment,
    ): Int = MH_schnorr448_musig2_deterministic_sign.invokeExact(
        outPubnonce,
        outPsig,
        sk,
        aggothernonce,
        pubkeys,
        pubkeyCount,
        tweaks,
        tweakCount,
        digest,
        auxRand,
    ) as Int
}

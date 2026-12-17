package org.lnpbp.schnorr448

/**
 * Sealed exception hierarchy returned by Decaf448 key, Schnorr signature, BIP-32,
 * and MuSig2* operations.
 */
sealed class Schnorr448Exception(message: String) : Exception(message) {
    /** Secret key is zero or not a canonical scalar (`>= l`). */
    class InvalidSecretKey :
        Schnorr448Exception("invalid Decaf448 secret key (zero or non-canonical >= l)") {
        override fun equals(other: Any?): Boolean = other is InvalidSecretKey
        override fun hashCode(): Int = InvalidSecretKey::class.hashCode()
    }

    /** Public key is not a canonical RFC 9496 Decaf448 encoding or equals the identity element. */
    class InvalidPublicKey :
        Schnorr448Exception("invalid Decaf448 public key (non-canonical or identity element)") {
        override fun equals(other: Any?): Boolean = other is InvalidPublicKey
        override fun hashCode(): Int = InvalidPublicKey::class.hashCode()
    }

    /** Signature has a non-canonical `R` encoding or scalar `s >= l`. */
    class InvalidSignature :
        Schnorr448Exception("invalid Schnorr signature encoding (non-canonical R or s >= l)") {
        override fun equals(other: Any?): Boolean = other is InvalidSignature
        override fun hashCode(): Int = InvalidSignature::class.hashCode()
    }

    /** Schnorr or MuSig2* partial signature verification equation did not hold. */
    class VerificationFailed :
        Schnorr448Exception("Schnorr signature verification failed") {
        override fun equals(other: Any?): Boolean = other is VerificationFailed
        override fun hashCode(): Int = VerificationFailed::class.hashCode()
    }

    /** BIP-32 master seed is shorter than [MIN_SEED_LEN] (16 bytes). */
    class InvalidSeed :
        Schnorr448Exception("BIP-32 seed must be at least 16 bytes") {
        override fun equals(other: Any?): Boolean = other is InvalidSeed
        override fun hashCode(): Int = InvalidSeed::class.hashCode()
    }

    /** Hardened child index (`>= 0x8000_0000`) is not supported for public derivation. */
    class HardenedPublicDerivation :
        Schnorr448Exception("cannot derive hardened child index from extended public key") {
        override fun equals(other: Any?): Boolean = other is HardenedPublicDerivation
        override fun hashCode(): Int = HardenedPublicDerivation::class.hashCode()
    }

    /** Derived master key, child key, aggregate key, tweaked key, or nonce cancelled to zero/identity. */
    class DerivationFailed :
        Schnorr448Exception("derived key, aggregate key, or nonce cancelled to zero/identity") {
        override fun equals(other: Any?): Boolean = other is DerivationFailed
        override fun hashCode(): Int = DerivationFailed::class.hashCode()
    }

    /** Signer, nonce, or partial-signature collection is empty or exceeds `UINT32_MAX`. */
    class InvalidSignerCount :
        Schnorr448Exception("invalid MuSig2* signer, nonce, or partial-signature count") {
        override fun equals(other: Any?): Boolean = other is InvalidSignerCount
        override fun hashCode(): Int = InvalidSignerCount::class.hashCode()
    }

    /** MuSig2* nonce is non-canonical, identity (where disallowed), zeroed, or pk-mismatched. */
    class InvalidNonce :
        Schnorr448Exception("invalid MuSig2* nonce (non-canonical, identity, zeroed, or mismatched)") {
        override fun equals(other: Any?): Boolean = other is InvalidNonce
        override fun hashCode(): Int = InvalidNonce::class.hashCode()
    }

    /** MuSig2* `KeyAggContext` or `Session` contains non-canonical or invalid fields. */
    class InvalidContext :
        Schnorr448Exception("invalid MuSig2* key-aggregation context or signing session") {
        override fun equals(other: Any?): Boolean = other is InvalidContext
        override fun hashCode(): Int = InvalidContext::class.hashCode()
    }

    /** MuSig2* partial signature scalar is non-canonical (`>= l`). */
    class InvalidPartialSig :
        Schnorr448Exception("invalid MuSig2* partial signature scalar (non-canonical >= l)") {
        override fun equals(other: Any?): Boolean = other is InvalidPartialSig
        override fun hashCode(): Int = InvalidPartialSig::class.hashCode()
    }

    /** MuSig2* `extraIn` length exceeds `UINT32_MAX`. */
    class InvalidExtraInput :
        Schnorr448Exception("MuSig2* extra_in length exceeds u32::MAX") {
        override fun equals(other: Any?): Boolean = other is InvalidExtraInput
        override fun hashCode(): Int = InvalidExtraInput::class.hashCode()
    }

    /** Additive tweak is not a canonical scalar (`>= l`). */
    class InvalidTweak :
        Schnorr448Exception("invalid Decaf448 tweak scalar (non-canonical >= l)") {
        override fun equals(other: Any?): Boolean = other is InvalidTweak
        override fun hashCode(): Int = InvalidTweak::class.hashCode()
    }

    /** Scalar is not canonical (`>= l`). */
    class InvalidScalar :
        Schnorr448Exception("invalid Decaf448 scalar (non-canonical >= l)") {
        override fun equals(other: Any?): Boolean = other is InvalidScalar
        override fun hashCode(): Int = InvalidScalar::class.hashCode()
    }

    /** Group element is not a valid canonical RFC 9496 Section 5.3.1 Decaf448 encoding. */
    class InvalidElement :
        Schnorr448Exception("invalid RFC 9496 Decaf448 element encoding") {
        override fun equals(other: Any?): Boolean = other is InvalidElement
        override fun hashCode(): Int = InvalidElement::class.hashCode()
    }

    /** Input byte array length did not match the expected fixed size. */
    class InvalidLength(val expected: Int, val actual: Int) :
        Schnorr448Exception("expected $expected bytes, got $actual") {
        override fun equals(other: Any?): Boolean =
            other is InvalidLength && expected == other.expected && actual == other.actual

        override fun hashCode(): Int = 31 * expected + actual
    }

    /** Hexadecimal string has invalid length or contains non-hexadecimal characters. */
    class InvalidHex :
        Schnorr448Exception("invalid hexadecimal string") {
        override fun equals(other: Any?): Boolean = other is InvalidHex
        override fun hashCode(): Int = InvalidHex::class.hashCode()
    }

    /** BIP-32 child index or derivation path string is malformed or out of range (`>= 2^31`). */
    class InvalidChildIndex :
        Schnorr448Exception("invalid BIP-32 child index or derivation path") {
        override fun equals(other: Any?): Boolean = other is InvalidChildIndex
        override fun hashCode(): Int = InvalidChildIndex::class.hashCode()
    }

    companion object {
        fun fromProtoStatus(rc: Int, keyIsPublic: Boolean): Schnorr448Exception = when (rc) {
            SCHNORR448_ERR_INVALID_KEY -> if (keyIsPublic) InvalidPublicKey() else InvalidSecretKey()
            SCHNORR448_ERR_INVALID_SIG -> InvalidSignature()
            SCHNORR448_ERR_VERIFY_FAILED -> VerificationFailed()
            SCHNORR448_ERR_INVALID_SEED -> InvalidSeed()
            SCHNORR448_ERR_HARDENED_PUB -> HardenedPublicDerivation()
            SCHNORR448_ERR_DERIVATION -> DerivationFailed()
            SCHNORR448_ERR_INVALID_SIGNER_COUNT -> InvalidSignerCount()
            SCHNORR448_ERR_INVALID_NONCE -> InvalidNonce()
            SCHNORR448_ERR_INVALID_CONTEXT -> InvalidContext()
            SCHNORR448_ERR_INVALID_PARTIAL_SIG -> InvalidPartialSig()
            SCHNORR448_ERR_INVALID_EXTRA_IN -> InvalidExtraInput()
            SCHNORR448_ERR_INVALID_TWEAK -> InvalidTweak()
            DECAF448_ERR_INVALID_SCALAR -> InvalidScalar()
            DECAF448_ERR_INVALID_ELEMENT -> InvalidElement()
            else -> throw IllegalStateException("Unexpected C ABI status code: $rc")
        }
    }
}

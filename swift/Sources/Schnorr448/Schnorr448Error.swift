internal import _CSchnorr448
import Foundation

/// Errors returned by Decaf448 key, Schnorr signature, BIP-32, and MuSig2* operations.
public enum Schnorr448Error: Error, Equatable, Hashable, Sendable, CustomStringConvertible {
    /// Secret key is zero or not a canonical scalar (`>= l`).
    case invalidSecretKey
    /// Public key is not a canonical RFC 9496 Decaf448 encoding or equals the identity element.
    case invalidPublicKey
    /// Signature has a non-canonical `R` encoding or scalar `s >= l`.
    case invalidSignature
    /// Schnorr or MuSig2* partial signature verification equation did not hold.
    case verificationFailed
    /// BIP-32 master seed is shorter than `Schnorr448.minSeedLength` (16 bytes).
    case invalidSeed
    /// Hardened child index (`>= 0x8000_0000`) is not supported for public derivation.
    case hardenedPublicDerivation
    /// Derived master key, child key, aggregate key, tweaked key, or nonce cancelled to zero/identity.
    case derivationFailed
    /// Signer, nonce, or partial-signature collection is empty or exceeds `UInt32.max`.
    case invalidSignerCount
    /// MuSig2* nonce is non-canonical, identity (where disallowed), zeroed, or pk-mismatched.
    case invalidNonce
    /// MuSig2* `KeyAggContext` or `Session` contains non-canonical or invalid fields.
    case invalidContext
    /// MuSig2* partial signature scalar is non-canonical (`>= l`).
    case invalidPartialSig
    /// MuSig2* `extraIn` slice length exceeds `UInt32.max`.
    case invalidExtraInput
    /// Additive tweak is not a canonical scalar (`>= l`).
    case invalidTweak
    /// Scalar is not canonical (`>= l`).
    case invalidScalar
    /// Group element is not a valid canonical RFC 9496 Section 5.3.1 Decaf448 encoding.
    case invalidElement
    /// Input byte sequence length did not match the expected fixed size.
    case invalidLength(expected: Int, actual: Int)
    /// Hexadecimal string has invalid length or contains non-hexadecimal characters.
    case invalidHex
    /// BIP-32 child index or derivation path string is malformed or out of range (`>= 2^31`).
    case invalidChildIndex

    internal static func fromProtoStatus(_ rc: Int32, keyIsPublic: Bool) -> Schnorr448Error {
        switch rc {
        case SCHNORR448_ERR_INVALID_KEY.rawValue:
            return keyIsPublic ? .invalidPublicKey : .invalidSecretKey
        case SCHNORR448_ERR_INVALID_SIG.rawValue:
            return .invalidSignature
        case SCHNORR448_ERR_VERIFY_FAILED.rawValue:
            return .verificationFailed
        case SCHNORR448_ERR_INVALID_SEED.rawValue:
            return .invalidSeed
        case SCHNORR448_ERR_HARDENED_PUB.rawValue:
            return .hardenedPublicDerivation
        case SCHNORR448_ERR_DERIVATION.rawValue:
            return .derivationFailed
        case SCHNORR448_ERR_INVALID_SIGNER_COUNT.rawValue:
            return .invalidSignerCount
        case SCHNORR448_ERR_INVALID_NONCE.rawValue:
            return .invalidNonce
        case SCHNORR448_ERR_INVALID_CONTEXT.rawValue:
            return .invalidContext
        case SCHNORR448_ERR_INVALID_PARTIAL_SIG.rawValue:
            return .invalidPartialSig
        case SCHNORR448_ERR_INVALID_EXTRA_IN.rawValue:
            return .invalidExtraInput
        case SCHNORR448_ERR_INVALID_TWEAK.rawValue:
            return .invalidTweak
        case DECAF448_ERR_INVALID_SCALAR.rawValue:
            return .invalidScalar
        case DECAF448_ERR_INVALID_ELEMENT.rawValue:
            return .invalidElement
        default:
            preconditionFailure("Unexpected C ABI status code: \(rc)")
        }
    }

    public var description: String {
        switch self {
        case .invalidSecretKey:
            return "invalid Decaf448 secret key (zero or non-canonical >= l)"
        case .invalidPublicKey:
            return "invalid Decaf448 public key (non-canonical or identity element)"
        case .invalidSignature:
            return "invalid Schnorr signature encoding (non-canonical R or s >= l)"
        case .verificationFailed:
            return "Schnorr signature verification failed"
        case .invalidSeed:
            return "BIP-32 seed must be at least 16 bytes"
        case .hardenedPublicDerivation:
            return "cannot derive hardened child index from extended public key"
        case .derivationFailed:
            return "derived key, aggregate key, or nonce cancelled to zero/identity"
        case .invalidSignerCount:
            return "invalid MuSig2* signer, nonce, or partial-signature count"
        case .invalidNonce:
            return "invalid MuSig2* nonce (non-canonical, identity, zeroed, or mismatched)"
        case .invalidContext:
            return "invalid MuSig2* key-aggregation context or signing session"
        case .invalidPartialSig:
            return "invalid MuSig2* partial signature scalar (non-canonical >= l)"
        case .invalidExtraInput:
            return "MuSig2* extraIn length exceeds UInt32.max"
        case .invalidTweak:
            return "invalid Decaf448 tweak scalar (non-canonical >= l)"
        case .invalidScalar:
            return "invalid Decaf448 scalar (non-canonical >= l)"
        case .invalidElement:
            return "invalid RFC 9496 Decaf448 element encoding"
        case let .invalidLength(expected, actual):
            return "expected \(expected) bytes, got \(actual)"
        case .invalidHex:
            return "invalid hexadecimal string"
        case .invalidChildIndex:
            return "invalid BIP-32 child index or derivation path"
        }
    }
}

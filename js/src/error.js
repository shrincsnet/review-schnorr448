import * as ffi from './_wasm.js';

/**
 * Enumeration of all 18 error codes thrown by `Schnorr448Error`.
 */
export const ErrorCode = Object.freeze({
  INVALID_SECRET_KEY: 'INVALID_SECRET_KEY',
  INVALID_PUBLIC_KEY: 'INVALID_PUBLIC_KEY',
  INVALID_SIGNATURE: 'INVALID_SIGNATURE',
  VERIFICATION_FAILED: 'VERIFICATION_FAILED',
  INVALID_SEED: 'INVALID_SEED',
  HARDENED_PUBLIC_DERIVATION: 'HARDENED_PUBLIC_DERIVATION',
  DERIVATION_FAILED: 'DERIVATION_FAILED',
  INVALID_SIGNER_COUNT: 'INVALID_SIGNER_COUNT',
  INVALID_NONCE: 'INVALID_NONCE',
  INVALID_CONTEXT: 'INVALID_CONTEXT',
  INVALID_PARTIAL_SIG: 'INVALID_PARTIAL_SIG',
  INVALID_EXTRA_INPUT: 'INVALID_EXTRA_INPUT',
  INVALID_TWEAK: 'INVALID_TWEAK',
  INVALID_SCALAR: 'INVALID_SCALAR',
  INVALID_ELEMENT: 'INVALID_ELEMENT',
  INVALID_LENGTH: 'INVALID_LENGTH',
  INVALID_HEX: 'INVALID_HEX',
  INVALID_CHILD_INDEX: 'INVALID_CHILD_INDEX',
});

const DEFAULT_MESSAGES = Object.freeze({
  [ErrorCode.INVALID_SECRET_KEY]:
    'invalid Decaf448 secret key (zero or non-canonical >= l)',
  [ErrorCode.INVALID_PUBLIC_KEY]:
    'invalid Decaf448 public key (non-canonical or identity element)',
  [ErrorCode.INVALID_SIGNATURE]:
    'invalid Schnorr signature encoding (non-canonical R or s >= l)',
  [ErrorCode.VERIFICATION_FAILED]: 'Schnorr signature verification failed',
  [ErrorCode.INVALID_SEED]: 'BIP-32 seed must be at least 16 bytes',
  [ErrorCode.HARDENED_PUBLIC_DERIVATION]:
    'cannot derive hardened child index from extended public key',
  [ErrorCode.DERIVATION_FAILED]:
    'derived key, aggregate key, or nonce cancelled to zero/identity',
  [ErrorCode.INVALID_SIGNER_COUNT]:
    'invalid MuSig2* signer, nonce, or partial-signature count',
  [ErrorCode.INVALID_NONCE]:
    'invalid MuSig2* nonce (non-canonical, identity, zeroed, or mismatched)',
  [ErrorCode.INVALID_CONTEXT]:
    'invalid MuSig2* key-aggregation context or signing session',
  [ErrorCode.INVALID_PARTIAL_SIG]:
    'invalid MuSig2* partial signature scalar (non-canonical >= l)',
  [ErrorCode.INVALID_EXTRA_INPUT]: 'MuSig2* extra_in length exceeds UINT32_MAX',
  [ErrorCode.INVALID_TWEAK]:
    'invalid Decaf448 tweak scalar (non-canonical >= l)',
  [ErrorCode.INVALID_SCALAR]: 'invalid Decaf448 scalar (non-canonical >= l)',
  [ErrorCode.INVALID_ELEMENT]: 'invalid RFC 9496 Decaf448 element encoding',
  [ErrorCode.INVALID_HEX]: 'invalid hexadecimal string',
  [ErrorCode.INVALID_CHILD_INDEX]:
    'invalid BIP-32 child index or derivation path',
});

/**
 * Structured error thrown by Decaf448 key, Schnorr signature, BIP-32, and MuSig2* operations.
 */
export class Schnorr448Error extends Error {
  /**
   * @param {string} code
   * @param {{ message?: string, expected?: number, actual?: number }} [details]
   */
  constructor(code, details = undefined) {
    const expected = details?.expected;
    const actual = details?.actual;
    const message =
      details?.message ??
      (code === ErrorCode.INVALID_LENGTH
        ? `expected ${expected} bytes, got ${actual}`
        : DEFAULT_MESSAGES[code] ?? `schnorr448 error (${code})`);
    super(message);
    this.name = 'Schnorr448Error';
    this.code = code;
    if (expected !== undefined) {
      this.expected = expected;
    }
    if (actual !== undefined) {
      this.actual = actual;
    }
  }

  /**
   * Constructs an `INVALID_LENGTH` error carrying `.expected` and `.actual`.
   */
  static invalidLength(expected, actual) {
    return new Schnorr448Error(ErrorCode.INVALID_LENGTH, { expected, actual });
  }

  /**
   * Maps a negative C ABI status code to its typed `Schnorr448Error`.
   */
  static fromProtoStatus(rc, keyIsPublic = false) {
    switch (rc) {
      case ffi.SCHNORR448_ERR_INVALID_KEY:
        return new Schnorr448Error(
          keyIsPublic ? ErrorCode.INVALID_PUBLIC_KEY : ErrorCode.INVALID_SECRET_KEY,
        );
      case ffi.SCHNORR448_ERR_INVALID_SIG:
        return new Schnorr448Error(ErrorCode.INVALID_SIGNATURE);
      case ffi.SCHNORR448_ERR_VERIFY_FAILED:
        return new Schnorr448Error(ErrorCode.VERIFICATION_FAILED);
      case ffi.SCHNORR448_ERR_INVALID_SEED:
        return new Schnorr448Error(ErrorCode.INVALID_SEED);
      case ffi.SCHNORR448_ERR_HARDENED_PUB:
        return new Schnorr448Error(ErrorCode.HARDENED_PUBLIC_DERIVATION);
      case ffi.SCHNORR448_ERR_DERIVATION:
        return new Schnorr448Error(ErrorCode.DERIVATION_FAILED);
      case ffi.SCHNORR448_ERR_INVALID_SIGNER_COUNT:
        return new Schnorr448Error(ErrorCode.INVALID_SIGNER_COUNT);
      case ffi.SCHNORR448_ERR_INVALID_NONCE:
        return new Schnorr448Error(ErrorCode.INVALID_NONCE);
      case ffi.SCHNORR448_ERR_INVALID_CONTEXT:
        return new Schnorr448Error(ErrorCode.INVALID_CONTEXT);
      case ffi.SCHNORR448_ERR_INVALID_PARTIAL_SIG:
        return new Schnorr448Error(ErrorCode.INVALID_PARTIAL_SIG);
      case ffi.SCHNORR448_ERR_INVALID_EXTRA_IN:
        return new Schnorr448Error(ErrorCode.INVALID_EXTRA_INPUT);
      case ffi.SCHNORR448_ERR_INVALID_TWEAK:
        return new Schnorr448Error(ErrorCode.INVALID_TWEAK);
      case ffi.DECAF448_ERR_INVALID_SCALAR:
        return new Schnorr448Error(ErrorCode.INVALID_SCALAR);
      case ffi.DECAF448_ERR_INVALID_ELEMENT:
        return new Schnorr448Error(ErrorCode.INVALID_ELEMENT);
      default:
        throw new Error(`unexpected C ABI status code: ${rc}`);
    }
  }
}

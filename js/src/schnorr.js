import { ELEMENT_LEN, Element, SCALAR_LEN, Scalar } from './decaf448.js';
import { ErrorCode, Schnorr448Error } from './error.js';
import * as ffi from './_wasm.js';
import { PublicKey, SecretKey } from './keys.js';
import {
  CUSTOM_INSPECT,
  compareBytesLex,
  ctEq,
  decodeHex,
  encodeHexLower,
  encodeHexUpper,
  requireFixedBytes,
  zeroize,
} from './util.js';

export const SIGNATURE_LEN = ffi.SCHNORR448_SIG_LEN;
export const DIGEST_LEN = ffi.SCHNORR448_DIGEST_LEN;
export const AUX_RAND_LEN = ffi.SCHNORR448_AUX_RAND_LEN;

const SIG_TOKEN = Symbol('Signature.internal');

/**
 * Canonical 112-byte Schnorr signature `(R || s)` over Decaf448.
 */
export class Signature {
  #bytes;

  constructor(token, ownedBytes) {
    if (token !== SIG_TOKEN) {
      throw new TypeError(
        'Signature cannot be constructed directly; use Signature.fromBytes(), Signature.fromComponents(), or Signature.fromHex()',
      );
    }
    this.#bytes = ownedBytes;
  }

  /**
   * Validates and constructs a canonical 112-byte `(R || s)` Schnorr signature.
   * Rejects non-canonical `R` encodings or `s >= l` with `INVALID_SIGNATURE`.
   */
  static fromBytes(bytes) {
    requireFixedBytes(bytes, SIGNATURE_LEN, 'signature');
    const valid = ffi.withScratch((arena) => {
      const sigPtr = arena.allocBytes(bytes);
      const rOk = ffi.raw.decaf448_element_validate(sigPtr) === ffi.DECAF448_OK;
      const sOk = ffi.raw.decaf448_scalar_validate(sigPtr + ELEMENT_LEN) === ffi.DECAF448_OK;
      return rOk && sOk;
    });
    if (!valid) {
      throw new Schnorr448Error(ErrorCode.INVALID_SIGNATURE);
    }
    return new Signature(SIG_TOKEN, bytes.slice());
  }

  static fromSlice(bytes) {
    return Signature.fromBytes(bytes);
  }

  /**
   * Constructs a signature from raw 56-byte `R` and `s` components, validating both.
   */
  static fromComponents(r, s) {
    requireFixedBytes(r, ELEMENT_LEN, 'signature R');
    requireFixedBytes(s, SCALAR_LEN, 'signature s');
    const combined = new Uint8Array(SIGNATURE_LEN);
    combined.set(r, 0);
    combined.set(s, ELEMENT_LEN);
    return Signature.fromBytes(combined);
  }

  static fromHex(hex) {
    return Signature.fromBytes(decodeHex(hex, SIGNATURE_LEN, false));
  }

  /**
   * Internal unchecked constructor used by C ABI outputs that are guaranteed canonical.
   */
  static _fromValidatedBytes(ownedBytes) {
    return new Signature(SIG_TOKEN, ownedBytes);
  }

  toBytes() {
    return this.#bytes.slice();
  }

  toHex() {
    return encodeHexLower(this.#bytes);
  }

  toUpperHex() {
    return encodeHexUpper(this.#bytes);
  }

  rBytes() {
    return this.#bytes.slice(0, ELEMENT_LEN);
  }

  sBytes() {
    return this.#bytes.slice(ELEMENT_LEN, SIGNATURE_LEN);
  }

  rElement() {
    return Element.fromBytes(this.rBytes());
  }

  sScalar() {
    const sRaw = this.sBytes();
    try {
      return Scalar.fromBytes(sRaw);
    } finally {
      zeroize(sRaw);
    }
  }

  equals(other) {
    return other instanceof Signature && ctEq(this.#bytes, other.#bytes);
  }

  compare(other) {
    if (!(other instanceof Signature)) {
      throw new TypeError('Signature.compare expected a Signature');
    }
    return compareBytesLex(this.#bytes, other.#bytes);
  }

  toString() {
    return this.toHex();
  }

  [CUSTOM_INSPECT]() {
    return `Signature(${this.toHex()})`;
  }

  get [Symbol.toStringTag]() {
    return 'Signature';
  }
}

export function signSeckeyRawBytes(skBytes, digest, auxRand = null) {
  requireFixedBytes(skBytes, SCALAR_LEN, 'secret key');
  requireFixedBytes(digest, DIGEST_LEN, 'digest');
  if (auxRand !== null && auxRand !== undefined) {
    requireFixedBytes(auxRand, AUX_RAND_LEN, 'auxRand');
  }

  const sigBytes = ffi.withScratch((arena) => {
    const outSigPtr = arena.alloc(SIGNATURE_LEN);
    const skPtr = arena.allocBytes(skBytes, true);
    const digestPtr = arena.allocBytes(digest);
    const auxPtr = arena.allocNullableBytes(auxRand, true);
    const rc = ffi.raw.schnorr448_sign(outSigPtr, skPtr, digestPtr, auxPtr);
    if (rc !== ffi.SCHNORR448_OK) {
      throw Schnorr448Error.fromProtoStatus(rc, false);
    }
    return arena.readBytes(outSigPtr, SIGNATURE_LEN);
  });
  return Signature._fromValidatedBytes(sigBytes);
}

/**
 * Produces a 112-byte hedged deterministic Schnorr `Signature` over a 32-byte
 * pre-hashed `digest` under `sk`. Passing `auxRand = null` or `undefined` yields
 * the identical deterministic signature as `new Uint8Array(32)`.
 */
export function sign(sk, digest, auxRand = null) {
  if (!(sk instanceof SecretKey)) {
    throw new TypeError('sign expected a SecretKey');
  }
  const skBytes = sk.toBytes();
  try {
    return signSeckeyRawBytes(skBytes, digest, auxRand);
  } finally {
    zeroize(skBytes);
  }
}

/**
 * Strictly verifies a 112-byte `(R || s)` Schnorr `Signature` over a 32-byte
 * `digest` against `PublicKey` `pk`.
 */
export function verify(pk, digest, sig) {
  if (!(pk instanceof PublicKey)) {
    throw new TypeError('verify expected a PublicKey');
  }
  requireFixedBytes(digest, DIGEST_LEN, 'digest');
  if (!(sig instanceof Signature)) {
    throw new TypeError('verify expected a Signature');
  }

  const pkBytes = pk.toBytes();
  const sigBytes = sig.toBytes();
  const rc = ffi.withScratch((arena) => {
    const pkPtr = arena.allocBytes(pkBytes);
    const digestPtr = arena.allocBytes(digest);
    const sigPtr = arena.allocBytes(sigBytes);
    return ffi.raw.schnorr448_verify(pkPtr, digestPtr, sigPtr);
  });
  if (rc !== ffi.SCHNORR448_OK) {
    throw Schnorr448Error.fromProtoStatus(rc, true);
  }
}

/**
 * Verifies raw unparsed public key (56 B) and signature (112 B) byte arrays over
 * a 32-byte `digest` in a single C ABI call.
 */
export function verifyRaw(pkBytes, digest, sigBytes) {
  requireFixedBytes(pkBytes, ffi.DECAF448_PUBKEY_LEN, 'public key');
  requireFixedBytes(digest, DIGEST_LEN, 'digest');
  requireFixedBytes(sigBytes, SIGNATURE_LEN, 'signature');

  const rc = ffi.withScratch((arena) => {
    const pkPtr = arena.allocBytes(pkBytes);
    const digestPtr = arena.allocBytes(digest);
    const sigPtr = arena.allocBytes(sigBytes);
    return ffi.raw.schnorr448_verify(pkPtr, digestPtr, sigPtr);
  });
  if (rc !== ffi.SCHNORR448_OK) {
    throw Schnorr448Error.fromProtoStatus(rc, true);
  }
}

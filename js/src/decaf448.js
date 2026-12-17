import { ErrorCode, Schnorr448Error } from './error.js';
import * as ffi from './_wasm.js';
import {
  CUSTOM_INSPECT,
  compareBytesLex,
  ctEq,
  decodeHex,
  encodeHexLower,
  encodeHexUpper,
  requireFixedBytes,
  secretFinalizer,
  zeroize,
} from './util.js';

export const SCALAR_LEN = ffi.DECAF448_SCALAR_LEN;
export const WIDE_SCALAR_LEN = ffi.DECAF448_WIDE_SCALAR_LEN;
export const ELEMENT_LEN = ffi.DECAF448_ELEMENT_LEN;

const SCALAR_TOKEN = Symbol('Scalar.internal');
const ELEMENT_TOKEN = Symbol('Element.internal');
const ZERO_56 = new Uint8Array(SCALAR_LEN);

/**
 * Canonical scalar in `Z_l` (`[0, l - 1]`).
 *
 * Secret scalar bytes are redacted in `toString()` / Node `inspect` and wiped via
 * `zeroize()` / `[Symbol.dispose]()` / `FinalizationRegistry`.
 */
export class Scalar {
  #bytes;

  constructor(token, ownedBytes) {
    if (token !== SCALAR_TOKEN) {
      throw new TypeError(
        'Scalar cannot be constructed directly; use Scalar.fromBytes(), Scalar.fromWideBytes(), Scalar.zero(), or Scalar.one()',
      );
    }
    this.#bytes = ownedBytes;
    secretFinalizer.register(this, this.#bytes, this);
  }

  /**
   * Returns the additive identity scalar `0`.
   */
  static zero() {
    return new Scalar(SCALAR_TOKEN, new Uint8Array(SCALAR_LEN));
  }

  /**
   * Returns the multiplicative identity scalar `1`.
   */
  static one() {
    const out = new Uint8Array(SCALAR_LEN);
    out[0] = 1;
    return new Scalar(SCALAR_TOKEN, out);
  }

  /**
   * Parses a canonical 56-byte little-endian scalar strictly in `[0, l - 1]`.
   */
  static fromBytes(bytes) {
    requireFixedBytes(bytes, SCALAR_LEN, 'scalar');
    const rc = ffi.withScratch((arena) => {
      const ptr = arena.allocBytes(bytes, true);
      return ffi.raw.decaf448_scalar_validate(ptr);
    });
    if (rc !== ffi.DECAF448_OK) {
      throw new Schnorr448Error(ErrorCode.INVALID_SCALAR);
    }
    return new Scalar(SCALAR_TOKEN, bytes.slice());
  }

  static fromSlice(bytes) {
    return Scalar.fromBytes(bytes);
  }

  /**
   * Reduces a 112-byte little-endian integer modulo `l`.
   */
  static fromWideBytes(wide) {
    requireFixedBytes(wide, WIDE_SCALAR_LEN, 'wide scalar');
    const outBytes = ffi.withScratch((arena) => {
      const widePtr = arena.allocBytes(wide, true);
      const outPtr = arena.alloc(SCALAR_LEN, true);
      const rc = ffi.raw.decaf448_scalar_reduce_wide(outPtr, widePtr);
      if (rc !== ffi.DECAF448_OK) {
        throw Schnorr448Error.fromProtoStatus(rc, false);
      }
      return arena.readBytes(outPtr, SCALAR_LEN);
    });
    return new Scalar(SCALAR_TOKEN, outBytes);
  }

  /**
   * Parses a canonical scalar from a 112-character hexadecimal string.
   */
  static fromHex(hex) {
    const decoded = decodeHex(hex, SCALAR_LEN, true);
    try {
      return Scalar.fromBytes(decoded);
    } finally {
      zeroize(decoded);
    }
  }

  /**
   * Returns true if this scalar equals `0` (evaluated in constant time).
   */
  isZero() {
    return ctEq(this.#bytes, ZERO_56);
  }

  /**
   * Returns a defensive copy of the canonical 56-byte little-endian scalar encoding.
   */
  toBytes() {
    return this.#bytes.slice();
  }

  clone() {
    return new Scalar(SCALAR_TOKEN, this.#bytes.slice());
  }

  /**
   * Computes `(this + rhs) mod l` in constant time.
   */
  add(rhs) {
    if (!(rhs instanceof Scalar)) {
      throw new TypeError('Scalar.add expected a Scalar');
    }
    const outBytes = ffi.withScratch((arena) => {
      const aPtr = arena.allocBytes(this.#bytes, true);
      const bPtr = arena.allocBytes(rhs.#bytes, true);
      const outPtr = arena.alloc(SCALAR_LEN, true);
      const rc = ffi.raw.decaf448_scalar_add(outPtr, aPtr, bPtr);
      if (rc !== ffi.DECAF448_OK) {
        throw Schnorr448Error.fromProtoStatus(rc, false);
      }
      return arena.readBytes(outPtr, SCALAR_LEN);
    });
    return new Scalar(SCALAR_TOKEN, outBytes);
  }

  addMod(rhs) {
    return this.add(rhs);
  }

  /**
   * Computes `(this - rhs) mod l` in constant time.
   */
  sub(rhs) {
    if (!(rhs instanceof Scalar)) {
      throw new TypeError('Scalar.sub expected a Scalar');
    }
    const outBytes = ffi.withScratch((arena) => {
      const aPtr = arena.allocBytes(this.#bytes, true);
      const bPtr = arena.allocBytes(rhs.#bytes, true);
      const outPtr = arena.alloc(SCALAR_LEN, true);
      const rc = ffi.raw.decaf448_scalar_sub(outPtr, aPtr, bPtr);
      if (rc !== ffi.DECAF448_OK) {
        throw Schnorr448Error.fromProtoStatus(rc, false);
      }
      return arena.readBytes(outPtr, SCALAR_LEN);
    });
    return new Scalar(SCALAR_TOKEN, outBytes);
  }

  subMod(rhs) {
    return this.sub(rhs);
  }

  /**
   * Computes `(this * rhs) mod l` in constant time.
   */
  mul(rhs) {
    if (!(rhs instanceof Scalar)) {
      throw new TypeError('Scalar.mul expected a Scalar');
    }
    const outBytes = ffi.withScratch((arena) => {
      const aPtr = arena.allocBytes(this.#bytes, true);
      const bPtr = arena.allocBytes(rhs.#bytes, true);
      const outPtr = arena.alloc(SCALAR_LEN, true);
      const rc = ffi.raw.decaf448_scalar_mul(outPtr, aPtr, bPtr);
      if (rc !== ffi.DECAF448_OK) {
        throw Schnorr448Error.fromProtoStatus(rc, false);
      }
      return arena.readBytes(outPtr, SCALAR_LEN);
    });
    return new Scalar(SCALAR_TOKEN, outBytes);
  }

  mulMod(rhs) {
    return this.mul(rhs);
  }

  /**
   * Computes `(-this) mod l` in constant time.
   */
  neg() {
    const outBytes = ffi.withScratch((arena) => {
      const aPtr = arena.allocBytes(this.#bytes, true);
      const outPtr = arena.alloc(SCALAR_LEN, true);
      const rc = ffi.raw.decaf448_scalar_neg(outPtr, aPtr);
      if (rc !== ffi.DECAF448_OK) {
        throw Schnorr448Error.fromProtoStatus(rc, false);
      }
      return arena.readBytes(outPtr, SCALAR_LEN);
    });
    return new Scalar(SCALAR_TOKEN, outBytes);
  }

  negMod() {
    return this.neg();
  }

  /**
   * Constant-time equality comparison.
   */
  equals(other) {
    return other instanceof Scalar && ctEq(this.#bytes, other.#bytes);
  }

  /**
   * Securely wipes the underlying scalar bytes.
   */
  zeroize() {
    zeroize(this.#bytes);
    secretFinalizer.unregister(this);
  }

  [Symbol.dispose]() {
    this.zeroize();
  }

  toString() {
    return 'Scalar([REDACTED])';
  }

  [CUSTOM_INSPECT]() {
    return 'Scalar([REDACTED])';
  }

  get [Symbol.toStringTag]() {
    return 'Scalar';
  }
}

/**
 * Canonical 56-byte RFC 9496 Decaf448 prime-order group element.
 */
export class Element {
  #bytes;

  constructor(token, ownedBytes) {
    if (token !== ELEMENT_TOKEN) {
      throw new TypeError(
        'Element cannot be constructed directly; use Element.fromBytes(), Element.identity(), or Element.generator()',
      );
    }
    this.#bytes = ownedBytes;
  }

  /**
   * Returns the group identity element (`00..00`).
   */
  static identity() {
    const outBytes = ffi.withScratch((arena) => {
      const outPtr = arena.alloc(ELEMENT_LEN);
      const rc = ffi.raw.decaf448_element_identity(outPtr);
      if (rc !== ffi.DECAF448_OK) {
        throw Schnorr448Error.fromProtoStatus(rc, true);
      }
      return arena.readBytes(outPtr, ELEMENT_LEN);
    });
    return new Element(ELEMENT_TOKEN, outBytes);
  }

  /**
   * Returns the RFC 9496 Section 5 Decaf448 base generator `G`.
   */
  static generator() {
    const outBytes = ffi.withScratch((arena) => {
      const outPtr = arena.alloc(ELEMENT_LEN);
      const rc = ffi.raw.decaf448_element_generator(outPtr);
      if (rc !== ffi.DECAF448_OK) {
        throw Schnorr448Error.fromProtoStatus(rc, true);
      }
      return arena.readBytes(outPtr, ELEMENT_LEN);
    });
    return new Element(ELEMENT_TOKEN, outBytes);
  }

  /**
   * Validates and constructs a canonical Decaf448 element from 56 bytes.
   */
  static fromBytes(bytes) {
    requireFixedBytes(bytes, ELEMENT_LEN, 'element');
    const rc = ffi.withScratch((arena) => {
      const ptr = arena.allocBytes(bytes);
      return ffi.raw.decaf448_element_validate(ptr);
    });
    if (rc !== ffi.DECAF448_OK) {
      throw new Schnorr448Error(ErrorCode.INVALID_ELEMENT);
    }
    return new Element(ELEMENT_TOKEN, bytes.slice());
  }

  static fromSlice(bytes) {
    return Element.fromBytes(bytes);
  }

  /**
   * Validates and constructs a canonical Decaf448 element from a 112-char hex string.
   */
  static fromHex(hex) {
    return Element.fromBytes(decodeHex(hex, ELEMENT_LEN, false));
  }

  /**
   * Returns true if `this` is the group identity element.
   */
  isIdentity() {
    return this.equals(Element.identity());
  }

  /**
   * Returns a copy of the canonical 56-byte RFC 9496 encoding.
   */
  toBytes() {
    return this.#bytes.slice();
  }

  toHex() {
    return encodeHexLower(this.#bytes);
  }

  toUpperHex() {
    return encodeHexUpper(this.#bytes);
  }

  /**
   * Computes `scalar * G` in constant time with respect to `scalar`.
   */
  static scalarMulBase(scalar) {
    if (!(scalar instanceof Scalar)) {
      throw new TypeError('Element.scalarMulBase expected a Scalar');
    }
    const sBytes = scalar.toBytes();
    try {
      const outBytes = ffi.withScratch((arena) => {
        const sPtr = arena.allocBytes(sBytes, true);
        const outPtr = arena.alloc(ELEMENT_LEN);
        const rc = ffi.raw.decaf448_element_scalarmul_base(outPtr, sPtr);
        if (rc !== ffi.DECAF448_OK) {
          throw Schnorr448Error.fromProtoStatus(rc, false);
        }
        return arena.readBytes(outPtr, ELEMENT_LEN);
      });
      return new Element(ELEMENT_TOKEN, outBytes);
    } finally {
      zeroize(sBytes);
    }
  }

  /**
   * Computes `scalar * this` in constant time with respect to `scalar`.
   */
  scalarMul(scalar) {
    if (!(scalar instanceof Scalar)) {
      throw new TypeError('Element.scalarMul expected a Scalar');
    }
    const sBytes = scalar.toBytes();
    try {
      const outBytes = ffi.withScratch((arena) => {
        const pPtr = arena.allocBytes(this.#bytes);
        const sPtr = arena.allocBytes(sBytes, true);
        const outPtr = arena.alloc(ELEMENT_LEN);
        const rc = ffi.raw.decaf448_element_scalarmul(outPtr, pPtr, sPtr);
        if (rc !== ffi.DECAF448_OK) {
          throw Schnorr448Error.fromProtoStatus(rc, false);
        }
        return arena.readBytes(outPtr, ELEMENT_LEN);
      });
      return new Element(ELEMENT_TOKEN, outBytes);
    } finally {
      zeroize(sBytes);
    }
  }

  /**
   * Computes `this + rhs` in the Decaf448 group.
   */
  add(rhs) {
    if (!(rhs instanceof Element)) {
      throw new TypeError('Element.add expected an Element');
    }
    const outBytes = ffi.withScratch((arena) => {
      const aPtr = arena.allocBytes(this.#bytes);
      const bPtr = arena.allocBytes(rhs.#bytes);
      const outPtr = arena.alloc(ELEMENT_LEN);
      const rc = ffi.raw.decaf448_element_add(outPtr, aPtr, bPtr);
      if (rc !== ffi.DECAF448_OK) {
        throw Schnorr448Error.fromProtoStatus(rc, true);
      }
      return arena.readBytes(outPtr, ELEMENT_LEN);
    });
    return new Element(ELEMENT_TOKEN, outBytes);
  }

  /**
   * Computes `this - rhs` in the Decaf448 group.
   */
  sub(rhs) {
    if (!(rhs instanceof Element)) {
      throw new TypeError('Element.sub expected an Element');
    }
    const outBytes = ffi.withScratch((arena) => {
      const aPtr = arena.allocBytes(this.#bytes);
      const bPtr = arena.allocBytes(rhs.#bytes);
      const outPtr = arena.alloc(ELEMENT_LEN);
      const rc = ffi.raw.decaf448_element_sub(outPtr, aPtr, bPtr);
      if (rc !== ffi.DECAF448_OK) {
        throw Schnorr448Error.fromProtoStatus(rc, true);
      }
      return arena.readBytes(outPtr, ELEMENT_LEN);
    });
    return new Element(ELEMENT_TOKEN, outBytes);
  }

  /**
   * Computes `-this` in the Decaf448 group.
   */
  neg() {
    const outBytes = ffi.withScratch((arena) => {
      const aPtr = arena.allocBytes(this.#bytes);
      const outPtr = arena.alloc(ELEMENT_LEN);
      const rc = ffi.raw.decaf448_element_neg(outPtr, aPtr);
      if (rc !== ffi.DECAF448_OK) {
        throw Schnorr448Error.fromProtoStatus(rc, true);
      }
      return arena.readBytes(outPtr, ELEMENT_LEN);
    });
    return new Element(ELEMENT_TOKEN, outBytes);
  }

  /**
   * Constant-time group equality comparison delegated to `decaf448_element_equal`.
   */
  equals(other) {
    if (!(other instanceof Element)) {
      return false;
    }
    return ffi.withScratch((arena) => {
      const aPtr = arena.allocBytes(this.#bytes);
      const bPtr = arena.allocBytes(other.#bytes);
      return ffi.raw.decaf448_element_equal(aPtr, bPtr) === ffi.DECAF448_OK;
    });
  }

  compare(other) {
    if (!(other instanceof Element)) {
      throw new TypeError('Element.compare expected an Element');
    }
    return compareBytesLex(this.#bytes, other.#bytes);
  }

  toString() {
    return this.toHex();
  }

  [CUSTOM_INSPECT]() {
    return `Element(${this.toHex()})`;
  }

  get [Symbol.toStringTag]() {
    return 'Element';
  }
}

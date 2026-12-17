import { Element, Scalar } from './decaf448.js';
import { ErrorCode, Schnorr448Error } from './error.js';
import * as ffi from './_wasm.js';
import { sign as schnorrSign, verify as schnorrVerify } from './schnorr.js';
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

export const SECRET_KEY_LEN = ffi.DECAF448_SCALAR_LEN;
export const PUBLIC_KEY_LEN = ffi.DECAF448_PUBKEY_LEN;
export const TWEAK_LEN = ffi.DECAF448_SCALAR_LEN;

const TWEAK_TOKEN = Symbol('Tweak.internal');
const SECKEY_TOKEN = Symbol('SecretKey.internal');
const PUBKEY_TOKEN = Symbol('PublicKey.internal');
const KEYPAIR_TOKEN = Symbol('Keypair.internal');

/**
 * Canonical 56-byte additive tweak scalar in `[0, l - 1]`.
 */
export class Tweak {
  #bytes;

  constructor(token, ownedBytes) {
    if (token !== TWEAK_TOKEN) {
      throw new TypeError(
        'Tweak cannot be constructed directly; use Tweak.fromBytes(), Tweak.fromWideBytes(), Tweak.fromScalar(), or Tweak.zero()',
      );
    }
    this.#bytes = ownedBytes;
    secretFinalizer.register(this, this.#bytes, this);
  }

  static zero() {
    return new Tweak(TWEAK_TOKEN, new Uint8Array(TWEAK_LEN));
  }

  static fromBytes(bytes) {
    requireFixedBytes(bytes, TWEAK_LEN, 'tweak');
    const rc = ffi.withScratch((arena) => {
      const ptr = arena.allocBytes(bytes, true);
      return ffi.raw.decaf448_scalar_validate(ptr);
    });
    if (rc !== ffi.DECAF448_OK) {
      throw new Schnorr448Error(ErrorCode.INVALID_TWEAK);
    }
    return new Tweak(TWEAK_TOKEN, bytes.slice());
  }

  static fromSlice(bytes) {
    return Tweak.fromBytes(bytes);
  }

  static fromWideBytes(wide) {
    const scalar = Scalar.fromWideBytes(wide);
    try {
      return Tweak.fromScalar(scalar);
    } finally {
      scalar.zeroize();
    }
  }

  static fromScalar(scalar) {
    if (!(scalar instanceof Scalar)) {
      throw new TypeError('Tweak.fromScalar expected a Scalar');
    }
    return new Tweak(TWEAK_TOKEN, scalar.toBytes());
  }

  static fromHex(hex) {
    const decoded = decodeHex(hex, TWEAK_LEN, true);
    try {
      return Tweak.fromBytes(decoded);
    } finally {
      zeroize(decoded);
    }
  }

  toScalar() {
    const copy = this.#bytes.slice();
    try {
      return Scalar.fromBytes(copy);
    } finally {
      zeroize(copy);
    }
  }

  toBytes() {
    return this.#bytes.slice();
  }

  clone() {
    return new Tweak(TWEAK_TOKEN, this.#bytes.slice());
  }

  equals(other) {
    return other instanceof Tweak && ctEq(this.#bytes, other.#bytes);
  }

  zeroize() {
    zeroize(this.#bytes);
    secretFinalizer.unregister(this);
  }

  [Symbol.dispose]() {
    this.zeroize();
  }

  toString() {
    return 'Tweak([REDACTED])';
  }

  [CUSTOM_INSPECT]() {
    return 'Tweak([REDACTED])';
  }

  get [Symbol.toStringTag]() {
    return 'Tweak';
  }
}

/**
 * Canonical 56-byte Decaf448 secret key encoding a non-zero scalar strictly in `[1, l - 1]`.
 */
export class SecretKey {
  #bytes;

  constructor(token, ownedBytes) {
    if (token !== SECKEY_TOKEN) {
      throw new TypeError(
        'SecretKey cannot be constructed directly; use SecretKey.fromBytes(), SecretKey.fromScalar(), or SecretKey.fromHex()',
      );
    }
    this.#bytes = ownedBytes;
    secretFinalizer.register(this, this.#bytes, this);
  }

  static fromBytes(bytes) {
    requireFixedBytes(bytes, SECRET_KEY_LEN, 'secret key');
    const rc = ffi.withScratch((arena) => {
      const ptr = arena.allocBytes(bytes, true);
      return ffi.raw.decaf448_seckey_validate(ptr);
    });
    if (rc !== ffi.DECAF448_OK) {
      throw new Schnorr448Error(ErrorCode.INVALID_SECRET_KEY);
    }
    return new SecretKey(SECKEY_TOKEN, bytes.slice());
  }

  static fromSlice(bytes) {
    return SecretKey.fromBytes(bytes);
  }

  static fromScalar(scalar) {
    if (!(scalar instanceof Scalar)) {
      throw new TypeError('SecretKey.fromScalar expected a Scalar');
    }
    const raw = scalar.toBytes();
    try {
      return SecretKey.fromBytes(raw);
    } finally {
      zeroize(raw);
    }
  }

  static fromHex(hex) {
    const decoded = decodeHex(hex, SECRET_KEY_LEN, true);
    try {
      return SecretKey.fromBytes(decoded);
    } finally {
      zeroize(decoded);
    }
  }

  toScalar() {
    const copy = this.#bytes.slice();
    try {
      return Scalar.fromBytes(copy);
    } finally {
      zeroize(copy);
    }
  }

  toBytes() {
    return this.#bytes.slice();
  }

  clone() {
    return new SecretKey(SECKEY_TOKEN, this.#bytes.slice());
  }

  publicKey() {
    return PublicKey.fromSecretKey(this);
  }

  keypair() {
    return Keypair.fromSecretKey(this);
  }

  /**
   * Computes the additively tweaked secret key `(this + tweak) mod l` in constant time.
   * Throws `DERIVATION_FAILED` if `(this + tweak) mod l == 0`.
   */
  tweakAdd(tweak) {
    if (!(tweak instanceof Tweak)) {
      throw new TypeError('SecretKey.tweakAdd expected a Tweak');
    }
    const twBytes = tweak.toBytes();
    try {
      const outBytes = ffi.withScratch((arena) => {
        const skPtr = arena.allocBytes(this.#bytes, true);
        const twPtr = arena.allocBytes(twBytes, true);
        const outPtr = arena.alloc(SECRET_KEY_LEN, true);
        const rc = ffi.raw.decaf448_seckey_tweak_add(outPtr, skPtr, twPtr);
        if (rc !== ffi.DECAF448_OK) {
          if (rc === ffi.DECAF448_ERR_INVALID_KEY) {
            throw new Schnorr448Error(ErrorCode.DERIVATION_FAILED);
          }
          throw Schnorr448Error.fromProtoStatus(rc, false);
        }
        return arena.readBytes(outPtr, SECRET_KEY_LEN);
      });
      return new SecretKey(SECKEY_TOKEN, outBytes);
    } finally {
      zeroize(twBytes);
    }
  }

  sign(digest, auxRand = null) {
    return schnorrSign(this, digest, auxRand);
  }

  signDeterministic(digest) {
    return schnorrSign(this, digest, null);
  }

  signHedged(digest, auxRand) {
    requireFixedBytes(auxRand, ffi.SCHNORR448_AUX_RAND_LEN, 'auxRand');
    return schnorrSign(this, digest, auxRand);
  }

  equals(other) {
    return other instanceof SecretKey && ctEq(this.#bytes, other.#bytes);
  }

  zeroize() {
    zeroize(this.#bytes);
    secretFinalizer.unregister(this);
  }

  [Symbol.dispose]() {
    this.zeroize();
  }

  toString() {
    return 'SecretKey([REDACTED])';
  }

  [CUSTOM_INSPECT]() {
    return 'SecretKey([REDACTED])';
  }

  get [Symbol.toStringTag]() {
    return 'SecretKey';
  }
}

/**
 * Canonical 56-byte RFC 9496 Decaf448 public key encoding a non-identity group element.
 */
export class PublicKey {
  #bytes;

  constructor(token, ownedBytes) {
    if (token !== PUBKEY_TOKEN) {
      throw new TypeError(
        'PublicKey cannot be constructed directly; use PublicKey.fromBytes(), PublicKey.fromSecretKey(), or PublicKey.fromHex()',
      );
    }
    this.#bytes = ownedBytes;
  }

  static fromSecretKey(sk) {
    if (!(sk instanceof SecretKey)) {
      throw new TypeError('PublicKey.fromSecretKey expected a SecretKey');
    }
    const skBytes = sk.toBytes();
    try {
      const outBytes = ffi.withScratch((arena) => {
        const skPtr = arena.allocBytes(skBytes, true);
        const outPtr = arena.alloc(PUBLIC_KEY_LEN);
        const rc = ffi.raw.decaf448_pubkey_from_seckey(outPtr, skPtr);
        if (rc !== ffi.DECAF448_OK) {
          throw Schnorr448Error.fromProtoStatus(rc, false);
        }
        return arena.readBytes(outPtr, PUBLIC_KEY_LEN);
      });
      return new PublicKey(PUBKEY_TOKEN, outBytes);
    } finally {
      zeroize(skBytes);
    }
  }

  static fromBytes(bytes) {
    requireFixedBytes(bytes, PUBLIC_KEY_LEN, 'public key');
    const rc = ffi.withScratch((arena) => {
      const ptr = arena.allocBytes(bytes);
      return ffi.raw.decaf448_pubkey_validate(ptr);
    });
    if (rc !== ffi.DECAF448_OK) {
      throw new Schnorr448Error(ErrorCode.INVALID_PUBLIC_KEY);
    }
    return new PublicKey(PUBKEY_TOKEN, bytes.slice());
  }

  static fromSlice(bytes) {
    return PublicKey.fromBytes(bytes);
  }

  static fromHex(hex) {
    return PublicKey.fromBytes(decodeHex(hex, PUBLIC_KEY_LEN, false));
  }

  static fromElement(elem) {
    if (!(elem instanceof Element)) {
      throw new TypeError('PublicKey.fromElement expected an Element');
    }
    return PublicKey.fromBytes(elem.toBytes());
  }

  static tryFromElement(elem) {
    return PublicKey.fromElement(elem);
  }

  toElement() {
    return Element.fromBytes(this.#bytes);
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

  /**
   * Computes `this + tweak * G` in constant time with respect to `tweak`.
   * Throws `DERIVATION_FAILED` if the tweaked result cancels to the identity element.
   */
  tweakAdd(tweak) {
    if (!(tweak instanceof Tweak)) {
      throw new TypeError('PublicKey.tweakAdd expected a Tweak');
    }
    const twBytes = tweak.toBytes();
    try {
      const outBytes = ffi.withScratch((arena) => {
        const pkPtr = arena.allocBytes(this.#bytes);
        const twPtr = arena.allocBytes(twBytes, true);
        const outPtr = arena.alloc(PUBLIC_KEY_LEN);
        const rc = ffi.raw.decaf448_pubkey_tweak_add(outPtr, pkPtr, twPtr);
        if (rc !== ffi.DECAF448_OK) {
          if (rc === ffi.DECAF448_ERR_INVALID_KEY) {
            throw new Schnorr448Error(ErrorCode.DERIVATION_FAILED);
          }
          throw Schnorr448Error.fromProtoStatus(rc, true);
        }
        return arena.readBytes(outPtr, PUBLIC_KEY_LEN);
      });
      return new PublicKey(PUBKEY_TOKEN, outBytes);
    } finally {
      zeroize(twBytes);
    }
  }

  verify(digest, signature) {
    return schnorrVerify(this, digest, signature);
  }

  equals(other) {
    return other instanceof PublicKey && ctEq(this.#bytes, other.#bytes);
  }

  compare(other) {
    if (!(other instanceof PublicKey)) {
      throw new TypeError('PublicKey.compare expected a PublicKey');
    }
    return compareBytesLex(this.#bytes, other.#bytes);
  }

  toString() {
    return this.toHex();
  }

  [CUSTOM_INSPECT]() {
    return `PublicKey(${this.toHex()})`;
  }

  get [Symbol.toStringTag]() {
    return 'PublicKey';
  }
}

/**
 * Paired Decaf448 `SecretKey` and precomputed `PublicKey`.
 */
export class Keypair {
  #secret;
  #public;

  constructor(token, secret, pub) {
    if (token !== KEYPAIR_TOKEN) {
      throw new TypeError(
        'Keypair cannot be constructed directly; use Keypair.fromSecretKey() or Keypair.fromBytes()',
      );
    }
    this.#secret = secret;
    this.#public = pub;
  }

  static fromSecretKey(secret) {
    if (!(secret instanceof SecretKey)) {
      throw new TypeError('Keypair.fromSecretKey expected a SecretKey');
    }
    const ownedSecret = secret.clone();
    const pub = ownedSecret.publicKey();
    return new Keypair(KEYPAIR_TOKEN, ownedSecret, pub);
  }

  static fromBytes(bytes) {
    const sk = SecretKey.fromBytes(bytes);
    const pub = sk.publicKey();
    return new Keypair(KEYPAIR_TOKEN, sk, pub);
  }

  static fromSlice(bytes) {
    return Keypair.fromBytes(bytes);
  }

  static fromHex(hex) {
    const sk = SecretKey.fromHex(hex);
    const pub = sk.publicKey();
    return new Keypair(KEYPAIR_TOKEN, sk, pub);
  }

  secretKey() {
    return this.#secret.clone();
  }

  publicKey() {
    return this.#public;
  }

  tweakAdd(tweak) {
    const tweakedSk = this.#secret.tweakAdd(tweak);
    const tweakedPk = tweakedSk.publicKey();
    return new Keypair(KEYPAIR_TOKEN, tweakedSk, tweakedPk);
  }

  sign(digest, auxRand = null) {
    return this.#secret.sign(digest, auxRand);
  }

  signDeterministic(digest) {
    return this.#secret.signDeterministic(digest);
  }

  signHedged(digest, auxRand) {
    return this.#secret.signHedged(digest, auxRand);
  }

  verify(digest, signature) {
    return this.#public.verify(digest, signature);
  }

  clone() {
    return new Keypair(KEYPAIR_TOKEN, this.#secret.clone(), this.#public);
  }

  equals(other) {
    return (
      other instanceof Keypair &&
      this.#secret.equals(other.#secret) &&
      this.#public.equals(other.#public)
    );
  }

  zeroize() {
    this.#secret.zeroize();
  }

  [Symbol.dispose]() {
    this.zeroize();
  }

  toString() {
    return `Keypair { secret: SecretKey([REDACTED]), public: PublicKey(${this.#public.toHex()}) }`;
  }

  [CUSTOM_INSPECT]() {
    return this.toString();
  }

  get [Symbol.toStringTag]() {
    return 'Keypair';
  }
}

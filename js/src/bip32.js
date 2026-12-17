import { ErrorCode, Schnorr448Error } from './error.js';
import * as ffi from './_wasm.js';
import { PUBLIC_KEY_LEN, PublicKey, SECRET_KEY_LEN, SecretKey, TWEAK_LEN, Tweak } from './keys.js';
import { signSeckeyRawBytes } from './schnorr.js';
import {
  CUSTOM_INSPECT,
  compareBytesLex,
  ctEq,
  decodeHex,
  encodeHexLower,
  encodeHexUpper,
  requireFixedBytes,
  requireUint8Array,
  secretFinalizer,
  zeroize,
} from './util.js';

export const CHAIN_CODE_LEN = ffi.SCHNORR448_CHAINCODE_LEN;
export const EXTENDED_KEY_LEN = SECRET_KEY_LEN + CHAIN_CODE_LEN;
export const MIN_SEED_LEN = 16;
export const HARDENED_BIT = ffi.SCHNORR448_HARDENED_BIT;

const CHAINCODE_TOKEN = Symbol('ChainCode.internal');
const CHILD_INDEX_TOKEN = Symbol('ChildIndex.internal');
const XPRV_TOKEN = Symbol('ExtendedSecretKey.internal');
const XPUB_TOKEN = Symbol('ExtendedPublicKey.internal');

/**
 * 32-byte HMAC-SHA256 chain code bound to an extended key.
 */
export class ChainCode {
  #bytes;

  constructor(token, ownedBytes) {
    if (token !== CHAINCODE_TOKEN) {
      throw new TypeError(
        'ChainCode cannot be constructed directly; use ChainCode.fromBytes() or ChainCode.fromHex()',
      );
    }
    this.#bytes = ownedBytes;
  }

  static fromBytes(bytes) {
    requireFixedBytes(bytes, CHAIN_CODE_LEN, 'chain code');
    return new ChainCode(CHAINCODE_TOKEN, bytes.slice());
  }

  static fromSlice(bytes) {
    return ChainCode.fromBytes(bytes);
  }

  static fromHex(hex) {
    return ChainCode.fromBytes(decodeHex(hex, CHAIN_CODE_LEN, false));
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

  equals(other) {
    return other instanceof ChainCode && ctEq(this.#bytes, other.#bytes);
  }

  compare(other) {
    if (!(other instanceof ChainCode)) {
      throw new TypeError('ChainCode.compare expected a ChainCode');
    }
    return compareBytesLex(this.#bytes, other.#bytes);
  }

  toString() {
    return this.toHex();
  }

  [CUSTOM_INSPECT]() {
    return `ChainCode(${this.toHex()})`;
  }

  get [Symbol.toStringTag]() {
    return 'ChainCode';
  }
}

/**
 * BIP-32 child derivation index (normal `0..2^31` or hardened `2^31..2^32`).
 */
export class ChildIndex {
  #raw;

  constructor(token, rawUnsigned32) {
    if (token !== CHILD_INDEX_TOKEN) {
      throw new TypeError(
        'ChildIndex cannot be constructed directly; use ChildIndex.normal(), ChildIndex.hardened(), ChildIndex.fromRaw(), or ChildIndex.parse()',
      );
    }
    this.#raw = rawUnsigned32 >>> 0;
  }

  static normal(index) {
    if (!Number.isInteger(index) || index < 0 || index >= HARDENED_BIT) {
      throw new Schnorr448Error(ErrorCode.INVALID_CHILD_INDEX);
    }
    return new ChildIndex(CHILD_INDEX_TOKEN, index >>> 0);
  }

  static hardened(index) {
    if (!Number.isInteger(index) || index < 0 || index >= HARDENED_BIT) {
      throw new Schnorr448Error(ErrorCode.INVALID_CHILD_INDEX);
    }
    return new ChildIndex(CHILD_INDEX_TOKEN, ((HARDENED_BIT | index) >>> 0));
  }

  /**
   * Wraps a raw 32-bit BIP-32 index (`>= 0x80000000` is hardened, `< 0x80000000` is normal).
   * Also accepts signed 32-bit results of JS bitwise `HARDENED_BIT | i` (`-0x80000000 .. -1`).
   */
  static fromRaw(raw) {
    if (!Number.isInteger(raw) || raw < -0x80000000 || raw > 0xffffffff) {
      throw new Schnorr448Error(ErrorCode.INVALID_CHILD_INDEX);
    }
    return new ChildIndex(CHILD_INDEX_TOKEN, raw >>> 0);
  }

  /**
   * Parses a BIP-32 child index segment such as `"7"`, `"44'"`, `"44h"`, or `"44H"`.
   */
  static fromString(str) {
    if (typeof str !== 'string') {
      throw new TypeError('ChildIndex.fromString expected a string');
    }
    let digits = str;
    let hardened = false;
    if (str.endsWith("'") || str.endsWith('h') || str.endsWith('H')) {
      digits = str.slice(0, -1);
      hardened = true;
    }
    if (digits.length === 0) {
      throw new Schnorr448Error(ErrorCode.INVALID_CHILD_INDEX);
    }
    for (let i = 0; i < digits.length; i++) {
      const c = digits.charCodeAt(i);
      if (c < 0x30 || c > 0x39) {
        throw new Schnorr448Error(ErrorCode.INVALID_CHILD_INDEX);
      }
    }
    const parsed = BigInt(digits);
    if (parsed >= BigInt(HARDENED_BIT)) {
      throw new Schnorr448Error(ErrorCode.INVALID_CHILD_INDEX);
    }
    const num = Number(parsed);
    return hardened ? ChildIndex.hardened(num) : ChildIndex.normal(num);
  }

  static parse(str) {
    return ChildIndex.fromString(str);
  }

  static _coerce(input) {
    if (input instanceof ChildIndex) {
      return input;
    }
    if (typeof input === 'number') {
      return ChildIndex.fromRaw(input);
    }
    if (typeof input === 'string') {
      return ChildIndex.fromString(input);
    }
    throw new TypeError('expected ChildIndex, 32-bit integer, or index string');
  }

  toRaw() {
    return this.#raw;
  }

  index() {
    return (this.#raw & 0x7fffffff) >>> 0;
  }

  isHardened() {
    return this.#raw >= HARDENED_BIT;
  }

  isNormal() {
    return this.#raw < HARDENED_BIT;
  }

  equals(other) {
    return other instanceof ChildIndex && this.#raw === other.#raw;
  }

  compare(other) {
    if (!(other instanceof ChildIndex)) {
      throw new TypeError('ChildIndex.compare expected a ChildIndex');
    }
    return this.#raw < other.#raw ? -1 : this.#raw > other.#raw ? 1 : 0;
  }

  toString() {
    return this.isHardened() ? `${this.index()}'` : `${this.index()}`;
  }

  [CUSTOM_INSPECT]() {
    return `ChildIndex(${this.toString()})`;
  }

  get [Symbol.toStringTag]() {
    return 'ChildIndex';
  }
}

function validateAndStripPathPrefix(path) {
  if (typeof path !== 'string') {
    throw new TypeError('derivation path must be a string');
  }
  if (path.length === 0) {
    throw new Schnorr448Error(ErrorCode.INVALID_CHILD_INDEX);
  }
  if (path === 'm' || path === 'M') {
    return null;
  }
  if (path.startsWith('m/') || path.startsWith('M/')) {
    const rest = path.slice(2);
    if (rest.length === 0) {
      throw new Schnorr448Error(ErrorCode.INVALID_CHILD_INDEX);
    }
    return rest;
  }
  return path;
}

/**
 * Extended private key (`xprv`: 56-byte `SecretKey` + 32-byte `ChainCode` = 88 bytes).
 */
export class ExtendedSecretKey {
  #bytes;

  constructor(token, ownedBytes) {
    if (token !== XPRV_TOKEN) {
      throw new TypeError(
        'ExtendedSecretKey cannot be constructed directly; use ExtendedSecretKey.masterFromSeed(), ExtendedSecretKey.fromParts(), or ExtendedSecretKey.fromBytes()',
      );
    }
    this.#bytes = ownedBytes;
    secretFinalizer.register(this, this.#bytes, this);
  }

  static masterFromSeed(seed) {
    requireUint8Array(seed, 'seed');
    const outBytes = ffi.withScratch((arena) => {
      const outPtr = arena.alloc(EXTENDED_KEY_LEN, true);
      const seedPtr = arena.allocBytes(seed, true);
      const rc = ffi.raw.schnorr448_bip32_master_from_seed(outPtr, seedPtr, seed.byteLength);
      if (rc !== ffi.SCHNORR448_OK) {
        throw Schnorr448Error.fromProtoStatus(rc, false);
      }
      return arena.readBytes(outPtr, EXTENDED_KEY_LEN);
    });
    return new ExtendedSecretKey(XPRV_TOKEN, outBytes);
  }

  static fromParts(seckey, chainCode) {
    if (!(seckey instanceof SecretKey)) {
      throw new TypeError('ExtendedSecretKey.fromParts expected a SecretKey');
    }
    if (!(chainCode instanceof ChainCode)) {
      throw new TypeError('ExtendedSecretKey.fromParts expected a ChainCode');
    }
    const skBytes = seckey.toBytes();
    try {
      const out = new Uint8Array(EXTENDED_KEY_LEN);
      out.set(skBytes, 0);
      out.set(chainCode.toBytes(), SECRET_KEY_LEN);
      return new ExtendedSecretKey(XPRV_TOKEN, out);
    } finally {
      zeroize(skBytes);
    }
  }

  static fromBytes(bytes) {
    requireFixedBytes(bytes, EXTENDED_KEY_LEN, 'extended secret key');
    const skSlice = bytes.slice(0, SECRET_KEY_LEN);
    const ccSlice = bytes.slice(SECRET_KEY_LEN, EXTENDED_KEY_LEN);
    let sk;
    try {
      sk = SecretKey.fromBytes(skSlice);
    } finally {
      zeroize(skSlice);
    }
    try {
      const cc = ChainCode.fromBytes(ccSlice);
      return ExtendedSecretKey.fromParts(sk, cc);
    } finally {
      sk.zeroize();
      zeroize(ccSlice);
    }
  }

  static fromSlice(bytes) {
    return ExtendedSecretKey.fromBytes(bytes);
  }

  static fromHex(hex) {
    const decoded = decodeHex(hex, EXTENDED_KEY_LEN, true);
    try {
      return ExtendedSecretKey.fromBytes(decoded);
    } finally {
      zeroize(decoded);
    }
  }

  toBytes() {
    return this.#bytes.slice();
  }

  secretKey() {
    const skSlice = this.#bytes.slice(0, SECRET_KEY_LEN);
    try {
      return SecretKey.fromBytes(skSlice);
    } finally {
      zeroize(skSlice);
    }
  }

  secretKeyBytes() {
    return this.#bytes.slice(0, SECRET_KEY_LEN);
  }

  chainCode() {
    return ChainCode.fromBytes(this.#bytes.subarray(SECRET_KEY_LEN, EXTENDED_KEY_LEN));
  }

  publicKey() {
    return this.toExtendedPublic().publicKey();
  }

  toExtendedPublic() {
    return ExtendedPublicKey.fromExtendedSecret(this);
  }

  deriveChild(index) {
    const idx = ChildIndex._coerce(index);
    const outBytes = ffi.withScratch((arena) => {
      const parentPtr = arena.allocBytes(this.#bytes, true);
      const outPtr = arena.alloc(EXTENDED_KEY_LEN, true);
      const rc = ffi.raw.schnorr448_bip32_derive_xprv(outPtr, parentPtr, idx.toRaw());
      if (rc !== ffi.SCHNORR448_OK) {
        throw Schnorr448Error.fromProtoStatus(rc, false);
      }
      return arena.readBytes(outPtr, EXTENDED_KEY_LEN);
    });
    return new ExtendedSecretKey(XPRV_TOKEN, outBytes);
  }

  derivePath(path) {
    if (path === null || path === undefined || typeof path[Symbol.iterator] !== 'function' || typeof path === 'string') {
      throw new TypeError('ExtendedSecretKey.derivePath expected an iterable of child indices');
    }
    let current = this.clone();
    try {
      for (const step of path) {
        const next = current.deriveChild(step);
        current.zeroize();
        current = next;
      }
      return current;
    } catch (err) {
      current.zeroize();
      throw err;
    }
  }

  derivePathStr(path) {
    const rest = validateAndStripPathPrefix(path);
    if (rest === null) {
      return this.clone();
    }
    const segments = rest.split('/');
    const indices = segments.map((seg) => ChildIndex.fromString(seg));
    return this.derivePath(indices);
  }

  sign(digest, auxRand = null) {
    const skSlice = this.#bytes.slice(0, SECRET_KEY_LEN);
    try {
      return signSeckeyRawBytes(skSlice, digest, auxRand);
    } finally {
      zeroize(skSlice);
    }
  }

  signDeterministic(digest) {
    return this.sign(digest, null);
  }

  signHedged(digest, auxRand) {
    requireFixedBytes(auxRand, ffi.SCHNORR448_AUX_RAND_LEN, 'auxRand');
    return this.sign(digest, auxRand);
  }

  clone() {
    return new ExtendedSecretKey(XPRV_TOKEN, this.#bytes.slice());
  }

  equals(other) {
    return other instanceof ExtendedSecretKey && ctEq(this.#bytes, other.#bytes);
  }

  zeroize() {
    zeroize(this.#bytes);
    secretFinalizer.unregister(this);
  }

  [Symbol.dispose]() {
    this.zeroize();
  }

  toString() {
    return 'ExtendedSecretKey([REDACTED])';
  }

  [CUSTOM_INSPECT]() {
    return 'ExtendedSecretKey([REDACTED])';
  }

  get [Symbol.toStringTag]() {
    return 'ExtendedSecretKey';
  }
}

export const Xprv = ExtendedSecretKey;

/**
 * Extended public key (`xpub`: 56-byte `PublicKey` + 32-byte `ChainCode` = 88 bytes).
 */
export class ExtendedPublicKey {
  #bytes;

  constructor(token, ownedBytes) {
    if (token !== XPUB_TOKEN) {
      throw new TypeError(
        'ExtendedPublicKey cannot be constructed directly; use ExtendedPublicKey.fromExtendedSecret(), ExtendedPublicKey.fromParts(), or ExtendedPublicKey.fromBytes()',
      );
    }
    this.#bytes = ownedBytes;
  }

  static fromExtendedSecret(xprv) {
    if (!(xprv instanceof ExtendedSecretKey)) {
      throw new TypeError('ExtendedPublicKey.fromExtendedSecret expected an ExtendedSecretKey');
    }
    const xprvBytes = xprv.toBytes();
    try {
      const outBytes = ffi.withScratch((arena) => {
        const xprvPtr = arena.allocBytes(xprvBytes, true);
        const outPtr = arena.alloc(EXTENDED_KEY_LEN);
        const rc = ffi.raw.schnorr448_bip32_xpub_from_xprv(outPtr, xprvPtr);
        if (rc !== ffi.SCHNORR448_OK) {
          throw Schnorr448Error.fromProtoStatus(rc, false);
        }
        return arena.readBytes(outPtr, EXTENDED_KEY_LEN);
      });
      return new ExtendedPublicKey(XPUB_TOKEN, outBytes);
    } finally {
      zeroize(xprvBytes);
    }
  }

  static fromParts(pubkey, chainCode) {
    if (!(pubkey instanceof PublicKey)) {
      throw new TypeError('ExtendedPublicKey.fromParts expected a PublicKey');
    }
    if (!(chainCode instanceof ChainCode)) {
      throw new TypeError('ExtendedPublicKey.fromParts expected a ChainCode');
    }
    const out = new Uint8Array(EXTENDED_KEY_LEN);
    out.set(pubkey.toBytes(), 0);
    out.set(chainCode.toBytes(), PUBLIC_KEY_LEN);
    return new ExtendedPublicKey(XPUB_TOKEN, out);
  }

  static fromBytes(bytes) {
    requireFixedBytes(bytes, EXTENDED_KEY_LEN, 'extended public key');
    const pk = PublicKey.fromBytes(bytes.subarray(0, PUBLIC_KEY_LEN));
    const cc = ChainCode.fromBytes(bytes.subarray(PUBLIC_KEY_LEN, EXTENDED_KEY_LEN));
    return ExtendedPublicKey.fromParts(pk, cc);
  }

  static fromSlice(bytes) {
    return ExtendedPublicKey.fromBytes(bytes);
  }

  static fromHex(hex) {
    return ExtendedPublicKey.fromBytes(decodeHex(hex, EXTENDED_KEY_LEN, false));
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

  publicKey() {
    return PublicKey.fromBytes(this.#bytes.subarray(0, PUBLIC_KEY_LEN));
  }

  publicKeyBytes() {
    return this.#bytes.slice(0, PUBLIC_KEY_LEN);
  }

  chainCode() {
    return ChainCode.fromBytes(this.#bytes.subarray(PUBLIC_KEY_LEN, EXTENDED_KEY_LEN));
  }

  deriveChild(index) {
    const idx = ChildIndex._coerce(index);
    const outBytes = ffi.withScratch((arena) => {
      const parentPtr = arena.allocBytes(this.#bytes);
      const outPtr = arena.alloc(EXTENDED_KEY_LEN);
      const rc = ffi.raw.schnorr448_bip32_derive_xpub(outPtr, parentPtr, idx.toRaw());
      if (rc !== ffi.SCHNORR448_OK) {
        throw Schnorr448Error.fromProtoStatus(rc, true);
      }
      return arena.readBytes(outPtr, EXTENDED_KEY_LEN);
    });
    return new ExtendedPublicKey(XPUB_TOKEN, outBytes);
  }

  /**
   * Derives a non-hardened child `[ExtendedPublicKey, Tweak]` pair at `index`.
   */
  deriveChildWithTweak(index) {
    const idx = ChildIndex._coerce(index);
    const { xpubBytes, tweakBytes } = ffi.withScratch((arena) => {
      const parentPtr = arena.allocBytes(this.#bytes);
      const outXpubPtr = arena.alloc(EXTENDED_KEY_LEN);
      const outTweakPtr = arena.alloc(TWEAK_LEN, true);
      const rc = ffi.raw.schnorr448_bip32_derive_xpub_tweak(
        outXpubPtr,
        outTweakPtr,
        parentPtr,
        idx.toRaw(),
      );
      if (rc !== ffi.SCHNORR448_OK) {
        throw Schnorr448Error.fromProtoStatus(rc, true);
      }
      return {
        xpubBytes: arena.readBytes(outXpubPtr, EXTENDED_KEY_LEN),
        tweakBytes: arena.readBytes(outTweakPtr, TWEAK_LEN),
      };
    });

    try {
      const childXpub = new ExtendedPublicKey(XPUB_TOKEN, xpubBytes);
      const tweak = Tweak.fromBytes(tweakBytes);
      const pair = [childXpub, tweak];
      Object.defineProperties(pair, {
        xpub: { value: childXpub, enumerable: false },
        tweak: { value: tweak, enumerable: false },
      });
      return pair;
    } finally {
      zeroize(tweakBytes);
    }
  }

  derivePath(path) {
    if (path === null || path === undefined || typeof path[Symbol.iterator] !== 'function' || typeof path === 'string') {
      throw new TypeError('ExtendedPublicKey.derivePath expected an iterable of child indices');
    }
    let current = this;
    for (const step of path) {
      current = current.deriveChild(step);
    }
    return current;
  }

  derivePathStr(path) {
    const rest = validateAndStripPathPrefix(path);
    if (rest === null) {
      return new ExtendedPublicKey(XPUB_TOKEN, this.#bytes.slice());
    }
    const segments = rest.split('/');
    const indices = segments.map((seg) => ChildIndex.fromString(seg));
    return this.derivePath(indices);
  }

  verify(digest, signature) {
    return this.publicKey().verify(digest, signature);
  }

  equals(other) {
    return other instanceof ExtendedPublicKey && ctEq(this.#bytes, other.#bytes);
  }

  compare(other) {
    if (!(other instanceof ExtendedPublicKey)) {
      throw new TypeError('ExtendedPublicKey.compare expected an ExtendedPublicKey');
    }
    return compareBytesLex(this.#bytes, other.#bytes);
  }

  toString() {
    return this.toHex();
  }

  [CUSTOM_INSPECT]() {
    return `ExtendedPublicKey { pubkey: PublicKey(${this.publicKey().toHex()}), chainCode: ChainCode(${this.chainCode().toHex()}) }`;
  }

  get [Symbol.toStringTag]() {
    return 'ExtendedPublicKey';
  }
}

export const Xpub = ExtendedPublicKey;

export function masterFromSeed(seed) {
  return ExtendedSecretKey.masterFromSeed(seed);
}

export function toExtendedPublic(xprv) {
  if (!(xprv instanceof ExtendedSecretKey)) {
    throw new TypeError('toExtendedPublic expected an ExtendedSecretKey');
  }
  return xprv.toExtendedPublic();
}

export function deriveChildSecret(parent, index) {
  if (!(parent instanceof ExtendedSecretKey)) {
    throw new TypeError('deriveChildSecret expected an ExtendedSecretKey');
  }
  return parent.deriveChild(index);
}

export function deriveChildPublic(parent, index) {
  if (!(parent instanceof ExtendedPublicKey)) {
    throw new TypeError('deriveChildPublic expected an ExtendedPublicKey');
  }
  return parent.deriveChild(index);
}

export function deriveChildPublicWithTweak(parent, index) {
  if (!(parent instanceof ExtendedPublicKey)) {
    throw new TypeError('deriveChildPublicWithTweak expected an ExtendedPublicKey');
  }
  return parent.deriveChildWithTweak(index);
}

export function derivePath(key, path) {
  if (key instanceof ExtendedSecretKey || key instanceof ExtendedPublicKey) {
    return key.derivePath(path);
  }
  throw new TypeError('derivePath expected an ExtendedSecretKey or ExtendedPublicKey');
}

export function derivePathStr(key, path) {
  if (key instanceof ExtendedSecretKey || key instanceof ExtendedPublicKey) {
    return key.derivePathStr(path);
  }
  throw new TypeError('derivePathStr expected an ExtendedSecretKey or ExtendedPublicKey');
}

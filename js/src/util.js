import { ErrorCode, Schnorr448Error } from './error.js';
import * as ffi from './_wasm.js';

export const CUSTOM_INSPECT = Symbol.for('nodejs.util.inspect.custom');

/**
 * Securely overwrites `buf` with zeros using `decaf448_zeroize`.
 *
 * @param {Uint8Array} buf
 */
export function zeroize(buf) {
  if (!(buf instanceof Uint8Array)) {
    throw new TypeError('zeroize expected a Uint8Array');
  }
  if (buf.byteLength === 0) {
    return;
  }
  if (ffi.isInitialized()) {
    ffi.withScratch((arena) => {
      const ptr = arena.allocBytes(buf, false);
      ffi.raw.decaf448_zeroize(ptr, buf.byteLength);
      buf.set(arena.view(ptr, buf.byteLength));
    });
  } else {
    buf.fill(0);
  }
}

/**
 * Shared `FinalizationRegistry` wiping backing `Uint8Array` buffers of garbage-collected
 * secret-bearing objects (`Scalar`, `Tweak`, `SecretKey`, `ExtendedSecretKey`, `SecNonce`).
 */
export const secretFinalizer = new FinalizationRegistry((backingBytes) => {
  if (backingBytes instanceof Uint8Array && backingBytes.byteLength > 0) {
    try {
      zeroize(backingBytes);
    } catch {
      backingBytes.fill(0);
    }
  }
});

/**
 * Compares two `Uint8Array` buffers in constant time with respect to their contents
 * when their lengths match.
 *
 * @param {Uint8Array} a
 * @param {Uint8Array} b
 * @returns {boolean}
 */
export function ctEq(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array)) {
    throw new TypeError('ctEq expected Uint8Array arguments');
  }
  if (a.byteLength !== b.byteLength) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

/**
 * Unsigned lexicographical byte comparison (`-1`, `0`, or `1`).
 */
export function compareBytesLex(a, b) {
  const len = Math.min(a.byteLength, b.byteLength);
  for (let i = 0; i < len; i++) {
    if (a[i] !== b[i]) {
      return a[i] < b[i] ? -1 : 1;
    }
  }
  if (a.byteLength === b.byteLength) {
    return 0;
  }
  return a.byteLength < b.byteLength ? -1 : 1;
}

export function requireUint8Array(value, label = 'input') {
  if (!(value instanceof Uint8Array)) {
    throw new TypeError(`${label} must be a Uint8Array`);
  }
  return value;
}

export function requireFixedBytes(value, expectedLen, label = 'input') {
  requireUint8Array(value, label);
  if (value.byteLength !== expectedLen) {
    throw Schnorr448Error.invalidLength(expectedLen, value.byteLength);
  }
  return value;
}

const HEX_LOWER = '0123456789abcdef';
const HEX_UPPER = '0123456789ABCDEF';

export function encodeHexLower(bytes) {
  requireUint8Array(bytes);
  let out = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    const b = bytes[i];
    out += HEX_LOWER[b >>> 4] + HEX_LOWER[b & 0x0f];
  }
  return out;
}

export function encodeHexUpper(bytes) {
  requireUint8Array(bytes);
  let out = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    const b = bytes[i];
    out += HEX_UPPER[b >>> 4] + HEX_UPPER[b & 0x0f];
  }
  return out;
}

function decodeHexNibble(charCode) {
  if (charCode >= 0x30 && charCode <= 0x39) {
    return charCode - 0x30;
  }
  if (charCode >= 0x61 && charCode <= 0x66) {
    return charCode - 0x61 + 10;
  }
  if (charCode >= 0x41 && charCode <= 0x46) {
    return charCode - 0x41 + 10;
  }
  return -1;
}

/**
 * Decodes an exact-length hexadecimal string into a `Uint8Array(expectedByteLen)`.
 * If `wipeOnErr` is true, any partially decoded secret bytes are zeroized on failure.
 */
export function decodeHex(str, expectedByteLen, wipeOnErr = false) {
  if (typeof str !== 'string') {
    throw new TypeError('hex input must be a string');
  }
  if (str.length !== expectedByteLen * 2) {
    throw new Schnorr448Error(ErrorCode.INVALID_HEX);
  }
  const out = new Uint8Array(expectedByteLen);
  for (let i = 0; i < expectedByteLen; i++) {
    const hi = decodeHexNibble(str.charCodeAt(i * 2));
    const lo = decodeHexNibble(str.charCodeAt(i * 2 + 1));
    if (hi < 0 || lo < 0) {
      if (wipeOnErr) {
        zeroize(out);
      }
      throw new Schnorr448Error(ErrorCode.INVALID_HEX);
    }
    out[i] = (hi << 4) | lo;
  }
  return out;
}

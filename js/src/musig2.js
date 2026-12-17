import { ELEMENT_LEN, SCALAR_LEN, Scalar } from './decaf448.js';
import { ErrorCode, Schnorr448Error } from './error.js';
import * as ffi from './_wasm.js';
import { PUBLIC_KEY_LEN, PublicKey, SecretKey, TWEAK_LEN, Tweak } from './keys.js';
import { AUX_RAND_LEN, DIGEST_LEN, SIGNATURE_LEN, Signature } from './schnorr.js';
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

export const SESSION_RAND_LEN = ffi.SCHNORR448_MUSIG2_SESSION_RAND_LEN;
export const SECNONCE_LEN = ffi.SCHNORR448_MUSIG2_SECNONCE_LEN;
export const PUBNONCE_LEN = ffi.SCHNORR448_MUSIG2_PUBNONCE_LEN;
export const AGGNONCE_LEN = ffi.SCHNORR448_MUSIG2_AGGNONCE_LEN;
export const PARTIAL_SIG_LEN = ffi.SCHNORR448_MUSIG2_PSIG_LEN;
export const KEYAGG_CTX_LEN = ffi.SCHNORR448_MUSIG2_KEYAGG_CTX_LEN;
export const SESSION_LEN = ffi.SCHNORR448_MUSIG2_SESSION_LEN;

const UINT32_MAX = 0xffffffff;
const UINT64_MAX = 0xffffffffffffffffn;
const ZERO_56 = new Uint8Array(PUBLIC_KEY_LEN);

const SECNONCE_TOKEN = Symbol('SecNonce.internal');
const PUBNONCE_TOKEN = Symbol('PubNonce.internal');
const AGGNONCE_TOKEN = Symbol('AggNonce.internal');
const PSIG_TOKEN = Symbol('PartialSignature.internal');
const KEYAGG_TOKEN = Symbol('KeyAggContext.internal');
const SESSION_TOKEN = Symbol('Session.internal');

let consumeSecNonceInternal;

/**
 * Single-use MuSig2* secret nonce `(k1, k2, pk)` bound to a signer's public key.
 *
 * Intentionally exposes NO `toBytes()`, `asBytes()`, `fromBytes()`, or `clone()`
 * methods. Consumed once in `session.partialSign(secnonce, sk)`, which
 * unconditionally wipes both the JS `#bytes` buffer and the Wasm linear-memory
 * buffer on BOTH success and error paths.
 */
export class SecNonce {
  #bytes;
  #pk;
  #consumed = false;

  static {
    consumeSecNonceInternal = (secnonce, callback) => {
      if (!(secnonce instanceof SecNonce)) {
        throw new TypeError('partialSign expected a SecNonce');
      }
      const alreadyConsumed = secnonce.#consumed;
      secnonce.#consumed = true;
      try {
        return ffi.withScratch((arena) => {
          const snPtr = arena.allocBytes(secnonce.#bytes, true);
          // Wipe JS backing buffer immediately before invoking C/Wasm or validating other inputs.
          zeroize(secnonce.#bytes);
          secretFinalizer.unregister(secnonce);
          try {
            return callback(arena, snPtr, alreadyConsumed);
          } finally {
            ffi.raw.decaf448_zeroize(snPtr, SECNONCE_LEN);
          }
        });
      } finally {
        zeroize(secnonce.#bytes);
        secretFinalizer.unregister(secnonce);
      }
    };
  }

  constructor(token, ownedBytes) {
    if (token !== SECNONCE_TOKEN) {
      throw new TypeError(
        'SecNonce cannot be constructed directly; use nonceGen() or counterNonceGen()',
      );
    }
    this.#bytes = ownedBytes;
    this.#pk = PublicKey.fromBytes(ownedBytes.subarray(112, 168));
    secretFinalizer.register(this, this.#bytes, this);
  }

  /**
   * Returns the signer `PublicKey` bound to this secret nonce at generation time.
   */
  publicKey() {
    return this.#pk;
  }

  /**
   * Returns true if this secret nonce has already been consumed or zeroized.
   */
  isConsumed() {
    return this.#consumed;
  }

  get consumed() {
    return this.#consumed;
  }

  /**
   * Explicitly wipes this secret nonce and marks it consumed.
   */
  zeroize() {
    this.#consumed = true;
    zeroize(this.#bytes);
    secretFinalizer.unregister(this);
  }

  [Symbol.dispose]() {
    this.zeroize();
  }

  toString() {
    return 'SecNonce([REDACTED])';
  }

  [CUSTOM_INSPECT]() {
    return 'SecNonce([REDACTED])';
  }

  get [Symbol.toStringTag]() {
    return 'SecNonce';
  }
}

/**
 * Individual signer 112-byte MuSig2* public nonce `R1 || R2`.
 */
export class PubNonce {
  #bytes;

  constructor(token, ownedBytes) {
    if (token !== PUBNONCE_TOKEN) {
      throw new TypeError(
        'PubNonce cannot be constructed directly; use PubNonce.fromBytes() or nonceGen()',
      );
    }
    this.#bytes = ownedBytes;
  }

  static fromBytes(bytes) {
    requireFixedBytes(bytes, PUBNONCE_LEN, 'pubnonce');
    const valid = ffi.withScratch((arena) => {
      const ptr = arena.allocBytes(bytes);
      const r1Ok = ffi.raw.decaf448_pubkey_validate(ptr) === ffi.DECAF448_OK;
      const r2Ok = ffi.raw.decaf448_pubkey_validate(ptr + PUBLIC_KEY_LEN) === ffi.DECAF448_OK;
      return r1Ok && r2Ok;
    });
    if (!valid) {
      throw new Schnorr448Error(ErrorCode.INVALID_NONCE);
    }
    return new PubNonce(PUBNONCE_TOKEN, bytes.slice());
  }

  static fromSlice(bytes) {
    return PubNonce.fromBytes(bytes);
  }

  static fromHex(hex) {
    return PubNonce.fromBytes(decodeHex(hex, PUBNONCE_LEN, false));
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
    return other instanceof PubNonce && ctEq(this.#bytes, other.#bytes);
  }

  compare(other) {
    if (!(other instanceof PubNonce)) {
      throw new TypeError('PubNonce.compare expected a PubNonce');
    }
    return compareBytesLex(this.#bytes, other.#bytes);
  }

  toString() {
    return this.toHex();
  }

  [CUSTOM_INSPECT]() {
    return `PubNonce(${this.toHex()})`;
  }

  get [Symbol.toStringTag]() {
    return 'PubNonce';
  }
}

/**
 * Aggregated 112-byte MuSig2* public nonce `R1 || R2` (identity components permitted per BIP-0327).
 */
export class AggNonce {
  #bytes;

  constructor(token, ownedBytes) {
    if (token !== AGGNONCE_TOKEN) {
      throw new TypeError(
        'AggNonce cannot be constructed directly; use AggNonce.fromBytes() or nonceAgg()',
      );
    }
    this.#bytes = ownedBytes;
  }

  static fromBytes(bytes) {
    requireFixedBytes(bytes, AGGNONCE_LEN, 'aggnonce');
    const valid = ffi.withScratch((arena) => {
      const ptr = arena.allocBytes(bytes);
      const r1Ok = ffi.raw.decaf448_element_validate(ptr) === ffi.DECAF448_OK;
      const r2Ok = ffi.raw.decaf448_element_validate(ptr + ELEMENT_LEN) === ffi.DECAF448_OK;
      return r1Ok && r2Ok;
    });
    if (!valid) {
      throw new Schnorr448Error(ErrorCode.INVALID_NONCE);
    }
    return new AggNonce(AGGNONCE_TOKEN, bytes.slice());
  }

  static fromSlice(bytes) {
    return AggNonce.fromBytes(bytes);
  }

  static fromHex(hex) {
    return AggNonce.fromBytes(decodeHex(hex, AGGNONCE_LEN, false));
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
    return other instanceof AggNonce && ctEq(this.#bytes, other.#bytes);
  }

  compare(other) {
    if (!(other instanceof AggNonce)) {
      throw new TypeError('AggNonce.compare expected an AggNonce');
    }
    return compareBytesLex(this.#bytes, other.#bytes);
  }

  toString() {
    return this.toHex();
  }

  [CUSTOM_INSPECT]() {
    return `AggNonce(${this.toHex()})`;
  }

  get [Symbol.toStringTag]() {
    return 'AggNonce';
  }
}

/**
 * Canonical 56-byte MuSig2* partial signature scalar `s_i` strictly in `[0, l - 1]`.
 */
export class PartialSignature {
  #bytes;

  constructor(token, ownedBytes) {
    if (token !== PSIG_TOKEN) {
      throw new TypeError(
        'PartialSignature cannot be constructed directly; use PartialSignature.fromBytes() or session.partialSign()',
      );
    }
    this.#bytes = ownedBytes;
  }

  static fromBytes(bytes) {
    requireFixedBytes(bytes, PARTIAL_SIG_LEN, 'partial signature');
    const ok = ffi.withScratch((arena) => {
      const ptr = arena.allocBytes(bytes);
      return ffi.raw.decaf448_scalar_validate(ptr) === ffi.DECAF448_OK;
    });
    if (!ok) {
      throw new Schnorr448Error(ErrorCode.INVALID_PARTIAL_SIG);
    }
    return new PartialSignature(PSIG_TOKEN, bytes.slice());
  }

  static fromSlice(bytes) {
    return PartialSignature.fromBytes(bytes);
  }

  static fromHex(hex) {
    return PartialSignature.fromBytes(decodeHex(hex, PARTIAL_SIG_LEN, false));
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
    return other instanceof PartialSignature && ctEq(this.#bytes, other.#bytes);
  }

  compare(other) {
    if (!(other instanceof PartialSignature)) {
      throw new TypeError('PartialSignature.compare expected a PartialSignature');
    }
    return compareBytesLex(this.#bytes, other.#bytes);
  }

  toString() {
    return this.toHex();
  }

  [CUSTOM_INSPECT]() {
    return `PartialSignature(${this.toHex()})`;
  }

  get [Symbol.toStringTag]() {
    return 'PartialSignature';
  }
}

/**
 * Cached 200-byte MuSig2* key-aggregation context.
 */
export class KeyAggContext {
  #bytes;

  constructor(token, ownedBytes) {
    if (token !== KEYAGG_TOKEN) {
      throw new TypeError(
        'KeyAggContext cannot be constructed directly; use KeyAggContext.aggregate() or KeyAggContext.fromBytes()',
      );
    }
    this.#bytes = ownedBytes;
  }

  static aggregate(pubkeys) {
    return keyAgg(pubkeys);
  }

  static fromBytes(bytes) {
    requireFixedBytes(bytes, KEYAGG_CTX_LEN, 'keyagg context');
    const secondSlice = bytes.subarray(144, 200);
    const secondAllZero = ctEq(secondSlice, ZERO_56);

    const valid = ffi.withScratch((arena) => {
      const ptr = arena.allocBytes(bytes);
      const pkOk = ffi.raw.decaf448_pubkey_validate(ptr) === ffi.DECAF448_OK;
      const taccOk = ffi.raw.decaf448_scalar_validate(ptr + 56) === ffi.DECAF448_OK;
      const secondOk =
        secondAllZero || ffi.raw.decaf448_pubkey_validate(ptr + 144) === ffi.DECAF448_OK;
      return pkOk && taccOk && secondOk;
    });
    if (!valid) {
      throw new Schnorr448Error(ErrorCode.INVALID_CONTEXT);
    }
    return new KeyAggContext(KEYAGG_TOKEN, bytes.slice());
  }

  static fromSlice(bytes) {
    return KeyAggContext.fromBytes(bytes);
  }

  static fromHex(hex) {
    return KeyAggContext.fromBytes(decodeHex(hex, KEYAGG_CTX_LEN, false));
  }

  applyTweak(tweak) {
    if (!(tweak instanceof Tweak)) {
      throw new TypeError('KeyAggContext.applyTweak expected a Tweak');
    }
    const twBytes = tweak.toBytes();
    try {
      const outBytes = ffi.withScratch((arena) => {
        const ctxPtr = arena.allocBytes(this.#bytes);
        const twPtr = arena.allocBytes(twBytes, true);
        const outPtr = arena.alloc(KEYAGG_CTX_LEN);
        const rc = ffi.raw.schnorr448_musig2_apply_tweak(outPtr, ctxPtr, twPtr);
        if (rc !== ffi.SCHNORR448_OK) {
          throw Schnorr448Error.fromProtoStatus(rc, true);
        }
        return arena.readBytes(outPtr, KEYAGG_CTX_LEN);
      });
      return new KeyAggContext(KEYAGG_TOKEN, outBytes);
    } finally {
      zeroize(twBytes);
    }
  }

  aggregatePublicKey() {
    return PublicKey.fromBytes(this.#bytes.subarray(0, 56));
  }

  tweakAcc() {
    return Tweak.fromBytes(this.#bytes.subarray(56, 112));
  }

  keyaggListHash() {
    return this.#bytes.slice(112, 144);
  }

  secondKeyBytes() {
    return this.#bytes.slice(144, 200);
  }

  startSession(aggnonce, digest) {
    return Session.new(this, aggnonce, digest);
  }

  toBytes() {
    return this.#bytes.slice();
  }

  toHex() {
    return encodeHexLower(this.#bytes);
  }

  equals(other) {
    return other instanceof KeyAggContext && ctEq(this.#bytes, other.#bytes);
  }

  toString() {
    return `KeyAggContext { aggPubkey: PublicKey(${this.aggregatePublicKey().toHex()}), ... }`;
  }

  [CUSTOM_INSPECT]() {
    return this.toString();
  }

  get [Symbol.toStringTag]() {
    return 'KeyAggContext';
  }
}

function initSessionBytes(ctx, aggnonce, digest) {
  if (!(ctx instanceof KeyAggContext)) {
    throw new TypeError('Session expected a KeyAggContext');
  }
  if (!(aggnonce instanceof AggNonce)) {
    throw new TypeError('Session expected an AggNonce');
  }
  requireFixedBytes(digest, DIGEST_LEN, 'digest');

  return ffi.withScratch((arena) => {
    const outPtr = arena.alloc(SESSION_LEN);
    const ctxPtr = arena.allocBytes(ctx.toBytes());
    const aggPtr = arena.allocBytes(aggnonce.toBytes());
    const digestPtr = arena.allocBytes(digest);
    const rc = ffi.raw.schnorr448_musig2_session_init(outPtr, ctxPtr, aggPtr, digestPtr);
    if (rc !== ffi.SCHNORR448_OK) {
      throw Schnorr448Error.fromProtoStatus(rc, true);
    }
    return arena.readBytes(outPtr, SESSION_LEN);
  });
}

/**
 * Cached 368-byte MuSig2* signing session.
 */
export class Session {
  #bytes;

  constructor(ctxOrToken, aggnonceOrBytes, digest) {
    if (ctxOrToken === SESSION_TOKEN) {
      this.#bytes = aggnonceOrBytes;
    } else {
      this.#bytes = initSessionBytes(ctxOrToken, aggnonceOrBytes, digest);
    }
  }

  static new(ctx, aggnonce, digest) {
    return new Session(SESSION_TOKEN, initSessionBytes(ctx, aggnonce, digest));
  }

  static init(ctx, aggnonce, digest) {
    return Session.new(ctx, aggnonce, digest);
  }

  keyaggContext() {
    return KeyAggContext.fromBytes(this.#bytes.subarray(0, KEYAGG_CTX_LEN));
  }

  nonceCoeff() {
    return Scalar.fromBytes(this.#bytes.subarray(200, 256));
  }

  nonceCoeffBytes() {
    return this.#bytes.slice(200, 256);
  }

  finalNonce() {
    return PublicKey.fromBytes(this.#bytes.subarray(256, 312));
  }

  finalNonceBytes() {
    return this.#bytes.slice(256, 312);
  }

  challenge() {
    return Scalar.fromBytes(this.#bytes.subarray(312, 368));
  }

  challengeBytes() {
    return this.#bytes.slice(312, 368);
  }

  /**
   * Produces a 56-byte `PartialSignature` for this session, unconditionally consuming
   * and zeroizing `secnonce` on both JS and Wasm sides on BOTH success and error paths.
   */
  partialSign(secnonce, sk) {
    return consumeSecNonceInternal(secnonce, (arena, snPtr, alreadyConsumed) => {
      if (!(sk instanceof SecretKey)) {
        ffi.raw.decaf448_zeroize(snPtr, SECNONCE_LEN);
        throw new TypeError('Session.partialSign expected a SecretKey');
      }
      const skBytes = sk.toBytes();
      try {
        const outPsigPtr = arena.alloc(PARTIAL_SIG_LEN);
        const skPtr = arena.allocBytes(skBytes, true);
        const sessionPtr = arena.allocBytes(this.#bytes);
        const rc = ffi.raw.schnorr448_musig2_partial_sign(
          outPsigPtr,
          snPtr,
          skPtr,
          sessionPtr,
        );
        if (rc !== ffi.SCHNORR448_OK) {
          throw Schnorr448Error.fromProtoStatus(rc, false);
        }
        if (alreadyConsumed) {
          throw new Schnorr448Error(ErrorCode.INVALID_NONCE);
        }
        return new PartialSignature(PSIG_TOKEN, arena.readBytes(outPsigPtr, PARTIAL_SIG_LEN));
      } finally {
        zeroize(skBytes);
      }
    });
  }

  /**
   * Verifies an individual signer's `PartialSignature` against their `PubNonce` and
   * `PublicKey` for this session (identifiable aborts).
   */
  partialVerify(psig, pubnonce, pk) {
    if (!(psig instanceof PartialSignature)) {
      throw new TypeError('Session.partialVerify expected a PartialSignature');
    }
    if (!(pubnonce instanceof PubNonce)) {
      throw new TypeError('Session.partialVerify expected a PubNonce');
    }
    if (!(pk instanceof PublicKey)) {
      throw new TypeError('Session.partialVerify expected a PublicKey');
    }
    const rc = ffi.withScratch((arena) => {
      const psigPtr = arena.allocBytes(psig.toBytes());
      const pnPtr = arena.allocBytes(pubnonce.toBytes());
      const pkPtr = arena.allocBytes(pk.toBytes());
      const sessionPtr = arena.allocBytes(this.#bytes);
      return ffi.raw.schnorr448_musig2_partial_verify(psigPtr, pnPtr, pkPtr, sessionPtr);
    });
    if (rc !== ffi.SCHNORR448_OK) {
      throw Schnorr448Error.fromProtoStatus(rc, true);
    }
  }

  /**
   * Aggregates `psigs` for this session into a 112-byte Decaf448 Schnorr `Signature`.
   */
  aggregatePartialSigs(psigs) {
    if (!Array.isArray(psigs)) {
      throw new TypeError('Session.aggregatePartialSigs expected an Array of PartialSignature');
    }
    if (psigs.length === 0 || psigs.length > UINT32_MAX) {
      throw new Schnorr448Error(ErrorCode.INVALID_SIGNER_COUNT);
    }
    for (let i = 0; i < psigs.length; i++) {
      if (!(psigs[i] instanceof PartialSignature)) {
        throw new TypeError('Session.aggregatePartialSigs expected PartialSignature elements');
      }
    }

    const sigBytes = ffi.withScratch((arena) => {
      const psigsPtr = arena.alloc(psigs.length * PARTIAL_SIG_LEN);
      for (let i = 0; i < psigs.length; i++) {
        arena.writeBytes(psigsPtr + i * PARTIAL_SIG_LEN, psigs[i].toBytes());
      }
      const outSigPtr = arena.alloc(SIGNATURE_LEN);
      const sessionPtr = arena.allocBytes(this.#bytes);
      const rc = ffi.raw.schnorr448_musig2_partial_sig_agg(
        outSigPtr,
        psigsPtr,
        psigs.length,
        sessionPtr,
      );
      if (rc !== ffi.SCHNORR448_OK) {
        throw Schnorr448Error.fromProtoStatus(rc, true);
      }
      return arena.readBytes(outSigPtr, SIGNATURE_LEN);
    });
    return Signature._fromValidatedBytes(sigBytes);
  }

  partialSigAgg(psigs) {
    return this.aggregatePartialSigs(psigs);
  }

  toBytes() {
    return this.#bytes.slice();
  }

  equals(other) {
    return other instanceof Session && ctEq(this.#bytes, other.#bytes);
  }

  toString() {
    return `Session { aggPubkey: PublicKey(${this.keyaggContext().aggregatePublicKey().toHex()}), finalNonce: PublicKey(${this.finalNonce().toHex()}), ... }`;
  }

  [CUSTOM_INSPECT]() {
    return this.toString();
  }

  get [Symbol.toStringTag]() {
    return 'Session';
  }
}

/**
 * Sorts an array of `PublicKey` in-place in ascending unsigned lexicographical byte
 * order (BIP-0327 `KeySort`) via `schnorr448_musig2_key_sort`, and returns `pubkeys`.
 */
export function sortPubkeys(pubkeys) {
  if (!Array.isArray(pubkeys)) {
    throw new TypeError('sortPubkeys expected an Array of PublicKey');
  }
  if (pubkeys.length === 0 || pubkeys.length > UINT32_MAX) {
    throw new Schnorr448Error(ErrorCode.INVALID_SIGNER_COUNT);
  }
  for (let i = 0; i < pubkeys.length; i++) {
    if (!(pubkeys[i] instanceof PublicKey)) {
      throw new TypeError('sortPubkeys expected PublicKey elements');
    }
  }

  ffi.withScratch((arena) => {
    const bufPtr = arena.alloc(pubkeys.length * PUBLIC_KEY_LEN);
    for (let i = 0; i < pubkeys.length; i++) {
      arena.writeBytes(bufPtr + i * PUBLIC_KEY_LEN, pubkeys[i].toBytes());
    }
    const rc = ffi.raw.schnorr448_musig2_key_sort(bufPtr, pubkeys.length);
    if (rc !== ffi.SCHNORR448_OK) {
      throw Schnorr448Error.fromProtoStatus(rc, true);
    }
    for (let i = 0; i < pubkeys.length; i++) {
      pubkeys[i] = PublicKey.fromBytes(
        arena.readBytes(bufPtr + i * PUBLIC_KEY_LEN, PUBLIC_KEY_LEN),
      );
    }
  });
  return pubkeys;
}

/**
 * Non-interactively aggregates `pubkeys` into a cached `KeyAggContext`.
 */
export function keyAgg(pubkeys) {
  if (!Array.isArray(pubkeys)) {
    throw new TypeError('keyAgg expected an Array of PublicKey');
  }
  if (pubkeys.length === 0 || pubkeys.length > UINT32_MAX) {
    throw new Schnorr448Error(ErrorCode.INVALID_SIGNER_COUNT);
  }
  for (let i = 0; i < pubkeys.length; i++) {
    if (!(pubkeys[i] instanceof PublicKey)) {
      throw new TypeError('keyAgg expected PublicKey elements');
    }
  }

  const ctxBytes = ffi.withScratch((arena) => {
    const pksPtr = arena.alloc(pubkeys.length * PUBLIC_KEY_LEN);
    for (let i = 0; i < pubkeys.length; i++) {
      arena.writeBytes(pksPtr + i * PUBLIC_KEY_LEN, pubkeys[i].toBytes());
    }
    const outCtxPtr = arena.alloc(KEYAGG_CTX_LEN);
    const rc = ffi.raw.schnorr448_musig2_key_agg(outCtxPtr, pksPtr, pubkeys.length);
    if (rc !== ffi.SCHNORR448_OK) {
      throw Schnorr448Error.fromProtoStatus(rc, true);
    }
    return arena.readBytes(outCtxPtr, KEYAGG_CTX_LEN);
  });
  return new KeyAggContext(KEYAGG_TOKEN, ctxBytes);
}

function attachNoncePairProps(secnonce, pubnonce) {
  const pair = [secnonce, pubnonce];
  Object.defineProperties(pair, {
    secnonce: { value: secnonce, enumerable: false },
    pubnonce: { value: pubnonce, enumerable: false },
  });
  return pair;
}

/**
 * Generates a fresh single-use MuSig2* `[SecNonce, PubNonce]` pair bound to `pk`
 * from caller-supplied 32-byte fresh `sessionRand` and optional `opts`.
 */
export function nonceGen(sessionRand, pk, opts = {}) {
  requireFixedBytes(sessionRand, SESSION_RAND_LEN, 'sessionRand');
  if (!(pk instanceof PublicKey)) {
    throw new TypeError('nonceGen expected a PublicKey');
  }
  if (opts === null || typeof opts !== 'object') {
    throw new TypeError('nonceGen opts must be an object');
  }

  const seckey = opts.seckey ?? opts.sk ?? null;
  const aggPubkey = opts.aggPubkey ?? opts.agg_pubkey ?? opts.aggpk ?? null;
  const digest = opts.digest ?? null;
  const extraIn = opts.extraIn ?? opts.extra_in ?? null;

  if (seckey !== null && !(seckey instanceof SecretKey)) {
    throw new TypeError('nonceGen opts.seckey must be a SecretKey');
  }
  if (aggPubkey !== null && !(aggPubkey instanceof PublicKey)) {
    throw new TypeError('nonceGen opts.aggPubkey must be a PublicKey');
  }
  if (digest !== null) {
    requireFixedBytes(digest, DIGEST_LEN, 'digest');
  }
  if (extraIn !== null) {
    requireUint8Array(extraIn, 'extraIn');
    if (extraIn.byteLength > UINT32_MAX) {
      throw new Schnorr448Error(ErrorCode.INVALID_EXTRA_INPUT);
    }
  }

  const skBytes = seckey !== null ? seckey.toBytes() : null;
  try {
    const { snBytes, pnBytes } = ffi.withScratch((arena) => {
      const outSnPtr = arena.alloc(SECNONCE_LEN, true);
      const outPnPtr = arena.alloc(PUBNONCE_LEN);
      const randPtr = arena.allocBytes(sessionRand, true);
      const skPtr = arena.allocNullableBytes(skBytes, true);
      const pkPtr = arena.allocBytes(pk.toBytes());
      const aggPtr = aggPubkey !== null ? arena.allocBytes(aggPubkey.toBytes()) : ffi.NULL_PTR;
      const digestPtr = arena.allocNullableBytes(digest);
      const extraLen = extraIn !== null ? extraIn.byteLength : 0;
      const extraPtr = extraLen > 0 ? arena.allocBytes(extraIn) : ffi.NULL_PTR;

      const rc = ffi.raw.schnorr448_musig2_nonce_gen(
        outSnPtr,
        outPnPtr,
        randPtr,
        skPtr,
        pkPtr,
        aggPtr,
        digestPtr,
        extraPtr,
        extraLen,
      );
      if (rc !== ffi.SCHNORR448_OK) {
        ffi.raw.decaf448_zeroize(outSnPtr, SECNONCE_LEN);
        throw Schnorr448Error.fromProtoStatus(rc, true);
      }
      return {
        snBytes: arena.readBytes(outSnPtr, SECNONCE_LEN),
        pnBytes: arena.readBytes(outPnPtr, PUBNONCE_LEN),
      };
    });

    const sn = new SecNonce(SECNONCE_TOKEN, snBytes);
    const pn = new PubNonce(PUBNONCE_TOKEN, pnBytes);
    return attachNoncePairProps(sn, pn);
  } finally {
    if (skBytes !== null) {
      zeroize(skBytes);
    }
  }
}

/**
 * Generates a deterministic counter-mode MuSig2* `[SecNonce, PubNonce]` pair for
 * RNG-less embedded devices. `counter` must be strictly monotonic per `sk`.
 */
export function counterNonceGen(
  counter,
  sk,
  pk,
  aggPubkey = null,
  digest = null,
  extraIn = null,
) {
  let ctr64;
  if (typeof counter === 'bigint') {
    if (counter < 0n || counter > UINT64_MAX) {
      throw new RangeError('counter must be in [0, 2^64 - 1]');
    }
    ctr64 = counter;
  } else if (typeof counter === 'number' && Number.isSafeInteger(counter) && counter >= 0) {
    ctr64 = BigInt(counter);
  } else {
    throw new TypeError('counter must be a non-negative safe integer or BigInt');
  }

  if (!(sk instanceof SecretKey)) {
    throw new TypeError('counterNonceGen expected a SecretKey');
  }
  if (!(pk instanceof PublicKey)) {
    throw new TypeError('counterNonceGen expected a PublicKey');
  }

  // Support optional options object as 4th parameter if passed instead of positional args.
  if (
    aggPubkey !== null &&
    aggPubkey !== undefined &&
    !(aggPubkey instanceof PublicKey) &&
    typeof aggPubkey === 'object'
  ) {
    const opts = aggPubkey;
    aggPubkey = opts.aggPubkey ?? opts.agg_pubkey ?? opts.aggpk ?? null;
    digest = opts.digest ?? null;
    extraIn = opts.extraIn ?? opts.extra_in ?? null;
  }

  if (aggPubkey !== null && aggPubkey !== undefined && !(aggPubkey instanceof PublicKey)) {
    throw new TypeError('counterNonceGen aggPubkey must be a PublicKey or null');
  }
  if (digest !== null && digest !== undefined) {
    requireFixedBytes(digest, DIGEST_LEN, 'digest');
  }
  if (extraIn !== null && extraIn !== undefined) {
    requireUint8Array(extraIn, 'extraIn');
    if (extraIn.byteLength > UINT32_MAX) {
      throw new Schnorr448Error(ErrorCode.INVALID_EXTRA_INPUT);
    }
  }

  const skBytes = sk.toBytes();
  try {
    const { snBytes, pnBytes } = ffi.withScratch((arena) => {
      const outSnPtr = arena.alloc(SECNONCE_LEN, true);
      const outPnPtr = arena.alloc(PUBNONCE_LEN);
      const skPtr = arena.allocBytes(skBytes, true);
      const pkPtr = arena.allocBytes(pk.toBytes());
      const aggPtr =
        aggPubkey !== null && aggPubkey !== undefined
          ? arena.allocBytes(aggPubkey.toBytes())
          : ffi.NULL_PTR;
      const digestPtr = arena.allocNullableBytes(digest);
      const extraLen = extraIn !== null && extraIn !== undefined ? extraIn.byteLength : 0;
      const extraPtr = extraLen > 0 ? arena.allocBytes(extraIn) : ffi.NULL_PTR;

      const rc = ffi.raw.schnorr448_musig2_counter_nonce_gen(
        outSnPtr,
        outPnPtr,
        ctr64,
        skPtr,
        pkPtr,
        aggPtr,
        digestPtr,
        extraPtr,
        extraLen,
      );
      if (rc !== ffi.SCHNORR448_OK) {
        ffi.raw.decaf448_zeroize(outSnPtr, SECNONCE_LEN);
        throw Schnorr448Error.fromProtoStatus(rc, true);
      }
      return {
        snBytes: arena.readBytes(outSnPtr, SECNONCE_LEN),
        pnBytes: arena.readBytes(outPnPtr, PUBNONCE_LEN),
      };
    });

    const sn = new SecNonce(SECNONCE_TOKEN, snBytes);
    const pn = new PubNonce(PUBNONCE_TOKEN, pnBytes);
    return attachNoncePairProps(sn, pn);
  } finally {
    zeroize(skBytes);
  }
}

/**
 * Aggregates `pubnonces` from all participants into a single 112-byte `AggNonce`.
 */
export function nonceAgg(pubnonces) {
  if (!Array.isArray(pubnonces)) {
    throw new TypeError('nonceAgg expected an Array of PubNonce');
  }
  if (pubnonces.length === 0 || pubnonces.length > UINT32_MAX) {
    throw new Schnorr448Error(ErrorCode.INVALID_SIGNER_COUNT);
  }
  for (let i = 0; i < pubnonces.length; i++) {
    if (!(pubnonces[i] instanceof PubNonce)) {
      throw new TypeError('nonceAgg expected PubNonce elements');
    }
  }

  const aggBytes = ffi.withScratch((arena) => {
    const pnsPtr = arena.alloc(pubnonces.length * PUBNONCE_LEN);
    for (let i = 0; i < pubnonces.length; i++) {
      arena.writeBytes(pnsPtr + i * PUBNONCE_LEN, pubnonces[i].toBytes());
    }
    const outAggPtr = arena.alloc(AGGNONCE_LEN);
    const rc = ffi.raw.schnorr448_musig2_nonce_agg(outAggPtr, pnsPtr, pubnonces.length);
    if (rc !== ffi.SCHNORR448_OK) {
      throw Schnorr448Error.fromProtoStatus(rc, true);
    }
    return arena.readBytes(outAggPtr, AGGNONCE_LEN);
  });
  return new AggNonce(AGGNONCE_TOKEN, aggBytes);
}

/**
 * Stateless last-signer MuSig2* signing (BIP-0327 `DeterministicSign`) returning
 * `[PubNonce, PartialSignature]`.
 */
export function deterministicSign(sk, aggOtherNonce, pubkeys, tweaks, digest, auxRand = null) {
  if (!(sk instanceof SecretKey)) {
    throw new TypeError('deterministicSign expected a SecretKey');
  }
  if (!(aggOtherNonce instanceof AggNonce)) {
    throw new TypeError('deterministicSign expected an AggNonce');
  }
  if (!Array.isArray(pubkeys)) {
    throw new TypeError('deterministicSign expected an Array of PublicKey');
  }
  if (pubkeys.length === 0 || pubkeys.length > UINT32_MAX) {
    throw new Schnorr448Error(ErrorCode.INVALID_SIGNER_COUNT);
  }
  for (let i = 0; i < pubkeys.length; i++) {
    if (!(pubkeys[i] instanceof PublicKey)) {
      throw new TypeError('deterministicSign expected PublicKey elements');
    }
  }

  let tweakList = [];
  if (tweaks !== null && tweaks !== undefined) {
    if (!Array.isArray(tweaks)) {
      throw new TypeError('deterministicSign expected an Array of Tweak');
    }
    if (tweaks.length > UINT32_MAX) {
      throw new Schnorr448Error(ErrorCode.INVALID_TWEAK);
    }
    for (let i = 0; i < tweaks.length; i++) {
      if (!(tweaks[i] instanceof Tweak)) {
        throw new TypeError('deterministicSign expected Tweak elements');
      }
    }
    tweakList = tweaks;
  }

  requireFixedBytes(digest, DIGEST_LEN, 'digest');
  if (auxRand !== null && auxRand !== undefined) {
    requireFixedBytes(auxRand, AUX_RAND_LEN, 'auxRand');
  }

  const skBytes = sk.toBytes();
  try {
    const { pnBytes, psigBytes } = ffi.withScratch((arena) => {
      const outPnPtr = arena.alloc(PUBNONCE_LEN);
      const outPsigPtr = arena.alloc(PARTIAL_SIG_LEN);
      const skPtr = arena.allocBytes(skBytes, true);
      const aggOtherPtr = arena.allocBytes(aggOtherNonce.toBytes());
      const pksPtr = arena.alloc(pubkeys.length * PUBLIC_KEY_LEN);
      for (let i = 0; i < pubkeys.length; i++) {
        arena.writeBytes(pksPtr + i * PUBLIC_KEY_LEN, pubkeys[i].toBytes());
      }
      let tweaksPtr = ffi.NULL_PTR;
      if (tweakList.length > 0) {
        tweaksPtr = arena.alloc(tweakList.length * TWEAK_LEN, true);
        for (let i = 0; i < tweakList.length; i++) {
          const twBytes = tweakList[i].toBytes();
          try {
            arena.writeBytes(tweaksPtr + i * TWEAK_LEN, twBytes);
          } finally {
            zeroize(twBytes);
          }
        }
      }
      const digestPtr = arena.allocBytes(digest);
      const auxPtr = arena.allocNullableBytes(auxRand, true);

      const rc = ffi.raw.schnorr448_musig2_deterministic_sign(
        outPnPtr,
        outPsigPtr,
        skPtr,
        aggOtherPtr,
        pksPtr,
        pubkeys.length,
        tweaksPtr,
        tweakList.length,
        digestPtr,
        auxPtr,
      );
      if (rc !== ffi.SCHNORR448_OK) {
        throw Schnorr448Error.fromProtoStatus(rc, false);
      }
      return {
        pnBytes: arena.readBytes(outPnPtr, PUBNONCE_LEN),
        psigBytes: arena.readBytes(outPsigPtr, PARTIAL_SIG_LEN),
      };
    });

    const pn = new PubNonce(PUBNONCE_TOKEN, pnBytes);
    const psig = new PartialSignature(PSIG_TOKEN, psigBytes);
    const pair = [pn, psig];
    Object.defineProperties(pair, {
      pubnonce: { value: pn, enumerable: false },
      partialSig: { value: psig, enumerable: false },
    });
    return pair;
  } finally {
    zeroize(skBytes);
  }
}

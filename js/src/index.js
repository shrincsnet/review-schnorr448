import * as wasm from './_wasm.js';
import * as bip32 from './bip32.js';
import * as decaf448 from './decaf448.js';
import { ErrorCode, Schnorr448Error } from './error.js';
import * as keys from './keys.js';
import * as musig2 from './musig2.js';
import * as schnorr from './schnorr.js';
import { ctEq, zeroize } from './util.js';

export { bip32, decaf448, keys, musig2, schnorr };

export function initSync(wasmSource) {
  wasm.initSync(wasmSource);
}

export function isInitialized() {
  return wasm.isInitialized();
}

export { ErrorCode, Schnorr448Error, ctEq, zeroize };

export {
  ELEMENT_LEN,
  Element,
  SCALAR_LEN,
  Scalar,
  WIDE_SCALAR_LEN,
} from './decaf448.js';

export {
  Keypair,
  PUBLIC_KEY_LEN,
  PublicKey,
  SECRET_KEY_LEN,
  SecretKey,
  TWEAK_LEN,
  Tweak,
} from './keys.js';

export {
  AUX_RAND_LEN,
  DIGEST_LEN,
  SIGNATURE_LEN,
  Signature,
  sign,
  verify,
  verifyRaw,
} from './schnorr.js';

export {
  CHAIN_CODE_LEN,
  ChainCode,
  ChildIndex,
  EXTENDED_KEY_LEN,
  ExtendedPublicKey,
  ExtendedSecretKey,
  HARDENED_BIT,
  MIN_SEED_LEN,
  Xprv,
  Xpub,
  deriveChildPublic,
  deriveChildPublicWithTweak,
  deriveChildSecret,
  derivePath,
  derivePathStr,
  masterFromSeed,
  toExtendedPublic,
} from './bip32.js';

export {
  AGGNONCE_LEN,
  AggNonce,
  KEYAGG_CTX_LEN,
  KeyAggContext,
  PARTIAL_SIG_LEN,
  PUBNONCE_LEN,
  PartialSignature,
  PubNonce,
  SECNONCE_LEN,
  SESSION_LEN,
  SESSION_RAND_LEN,
  SecNonce,
  Session,
  counterNonceGen,
  deterministicSign,
  keyAgg,
  nonceAgg,
  nonceGen,
  sortPubkeys,
} from './musig2.js';

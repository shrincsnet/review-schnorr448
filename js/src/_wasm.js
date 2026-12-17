/**
 * Internal WebAssembly C ABI bindings for `include/schnorr448.h` and `include/decaf448.h`.
 *
 * Provides C-shaped constants, ABI struct layouts (`LAYOUTS`), raw linear-memory
 * pointer exports (`raw.*`), and a dedicated linear-memory `ScratchArena` positioned
 * strictly above static Wasm data and the downward-growing `__stack_pointer`.
 */

// ============================================================================
// Encoded Byte Lengths & Protocol Constants (`decaf448.h` + `schnorr448.h`)
// ============================================================================

export const NULL_PTR = 0;

export const DECAF448_SCALAR_LEN = 56;
export const DECAF448_WIDE_SCALAR_LEN = 112;
export const DECAF448_ELEMENT_LEN = 56;
export const DECAF448_PUBKEY_LEN = 56;

export const SCHNORR448_SIG_LEN = 112;
export const SCHNORR448_DIGEST_LEN = 32;
export const SCHNORR448_AUX_RAND_LEN = 32;
export const SCHNORR448_CHAINCODE_LEN = 32;
export const SCHNORR448_HARDENED_BIT = 0x80000000;

export const SCHNORR448_MUSIG2_SESSION_RAND_LEN = 32;
export const SCHNORR448_MUSIG2_SECNONCE_LEN = 168;
export const SCHNORR448_MUSIG2_PUBNONCE_LEN = 112;
export const SCHNORR448_MUSIG2_AGGNONCE_LEN = 112;
export const SCHNORR448_MUSIG2_PSIG_LEN = 56;
export const SCHNORR448_MUSIG2_KEYAGG_CTX_LEN = 200;
export const SCHNORR448_MUSIG2_SESSION_LEN = 368;

// ============================================================================
// Status & Error Codes (`decaf448_status_t` + `schnorr448_status_t`)
// ============================================================================

export const DECAF448_OK = 0;
export const DECAF448_ERR_NULL_PTR = -1;
export const DECAF448_ERR_INVALID_SCALAR = -2;
export const DECAF448_ERR_INVALID_ELEMENT = -3;
export const DECAF448_ERR_INVALID_KEY = -4;
export const DECAF448_ERR_INVALID_TWEAK = -5;
export const DECAF448_ERR_NOT_EQUAL = -6;

export const SCHNORR448_OK = DECAF448_OK;
export const SCHNORR448_ERR_NULL_PTR = DECAF448_ERR_NULL_PTR;
export const SCHNORR448_ERR_INVALID_KEY = DECAF448_ERR_INVALID_KEY;
export const SCHNORR448_ERR_INVALID_TWEAK = DECAF448_ERR_INVALID_TWEAK;
export const SCHNORR448_ERR_INVALID_SIG = -100;
export const SCHNORR448_ERR_VERIFY_FAILED = -101;
export const SCHNORR448_ERR_INVALID_SEED = -102;
export const SCHNORR448_ERR_HARDENED_PUB = -103;
export const SCHNORR448_ERR_DERIVATION = -104;
export const SCHNORR448_ERR_INVALID_SIGNER_COUNT = -105;
export const SCHNORR448_ERR_INVALID_NONCE = -106;
export const SCHNORR448_ERR_INVALID_CONTEXT = -107;
export const SCHNORR448_ERR_INVALID_PARTIAL_SIG = -108;
export const SCHNORR448_ERR_INVALID_EXTRA_IN = -109;

// ============================================================================
// C ABI Fixed-Length Struct Layouts (19 structs from `decaf448.h` + `schnorr448.h`)
// ============================================================================

function defLayout(size, align, offsets) {
  return Object.freeze({
    size,
    align,
    offsets: Object.freeze(offsets),
  });
}

export const LAYOUTS = Object.freeze({
  decaf448_scalar_t: defLayout(56, 1, { bytes: 0 }),
  decaf448_wide_scalar_t: defLayout(112, 1, { bytes: 0 }),
  decaf448_element_t: defLayout(56, 1, { bytes: 0 }),
  decaf448_seckey_t: defLayout(56, 1, { bytes: 0 }),
  decaf448_pubkey_t: defLayout(56, 1, { bytes: 0 }),
  decaf448_tweak_t: defLayout(56, 1, { bytes: 0 }),

  schnorr448_sig_t: defLayout(112, 1, { bytes: 0 }),
  schnorr448_digest_t: defLayout(32, 1, { bytes: 0 }),
  schnorr448_aux_rand_t: defLayout(32, 1, { bytes: 0 }),
  schnorr448_chaincode_t: defLayout(32, 1, { bytes: 0 }),

  schnorr448_xprv_t: defLayout(88, 1, { seckey: 0, chain_code: 56 }),
  schnorr448_xpub_t: defLayout(88, 1, { pubkey: 0, chain_code: 56 }),

  schnorr448_musig2_session_rand_t: defLayout(32, 1, { bytes: 0 }),
  schnorr448_musig2_pubnonce_t: defLayout(112, 1, { bytes: 0 }),
  schnorr448_musig2_aggnonce_t: defLayout(112, 1, { bytes: 0 }),
  schnorr448_musig2_psig_t: defLayout(56, 1, { bytes: 0 }),

  schnorr448_musig2_secnonce_t: defLayout(168, 1, { k1: 0, k2: 56, pk: 112 }),
  schnorr448_musig2_keyagg_ctx_t: defLayout(200, 1, {
    agg_pubkey: 0,
    tweak_acc: 56,
    keyagg_list_hash: 112,
    second_key: 144,
  }),
  schnorr448_musig2_session_t: defLayout(368, 1, {
    keyagg_ctx: 0,
    nonce_coeff: 200,
    final_nonce: 256,
    challenge: 312,
  }),
});

// Load-time ABI layout assertions mirroring `rust/schnorr448-ffi/src/lib.rs` and `src/c_api.zig`.
(function assertAbiLayouts() {
  const assert = (cond, msg) => {
    if (!cond) {
      throw new Error(`schnorr448 ABI layout assertion failed: ${msg}`);
    }
  };

  assert(Object.keys(LAYOUTS).length === 19, 'expected 19 C ABI struct layouts');

  assert(LAYOUTS.decaf448_scalar_t.size === DECAF448_SCALAR_LEN && LAYOUTS.decaf448_scalar_t.align === 1 && LAYOUTS.decaf448_scalar_t.offsets.bytes === 0, 'decaf448_scalar_t');
  assert(LAYOUTS.decaf448_wide_scalar_t.size === DECAF448_WIDE_SCALAR_LEN && LAYOUTS.decaf448_wide_scalar_t.align === 1 && LAYOUTS.decaf448_wide_scalar_t.offsets.bytes === 0, 'decaf448_wide_scalar_t');
  assert(LAYOUTS.decaf448_element_t.size === DECAF448_ELEMENT_LEN && LAYOUTS.decaf448_element_t.align === 1 && LAYOUTS.decaf448_element_t.offsets.bytes === 0, 'decaf448_element_t');
  assert(LAYOUTS.decaf448_seckey_t.size === DECAF448_SCALAR_LEN && LAYOUTS.decaf448_seckey_t.align === 1 && LAYOUTS.decaf448_seckey_t.offsets.bytes === 0, 'decaf448_seckey_t');
  assert(LAYOUTS.decaf448_pubkey_t.size === DECAF448_PUBKEY_LEN && LAYOUTS.decaf448_pubkey_t.align === 1 && LAYOUTS.decaf448_pubkey_t.offsets.bytes === 0, 'decaf448_pubkey_t');
  assert(LAYOUTS.decaf448_tweak_t.size === DECAF448_SCALAR_LEN && LAYOUTS.decaf448_tweak_t.align === 1 && LAYOUTS.decaf448_tweak_t.offsets.bytes === 0, 'decaf448_tweak_t');

  assert(LAYOUTS.schnorr448_sig_t.size === SCHNORR448_SIG_LEN && LAYOUTS.schnorr448_sig_t.align === 1 && LAYOUTS.schnorr448_sig_t.offsets.bytes === 0, 'schnorr448_sig_t');
  assert(LAYOUTS.schnorr448_digest_t.size === SCHNORR448_DIGEST_LEN && LAYOUTS.schnorr448_digest_t.align === 1 && LAYOUTS.schnorr448_digest_t.offsets.bytes === 0, 'schnorr448_digest_t');
  assert(LAYOUTS.schnorr448_aux_rand_t.size === SCHNORR448_AUX_RAND_LEN && LAYOUTS.schnorr448_aux_rand_t.align === 1 && LAYOUTS.schnorr448_aux_rand_t.offsets.bytes === 0, 'schnorr448_aux_rand_t');
  assert(LAYOUTS.schnorr448_chaincode_t.size === SCHNORR448_CHAINCODE_LEN && LAYOUTS.schnorr448_chaincode_t.align === 1 && LAYOUTS.schnorr448_chaincode_t.offsets.bytes === 0, 'schnorr448_chaincode_t');

  assert(LAYOUTS.schnorr448_xprv_t.size === 88 && LAYOUTS.schnorr448_xprv_t.align === 1 && LAYOUTS.schnorr448_xprv_t.offsets.seckey === 0 && LAYOUTS.schnorr448_xprv_t.offsets.chain_code === 56, 'schnorr448_xprv_t');
  assert(LAYOUTS.schnorr448_xpub_t.size === 88 && LAYOUTS.schnorr448_xpub_t.align === 1 && LAYOUTS.schnorr448_xpub_t.offsets.pubkey === 0 && LAYOUTS.schnorr448_xpub_t.offsets.chain_code === 56, 'schnorr448_xpub_t');

  assert(LAYOUTS.schnorr448_musig2_session_rand_t.size === SCHNORR448_MUSIG2_SESSION_RAND_LEN && LAYOUTS.schnorr448_musig2_session_rand_t.align === 1 && LAYOUTS.schnorr448_musig2_session_rand_t.offsets.bytes === 0, 'schnorr448_musig2_session_rand_t');
  assert(LAYOUTS.schnorr448_musig2_pubnonce_t.size === SCHNORR448_MUSIG2_PUBNONCE_LEN && LAYOUTS.schnorr448_musig2_pubnonce_t.align === 1 && LAYOUTS.schnorr448_musig2_pubnonce_t.offsets.bytes === 0, 'schnorr448_musig2_pubnonce_t');
  assert(LAYOUTS.schnorr448_musig2_aggnonce_t.size === SCHNORR448_MUSIG2_AGGNONCE_LEN && LAYOUTS.schnorr448_musig2_aggnonce_t.align === 1 && LAYOUTS.schnorr448_musig2_aggnonce_t.offsets.bytes === 0, 'schnorr448_musig2_aggnonce_t');
  assert(LAYOUTS.schnorr448_musig2_psig_t.size === SCHNORR448_MUSIG2_PSIG_LEN && LAYOUTS.schnorr448_musig2_psig_t.align === 1 && LAYOUTS.schnorr448_musig2_psig_t.offsets.bytes === 0, 'schnorr448_musig2_psig_t');

  assert(LAYOUTS.schnorr448_musig2_secnonce_t.size === SCHNORR448_MUSIG2_SECNONCE_LEN && LAYOUTS.schnorr448_musig2_secnonce_t.align === 1 && LAYOUTS.schnorr448_musig2_secnonce_t.offsets.k1 === 0 && LAYOUTS.schnorr448_musig2_secnonce_t.offsets.k2 === 56 && LAYOUTS.schnorr448_musig2_secnonce_t.offsets.pk === 112, 'schnorr448_musig2_secnonce_t');
  assert(LAYOUTS.schnorr448_musig2_keyagg_ctx_t.size === SCHNORR448_MUSIG2_KEYAGG_CTX_LEN && LAYOUTS.schnorr448_musig2_keyagg_ctx_t.align === 1 && LAYOUTS.schnorr448_musig2_keyagg_ctx_t.offsets.agg_pubkey === 0 && LAYOUTS.schnorr448_musig2_keyagg_ctx_t.offsets.tweak_acc === 56 && LAYOUTS.schnorr448_musig2_keyagg_ctx_t.offsets.keyagg_list_hash === 112 && LAYOUTS.schnorr448_musig2_keyagg_ctx_t.offsets.second_key === 144, 'schnorr448_musig2_keyagg_ctx_t');
  assert(LAYOUTS.schnorr448_musig2_session_t.size === SCHNORR448_MUSIG2_SESSION_LEN && LAYOUTS.schnorr448_musig2_session_t.align === 1 && LAYOUTS.schnorr448_musig2_session_t.offsets.keyagg_ctx === 0 && LAYOUTS.schnorr448_musig2_session_t.offsets.nonce_coeff === 200 && LAYOUTS.schnorr448_musig2_session_t.offsets.final_nonce === 256 && LAYOUTS.schnorr448_musig2_session_t.offsets.challenge === 312, 'schnorr448_musig2_session_t');
})();

// ============================================================================
// Wasm Instance Management & Safe Linear-Memory Scratch Arena
// ============================================================================

const WASM_PAGE_SIZE = 65536;
const UINT32_MAX = 0xffffffff;
const UINT64_MAX = 0xffffffffffffffffn;

const REQUIRED_EXPORTS = Object.freeze([
  // decaf448.h (21 functions)
  'decaf448_scalar_validate',
  'decaf448_scalar_reduce_wide',
  'decaf448_scalar_add',
  'decaf448_scalar_sub',
  'decaf448_scalar_mul',
  'decaf448_scalar_neg',
  'decaf448_element_identity',
  'decaf448_element_generator',
  'decaf448_element_validate',
  'decaf448_element_equal',
  'decaf448_element_add',
  'decaf448_element_sub',
  'decaf448_element_neg',
  'decaf448_element_scalarmul',
  'decaf448_element_scalarmul_base',
  'decaf448_seckey_validate',
  'decaf448_pubkey_validate',
  'decaf448_pubkey_from_seckey',
  'decaf448_seckey_tweak_add',
  'decaf448_pubkey_tweak_add',
  'decaf448_zeroize',

  // schnorr448.h (18 functions)
  'schnorr448_sign',
  'schnorr448_verify',
  'schnorr448_bip32_master_from_seed',
  'schnorr448_bip32_xpub_from_xprv',
  'schnorr448_bip32_derive_xprv',
  'schnorr448_bip32_derive_xpub',
  'schnorr448_bip32_derive_xpub_tweak',
  'schnorr448_musig2_key_sort',
  'schnorr448_musig2_key_agg',
  'schnorr448_musig2_apply_tweak',
  'schnorr448_musig2_nonce_gen',
  'schnorr448_musig2_counter_nonce_gen',
  'schnorr448_musig2_nonce_agg',
  'schnorr448_musig2_session_init',
  'schnorr448_musig2_partial_sign',
  'schnorr448_musig2_partial_verify',
  'schnorr448_musig2_partial_sig_agg',
  'schnorr448_musig2_deterministic_sign',
]);

let wasmInstance = null;
let wasmExports = null;
let scratchBaseOffset = 0;
let scratchCursorOffset = 0;

function requireExports() {
  if (wasmExports === null) {
    throw new Error(
      'schnorr448 WebAssembly module is not initialized; call initSync(wasmBytes) before invoking cryptographic functions',
    );
  }
  return wasmExports;
}

/**
 * Returns whether the underlying WebAssembly module has been initialized.
 */
export function isInitialized() {
  return wasmExports !== null;
}

/**
 * Synchronously compiles and instantiates the zero-import `schnorr448.wasm` module,
 * growing linear memory by 2 dedicated scratch pages (`128 KiB`) strictly above all
 * static Wasm data and the downward-growing `__stack_pointer`.
 */
export function initSync(wasmSource) {
  let mod;
  if (wasmSource instanceof WebAssembly.Module) {
    mod = wasmSource;
  } else if (ArrayBuffer.isView(wasmSource) || wasmSource instanceof ArrayBuffer) {
    mod = new WebAssembly.Module(wasmSource);
  } else {
    throw new TypeError(
      'initSync expected a WebAssembly.Module, ArrayBuffer, or TypedArray of schnorr448.wasm bytes',
    );
  }

  const instance = new WebAssembly.Instance(mod, {});
  const exp = instance.exports;
  if (!(exp.memory instanceof WebAssembly.Memory)) {
    throw new Error('schnorr448.wasm is missing exported linear `memory`');
  }
  for (const sym of REQUIRED_EXPORTS) {
    if (typeof exp[sym] !== 'function') {
      throw new Error(`schnorr448.wasm is missing required C ABI export \`${sym}\``);
    }
  }

  // Reserve 2 dedicated scratch pages (128 KiB) strictly above static data & stack.
  const initialPages = exp.memory.grow(2);
  const base = initialPages * WASM_PAGE_SIZE;
  if (base <= 0) {
    // Guard against theoretical 0-page module so scratch pointers are never NULL (0).
    const nextPages = exp.memory.grow(1);
    scratchBaseOffset = Math.max(WASM_PAGE_SIZE, nextPages * WASM_PAGE_SIZE);
  } else {
    scratchBaseOffset = base;
  }
  if (
    exp.__stack_pointer instanceof WebAssembly.Global &&
    typeof exp.__stack_pointer.value === 'number' &&
    scratchBaseOffset < exp.__stack_pointer.value
  ) {
    throw new Error('scratch arena base overlaps Wasm stack pointer');
  }

  scratchCursorOffset = scratchBaseOffset;
  wasmInstance = instance;
  wasmExports = exp;
  return raw;
}

/**
 * Returns a fresh `Uint8Array` view over the active Wasm linear memory.
 */
export function memoryBytes() {
  return new Uint8Array(requireExports().memory.buffer);
}

function ensureLinearCapacity(requiredEnd) {
  const mem = requireExports().memory;
  const currentLen = mem.buffer.byteLength;
  if (requiredEnd <= currentLen) {
    return;
  }
  const neededBytes = requiredEnd - currentLen;
  const pages = Math.ceil(neededBytes / WASM_PAGE_SIZE);
  mem.grow(pages);
}

function toCounterBigInt(counter) {
  if (typeof counter === 'bigint') {
    if (counter < 0n || counter > UINT64_MAX) {
      throw new RangeError('counter must be an unsigned 64-bit integer in [0, 2^64 - 1]');
    }
    return counter;
  }
  if (typeof counter === 'number' && Number.isSafeInteger(counter) && counter >= 0) {
    return BigInt(counter);
  }
  throw new TypeError('counter must be a non-negative safe integer or BigInt');
}

// ============================================================================
// Raw C-Pointer Wasm Functions (`raw.*` + Named Exports)
// ============================================================================

export function decaf448_scalar_validate(sPtr) {
  return requireExports().decaf448_scalar_validate(sPtr);
}

export function decaf448_scalar_reduce_wide(outPtr, widePtr) {
  return requireExports().decaf448_scalar_reduce_wide(outPtr, widePtr);
}

export function decaf448_scalar_add(outPtr, aPtr, bPtr) {
  return requireExports().decaf448_scalar_add(outPtr, aPtr, bPtr);
}

export function decaf448_scalar_sub(outPtr, aPtr, bPtr) {
  return requireExports().decaf448_scalar_sub(outPtr, aPtr, bPtr);
}

export function decaf448_scalar_mul(outPtr, aPtr, bPtr) {
  return requireExports().decaf448_scalar_mul(outPtr, aPtr, bPtr);
}

export function decaf448_scalar_neg(outPtr, aPtr) {
  return requireExports().decaf448_scalar_neg(outPtr, aPtr);
}

export function decaf448_element_identity(outPtr) {
  return requireExports().decaf448_element_identity(outPtr);
}

export function decaf448_element_generator(outPtr) {
  return requireExports().decaf448_element_generator(outPtr);
}

export function decaf448_element_validate(elemPtr) {
  return requireExports().decaf448_element_validate(elemPtr);
}

export function decaf448_element_equal(aPtr, bPtr) {
  return requireExports().decaf448_element_equal(aPtr, bPtr);
}

export function decaf448_element_add(outPtr, aPtr, bPtr) {
  return requireExports().decaf448_element_add(outPtr, aPtr, bPtr);
}

export function decaf448_element_sub(outPtr, aPtr, bPtr) {
  return requireExports().decaf448_element_sub(outPtr, aPtr, bPtr);
}

export function decaf448_element_neg(outPtr, aPtr) {
  return requireExports().decaf448_element_neg(outPtr, aPtr);
}

export function decaf448_element_scalarmul(outPtr, pointPtr, scalarPtr) {
  return requireExports().decaf448_element_scalarmul(outPtr, pointPtr, scalarPtr);
}

export function decaf448_element_scalarmul_base(outPtr, scalarPtr) {
  return requireExports().decaf448_element_scalarmul_base(outPtr, scalarPtr);
}

export function decaf448_seckey_validate(skPtr) {
  return requireExports().decaf448_seckey_validate(skPtr);
}

export function decaf448_pubkey_validate(pkPtr) {
  return requireExports().decaf448_pubkey_validate(pkPtr);
}

export function decaf448_pubkey_from_seckey(outPkPtr, skPtr) {
  return requireExports().decaf448_pubkey_from_seckey(outPkPtr, skPtr);
}

export function decaf448_seckey_tweak_add(outSkPtr, skPtr, tweakPtr) {
  return requireExports().decaf448_seckey_tweak_add(outSkPtr, skPtr, tweakPtr);
}

export function decaf448_pubkey_tweak_add(outPkPtr, pkPtr, tweakPtr) {
  return requireExports().decaf448_pubkey_tweak_add(outPkPtr, pkPtr, tweakPtr);
}

export function decaf448_zeroize(ptr, len) {
  requireExports().decaf448_zeroize(ptr, len);
}

export function schnorr448_sign(outSigPtr, skPtr, digestPtr, auxRandPtr) {
  return requireExports().schnorr448_sign(outSigPtr, skPtr, digestPtr, auxRandPtr);
}

export function schnorr448_verify(pkPtr, digestPtr, sigPtr) {
  return requireExports().schnorr448_verify(pkPtr, digestPtr, sigPtr);
}

export function schnorr448_bip32_master_from_seed(outXprvPtr, seedPtr, seedLen) {
  return requireExports().schnorr448_bip32_master_from_seed(outXprvPtr, seedPtr, seedLen);
}

export function schnorr448_bip32_xpub_from_xprv(outXpubPtr, xprvPtr) {
  return requireExports().schnorr448_bip32_xpub_from_xprv(outXpubPtr, xprvPtr);
}

export function schnorr448_bip32_derive_xprv(outChildPtr, parentPtr, index) {
  return requireExports().schnorr448_bip32_derive_xprv(outChildPtr, parentPtr, index);
}

export function schnorr448_bip32_derive_xpub(outChildPtr, parentPtr, index) {
  return requireExports().schnorr448_bip32_derive_xpub(outChildPtr, parentPtr, index);
}

export function schnorr448_bip32_derive_xpub_tweak(outChildPtr, outTweakPtr, parentPtr, index) {
  return requireExports().schnorr448_bip32_derive_xpub_tweak(
    outChildPtr,
    outTweakPtr,
    parentPtr,
    index,
  );
}

export function schnorr448_musig2_key_sort(pubkeysPtr, count) {
  if (pubkeysPtr === 0) {
    return SCHNORR448_ERR_NULL_PTR;
  }
  if (count < 0 || count > UINT32_MAX) {
    return SCHNORR448_ERR_INVALID_SIGNER_COUNT;
  }
  return requireExports().schnorr448_musig2_key_sort(pubkeysPtr, count);
}

export function schnorr448_musig2_key_agg(outCtxPtr, pubkeysPtr, count) {
  if (outCtxPtr === 0 || pubkeysPtr === 0) {
    return SCHNORR448_ERR_NULL_PTR;
  }
  if (count < 0 || count > UINT32_MAX) {
    return SCHNORR448_ERR_INVALID_SIGNER_COUNT;
  }
  return requireExports().schnorr448_musig2_key_agg(outCtxPtr, pubkeysPtr, count);
}

export function schnorr448_musig2_apply_tweak(outCtxPtr, ctxPtr, tweakPtr) {
  return requireExports().schnorr448_musig2_apply_tweak(outCtxPtr, ctxPtr, tweakPtr);
}

export function schnorr448_musig2_nonce_gen(
  outSecnoncePtr,
  outPubnoncePtr,
  sessionRandPtr,
  skPtr,
  pkPtr,
  aggpkPtr,
  digestPtr,
  extraInPtr,
  extraInLen,
) {
  if (
    outSecnoncePtr !== 0 &&
    outPubnoncePtr !== 0 &&
    sessionRandPtr !== 0 &&
    pkPtr !== 0 &&
    (extraInLen === 0 || extraInPtr !== 0) &&
    (extraInLen < 0 || extraInLen > UINT32_MAX)
  ) {
    return SCHNORR448_ERR_INVALID_EXTRA_IN;
  }
  return requireExports().schnorr448_musig2_nonce_gen(
    outSecnoncePtr,
    outPubnoncePtr,
    sessionRandPtr,
    skPtr,
    pkPtr,
    aggpkPtr,
    digestPtr,
    extraInPtr,
    extraInLen,
  );
}

export function schnorr448_musig2_counter_nonce_gen(
  outSecnoncePtr,
  outPubnoncePtr,
  counter,
  skPtr,
  pkPtr,
  aggpkPtr,
  digestPtr,
  extraInPtr,
  extraInLen,
) {
  const ctr64 = toCounterBigInt(counter);
  if (
    outSecnoncePtr !== 0 &&
    outPubnoncePtr !== 0 &&
    skPtr !== 0 &&
    pkPtr !== 0 &&
    (extraInLen === 0 || extraInPtr !== 0) &&
    (extraInLen < 0 || extraInLen > UINT32_MAX)
  ) {
    return SCHNORR448_ERR_INVALID_EXTRA_IN;
  }
  return requireExports().schnorr448_musig2_counter_nonce_gen(
    outSecnoncePtr,
    outPubnoncePtr,
    ctr64,
    skPtr,
    pkPtr,
    aggpkPtr,
    digestPtr,
    extraInPtr,
    extraInLen,
  );
}

export function schnorr448_musig2_nonce_agg(outAggnoncePtr, pubnoncesPtr, count) {
  if (outAggnoncePtr === 0 || pubnoncesPtr === 0) {
    return SCHNORR448_ERR_NULL_PTR;
  }
  if (count < 0 || count > UINT32_MAX) {
    return SCHNORR448_ERR_INVALID_SIGNER_COUNT;
  }
  return requireExports().schnorr448_musig2_nonce_agg(outAggnoncePtr, pubnoncesPtr, count);
}

export function schnorr448_musig2_session_init(outSessionPtr, keyaggCtxPtr, aggnoncePtr, digestPtr) {
  return requireExports().schnorr448_musig2_session_init(
    outSessionPtr,
    keyaggCtxPtr,
    aggnoncePtr,
    digestPtr,
  );
}

export function schnorr448_musig2_partial_sign(outPsigPtr, secnoncePtr, skPtr, sessionPtr) {
  return requireExports().schnorr448_musig2_partial_sign(
    outPsigPtr,
    secnoncePtr,
    skPtr,
    sessionPtr,
  );
}

export function schnorr448_musig2_partial_verify(psigPtr, pubnoncePtr, pkPtr, sessionPtr) {
  return requireExports().schnorr448_musig2_partial_verify(
    psigPtr,
    pubnoncePtr,
    pkPtr,
    sessionPtr,
  );
}

export function schnorr448_musig2_partial_sig_agg(outSigPtr, psigsPtr, count, sessionPtr) {
  if (outSigPtr === 0 || psigsPtr === 0 || sessionPtr === 0) {
    return SCHNORR448_ERR_NULL_PTR;
  }
  if (count < 0 || count > UINT32_MAX) {
    return SCHNORR448_ERR_INVALID_SIGNER_COUNT;
  }
  return requireExports().schnorr448_musig2_partial_sig_agg(
    outSigPtr,
    psigsPtr,
    count,
    sessionPtr,
  );
}

export function schnorr448_musig2_deterministic_sign(
  outPubnoncePtr,
  outPsigPtr,
  skPtr,
  aggothernoncePtr,
  pubkeysPtr,
  pubkeyCount,
  tweaksPtr,
  tweakCount,
  digestPtr,
  auxRandPtr,
) {
  if (
    outPubnoncePtr === 0 ||
    outPsigPtr === 0 ||
    skPtr === 0 ||
    aggothernoncePtr === 0 ||
    pubkeysPtr === 0 ||
    (tweaksPtr === 0 && tweakCount !== 0) ||
    digestPtr === 0
  ) {
    return SCHNORR448_ERR_NULL_PTR;
  }
  if (pubkeyCount < 0 || pubkeyCount > UINT32_MAX) {
    return SCHNORR448_ERR_INVALID_SIGNER_COUNT;
  }
  if (tweakCount < 0 || tweakCount > UINT32_MAX) {
    return SCHNORR448_ERR_INVALID_TWEAK;
  }
  return requireExports().schnorr448_musig2_deterministic_sign(
    outPubnoncePtr,
    outPsigPtr,
    skPtr,
    aggothernoncePtr,
    pubkeysPtr,
    pubkeyCount,
    tweaksPtr,
    tweakCount,
    digestPtr,
    auxRandPtr,
  );
}

export const raw = Object.freeze({
  get instance() {
    if (wasmInstance === null) {
      requireExports();
    }
    return wasmInstance;
  },
  get memory() {
    return requireExports().memory;
  },
  get __stack_pointer() {
    return requireExports().__stack_pointer;
  },
  get scratchBase() {
    requireExports();
    return scratchBaseOffset;
  },
  decaf448_scalar_validate,
  decaf448_scalar_reduce_wide,
  decaf448_scalar_add,
  decaf448_scalar_sub,
  decaf448_scalar_mul,
  decaf448_scalar_neg,
  decaf448_element_identity,
  decaf448_element_generator,
  decaf448_element_validate,
  decaf448_element_equal,
  decaf448_element_add,
  decaf448_element_sub,
  decaf448_element_neg,
  decaf448_element_scalarmul,
  decaf448_element_scalarmul_base,
  decaf448_seckey_validate,
  decaf448_pubkey_validate,
  decaf448_pubkey_from_seckey,
  decaf448_seckey_tweak_add,
  decaf448_pubkey_tweak_add,
  decaf448_zeroize,
  schnorr448_sign,
  schnorr448_verify,
  schnorr448_bip32_master_from_seed,
  schnorr448_bip32_xpub_from_xprv,
  schnorr448_bip32_derive_xprv,
  schnorr448_bip32_derive_xpub,
  schnorr448_bip32_derive_xpub_tweak,
  schnorr448_musig2_key_sort,
  schnorr448_musig2_key_agg,
  schnorr448_musig2_apply_tweak,
  schnorr448_musig2_nonce_gen,
  schnorr448_musig2_counter_nonce_gen,
  schnorr448_musig2_nonce_agg,
  schnorr448_musig2_session_init,
  schnorr448_musig2_partial_sign,
  schnorr448_musig2_partial_verify,
  schnorr448_musig2_partial_sig_agg,
  schnorr448_musig2_deterministic_sign,
});

// ============================================================================
// Scoped Scratch Arena & Byte-Marshaling Helpers
// ============================================================================

/**
 * Bump-allocated scratch arena in Wasm linear memory strictly above static
 * data and `__stack_pointer`. Automatically grows linear memory when needed
 * and wipes allocated regions via `decaf448_zeroize` on `reset()` / disposal.
 */
export class ScratchArena {
  #baseOffset;
  #secrets = [];
  #disposed = false;

  constructor() {
    requireExports();
    this.#baseOffset = scratchCursorOffset;
  }

  /**
   * Base pointer of this arena frame in Wasm linear memory (strictly `> 0`).
   */
  get base() {
    return this.#baseOffset;
  }

  /**
   * Current bump offset in Wasm linear memory.
   */
  get offset() {
    return scratchCursorOffset;
  }

  /**
   * Allocates `byteLength` zero-initialized bytes in Wasm linear memory and returns
   * a non-zero pointer (`>= scratchBase`). Zero-length allocations reserve 1 byte
   * so the returned pointer is never `NULL` (`0`).
   */
  alloc(byteLength, secret = false) {
    if (this.#disposed) {
      throw new Error('ScratchArena has already been disposed');
    }
    if (!Number.isInteger(byteLength) || byteLength < 0) {
      throw new RangeError(`invalid scratch allocation length: ${byteLength}`);
    }
    const alignedPtr = (scratchCursorOffset + 7) & ~7;
    const reserveLen = byteLength === 0 ? 1 : byteLength;
    const nextOffset = alignedPtr + reserveLen;
    ensureLinearCapacity(nextOffset);
    memoryBytes().fill(0, alignedPtr, nextOffset);
    scratchCursorOffset = nextOffset;
    if (secret) {
      this.#secrets.push({ ptr: alignedPtr, len: reserveLen });
    }
    return alignedPtr;
  }

  /**
   * Allocates scratch space and copies `bytes` into Wasm linear memory, returning the pointer.
   */
  allocBytes(bytes, secret = false) {
    if (!(bytes instanceof Uint8Array)) {
      throw new TypeError('allocBytes expected a Uint8Array');
    }
    const ptr = this.alloc(bytes.byteLength, secret);
    if (bytes.byteLength > 0) {
      memoryBytes().set(bytes, ptr);
    }
    return ptr;
  }

  /**
   * Returns `0` (`NULL_PTR`) if `bytes` is `null` or `undefined`; otherwise `allocBytes(bytes, secret)`.
   */
  allocNullableBytes(bytes, secret = false) {
    if (bytes === null || bytes === undefined) {
      return NULL_PTR;
    }
    return this.allocBytes(bytes, secret);
  }

  /**
   * Copies `byteLength` bytes out of Wasm linear memory starting at `ptr` into a new `Uint8Array`.
   */
  readBytes(ptr, byteLength) {
    if (!Number.isInteger(ptr) || ptr <= 0) {
      throw new RangeError(`invalid linear-memory read pointer: ${ptr}`);
    }
    if (!Number.isInteger(byteLength) || byteLength < 0) {
      throw new RangeError(`invalid linear-memory read length: ${byteLength}`);
    }
    return memoryBytes().slice(ptr, ptr + byteLength);
  }

  /**
   * Writes `bytes` into Wasm linear memory starting at `ptr`.
   */
  writeBytes(ptr, bytes) {
    if (!(bytes instanceof Uint8Array)) {
      throw new TypeError('writeBytes expected a Uint8Array');
    }
    if (!Number.isInteger(ptr) || ptr <= 0) {
      throw new RangeError(`invalid linear-memory write pointer: ${ptr}`);
    }
    ensureLinearCapacity(ptr + bytes.byteLength);
    memoryBytes().set(bytes, ptr);
  }

  /**
   * Returns a live `Uint8Array` subarray view into Wasm linear memory (`[ptr, ptr + byteLength)`).
   * Note: invalidated if `memory.grow()` is called afterward.
   */
  view(ptr, byteLength) {
    return memoryBytes().subarray(ptr, ptr + byteLength);
  }

  /**
   * Explicitly wipes `[ptr, ptr + byteLength)` in Wasm linear memory via `decaf448_zeroize`.
   */
  zeroize(ptr, byteLength) {
    requireExports().decaf448_zeroize(ptr, byteLength);
  }

  /**
   * Wipes all secret regions and the arena's entire used span via `decaf448_zeroize`,
   * then rewinds the scratch cursor to this frame's base.
   */
  reset() {
    if (wasmExports !== null) {
      for (let i = this.#secrets.length - 1; i >= 0; i--) {
        const { ptr, len } = this.#secrets[i];
        wasmExports.decaf448_zeroize(ptr, len);
      }
      const span = scratchCursorOffset - this.#baseOffset;
      if (span > 0) {
        wasmExports.decaf448_zeroize(this.#baseOffset, span);
      }
    }
    this.#secrets.length = 0;
    scratchCursorOffset = this.#baseOffset;
  }

  dispose() {
    if (!this.#disposed) {
      this.reset();
      this.#disposed = true;
    }
  }

  [Symbol.dispose]() {
    this.dispose();
  }
}

/**
 * Executes `fn(arena)` with a scoped `ScratchArena`, unconditionally wiping all
 * scratch allocations via `decaf448_zeroize` in a `finally` block.
 */
export function withScratch(fn) {
  const arena = new ScratchArena();
  try {
    return fn(arena);
  } finally {
    arena.dispose();
  }
}

// ============================================================================
// Automatic Initialization in Node.js / Deno / Bun
// ============================================================================

const isServerRuntime =
  (typeof process !== 'undefined' &&
    Boolean(process.versions?.node || process.versions?.bun)) ||
  typeof globalThis.Deno !== 'undefined';

if (isServerRuntime) {
  const [fsMod, pathMod, urlMod] = await Promise.all([
    import('node:fs'),
    import('node:path'),
    import('node:url'),
  ]);
  const fs = fsMod.default ?? fsMod;
  const path = pathMod.default ?? pathMod;
  const { fileURLToPath } = urlMod;

  let wasmBytes = null;
  const explicitWasmPath = process.env?.SCHNORR448_WASM_PATH;
  const explicitLibDir = process.env?.SCHNORR448_LIB_DIR;
  const bundledWasmPath = path.resolve(
    path.dirname(fileURLToPath(import.meta.url)),
    '..',
    'wasm',
    'schnorr448.wasm',
  );

  if (explicitWasmPath) {
    if (!fs.existsSync(explicitWasmPath)) {
      throw new Error(`SCHNORR448_WASM_PATH does not exist: ${explicitWasmPath}`);
    }
    wasmBytes = fs.readFileSync(explicitWasmPath);
  } else if (explicitLibDir) {
    const candidate = path.join(explicitLibDir, 'schnorr448.wasm');
    if (fs.existsSync(candidate)) {
      wasmBytes = fs.readFileSync(candidate);
    }
  } else if (fs.existsSync(bundledWasmPath)) {
    wasmBytes = fs.readFileSync(bundledWasmPath);
  }

  if (wasmBytes === null) {
    const { buildWasm } = await import('../scripts/build-wasm.js');
    const cachedPath = buildWasm();
    wasmBytes = fs.readFileSync(cachedPath);
  }

  initSync(wasmBytes);
}

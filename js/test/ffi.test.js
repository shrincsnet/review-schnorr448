import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';

import * as ffi from '../src/_wasm.js';
import { getDefaultWasmCachePath } from '../scripts/build-wasm.js';

const {
  NULL_PTR,
  DECAF448_SCALAR_LEN,
  DECAF448_WIDE_SCALAR_LEN,
  DECAF448_ELEMENT_LEN,
  DECAF448_PUBKEY_LEN,
  SCHNORR448_SIG_LEN,
  SCHNORR448_DIGEST_LEN,
  SCHNORR448_AUX_RAND_LEN,
  SCHNORR448_CHAINCODE_LEN,
  SCHNORR448_HARDENED_BIT,
  SCHNORR448_MUSIG2_SESSION_RAND_LEN,
  SCHNORR448_MUSIG2_SECNONCE_LEN,
  SCHNORR448_MUSIG2_PUBNONCE_LEN,
  SCHNORR448_MUSIG2_AGGNONCE_LEN,
  SCHNORR448_MUSIG2_PSIG_LEN,
  SCHNORR448_MUSIG2_KEYAGG_CTX_LEN,
  SCHNORR448_MUSIG2_SESSION_LEN,
  DECAF448_OK,
  DECAF448_ERR_NULL_PTR,
  DECAF448_ERR_INVALID_SCALAR,
  DECAF448_ERR_INVALID_ELEMENT,
  DECAF448_ERR_INVALID_KEY,
  DECAF448_ERR_INVALID_TWEAK,
  DECAF448_ERR_NOT_EQUAL,
  SCHNORR448_OK,
  SCHNORR448_ERR_NULL_PTR,
  SCHNORR448_ERR_INVALID_KEY,
  SCHNORR448_ERR_INVALID_TWEAK,
  SCHNORR448_ERR_INVALID_SIG,
  SCHNORR448_ERR_VERIFY_FAILED,
  SCHNORR448_ERR_INVALID_SEED,
  SCHNORR448_ERR_HARDENED_PUB,
  SCHNORR448_ERR_DERIVATION,
  SCHNORR448_ERR_INVALID_SIGNER_COUNT,
  SCHNORR448_ERR_INVALID_NONCE,
  SCHNORR448_ERR_INVALID_CONTEXT,
  SCHNORR448_ERR_INVALID_PARTIAL_SIG,
  SCHNORR448_ERR_INVALID_EXTRA_IN,
  LAYOUTS,
  raw,
  withScratch,
  initSync,
} = ffi;

function decodeHex(hex, expectedLen) {
  const clean = hex.replace(/\s+/g, '');
  assert.equal(clean.length, expectedLen * 2);
  const out = new Uint8Array(expectedLen);
  for (let i = 0; i < expectedLen; i++) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function asciiBytes(str) {
  return new TextEncoder().encode(str);
}

test('c_abi_layouts_and_constants_match_headers', () => {
  assert.equal(DECAF448_SCALAR_LEN, 56);
  assert.equal(DECAF448_WIDE_SCALAR_LEN, 112);
  assert.equal(DECAF448_ELEMENT_LEN, 56);
  assert.equal(DECAF448_PUBKEY_LEN, 56);
  assert.equal(SCHNORR448_SIG_LEN, 112);
  assert.equal(SCHNORR448_DIGEST_LEN, 32);
  assert.equal(SCHNORR448_AUX_RAND_LEN, 32);
  assert.equal(SCHNORR448_CHAINCODE_LEN, 32);
  assert.equal(SCHNORR448_HARDENED_BIT, 0x80000000);

  assert.equal(SCHNORR448_MUSIG2_SESSION_RAND_LEN, 32);
  assert.equal(SCHNORR448_MUSIG2_SECNONCE_LEN, 168);
  assert.equal(SCHNORR448_MUSIG2_PUBNONCE_LEN, 112);
  assert.equal(SCHNORR448_MUSIG2_AGGNONCE_LEN, 112);
  assert.equal(SCHNORR448_MUSIG2_PSIG_LEN, 56);
  assert.equal(SCHNORR448_MUSIG2_KEYAGG_CTX_LEN, 200);
  assert.equal(SCHNORR448_MUSIG2_SESSION_LEN, 368);

  assert.equal(DECAF448_OK, 0);
  assert.equal(DECAF448_ERR_NULL_PTR, -1);
  assert.equal(DECAF448_ERR_INVALID_SCALAR, -2);
  assert.equal(DECAF448_ERR_INVALID_ELEMENT, -3);
  assert.equal(DECAF448_ERR_INVALID_KEY, -4);
  assert.equal(DECAF448_ERR_INVALID_TWEAK, -5);
  assert.equal(DECAF448_ERR_NOT_EQUAL, -6);

  assert.equal(SCHNORR448_OK, 0);
  assert.equal(SCHNORR448_ERR_NULL_PTR, -1);
  assert.equal(SCHNORR448_ERR_INVALID_KEY, -4);
  assert.equal(SCHNORR448_ERR_INVALID_TWEAK, -5);
  assert.equal(SCHNORR448_ERR_INVALID_SIG, -100);
  assert.equal(SCHNORR448_ERR_VERIFY_FAILED, -101);
  assert.equal(SCHNORR448_ERR_INVALID_SEED, -102);
  assert.equal(SCHNORR448_ERR_HARDENED_PUB, -103);
  assert.equal(SCHNORR448_ERR_DERIVATION, -104);
  assert.equal(SCHNORR448_ERR_INVALID_SIGNER_COUNT, -105);
  assert.equal(SCHNORR448_ERR_INVALID_NONCE, -106);
  assert.equal(SCHNORR448_ERR_INVALID_CONTEXT, -107);
  assert.equal(SCHNORR448_ERR_INVALID_PARTIAL_SIG, -108);
  assert.equal(SCHNORR448_ERR_INVALID_EXTRA_IN, -109);

  assert.equal(Object.keys(LAYOUTS).length, 19);
  for (const layout of Object.values(LAYOUTS)) {
    assert.equal(layout.align, 1);
  }

  assert.equal(LAYOUTS.schnorr448_xprv_t.size, 88);
  assert.equal(LAYOUTS.schnorr448_xprv_t.offsets.seckey, 0);
  assert.equal(LAYOUTS.schnorr448_xprv_t.offsets.chain_code, 56);

  assert.equal(LAYOUTS.schnorr448_xpub_t.size, 88);
  assert.equal(LAYOUTS.schnorr448_xpub_t.offsets.pubkey, 0);
  assert.equal(LAYOUTS.schnorr448_xpub_t.offsets.chain_code, 56);

  assert.equal(LAYOUTS.schnorr448_musig2_secnonce_t.size, 168);
  assert.equal(LAYOUTS.schnorr448_musig2_secnonce_t.offsets.k1, 0);
  assert.equal(LAYOUTS.schnorr448_musig2_secnonce_t.offsets.k2, 56);
  assert.equal(LAYOUTS.schnorr448_musig2_secnonce_t.offsets.pk, 112);

  assert.equal(LAYOUTS.schnorr448_musig2_keyagg_ctx_t.size, 200);
  assert.equal(LAYOUTS.schnorr448_musig2_keyagg_ctx_t.offsets.agg_pubkey, 0);
  assert.equal(LAYOUTS.schnorr448_musig2_keyagg_ctx_t.offsets.tweak_acc, 56);
  assert.equal(LAYOUTS.schnorr448_musig2_keyagg_ctx_t.offsets.keyagg_list_hash, 112);
  assert.equal(LAYOUTS.schnorr448_musig2_keyagg_ctx_t.offsets.second_key, 144);

  assert.equal(LAYOUTS.schnorr448_musig2_session_t.size, 368);
  assert.equal(LAYOUTS.schnorr448_musig2_session_t.offsets.keyagg_ctx, 0);
  assert.equal(LAYOUTS.schnorr448_musig2_session_t.offsets.nonce_coeff, 200);
  assert.equal(LAYOUTS.schnorr448_musig2_session_t.offsets.final_nonce, 256);
  assert.equal(LAYOUTS.schnorr448_musig2_session_t.offsets.challenge, 312);

  // Verify zero-import Wasm module & synchronous initSync re-instantiation.
  const wasmBytes = fs.readFileSync(getDefaultWasmCachePath());
  const wasmMod = new WebAssembly.Module(wasmBytes);
  assert.deepEqual(WebAssembly.Module.imports(wasmMod), []);
  initSync(wasmBytes);
  assert.ok(raw.scratchBase > 0);
  if (raw.__stack_pointer) {
    assert.ok(raw.scratchBase >= raw.__stack_pointer.value);
  }
});

test('ffi_null_guards_and_dual_library_end_to_end', () => {
  withScratch((arena) => {
    const seedBytes = asciiBytes('decaf448-rust-ffi-dual-library-seed-0123456789');
    const seedPtr = arena.allocBytes(seedBytes, true);
    const masterPtr = arena.alloc(LAYOUTS.schnorr448_xprv_t.size, true);

    assert.equal(
      raw.schnorr448_bip32_master_from_seed(NULL_PTR, seedPtr, seedBytes.length),
      SCHNORR448_ERR_NULL_PTR,
    );
    assert.equal(
      raw.schnorr448_bip32_master_from_seed(masterPtr, NULL_PTR, 0),
      SCHNORR448_ERR_NULL_PTR,
    );
    assert.equal(
      raw.schnorr448_bip32_master_from_seed(masterPtr, seedPtr, 15),
      SCHNORR448_ERR_INVALID_SEED,
    );
    assert.equal(
      raw.schnorr448_bip32_master_from_seed(masterPtr, seedPtr, seedBytes.length),
      SCHNORR448_OK,
    );
    assert.equal(
      raw.decaf448_seckey_validate(masterPtr + LAYOUTS.schnorr448_xprv_t.offsets.seckey),
      DECAF448_OK,
    );

    // In-place hardened derivation m / 44' followed by non-hardened / 7 in linear memory.
    const acctPtr = arena.allocBytes(arena.readBytes(masterPtr, LAYOUTS.schnorr448_xprv_t.size), true);
    assert.equal(
      raw.schnorr448_bip32_derive_xprv(acctPtr, acctPtr, (SCHNORR448_HARDENED_BIT | 44) >>> 0),
      SCHNORR448_OK,
    );

    const acctXpubPtr = arena.alloc(LAYOUTS.schnorr448_xpub_t.size);
    assert.equal(
      raw.schnorr448_bip32_xpub_from_xprv(acctXpubPtr, acctPtr),
      SCHNORR448_OK,
    );
    assert.equal(
      raw.decaf448_pubkey_validate(acctXpubPtr + LAYOUTS.schnorr448_xpub_t.offsets.pubkey),
      DECAF448_OK,
    );
    assert.equal(
      raw.schnorr448_bip32_derive_xpub(acctXpubPtr, acctXpubPtr, SCHNORR448_HARDENED_BIT),
      SCHNORR448_ERR_HARDENED_PUB,
    );

    const childXprvPtr = arena.allocBytes(arena.readBytes(acctPtr, LAYOUTS.schnorr448_xprv_t.size), true);
    const childXpubPtr = arena.allocBytes(arena.readBytes(acctXpubPtr, LAYOUTS.schnorr448_xpub_t.size));
    assert.equal(
      raw.schnorr448_bip32_derive_xprv(childXprvPtr, childXprvPtr, 7),
      SCHNORR448_OK,
    );
    assert.equal(
      raw.schnorr448_bip32_derive_xpub(childXpubPtr, childXpubPtr, 7),
      SCHNORR448_OK,
    );

    const directPkPtr = arena.alloc(DECAF448_PUBKEY_LEN);
    assert.equal(
      raw.decaf448_pubkey_from_seckey(
        directPkPtr,
        childXprvPtr + LAYOUTS.schnorr448_xprv_t.offsets.seckey,
      ),
      DECAF448_OK,
    );
    assert.deepEqual(
      arena.readBytes(directPkPtr, DECAF448_PUBKEY_LEN),
      arena.readBytes(childXpubPtr + LAYOUTS.schnorr448_xpub_t.offsets.pubkey, DECAF448_PUBKEY_LEN),
    );
    assert.deepEqual(
      arena.readBytes(childXprvPtr + LAYOUTS.schnorr448_xprv_t.offsets.chain_code, SCHNORR448_CHAINCODE_LEN),
      arena.readBytes(childXpubPtr + LAYOUTS.schnorr448_xpub_t.offsets.chain_code, SCHNORR448_CHAINCODE_LEN),
    );

    const digestPtr = arena.allocBytes(new Uint8Array(32).fill(0x42));
    const zeroAuxPtr = arena.allocBytes(new Uint8Array(32).fill(0x00), true);
    const auxPtr = arena.allocBytes(new Uint8Array(32).fill(0xa5), true);
    const sigNullPtr = arena.alloc(SCHNORR448_SIG_LEN);
    const sigZeroPtr = arena.alloc(SCHNORR448_SIG_LEN);
    const sigHedgedPtr = arena.alloc(SCHNORR448_SIG_LEN);

    const childSkPtr = childXprvPtr + LAYOUTS.schnorr448_xprv_t.offsets.seckey;
    const childPkPtr = childXpubPtr + LAYOUTS.schnorr448_xpub_t.offsets.pubkey;

    assert.equal(
      raw.schnorr448_sign(sigNullPtr, childSkPtr, digestPtr, NULL_PTR),
      SCHNORR448_OK,
    );
    assert.equal(
      raw.schnorr448_sign(sigZeroPtr, childSkPtr, digestPtr, zeroAuxPtr),
      SCHNORR448_OK,
    );
    assert.equal(
      raw.schnorr448_sign(sigHedgedPtr, childSkPtr, digestPtr, auxPtr),
      SCHNORR448_OK,
    );

    const sigNull = arena.readBytes(sigNullPtr, SCHNORR448_SIG_LEN);
    const sigZero = arena.readBytes(sigZeroPtr, SCHNORR448_SIG_LEN);
    const sigHedged = arena.readBytes(sigHedgedPtr, SCHNORR448_SIG_LEN);
    assert.deepEqual(sigNull, sigZero);
    assert.notDeepEqual(sigNull, sigHedged);

    assert.equal(raw.schnorr448_verify(childPkPtr, digestPtr, sigNullPtr), SCHNORR448_OK);
    assert.equal(raw.schnorr448_verify(childPkPtr, digestPtr, sigHedgedPtr), SCHNORR448_OK);

    raw.decaf448_zeroize(masterPtr, LAYOUTS.schnorr448_xprv_t.size);
    raw.decaf448_zeroize(acctPtr, LAYOUTS.schnorr448_xprv_t.size);
    raw.decaf448_zeroize(childXprvPtr, LAYOUTS.schnorr448_xprv_t.size);
    raw.decaf448_zeroize(NULL_PTR, 0);
    raw.decaf448_zeroize(NULL_PTR, 56);
    assert.deepEqual(
      arena.readBytes(masterPtr, LAYOUTS.schnorr448_xprv_t.size),
      new Uint8Array(LAYOUTS.schnorr448_xprv_t.size),
    );
  });
});

test('ffi_matches_independent_python_oracle_vector', () => {
  const seed = Uint8Array.from({ length: 32 }, (_, i) => i);
  const expectedSk = decodeHex(
    '690daa824dd6feec608b2c83bdadefc0999b06404e277dbe40779049b3f1e373' +
      '5f922bef6e4042d7971eaf875f6941afdd179151c6738925',
    56,
  );
  const expectedPk = decodeHex(
    '2cae703a07e5630f22ea37dfc7faf0198cdb88c6e780a088b47b173dbef35546' +
      '1ec210a275b7e4739a66c3ec41e7a89ee77879e7feca17c5',
    56,
  );
  const expectedCc = decodeHex(
    '54f4dfd4ea5b8fb1af315694ed01a41ebb14760e1cc748a73197b385ab061c65',
    32,
  );
  const digest = decodeHex(
    '6a946b351b37bd7b8ca6800318de5ae6a5a21372fc93c83814b38467590fbff8',
    32,
  );
  const expectedSigHedged = decodeHex(
    '7eef5118ce5fabfbdb190620de236b4f5a4b8dc0119020ae929696caad127c6e' +
      '973062ffb1f7bdbf4e357ea40bf8b884603e5f071215eeb0669dd619ce8179a9' +
      'b638c7f7c5942be857348eb1e7a0bbdf28bf8823647763bf98a01ea7ecbe5580' +
      '6a8236791fbeee2defd0f8b44934111a',
    112,
  );

  withScratch((arena) => {
    const seedPtr = arena.allocBytes(seed, true);
    const xprvPtr = arena.alloc(LAYOUTS.schnorr448_xprv_t.size, true);
    const xpubPtr = arena.alloc(LAYOUTS.schnorr448_xpub_t.size);

    assert.equal(
      raw.schnorr448_bip32_master_from_seed(xprvPtr, seedPtr, seed.length),
      SCHNORR448_OK,
    );
    assert.equal(
      raw.schnorr448_bip32_derive_xprv(xprvPtr, xprvPtr, (SCHNORR448_HARDENED_BIT | 44) >>> 0),
      SCHNORR448_OK,
    );
    assert.equal(
      raw.schnorr448_bip32_derive_xprv(xprvPtr, xprvPtr, 7),
      SCHNORR448_OK,
    );
    assert.equal(
      raw.schnorr448_bip32_xpub_from_xprv(xpubPtr, xprvPtr),
      SCHNORR448_OK,
    );

    assert.deepEqual(
      arena.readBytes(xprvPtr + LAYOUTS.schnorr448_xprv_t.offsets.seckey, 56),
      expectedSk,
    );
    assert.deepEqual(
      arena.readBytes(xprvPtr + LAYOUTS.schnorr448_xprv_t.offsets.chain_code, 32),
      expectedCc,
    );
    assert.deepEqual(
      arena.readBytes(xpubPtr + LAYOUTS.schnorr448_xpub_t.offsets.pubkey, 56),
      expectedPk,
    );
    assert.deepEqual(
      arena.readBytes(xpubPtr + LAYOUTS.schnorr448_xpub_t.offsets.chain_code, 32),
      expectedCc,
    );

    const digestPtr = arena.allocBytes(digest);
    const auxPtr = arena.allocBytes(new Uint8Array(32).fill(0xa5), true);
    const sigPtr = arena.alloc(SCHNORR448_SIG_LEN);
    assert.equal(
      raw.schnorr448_sign(
        sigPtr,
        xprvPtr + LAYOUTS.schnorr448_xprv_t.offsets.seckey,
        digestPtr,
        auxPtr,
      ),
      SCHNORR448_OK,
    );
    assert.deepEqual(arena.readBytes(sigPtr, SCHNORR448_SIG_LEN), expectedSigHedged);
    assert.equal(
      raw.schnorr448_verify(
        xpubPtr + LAYOUTS.schnorr448_xpub_t.offsets.pubkey,
        digestPtr,
        sigPtr,
      ),
      SCHNORR448_OK,
    );
  });
});

test('ffi_musig2_and_bip32_tweak_end_to_end_and_null_guards', () => {
  const seeds = [
    asciiBytes('schnorr448-ffi-musig2-signer-0-001'),
    asciiBytes('schnorr448-ffi-musig2-signer-1-002'),
    asciiBytes('schnorr448-ffi-musig2-signer-2-003'),
  ];

  withScratch((arena) => {
    const sksPtr = arena.alloc(3 * DECAF448_SCALAR_LEN, true);
    const pksPtr = arena.alloc(3 * DECAF448_PUBKEY_LEN);
    const xprvPtr = arena.alloc(LAYOUTS.schnorr448_xprv_t.size, true);

    for (let i = 0; i < 3; i++) {
      const sPtr = arena.allocBytes(seeds[i], true);
      assert.equal(
        raw.schnorr448_bip32_master_from_seed(xprvPtr, sPtr, seeds[i].length),
        SCHNORR448_OK,
      );
      const skBytes = arena.readBytes(
        xprvPtr + LAYOUTS.schnorr448_xprv_t.offsets.seckey,
        DECAF448_SCALAR_LEN,
      );
      arena.writeBytes(sksPtr + i * DECAF448_SCALAR_LEN, skBytes);
      assert.equal(
        raw.decaf448_pubkey_from_seckey(
          pksPtr + i * DECAF448_PUBKEY_LEN,
          sksPtr + i * DECAF448_SCALAR_LEN,
        ),
        DECAF448_OK,
      );
      raw.decaf448_zeroize(xprvPtr, LAYOUTS.schnorr448_xprv_t.size);
    }

    // Null & count guards.
    assert.equal(raw.schnorr448_musig2_key_sort(NULL_PTR, 0), SCHNORR448_ERR_NULL_PTR);
    assert.equal(raw.schnorr448_musig2_key_sort(pksPtr, 0), SCHNORR448_ERR_INVALID_SIGNER_COUNT);

    const sortedPksPtr = arena.allocBytes(arena.readBytes(pksPtr, 3 * DECAF448_PUBKEY_LEN));
    assert.equal(raw.schnorr448_musig2_key_sort(sortedPksPtr, 3), SCHNORR448_OK);

    const sortedSksPtr = arena.alloc(3 * DECAF448_SCALAR_LEN, true);
    for (let i = 0; i < 3; i++) {
      const sortedPk = arena.readBytes(sortedPksPtr + i * DECAF448_PUBKEY_LEN, DECAF448_PUBKEY_LEN);
      for (let j = 0; j < 3; j++) {
        const origPk = arena.readBytes(pksPtr + j * DECAF448_PUBKEY_LEN, DECAF448_PUBKEY_LEN);
        if (Buffer.compare(sortedPk, origPk) === 0) {
          arena.writeBytes(
            sortedSksPtr + i * DECAF448_SCALAR_LEN,
            arena.readBytes(sksPtr + j * DECAF448_SCALAR_LEN, DECAF448_SCALAR_LEN),
          );
          break;
        }
      }
    }

    const ctxPtr = arena.alloc(SCHNORR448_MUSIG2_KEYAGG_CTX_LEN);
    assert.equal(raw.schnorr448_musig2_key_agg(ctxPtr, NULL_PTR, 0), SCHNORR448_ERR_NULL_PTR);
    assert.equal(raw.schnorr448_musig2_key_agg(ctxPtr, sortedPksPtr, 3), SCHNORR448_OK);

    // Derive non-hardened BIP-32 child with tweak and apply in-place.
    const aggXpubPtr = arena.alloc(LAYOUTS.schnorr448_xpub_t.size);
    arena.writeBytes(
      aggXpubPtr + LAYOUTS.schnorr448_xpub_t.offsets.pubkey,
      arena.readBytes(ctxPtr + LAYOUTS.schnorr448_musig2_keyagg_ctx_t.offsets.agg_pubkey, 56),
    );
    arena.writeBytes(
      aggXpubPtr + LAYOUTS.schnorr448_xpub_t.offsets.chain_code,
      new Uint8Array(32).fill(0x5a),
    );
    const twPtr = arena.alloc(DECAF448_SCALAR_LEN, true);
    assert.equal(
      raw.schnorr448_bip32_derive_xpub_tweak(aggXpubPtr, twPtr, aggXpubPtr, 11),
      SCHNORR448_OK,
    );
    assert.equal(
      raw.schnorr448_musig2_apply_tweak(ctxPtr, ctxPtr, twPtr),
      SCHNORR448_OK,
    );
    assert.deepEqual(
      arena.readBytes(ctxPtr + LAYOUTS.schnorr448_musig2_keyagg_ctx_t.offsets.agg_pubkey, 56),
      arena.readBytes(aggXpubPtr + LAYOUTS.schnorr448_xpub_t.offsets.pubkey, 56),
    );

    const digestPtr = arena.allocBytes(new Uint8Array(32).fill(0x7e));
    const rand0Ptr = arena.allocBytes(new Uint8Array(32).fill(0x11), true);
    const aux2Ptr = arena.allocBytes(new Uint8Array(32).fill(0x33), true);
    const extraPtr = arena.allocBytes(asciiBytes('ffi-extra'));

    const sn0Ptr = arena.alloc(SCHNORR448_MUSIG2_SECNONCE_LEN, true);
    const pn0Ptr = arena.alloc(SCHNORR448_MUSIG2_PUBNONCE_LEN);
    const aggPkPtr = ctxPtr + LAYOUTS.schnorr448_musig2_keyagg_ctx_t.offsets.agg_pubkey;

    assert.equal(
      raw.schnorr448_musig2_nonce_gen(
        sn0Ptr,
        pn0Ptr,
        rand0Ptr,
        sortedSksPtr,
        sortedPksPtr,
        aggPkPtr,
        digestPtr,
        NULL_PTR,
        1,
      ),
      SCHNORR448_ERR_NULL_PTR,
    );
    assert.equal(
      raw.schnorr448_musig2_nonce_gen(
        sn0Ptr,
        pn0Ptr,
        rand0Ptr,
        sortedSksPtr,
        sortedPksPtr,
        aggPkPtr,
        digestPtr,
        extraPtr,
        9,
      ),
      SCHNORR448_OK,
    );

    const sn1Ptr = arena.alloc(SCHNORR448_MUSIG2_SECNONCE_LEN, true);
    const pn1Ptr = arena.alloc(SCHNORR448_MUSIG2_PUBNONCE_LEN);
    assert.equal(
      raw.schnorr448_musig2_counter_nonce_gen(
        sn1Ptr,
        pn1Ptr,
        42n,
        sortedSksPtr + DECAF448_SCALAR_LEN,
        sortedPksPtr + DECAF448_PUBKEY_LEN,
        aggPkPtr,
        digestPtr,
        NULL_PTR,
        0,
      ),
      SCHNORR448_OK,
    );

    const otherPnsPtr = arena.alloc(2 * SCHNORR448_MUSIG2_PUBNONCE_LEN);
    arena.writeBytes(otherPnsPtr, arena.readBytes(pn0Ptr, SCHNORR448_MUSIG2_PUBNONCE_LEN));
    arena.writeBytes(
      otherPnsPtr + SCHNORR448_MUSIG2_PUBNONCE_LEN,
      arena.readBytes(pn1Ptr, SCHNORR448_MUSIG2_PUBNONCE_LEN),
    );
    const aggOtherPtr = arena.alloc(SCHNORR448_MUSIG2_AGGNONCE_LEN);
    assert.equal(
      raw.schnorr448_musig2_nonce_agg(aggOtherPtr, otherPnsPtr, 2),
      SCHNORR448_OK,
    );

    const pn2Ptr = arena.alloc(SCHNORR448_MUSIG2_PUBNONCE_LEN);
    const psig2Ptr = arena.alloc(SCHNORR448_MUSIG2_PSIG_LEN);
    assert.equal(
      raw.schnorr448_musig2_deterministic_sign(
        pn2Ptr,
        psig2Ptr,
        sortedSksPtr + 2 * DECAF448_SCALAR_LEN,
        aggOtherPtr,
        sortedPksPtr,
        3,
        NULL_PTR,
        1,
        digestPtr,
        aux2Ptr,
      ),
      SCHNORR448_ERR_NULL_PTR,
    );
    assert.equal(
      raw.schnorr448_musig2_deterministic_sign(
        pn2Ptr,
        psig2Ptr,
        sortedSksPtr + 2 * DECAF448_SCALAR_LEN,
        aggOtherPtr,
        sortedPksPtr,
        3,
        twPtr,
        1,
        digestPtr,
        aux2Ptr,
      ),
      SCHNORR448_OK,
    );

    const allPnsPtr = arena.alloc(3 * SCHNORR448_MUSIG2_PUBNONCE_LEN);
    arena.writeBytes(allPnsPtr, arena.readBytes(pn0Ptr, SCHNORR448_MUSIG2_PUBNONCE_LEN));
    arena.writeBytes(
      allPnsPtr + SCHNORR448_MUSIG2_PUBNONCE_LEN,
      arena.readBytes(pn1Ptr, SCHNORR448_MUSIG2_PUBNONCE_LEN),
    );
    arena.writeBytes(
      allPnsPtr + 2 * SCHNORR448_MUSIG2_PUBNONCE_LEN,
      arena.readBytes(pn2Ptr, SCHNORR448_MUSIG2_PUBNONCE_LEN),
    );
    const aggnoncePtr = arena.alloc(SCHNORR448_MUSIG2_AGGNONCE_LEN);
    assert.equal(
      raw.schnorr448_musig2_nonce_agg(aggnoncePtr, allPnsPtr, 3),
      SCHNORR448_OK,
    );

    const sessionPtr = arena.alloc(SCHNORR448_MUSIG2_SESSION_LEN);
    assert.equal(
      raw.schnorr448_musig2_session_init(sessionPtr, ctxPtr, aggnoncePtr, digestPtr),
      SCHNORR448_OK,
    );

    // Unconditional secnonce wipe even on NULL required output pointer.
    const snWipePtr = arena.allocBytes(
      arena.readBytes(sn0Ptr, SCHNORR448_MUSIG2_SECNONCE_LEN),
      true,
    );
    assert.equal(
      raw.schnorr448_musig2_partial_sign(NULL_PTR, snWipePtr, sortedSksPtr, sessionPtr),
      SCHNORR448_ERR_NULL_PTR,
    );
    assert.deepEqual(
      arena.readBytes(snWipePtr, SCHNORR448_MUSIG2_SECNONCE_LEN),
      new Uint8Array(SCHNORR448_MUSIG2_SECNONCE_LEN),
    );

    const psig0Ptr = arena.alloc(SCHNORR448_MUSIG2_PSIG_LEN);
    const psig1Ptr = arena.alloc(SCHNORR448_MUSIG2_PSIG_LEN);
    assert.equal(
      raw.schnorr448_musig2_partial_sign(psig0Ptr, sn0Ptr, sortedSksPtr, sessionPtr),
      SCHNORR448_OK,
    );
    // Reuse must fail with INVALID_NONCE.
    assert.equal(
      raw.schnorr448_musig2_partial_sign(psig0Ptr, sn0Ptr, sortedSksPtr, sessionPtr),
      SCHNORR448_ERR_INVALID_NONCE,
    );
    assert.equal(
      raw.schnorr448_musig2_partial_sign(
        psig1Ptr,
        sn1Ptr,
        sortedSksPtr + DECAF448_SCALAR_LEN,
        sessionPtr,
      ),
      SCHNORR448_OK,
    );

    assert.equal(
      raw.schnorr448_musig2_partial_verify(psig0Ptr, pn0Ptr, sortedPksPtr, sessionPtr),
      SCHNORR448_OK,
    );
    assert.equal(
      raw.schnorr448_musig2_partial_verify(
        psig1Ptr,
        pn1Ptr,
        sortedPksPtr + DECAF448_PUBKEY_LEN,
        sessionPtr,
      ),
      SCHNORR448_OK,
    );
    assert.equal(
      raw.schnorr448_musig2_partial_verify(
        psig2Ptr,
        pn2Ptr,
        sortedPksPtr + 2 * DECAF448_PUBKEY_LEN,
        sessionPtr,
      ),
      SCHNORR448_OK,
    );

    const psigsPtr = arena.alloc(3 * SCHNORR448_MUSIG2_PSIG_LEN);
    arena.writeBytes(psigsPtr, arena.readBytes(psig0Ptr, SCHNORR448_MUSIG2_PSIG_LEN));
    arena.writeBytes(
      psigsPtr + SCHNORR448_MUSIG2_PSIG_LEN,
      arena.readBytes(psig1Ptr, SCHNORR448_MUSIG2_PSIG_LEN),
    );
    arena.writeBytes(
      psigsPtr + 2 * SCHNORR448_MUSIG2_PSIG_LEN,
      arena.readBytes(psig2Ptr, SCHNORR448_MUSIG2_PSIG_LEN),
    );

    const aggSigPtr = arena.alloc(SCHNORR448_SIG_LEN);
    assert.equal(
      raw.schnorr448_musig2_partial_sig_agg(aggSigPtr, psigsPtr, 3, sessionPtr),
      SCHNORR448_OK,
    );
    assert.equal(
      raw.schnorr448_verify(
        aggXpubPtr + LAYOUTS.schnorr448_xpub_t.offsets.pubkey,
        digestPtr,
        aggSigPtr,
      ),
      SCHNORR448_OK,
    );

    raw.decaf448_zeroize(sksPtr, 3 * DECAF448_SCALAR_LEN);
    raw.decaf448_zeroize(sortedSksPtr, 3 * DECAF448_SCALAR_LEN);
  });
});

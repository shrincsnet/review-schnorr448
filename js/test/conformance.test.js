import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import * as ffi from '../src/_wasm.js';
import {
  ChainCode,
  Element,
  ErrorCode,
  ExtendedPublicKey,
  HARDENED_BIT,
  PublicKey,
  Scalar,
  Schnorr448Error,
  SecretKey,
  Session,
  Signature,
  Tweak,
  counterNonceGen,
  deriveChildPublic,
  deriveChildPublicWithTweak,
  deriveChildSecret,
  deterministicSign,
  keyAgg,
  masterFromSeed,
  nonceAgg,
  nonceGen,
  sign,
  toExtendedPublic,
  verify,
} from '../src/index.js';

const PROFILE_PATH = fileURLToPath(
  new URL('../../tests/profile.txt', import.meta.url),
);
const PROFILE_TEXT = fs.readFileSync(PROFILE_PATH, 'utf8');

const ALL_FIXTURES = new Map();
for (const rawLine of PROFILE_TEXT.split(/\r?\n/)) {
  const line = rawLine.trim();
  if (!line) continue;
  const idx = line.indexOf(' ');
  assert.ok(idx > 0);
  const name = line.slice(0, idx);
  const hex = line.slice(idx + 1);
  assert.equal(hex.length % 2, 0);
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  ALL_FIXTURES.set(name, bytes);
}

const VERIFIED_FIXTURES = new Set();

function fixture(expectedLen, name) {
  const bytes = ALL_FIXTURES.get(name);
  assert.ok(bytes !== undefined, `missing fixture ${name}`);
  assert.equal(bytes.length, expectedLen, `wrong fixture length for ${name}`);
  VERIFIED_FIXTURES.add(name);
  return bytes.slice();
}

// RFC 9496 Section 5 group order l (used strictly as independent test-vector oracle).
const GROUP_ORDER =
  (1n << 446n) -
  13818066809895115352007386748515426880336692474882178609894547503885n;

function le56(n) {
  assert.ok(n >= 0n);
  const buf = new Uint8Array(56);
  let cur = n;
  for (let i = 0; i < 56; i++) {
    buf[i] = Number(cur & 0xffn);
    cur >>= 8n;
  }
  assert.equal(cur, 0n);
  return buf;
}

function sequence(len, start) {
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    out[i] = (start + i) & 0xff;
  }
  return out;
}

function expectErrCode(fn, expectedCode) {
  assert.throws(fn, (err) => {
    assert.ok(err instanceof Schnorr448Error, `expected Schnorr448Error, got ${err}`);
    assert.equal(err.code, expectedCode);
    return true;
  });
}

function expectNode(node, name) {
  const bytes = fixture(88, name);
  assert.deepEqual(node.secretKeyBytes(), bytes.subarray(0, 56));
  assert.deepEqual(node.chainCode().toBytes(), bytes.subarray(56, 88));
}

function expectSignature(name, skBytes, digest, aux) {
  const expectedPk = fixture(56, `${name}_pk`);
  const expectedSig = fixture(112, `${name}_sig`);

  const sk = SecretKey.fromBytes(skBytes);
  const pk = sk.publicKey();
  assert.deepEqual(pk.toBytes(), expectedPk);

  const sig = sign(sk, digest, aux);
  assert.deepEqual(sig.toBytes(), expectedSig);
  verify(pk, digest, sig);

  // Also verify directly through the raw Wasm C ABI.
  ffi.withScratch((arena) => {
    const skPtr = arena.allocBytes(skBytes, true);
    const pkPtr = arena.allocBytes(expectedPk);
    const digestPtr = arena.allocBytes(digest);
    const auxPtr = aux !== null ? arena.allocBytes(aux, true) : ffi.NULL_PTR;
    const outSigPtr = arena.alloc(112);

    assert.equal(
      ffi.raw.schnorr448_sign(outSigPtr, skPtr, digestPtr, auxPtr),
      ffi.SCHNORR448_OK,
    );
    assert.deepEqual(arena.readBytes(outSigPtr, 112), expectedSig);
    assert.equal(
      ffi.raw.schnorr448_verify(pkPtr, digestPtr, outSigPtr),
      ffi.SCHNORR448_OK,
    );
  });
}

test('profile_master_and_both_endpoints_of_each_child_index_range', () => {
  assert.equal(ALL_FIXTURES.size, 33);

  let node = masterFromSeed(sequence(16, 0));
  expectNode(node, 'master');

  const path = [0x80000000, 0xffffffff, 0, 0x7fffffff];
  for (let i = 0; i < path.length; i++) {
    const index = path[i];
    const parent = toExtendedPublic(node);
    node = deriveChildSecret(node, index);
    expectNode(node, `child${i}`);
    if (index < HARDENED_BIT) {
      const child = deriveChildPublic(parent, index);
      assert.ok(toExtendedPublic(node).equals(child));
    } else {
      expectErrCode(
        () => deriveChildPublic(parent, index),
        ErrorCode.HARDENED_PUBLIC_DERIVATION,
      );
    }
  }
  assert.deepEqual(toExtendedPublic(node).publicKeyBytes(), fixture(56, 'derived_pk'));
});

test('schnorr_profile_known_answers_through_js_and_wasm_c_abi', () => {
  expectSignature('one', le56(1n), new Uint8Array(32), null);
  expectSignature('one', le56(1n), new Uint8Array(32), new Uint8Array(32));
  expectSignature('maximum', le56(GROUP_ORDER - 1n), sequence(32, 0), sequence(32, 32));
  expectSignature(
    'derived',
    fixture(88, 'child3').subarray(0, 56),
    new Uint8Array(32).fill(0xa5),
    new Uint8Array(32).fill(0x5a),
  );
});

const SIGNER_KEY_BYTES = [
  le56(3n),
  le56(3n),
  le56(1n << 445n),
  le56(11n),
];

function signerKeysAndPubkeys() {
  const sks = SIGNER_KEY_BYTES.map((b) => SecretKey.fromBytes(b));
  const pks = sks.map((sk) => sk.publicKey());
  return { sks, pks };
}

test('musig2_profile_second_distinct_key_repeated_second_key_and_all_equal_keys', () => {
  const { pks } = signerKeysAndPubkeys();

  const allEqual = keyAgg([pks[0], pks[0], pks[0]]);
  assert.deepEqual(allEqual.secondKeyBytes(), le56(0n));
  assert.deepEqual(allEqual.aggregatePublicKey().toBytes(), fixture(56, 'equal_keys'));

  const repeated = keyAgg([pks[0], pks[3], pks[3]]);
  assert.deepEqual(repeated.secondKeyBytes(), pks[3].toBytes());
  assert.deepEqual(repeated.aggregatePublicKey().toBytes(), fixture(56, 'repeated_second'));

  const ctx = keyAgg(pks);
  assert.deepEqual(ctx.secondKeyBytes(), pks[2].toBytes());
  assert.deepEqual(ctx.keyaggListHash(), fixture(32, 'keys_hash'));
  assert.deepEqual(ctx.aggregatePublicKey().toBytes(), fixture(56, 'untweaked'));
});

function buildTweakedProfileContext(pks) {
  let ctx = keyAgg(pks);
  ctx = ctx.applyTweak(Tweak.fromBytes(le56(GROUP_ORDER - 1n)));
  ctx = ctx.applyTweak(Tweak.fromBytes(le56(8n)));
  assert.deepEqual(ctx.tweakAcc().toBytes(), le56(7n));

  const parentXpub = ExtendedPublicKey.fromParts(
    ctx.aggregatePublicKey(),
    ChainCode.fromBytes(new Uint8Array(32).fill(0x5a)),
  );
  const [childXpub, childTweak] = deriveChildPublicWithTweak(parentXpub, 0x01020304);
  assert.deepEqual(childTweak.toBytes(), fixture(56, 'child_tweak'));
  assert.deepEqual(childXpub.chainCode().toBytes(), fixture(32, 'child_chain'));

  ctx = ctx.applyTweak(childTweak);
  assert.deepEqual(ctx.tweakAcc().toBytes(), fixture(56, 'tweak_sum'));
  assert.deepEqual(ctx.aggregatePublicKey().toBytes(), fixture(56, 'aggregate'));
  assert.deepEqual(childXpub.publicKey().toBytes(), ctx.aggregatePublicKey().toBytes());
  return ctx;
}

test('musig2_profile_four_signers_three_tweaks_and_all_nonce_modes', () => {
  const { sks, pks } = signerKeysAndPubkeys();
  const ctx = buildTweakedProfileContext(pks);
  const digest = sequence(32, 0);
  // 257-byte extra input includes NULs and uses big-endian length 00 00 01 01.
  const extra = sequence(257, 0);

  const [sn0, pn0] = nonceGen(sequence(32, 0), pks[0], {});
  const [sn1, pn1] = nonceGen(sequence(32, 32), pks[1], {
    seckey: sks[1],
    aggPubkey: ctx.aggregatePublicKey(),
    digest,
    extraIn: extra,
  });
  const [sn2, pn2] = counterNonceGen(
    0x0102030405060708n,
    sks[2],
    pks[2],
    ctx.aggregatePublicKey(),
    digest,
    new Uint8Array([0x63, 0x74, 0x78, 0x00]), // "ctx\x00"
  );

  const others = nonceAgg([pn0, pn1, pn2]);
  assert.deepEqual(others.toBytes(), fixture(112, 'others'));

  const tweaks = [
    Tweak.fromBytes(le56(GROUP_ORDER - 1n)),
    Tweak.fromBytes(le56(8n)),
    Tweak.fromBytes(fixture(56, 'child_tweak')),
  ];
  const [pn3, part3] = deterministicSign(sks[3], others, pks, tweaks, digest, null);
  const nonces = [pn0, pn1, pn2, pn3];
  for (let i = 0; i < 4; i++) {
    assert.deepEqual(nonces[i].toBytes(), fixture(112, `pubnonce${i}`));
  }

  const agg = nonceAgg(nonces);
  assert.deepEqual(agg.toBytes(), fixture(112, 'aggnonce'));

  const session = Session.new(ctx, agg, digest);
  assert.deepEqual(session.nonceCoeffBytes(), fixture(56, 'nonce_coeff'));
  assert.deepEqual(session.finalNonceBytes(), fixture(56, 'final_nonce'));
  assert.deepEqual(session.challengeBytes(), fixture(56, 'challenge'));

  const part0 = session.partialSign(sn0, sks[0]);
  const part1 = session.partialSign(sn1, sks[1]);
  const part2 = session.partialSign(sn2, sks[2]);
  const parts = [part0, part1, part2, part3];

  for (let i = 0; i < 4; i++) {
    assert.deepEqual(parts[i].toBytes(), fixture(56, `partial${i}`));
    session.partialVerify(parts[i], nonces[i], pks[i]);
  }

  const sig = session.aggregatePartialSigs(parts);
  assert.deepEqual(sig.toBytes(), fixture(112, 'aggregate_sig'));
  verify(ctx.aggregatePublicKey(), digest, sig);
});

test('all_33_profile_fixtures_are_verified_and_boundary_scalars_match', () => {
  // Confirm every single one of the 33 fixtures in tests/profile.txt was checked!
  assert.equal(VERIFIED_FIXTURES.size, 33);
  for (const key of ALL_FIXTURES.keys()) {
    assert.ok(VERIFIED_FIXTURES.has(key), `unverified fixture in profile.txt: ${key}`);
  }

  // Also check RFC 9496 boundary scalar/key/tweak ranges from conformance.zig.
  const last = Scalar.fromBytes(le56(GROUP_ORDER - 1n));
  assert.ok(last.mul(last).equals(Scalar.one()));
  assert.equal(last.add(Scalar.one()).isZero(), true);
  assert.equal(Element.scalarMulBase(last).add(Element.generator()).isIdentity(), true);
  assert.equal(Scalar.fromBytes(le56(0n)).isZero(), true);
  expectErrCode(() => SecretKey.fromBytes(le56(0n)), ErrorCode.INVALID_SECRET_KEY);
  assert.deepEqual(
    SecretKey.fromBytes(le56(1n)).tweakAdd(Tweak.fromBytes(le56(0n))).toBytes(),
    le56(1n),
  );

  for (const bad of [
    le56(GROUP_ORDER),
    le56(GROUP_ORDER + 1n),
    le56(1n << 446n),
    new Uint8Array(56).fill(0xff),
  ]) {
    expectErrCode(() => Scalar.fromBytes(bad), ErrorCode.INVALID_SCALAR);
    expectErrCode(() => SecretKey.fromBytes(bad), ErrorCode.INVALID_SECRET_KEY);
    expectErrCode(() => Tweak.fromBytes(bad), ErrorCode.INVALID_TWEAK);
    expectErrCode(
      () => Signature.fromComponents(Element.generator().toBytes(), bad),
      ErrorCode.INVALID_SIGNATURE,
    );
  }
});

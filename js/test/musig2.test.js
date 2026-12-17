import assert from 'node:assert/strict';
import test from 'node:test';
import util from 'node:util';

import {
  AGGNONCE_LEN,
  AggNonce,
  ChainCode,
  ChildIndex,
  Element,
  ErrorCode,
  ExtendedPublicKey,
  ExtendedSecretKey,
  HARDENED_BIT,
  KEYAGG_CTX_LEN,
  KeyAggContext,
  PARTIAL_SIG_LEN,
  PUBNONCE_LEN,
  PartialSignature,
  PubNonce,
  Scalar,
  Schnorr448Error,
  Session,
  Tweak,
  counterNonceGen,
  deriveChildPublicWithTweak,
  deterministicSign,
  keyAgg,
  nonceAgg,
  nonceGen,
  sortPubkeys,
  verify,
} from '../src/index.js';

function makeSigners(count, tag) {
  const out = [];
  for (let i = 0; i < count; i++) {
    const seed = new Uint8Array(32);
    for (let j = 0; j < 32; j++) {
      seed[j] = (Math.imul(j, 37) + Math.imul(i, 13) + tag) & 0xff;
    }
    const sk = ExtendedSecretKey.masterFromSeed(seed).secretKey();
    const pk = sk.publicKey();
    out.push([sk, pk]);
  }
  return out;
}

function fillPattern(len, mul, bias) {
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    out[i] = (Math.imul(i & 0xff, mul) + bias) & 0xff;
  }
  return out;
}

function expectErrCode(fn, expectedCode, expectedDetails = undefined) {
  assert.throws(fn, (err) => {
    assert.ok(err instanceof Schnorr448Error, `expected Schnorr448Error, got ${err}`);
    assert.equal(err.code, expectedCode);
    if (expectedDetails?.expected !== undefined) {
      assert.equal(err.expected, expectedDetails.expected);
    }
    if (expectedDetails?.actual !== undefined) {
      assert.equal(err.actual, expectedDetails.actual);
    }
    return true;
  });
}

function runStandardSession(signers, ctx, digest, sessionTag) {
  const secnonces = [];
  const pubnonces = [];
  for (let i = 0; i < signers.length; i++) {
    const [sk, pk] = signers[i];
    const rand = fillPattern(32, (23 + i) & 0xff, sessionTag);
    const [sn, pn] = nonceGen(rand, pk, {
      seckey: sk,
      aggPubkey: ctx.aggregatePublicKey(),
      digest,
      extraIn: new Uint8Array([sessionTag, i & 0xff]),
    });
    secnonces.push(sn);
    pubnonces.push(pn);
  }

  const aggnonce = nonceAgg(pubnonces);
  const session = Session.new(ctx, aggnonce, digest);

  const psigs = [];
  for (let i = 0; i < signers.length; i++) {
    const [sk, pk] = signers[i];
    const psig = session.partialSign(secnonces[i], sk);
    session.partialVerify(psig, pubnonces[i], pk);
    psigs.push(psig);
  }

  const sig = session.aggregatePartialSigs(psigs);
  verify(ctx.aggregatePublicKey(), digest, sig);
  return sig;
}

test('musig2_n_of_n_flows_and_key_sorting', () => {
  const digest = fillPattern(32, 41, 7);

  for (const n of [1, 2, 3, 5]) {
    const signers = makeSigners(n, (n * 11) & 0xff);
    const pks = signers.map(([, pk]) => pk);
    const returned = sortPubkeys(pks);
    assert.equal(returned, pks);
    for (let i = 0; i + 1 < pks.length; i++) {
      assert.ok(pks[i].compare(pks[i + 1]) <= 0);
    }

    // Reorder signer tuples to match sorted pks.
    signers.sort((a, b) => a[1].compare(b[1]));
    const ctx = keyAgg(pks);
    runStandardSession(signers, ctx, digest, n);

    // Permuting keys before sorting yields the identical KeyAggContext;
    // without sorting (for n >= 2), reversing keys yields a different aggregate key.
    const revPks = pks.slice().reverse();
    if (n >= 2) {
      const ctxRev = keyAgg(revPks);
      assert.ok(!ctx.aggregatePublicKey().equals(ctxRev.aggregatePublicKey()));
    }
    sortPubkeys(revPks);
    assert.ok(keyAgg(revPks).equals(ctx));
  }
});

test('musig2_bip32_watch_only_aggregate_key_tweaking', () => {
  const signers = makeSigners(3, 0x31);
  signers.sort((a, b) => a[1].compare(b[1]));
  const pks = signers.map(([, pk]) => pk);

  const ctx0 = KeyAggContext.aggregate(pks);
  assert.ok(ctx0.tweakAcc().equals(Tweak.zero()));

  const sharedCc = ChainCode.fromBytes(fillPattern(32, 53, 19));
  const xpub0 = ExtendedPublicKey.fromParts(ctx0.aggregatePublicKey(), sharedCc);

  // Hardened index rejected for public derivation with tweak.
  expectErrCode(
    () => xpub0.deriveChildWithTweak(HARDENED_BIT),
    ErrorCode.HARDENED_PUBLIC_DERIVATION,
  );
  expectErrCode(
    () => deriveChildPublicWithTweak(xpub0, ChildIndex.hardened(0)),
    ErrorCode.HARDENED_PUBLIC_DERIVATION,
  );

  // Multi-level non-hardened derivation path / 0 / 7 / 42.
  let curXpub = xpub0;
  let curCtx = ctx0;
  const levelXpubs = [];
  for (const idx of [0, 7, 42]) {
    const plainChild = curXpub.deriveChild(idx);
    const [childXpub, tweak] = deriveChildPublicWithTweak(curXpub, idx);
    assert.ok(plainChild.equals(childXpub));
    assert.ok(curXpub.publicKey().tweakAdd(tweak).equals(childXpub.publicKey()));

    curCtx = curCtx.applyTweak(tweak);
    assert.ok(curCtx.aggregatePublicKey().equals(childXpub.publicKey()));

    curXpub = childXpub;
    levelXpubs.push(curXpub);
  }

  const digest = fillPattern(32, 73, 5);
  const sig = runStandardSession(signers, curCtx, digest, 0x99);

  // Standard single-signer verifier accepts under leaf xpub and rejects ancestors/sibling.
  curXpub.verify(digest, sig);
  expectErrCode(() => xpub0.verify(digest, sig), ErrorCode.VERIFICATION_FAILED);
  expectErrCode(() => levelXpubs[0].verify(digest, sig), ErrorCode.VERIFICATION_FAILED);
  expectErrCode(() => levelXpubs[1].verify(digest, sig), ErrorCode.VERIFICATION_FAILED);
  const sibling = levelXpubs[1].deriveChild(43);
  expectErrCode(() => sibling.verify(digest, sig), ErrorCode.VERIFICATION_FAILED);
});

test('musig2_duplicate_public_keys_tweaked_and_untweaked', () => {
  const base = makeSigners(2, 0x61);
  const digest = fillPattern(32, 29, 3);
  const tweak = Tweak.fromWideBytes(fillPattern(112, 67, 17));

  const cases = [
    [[base[0][0].clone(), base[0][1]], [base[0][0].clone(), base[0][1]], [base[1][0].clone(), base[1][1]]],
    [[base[0][0].clone(), base[0][1]], [base[1][0].clone(), base[1][1]], [base[1][0].clone(), base[1][1]]],
    [[base[0][0].clone(), base[0][1]], [base[0][0].clone(), base[0][1]]],
  ];

  for (let idx = 0; idx < cases.length; idx++) {
    const signers = cases[idx];
    const pks = signers.map(([, pk]) => pk);
    const ctx = KeyAggContext.aggregate(pks);
    runStandardSession(signers, ctx, digest, idx + 1);

    const tweaked = ctx.applyTweak(tweak);
    runStandardSession(signers, tweaked, digest, idx + 10);
  }
});

test('musig2_counter_nonce_gen_and_deterministic_sign', () => {
  const signers = makeSigners(3, 0x77);
  signers.sort((a, b) => a[1].compare(b[1]));
  const pks = signers.map(([, pk]) => pk);
  const ctx = KeyAggContext.aggregate(pks);
  const digest = fillPattern(32, 83, 11);

  // counterNonceGen matches nonceGen([0; 24] || be64(counter)) byte-for-byte.
  const ctr = 0x0102030405060708n;
  const expectedRand = new Uint8Array(32);
  const dv = new DataView(expectedRand.buffer);
  dv.setBigUint64(24, ctr, false);

  const extraCtr = new TextEncoder().encode('ctr');
  const [snCtr, pnCtr] = counterNonceGen(
    ctr,
    signers[0][0],
    signers[0][1],
    ctx.aggregatePublicKey(),
    digest,
    extraCtr,
  );
  const [snRef, pnRef] = nonceGen(expectedRand, signers[0][1], {
    seckey: signers[0][0],
    aggPubkey: ctx.aggregatePublicKey(),
    digest,
    extraIn: extraCtr,
  });
  assert.ok(pnCtr.equals(pnRef));
  snRef.zeroize();

  // Distinct counter yields distinct pubnonce.
  const [sn1, pn1] = counterNonceGen(
    ctr + 1n,
    signers[1][0],
    signers[1][1],
    ctx.aggregatePublicKey(),
    digest,
    null,
  );
  assert.ok(!pnCtr.equals(pn1));

  const aggOther = nonceAgg([pnCtr, pn1]);

  // deterministicSign: null identical to new Uint8Array(32), non-zero aux differs.
  const [pn2Null, psig2Null] = deterministicSign(signers[2][0], aggOther, pks, [], digest, null);
  const [pn2Zero, psig2Zero] = deterministicSign(
    signers[2][0],
    aggOther,
    pks,
    null,
    digest,
    new Uint8Array(32),
  );
  assert.ok(pn2Null.equals(pn2Zero));
  assert.ok(psig2Null.equals(psig2Zero));

  const aux = fillPattern(32, 59, 9);
  const [pn2Hedged, psig2Hedged] = deterministicSign(signers[2][0], aggOther, pks, [], digest, aux);
  assert.ok(!pn2Null.equals(pn2Hedged));

  expectErrCode(
    () => deterministicSign(signers[2][0], aggOther, [], [], digest, null),
    ErrorCode.INVALID_SIGNER_COUNT,
  );
  expectErrCode(
    () => deterministicSign(signers[2][0], aggOther, pks.slice(0, 2), [], digest, null),
    ErrorCode.INVALID_SECRET_KEY,
  );

  // Complete 3-of-3 signing using the hedged stateless last-signer output.
  const aggnonce = nonceAgg([pnCtr, pn1, pn2Hedged]);
  const session = ctx.startSession(aggnonce, digest);
  const psig0 = session.partialSign(snCtr, signers[0][0]);
  const psig1 = session.partialSign(sn1, signers[1][0]);

  session.partialVerify(psig0, pnCtr, signers[0][1]);
  session.partialVerify(psig1, pn1, signers[1][1]);
  session.partialVerify(psig2Hedged, pn2Hedged, signers[2][1]);

  const sig = session.aggregatePartialSigs([psig0, psig1, psig2Hedged]);
  verify(ctx.aggregatePublicKey(), digest, sig);

  // Single-signer deterministicSign accepts an all-zero identity AggNonce (`cpoint_ext`) and tweaks.
  const tw = Tweak.fromWideBytes(fillPattern(112, 43, 7));
  const singleCtx = KeyAggContext.aggregate([signers[0][1]]).applyTweak(tw);
  const idAgg = AggNonce.fromBytes(new Uint8Array(AGGNONCE_LEN));
  const [pnSingle, psigSingle] = deterministicSign(
    signers[0][0],
    idAgg,
    [signers[0][1]],
    [tw],
    digest,
    null,
  );
  const singleAgg = nonceAgg([pnSingle]);
  const singleSession = singleCtx.startSession(singleAgg, digest);
  singleSession.partialVerify(psigSingle, pnSingle, signers[0][1]);
  const singleSig = singleSession.aggregatePartialSigs([psigSingle]);
  verify(singleCtx.aggregatePublicKey(), digest, singleSig);
});

test('musig2_identifiable_aborts_key_binding_and_infinity_fallback', () => {
  const signers = makeSigners(2, 0x45);
  const pks = [signers[0][1], signers[1][1]];
  const ctx = KeyAggContext.aggregate(pks);
  const digest = fillPattern(32, 97, 1);

  const [sn0, pn0] = nonceGen(new Uint8Array(32).fill(0x10), pks[0]);
  const [sn1, pn1] = nonceGen(new Uint8Array(32).fill(0x20), pks[1]);
  const aggnonce = nonceAgg([pn0, pn1]);
  const session = ctx.startSession(aggnonce, digest);

  // Wrong sk for secnonce fails key-binding check with INVALID_NONCE (and consumes secnonce).
  const [snWrong] = nonceGen(new Uint8Array(32).fill(0x30), pks[0]);
  expectErrCode(() => session.partialSign(snWrong, signers[1][0]), ErrorCode.INVALID_NONCE);

  const psig0 = session.partialSign(sn0, signers[0][0]);
  const psig1 = session.partialSign(sn1, signers[1][0]);

  // Identifiable aborts: blame corrupted psig, swapped pubnonce, wrong pk, or wrong session.
  const badS = Scalar.fromBytes(psig0.toBytes()).add(Scalar.one()).toBytes();
  const badPsig0 = PartialSignature.fromBytes(badS);
  expectErrCode(() => session.partialVerify(badPsig0, pn0, pks[0]), ErrorCode.VERIFICATION_FAILED);
  expectErrCode(() => session.partialVerify(psig0, pn1, pks[0]), ErrorCode.VERIFICATION_FAILED);
  expectErrCode(() => session.partialVerify(psig0, pn0, pks[1]), ErrorCode.VERIFICATION_FAILED);
  session.partialVerify(psig1, pn1, pks[1]);

  const otherDigest = new Uint8Array(32).fill(0xee);
  const otherSession = ctx.startSession(aggnonce, otherDigest);
  expectErrCode(
    () => otherSession.partialVerify(psig0, pn0, pks[0]),
    ErrorCode.VERIFICATION_FAILED,
  );

  // Opposite PubNonces cancel in nonceAgg -> all-zero identity AggNonce -> Session substitutes R = G.
  const pn0Bytes = pn0.toBytes();
  const r1 = Element.fromBytes(pn0Bytes.subarray(0, 56));
  const r2 = Element.fromBytes(pn0Bytes.subarray(56, 112));
  const negPnBytes = new Uint8Array(PUBNONCE_LEN);
  negPnBytes.set(r1.neg().toBytes(), 0);
  negPnBytes.set(r2.neg().toBytes(), 56);
  const negPn0 = PubNonce.fromBytes(negPnBytes);

  const cancelledAgg = nonceAgg([pn0, negPn0]);
  assert.deepEqual(cancelledAgg.toBytes(), new Uint8Array(AGGNONCE_LEN));
  const infSession = ctx.startSession(cancelledAgg, digest);
  assert.deepEqual(infSession.finalNonce().toBytes(), Element.generator().toBytes());
});

test('musig2_validation_serialization_and_edge_cases', () => {
  const signers = makeSigners(2, 0x88);
  const pks = [signers[0][1], signers[1][1]];
  const ctx = KeyAggContext.aggregate(pks);

  // Empty arrays -> INVALID_SIGNER_COUNT.
  expectErrCode(() => sortPubkeys([]), ErrorCode.INVALID_SIGNER_COUNT);
  expectErrCode(() => keyAgg([]), ErrorCode.INVALID_SIGNER_COUNT);
  expectErrCode(() => nonceAgg([]), ErrorCode.INVALID_SIGNER_COUNT);

  const idAgg = AggNonce.fromBytes(new Uint8Array(AGGNONCE_LEN));
  const session = ctx.startSession(idAgg, new Uint8Array(32).fill(0x12));
  expectErrCode(() => session.aggregatePartialSigs([]), ErrorCode.INVALID_SIGNER_COUNT);

  // Identity PubNonce rejected, identity AggNonce accepted.
  expectErrCode(() => PubNonce.fromBytes(new Uint8Array(PUBNONCE_LEN)), ErrorCode.INVALID_NONCE);
  assert.deepEqual(
    AggNonce.fromBytes(new Uint8Array(AGGNONCE_LEN)).toBytes(),
    new Uint8Array(AGGNONCE_LEN),
  );

  // Non-canonical AggNonce and PartialSignature rejected.
  expectErrCode(
    () => AggNonce.fromBytes(new Uint8Array(AGGNONCE_LEN).fill(0xff)),
    ErrorCode.INVALID_NONCE,
  );
  expectErrCode(
    () => PartialSignature.fromBytes(new Uint8Array(PARTIAL_SIG_LEN).fill(0xff)),
    ErrorCode.INVALID_PARTIAL_SIG,
  );

  // Tweak cancelling aggregate public key to identity fails with DERIVATION_FAILED.
  const singleCtx = KeyAggContext.aggregate([signers[0][1]]);
  const ctxBytes = singleCtx.toBytes();
  ctxBytes.set(signers[0][1].toBytes(), 0);
  const customCtx = KeyAggContext.fromBytes(ctxBytes);
  const cancelTweak = Tweak.fromScalar(signers[0][0].toScalar().neg());
  expectErrCode(() => customCtx.applyTweak(cancelTweak), ErrorCode.DERIVATION_FAILED);

  // KeyAggContext serialization & corruption rejection.
  const roundtrip = KeyAggContext.fromBytes(ctx.toBytes());
  assert.ok(roundtrip.equals(ctx));

  const badCtxBytes = ctx.toBytes();
  badCtxBytes.fill(0, 0, 56); // identity agg_pubkey
  expectErrCode(() => KeyAggContext.fromBytes(badCtxBytes), ErrorCode.INVALID_CONTEXT);

  const badSecondBytes = ctx.toBytes();
  badSecondBytes.fill(0xff, 144, 200); // non-canonical second_key
  expectErrCode(() => KeyAggContext.fromBytes(badSecondBytes), ErrorCode.INVALID_CONTEXT);

  expectErrCode(() => KeyAggContext.fromBytes(new Uint8Array(10)), ErrorCode.INVALID_LENGTH, {
    expected: KEYAGG_CTX_LEN,
    actual: 10,
  });

  // Hex round-trips for PubNonce, AggNonce, PartialSignature.
  const [sn, pn] = nonceGen(new Uint8Array(32).fill(0x44), pks[0]);
  const pnHex = pn.toString();
  assert.ok(PubNonce.fromHex(pnHex).equals(pn));
  const an = nonceAgg([pn]);
  assert.ok(AggNonce.fromHex(an.toString()).equals(an));
  const ses = ctx.startSession(an, new Uint8Array(32).fill(0x99));
  const psig = ses.partialSign(sn, signers[0][0]);
  assert.ok(PartialSignature.fromHex(psig.toString()).equals(psig));
});

test('musig2_secnonce_single_use_consumption_and_redaction', () => {
  const signers = makeSigners(2, 0xa3);
  const pks = [signers[0][1], signers[1][1]];
  const ctx = KeyAggContext.aggregate(pks);
  const digest = fillPattern(32, 61, 13);

  const [sn0, pn0] = nonceGen(new Uint8Array(32).fill(0x51), pks[0], { seckey: signers[0][0] });
  const [sn1, pn1] = nonceGen(new Uint8Array(32).fill(0x52), pks[1], { seckey: signers[1][0] });

  // SecNonce exposes no byte extraction or cloning APIs and redacts formatting.
  assert.equal('toBytes' in sn0, false);
  assert.equal('asBytes' in sn0, false);
  assert.equal('clone' in sn0, false);
  assert.equal(sn0.toString(), 'SecNonce([REDACTED])');
  assert.equal(util.inspect(sn0), 'SecNonce([REDACTED])');
  assert.ok(sn0.publicKey().equals(pks[0]));
  assert.equal(sn0.consumed, false);
  assert.equal(sn0.isConsumed(), false);

  const aggnonce = nonceAgg([pn0, pn1]);
  const session = new Session(ctx, aggnonce, digest);

  // 1. Successful partialSign consumes sn0; second call throws INVALID_NONCE.
  const psig0 = session.partialSign(sn0, signers[0][0]);
  assert.equal(sn0.consumed, true);
  assert.equal(sn0.isConsumed(), true);
  session.partialVerify(psig0, pn0, pks[0]);
  expectErrCode(() => session.partialSign(sn0, signers[0][0]), ErrorCode.INVALID_NONCE);

  // 2. Failed partialSign (wrong key) ALSO unconditionally wipes & consumes SecNonce.
  expectErrCode(() => session.partialSign(sn1, signers[0][0]), ErrorCode.INVALID_NONCE);
  assert.equal(sn1.consumed, true);
  // Subsequent attempt with the RIGHT key must still fail with INVALID_NONCE!
  expectErrCode(() => session.partialSign(sn1, signers[1][0]), ErrorCode.INVALID_NONCE);

  // 3. Invalid non-SecretKey argument in partialSign still wipes & consumes SecNonce.
  const [snBadArg] = nonceGen(new Uint8Array(32).fill(0x53), pks[0]);
  assert.throws(() => session.partialSign(snBadArg, null), TypeError);
  assert.equal(snBadArg.consumed, true);
  expectErrCode(() => session.partialSign(snBadArg, signers[0][0]), ErrorCode.INVALID_NONCE);

  // 4. Explicit zeroize() and [Symbol.dispose]() consume SecNonce prior to signing.
  const [snZeroized] = nonceGen(new Uint8Array(32).fill(0x54), pks[0]);
  snZeroized.zeroize();
  assert.equal(snZeroized.consumed, true);
  expectErrCode(() => session.partialSign(snZeroized, signers[0][0]), ErrorCode.INVALID_NONCE);

  const [snDisposed] = nonceGen(new Uint8Array(32).fill(0x55), pks[0]);
  snDisposed[Symbol.dispose]();
  assert.equal(snDisposed.consumed, true);
  expectErrCode(() => session.partialSign(snDisposed, signers[0][0]), ErrorCode.INVALID_NONCE);
});

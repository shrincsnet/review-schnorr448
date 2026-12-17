import assert from 'node:assert/strict';
import test from 'node:test';
import util from 'node:util';

import {
  CHAIN_CODE_LEN,
  ChainCode,
  ChildIndex,
  EXTENDED_KEY_LEN,
  Element,
  ErrorCode,
  ExtendedPublicKey,
  ExtendedSecretKey,
  HARDENED_BIT,
  Keypair,
  PUBLIC_KEY_LEN,
  PublicKey,
  SECRET_KEY_LEN,
  SIGNATURE_LEN,
  Scalar,
  Schnorr448Error,
  SecretKey,
  Signature,
  TWEAK_LEN,
  Tweak,
  Xprv,
  Xpub,
  ctEq,
  deriveChildPublic,
  deriveChildSecret,
  derivePath,
  derivePathStr,
  masterFromSeed,
  sign,
  toExtendedPublic,
  verify,
  verifyRaw,
  zeroize,
} from '../src/index.js';

function decodeHex(hex, expectedLen) {
  const clean = hex.replace(/\s+/g, '');
  assert.equal(clean.length, expectedLen * 2);
  const out = new Uint8Array(expectedLen);
  for (let i = 0; i < expectedLen; i++) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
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

function deterministicSkBytes(mulStep, addBias, msb) {
  const out = new Uint8Array(56);
  for (let i = 0; i < 55; i++) {
    out[i] = (i * mulStep + addBias) & 0xff;
  }
  out[55] = msb;
  return out;
}

function addBytes56(a, b) {
  const out = new Uint8Array(56);
  let carry = 0;
  for (let i = 0; i < 56; i++) {
    const sum = a[i] + b[i] + carry;
    out[i] = sum & 0xff;
    carry = sum >>> 8;
  }
  assert.equal(carry, 0);
  return out;
}

function scalarLMinus1() {
  return decodeHex(
    'f24458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c ' +
      'ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f',
    56,
  );
}

function scalarL() {
  return decodeHex(
    'f34458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c ' +
      'ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f',
    56,
  );
}

function scalarLPlus1() {
  return decodeHex(
    'f44458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c ' +
      'ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f',
    56,
  );
}

function scalarPow446() {
  return decodeHex(
    '00000000 00000000 00000000 00000000 00000000 00000000 00000000 ' +
      '00000000 00000000 00000000 00000000 00000000 00000000 00000040',
    56,
  );
}

function fieldP() {
  return decodeHex(
    'ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ' +
      'feffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff',
    56,
  );
}

function fieldPPlus1() {
  return decodeHex(
    '00000000 00000000 00000000 00000000 00000000 00000000 00000000 ' +
      'ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff',
    56,
  );
}

function invalidElemNonCanonical() {
  return decodeHex(
    '8e24f838 059ee9fe f1e20912 6defe53d cd74ef9b 6304601c 6966099e ' +
      'ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff',
    56,
  );
}

function invalidElemNegativeLsb() {
  return decodeHex(
    '15141bd2 121837ef 71a0016b d11be757 507221c2 6542244f 23806f3f ' +
      'd3496b7d 4c368262 76f3bf5d eea2c60c 4fa4cec6 9946876d a497e795',
    56,
  );
}

function invalidElemNonSquare() {
  return decodeHex(
    '58ad4871 5c9a1025 69b68b88 362a4b06 45781f5a 19eb7e59 c6a4686f ' +
      'd0f0750f f42e3d7a f1ab38c2 9d69b670 f3125891 9c9fdbf6 093d06c0',
    56,
  );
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

test('matches_independent_python_rfc9496_bip32_schnorr_oracle', () => {
  const seed = Uint8Array.from({ length: 32 }, (_, i) => i);
  const master = Xprv.masterFromSeed(seed);
  const child = master.derivePathStr("m/44'/7");
  const childXpub = child.toExtendedPublic();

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
  const expectedSigDet = decodeHex(
    'd4d610a8f24f02cc78acf029128a09ee1422f9d1d3a2b6590c66557cb3691510' +
      'ca552332fb9b5162b7c16741f8854f6964aed4e41d98e2a42f76a6e7daf15ce1' +
      '51d888afd304d78bc110e2eef0831765685b495505db2a542507d273dc7358ed' +
      '7592a071ae280213a6adc2bf86e24300',
    112,
  );

  assert.deepEqual(child.secretKeyBytes(), expectedSk);
  assert.deepEqual(child.chainCode().toBytes(), expectedCc);
  assert.deepEqual(childXpub.publicKeyBytes(), expectedPk);
  assert.deepEqual(childXpub.chainCode().toBytes(), expectedCc);

  const sigHedged = child.signHedged(digest, new Uint8Array(32).fill(0xa5));
  const sigDet = child.signDeterministic(digest);
  const sigZeroAux = child.signHedged(digest, new Uint8Array(32));

  assert.deepEqual(sigHedged.toBytes(), expectedSigHedged);
  assert.deepEqual(sigDet.toBytes(), expectedSigDet);
  assert.ok(sigDet.equals(sigZeroAux));

  childXpub.verify(digest, sigHedged);
  childXpub.verify(digest, sigDet);
});

test('schnorr_determinism_hedging_and_keypair_roundtrip', () => {
  const sk = SecretKey.fromBytes(deterministicSkBytes(37, 13, 0x2a));
  const kp = Keypair.fromSecretKey(sk);
  assert.ok(kp.secretKey().equals(sk));
  assert.ok(kp.publicKey().equals(sk.publicKey()));

  const digest = fillPattern(32, 29, 7);
  const auxA = fillPattern(32, 17, 5);
  const auxB = fillPattern(32, 89, 23);

  const sDet1 = sign(sk, digest, null);
  const sDet2 = kp.signDeterministic(digest);
  const sZero = kp.signHedged(digest, new Uint8Array(32));
  assert.ok(sDet1.equals(sDet2));
  assert.ok(sDet1.equals(sZero));

  const sA1 = kp.signHedged(digest, auxA);
  const sA2 = sk.sign(digest, auxA);
  const sB = kp.signHedged(digest, auxB);
  assert.ok(sA1.equals(sA2));
  assert.ok(!sDet1.equals(sA1));
  assert.ok(!sDet1.equals(sB));
  assert.ok(!sA1.equals(sB));
  assert.notDeepEqual(sA1.rBytes(), sB.rBytes());

  for (const sig of [sDet1, sA1, sB]) {
    kp.verify(digest, sig);
    verify(kp.publicKey(), digest, sig);
    verifyRaw(kp.publicKey().toBytes(), digest, sig.toBytes());
  }
});

test('schnorr_boundary_keys_malleability_and_bit_flips', () => {
  const digest = fillPattern(32, 41, 9);
  const aux = fillPattern(32, 53, 11);

  // Invalid secret keys: 0, l, l + 1, 2^446, 0xFF..FF.
  for (const badSk of [
    new Uint8Array(56),
    scalarL(),
    scalarLPlus1(),
    scalarPow446(),
    new Uint8Array(56).fill(0xff),
  ]) {
    expectErrCode(() => SecretKey.fromBytes(badSk), ErrorCode.INVALID_SECRET_KEY);
  }

  // Valid boundary secret keys: 1 and l - 1.
  const oneBytes = new Uint8Array(56);
  oneBytes[0] = 1;
  for (const extremeSkBytes of [oneBytes, scalarLMinus1()]) {
    const sk = SecretKey.fromBytes(extremeSkBytes);
    const pk = sk.publicKey();
    const sigD = sk.signDeterministic(digest);
    const sigH = sk.signHedged(digest, aux);
    pk.verify(digest, sigD);
    pk.verify(digest, sigH);
  }

  const sk = SecretKey.fromBytes(deterministicSkBytes(71, 19, 0x2e));
  const pk = sk.publicKey();
  const otherPk = SecretKey.fromBytes(deterministicSkBytes(89, 47, 0x2c)).publicKey();
  const sig = sk.signHedged(digest, aux);

  // Invalid public keys: identity, >= p, negative LSB, non-square.
  const genNegLsb = Element.generator().toBytes();
  genNegLsb[0] |= 1;
  for (const badPk of [
    new Uint8Array(56),
    fieldP(),
    fieldPPlus1(),
    new Uint8Array(56).fill(0xff),
    invalidElemNonCanonical(),
    invalidElemNegativeLsb(),
    genNegLsb,
    invalidElemNonSquare(),
  ]) {
    expectErrCode(() => PublicKey.fromBytes(badPk), ErrorCode.INVALID_PUBLIC_KEY);
    expectErrCode(() => verifyRaw(badPk, digest, sig.toBytes()), ErrorCode.INVALID_PUBLIC_KEY);
  }

  // Non-canonical R encodings -> INVALID_SIGNATURE.
  const rNegLsb = sig.rBytes();
  rNegLsb[0] |= 1;
  for (const badR of [
    fieldP(),
    fieldPPlus1(),
    new Uint8Array(56).fill(0xff),
    invalidElemNonCanonical(),
    invalidElemNegativeLsb(),
    rNegLsb,
    invalidElemNonSquare(),
  ]) {
    expectErrCode(() => Signature.fromComponents(badR, sig.sBytes()), ErrorCode.INVALID_SIGNATURE);
    const raw = sig.toBytes();
    raw.set(badR, 0);
    expectErrCode(() => verifyRaw(pk.toBytes(), digest, raw), ErrorCode.INVALID_SIGNATURE);
  }

  // Non-canonical s encodings -> INVALID_SIGNATURE.
  const sPlusL = addBytes56(sig.sBytes(), scalarL());
  for (const badS of [
    scalarL(),
    scalarLPlus1(),
    sPlusL,
    scalarPow446(),
    new Uint8Array(56).fill(0xff),
  ]) {
    expectErrCode(() => Signature.fromComponents(sig.rBytes(), badS), ErrorCode.INVALID_SIGNATURE);
    const raw = sig.toBytes();
    raw.set(badS, 56);
    expectErrCode(() => verifyRaw(pk.toBytes(), digest, raw), ErrorCode.INVALID_SIGNATURE);
  }

  // Negated canonical s (-s mod l) constructs a valid Signature but fails verification.
  const negS = sig.sScalar().neg().toBytes();
  const negSSig = Signature.fromComponents(sig.rBytes(), negS);
  expectErrCode(() => pk.verify(digest, negSSig), ErrorCode.VERIFICATION_FAILED);
  expectErrCode(() => otherPk.verify(digest, sig), ErrorCode.VERIFICATION_FAILED);

  // Single-bit flips across pk, digest, R, and s.
  for (let i = 0; i < 56; i++) {
    const flippedPk = pk.toBytes();
    flippedPk[i] ^= 1 << (i & 7);
    let pkValid = true;
    try {
      PublicKey.fromBytes(flippedPk);
    } catch {
      pkValid = false;
    }
    expectErrCode(
      () => verifyRaw(flippedPk, digest, sig.toBytes()),
      pkValid ? ErrorCode.VERIFICATION_FAILED : ErrorCode.INVALID_PUBLIC_KEY,
    );
  }
  for (let i = 0; i < 32; i++) {
    const flippedDigest = digest.slice();
    flippedDigest[i] ^= 1 << (i & 7);
    expectErrCode(() => pk.verify(flippedDigest, sig), ErrorCode.VERIFICATION_FAILED);
  }
  for (let i = 0; i < 112; i++) {
    const flippedSig = sig.toBytes();
    flippedSig[i] ^= 1 << (i & 7);
    let sigValid = true;
    try {
      Signature.fromBytes(flippedSig);
    } catch {
      sigValid = false;
    }
    expectErrCode(
      () => verifyRaw(pk.toBytes(), digest, flippedSig),
      sigValid ? ErrorCode.VERIFICATION_FAILED : ErrorCode.INVALID_SIGNATURE,
    );
  }
});

test('bip32_seed_bounds_child_index_parsing_and_homomorphism', () => {
  const seed = fillPattern(128, 67, 13);
  for (const shortLen of [0, 1, 15]) {
    expectErrCode(() => masterFromSeed(seed.subarray(0, shortLen)), ErrorCode.INVALID_SEED);
  }

  const m16 = masterFromSeed(seed.subarray(0, 16));
  const m32 = masterFromSeed(seed.subarray(0, 32));
  const m64 = masterFromSeed(seed.subarray(0, 64));
  const m128 = masterFromSeed(seed.subarray(0, 128));
  assert.ok(!m16.equals(m32));
  assert.ok(!m32.equals(m64));
  assert.ok(!m64.equals(m128));

  // ChildIndex bounds, toString, and parse/fromString.
  expectErrCode(() => ChildIndex.normal(HARDENED_BIT), ErrorCode.INVALID_CHILD_INDEX);
  expectErrCode(() => ChildIndex.hardened(HARDENED_BIT), ErrorCode.INVALID_CHILD_INDEX);

  const h44 = ChildIndex.hardened(44);
  assert.equal(h44.isHardened(), true);
  assert.equal(h44.isNormal(), false);
  assert.equal(h44.index(), 44);
  assert.equal(h44.toRaw(), ((HARDENED_BIT | 44) >>> 0));
  assert.equal(h44.toString(), "44'");
  assert.ok(ChildIndex.parse("44'").equals(h44));
  assert.ok(ChildIndex.fromString('44h').equals(h44));
  assert.ok(ChildIndex.parse('44H').equals(h44));

  const n7 = ChildIndex.normal(7);
  assert.equal(n7.isNormal(), true);
  assert.equal(n7.isHardened(), false);
  assert.equal(n7.index(), 7);
  assert.equal(n7.toString(), '7');
  assert.ok(ChildIndex.parse('7').equals(n7));

  for (const badIdx of ['', "'", 'h', '+7', '-1', '2147483648', "2147483648'", '44x']) {
    expectErrCode(() => ChildIndex.parse(badIdx), ErrorCode.INVALID_CHILD_INDEX);
  }

  // Multi-level path homomorphism: m / 44' / 0' / 0' / 0 / 7 / 42.
  const acctXprv = m64.derivePathStr("m/44'/0'/0'");
  const acctXprvIter = derivePath(m64, [HARDENED_BIT | 44, HARDENED_BIT, HARDENED_BIT]);
  assert.ok(acctXprv.equals(acctXprvIter));
  assert.ok(m64.derivePathStr('m').equals(m64));

  const acctXpub = toExtendedPublic(acctXprv);
  assert.ok(acctXpub instanceof Xpub);
  assert.ok(acctXpub.derivePathStr('M').equals(acctXpub));
  expectErrCode(
    () => deriveChildPublic(acctXpub, HARDENED_BIT),
    ErrorCode.HARDENED_PUBLIC_DERIVATION,
  );
  expectErrCode(
    () => acctXpub.derivePathStr("0'/7"),
    ErrorCode.HARDENED_PUBLIC_DERIVATION,
  );

  for (const badPath of ['', 'm/', 'M/', 'm//0', '0/7/', '/0/7']) {
    expectErrCode(() => acctXprv.derivePathStr(badPath), ErrorCode.INVALID_CHILD_INDEX);
    expectErrCode(() => acctXpub.derivePathStr(badPath), ErrorCode.INVALID_CHILD_INDEX);
  }

  const leafXprv1 = acctXprv.derivePathStr('0/7/42');
  const leafXprv2 = derivePathStr(m64, "m/44'/0'/0'/0/7/42");
  const leafXpub1 = acctXpub.derivePathStr('0/7/42');
  const leafXpub2 = acctXpub.derivePathStr('M/0/7/42');
  const leafXpub3 = acctXpub.derivePath([0, 7, 42]);

  assert.ok(leafXprv1.equals(leafXprv2));
  assert.ok(leafXprv1.toExtendedPublic().equals(leafXpub1));
  assert.ok(leafXpub1.equals(leafXpub2));
  assert.ok(leafXpub1.equals(leafXpub3));

  // Highest normal index (0x7FFFFFFF) matches across secret and public derivation.
  const maxNorm = HARDENED_BIT - 1;
  const maxPrv = deriveChildSecret(acctXprv, maxNorm);
  const maxPub = deriveChildPublic(acctXpub, maxNorm);
  assert.ok(maxPrv.toExtendedPublic().equals(maxPub));
});

test('homomorphic_tweaking_and_cancellation', () => {
  const sk = SecretKey.fromBytes(deterministicSkBytes(43, 17, 0x2d));
  const pk = sk.publicKey();

  // Zero tweak is a no-op.
  const zeroTweak = Tweak.zero();
  assert.ok(sk.tweakAdd(zeroTweak).equals(sk));
  assert.ok(pk.tweakAdd(zeroTweak).equals(pk));

  // Wide-reduced non-zero tweak preserves homomorphism and signs/verifies.
  const wide = fillPattern(112, 73, 19);
  const tweak = Tweak.fromWideBytes(wide);
  const tweakedSk = sk.tweakAdd(tweak);
  const tweakedPk = pk.tweakAdd(tweak);
  assert.ok(tweakedSk.publicKey().equals(tweakedPk));

  const digest = fillPattern(32, 19, 3);
  const sig = tweakedSk.signDeterministic(digest);
  tweakedPk.verify(digest, sig);

  // Tweak cancellation: tweak = -sk mod l -> DERIVATION_FAILED.
  const cancelTweak = Tweak.fromScalar(sk.toScalar().neg());
  expectErrCode(() => sk.tweakAdd(cancelTweak), ErrorCode.DERIVATION_FAILED);
  expectErrCode(() => pk.tweakAdd(cancelTweak), ErrorCode.DERIVATION_FAILED);

  // Non-canonical tweak (>= l) -> INVALID_TWEAK.
  expectErrCode(() => Tweak.fromBytes(scalarL()), ErrorCode.INVALID_TWEAK);
});

test('decaf448_scalar_and_element_group_laws', () => {
  const a = Scalar.fromWideBytes(fillPattern(112, 31, 7));
  const b = Scalar.fromWideBytes(fillPattern(112, 59, 13));
  const g = Element.generator();
  const id = Element.identity();

  assert.equal(id.isIdentity(), true);
  assert.equal(g.isIdentity(), false);
  expectErrCode(() => PublicKey.fromElement(id), ErrorCode.INVALID_PUBLIC_KEY);
  assert.ok(PublicKey.fromElement(g).toElement().equals(g));

  assert.ok(Element.scalarMulBase(Scalar.zero()).equals(id));
  assert.ok(Element.scalarMulBase(Scalar.one()).equals(g));

  const ag = Element.scalarMulBase(a);
  const bg = Element.scalarMulBase(b);
  assert.ok(Element.scalarMulBase(a.add(b)).equals(ag.add(bg)));
  assert.ok(Element.scalarMulBase(a.sub(b)).equals(ag.sub(bg)));
  assert.ok(Element.scalarMulBase(a.neg()).equals(ag.neg()));
  assert.ok(Element.scalarMulBase(a.mul(b)).equals(bg.scalarMul(a)));

  const lm1 = Scalar.fromBytes(scalarLMinus1());
  assert.equal(lm1.add(Scalar.one()).isZero(), true);
});

test('serialization_hex_formatting_and_secret_redaction', () => {
  const seed = fillPattern(32, 97, 29);
  const xprv = ExtendedSecretKey.masterFromSeed(seed);
  const xpub = xprv.toExtendedPublic();
  const sk = xprv.secretKey();
  const pk = xpub.publicKey();
  const cc = xpub.chainCode();
  const kp = sk.keypair();
  const sig = sk.signDeterministic(new Uint8Array(32).fill(0x55));
  const tweak = Tweak.fromScalar(Scalar.one());
  const scalar = sk.toScalar();

  // Both toString() and Node util.inspect() on secret-bearing types MUST redact secrets.
  assert.equal(scalar.toString(), 'Scalar([REDACTED])');
  assert.equal(util.inspect(scalar), 'Scalar([REDACTED])');
  assert.equal(sk.toString(), 'SecretKey([REDACTED])');
  assert.equal(util.inspect(sk), 'SecretKey([REDACTED])');
  assert.equal(tweak.toString(), 'Tweak([REDACTED])');
  assert.equal(util.inspect(tweak), 'Tweak([REDACTED])');
  assert.equal(xprv.toString(), 'ExtendedSecretKey([REDACTED])');
  assert.equal(util.inspect(xprv), 'ExtendedSecretKey([REDACTED])');
  assert.ok(kp.toString().includes('SecretKey([REDACTED])'));
  assert.ok(util.inspect(kp).includes('SecretKey([REDACTED])'));

  // Public hex round-trips.
  const pkHex = pk.toString();
  const pkUpper = pk.toUpperHex();
  assert.equal(pkHex.length, PUBLIC_KEY_LEN * 2);
  assert.ok(PublicKey.fromHex(pkHex).equals(pk));
  assert.ok(PublicKey.fromHex(pkUpper).equals(pk));

  const sigHex = sig.toString();
  const sigUpper = sig.toUpperHex();
  assert.equal(sigHex.length, SIGNATURE_LEN * 2);
  assert.ok(Signature.fromHex(sigHex).equals(sig));
  assert.ok(Signature.fromHex(sigUpper).equals(sig));

  const ccHex = cc.toString();
  assert.equal(ccHex.length, CHAIN_CODE_LEN * 2);
  assert.ok(ChainCode.fromHex(ccHex).equals(cc));

  const xpubHex = xpub.toString();
  const xpubUpper = xpub.toUpperHex();
  assert.equal(xpubHex.length, EXTENDED_KEY_LEN * 2);
  assert.ok(ExtendedPublicKey.fromHex(xpubHex).equals(xpub));
  assert.ok(ExtendedPublicKey.fromHex(xpubUpper).equals(xpub));

  // Byte slice round-trips and wrong-length errors.
  assert.ok(SecretKey.fromBytes(sk.toBytes()).equals(sk));
  assert.ok(ExtendedSecretKey.fromBytes(xprv.toBytes()).equals(xprv));
  assert.ok(ExtendedPublicKey.fromBytes(xpub.toBytes()).equals(xpub));
  assert.ok(Signature.fromBytes(sig.toBytes()).equals(sig));

  expectErrCode(() => SecretKey.fromBytes(new Uint8Array(55).fill(1)), ErrorCode.INVALID_LENGTH, {
    expected: SECRET_KEY_LEN,
    actual: 55,
  });
  expectErrCode(() => PublicKey.fromBytes(new Uint8Array(57).fill(1)), ErrorCode.INVALID_LENGTH, {
    expected: PUBLIC_KEY_LEN,
    actual: 57,
  });
  expectErrCode(() => Signature.fromBytes(new Uint8Array(111)), ErrorCode.INVALID_LENGTH, {
    expected: SIGNATURE_LEN,
    actual: 111,
  });
  expectErrCode(() => Tweak.fromBytes(new Uint8Array(10)), ErrorCode.INVALID_LENGTH, {
    expected: TWEAK_LEN,
    actual: 10,
  });
  expectErrCode(() => PublicKey.fromHex('deadbeef'), ErrorCode.INVALID_HEX);
  expectErrCode(() => SecretKey.fromHex('zz'.repeat(SECRET_KEY_LEN)), ErrorCode.INVALID_HEX);

  // Explicit zeroize, ctEq, and Symbol.dispose checks.
  const secretBuf = new Uint8Array(64).fill(0xaa);
  assert.equal(ctEq(secretBuf, new Uint8Array(64).fill(0xaa)), true);
  assert.equal(ctEq(secretBuf, new Uint8Array(64).fill(0xab)), false);
  zeroize(secretBuf);
  assert.deepEqual(secretBuf, new Uint8Array(64));
  zeroize(new Uint8Array(0));

  const skDispose = sk.clone();
  skDispose[Symbol.dispose]();
  assert.deepEqual(skDispose.toBytes(), new Uint8Array(56));
});

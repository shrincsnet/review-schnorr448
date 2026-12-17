import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  AggNonce,
  Element,
  ErrorCode,
  PubNonce,
  PublicKey,
  Scalar,
  Schnorr448Error,
  Signature,
} from '../src/index.js';

const RFC9496_PATH = fileURLToPath(
  new URL('../../rust/schnorr448/tests/rfc9496.txt', import.meta.url),
);
const RFC9496_TEXT = fs.readFileSync(RFC9496_PATH, 'utf8');

function vectors(section, expectedCount) {
  const rows = [];
  for (const rawLine of RFC9496_TEXT.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const spaceIdx = line.indexOf(' ');
    assert.ok(spaceIdx > 0);
    const label = line.slice(0, spaceIdx);
    const hex = line.slice(spaceIdx + 1);
    if (label === section) {
      assert.equal(hex.length, 112);
      const bytes = new Uint8Array(56);
      for (let i = 0; i < 56; i++) {
        bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
      }
      rows.push(bytes);
    }
  }
  assert.equal(rows.length, expectedCount);
  return rows;
}

function nonceEncodings(pointBytes) {
  const g = Element.generator().toBytes();
  const first = new Uint8Array(112);
  first.set(pointBytes, 0);
  first.set(g, 56);
  const second = new Uint8Array(112);
  second.set(g, 0);
  second.set(pointBytes, 56);
  return [first, second];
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

test('b1_multiples_of_the_generator_and_identity_rules', () => {
  const g = Element.generator();
  let sum = Element.identity();
  const b1 = vectors('B.1', 16);

  for (let i = 0; i < b1.length; i++) {
    const bytes = b1[i];
    const point = Element.fromBytes(bytes);
    const scalarBytes = new Uint8Array(56);
    scalarBytes[0] = i;
    const multiple = Element.scalarMulBase(Scalar.fromBytes(scalarBytes));

    assert.ok(point.equals(sum));
    assert.deepEqual(multiple.toBytes(), bytes);
    assert.equal(point.isIdentity(), i === 0);

    if (i === 0) {
      expectErrCode(() => PublicKey.fromBytes(bytes), ErrorCode.INVALID_PUBLIC_KEY);
    } else {
      assert.deepEqual(PublicKey.fromBytes(bytes).toBytes(), bytes);
    }

    for (const pair of nonceEncodings(bytes)) {
      assert.deepEqual(AggNonce.fromBytes(pair).toBytes(), pair);
      if (i === 0) {
        expectErrCode(() => PubNonce.fromBytes(pair), ErrorCode.INVALID_NONCE);
      } else {
        assert.deepEqual(PubNonce.fromBytes(pair).toBytes(), pair);
      }
    }

    sum = sum.add(g);
  }
});

test('b2_invalid_encodings_in_each_protocol_role', () => {
  const zero56 = new Uint8Array(56);
  for (const bad of vectors('B.2', 21)) {
    expectErrCode(() => Element.fromBytes(bad), ErrorCode.INVALID_ELEMENT);
    expectErrCode(() => PublicKey.fromBytes(bad), ErrorCode.INVALID_PUBLIC_KEY);
    expectErrCode(() => Signature.fromComponents(bad, zero56), ErrorCode.INVALID_SIGNATURE);
    for (const pair of nonceEncodings(bad)) {
      expectErrCode(() => PubNonce.fromBytes(pair), ErrorCode.INVALID_NONCE);
      expectErrCode(() => AggNonce.fromBytes(pair), ErrorCode.INVALID_NONCE);
    }
  }
});

test('b3_encoded_outputs_round_trip_through_group_operations', () => {
  const g = Element.generator();
  const one = Scalar.one();
  for (const bytes of vectors('B.3', 7)) {
    const point = Element.fromBytes(bytes);
    assert.deepEqual(point.add(g).sub(g).toBytes(), bytes);
    assert.deepEqual(point.scalarMul(one).toBytes(), bytes);
    assert.deepEqual(PublicKey.fromBytes(bytes).toBytes(), bytes);
  }
});

test('decaf_requires_exactly_56_bytes', () => {
  const base = new Uint8Array(112);
  for (const length of [0, 32, 55, 57, 112]) {
    const input = base.subarray(0, length);
    const details = { expected: 56, actual: length };
    expectErrCode(() => Element.fromBytes(input), ErrorCode.INVALID_LENGTH, details);
    expectErrCode(() => Scalar.fromBytes(input), ErrorCode.INVALID_LENGTH, details);
    expectErrCode(() => PublicKey.fromBytes(input), ErrorCode.INVALID_LENGTH, details);
  }
});

"""RFC 9496 Appendix B encodings through the safe Python API and linked C ABI.

Ported from ``rust/schnorr448/tests/rfc9496.rs``.
"""

from __future__ import annotations

from pathlib import Path
from typing import List, Tuple
import unittest

from schnorr448 import (
    AggNonce,
    Element,
    InvalidElementError,
    InvalidLengthError,
    InvalidNonceError,
    InvalidPublicKeyError,
    InvalidSignatureError,
    PubNonce,
    PublicKey,
    Scalar,
    Signature,
)

def _resolve_vectors_path() -> Path:
    local = Path(__file__).resolve().parent / "fixtures" / "rfc9496.txt"
    if local.is_file():
        return local
    return (
        Path(__file__).resolve().parents[2]
        / "rust"
        / "schnorr448"
        / "tests"
        / "rfc9496.txt"
    )


_VECTORS_PATH = _resolve_vectors_path()


def _vectors(section: str, count: int) -> List[bytes]:
    rows: List[bytes] = []
    for line in _VECTORS_PATH.read_text(encoding="ascii").splitlines():
        label, hex_str = line.split(" ", 1)
        if label == section:
            assert len(hex_str) == 112
            rows.append(bytes.fromhex(hex_str))
    assert len(rows) == count
    return rows


def _nonce_encodings(point: bytes) -> Tuple[bytes, bytes]:
    g = Element.generator().to_bytes()
    return (point + g, g + point)


class TestRfc9496(unittest.TestCase):
    def test_b1_multiples_of_the_generator_and_identity_rules(self) -> None:
        g = Element.generator()
        total = Element.identity()
        for i, raw in enumerate(_vectors("B.1", 16)):
            point = Element.from_bytes(raw)
            scalar_bytes = bytearray(56)
            scalar_bytes[0] = i
            with Scalar.from_bytes(scalar_bytes) as s:
                multiple = Element.scalar_mul_base(s)
            self.assertEqual(point, total)
            self.assertEqual(multiple.to_bytes(), raw)
            self.assertEqual(point.is_identity(), i == 0)

            if i == 0:
                with self.assertRaises(InvalidPublicKeyError):
                    PublicKey.from_bytes(raw)
            else:
                self.assertEqual(PublicKey.from_bytes(raw).to_bytes(), raw)

            for pair in _nonce_encodings(raw):
                self.assertEqual(AggNonce.from_bytes(pair).to_bytes(), pair)
                if i == 0:
                    with self.assertRaises(InvalidNonceError):
                        PubNonce.from_bytes(pair)
                else:
                    self.assertEqual(PubNonce.from_bytes(pair).to_bytes(), pair)

            total = total + g

    def test_b2_invalid_encodings_in_each_protocol_role(self) -> None:
        for bad in _vectors("B.2", 21):
            with self.assertRaises(InvalidElementError):
                Element.from_bytes(bad)
            with self.assertRaises(InvalidPublicKeyError):
                PublicKey.from_bytes(bad)
            with self.assertRaises(InvalidSignatureError):
                Signature.from_components(bad, bytes(56))
            for pair in _nonce_encodings(bad):
                with self.assertRaises(InvalidNonceError):
                    PubNonce.from_bytes(pair)
                with self.assertRaises(InvalidNonceError):
                    AggNonce.from_bytes(pair)

    def test_b3_encoded_outputs_round_trip_through_group_operations(self) -> None:
        g = Element.generator()
        one = Scalar.one()
        for raw in _vectors("B.3", 7):
            point = Element.from_bytes(raw)
            self.assertEqual(((point + g) - g).to_bytes(), raw)
            self.assertEqual((point * one).to_bytes(), raw)
            self.assertEqual((one * point).to_bytes(), raw)
            self.assertEqual(PublicKey.from_bytes(raw).to_bytes(), raw)

    def test_decaf_requires_exactly_56_bytes(self) -> None:
        for length in (0, 32, 55, 57, 112):
            data = bytes(length)
            for cls in (Element, Scalar, PublicKey):
                with self.assertRaises(InvalidLengthError) as ctx:
                    cls.from_bytes(data)
                self.assertEqual(ctx.exception.expected, 56)
                self.assertEqual(ctx.exception.actual, length)


if __name__ == "__main__":
    unittest.main()

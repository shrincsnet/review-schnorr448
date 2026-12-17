"""Comprehensive Schnorr, BIP-32, Decaf448, and zeroization integration tests.

Ported from ``rust/schnorr448/tests/schnorr_bip32.rs``.
"""

from __future__ import annotations

import copy
import gc
import unittest

from schnorr448 import (
    CHAIN_CODE_LEN,
    EXTENDED_KEY_LEN,
    HARDENED_BIT,
    PUBLIC_KEY_LEN,
    SECRET_KEY_LEN,
    SIGNATURE_LEN,
    TWEAK_LEN,
    ChainCode,
    ChildIndex,
    DerivationFailedError,
    Element,
    ExtendedPublicKey,
    ExtendedSecretKey,
    HardenedPublicDerivationError,
    InvalidChildIndexError,
    InvalidHexError,
    InvalidLengthError,
    InvalidPublicKeyError,
    InvalidSecretKeyError,
    InvalidSeedError,
    InvalidSignatureError,
    InvalidTweakError,
    Keypair,
    PublicKey,
    Scalar,
    SecretKey,
    Signature,
    Tweak,
    VerificationFailedError,
    Xprv,
    Xpub,
    derive_child_public,
    derive_child_secret,
    derive_path,
    derive_path_str,
    master_from_seed,
    sign,
    to_extended_public,
    verify,
    verify_raw,
    zeroize,
)


def _decode_hex(hex_str: str, length: int) -> bytes:
    clean = "".join(hex_str.split())
    assert len(clean) == length * 2
    return bytes.fromhex(clean)


def _fill_pattern(length: int, mul: int, bias: int) -> bytes:
    return bytes(((i * mul + bias) & 0xFF) for i in range(length))


def _deterministic_sk_bytes(mul_step: int, add_bias: int, msb: int) -> bytes:
    out = bytearray(56)
    for i in range(55):
        out[i] = (i * mul_step + add_bias) & 0xFF
    out[55] = msb
    return bytes(out)


def _add_bytes_56(a: bytes, b: bytes) -> bytes:
    out = bytearray(56)
    carry = 0
    for i in range(56):
        total = a[i] + b[i] + carry
        out[i] = total & 0xFF
        carry = total >> 8
    assert carry == 0
    return bytes(out)


def _scalar_l_minus_1() -> bytes:
    return _decode_hex(
        "f24458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c "
        "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f",
        56,
    )


def _scalar_l() -> bytes:
    return _decode_hex(
        "f34458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c "
        "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f",
        56,
    )


def _scalar_l_plus_1() -> bytes:
    return _decode_hex(
        "f44458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c "
        "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f",
        56,
    )


def _scalar_pow446() -> bytes:
    return _decode_hex(
        "00000000 00000000 00000000 00000000 00000000 00000000 00000000 "
        "00000000 00000000 00000000 00000000 00000000 00000000 00000040",
        56,
    )


def _field_p() -> bytes:
    return _decode_hex(
        "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff "
        "feffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
        56,
    )


def _field_p_plus_1() -> bytes:
    return _decode_hex(
        "00000000 00000000 00000000 00000000 00000000 00000000 00000000 "
        "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
        56,
    )


def _invalid_elem_non_canonical() -> bytes:
    return _decode_hex(
        "8e24f838 059ee9fe f1e20912 6defe53d cd74ef9b 6304601c 6966099e "
        "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
        56,
    )


def _invalid_elem_negative_lsb() -> bytes:
    return _decode_hex(
        "15141bd2 121837ef 71a0016b d11be757 507221c2 6542244f 23806f3f "
        "d3496b7d 4c368262 76f3bf5d eea2c60c 4fa4cec6 9946876d a497e795",
        56,
    )


def _invalid_elem_non_square() -> bytes:
    return _decode_hex(
        "58ad4871 5c9a1025 69b68b88 362a4b06 45781f5a 19eb7e59 c6a4686f "
        "d0f0750f f42e3d7a f1ab38c2 9d69b670 f3125891 9c9fdbf6 093d06c0",
        56,
    )


class TestSchnorrBip32(unittest.TestCase):
    def test_matches_independent_python_rfc9496_bip32_schnorr_oracle(self) -> None:
        seed = bytes(range(32))
        master = Xprv.master_from_seed(seed)
        child = master.derive_path_str("m/44'/7")
        child_xpub = child.to_extended_public()

        expected_sk = _decode_hex(
            "690daa824dd6feec608b2c83bdadefc0999b06404e277dbe40779049b3f1e373"
            "5f922bef6e4042d7971eaf875f6941afdd179151c6738925",
            56,
        )
        expected_pk = _decode_hex(
            "2cae703a07e5630f22ea37dfc7faf0198cdb88c6e780a088b47b173dbef35546"
            "1ec210a275b7e4739a66c3ec41e7a89ee77879e7feca17c5",
            56,
        )
        expected_cc = _decode_hex(
            "54f4dfd4ea5b8fb1af315694ed01a41ebb14760e1cc748a73197b385ab061c65",
            32,
        )
        digest = _decode_hex(
            "6a946b351b37bd7b8ca6800318de5ae6a5a21372fc93c83814b38467590fbff8",
            32,
        )
        expected_sig_hedged = _decode_hex(
            "7eef5118ce5fabfbdb190620de236b4f5a4b8dc0119020ae929696caad127c6e"
            "973062ffb1f7bdbf4e357ea40bf8b884603e5f071215eeb0669dd619ce8179a9"
            "b638c7f7c5942be857348eb1e7a0bbdf28bf8823647763bf98a01ea7ecbe5580"
            "6a8236791fbeee2defd0f8b44934111a",
            112,
        )
        expected_sig_det = _decode_hex(
            "d4d610a8f24f02cc78acf029128a09ee1422f9d1d3a2b6590c66557cb3691510"
            "ca552332fb9b5162b7c16741f8854f6964aed4e41d98e2a42f76a6e7daf15ce1"
            "51d888afd304d78bc110e2eef0831765685b495505db2a542507d273dc7358ed"
            "7592a071ae280213a6adc2bf86e24300",
            112,
        )

        self.assertEqual(child.secret_key_bytes(), expected_sk)
        self.assertEqual(child.chain_code().to_bytes(), expected_cc)
        self.assertEqual(child_xpub.public_key_bytes(), expected_pk)
        self.assertEqual(child_xpub.chain_code().to_bytes(), expected_cc)

        sig_hedged = child.sign_hedged(digest, bytes([0xA5]) * 32)
        sig_det = child.sign_deterministic(digest)
        sig_zero_aux = child.sign_hedged(digest, bytes(32))

        self.assertEqual(sig_hedged.to_bytes(), expected_sig_hedged)
        self.assertEqual(sig_det.to_bytes(), expected_sig_det)
        self.assertEqual(sig_det, sig_zero_aux)

        child_xpub.verify(digest, sig_hedged)
        child_xpub.verify(digest, sig_det)

    def test_schnorr_determinism_hedging_and_keypair_roundtrip(self) -> None:
        sk = SecretKey.from_bytes(_deterministic_sk_bytes(37, 13, 0x2A))
        kp = Keypair.from_secret_key(sk)
        self.assertEqual(kp.secret_key(), sk)
        self.assertEqual(kp.public_key(), sk.public_key())

        digest = _fill_pattern(32, 29, 7)
        aux_a = _fill_pattern(32, 17, 5)
        aux_b = _fill_pattern(32, 89, 23)

        s_det_1 = sign(sk, digest, None)
        s_det_2 = kp.sign_deterministic(digest)
        s_zero = kp.sign_hedged(digest, bytes(32))
        self.assertEqual(s_det_1, s_det_2)
        self.assertEqual(s_det_1, s_zero)

        s_a1 = kp.sign_hedged(digest, aux_a)
        s_a2 = sk.sign(digest, aux_a)
        s_b = kp.sign_hedged(digest, aux_b)
        self.assertEqual(s_a1, s_a2)
        self.assertNotEqual(s_det_1, s_a1)
        self.assertNotEqual(s_det_1, s_b)
        self.assertNotEqual(s_a1, s_b)
        self.assertNotEqual(s_a1.r_bytes(), s_b.r_bytes())

        for sig in (s_det_1, s_a1, s_b):
            kp.verify(digest, sig)
            verify(kp.public_key(), digest, sig)
            verify_raw(kp.public_key().to_bytes(), digest, sig.to_bytes())

    def test_schnorr_boundary_keys_malleability_and_bit_flips(self) -> None:
        digest = _fill_pattern(32, 41, 9)
        aux = _fill_pattern(32, 53, 11)

        # Invalid secret keys: 0, l, l + 1, 2^446, 0xFF..FF.
        for bad_sk in (
            bytes(56),
            _scalar_l(),
            _scalar_l_plus_1(),
            _scalar_pow446(),
            bytes([0xFF]) * 56,
        ):
            with self.assertRaises(InvalidSecretKeyError):
                SecretKey.from_bytes(bad_sk)

        # Valid boundary secret keys: 1 and l - 1.
        one_bytes = bytearray(56)
        one_bytes[0] = 1
        for extreme_sk_bytes in (bytes(one_bytes), _scalar_l_minus_1()):
            sk = SecretKey.from_bytes(extreme_sk_bytes)
            pk = sk.public_key()
            sig_d = sk.sign_deterministic(digest)
            sig_h = sk.sign_hedged(digest, aux)
            pk.verify(digest, sig_d)
            pk.verify(digest, sig_h)

        sk = SecretKey.from_bytes(_deterministic_sk_bytes(71, 19, 0x2E))
        pk = sk.public_key()
        other_pk = SecretKey.from_bytes(_deterministic_sk_bytes(89, 47, 0x2C)).public_key()
        sig = sk.sign_hedged(digest, aux)

        # Invalid public keys: identity, >= p, negative LSB, non-square.
        gen_neg_lsb = bytearray(Element.generator().to_bytes())
        gen_neg_lsb[0] |= 1
        for bad_pk in (
            bytes(56),
            _field_p(),
            _field_p_plus_1(),
            bytes([0xFF]) * 56,
            _invalid_elem_non_canonical(),
            _invalid_elem_negative_lsb(),
            bytes(gen_neg_lsb),
            _invalid_elem_non_square(),
        ):
            with self.assertRaises(InvalidPublicKeyError):
                PublicKey.from_bytes(bad_pk)
            with self.assertRaises(InvalidPublicKeyError):
                verify_raw(bad_pk, digest, sig.to_bytes())

        # Non-canonical R encodings -> InvalidSignatureError.
        r_neg_lsb = bytearray(sig.r_bytes())
        r_neg_lsb[0] |= 1
        for bad_r in (
            _field_p(),
            _field_p_plus_1(),
            bytes([0xFF]) * 56,
            _invalid_elem_non_canonical(),
            _invalid_elem_negative_lsb(),
            bytes(r_neg_lsb),
            _invalid_elem_non_square(),
        ):
            with self.assertRaises(InvalidSignatureError):
                Signature.from_components(bad_r, sig.s_bytes())
            raw = bytearray(sig.to_bytes())
            raw[:56] = bad_r
            with self.assertRaises(InvalidSignatureError):
                verify_raw(pk.to_bytes(), digest, raw)

        # Non-canonical s encodings -> InvalidSignatureError.
        s_plus_l = _add_bytes_56(sig.s_bytes(), _scalar_l())
        for bad_s in (
            _scalar_l(),
            _scalar_l_plus_1(),
            s_plus_l,
            _scalar_pow446(),
            bytes([0xFF]) * 56,
        ):
            with self.assertRaises(InvalidSignatureError):
                Signature.from_components(sig.r_bytes(), bad_s)
            raw = bytearray(sig.to_bytes())
            raw[56:] = bad_s
            with self.assertRaises(InvalidSignatureError):
                verify_raw(pk.to_bytes(), digest, raw)

        # Negated canonical s (-s mod l) is syntactically valid but fails verification.
        neg_s = (-sig.s_scalar()).to_bytes()
        neg_s_sig = Signature.from_components(sig.r_bytes(), neg_s)
        with self.assertRaises(VerificationFailedError):
            pk.verify(digest, neg_s_sig)
        with self.assertRaises(VerificationFailedError):
            other_pk.verify(digest, sig)

        # Single-bit flips across pk, digest, R, and s.
        for i in range(56):
            flipped_pk = bytearray(pk.to_bytes())
            flipped_pk[i] ^= 1 << (i & 7)
            try:
                PublicKey.from_bytes(flipped_pk)
                expected_err = VerificationFailedError
            except InvalidPublicKeyError:
                expected_err = InvalidPublicKeyError
            with self.assertRaises(expected_err):
                verify_raw(flipped_pk, digest, sig.to_bytes())

        for i in range(32):
            flipped_digest = bytearray(digest)
            flipped_digest[i] ^= 1 << (i & 7)
            with self.assertRaises(VerificationFailedError):
                pk.verify(flipped_digest, sig)

        for i in range(112):
            flipped_sig = bytearray(sig.to_bytes())
            flipped_sig[i] ^= 1 << (i & 7)
            try:
                Signature.from_bytes(flipped_sig)
                expected_sig_err = VerificationFailedError
            except InvalidSignatureError:
                expected_sig_err = InvalidSignatureError
            with self.assertRaises(expected_sig_err):
                verify_raw(pk.to_bytes(), digest, flipped_sig)

    def test_bip32_seed_bounds_child_index_parsing_and_homomorphism(self) -> None:
        seed = _fill_pattern(128, 67, 13)
        for short_len in (0, 1, 15):
            with self.assertRaises(InvalidSeedError):
                master_from_seed(seed[:short_len])

        m16 = master_from_seed(seed[:16])
        m32 = master_from_seed(seed[:32])
        m64 = master_from_seed(seed[:64])
        m128 = master_from_seed(seed[:128])
        self.assertNotEqual(m16, m32)
        self.assertNotEqual(m32, m64)
        self.assertNotEqual(m64, m128)

        # ChildIndex bounds, str, and parse/from_str.
        with self.assertRaises(InvalidChildIndexError):
            ChildIndex.normal(HARDENED_BIT)
        with self.assertRaises(InvalidChildIndexError):
            ChildIndex.hardened(HARDENED_BIT)

        h44 = ChildIndex.hardened(44)
        self.assertTrue(h44.is_hardened())
        self.assertFalse(h44.is_normal())
        self.assertEqual(h44.index(), 44)
        self.assertEqual(h44.to_raw(), HARDENED_BIT | 44)
        self.assertEqual(str(h44), "44'")
        self.assertEqual(ChildIndex.parse("44'"), h44)
        self.assertEqual(ChildIndex.from_str("44h"), h44)
        self.assertEqual(ChildIndex.parse("44H"), h44)

        n7 = ChildIndex.normal(7)
        self.assertTrue(n7.is_normal())
        self.assertFalse(n7.is_hardened())
        self.assertEqual(n7.index(), 7)
        self.assertEqual(str(n7), "7")
        self.assertEqual(ChildIndex.parse("7"), n7)

        for bad_idx in ("", "'", "h", "+7", "-1", "2147483648", "2147483648'", "44x", "²"):
            with self.assertRaises(InvalidChildIndexError):
                ChildIndex.parse(bad_idx)

        # Multi-level path homomorphism: m / 44' / 0' / 0' / 0 / 7 / 42.
        acct_xprv = m64.derive_path_str("m/44'/0'/0'")
        acct_xprv_iter = derive_path(
            m64, [HARDENED_BIT | 44, HARDENED_BIT, HARDENED_BIT]
        )
        self.assertEqual(acct_xprv, acct_xprv_iter)
        self.assertEqual(derive_path_str(m64, "m"), m64)

        acct_xpub: Xpub = to_extended_public(acct_xprv)
        self.assertEqual(derive_path_str(acct_xpub, "M"), acct_xpub)
        with self.assertRaises(HardenedPublicDerivationError):
            derive_child_public(acct_xpub, HARDENED_BIT)
        with self.assertRaises(HardenedPublicDerivationError):
            acct_xpub.derive_path_str("0'/7")

        for bad_path in ("", "m/", "M/", "m//0", "0/7/", "/0/7"):
            with self.assertRaises(InvalidChildIndexError):
                acct_xprv.derive_path_str(bad_path)
            with self.assertRaises(InvalidChildIndexError):
                acct_xpub.derive_path_str(bad_path)

        leaf_xprv_1 = acct_xprv.derive_path_str("0/7/42")
        leaf_xprv_2 = m64.derive_path_str("m/44'/0'/0'/0/7/42")
        leaf_xpub_1 = acct_xpub.derive_path_str("0/7/42")
        leaf_xpub_2 = acct_xpub.derive_path_str("M/0/7/42")
        leaf_xpub_3 = acct_xpub.derive_path([0, 7, 42])

        self.assertEqual(leaf_xprv_1, leaf_xprv_2)
        self.assertEqual(leaf_xprv_1.to_extended_public(), leaf_xpub_1)
        self.assertEqual(leaf_xpub_1, leaf_xpub_2)
        self.assertEqual(leaf_xpub_1, leaf_xpub_3)

        # Highest normal index (0x7FFF_FFFF) matches across secret and public derivation.
        max_norm = HARDENED_BIT - 1
        max_prv = derive_child_secret(acct_xprv, max_norm)
        max_pub = derive_child_public(acct_xpub, max_norm)
        self.assertEqual(max_prv.to_extended_public(), max_pub)

    def test_homomorphic_tweaking_and_cancellation(self) -> None:
        sk = SecretKey.from_bytes(_deterministic_sk_bytes(43, 17, 0x2D))
        pk = sk.public_key()

        # Zero tweak is a no-op.
        zero_tweak = Tweak.zero()
        self.assertEqual(sk.tweak_add(zero_tweak), sk)
        self.assertEqual(pk.tweak_add(zero_tweak), pk)

        # Wide-reduced non-zero tweak preserves homomorphism and signs/verifies.
        wide = _fill_pattern(112, 73, 19)
        tweak = Tweak.from_wide_bytes(wide)
        tweaked_sk = sk.tweak_add(tweak)
        tweaked_pk = pk.tweak_add(tweak)
        self.assertEqual(tweaked_sk.public_key(), tweaked_pk)

        digest = _fill_pattern(32, 19, 3)
        sig = tweaked_sk.sign_deterministic(digest)
        tweaked_pk.verify(digest, sig)

        # Tweak cancellation: tweak = -sk mod l -> DerivationFailedError.
        cancel_tweak = Tweak.from_scalar(-sk.to_scalar())
        with self.assertRaises(DerivationFailedError):
            sk.tweak_add(cancel_tweak)
        with self.assertRaises(DerivationFailedError):
            pk.tweak_add(cancel_tweak)

        # Non-canonical tweak (>= l) -> InvalidTweakError.
        with self.assertRaises(InvalidTweakError):
            Tweak.from_bytes(_scalar_l())

    def test_decaf448_scalar_and_element_group_laws(self) -> None:
        a = Scalar.from_wide_bytes(_fill_pattern(112, 31, 7))
        b = Scalar.from_wide_bytes(_fill_pattern(112, 59, 13))
        g = Element.generator()
        ident = Element.identity()

        self.assertTrue(ident.is_identity())
        self.assertFalse(g.is_identity())
        with self.assertRaises(InvalidPublicKeyError):
            PublicKey.try_from_element(ident)
        self.assertEqual(PublicKey.try_from_element(g).to_element(), g)

        self.assertEqual(Element.scalar_mul_base(Scalar.zero()), ident)
        self.assertEqual(Element.scalar_mul_base(Scalar.one()), g)

        ag = Element.scalar_mul_base(a)
        bg = Element.scalar_mul_base(b)
        self.assertEqual(Element.scalar_mul_base(a + b), ag + bg)
        self.assertEqual(Element.scalar_mul_base(a - b), ag - bg)
        self.assertEqual(Element.scalar_mul_base(-a), -ag)
        self.assertEqual(Element.scalar_mul_base(a * b), bg * a)
        self.assertEqual(Element.scalar_mul_base(a * b), a * bg)

        lm1 = Scalar.from_bytes(_scalar_l_minus_1())
        self.assertTrue((lm1 + Scalar.one()).is_zero())

    def test_serialization_hex_formatting_and_secret_redaction(self) -> None:
        seed = bytearray(_fill_pattern(32, 97, 29))
        xprv = ExtendedSecretKey.master_from_seed(memoryview(seed))
        xpub = xprv.to_extended_public()
        sk = xprv.secret_key()
        pk = xpub.public_key()
        cc = xpub.chain_code()
        kp = sk.keypair()
        sig = sk.sign_deterministic(bytes([0x55]) * 32)
        tweak = Tweak.from_scalar(Scalar.one())

        # Repr/str on secret-bearing types MUST redact secrets.
        for text in (
            repr(sk),
            str(sk),
            repr(xprv),
            str(xprv),
            repr(kp),
            repr(tweak),
            str(tweak),
            repr(sk.to_scalar()),
            str(sk.to_scalar()),
        ):
            self.assertIn("[REDACTED]", text)

        # Public hex str / uppercase format / from_hex round-trips.
        pk_hex = str(pk)
        pk_upper = f"{pk:X}"
        self.assertEqual(len(pk_hex), PUBLIC_KEY_LEN * 2)
        self.assertEqual(PublicKey.from_hex(pk_hex), pk)
        self.assertEqual(PublicKey.from_hex(pk_upper), pk)

        sig_hex = str(sig)
        sig_upper = f"{sig:X}"
        self.assertEqual(len(sig_hex), SIGNATURE_LEN * 2)
        self.assertEqual(Signature.from_hex(sig_hex), sig)
        self.assertEqual(Signature.from_hex(sig_upper), sig)

        cc_hex = str(cc)
        self.assertEqual(len(cc_hex), CHAIN_CODE_LEN * 2)
        self.assertEqual(ChainCode.from_hex(cc_hex), cc)

        xpub_hex = str(xpub)
        xpub_upper = f"{xpub:X}"
        self.assertEqual(len(xpub_hex), EXTENDED_KEY_LEN * 2)
        self.assertEqual(ExtendedPublicKey.from_hex(xpub_hex), xpub)
        self.assertEqual(ExtendedPublicKey.from_hex(xpub_upper), xpub)

        # Bytearray / memoryview / bytes round-trips and wrong-length errors.
        self.assertEqual(SecretKey.from_bytes(bytearray(sk.to_bytes())), sk)
        self.assertEqual(ExtendedSecretKey.from_bytes(bytearray(xprv.to_bytes())), xprv)
        self.assertEqual(ExtendedPublicKey.from_bytes(xpub.to_bytes()), xpub)
        self.assertEqual(Signature.from_bytes(sig.to_bytes()), sig)

        for cls, bad_len, expected in (
            (SecretKey, 55, SECRET_KEY_LEN),
            (PublicKey, 57, PUBLIC_KEY_LEN),
            (Signature, 111, SIGNATURE_LEN),
            (Tweak, 10, TWEAK_LEN),
        ):
            with self.assertRaises(InvalidLengthError) as err_ctx:
                cls.from_bytes(bytes([1]) * bad_len)
            self.assertEqual(err_ctx.exception.expected, expected)
            self.assertEqual(err_ctx.exception.actual, bad_len)

        with self.assertRaises(InvalidHexError):
            PublicKey.from_hex("deadbeef")
        with self.assertRaises(InvalidHexError):
            SecretKey.from_hex("zz" * SECRET_KEY_LEN)

        # Explicit zeroize, context-manager, copy isolation, and finalizer checks.
        secret_buf = bytearray([0xAA]) * 64
        zeroize(secret_buf)
        self.assertEqual(secret_buf, bytearray(64))
        zeroize(bytearray())

        mv_buf = bytearray([0xBB]) * 32
        zeroize(memoryview(mv_buf))
        self.assertEqual(mv_buf, bytearray(32))

        sk_copy = copy.copy(sk)
        with sk_copy:
            self.assertEqual(sk_copy, sk)
        self.assertEqual(sk_copy.to_bytes(), bytes(56))
        self.assertNotEqual(sk.to_bytes(), bytes(56))

        tmp_sk = SecretKey.from_bytes(sk.to_bytes())
        raw_ref = tmp_sk._raw
        del tmp_sk
        gc.collect()
        self.assertEqual(bytes(raw_ref.bytes), bytes(56))


if __name__ == "__main__":
    unittest.main()

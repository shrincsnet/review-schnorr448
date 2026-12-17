"""Public API & C ABI conformance tests against all 33 fixtures in ``tests/profile.txt``.

Ported from ``tests/conformance.zig``.
"""

from __future__ import annotations

import ctypes
from pathlib import Path
from typing import Dict, Set
import unittest

from schnorr448 import (
    HARDENED_BIT,
    ChainCode,
    Element,
    ExtendedPublicKey,
    ExtendedSecretKey,
    HardenedPublicDerivationError,
    InvalidScalarError,
    InvalidSecretKeyError,
    InvalidTweakError,
    KeyAggContext,
    NonceGenOptions,
    PublicKey,
    Scalar,
    SecretKey,
    Session,
    Tweak,
    counter_nonce_gen,
    derive_child_public,
    derive_child_public_with_tweak,
    derive_child_secret,
    deterministic_sign,
    key_agg,
    master_from_seed,
    nonce_agg,
    nonce_gen,
    sign,
    to_extended_public,
    verify,
)
import schnorr448._ffi as ffi

# RFC 9496 Section 5 group order l (used strictly as test oracle, matching conformance.zig).
ORDER = (1 << 446) - 13818066809895115352007386748515426880336692474882178609894547503885

def _resolve_profile_path() -> Path:
    local = Path(__file__).resolve().parent / "fixtures" / "profile.txt"
    if local.is_file():
        return local
    return Path(__file__).resolve().parents[2] / "tests" / "profile.txt"


_PROFILE_PATH = _resolve_profile_path()


def _load_all_fixtures() -> Dict[str, bytes]:
    fixtures: Dict[str, bytes] = {}
    for line in _PROFILE_PATH.read_text(encoding="ascii").splitlines():
        if not line.strip():
            continue
        name, hex_val = line.split(" ", 1)
        assert name not in fixtures, f"duplicate fixture {name}"
        fixtures[name] = bytes.fromhex(hex_val)
    return fixtures


_ALL_FIXTURES = _load_all_fixtures()
_SEEN_FIXTURES: Set[str] = set()


def _fixture(length: int, name: str) -> bytes:
    raw = _ALL_FIXTURES[name]
    assert len(raw) == length, f"fixture {name}: expected {length} B, got {len(raw)} B"
    _SEEN_FIXTURES.add(name)
    return raw


def _le(n: int) -> bytes:
    return n.to_bytes(56, "little")


def _sequence(length: int, start: int) -> bytes:
    return bytes(((start + i) & 0xFF) for i in range(length))


_SIGNER_SK_BYTES = [_le(3), _le(3), _le(1 << 445), _le(11)]


class TestConformance(unittest.TestCase):
    def test_01_rfc9496_scalar_order_and_little_endian_reduction_at_every_input_bit(
        self,
    ) -> None:
        zero = Scalar.zero()
        for i in range(896):
            expected = _le((1 << i) % ORDER)
            wide = bytearray(112)
            wide[i // 8] = 1 << (i % 8)
            with Scalar.from_wide_bytes(wide) as x:
                raw = x.to_bytes()
                self.assertEqual(raw, expected)
                with Scalar.from_bytes(expected) as canon:
                    self.assertEqual(x, canon)
                if i < 446:
                    self.assertNotEqual(x, zero)
                    expected_bit_byte = i // 8
                    expected_bit_mask = 1 << (i % 8)
                    for b_idx, b_val in enumerate(raw):
                        if b_idx == expected_bit_byte:
                            self.assertEqual(b_val, expected_bit_mask)
                        else:
                            self.assertEqual(b_val, 0)

        # RFC 9496 Section 5.4 64-byte input zero-extended to 112 bytes, plus 112x 0xFF.
        short_padded = bytes([0xFF]) * 64 + bytes(48)
        self.assertEqual(
            Scalar.from_wide_bytes(short_padded).to_bytes(),
            _le(((1 << 512) - 1) % ORDER),
        )
        self.assertEqual(
            Scalar.from_wide_bytes(bytes([0xFF]) * 112).to_bytes(),
            _le(((1 << 896) - 1) % ORDER),
        )

    def test_02_scalar_arithmetic_across_all_446_positions_with_carries_and_borrows(
        self,
    ) -> None:
        for i in range(446):
            a_int = ORDER - (1 << i)
            b_int = ORDER - 1 - (1 << ((37 * i + 17) % 446))
            a = Scalar.from_bytes(_le(a_int))
            b = Scalar.from_bytes(_le(b_int))
            self.assertEqual(a.add_mod(b).to_bytes(), _le((a_int + b_int) % ORDER))
            self.assertEqual(
                a.sub_mod(b).to_bytes(), _le((a_int + ORDER - b_int) % ORDER)
            )
            self.assertEqual(a.mul_mod(b).to_bytes(), _le((a_int * b_int) % ORDER))
            a.zeroize()
            b.zeroize()
            self.assertEqual(a.to_bytes(), bytes(56))

    def test_03_rfc9496_canonical_scalars_secret_keys_and_tweaks_use_distinct_ranges(
        self,
    ) -> None:
        last = Scalar.from_bytes(_le(ORDER - 1))
        self.assertEqual(last * last, Scalar.one())
        self.assertTrue((last + Scalar.one()).is_zero())
        self.assertTrue((Element.scalar_mul_base(last) + Element.generator()).is_identity())
        self.assertTrue(Scalar.from_bytes(_le(0)).is_zero())

        with self.assertRaises(InvalidSecretKeyError):
            SecretKey.from_bytes(_le(0))

        sk1 = SecretKey.from_bytes(_le(1))
        pk_g = PublicKey.from_bytes(Element.generator().to_bytes())
        self.assertEqual(sk1.tweak_add(Tweak.from_bytes(_le(0))).to_bytes(), _le(1))

        for bad in (_le(ORDER), _le(ORDER + 1), _le(1 << 446), bytes([0xFF]) * 56):
            with self.assertRaises(InvalidScalarError):
                Scalar.from_bytes(bad)
            with self.assertRaises(InvalidSecretKeyError):
                SecretKey.from_bytes(bad)
            with self.assertRaises(InvalidTweakError):
                Tweak.from_bytes(bad)
            # Also verify C ABI directly rejects non-canonical tweaks.
            c_out_sk = ffi.decaf448_seckey_t()
            c_out_pk = ffi.decaf448_pubkey_t()
            c_tw = ffi.decaf448_tweak_t.from_buffer_copy(bad)
            self.assertEqual(
                ffi.decaf448_seckey_tweak_add(
                    ctypes.byref(c_out_sk), ctypes.byref(sk1._raw), ctypes.byref(c_tw)
                ),
                ffi.DECAF448_ERR_INVALID_TWEAK,
            )
            self.assertEqual(
                ffi.decaf448_pubkey_tweak_add(
                    ctypes.byref(c_out_pk), ctypes.byref(pk_g._raw), ctypes.byref(c_tw)
                ),
                ffi.DECAF448_ERR_INVALID_TWEAK,
            )

    def test_04_rfc9496_group_equality_across_full_scalar_width(self) -> None:
        p = Element.generator()
        for i in range(446):
            neg = -p
            self.assertEqual(p, p)
            self.assertEqual(neg, neg)
            self.assertNotEqual(p, neg)
            self.assertTrue((p + neg).is_identity())
            if i % 32 == 0 or i == 445:
                enc = p.to_bytes()
                self.assertEqual(enc[0] & 1, 0)
                self.assertEqual(p, Element.from_bytes(enc))
                bit = bytearray(56)
                bit[i // 8] = 1 << (i % 8)
                self.assertEqual(SecretKey.from_bytes(bit).public_key().to_bytes(), enc)
            p = p + p

    def test_05_profile_master_and_both_endpoints_of_each_child_index_range(self) -> None:
        node = master_from_seed(_sequence(16, 0))
        self.assertEqual(node.to_bytes(), _fixture(88, "master"))

        path = (0x80000000, 0xFFFFFFFF, 0, 0x7FFFFFFF)
        for i, index in enumerate(path):
            parent = to_extended_public(node)
            node = derive_child_secret(node, index)
            self.assertEqual(node.to_bytes(), _fixture(88, f"child{i}"))
            if index < HARDENED_BIT:
                child = derive_child_public(parent, index)
                self.assertEqual(to_extended_public(node), child)
            else:
                with self.assertRaises(HardenedPublicDerivationError):
                    derive_child_public(parent, index)

        self.assertEqual(
            to_extended_public(node).public_key().to_bytes(),
            _fixture(56, "derived_pk"),
        )

    def _expect_signature(
        self, name: str, sk_bytes: bytes, digest: bytes, aux: bytes | None
    ) -> None:
        expected_pk = _fixture(56, f"{name}_pk")
        expected_sig = _fixture(112, f"{name}_sig")

        sk = SecretKey.from_bytes(sk_bytes)
        pk = sk.public_key()
        self.assertEqual(pk.to_bytes(), expected_pk)

        sig = sign(sk, digest, aux)
        self.assertEqual(sig.to_bytes(), expected_sig)
        verify(pk, digest, sig)

        # Also verify through raw schnorr448._ffi C ABI.
        c_sk = ffi.decaf448_seckey_t.from_buffer_copy(sk_bytes)
        c_pk = ffi.decaf448_pubkey_t.from_buffer_copy(expected_pk)
        c_digest = ffi.schnorr448_digest_t.from_buffer_copy(digest)
        c_aux = ffi.schnorr448_aux_rand_t.from_buffer_copy(
            aux if aux is not None else bytes(32)
        )
        c_sig = ffi.schnorr448_sig_t()
        self.assertEqual(
            ffi.schnorr448_sign(
                ctypes.byref(c_sig),
                ctypes.byref(c_sk),
                ctypes.byref(c_digest),
                ctypes.byref(c_aux) if aux is not None else None,
            ),
            ffi.SCHNORR448_OK,
        )
        self.assertEqual(bytes(c_sig.bytes), expected_sig)
        self.assertEqual(
            ffi.schnorr448_verify(
                ctypes.byref(c_pk), ctypes.byref(c_digest), ctypes.byref(c_sig)
            ),
            ffi.SCHNORR448_OK,
        )

    def test_06_schnorr_profile_known_answers_through_api_and_ffi(self) -> None:
        self._expect_signature("one", _le(1), bytes(32), None)
        self._expect_signature("one", _le(1), bytes(32), bytes(32))
        self._expect_signature(
            "maximum", _le(ORDER - 1), _sequence(32, 0), _sequence(32, 32)
        )
        child3_sk = _fixture(88, "child3")[:56]
        self._expect_signature(
            "derived", child3_sk, bytes([0xA5]) * 32, bytes([0x5A]) * 32
        )

    def _signer_keypairs(self) -> tuple[list[SecretKey], list[PublicKey]]:
        sks = [SecretKey.from_bytes(b) for b in _SIGNER_SK_BYTES]
        pks = [sk.public_key() for sk in sks]
        return sks, pks

    def test_07_musig2_profile_second_distinct_repeated_and_all_equal_keys(
        self,
    ) -> None:
        _, keys = self._signer_keypairs()

        all_equal = key_agg([keys[0], keys[0], keys[0]])
        self.assertEqual(all_equal.second_key_bytes(), _le(0))
        self.assertEqual(
            all_equal.aggregate_public_key().to_bytes(), _fixture(56, "equal_keys")
        )

        repeated = key_agg([keys[0], keys[3], keys[3]])
        self.assertEqual(repeated.second_key_bytes(), keys[3].to_bytes())
        self.assertEqual(
            repeated.aggregate_public_key().to_bytes(), _fixture(56, "repeated_second")
        )

        ctx = key_agg(keys)
        self.assertEqual(ctx.second_key_bytes(), keys[2].to_bytes())
        self.assertEqual(ctx.keyagg_list_hash(), _fixture(32, "keys_hash"))
        self.assertEqual(
            ctx.aggregate_public_key().to_bytes(), _fixture(56, "untweaked")
        )

    def _tweaked_context(self, keys: list[PublicKey]) -> KeyAggContext:
        ctx = key_agg(keys)
        ctx = ctx.apply_tweak(Tweak.from_bytes(_le(ORDER - 1)))
        ctx = ctx.apply_tweak(Tweak.from_bytes(_le(8)))
        self.assertEqual(ctx.tweak_acc().to_bytes(), _le(7))

        parent_xpub = ExtendedPublicKey.from_parts(
            ctx.aggregate_public_key(),
            ChainCode.from_bytes(bytes([0x5A]) * 32),
        )
        child_xpub, child_tweak = derive_child_public_with_tweak(
            parent_xpub, 0x01020304
        )
        self.assertEqual(child_tweak.to_bytes(), _fixture(56, "child_tweak"))
        self.assertEqual(
            child_xpub.chain_code().to_bytes(), _fixture(32, "child_chain")
        )

        ctx = ctx.apply_tweak(child_tweak)
        self.assertEqual(ctx.tweak_acc().to_bytes(), _fixture(56, "tweak_sum"))
        self.assertEqual(
            ctx.aggregate_public_key().to_bytes(), _fixture(56, "aggregate")
        )
        self.assertEqual(child_xpub.public_key(), ctx.aggregate_public_key())
        return ctx

    def test_08_musig2_profile_four_signers_three_tweaks_and_all_nonce_modes(
        self,
    ) -> None:
        sks, keys = self._signer_keypairs()
        ctx = self._tweaked_context(keys)
        digest = _sequence(32, 0)
        extra = _sequence(257, 0)

        sn0, pn0 = nonce_gen(_sequence(32, 0), keys[0])
        sn1, pn1 = nonce_gen(
            _sequence(32, 32),
            keys[1],
            NonceGenOptions(
                seckey=sks[1],
                agg_pubkey=ctx.aggregate_public_key(),
                digest=digest,
                extra_in=extra,
            ),
        )
        sn2, pn2 = counter_nonce_gen(
            0x0102030405060708,
            sks[2],
            keys[2],
            ctx.aggregate_public_key(),
            digest,
            b"ctx\x00",
        )

        others = nonce_agg([pn0, pn1, pn2])
        self.assertEqual(others.to_bytes(), _fixture(112, "others"))

        tweaks = [
            Tweak.from_bytes(_le(ORDER - 1)),
            Tweak.from_bytes(_le(8)),
            Tweak.from_bytes(_fixture(56, "child_tweak")),
        ]
        pn3, psig3 = deterministic_sign(sks[3], others, keys, tweaks, digest, None)
        nonces = [pn0, pn1, pn2, pn3]
        for i, pn in enumerate(nonces):
            self.assertEqual(pn.to_bytes(), _fixture(112, f"pubnonce{i}"))

        agg = nonce_agg(nonces)
        self.assertEqual(agg.to_bytes(), _fixture(112, "aggnonce"))

        session = Session.new(ctx, agg, digest)
        self.assertEqual(session.nonce_coeff_bytes(), _fixture(56, "nonce_coeff"))
        self.assertEqual(
            session.final_nonce().to_bytes(), _fixture(56, "final_nonce")
        )
        self.assertEqual(session.challenge_bytes(), _fixture(56, "challenge"))

        psig0 = session.partial_sign(sn0, sks[0])
        psig1 = session.partial_sign(sn1, sks[1])
        psig2 = session.partial_sign(sn2, sks[2])
        for sn in (sn0, sn1, sn2):
            self.assertEqual(bytes(sn._raw), bytes(168))

        parts = [psig0, psig1, psig2, psig3]
        for i, part in enumerate(parts):
            self.assertEqual(part.to_bytes(), _fixture(56, f"partial{i}"))

        for part, nonce, key in zip(parts, nonces, keys):
            session.partial_verify(part, nonce, key)

        sig = session.aggregate_partial_sigs(parts)
        self.assertEqual(sig.to_bytes(), _fixture(112, "aggregate_sig"))
        verify(ctx.aggregate_public_key(), digest, sig)

    def test_09_c_ffi_verifies_independent_musig2_partials_and_all_33_fixtures(
        self,
    ) -> None:
        c_keys = (ffi.decaf448_pubkey_t * 4)()
        c_nonces = (ffi.schnorr448_musig2_pubnonce_t * 4)()
        c_parts = (ffi.schnorr448_musig2_psig_t * 4)()

        for i, sk_bytes in enumerate(_SIGNER_SK_BYTES):
            c_sk = ffi.decaf448_seckey_t.from_buffer_copy(sk_bytes)
            self.assertEqual(
                ffi.decaf448_pubkey_from_seckey(
                    ctypes.byref(c_keys[i]), ctypes.byref(c_sk)
                ),
                ffi.DECAF448_OK,
            )
            c_nonces[i] = ffi.schnorr448_musig2_pubnonce_t.from_buffer_copy(
                _fixture(112, f"pubnonce{i}")
            )
            c_parts[i] = ffi.schnorr448_musig2_psig_t.from_buffer_copy(
                _fixture(56, f"partial{i}")
            )

        c_ctx = ffi.schnorr448_musig2_keyagg_ctx_t()
        self.assertEqual(
            ffi.schnorr448_musig2_key_agg(ctypes.byref(c_ctx), c_keys, 4),
            ffi.SCHNORR448_OK,
        )
        c_total = ffi.decaf448_tweak_t.from_buffer_copy(_fixture(56, "tweak_sum"))
        self.assertEqual(
            ffi.schnorr448_musig2_apply_tweak(
                ctypes.byref(c_ctx), ctypes.byref(c_ctx), ctypes.byref(c_total)
            ),
            ffi.SCHNORR448_OK,
        )
        self.assertEqual(bytes(c_ctx.agg_pubkey.bytes), _fixture(56, "aggregate"))

        c_agg = ffi.schnorr448_musig2_aggnonce_t()
        self.assertEqual(
            ffi.schnorr448_musig2_nonce_agg(ctypes.byref(c_agg), c_nonces, 4),
            ffi.SCHNORR448_OK,
        )
        c_digest = ffi.schnorr448_digest_t.from_buffer_copy(_sequence(32, 0))
        c_session = ffi.schnorr448_musig2_session_t()
        self.assertEqual(
            ffi.schnorr448_musig2_session_init(
                ctypes.byref(c_session),
                ctypes.byref(c_ctx),
                ctypes.byref(c_agg),
                ctypes.byref(c_digest),
            ),
            ffi.SCHNORR448_OK,
        )
        self.assertEqual(
            bytes(c_session.nonce_coeff.bytes), _fixture(56, "nonce_coeff")
        )
        self.assertEqual(bytes(c_session.challenge.bytes), _fixture(56, "challenge"))

        for i in range(4):
            self.assertEqual(
                ffi.schnorr448_musig2_partial_verify(
                    ctypes.byref(c_parts[i]),
                    ctypes.byref(c_nonces[i]),
                    ctypes.byref(c_keys[i]),
                    ctypes.byref(c_session),
                ),
                ffi.SCHNORR448_OK,
            )

        c_sig = ffi.schnorr448_sig_t()
        self.assertEqual(
            ffi.schnorr448_musig2_partial_sig_agg(
                ctypes.byref(c_sig), c_parts, 4, ctypes.byref(c_session)
            ),
            ffi.SCHNORR448_OK,
        )
        self.assertEqual(bytes(c_sig.bytes), _fixture(112, "aggregate_sig"))
        self.assertEqual(
            ffi.schnorr448_verify(
                ctypes.byref(c_ctx.agg_pubkey),
                ctypes.byref(c_digest),
                ctypes.byref(c_sig),
            ),
            ffi.SCHNORR448_OK,
        )

        # Guarantee all 33 fixtures in tests/profile.txt were verified.
        self.assertEqual(len(_ALL_FIXTURES), 33)
        self.assertEqual(_SEEN_FIXTURES, set(_ALL_FIXTURES.keys()))


if __name__ == "__main__":
    unittest.main()

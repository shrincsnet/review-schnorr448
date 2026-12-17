"""Comprehensive MuSig2* (BIP-0327) and BIP-32 aggregate key tweaking tests.

Ported from ``rust/schnorr448/src/musig2.rs`` and ``rust/schnorr448/tests/musig2.rs``.
"""

from __future__ import annotations

import copy
import pickle
from typing import List, Sequence, Tuple
import unittest

from schnorr448 import (
    AGGNONCE_LEN,
    HARDENED_BIT,
    KEYAGG_CTX_LEN,
    PARTIAL_SIG_LEN,
    PUBNONCE_LEN,
    AggNonce,
    ChainCode,
    ChildIndex,
    DerivationFailedError,
    Element,
    ExtendedPublicKey,
    ExtendedSecretKey,
    HardenedPublicDerivationError,
    InvalidContextError,
    InvalidLengthError,
    InvalidNonceError,
    InvalidPartialSigError,
    InvalidSecretKeyError,
    InvalidSignerCountError,
    KeyAggContext,
    NonceGenOptions,
    PartialSignature,
    PubNonce,
    PublicKey,
    Scalar,
    SecretKey,
    Session,
    Signature,
    Tweak,
    VerificationFailedError,
    counter_nonce_gen,
    derive_child_public_with_tweak,
    deterministic_sign,
    key_agg,
    nonce_agg,
    nonce_gen,
    sort_pubkeys,
    verify,
)


def _make_signers(count: int, tag: int) -> List[Tuple[SecretKey, PublicKey]]:
    signers: List[Tuple[SecretKey, PublicKey]] = []
    for i in range(count):
        seed = bytes(((j * 37 + i * 13 + tag) & 0xFF) for j in range(32))
        sk = ExtendedSecretKey.master_from_seed(seed).secret_key()
        signers.append((sk, sk.public_key()))
    return signers


def _fill_pattern(length: int, mul: int, bias: int) -> bytes:
    return bytes(((i * mul + bias) & 0xFF) for i in range(length))


def _run_standard_session(
    signers: Sequence[Tuple[SecretKey, PublicKey]],
    ctx: KeyAggContext,
    digest: bytes,
    session_tag: int,
) -> Signature:
    secnonces = []
    pubnonces = []
    for i, (sk, pk) in enumerate(signers):
        rand = _fill_pattern(32, (23 + i) & 0xFF, session_tag)
        sn, pn = nonce_gen(
            rand,
            pk,
            NonceGenOptions(
                seckey=sk,
                agg_pubkey=ctx.aggregate_public_key(),
                digest=digest,
                extra_in=bytes([session_tag & 0xFF, i & 0xFF]),
            ),
        )
        secnonces.append(sn)
        pubnonces.append(pn)

    aggnonce = nonce_agg(pubnonces)
    session = Session.new(ctx, aggnonce, digest)

    psigs = []
    for (sk, pk), sn, pn in zip(signers, secnonces, pubnonces):
        psig = session.partial_sign(sn, sk)
        session.partial_verify(psig, pn, pk)
        psigs.append(psig)

    sig = session.aggregate_partial_sigs(psigs)
    verify(ctx.aggregate_public_key(), digest, sig)
    return sig


class TestMuSig2(unittest.TestCase):
    def test_unit_two_of_two_roundtrip_and_secnonce_redaction(self) -> None:
        sk0 = ExtendedSecretKey.master_from_seed(
            b"unit-musig2-signer-0-seed-0001"
        ).secret_key()
        sk1 = ExtendedSecretKey.master_from_seed(
            b"unit-musig2-signer-1-seed-0002"
        ).secret_key()
        pks = [sk0.public_key(), sk1.public_key()]

        ctx = KeyAggContext.aggregate(pks)
        digest = bytes([0x5A]) * 32

        sn0, pn0 = nonce_gen(
            bytes([0x11]) * 32,
            pks[0],
            NonceGenOptions(
                seckey=sk0,
                agg_pubkey=ctx.aggregate_public_key(),
                digest=digest,
                extra_in=b"unit",
            ),
        )
        self.assertEqual(sn0.public_key(), pks[0])
        self.assertEqual(repr(sn0), "SecNonce([REDACTED])")

        sn1, pn1 = counter_nonce_gen(
            1,
            sk1,
            pks[1],
            ctx.aggregate_public_key(),
            digest,
            None,
        )

        aggnonce = nonce_agg([pn0, pn1])
        session = ctx.start_session(aggnonce, digest)

        psig0 = session.partial_sign(sn0, sk0)
        psig1 = session.partial_sign(sn1, sk1)
        session.partial_verify(psig0, pn0, pks[0])
        session.partial_verify(psig1, pn1, pks[1])

        sig = session.aggregate_partial_sigs([psig0, psig1])
        verify(ctx.aggregate_public_key(), digest, sig)

    def test_musig2_n_of_n_flows_and_key_sorting(self) -> None:
        digest = _fill_pattern(32, 41, 7)

        for n in (1, 2, 3, 5):
            signers = _make_signers(n, n * 11)
            pks = [pk for _, pk in signers]
            returned_pks = sort_pubkeys(pks)
            self.assertEqual(pks, returned_pks)
            for idx in range(len(pks) - 1):
                self.assertLessEqual(pks[idx].to_bytes(), pks[idx + 1].to_bytes())

            signers.sort(key=lambda pair: pair[1].to_bytes())
            ctx = key_agg(pks)
            _run_standard_session(signers, ctx, digest, n)

            rev_pks = list(reversed(pks))
            if n >= 2:
                ctx_rev = key_agg(rev_pks)
                self.assertNotEqual(
                    ctx.aggregate_public_key(), ctx_rev.aggregate_public_key()
                )
            sort_pubkeys(rev_pks)
            self.assertEqual(key_agg(rev_pks), ctx)

    def test_musig2_bip32_watch_only_aggregate_key_tweaking(self) -> None:
        signers = _make_signers(3, 0x31)
        signers.sort(key=lambda pair: pair[1].to_bytes())
        pks = [pk for _, pk in signers]

        ctx_0 = KeyAggContext.aggregate(pks)
        self.assertEqual(ctx_0.tweak_acc(), Tweak.zero())

        shared_cc = ChainCode.from_bytes(_fill_pattern(32, 53, 19))
        xpub_0 = ExtendedPublicKey.from_parts(ctx_0.aggregate_public_key(), shared_cc)

        with self.assertRaises(HardenedPublicDerivationError):
            xpub_0.derive_child_with_tweak(HARDENED_BIT)
        with self.assertRaises(HardenedPublicDerivationError):
            derive_child_public_with_tweak(xpub_0, ChildIndex.hardened(0))

        cur_xpub = xpub_0
        cur_ctx = ctx_0
        level_xpubs = []
        for idx in (0, 7, 42):
            plain_child = cur_xpub.derive_child(idx)
            child_xpub, tweak = derive_child_public_with_tweak(cur_xpub, idx)
            self.assertEqual(plain_child, child_xpub)
            self.assertEqual(
                cur_xpub.public_key().tweak_add(tweak), child_xpub.public_key()
            )

            cur_ctx = cur_ctx.apply_tweak(tweak)
            self.assertEqual(cur_ctx.aggregate_public_key(), child_xpub.public_key())

            cur_xpub = child_xpub
            level_xpubs.append(cur_xpub)

        digest = _fill_pattern(32, 73, 5)
        sig = _run_standard_session(signers, cur_ctx, digest, 0x99)

        cur_xpub.verify(digest, sig)
        with self.assertRaises(VerificationFailedError):
            xpub_0.verify(digest, sig)
        with self.assertRaises(VerificationFailedError):
            level_xpubs[0].verify(digest, sig)
        with self.assertRaises(VerificationFailedError):
            level_xpubs[1].verify(digest, sig)
        sibling = level_xpubs[1].derive_child(43)
        with self.assertRaises(VerificationFailedError):
            sibling.verify(digest, sig)

    def test_musig2_duplicate_public_keys_tweaked_and_untweaked(self) -> None:
        base = _make_signers(2, 0x61)
        digest = _fill_pattern(32, 29, 3)
        tweak = Tweak.from_wide_bytes(_fill_pattern(112, 67, 17))

        cases = [
            [base[0], base[0], base[1]],
            [base[0], base[1], base[1]],
            [base[0], base[0]],
        ]
        for idx, signers in enumerate(cases):
            pks = [pk for _, pk in signers]
            ctx = KeyAggContext.aggregate(pks)
            _run_standard_session(signers, ctx, digest, idx + 1)

            tweaked = ctx.apply_tweak(tweak)
            _run_standard_session(signers, tweaked, digest, idx + 10)

    def test_musig2_counter_nonce_gen_and_deterministic_sign(self) -> None:
        signers = _make_signers(3, 0x77)
        signers.sort(key=lambda pair: pair[1].to_bytes())
        pks = [pk for _, pk in signers]
        ctx = KeyAggContext.aggregate(pks)
        digest = _fill_pattern(32, 83, 11)

        ctr = 0x0102_0304_0506_0708
        expected_rand = bytes(24) + ctr.to_bytes(8, "big")
        sn_ctr, pn_ctr = counter_nonce_gen(
            ctr,
            signers[0][0],
            signers[0][1],
            ctx.aggregate_public_key(),
            digest,
            b"ctr",
        )
        sn_ref, pn_ref = nonce_gen(
            expected_rand,
            signers[0][1],
            NonceGenOptions(
                seckey=signers[0][0],
                agg_pubkey=ctx.aggregate_public_key(),
                digest=digest,
                extra_in=b"ctr",
            ),
        )
        self.assertEqual(pn_ctr, pn_ref)
        sn_ref.zeroize()

        sn1, pn1 = counter_nonce_gen(
            ctr + 1,
            signers[1][0],
            signers[1][1],
            ctx.aggregate_public_key(),
            digest,
            None,
        )
        self.assertNotEqual(pn_ctr, pn1)

        agg_other = nonce_agg([pn_ctr, pn1])

        pn2_null, psig2_null = deterministic_sign(
            signers[2][0], agg_other, pks, [], digest, None
        )
        pn2_zero, psig2_zero = deterministic_sign(
            signers[2][0], agg_other, pks, None, digest, bytes(32)
        )
        self.assertEqual(pn2_null, pn2_zero)
        self.assertEqual(psig2_null, psig2_zero)

        aux = _fill_pattern(32, 59, 9)
        pn2_hedged, psig2_hedged = deterministic_sign(
            signers[2][0], agg_other, pks, [], digest, aux
        )
        self.assertNotEqual(pn2_null, pn2_hedged)

        with self.assertRaises(InvalidSignerCountError):
            deterministic_sign(signers[2][0], agg_other, [], [], digest, None)
        with self.assertRaises(InvalidSecretKeyError):
            deterministic_sign(signers[2][0], agg_other, pks[:2], [], digest, None)

        aggnonce = nonce_agg([pn_ctr, pn1, pn2_hedged])
        session = ctx.start_session(aggnonce, digest)
        psig0 = session.partial_sign(sn_ctr, signers[0][0])
        psig1 = session.partial_sign(sn1, signers[1][0])

        session.partial_verify(psig0, pn_ctr, signers[0][1])
        session.partial_verify(psig1, pn1, signers[1][1])
        session.partial_verify(psig2_hedged, pn2_hedged, signers[2][1])

        sig = session.aggregate_partial_sigs([psig0, psig1, psig2_hedged])
        verify(ctx.aggregate_public_key(), digest, sig)

        # Single-signer deterministic_sign accepts an all-zero identity AggNonce and tweaks.
        tw = Tweak.from_wide_bytes(_fill_pattern(112, 43, 7))
        single_ctx = KeyAggContext.aggregate([signers[0][1]]).apply_tweak(tw)
        id_agg = AggNonce.from_bytes(bytes(AGGNONCE_LEN))
        pn_single, psig_single = deterministic_sign(
            signers[0][0], id_agg, [signers[0][1]], [tw], digest, None
        )
        single_agg = nonce_agg([pn_single])
        single_session = single_ctx.start_session(single_agg, digest)
        single_session.partial_verify(psig_single, pn_single, signers[0][1])
        single_sig = single_session.aggregate_partial_sigs([psig_single])
        verify(single_ctx.aggregate_public_key(), digest, single_sig)

    def test_musig2_identifiable_aborts_key_binding_and_infinity_fallback(self) -> None:
        signers = _make_signers(2, 0x45)
        pks = [signers[0][1], signers[1][1]]
        ctx = KeyAggContext.aggregate(pks)
        digest = _fill_pattern(32, 97, 1)

        sn0, pn0 = nonce_gen(bytes([0x10]) * 32, pks[0])
        sn1, pn1 = nonce_gen(bytes([0x20]) * 32, pks[1])
        aggnonce = nonce_agg([pn0, pn1])
        session = ctx.start_session(aggnonce, digest)

        # Wrong sk for secnonce fails key-binding check with InvalidNonceError and consumes secnonce.
        sn_wrong, _ = nonce_gen(bytes([0x30]) * 32, pks[0])
        with self.assertRaises(InvalidNonceError):
            session.partial_sign(sn_wrong, signers[1][0])
        self.assertEqual(bytes(sn_wrong._raw), bytes(168))

        psig0 = session.partial_sign(sn0, signers[0][0])
        psig1 = session.partial_sign(sn1, signers[1][0])

        bad_s = (Scalar.from_bytes(psig0.to_bytes()) + Scalar.one()).to_bytes()
        bad_psig0 = PartialSignature.from_bytes(bad_s)
        with self.assertRaises(VerificationFailedError):
            session.partial_verify(bad_psig0, pn0, pks[0])
        with self.assertRaises(VerificationFailedError):
            session.partial_verify(psig0, pn1, pks[0])
        with self.assertRaises(VerificationFailedError):
            session.partial_verify(psig0, pn0, pks[1])
        session.partial_verify(psig1, pn1, pks[1])

        other_session = ctx.start_session(aggnonce, bytes([0xEE]) * 32)
        with self.assertRaises(VerificationFailedError):
            other_session.partial_verify(psig0, pn0, pks[0])

        # Opposite PubNonces cancel in nonce_agg -> all-zero identity AggNonce -> R = G.
        r1 = Element.from_bytes(pn0.to_bytes()[:56])
        r2 = Element.from_bytes(pn0.to_bytes()[56:])
        neg_pn0 = PubNonce.from_bytes((-r1).to_bytes() + (-r2).to_bytes())

        cancelled_agg = nonce_agg([pn0, neg_pn0])
        self.assertEqual(cancelled_agg.to_bytes(), bytes(AGGNONCE_LEN))
        inf_session = ctx.start_session(cancelled_agg, digest)
        self.assertEqual(inf_session.final_nonce().to_bytes(), Element.generator().to_bytes())

    def test_musig2_validation_serialization_and_edge_cases(self) -> None:
        signers = _make_signers(2, 0x88)
        pks = [signers[0][1], signers[1][1]]
        ctx = KeyAggContext.aggregate(pks)

        with self.assertRaises(InvalidSignerCountError):
            sort_pubkeys([])
        with self.assertRaises(InvalidSignerCountError):
            key_agg([])
        with self.assertRaises(InvalidSignerCountError):
            nonce_agg([])

        id_agg = AggNonce.from_bytes(bytes(AGGNONCE_LEN))
        session = ctx.start_session(id_agg, bytes([0x12]) * 32)
        with self.assertRaises(InvalidSignerCountError):
            session.aggregate_partial_sigs([])

        with self.assertRaises(InvalidNonceError):
            PubNonce.from_bytes(bytes(PUBNONCE_LEN))
        self.assertEqual(
            AggNonce.from_bytes(bytes(AGGNONCE_LEN)).to_bytes(), bytes(AGGNONCE_LEN)
        )

        with self.assertRaises(InvalidNonceError):
            AggNonce.from_bytes(bytes([0xFF]) * AGGNONCE_LEN)
        with self.assertRaises(InvalidPartialSigError):
            PartialSignature.from_bytes(bytes([0xFF]) * PARTIAL_SIG_LEN)

        # Tweak cancelling aggregate public key to identity fails with DerivationFailedError.
        single_ctx = KeyAggContext.aggregate([signers[0][1]])
        ctx_bytes = bytearray(single_ctx.to_bytes())
        ctx_bytes[:56] = signers[0][1].to_bytes()
        custom_ctx = KeyAggContext.from_bytes(ctx_bytes)
        cancel_tweak = Tweak.from_scalar(-signers[0][0].to_scalar())
        with self.assertRaises(DerivationFailedError):
            custom_ctx.apply_tweak(cancel_tweak)

        # KeyAggContext serialization & corruption rejection.
        roundtrip = KeyAggContext.from_bytes(ctx.to_bytes())
        self.assertEqual(roundtrip, ctx)

        bad_ctx_bytes = bytearray(ctx.to_bytes())
        bad_ctx_bytes[0:56] = bytes(56)
        with self.assertRaises(InvalidContextError):
            KeyAggContext.from_bytes(bad_ctx_bytes)

        bad_second_bytes = bytearray(ctx.to_bytes())
        bad_second_bytes[144:200] = bytes([0xFF]) * 56
        with self.assertRaises(InvalidContextError):
            KeyAggContext.from_bytes(bad_second_bytes)

        with self.assertRaises(InvalidLengthError) as len_ctx:
            KeyAggContext.from_bytes(bytes(10))
        self.assertEqual(len_ctx.exception.expected, KEYAGG_CTX_LEN)
        self.assertEqual(len_ctx.exception.actual, 10)

        # Hex round-trips for PubNonce, AggNonce, PartialSignature.
        sn, pn = nonce_gen(bytes([0x44]) * 32, pks[0])
        self.assertEqual(PubNonce.from_hex(str(pn)), pn)
        an = nonce_agg([pn])
        self.assertEqual(AggNonce.from_hex(str(an)), an)
        ses = ctx.start_session(an, bytes([0x99]) * 32)
        psig = ses.partial_sign(sn, signers[0][0])
        self.assertEqual(PartialSignature.from_hex(str(psig)), psig)

    def test_secnonce_single_use_copy_pickle_and_unconditional_wipe(self) -> None:
        signers = _make_signers(2, 0x93)
        sk0, pk0 = signers[0]
        sk1, pk1 = signers[1]
        ctx = KeyAggContext.aggregate([pk0, pk1])
        digest = bytes([0xAB]) * 32

        sn0, pn0 = nonce_gen(bytes([0x01]) * 32, pk0)
        sn1, pn1 = nonce_gen(bytes([0x02]) * 32, pk1)
        session = Session(ctx, nonce_agg([pn0, pn1]), digest)

        # Forbids copy, deepcopy, and pickle.
        with self.assertRaises(TypeError):
            copy.copy(sn0)
        with self.assertRaises(TypeError):
            copy.deepcopy(sn0)
        with self.assertRaises(TypeError):
            pickle.dumps(sn0)

        # First use succeeds and wipes all 168 bytes; second use raises InvalidNonceError.
        psig0 = session.partial_sign(sn0, sk0)
        session.partial_verify(psig0, pn0, pk0)
        self.assertEqual(bytes(sn0._raw), bytes(168))
        with self.assertRaises(InvalidNonceError):
            session.partial_sign(sn0, sk0)
        with self.assertRaises(InvalidNonceError):
            sn0.public_key()

        # Invalid sk type inside partial_sign STILL unconditionally wipes secnonce!
        with self.assertRaises(TypeError):
            session.partial_sign(sn1, "not-a-secret-key")  # type: ignore[arg-type]
        self.assertEqual(bytes(sn1._raw), bytes(168))
        with self.assertRaises(InvalidNonceError):
            session.partial_sign(sn1, sk1)

        # Context manager exit wipes secnonce and prevents later reuse.
        sn_ctx, _ = nonce_gen(bytes([0x03]) * 32, pk0)
        with sn_ctx:
            self.assertEqual(sn_ctx.public_key(), pk0)
        self.assertEqual(bytes(sn_ctx._raw), bytes(168))
        with self.assertRaises(InvalidNonceError):
            session.partial_sign(sn_ctx, sk0)


if __name__ == "__main__":
    unittest.main()

//! Comprehensive integration tests for MuSig2* (BIP-0327) and BIP-32 aggregate
//! key tweaking in the `schnorr448` crate.

#![allow(missing_docs)]

use core::str::FromStr;

use schnorr448::{
    ChainCode, ChildIndex, Digest, Error, ExtendedPublicKey, ExtendedSecretKey, HARDENED_BIT,
    KeyAggContext, NonceGenOptions, PartialSignature, PubNonce, PublicKey, SecretKey, Session,
    SessionRand, Tweak,
    decaf448::{Element, Scalar},
    derive_child_public_with_tweak,
    musig2::{
        AGGNONCE_LEN, AggNonce, KEYAGG_CTX_LEN, PARTIAL_SIG_LEN, PUBNONCE_LEN, counter_nonce_gen,
        deterministic_sign, key_agg, nonce_agg, nonce_gen, sort_pubkeys,
    },
    verify,
};

fn make_signers(count: usize, tag: u8) -> Vec<(SecretKey, PublicKey)> {
    (0..count)
        .map(|i| {
            let mut seed = [0u8; 32];
            for (j, b) in seed.iter_mut().enumerate() {
                *b = (j as u8)
                    .wrapping_mul(37)
                    .wrapping_add((i as u8).wrapping_mul(13))
                    .wrapping_add(tag);
            }
            let sk = ExtendedSecretKey::master_from_seed(&seed)
                .unwrap()
                .secret_key();
            let pk = sk.public_key();
            (sk, pk)
        })
        .collect()
}

fn fill_pattern<const N: usize>(mul: u8, bias: u8) -> [u8; N] {
    let mut out = [0u8; N];
    for (i, b) in out.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(mul).wrapping_add(bias);
    }
    out
}

fn run_standard_session(
    signers: &[(SecretKey, PublicKey)],
    ctx: &KeyAggContext,
    digest: &Digest,
    session_tag: u8,
) -> schnorr448::Signature {
    let mut secnonces = Vec::with_capacity(signers.len());
    let mut pubnonces = Vec::with_capacity(signers.len());
    for (i, (sk, pk)) in signers.iter().enumerate() {
        let rand: SessionRand = fill_pattern(23u8.wrapping_add(i as u8), session_tag);
        let (sn, pn) = nonce_gen(
            &rand,
            pk,
            NonceGenOptions {
                seckey: Some(sk),
                agg_pubkey: Some(&ctx.aggregate_public_key()),
                digest: Some(digest),
                extra_in: Some(&[session_tag, i as u8]),
            },
        )
        .unwrap();
        secnonces.push(sn);
        pubnonces.push(pn);
    }

    let aggnonce = nonce_agg(&pubnonces).unwrap();
    let session = Session::new(ctx, &aggnonce, digest).unwrap();

    let mut psigs = Vec::with_capacity(signers.len());
    for ((sk, pk), (sn, pn)) in signers
        .iter()
        .zip(secnonces.into_iter().zip(pubnonces.iter()))
    {
        let psig = session.partial_sign(sn, sk).unwrap();
        session.partial_verify(&psig, pn, pk).unwrap();
        psigs.push(psig);
    }

    let sig = session.aggregate_partial_sigs(&psigs).unwrap();
    verify(&ctx.aggregate_public_key(), digest, &sig).unwrap();
    sig
}

#[test]
fn musig2_n_of_n_flows_and_key_sorting() {
    let digest: Digest = fill_pattern(41, 7);

    for n in [1usize, 2, 3, 5] {
        let mut signers = make_signers(n, (n as u8) * 11);
        let mut pks: Vec<PublicKey> = signers.iter().map(|(_, pk)| *pk).collect();
        sort_pubkeys(&mut pks).unwrap();
        for w in pks.windows(2) {
            assert!(w[0].as_bytes() <= w[1].as_bytes());
        }

        // Reorder signer tuples to match sorted pks.
        signers.sort_by(|a, b| a.1.as_bytes().cmp(b.1.as_bytes()));
        let ctx = key_agg(&pks).unwrap();
        run_standard_session(&signers, &ctx, &digest, n as u8);

        // Permuting keys before sorting yields the identical KeyAggContext;
        // without sorting (for n >= 2), reversing keys yields a different aggregate key.
        let mut rev_pks = pks.clone();
        rev_pks.reverse();
        if n >= 2 {
            let ctx_rev = key_agg(&rev_pks).unwrap();
            assert_ne!(ctx.aggregate_public_key(), ctx_rev.aggregate_public_key());
        }
        sort_pubkeys(&mut rev_pks).unwrap();
        assert_eq!(key_agg(&rev_pks).unwrap(), ctx);
    }
}

#[test]
fn musig2_bip32_watch_only_aggregate_key_tweaking() {
    let mut signers = make_signers(3, 0x31);
    signers.sort_by(|a, b| a.1.as_bytes().cmp(b.1.as_bytes()));
    let pks: Vec<PublicKey> = signers.iter().map(|(_, pk)| *pk).collect();

    let ctx_0 = KeyAggContext::aggregate(&pks).unwrap();
    assert_eq!(ctx_0.tweak_acc(), Tweak::zero());

    let shared_cc = ChainCode::from_bytes(fill_pattern(53, 19));
    let xpub_0 = ExtendedPublicKey::from_parts(ctx_0.aggregate_public_key(), shared_cc);

    // Hardened index rejected for public derivation with tweak.
    assert_eq!(
        xpub_0.derive_child_with_tweak(HARDENED_BIT),
        Err(Error::HardenedPublicDerivation)
    );
    assert_eq!(
        derive_child_public_with_tweak(&xpub_0, ChildIndex::hardened(0).unwrap()),
        Err(Error::HardenedPublicDerivation)
    );

    // Multi-level non-hardened derivation path / 0 / 7 / 42.
    let mut cur_xpub = xpub_0;
    let mut cur_ctx = ctx_0;
    let mut level_xpubs = Vec::new();
    for idx in [0u32, 7, 42] {
        let plain_child = cur_xpub.derive_child(idx).unwrap();
        let (child_xpub, tweak) = derive_child_public_with_tweak(&cur_xpub, idx).unwrap();
        assert_eq!(plain_child, child_xpub);
        assert_eq!(
            cur_xpub.public_key().tweak_add(&tweak).unwrap(),
            child_xpub.public_key()
        );

        cur_ctx = cur_ctx.apply_tweak(&tweak).unwrap();
        assert_eq!(cur_ctx.aggregate_public_key(), child_xpub.public_key());

        cur_xpub = child_xpub;
        level_xpubs.push(cur_xpub);
    }

    let digest: Digest = fill_pattern(73, 5);
    let sig = run_standard_session(&signers, &cur_ctx, &digest, 0x99);

    // Standard single-signer verifier accepts under leaf xpub and rejects ancestors/sibling.
    cur_xpub.verify(&digest, &sig).unwrap();
    assert_eq!(xpub_0.verify(&digest, &sig), Err(Error::VerificationFailed));
    assert_eq!(
        level_xpubs[0].verify(&digest, &sig),
        Err(Error::VerificationFailed)
    );
    assert_eq!(
        level_xpubs[1].verify(&digest, &sig),
        Err(Error::VerificationFailed)
    );
    let sibling = level_xpubs[1].derive_child(43).unwrap();
    assert_eq!(
        sibling.verify(&digest, &sig),
        Err(Error::VerificationFailed)
    );
}

#[test]
fn musig2_duplicate_public_keys_tweaked_and_untweaked() {
    let base = make_signers(2, 0x61);
    let digest: Digest = fill_pattern(29, 3);
    let tweak = Tweak::from_wide_bytes(fill_pattern(67, 17));

    // [P0, P0, P1], [P0, P1, P1], and [P0, P0] (all keys identical -> second_key sentinel).
    let cases: [Vec<(SecretKey, PublicKey)>; 3] = [
        vec![base[0].clone(), base[0].clone(), base[1].clone()],
        vec![base[0].clone(), base[1].clone(), base[1].clone()],
        vec![base[0].clone(), base[0].clone()],
    ];

    for (idx, signers) in cases.iter().enumerate() {
        let pks: Vec<PublicKey> = signers.iter().map(|(_, pk)| *pk).collect();
        let ctx = KeyAggContext::aggregate(&pks).unwrap();
        run_standard_session(signers, &ctx, &digest, (idx as u8) + 1);

        let tweaked = ctx.apply_tweak(&tweak).unwrap();
        run_standard_session(signers, &tweaked, &digest, (idx as u8) + 10);
    }
}

#[test]
fn musig2_counter_nonce_gen_and_deterministic_sign() {
    let mut signers = make_signers(3, 0x77);
    signers.sort_by(|a, b| a.1.as_bytes().cmp(b.1.as_bytes()));
    let pks: Vec<PublicKey> = signers.iter().map(|(_, pk)| *pk).collect();
    let ctx = KeyAggContext::aggregate(&pks).unwrap();
    let digest: Digest = fill_pattern(83, 11);

    // counter_nonce_gen matches nonce_gen([0; 24] || be64(counter)) byte-for-byte.
    let ctr: u64 = 0x0102_0304_0506_0708;
    let mut expected_rand = [0u8; 32];
    expected_rand[24..].copy_from_slice(&ctr.to_be_bytes());
    let (sn_ctr, pn_ctr) = counter_nonce_gen(
        ctr,
        &signers[0].0,
        &signers[0].1,
        Some(&ctx.aggregate_public_key()),
        Some(&digest),
        Some(b"ctr"),
    )
    .unwrap();
    let (sn_ref, pn_ref) = nonce_gen(
        &expected_rand,
        &signers[0].1,
        NonceGenOptions {
            seckey: Some(&signers[0].0),
            agg_pubkey: Some(&ctx.aggregate_public_key()),
            digest: Some(&digest),
            extra_in: Some(b"ctr"),
        },
    )
    .unwrap();
    assert_eq!(pn_ctr, pn_ref);
    drop(sn_ref);

    // Distinct counter yields distinct pubnonce.
    let (sn1, pn1) = counter_nonce_gen(
        ctr + 1,
        &signers[1].0,
        &signers[1].1,
        Some(&ctx.aggregate_public_key()),
        Some(&digest),
        None,
    )
    .unwrap();
    assert_ne!(pn_ctr, pn1);

    let agg_other = nonce_agg(&[pn_ctr, pn1]).unwrap();

    // deterministic_sign: None identical to Some(&[0; 32]), non-zero aux differs.
    let (pn2_null, psig2_null) =
        deterministic_sign(&signers[2].0, &agg_other, &pks, &[], &digest, None).unwrap();
    let (pn2_zero, psig2_zero) =
        deterministic_sign(&signers[2].0, &agg_other, &pks, &[], &digest, Some(&[0u8; 32]))
            .unwrap();
    assert_eq!(pn2_null, pn2_zero);
    assert_eq!(psig2_null, psig2_zero);

    let aux = fill_pattern::<32>(59, 9);
    let (pn2_hedged, psig2_hedged) =
        deterministic_sign(&signers[2].0, &agg_other, &pks, &[], &digest, Some(&aux)).unwrap();
    assert_ne!(pn2_null, pn2_hedged);

    // Reject empty pubkeys or non-member secret key.
    assert_eq!(
        deterministic_sign(&signers[2].0, &agg_other, &[], &[], &digest, None),
        Err(Error::InvalidSignerCount)
    );
    assert_eq!(
        deterministic_sign(&signers[2].0, &agg_other, &pks[..2], &[], &digest, None),
        Err(Error::InvalidSecretKey)
    );

    // Complete 3-of-3 signing using the hedged stateless last-signer output.
    let aggnonce = nonce_agg(&[pn_ctr, pn1, pn2_hedged]).unwrap();
    let session = ctx.start_session(&aggnonce, &digest).unwrap();
    let psig0 = session.partial_sign(sn_ctr, &signers[0].0).unwrap();
    let psig1 = session.partial_sign(sn1, &signers[1].0).unwrap();

    session
        .partial_verify(&psig0, &pn_ctr, &signers[0].1)
        .unwrap();
    session.partial_verify(&psig1, &pn1, &signers[1].1).unwrap();
    session
        .partial_verify(&psig2_hedged, &pn2_hedged, &signers[2].1)
        .unwrap();

    let sig = session
        .aggregate_partial_sigs(&[psig0, psig1, psig2_hedged])
        .unwrap();
    verify(&ctx.aggregate_public_key(), &digest, &sig).unwrap();

    // Single-signer deterministic_sign accepts an all-zero identity AggNonce (`cpoint_ext`) and tweaks.
    let tw = Tweak::from_wide_bytes(fill_pattern(43, 7));
    let single_ctx = KeyAggContext::aggregate(&[signers[0].1])
        .unwrap()
        .apply_tweak(&tw)
        .unwrap();
    let id_agg = AggNonce::from_bytes([0u8; AGGNONCE_LEN]).unwrap();
    let (pn_single, psig_single) =
        deterministic_sign(&signers[0].0, &id_agg, &[signers[0].1], &[tw], &digest, None).unwrap();
    let single_agg = nonce_agg(&[pn_single]).unwrap();
    let single_session = single_ctx.start_session(&single_agg, &digest).unwrap();
    single_session
        .partial_verify(&psig_single, &pn_single, &signers[0].1)
        .unwrap();
    let single_sig = single_session
        .aggregate_partial_sigs(&[psig_single])
        .unwrap();
    verify(&single_ctx.aggregate_public_key(), &digest, &single_sig).unwrap();
}

#[test]
fn musig2_identifiable_aborts_key_binding_and_infinity_fallback() {
    let signers = make_signers(2, 0x45);
    let pks = [signers[0].1, signers[1].1];
    let ctx = KeyAggContext::aggregate(&pks).unwrap();
    let digest: Digest = fill_pattern(97, 1);

    let (sn0, pn0) = nonce_gen(&[0x10; 32], &pks[0], NonceGenOptions::default()).unwrap();
    let (sn1, pn1) = nonce_gen(&[0x20; 32], &pks[1], NonceGenOptions::default()).unwrap();
    let aggnonce = nonce_agg(&[pn0, pn1]).unwrap();
    let session = ctx.start_session(&aggnonce, &digest).unwrap();

    // Wrong sk for secnonce fails key-binding check with InvalidNonce (and consumes secnonce).
    let (sn_wrong, _) = nonce_gen(&[0x30; 32], &pks[0], NonceGenOptions::default()).unwrap();
    assert_eq!(
        session.partial_sign(sn_wrong, &signers[1].0),
        Err(Error::InvalidNonce)
    );

    let psig0 = session.partial_sign(sn0, &signers[0].0).unwrap();
    let psig1 = session.partial_sign(sn1, &signers[1].0).unwrap();

    // Identifiable aborts: blame corrupted psig, swapped pubnonce, wrong pk, or wrong session.
    let bad_s = (Scalar::from_bytes(psig0.to_bytes()).unwrap() + Scalar::one()).to_bytes();
    let bad_psig0 = PartialSignature::from_bytes(bad_s).unwrap();
    assert_eq!(
        session.partial_verify(&bad_psig0, &pn0, &pks[0]),
        Err(Error::VerificationFailed)
    );
    assert_eq!(
        session.partial_verify(&psig0, &pn1, &pks[0]),
        Err(Error::VerificationFailed)
    );
    assert_eq!(
        session.partial_verify(&psig0, &pn0, &pks[1]),
        Err(Error::VerificationFailed)
    );
    session.partial_verify(&psig1, &pn1, &pks[1]).unwrap();

    let other_digest = [0xEEu8; 32];
    let other_session = ctx.start_session(&aggnonce, &other_digest).unwrap();
    assert_eq!(
        other_session.partial_verify(&psig0, &pn0, &pks[0]),
        Err(Error::VerificationFailed)
    );

    // Opposite PubNonces cancel in nonce_agg -> all-zero identity AggNonce -> Session substitutes R = G.
    let r1 = Element::from_slice(&pn0.as_bytes()[..56]).unwrap();
    let r2 = Element::from_slice(&pn0.as_bytes()[56..]).unwrap();
    let mut neg_pn_bytes = [0u8; PUBNONCE_LEN];
    neg_pn_bytes[..56].copy_from_slice((-r1).as_bytes());
    neg_pn_bytes[56..].copy_from_slice((-r2).as_bytes());
    let neg_pn0 = PubNonce::from_bytes(neg_pn_bytes).unwrap();

    let cancelled_agg = nonce_agg(&[pn0, neg_pn0]).unwrap();
    assert_eq!(cancelled_agg.as_bytes(), &[0u8; AGGNONCE_LEN]);
    let inf_session = ctx.start_session(&cancelled_agg, &digest).unwrap();
    assert_eq!(
        inf_session.final_nonce().as_bytes(),
        Element::generator().as_bytes()
    );
}

#[test]
fn musig2_validation_serialization_and_edge_cases() {
    let signers = make_signers(2, 0x88);
    let pks = [signers[0].1, signers[1].1];
    let ctx = KeyAggContext::aggregate(&pks).unwrap();

    // Empty slices -> InvalidSignerCount.
    assert_eq!(sort_pubkeys(&mut []), Err(Error::InvalidSignerCount));
    assert_eq!(key_agg(&[]), Err(Error::InvalidSignerCount));
    assert_eq!(nonce_agg(&[]), Err(Error::InvalidSignerCount));

    let id_agg = AggNonce::from_bytes([0u8; AGGNONCE_LEN]).unwrap();
    let session = ctx.start_session(&id_agg, &[0x12; 32]).unwrap();
    assert_eq!(
        session.aggregate_partial_sigs(&[]),
        Err(Error::InvalidSignerCount)
    );

    // Identity PubNonce rejected, identity AggNonce accepted.
    assert_eq!(
        PubNonce::from_bytes([0u8; PUBNONCE_LEN]),
        Err(Error::InvalidNonce)
    );
    assert!(AggNonce::from_bytes([0u8; AGGNONCE_LEN]).is_ok());

    // Non-canonical AggNonce and PartialSignature rejected.
    assert_eq!(
        AggNonce::from_bytes([0xFFu8; AGGNONCE_LEN]),
        Err(Error::InvalidNonce)
    );
    assert_eq!(
        PartialSignature::from_bytes([0xFFu8; PARTIAL_SIG_LEN]),
        Err(Error::InvalidPartialSig)
    );

    // Tweak cancelling aggregate public key to identity fails with DerivationFailed.
    // For single signer [P0], aggregate key is a0 * P0 = (a0 * sk0) * G; cancel with single key:
    let single_ctx = KeyAggContext::aggregate(&[signers[0].1]).unwrap();
    // Since single key's agg_pubkey == a * sk0 * G, verify identity cancellation directly by
    // computing the exact cancelling tweak via scalar subtraction? Even better: construct a
    // KeyAggContext whose agg_pubkey = sk0 * G and cancel with -sk0!
    let mut ctx_bytes = single_ctx.to_bytes();
    ctx_bytes[..56].copy_from_slice(signers[0].1.as_bytes());
    let custom_ctx = KeyAggContext::from_bytes(ctx_bytes).unwrap();
    let cancel_tweak = Tweak::from_scalar(&-&signers[0].0.to_scalar());
    assert_eq!(
        custom_ctx.apply_tweak(&cancel_tweak),
        Err(Error::DerivationFailed)
    );

    // KeyAggContext serialization & corruption rejection.
    let roundtrip = KeyAggContext::from_slice(&ctx.to_bytes()).unwrap();
    assert_eq!(roundtrip, ctx);
    let mut bad_ctx_bytes = ctx.to_bytes();
    bad_ctx_bytes[0..56].fill(0); // identity agg_pubkey
    assert_eq!(
        KeyAggContext::from_bytes(bad_ctx_bytes),
        Err(Error::InvalidContext)
    );
    let mut bad_second_bytes = ctx.to_bytes();
    bad_second_bytes[144..200].fill(0xFF); // non-canonical second_key
    assert_eq!(
        KeyAggContext::from_bytes(bad_second_bytes),
        Err(Error::InvalidContext)
    );
    assert_eq!(
        KeyAggContext::from_slice(&[0u8; 10]),
        Err(Error::InvalidLength {
            expected: KEYAGG_CTX_LEN,
            actual: 10,
        })
    );

    // Hex Display / FromStr round-trips for PubNonce, AggNonce, PartialSignature.
    let (sn, pn) = nonce_gen(&[0x44; 32], &pks[0], NonceGenOptions::default()).unwrap();
    let pn_hex = pn.to_string();
    assert_eq!(PubNonce::from_str(&pn_hex).unwrap(), pn);
    let an = nonce_agg(&[pn]).unwrap();
    assert_eq!(AggNonce::from_str(&an.to_string()).unwrap(), an);
    let ses = ctx.start_session(&an, &[0x99; 32]).unwrap();
    let psig = ses.partial_sign(sn, &signers[0].0).unwrap();
    assert_eq!(PartialSignature::from_str(&psig.to_string()).unwrap(), psig);
}

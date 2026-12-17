//! Comprehensive integration tests for the high-level `schnorr448` crate.

#![allow(missing_docs)]

use core::str::FromStr;

use schnorr448::{
    AuxRand, CHAIN_CODE_LEN, ChainCode, ChildIndex, Digest, EXTENDED_KEY_LEN, Error,
    ExtendedPublicKey, ExtendedSecretKey, HARDENED_BIT, Keypair, PUBLIC_KEY_LEN, PublicKey,
    SECRET_KEY_LEN, SIGNATURE_LEN, SecretKey, Signature, TWEAK_LEN, Tweak, Xprv, Xpub,
    decaf448::{Element, Scalar},
    derive_child_public, derive_child_secret, master_from_seed, sign, to_extended_public, verify,
    verify_raw, zeroize,
};

fn decode_hex<const N: usize>(hex: &str) -> [u8; N] {
    let clean: String = hex.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    assert_eq!(clean.len(), N * 2);
    let mut out = [0u8; N];
    for (i, pair) in clean.as_bytes().chunks_exact(2).enumerate() {
        let hi = (pair[0] as char).to_digit(16).unwrap() as u8;
        let lo = (pair[1] as char).to_digit(16).unwrap() as u8;
        out[i] = (hi << 4) | lo;
    }
    out
}

fn fill_pattern<const N: usize>(mul: u8, bias: u8) -> [u8; N] {
    let mut out = [0u8; N];
    for (i, b) in out.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(mul).wrapping_add(bias);
    }
    out
}

fn deterministic_sk_bytes(mul_step: usize, add_bias: usize, msb: u8) -> [u8; 56] {
    let mut out = [0u8; 56];
    for (i, b) in out.iter_mut().take(55).enumerate() {
        *b = (i * mul_step + add_bias) as u8;
    }
    out[55] = msb;
    out
}

fn add_bytes_56(a: [u8; 56], b: [u8; 56]) -> [u8; 56] {
    let mut out = [0u8; 56];
    let mut carry = 0u16;
    for i in 0..56 {
        let sum = u16::from(a[i]) + u16::from(b[i]) + carry;
        out[i] = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0);
    out
}

fn scalar_l_minus_1() -> [u8; 56] {
    decode_hex(
        "f24458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c \
         ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f",
    )
}

fn scalar_l() -> [u8; 56] {
    decode_hex(
        "f34458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c \
         ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f",
    )
}

fn scalar_l_plus_1() -> [u8; 56] {
    decode_hex(
        "f44458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c \
         ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f",
    )
}

fn scalar_pow446() -> [u8; 56] {
    decode_hex(
        "00000000 00000000 00000000 00000000 00000000 00000000 00000000 \
         00000000 00000000 00000000 00000000 00000000 00000000 00000040",
    )
}

fn field_p() -> [u8; 56] {
    decode_hex(
        "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff \
         feffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
    )
}

fn field_p_plus_1() -> [u8; 56] {
    decode_hex(
        "00000000 00000000 00000000 00000000 00000000 00000000 00000000 \
         ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
    )
}

fn invalid_elem_non_canonical() -> [u8; 56] {
    decode_hex(
        "8e24f838 059ee9fe f1e20912 6defe53d cd74ef9b 6304601c 6966099e \
         ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
    )
}

fn invalid_elem_negative_lsb() -> [u8; 56] {
    decode_hex(
        "15141bd2 121837ef 71a0016b d11be757 507221c2 6542244f 23806f3f \
         d3496b7d 4c368262 76f3bf5d eea2c60c 4fa4cec6 9946876d a497e795",
    )
}

fn invalid_elem_non_square() -> [u8; 56] {
    decode_hex(
        "58ad4871 5c9a1025 69b68b88 362a4b06 45781f5a 19eb7e59 c6a4686f \
         d0f0750f f42e3d7a f1ab38c2 9d69b670 f3125891 9c9fdbf6 093d06c0",
    )
}

#[test]
fn matches_independent_python_rfc9496_bip32_schnorr_oracle() {
    let seed: [u8; 32] = core::array::from_fn(|i| i as u8);
    let master = Xprv::master_from_seed(&seed).unwrap();
    let child = master.derive_path_str("m/44'/7").unwrap();
    let child_xpub = child.to_extended_public();

    let expected_sk = decode_hex::<56>(
        "690daa824dd6feec608b2c83bdadefc0999b06404e277dbe40779049b3f1e373\
         5f922bef6e4042d7971eaf875f6941afdd179151c6738925",
    );
    let expected_pk = decode_hex::<56>(
        "2cae703a07e5630f22ea37dfc7faf0198cdb88c6e780a088b47b173dbef35546\
         1ec210a275b7e4739a66c3ec41e7a89ee77879e7feca17c5",
    );
    let expected_cc =
        decode_hex::<32>("54f4dfd4ea5b8fb1af315694ed01a41ebb14760e1cc748a73197b385ab061c65");
    let digest: Digest =
        decode_hex::<32>("6a946b351b37bd7b8ca6800318de5ae6a5a21372fc93c83814b38467590fbff8");
    let expected_sig_hedged = decode_hex::<112>(
        "7eef5118ce5fabfbdb190620de236b4f5a4b8dc0119020ae929696caad127c6e\
         973062ffb1f7bdbf4e357ea40bf8b884603e5f071215eeb0669dd619ce8179a9\
         b638c7f7c5942be857348eb1e7a0bbdf28bf8823647763bf98a01ea7ecbe5580\
         6a8236791fbeee2defd0f8b44934111a",
    );
    let expected_sig_det = decode_hex::<112>(
        "d4d610a8f24f02cc78acf029128a09ee1422f9d1d3a2b6590c66557cb3691510\
         ca552332fb9b5162b7c16741f8854f6964aed4e41d98e2a42f76a6e7daf15ce1\
         51d888afd304d78bc110e2eef0831765685b495505db2a542507d273dc7358ed\
         7592a071ae280213a6adc2bf86e24300",
    );

    assert_eq!(child.secret_key_bytes(), &expected_sk);
    assert_eq!(child.chain_code().as_bytes(), &expected_cc);
    assert_eq!(child_xpub.public_key_bytes(), &expected_pk);
    assert_eq!(child_xpub.chain_code().as_bytes(), &expected_cc);

    let sig_hedged = child.sign_hedged(&digest, &[0xA5; 32]).unwrap();
    let sig_det = child.sign_deterministic(&digest).unwrap();
    let sig_zero_aux = child.sign_hedged(&digest, &[0x00; 32]).unwrap();

    assert_eq!(sig_hedged.as_bytes(), &expected_sig_hedged);
    assert_eq!(sig_det.as_bytes(), &expected_sig_det);
    assert_eq!(sig_det, sig_zero_aux);

    child_xpub.verify(&digest, &sig_hedged).unwrap();
    child_xpub.verify(&digest, &sig_det).unwrap();
}

#[test]
fn schnorr_determinism_hedging_and_keypair_roundtrip() {
    let sk = SecretKey::from_bytes(deterministic_sk_bytes(37, 13, 0x2a)).unwrap();
    let kp = Keypair::from_secret_key(sk.clone());
    assert_eq!(kp.secret_key(), &sk);
    assert_eq!(kp.public_key(), &sk.public_key());

    let digest: Digest = fill_pattern(29, 7);
    let aux_a: AuxRand = fill_pattern(17, 5);
    let aux_b: AuxRand = fill_pattern(89, 23);

    let s_det_1 = sign(&sk, &digest, None).unwrap();
    let s_det_2 = kp.sign_deterministic(&digest).unwrap();
    let s_zero = kp.sign_hedged(&digest, &[0u8; 32]).unwrap();
    assert_eq!(s_det_1, s_det_2);
    assert_eq!(s_det_1, s_zero);

    let s_a1 = kp.sign_hedged(&digest, &aux_a).unwrap();
    let s_a2 = sk.sign(&digest, Some(&aux_a)).unwrap();
    let s_b = kp.sign_hedged(&digest, &aux_b).unwrap();
    assert_eq!(s_a1, s_a2);
    assert_ne!(s_det_1, s_a1);
    assert_ne!(s_det_1, s_b);
    assert_ne!(s_a1, s_b);
    assert_ne!(s_a1.r_bytes(), s_b.r_bytes());

    for sig in [s_det_1, s_a1, s_b] {
        kp.verify(&digest, &sig).unwrap();
        verify(kp.public_key(), &digest, &sig).unwrap();
        verify_raw(kp.public_key().as_bytes(), &digest, sig.as_bytes()).unwrap();
    }
}

#[test]
fn schnorr_boundary_keys_malleability_and_bit_flips() {
    let digest: Digest = fill_pattern(41, 9);
    let aux: AuxRand = fill_pattern(53, 11);

    // Invalid secret keys: 0, l, l + 1, 2^446, 0xFF..FF.
    for bad_sk in [
        [0u8; 56],
        scalar_l(),
        scalar_l_plus_1(),
        scalar_pow446(),
        [0xFFu8; 56],
    ] {
        assert_eq!(SecretKey::from_bytes(bad_sk), Err(Error::InvalidSecretKey));
    }

    // Valid boundary secret keys: 1 and l - 1.
    let mut one_bytes = [0u8; 56];
    one_bytes[0] = 1;
    for extreme_sk_bytes in [one_bytes, scalar_l_minus_1()] {
        let sk = SecretKey::from_bytes(extreme_sk_bytes).unwrap();
        let pk = sk.public_key();
        let sig_d = sk.sign_deterministic(&digest).unwrap();
        let sig_h = sk.sign_hedged(&digest, &aux).unwrap();
        pk.verify(&digest, &sig_d).unwrap();
        pk.verify(&digest, &sig_h).unwrap();
    }

    let sk = SecretKey::from_bytes(deterministic_sk_bytes(71, 19, 0x2e)).unwrap();
    let pk = sk.public_key();
    let other_pk = SecretKey::from_bytes(deterministic_sk_bytes(89, 47, 0x2c))
        .unwrap()
        .public_key();
    let sig = sk.sign_hedged(&digest, &aux).unwrap();

    // Invalid public keys: identity, >= p, negative LSB, non-square.
    let mut gen_neg_lsb = Element::generator().to_bytes();
    gen_neg_lsb[0] |= 1;
    for bad_pk in [
        [0u8; 56],
        field_p(),
        field_p_plus_1(),
        [0xFFu8; 56],
        invalid_elem_non_canonical(),
        invalid_elem_negative_lsb(),
        gen_neg_lsb,
        invalid_elem_non_square(),
    ] {
        assert_eq!(PublicKey::from_bytes(bad_pk), Err(Error::InvalidPublicKey));
        assert_eq!(
            verify_raw(&bad_pk, &digest, sig.as_bytes()),
            Err(Error::InvalidPublicKey)
        );
    }

    // Non-canonical R encodings -> InvalidSignature.
    let mut r_neg_lsb = *sig.r_bytes();
    r_neg_lsb[0] |= 1;
    for bad_r in [
        field_p(),
        field_p_plus_1(),
        [0xFFu8; 56],
        invalid_elem_non_canonical(),
        invalid_elem_negative_lsb(),
        r_neg_lsb,
        invalid_elem_non_square(),
    ] {
        assert_eq!(
            Signature::from_components(bad_r, *sig.s_bytes()),
            Err(Error::InvalidSignature)
        );
        let mut raw = sig.to_bytes();
        raw[..56].copy_from_slice(&bad_r);
        assert_eq!(
            verify_raw(pk.as_bytes(), &digest, &raw),
            Err(Error::InvalidSignature)
        );
    }

    // Non-canonical s encodings (l, l + 1, s + l, 2^446, 0xFF..FF) -> InvalidSignature.
    let s_plus_l = add_bytes_56(*sig.s_bytes(), scalar_l());
    for bad_s in [
        scalar_l(),
        scalar_l_plus_1(),
        s_plus_l,
        scalar_pow446(),
        [0xFFu8; 56],
    ] {
        assert_eq!(
            Signature::from_components(*sig.r_bytes(), bad_s),
            Err(Error::InvalidSignature)
        );
        let mut raw = sig.to_bytes();
        raw[56..].copy_from_slice(&bad_s);
        assert_eq!(
            verify_raw(pk.as_bytes(), &digest, &raw),
            Err(Error::InvalidSignature)
        );
    }

    // Negated canonical s (-s mod l) constructs a syntactically valid Signature
    // but fails verification with VerificationFailed.
    let neg_s = (-sig.s_scalar()).to_bytes();
    let neg_s_sig = Signature::from_components(*sig.r_bytes(), neg_s).unwrap();
    assert_eq!(
        pk.verify(&digest, &neg_s_sig),
        Err(Error::VerificationFailed)
    );
    assert_eq!(
        other_pk.verify(&digest, &sig),
        Err(Error::VerificationFailed)
    );

    // Single-bit flips across pk, digest, R, and s.
    for i in 0..56 {
        let mut flipped_pk = pk.to_bytes();
        flipped_pk[i] ^= 1u8 << (i & 7);
        let expected = if PublicKey::from_bytes(flipped_pk).is_ok() {
            Error::VerificationFailed
        } else {
            Error::InvalidPublicKey
        };
        assert_eq!(
            verify_raw(&flipped_pk, &digest, sig.as_bytes()),
            Err(expected)
        );
    }
    for i in 0..32 {
        let mut flipped_digest = digest;
        flipped_digest[i] ^= 1u8 << (i & 7);
        assert_eq!(
            pk.verify(&flipped_digest, &sig),
            Err(Error::VerificationFailed)
        );
    }
    for i in 0..112 {
        let mut flipped_sig = sig.to_bytes();
        flipped_sig[i] ^= 1u8 << (i & 7);
        let expected = if Signature::from_bytes(flipped_sig).is_ok() {
            Error::VerificationFailed
        } else {
            Error::InvalidSignature
        };
        assert_eq!(
            verify_raw(pk.as_bytes(), &digest, &flipped_sig),
            Err(expected)
        );
    }
}

#[test]
fn bip32_seed_bounds_child_index_parsing_and_homomorphism() {
    let seed = fill_pattern::<128>(67, 13);
    for short_len in [0usize, 1, 15] {
        assert_eq!(
            master_from_seed(&seed[..short_len]),
            Err(Error::InvalidSeed)
        );
    }

    let m16 = master_from_seed(&seed[..16]).unwrap();
    let m32 = master_from_seed(&seed[..32]).unwrap();
    let m64 = master_from_seed(&seed[..64]).unwrap();
    let m128 = master_from_seed(&seed[..128]).unwrap();
    assert_ne!(m16, m32);
    assert_ne!(m32, m64);
    assert_ne!(m64, m128);

    // ChildIndex bounds, Display, and FromStr.
    assert_eq!(
        ChildIndex::normal(HARDENED_BIT),
        Err(Error::InvalidChildIndex)
    );
    assert_eq!(
        ChildIndex::hardened(HARDENED_BIT),
        Err(Error::InvalidChildIndex)
    );
    let h44 = ChildIndex::hardened(44).unwrap();
    assert!(h44.is_hardened());
    assert!(!h44.is_normal());
    assert_eq!(h44.index(), 44);
    assert_eq!(h44.to_raw(), HARDENED_BIT | 44);
    assert_eq!(h44.to_string(), "44'");
    assert_eq!("44'".parse::<ChildIndex>().unwrap(), h44);
    assert_eq!("44h".parse::<ChildIndex>().unwrap(), h44);
    assert_eq!("44H".parse::<ChildIndex>().unwrap(), h44);

    let n7 = ChildIndex::normal(7).unwrap();
    assert!(n7.is_normal());
    assert!(!n7.is_hardened());
    assert_eq!(n7.index(), 7);
    assert_eq!(n7.to_string(), "7");
    assert_eq!("7".parse::<ChildIndex>().unwrap(), n7);

    for bad_idx in ["", "'", "h", "+7", "-1", "2147483648", "2147483648'", "44x"] {
        assert_eq!(bad_idx.parse::<ChildIndex>(), Err(Error::InvalidChildIndex));
    }

    // Multi-level path homomorphism: m / 44' / 0' / 0' / 0 / 7 / 42.
    let acct_xprv = m64.derive_path_str("m/44'/0'/0'").unwrap();
    let acct_xprv_iter = m64
        .derive_path([HARDENED_BIT | 44, HARDENED_BIT, HARDENED_BIT])
        .unwrap();
    assert_eq!(acct_xprv, acct_xprv_iter);
    assert_eq!(m64.derive_path_str("m").unwrap(), m64);

    let acct_xpub: Xpub = to_extended_public(&acct_xprv);
    assert_eq!(acct_xpub.derive_path_str("M").unwrap(), acct_xpub);
    assert_eq!(
        derive_child_public(&acct_xpub, HARDENED_BIT),
        Err(Error::HardenedPublicDerivation)
    );
    assert_eq!(
        acct_xpub.derive_path_str("0'/7"),
        Err(Error::HardenedPublicDerivation)
    );

    for bad_path in ["", "m/", "M/", "m//0", "0/7/", "/0/7"] {
        assert_eq!(
            acct_xprv.derive_path_str(bad_path),
            Err(Error::InvalidChildIndex)
        );
        assert_eq!(
            acct_xpub.derive_path_str(bad_path),
            Err(Error::InvalidChildIndex)
        );
    }

    let leaf_xprv_1 = acct_xprv.derive_path_str("0/7/42").unwrap();
    let leaf_xprv_2 = m64.derive_path_str("m/44'/0'/0'/0/7/42").unwrap();
    let leaf_xpub_1 = acct_xpub.derive_path_str("0/7/42").unwrap();
    let leaf_xpub_2 = acct_xpub.derive_path_str("M/0/7/42").unwrap();
    let leaf_xpub_3 = acct_xpub.derive_path([0u32, 7, 42]).unwrap();

    assert_eq!(leaf_xprv_1, leaf_xprv_2);
    assert_eq!(leaf_xprv_1.to_extended_public(), leaf_xpub_1);
    assert_eq!(leaf_xpub_1, leaf_xpub_2);
    assert_eq!(leaf_xpub_1, leaf_xpub_3);

    // Highest normal index (0x7FFF_FFFF) matches across secret and public derivation.
    let max_norm = HARDENED_BIT - 1;
    let max_prv = derive_child_secret(&acct_xprv, max_norm).unwrap();
    let max_pub = derive_child_public(&acct_xpub, max_norm).unwrap();
    assert_eq!(max_prv.to_extended_public(), max_pub);
}

#[test]
fn homomorphic_tweaking_and_cancellation() {
    let sk = SecretKey::from_bytes(deterministic_sk_bytes(43, 17, 0x2d)).unwrap();
    let pk = sk.public_key();

    // Zero tweak is a no-op.
    let zero_tweak = Tweak::zero();
    assert_eq!(sk.tweak_add(&zero_tweak).unwrap(), sk);
    assert_eq!(pk.tweak_add(&zero_tweak).unwrap(), pk);

    // Wide-reduced non-zero tweak preserves homomorphism and signs/verifies.
    let wide = fill_pattern::<112>(73, 19);
    let tweak = Tweak::from_wide_bytes(wide);
    let tweaked_sk = sk.tweak_add(&tweak).unwrap();
    let tweaked_pk = pk.tweak_add(&tweak).unwrap();
    assert_eq!(tweaked_sk.public_key(), tweaked_pk);

    let digest: Digest = fill_pattern(19, 3);
    let sig = tweaked_sk.sign_deterministic(&digest).unwrap();
    tweaked_pk.verify(&digest, &sig).unwrap();

    // Tweak cancellation: tweak = -sk mod l -> Error::DerivationFailed.
    let cancel_tweak = Tweak::from_scalar(&-&sk.to_scalar());
    assert_eq!(sk.tweak_add(&cancel_tweak), Err(Error::DerivationFailed));
    assert_eq!(pk.tweak_add(&cancel_tweak), Err(Error::DerivationFailed));

    // Non-canonical tweak (>= l) -> Error::InvalidTweak.
    assert_eq!(Tweak::from_bytes(scalar_l()), Err(Error::InvalidTweak));
}

#[test]
fn decaf448_scalar_and_element_group_laws() {
    let a = Scalar::from_wide_bytes(fill_pattern::<112>(31, 7));
    let b = Scalar::from_wide_bytes(fill_pattern::<112>(59, 13));
    let g = Element::generator();
    let id = Element::identity();

    assert!(id.is_identity());
    assert!(!g.is_identity());
    assert_eq!(
        PublicKey::try_from_element(id),
        Err(Error::InvalidPublicKey)
    );
    assert!(PublicKey::try_from_element(g).is_ok());

    assert_eq!(Element::scalar_mul_base(&Scalar::zero()), id);
    assert_eq!(Element::scalar_mul_base(&Scalar::one()), g);

    let ag = Element::scalar_mul_base(&a);
    let bg = Element::scalar_mul_base(&b);
    assert_eq!(Element::scalar_mul_base(&(&a + &b)), ag + bg);
    assert_eq!(Element::scalar_mul_base(&(&a - &b)), ag - bg);
    assert_eq!(Element::scalar_mul_base(&-&a), -ag);
    assert_eq!(Element::scalar_mul_base(&(&a * &b)), bg * &a);

    let lm1 = Scalar::from_bytes(scalar_l_minus_1()).unwrap();
    assert!((&lm1 + &Scalar::one()).is_zero());
}

#[test]
fn serialization_hex_formatting_and_secret_redaction() {
    let seed = fill_pattern::<32>(97, 29);
    let xprv = ExtendedSecretKey::master_from_seed(&seed).unwrap();
    let xpub = xprv.to_extended_public();
    let sk = xprv.secret_key();
    let pk = xpub.public_key();
    let cc = xpub.chain_code();
    let kp = sk.keypair();
    let sig = sk.sign_deterministic(&[0x55; 32]).unwrap();
    let tweak = Tweak::from_scalar(&Scalar::one());

    // Debug output on secret-bearing types MUST redact secrets.
    for dbg in [
        format!("{sk:?}"),
        format!("{xprv:?}"),
        format!("{kp:?}"),
        format!("{tweak:?}"),
        format!("{:?}", sk.to_scalar()),
    ] {
        assert!(dbg.contains("[REDACTED]"), "unredacted debug output: {dbg}");
    }

    // Public hex Display / UpperHex / FromStr round-trips.
    let pk_hex = pk.to_string();
    let pk_upper = format!("{pk:X}");
    assert_eq!(pk_hex.len(), PUBLIC_KEY_LEN * 2);
    assert_eq!(PublicKey::from_str(&pk_hex).unwrap(), pk);
    assert_eq!(PublicKey::from_str(&pk_upper).unwrap(), pk);

    let sig_hex = sig.to_string();
    let sig_upper = format!("{sig:X}");
    assert_eq!(sig_hex.len(), SIGNATURE_LEN * 2);
    assert_eq!(Signature::from_str(&sig_hex).unwrap(), sig);
    assert_eq!(Signature::from_str(&sig_upper).unwrap(), sig);

    let cc_hex = cc.to_string();
    assert_eq!(cc_hex.len(), CHAIN_CODE_LEN * 2);
    assert_eq!(ChainCode::from_str(&cc_hex).unwrap(), cc);

    let xpub_hex = xpub.to_string();
    let xpub_upper = format!("{xpub:X}");
    assert_eq!(xpub_hex.len(), EXTENDED_KEY_LEN * 2);
    assert_eq!(ExtendedPublicKey::from_str(&xpub_hex).unwrap(), xpub);
    assert_eq!(ExtendedPublicKey::from_str(&xpub_upper).unwrap(), xpub);

    // Byte slice round-trips and wrong-length errors.
    assert_eq!(SecretKey::from_slice(&sk.to_bytes()).unwrap(), sk);
    assert_eq!(
        ExtendedSecretKey::from_slice(&xprv.to_bytes()).unwrap(),
        xprv
    );
    assert_eq!(
        ExtendedPublicKey::from_slice(&xpub.to_bytes()).unwrap(),
        xpub
    );
    assert_eq!(Signature::from_slice(&sig.to_bytes()).unwrap(), sig);

    assert_eq!(
        SecretKey::from_slice(&[1u8; 55]),
        Err(Error::InvalidLength {
            expected: SECRET_KEY_LEN,
            actual: 55,
        })
    );
    assert_eq!(
        PublicKey::from_slice(&[1u8; 57]),
        Err(Error::InvalidLength {
            expected: PUBLIC_KEY_LEN,
            actual: 57,
        })
    );
    assert_eq!(
        Signature::from_slice(&[0u8; 111]),
        Err(Error::InvalidLength {
            expected: SIGNATURE_LEN,
            actual: 111,
        })
    );
    assert_eq!(
        Tweak::from_slice(&[0u8; 10]),
        Err(Error::InvalidLength {
            expected: TWEAK_LEN,
            actual: 10,
        })
    );
    assert_eq!(PublicKey::from_str("deadbeef"), Err(Error::InvalidHex));
    assert_eq!(
        SecretKey::from_str(&"zz".repeat(SECRET_KEY_LEN)),
        Err(Error::InvalidHex)
    );

    // Explicit zeroize helper check.
    let mut secret_buf = [0xAAu8; 64];
    zeroize(&mut secret_buf);
    assert_eq!(secret_buf, [0u8; 64]);
    zeroize(&mut []);
}

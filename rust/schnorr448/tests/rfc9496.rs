//! [RFC 9496 Appendix B](https://www.rfc-editor.org/rfc/rfc9496#appendix-B)
//! encodings through the safe Rust API and the linked C ABI.
//! B.3 supplies additional encoded points only. The dependency has no MAP API.

use schnorr448::{
    AggNonce, Error, PubNonce, PublicKey, Signature,
    decaf448::{Element, Scalar},
};

fn vectors(section: &str, count: usize) -> Vec<[u8; 56]> {
    let rows: Vec<_> = include_str!("rfc9496.txt")
        .lines()
        .map(|line| line.split_once(' ').unwrap())
        .filter(|(label, _)| *label == section)
        .map(|(_, hex)| {
            assert_eq!(hex.len(), 112);
            core::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
        })
        .collect();
    assert_eq!(rows.len(), count);
    rows
}

fn nonce_encodings(point: [u8; 56]) -> [[u8; 112]; 2] {
    let mut result = [[0; 112]; 2];
    let g = Element::generator().to_bytes();
    result[0][..56].copy_from_slice(&point);
    result[0][56..].copy_from_slice(&g);
    result[1][..56].copy_from_slice(&g);
    result[1][56..].copy_from_slice(&point);
    result
}

#[test]
fn b1_multiples_of_the_generator_and_identity_rules() {
    let g = Element::generator();
    let mut sum = Element::identity();
    for (i, bytes) in vectors("B.1", 16).into_iter().enumerate() {
        let point = Element::from_bytes(bytes).unwrap();
        let mut scalar = [0; 56];
        scalar[0] = i as u8;
        let multiple = Element::scalar_mul_base(&Scalar::from_bytes(scalar).unwrap());
        assert_eq!(point, sum);
        assert_eq!(multiple.to_bytes(), bytes);
        assert_eq!(point.is_identity(), i == 0);
        if i == 0 {
            assert_eq!(PublicKey::from_bytes(bytes), Err(Error::InvalidPublicKey));
        } else {
            assert_eq!(PublicKey::from_bytes(bytes).unwrap().to_bytes(), bytes);
        }
        for pair in nonce_encodings(bytes) {
            assert_eq!(AggNonce::from_bytes(pair).unwrap().to_bytes(), pair);
            if i == 0 {
                assert_eq!(PubNonce::from_bytes(pair), Err(Error::InvalidNonce));
            } else {
                assert_eq!(PubNonce::from_bytes(pair).unwrap().to_bytes(), pair);
            }
        }
        sum = sum + g;
    }
}

#[test]
fn b2_invalid_encodings_in_each_protocol_role() {
    for bad in vectors("B.2", 21) {
        assert_eq!(Element::from_bytes(bad), Err(Error::InvalidElement));
        assert_eq!(PublicKey::from_bytes(bad), Err(Error::InvalidPublicKey));
        assert_eq!(
            Signature::from_components(bad, [0; 56]),
            Err(Error::InvalidSignature)
        );
        for pair in nonce_encodings(bad) {
            assert_eq!(PubNonce::from_bytes(pair), Err(Error::InvalidNonce));
            assert_eq!(AggNonce::from_bytes(pair), Err(Error::InvalidNonce));
        }
    }
}

#[test]
fn b3_encoded_outputs_round_trip_through_group_operations() {
    let g = Element::generator();
    for bytes in vectors("B.3", 7) {
        let point = Element::from_bytes(bytes).unwrap();
        assert_eq!(((point + g) - g).to_bytes(), bytes);
        assert_eq!((point * &Scalar::one()).to_bytes(), bytes);
        assert_eq!(PublicKey::from_bytes(bytes).unwrap().to_bytes(), bytes);
    }
}

#[test]
fn decaf_requires_exactly_56_bytes() {
    for length in [0, 32, 55, 57, 112] {
        let input = &[0; 112][..length];
        let err = Error::InvalidLength {
            expected: 56,
            actual: length,
        };
        assert_eq!(Element::from_slice(input), Err(err));
        assert_eq!(Scalar::from_slice(input), Err(err));
        assert_eq!(PublicKey::from_slice(input), Err(err));
    }
}

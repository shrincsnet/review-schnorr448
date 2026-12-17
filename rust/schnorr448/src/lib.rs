//! Safe, zeroizing, `#[no_std]`-compatible Rust API for **hedged deterministic
//! SHA-256 Schnorr signatures**, **HMAC-SHA256 BIP-32-like hierarchical key
//! derivation**, and **MuSig2*** ($n$-of-$n$ two-round Schnorr
//! multi-signatures) over the RFC 9496 **Decaf448** prime-order elliptic curve
//! group. This profile adapts BIPs 32, 340 and 327 with its own transcripts
//! and wire formats.
//!
//! Built on top of [`schnorr448_ffi`], delegating all finite-field, scalar,
//! curve, encoding, transcript hashing, and constant-time secret wiping to the
//! freestanding Zig C static libraries (`libschnorr448.a` and
//! `libdecaf448.a`) with zero external Rust crate dependencies and zero heap
//! allocation.
//!
//! # Example
//!
//! ```
//! use schnorr448::{ChildIndex, ExtendedSecretKey};
//!
//! let seed = [0x42u8; 32];
//! let master = ExtendedSecretKey::master_from_seed(&seed)?;
//!
//! // Hardened account derivation: m / 44'
//! let account = master.derive_child(ChildIndex::hardened(44)?)?;
//! let account_xpub = account.to_extended_public();
//!
//! // Non-hardened homomorphic derivation: m / 44' / 7
//! let child_xprv = account.derive_child(ChildIndex::normal(7)?)?;
//! let child_xpub = account_xpub.derive_child(ChildIndex::normal(7)?)?;
//! assert_eq!(child_xprv.to_extended_public(), child_xpub);
//!
//! // Sign a 32-byte message digest (hedged with aux_rand) and verify with xpub
//! let digest = [0x11u8; 32];
//! let aux_rand = [0xA5u8; 32];
//! let sig = child_xprv.sign_hedged(&digest, &aux_rand)?;
//! child_xpub.verify(&digest, &sig)?;
//! # Ok::<(), schnorr448::Error>(())
//! ```

#![no_std]

#[cfg(any(feature = "std", test))]
extern crate std;

pub use schnorr448_ffi as ffi;

pub mod bip32;
pub mod decaf448;
mod error;
pub mod keys;
pub mod musig2;
pub mod schnorr;
mod util;

pub use bip32::{
    CHAIN_CODE_LEN, ChainCode, ChildIndex, EXTENDED_KEY_LEN, ExtendedPublicKey, ExtendedSecretKey,
    HARDENED_BIT, MIN_SEED_LEN, Xprv, Xpub, derive_child_public, derive_child_public_with_tweak,
    derive_child_secret, master_from_seed, to_extended_public,
};
pub use error::{Error, Result};
pub use keys::{Keypair, PUBLIC_KEY_LEN, PublicKey, SECRET_KEY_LEN, SecretKey, TWEAK_LEN, Tweak};
pub use musig2::{
    AGGNONCE_LEN, AggNonce, KEYAGG_CTX_LEN, KeyAggContext, NonceGenOptions, PARTIAL_SIG_LEN,
    PUBNONCE_LEN, PartialSignature, PubNonce, SECNONCE_LEN, SESSION_LEN, SESSION_RAND_LEN,
    SecNonce, Session, SessionRand, counter_nonce_gen, deterministic_sign, key_agg, nonce_agg,
    nonce_gen, sort_pubkeys,
};
pub use schnorr::{
    AUX_RAND_LEN, AuxRand, DIGEST_LEN, Digest, SIGNATURE_LEN, Signature, sign, verify, verify_raw,
};
pub use util::zeroize;

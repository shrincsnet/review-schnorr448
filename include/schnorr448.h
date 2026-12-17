/*
 * Decaf448 hedged deterministic SHA-256 Schnorr signatures, HMAC-SHA256
 * BIP-32-like hierarchical key derivation, and n-of-n MuSig2* C API
 * (`libschnorr448.a`). The algorithms adapt BIPs 32, 340 and 327 to
 * Decaf448 with project-specific transcripts and wire formats.
 *
 * Freestanding C99/C11 header requiring only <stddef.h>, <stdint.h>, and
 * "decaf448.h". The library has no libc runtime dependency and performs no
 * dynamic memory allocation. It links cleanly alongside libdecaf448.a with
 * zero duplicate symbols and reuses decaf448_scalar_t, decaf448_seckey_t,
 * decaf448_pubkey_t, decaf448_tweak_t, and common status codes directly from
 * decaf448.h.
 *
 * Protocol Specifications & Canonical Encodings:
 * - Underlying group: Decaf448 prime-order group (RFC 9496 Section 5) of
 *   order l = 2^446 - 13818066809895115352007386748515426880336692474882178609894547503885.
 * - Secret keys (decaf448_seckey_t): 56-byte canonical little-endian scalars
 *   in [1, l - 1] (zero and values >= l are rejected).
 * - Public keys (decaf448_pubkey_t): 56-byte canonical RFC 9496 encodings of
 *   non-identity group elements P = x * G (invalid encodings and identity are
 *   rejected).
 * - Scalar expansion uses the first 112 bytes of four domain-separated
 *   SHA-256 or HMAC-SHA256 blocks, reduced modulo l in little-endian order.
 *   This profile uses a wider input than the 64 bytes in RFC 9496 Section 5.4.
 * - Schnorr signatures (schnorr448_sig_t): 112-byte canonical (R || s) encoding
 *   over fixed 32-byte pre-hashed digests (schnorr448_digest_t), where R is a
 *   56-byte canonical Decaf448 element encoding and s is a 56-byte canonical
 *   little-endian scalar in [0, l - 1]. Signing hedges deterministic nonces
 *   with an optional 32-byte auxiliary randomness input (schnorr448_aux_rand_t);
 *   passing NULL behaves identically to 32 zero bytes for pure determinism.
 * - BIP-32-like extended keys: schnorr448_xprv_t (56-byte secret key + 32-byte
 *   chain code = 88 bytes) and schnorr448_xpub_t (56-byte public key + 32-byte
 *   chain code = 88 bytes). Seeds must be at least 16 bytes. Hardened child
 *   indices have index >= SCHNORR448_HARDENED_BIT (0x80000000u); non-hardened
 *   indices (< SCHNORR448_HARDENED_BIT) preserve exact public/private derivation
 *   homomorphism: xpub(derive_xprv(xprv, i)) == derive_xpub(xpub(xprv), i),
 *   and schnorr448_bip32_derive_xpub_tweak also exposes the additive child tweak
 *   for direct MuSig2 aggregate key tweaking.
 * - MuSig2* multi-signatures (modeled on BIP-0327): Cached-context two-round
 *   n-of-n signing using fixed-size stack structs (schnorr448_musig2_keyagg_ctx_t,
 *   schnorr448_musig2_session_t, schnorr448_musig2_secnonce_t). Aggregated
 *   signatures use this library's 112-byte (R || s) Decaf448 Schnorr format
 *   verifiable directly with schnorr448_verify(). All aggregate key tweaks are
 *   plain additive tweaks Q' = Q + t * G, tacc' = (tacc + t) mod l.
 *
 * General API Guarantees:
 * - Return values: All functions return SCHNORR448_OK (0) on success, or a
 *   negative error code from schnorr448_status_t (aliasing shared decaf448.h
 *   codes plus protocol codes -100 .. -109) on failure.
 * - Null safety: Passing NULL for any required pointer argument fails with
 *   SCHNORR448_ERR_NULL_PTR. Nullable arguments are explicitly annotated
 *   (aux_rand and tweaks when tweak_count == 0 in
 *   schnorr448_musig2_deterministic_sign; aux_rand in schnorr448_sign;
 *   sk, aggpk, digest, and extra_in when extra_in_len == 0 in
 *   schnorr448_musig2_nonce_gen; aggpk, digest, and extra_in when
 *   extra_in_len == 0 in schnorr448_musig2_counter_nonce_gen). Array pointers
 *   (seed, pubkeys, pubnonces, psigs) fail with SCHNORR448_ERR_NULL_PTR if NULL
 *   regardless of length/count. In schnorr448_musig2_partial_sign, a non-NULL
 *   secnonce is unconditionally zeroized even if another required pointer is
 *   NULL or any validation/signing error occurs.
 * - In-place aliasing: All functions stage results in local stack buffers
 *   before writing to output structs, so aliasing an output pointer with any
 *   input pointer (e.g., out_child == parent, out_ctx == ctx, or overlapping
 *   buffers) is always safe and produces identical results to non-aliased
 *   buffers.
 * - Timing descriptions below express design goals for valid inputs and
 *   fixed public parameters. Assurance depends on the target and toolchain.
 *   Clear caller-owned secrets with decaf448_zeroize().
 */

#ifndef SCHNORR448_H
#define SCHNORR448_H

#include <stddef.h>
#include <stdint.h>
#include "decaf448.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Protocol byte lengths and BIP-32 hardened derivation flag. */
#define SCHNORR448_SIG_LEN                 112u
#define SCHNORR448_DIGEST_LEN               32u
#define SCHNORR448_AUX_RAND_LEN             32u
#define SCHNORR448_CHAINCODE_LEN            32u
#define SCHNORR448_HARDENED_BIT     0x80000000u

/* MuSig2* fixed-size protocol byte lengths. */
#define SCHNORR448_MUSIG2_SESSION_RAND_LEN  32u
#define SCHNORR448_MUSIG2_SECNONCE_LEN     168u
#define SCHNORR448_MUSIG2_PUBNONCE_LEN     112u
#define SCHNORR448_MUSIG2_AGGNONCE_LEN     112u
#define SCHNORR448_MUSIG2_PSIG_LEN          56u
#define SCHNORR448_MUSIG2_KEYAGG_CTX_LEN   200u
#define SCHNORR448_MUSIG2_SESSION_LEN      368u

/*
 * Status and error codes returned by schnorr448 C API functions.
 * Shared core codes alias decaf448_status_t from decaf448.h; protocol-specific
 * codes occupy the non-overlapping range -100 .. -109.
 */
typedef enum {
    SCHNORR448_OK                       = DECAF448_OK,                /* Operation succeeded. */
    SCHNORR448_ERR_NULL_PTR             = DECAF448_ERR_NULL_PTR,      /* A required pointer argument was NULL. */
    SCHNORR448_ERR_INVALID_KEY          = DECAF448_ERR_INVALID_KEY,   /* Secret/public key is invalid, zero, or identity. */
    SCHNORR448_ERR_INVALID_TWEAK        = DECAF448_ERR_INVALID_TWEAK, /* Additive tweak scalar is not canonical (>= l). */
    SCHNORR448_ERR_INVALID_SIG          = -100, /* Signature has non-canonical R or s >= l. */
    SCHNORR448_ERR_VERIFY_FAILED        = -101, /* Signature or partial signature equation did not hold. */
    SCHNORR448_ERR_INVALID_SEED         = -102, /* Seed length is shorter than 16 bytes. */
    SCHNORR448_ERR_HARDENED_PUB         = -103, /* Hardened index rejected for public derivation. */
    SCHNORR448_ERR_DERIVATION           = -104, /* Derived key, aggregate key, or nonce cancelled to zero/identity. */
    SCHNORR448_ERR_INVALID_SIGNER_COUNT = -105, /* Signer, nonce, or partial-sig count is 0 or exceeds UINT32_MAX. */
    SCHNORR448_ERR_INVALID_NONCE        = -106, /* Nonce is non-canonical, identity (where disallowed), zeroed, or mismatched. */
    SCHNORR448_ERR_INVALID_CONTEXT      = -107, /* KeyAggContext or Session contains non-canonical or invalid fields. */
    SCHNORR448_ERR_INVALID_PARTIAL_SIG  = -108, /* Partial signature scalar is non-canonical (>= l). */
    SCHNORR448_ERR_INVALID_EXTRA_IN     = -109  /* extra_in_len exceeds UINT32_MAX. */
} schnorr448_status_t;

/* Typed fixed-length byte wrappers preventing accidental type confusion. */
typedef struct { uint8_t bytes[112]; } schnorr448_sig_t;
typedef struct { uint8_t bytes[32];  } schnorr448_digest_t;
typedef struct { uint8_t bytes[32];  } schnorr448_aux_rand_t;
typedef struct { uint8_t bytes[32];  } schnorr448_chaincode_t;

/* Extended private key (56-byte secret key + 32-byte chain code = 88 bytes). */
typedef struct {
    decaf448_seckey_t      seckey;
    schnorr448_chaincode_t chain_code;
} schnorr448_xprv_t;

/* Extended public key (56-byte public key + 32-byte chain code = 88 bytes). */
typedef struct {
    decaf448_pubkey_t      pubkey;
    schnorr448_chaincode_t chain_code;
} schnorr448_xpub_t;

/* MuSig2* typed fixed-length byte wrappers. */
typedef struct { uint8_t bytes[32];  } schnorr448_musig2_session_rand_t;
typedef struct { uint8_t bytes[112]; } schnorr448_musig2_pubnonce_t;
typedef struct { uint8_t bytes[112]; } schnorr448_musig2_aggnonce_t;
typedef struct { uint8_t bytes[56];  } schnorr448_musig2_psig_t;

/*
 * Single-use MuSig2* secret nonce (k1, k2, pk = 168 bytes).
 * MUST never be copied or reused across signing sessions; unconditionally
 * zeroized by schnorr448_musig2_partial_sign(). Unused instances should be
 * wiped with decaf448_zeroize().
 */
typedef struct {
    decaf448_scalar_t k1;
    decaf448_scalar_t k2;
    decaf448_pubkey_t pk;
} schnorr448_musig2_secnonce_t;

/*
 * Cached MuSig2* key-aggregation context (200 bytes).
 * second_key is all zeros when all participant public keys are identical.
 * Build this context and the session locally from agreed inputs; never accept
 * a serialized context or session from an untrusted party. The caller checks
 * membership and matches each signer to its nonce and partial.
 */
typedef struct {
    decaf448_pubkey_t agg_pubkey;
    decaf448_tweak_t  tweak_acc;
    uint8_t           keyagg_list_hash[32];
    uint8_t           second_key[56];
} schnorr448_musig2_keyagg_ctx_t;

/* Cached MuSig2* signing session (368 bytes). */
typedef struct {
    schnorr448_musig2_keyagg_ctx_t keyagg_ctx;
    decaf448_scalar_t              nonce_coeff;
    decaf448_pubkey_t              final_nonce;
    decaf448_scalar_t              challenge;
} schnorr448_musig2_session_t;

/* ========================================================================= */
/* Hedged deterministic SHA-256 Schnorr signatures (32-byte digests)         */
/* ========================================================================= */

/*
 * Sign a 32-byte message digest using secret key sk and optional 32-byte
 * auxiliary randomness aux_rand, writing the canonical 112-byte (R || s)
 * signature to out_sig.
 *
 * Nonce derivation masks sk with a tagged SHA-256 expansion of aux_rand
 * ("decaf448/schnorr/aux"). Passing aux_rand == NULL is equivalent to 32 zero bytes
 * and yields purely deterministic signatures. Both the nonce k
 * ("decaf448/schnorr/nonce") and challenge e ("decaf448/schnorr/challenge")
 * are expanded to 112 bytes and reduced modulo l, computing
 * R = k * G and s = (k + e * x) mod l.
 *
 * Constant-time with respect to sk, aux_rand, and the internal nonce k.
 * All internal secret temporaries (secret scalar, masked key, nonce, and
 * SHA-256 states) are securely wiped before returning on both success and
 * error paths. Safe if out_sig overlaps any input buffer in memory.
 *
 * Returns SCHNORR448_OK on success, SCHNORR448_ERR_NULL_PTR if out_sig, sk, or
 * digest is NULL (aux_rand may be NULL), SCHNORR448_ERR_INVALID_KEY if sk is
 * zero or >= l, or SCHNORR448_ERR_DERIVATION if the derived nonce k equals 0.
 */
int schnorr448_sign(
    schnorr448_sig_t *out_sig,
    const decaf448_seckey_t *sk,
    const schnorr448_digest_t *digest,
    const schnorr448_aux_rand_t *aux_rand /* nullable */
);

/*
 * Verify a 112-byte (R || s) Schnorr signature sig over a 32-byte message
 * digest against public key pk.
 *
 * Enforces strict non-malleability by validating that pk is a canonical
 * non-identity RFC 9496 Decaf448 encoding, R (sig->bytes[0..55]) is a
 * canonical Decaf448 encoding, and s (sig->bytes[56..111]) is a canonical
 * little-endian scalar in [0, l - 1]. Computes the 112-byte wide-reduced
 * challenge e ("decaf448/schnorr/challenge" over R || pk || digest) and checks
 * s * G == R + e * P via canonical Decaf448 group equality.
 *
 * Operates strictly on public inputs using constant-time group and scalar
 * primitives; internal hash states are wiped before returning.
 *
 * Returns SCHNORR448_OK if the signature is valid, SCHNORR448_ERR_NULL_PTR if
 * pk, digest, or sig is NULL, SCHNORR448_ERR_INVALID_KEY if pk is not a valid
 * canonical RFC 9496 encoding or equals the identity element,
 * SCHNORR448_ERR_INVALID_SIG if R is non-canonical or s >= l, or
 * SCHNORR448_ERR_VERIFY_FAILED if the verification equation does not hold.
 */
int schnorr448_verify(
    const decaf448_pubkey_t *pk,
    const schnorr448_digest_t *digest,
    const schnorr448_sig_t *sig
);

/* ========================================================================= */
/* HMAC-SHA256 BIP-32-like hierarchical key derivation                       */
/* ========================================================================= */

/*
 * Derive a master extended private key out_xprv from a caller-provided seed
 * of length seed_len (must be at least 16 bytes).
 *
 * Extracts PRK = HMAC-SHA256("decaf448/bip32/master", seed), expands the
 * master secret key via 112-byte counter-mode HMAC-SHA256 under
 * "decaf448/bip32/tweak" reduced modulo l, and derives the 32-byte chain code
 * via HMAC-SHA256(PRK, "decaf448/bip32/chain" || 0x01).
 *
 * Constant-time with respect to seed and derived key material. All internal
 * secret temporaries (PRK, scalar expansion buffers, and HMAC-SHA256 states)
 * are securely wiped before returning on both success and error paths. Stages
 * results locally before writing to out_xprv (safe if out_xprv overlaps seed).
 *
 * Returns SCHNORR448_OK on success, SCHNORR448_ERR_NULL_PTR if out_xprv or seed
 * is NULL (seed is checked for NULL regardless of seed_len),
 * SCHNORR448_ERR_INVALID_SEED if seed_len < 16, or SCHNORR448_ERR_DERIVATION if
 * the derived master secret key scalar equals 0.
 */
int schnorr448_bip32_master_from_seed(
    schnorr448_xprv_t *out_xprv,
    const uint8_t *seed,
    size_t seed_len
);

/*
 * Derive the extended public key out_xpub (pubkey = xprv->seckey * G and
 * chain_code = xprv->chain_code) from extended private key xprv.
 *
 * Constant-time with respect to xprv->seckey. Internal secret temporaries are
 * securely wiped before returning on both success and error paths. Stages
 * results locally before writing to out_xpub (safe if out_xpub overlaps xprv).
 *
 * Returns SCHNORR448_OK on success, SCHNORR448_ERR_NULL_PTR if out_xpub or xprv
 * is NULL, or SCHNORR448_ERR_INVALID_KEY if xprv->seckey is zero or >= l.
 */
int schnorr448_bip32_xpub_from_xprv(
    schnorr448_xpub_t *out_xpub,
    const schnorr448_xprv_t *xprv
);

/*
 * Derive child extended private key out_child from parent extended private key
 * parent at the given 32-bit child index.
 *
 * Supports both hardened (index >= SCHNORR448_HARDENED_BIT, hashing
 * 0x00 || parent->seckey || be32(index)) and non-hardened
 * (index < SCHNORR448_HARDENED_BIT, hashing 0x01 || parent_pk || be32(index))
 * derivation with HMAC-SHA256 keyed by parent->chain_code. Expands a
 * 112-byte tweak ("decaf448/bip32/tweak") reduced modulo l, derives the child
 * chain code ("decaf448/bip32/chain" || 0x01), and computes
 * out_child->seckey = (parent->seckey + tweak) mod l.
 *
 * Constant-time with respect to parent->seckey, parent->chain_code, PRK, and
 * tweak (the hardened/non-hardened branch depends only on the public index).
 * All internal secret temporaries (PRK, tweak scalar/bytes, and HMAC-SHA256
 * states) are securely wiped before returning on both success and error paths.
 * Safe for in-place pointer aliasing (out_child == parent).
 *
 * Returns SCHNORR448_OK on success, SCHNORR448_ERR_NULL_PTR if out_child or
 * parent is NULL, SCHNORR448_ERR_INVALID_KEY if parent->seckey is zero or >= l,
 * or SCHNORR448_ERR_DERIVATION if the tweaked child secret key cancels to 0 mod l.
 */
int schnorr448_bip32_derive_xprv(
    schnorr448_xprv_t *out_child,
    const schnorr448_xprv_t *parent,
    uint32_t index
);

/*
 * Derive child extended public key out_child from parent extended public key
 * parent at a non-hardened child index (index < SCHNORR448_HARDENED_BIT).
 *
 * Preserves exact byte-for-byte homomorphism with schnorr448_bip32_derive_xprv:
 * for any non-hardened index, xpub(derive_xprv(xprv, index)) equals
 * derive_xpub(xpub(xprv), index) in both pubkey and chain_code. Computes
 * PRK = HMAC-SHA256(parent->chain_code, 0x01 || parent->pubkey || be32(index)),
 * expands the 112-byte tweak ("decaf448/bip32/tweak") reduced modulo l,
 * derives the child chain code ("decaf448/bip32/chain" || 0x01), and computes
 * out_child->pubkey = parent->pubkey + tweak * G.
 *
 * Constant-time with respect to parent->chain_code, PRK, and tweak. Internal
 * intermediates (PRK, tweak scalar/bytes, and HMAC-SHA256 states) are securely
 * wiped before returning on both success and error paths. Safe for in-place
 * pointer aliasing (out_child == parent).
 *
 * Returns SCHNORR448_OK on success, SCHNORR448_ERR_NULL_PTR if out_child or
 * parent is NULL, SCHNORR448_ERR_HARDENED_PUB if index >= SCHNORR448_HARDENED_BIT,
 * SCHNORR448_ERR_INVALID_KEY if parent->pubkey is not a valid canonical RFC 9496
 * encoding or equals the identity element, or SCHNORR448_ERR_DERIVATION if the
 * tweaked child public key cancels to the identity element.
 */
int schnorr448_bip32_derive_xpub(
    schnorr448_xpub_t *out_child,
    const schnorr448_xpub_t *parent,
    uint32_t index
);

/*
 * Derive non-hardened child extended public key out_child together with its
 * intermediate canonical additive tweak scalar out_tweak from parent at
 * index (index < SCHNORR448_HARDENED_BIT).
 *
 * Uses the identical non-hardened transcript (0x01 || parent->pubkey ||
 * be32(index)) as schnorr448_bip32_derive_xpub and schnorr448_bip32_derive_xprv.
 * The returned out_tweak satisfies decaf448_pubkey_tweak_add(parent->pubkey,
 * out_tweak) == out_child->pubkey and can be supplied directly to
 * schnorr448_musig2_apply_tweak() for BIP-32 watch-only derivation over a
 * MuSig2 aggregate public key.
 *
 * Constant-time with respect to parent->chain_code, PRK, and tweak. Internal
 * intermediates are securely wiped before returning on both success and error
 * paths. Safe for in-place pointer aliasing (out_child == parent or out_tweak
 * overlapping parent); outputs are untouched on error.
 *
 * Returns SCHNORR448_OK on success, SCHNORR448_ERR_NULL_PTR if out_child,
 * out_tweak, or parent is NULL, SCHNORR448_ERR_HARDENED_PUB if
 * index >= SCHNORR448_HARDENED_BIT, SCHNORR448_ERR_INVALID_KEY if parent->pubkey
 * is not a valid canonical RFC 9496 encoding or equals the identity element,
 * or SCHNORR448_ERR_DERIVATION if the tweaked child public key cancels to the
 * identity element.
 */
int schnorr448_bip32_derive_xpub_tweak(
    schnorr448_xpub_t *out_child,
    decaf448_tweak_t *out_tweak,
    const schnorr448_xpub_t *parent,
    uint32_t index
);

/* ========================================================================= */
/* MuSig2* (BIP-0327) n-of-n two-round Schnorr multi-signatures              */
/* ========================================================================= */

/*
 * Sort count public keys in-place in ascending unsigned lexicographical byte
 * order (BIP-0327 KeySort). Performs zero heap allocation.
 *
 * Returns SCHNORR448_OK on success, SCHNORR448_ERR_NULL_PTR if pubkeys is NULL
 * (regardless of count), or SCHNORR448_ERR_INVALID_SIGNER_COUNT if count == 0
 * or count exceeds UINT32_MAX (or addressable element limit on 32-bit hosts).
 */
int schnorr448_musig2_key_sort(
    decaf448_pubkey_t *pubkeys,
    size_t count
);

/*
 * Non-interactively aggregate count canonical non-identity public keys into a
 * cached MuSig2* key-aggregation context out_ctx using the MuSig2* second
 * distinct-key optimization (a_i = 1 for the second unique key and all
 * occurrences of it; duplicates are supported per BIP-0327).
 *
 * Output depends on the ordering of pubkeys[] (call schnorr448_musig2_key_sort()
 * beforehand for canonical order-independent aggregation). Stages results
 * locally before writing out_ctx (safe if out_ctx overlaps pubkeys[]).
 *
 * Returns SCHNORR448_OK on success, SCHNORR448_ERR_NULL_PTR if out_ctx or pubkeys
 * is NULL (regardless of count), SCHNORR448_ERR_INVALID_SIGNER_COUNT if
 * count == 0 or exceeds UINT32_MAX, SCHNORR448_ERR_INVALID_KEY if any entry is
 * non-canonical or the identity element, or SCHNORR448_ERR_DERIVATION if the
 * aggregated public key cancels to the identity element.
 */
int schnorr448_musig2_key_agg(
    schnorr448_musig2_keyagg_ctx_t *out_ctx,
    const decaf448_pubkey_t *pubkeys,
    size_t count
);

/*
 * Apply a plain additive tweak scalar (in [0, l - 1]) to key-aggregation
 * context ctx, writing Q' = Q + tweak * G and tacc' = (tacc + tweak) mod l
 * to out_ctx. Supports arbitrary-length tweak chains (including multi-level
 * BIP-32 tweaks from schnorr448_bip32_derive_xpub_tweak()).
 *
 * Constant-time with respect to tweak and tweak_acc; wipes staged scalar
 * temporaries on all exit paths. Safe for in-place aliasing (out_ctx == ctx
 * or out_ctx overlapping tweak); out_ctx is untouched on error.
 *
 * Returns SCHNORR448_OK on success, SCHNORR448_ERR_NULL_PTR if out_ctx, ctx, or
 * tweak is NULL, SCHNORR448_ERR_INVALID_CONTEXT if ctx contains invalid or
 * non-canonical fields, SCHNORR448_ERR_INVALID_TWEAK if tweak >= l, or
 * SCHNORR448_ERR_DERIVATION if Q + tweak * G equals the identity element.
 */
int schnorr448_musig2_apply_tweak(
    schnorr448_musig2_keyagg_ctx_t *out_ctx,
    const schnorr448_musig2_keyagg_ctx_t *ctx,
    const decaf448_tweak_t *tweak
);

/*
 * Generate a fresh single-use MuSig2* secret/public nonce pair
 * (out_secnonce, out_pubnonce) bound to canonical non-identity public key pk
 * from caller-supplied 32-byte fresh randomness session_rand and optional
 * defense-in-depth inputs sk, aggpk, digest, and extra_in.
 *
 * Optional arguments sk, aggpk, and digest may be NULL. extra_in may be NULL
 * if and only if extra_in_len == 0 (NULL with extra_in_len == 0 produces the
 * identical transcript to a non-NULL pointer with extra_in_len == 0). Passing
 * extra_in == NULL with extra_in_len > 0 fails with SCHNORR448_ERR_NULL_PTR.
 *
 * Constant-time with respect to session_rand, sk, k1, and k2; wipes all
 * staged secret temporaries before returning on both success and error paths.
 * Safe if out_secnonce or out_pubnonce overlaps any input buffer (outputs
 * remain untouched on error).
 *
 * Returns SCHNORR448_OK on success, SCHNORR448_ERR_NULL_PTR if out_secnonce,
 * out_pubnonce, session_rand, or pk is NULL (or extra_in is NULL with
 * extra_in_len > 0), SCHNORR448_ERR_INVALID_KEY if pk, non-NULL sk, or non-NULL
 * aggpk is invalid, SCHNORR448_ERR_INVALID_EXTRA_IN if extra_in_len exceeds
 * UINT32_MAX, or SCHNORR448_ERR_DERIVATION if derived k1 or k2 equals 0.
 */
int schnorr448_musig2_nonce_gen(
    schnorr448_musig2_secnonce_t *out_secnonce,
    schnorr448_musig2_pubnonce_t *out_pubnonce,
    const schnorr448_musig2_session_rand_t *session_rand,
    const decaf448_seckey_t *sk,         /* nullable */
    const decaf448_pubkey_t *pk,
    const decaf448_pubkey_t *aggpk,      /* nullable */
    const schnorr448_digest_t *digest,   /* nullable */
    const uint8_t *extra_in,             /* nullable if extra_in_len == 0 */
    size_t extra_in_len
);

/*
 * Generate a deterministic counter-mode MuSig2* secret/public nonce pair
 * (out_secnonce, out_pubnonce) for RNG-less embedded devices.
 *
 * Encodes counter as big-endian 32-byte bytes(32, counter)
 * ([0; 24] || be64(counter)) and delegates to schnorr448_musig2_nonce_gen()
 * with mandatory sk. The caller MUST guarantee counter is strictly monotonic
 * and never reused with the same sk.
 *
 * Optional arguments aggpk and digest may be NULL; extra_in may be NULL if
 * and only if extra_in_len == 0. Constant-time with respect to sk, k1, and
 * k2; wipes all staged secret temporaries on all exit paths. Safe if outputs
 * overlap any input buffer (outputs remain untouched on error).
 *
 * Returns SCHNORR448_OK on success, SCHNORR448_ERR_NULL_PTR if out_secnonce,
 * out_pubnonce, sk, or pk is NULL (or extra_in is NULL with extra_in_len > 0),
 * SCHNORR448_ERR_INVALID_KEY if sk, pk, or non-NULL aggpk is invalid,
 * SCHNORR448_ERR_INVALID_EXTRA_IN if extra_in_len exceeds UINT32_MAX, or
 * SCHNORR448_ERR_DERIVATION if derived k1 or k2 equals 0.
 */
int schnorr448_musig2_counter_nonce_gen(
    schnorr448_musig2_secnonce_t *out_secnonce,
    schnorr448_musig2_pubnonce_t *out_pubnonce,
    uint64_t counter,
    const decaf448_seckey_t *sk,
    const decaf448_pubkey_t *pk,
    const decaf448_pubkey_t *aggpk,      /* nullable */
    const schnorr448_digest_t *digest,   /* nullable */
    const uint8_t *extra_in,             /* nullable if extra_in_len == 0 */
    size_t extra_in_len
);

/*
 * Aggregate count individual signer public nonces into a 112-byte aggregated
 * nonce out_aggnonce.
 *
 * Rejects any individual pubnonces[i] with a non-canonical or identity R1 or
 * R2 component (SCHNORR448_ERR_INVALID_NONCE). Identity components in the
 * aggregated sum out_aggnonce are permitted and encoded as 56 zero bytes per
 * BIP-0327 cbytes_ext. Safe if out_aggnonce overlaps pubnonces[].
 *
 * Returns SCHNORR448_OK on success, SCHNORR448_ERR_NULL_PTR if out_aggnonce or
 * pubnonces is NULL (regardless of count), SCHNORR448_ERR_INVALID_SIGNER_COUNT
 * if count == 0 or exceeds UINT32_MAX, or SCHNORR448_ERR_INVALID_NONCE if any
 * input pubnonce component is non-canonical or identity.
 */
int schnorr448_musig2_nonce_agg(
    schnorr448_musig2_aggnonce_t *out_aggnonce,
    const schnorr448_musig2_pubnonce_t *pubnonces,
    size_t count
);

/*
 * Initialize a cached MuSig2* signing session out_session from keyagg_ctx,
 * aggnonce, and 32-byte message digest.
 *
 * Decodes aggnonce components via BIP-0327 cpoint_ext (identity allowed,
 * non-canonical rejected as SCHNORR448_ERR_INVALID_NONCE), computes nonce
 * coefficient b, computes R' = R1 + b * R2 with constant-time fallback R = G
 * whenever R' == identity, and computes the standard Schnorr challenge e
 * ("decaf448/schnorr/challenge" over R || agg_pubkey || digest).
 *
 * Safe if out_session overlaps any input buffer; out_session is untouched on
 * error.
 *
 * Returns SCHNORR448_OK on success, SCHNORR448_ERR_NULL_PTR if any pointer is
 * NULL, SCHNORR448_ERR_INVALID_CONTEXT if keyagg_ctx is invalid, or
 * SCHNORR448_ERR_INVALID_NONCE if either aggnonce component is non-canonical.
 */
int schnorr448_musig2_session_init(
    schnorr448_musig2_session_t *out_session,
    const schnorr448_musig2_keyagg_ctx_t *keyagg_ctx,
    const schnorr448_musig2_aggnonce_t *aggnonce,
    const schnorr448_digest_t *digest
);

/*
 * Produce a 56-byte partial signature out_psig for session under secret key
 * sk and single-use secret nonce secnonce.
 *
 * Security invariants:
 * - Unconditional consumption: If secnonce is non-NULL, all 168 bytes of
 *   *secnonce are unconditionally zeroized before returning on EVERY path
 *   (success, invalid input, verification fault, or NULL out_psig/sk/session).
 *   If out_psig overlaps secnonce on success, secnonce is wiped prior to
 *   writing out_psig so out_psig holds the valid partial signature and any
 *   non-overlapping bytes of secnonce are zeroed.
 * - Key binding: Verifies derive_pubkey(sk) == secnonce->pk in constant time
 *   (returns SCHNORR448_ERR_INVALID_NONCE on mismatch).
 * - Fault detection (BIP-0327 footnote 13): Self-verifies
 *   s * G == (k1 * G) + b * (k2 * G) + (e * a) * P before returning
 *   (SCHNORR448_ERR_VERIFY_FAILED on fault).
 * - Constant-time with respect to sk, k1, k2, and key coefficient selection;
 *   all internal secret temporaries are wiped via secureZero on all exit paths.
 *
 * Returns SCHNORR448_OK on success, SCHNORR448_ERR_NULL_PTR if any pointer is
 * NULL (still zeroizing secnonce if non-NULL), SCHNORR448_ERR_INVALID_CONTEXT
 * if session is invalid, SCHNORR448_ERR_INVALID_NONCE if secnonce has zero or
 * non-canonical k1/k2 or mismatched pk, SCHNORR448_ERR_INVALID_KEY if sk is
 * zero or >= l, or SCHNORR448_ERR_VERIFY_FAILED if self-verification fails.
 */
int schnorr448_musig2_partial_sign(
    schnorr448_musig2_psig_t *out_psig,
    schnorr448_musig2_secnonce_t *secnonce,
    const decaf448_seckey_t *sk,
    const schnorr448_musig2_session_t *session
);

/*
 * Verify an individual signer's partial signature psig against their public
 * nonce pubnonce, public key pk, and cached signing session (identifiable
 * aborts).
 *
 * Checks s * G == (R1 + b * R2) + (e * a) * P in the Decaf448 group.
 *
 * Returns SCHNORR448_OK if valid, SCHNORR448_ERR_NULL_PTR if any pointer is
 * NULL, SCHNORR448_ERR_INVALID_CONTEXT if session is invalid,
 * SCHNORR448_ERR_INVALID_PARTIAL_SIG if psig >= l,
 * SCHNORR448_ERR_INVALID_NONCE if either pubnonce component is non-canonical
 * or identity, SCHNORR448_ERR_INVALID_KEY if pk is non-canonical or identity,
 * or SCHNORR448_ERR_VERIFY_FAILED if the verification equation does not hold.
 */
int schnorr448_musig2_partial_verify(
    const schnorr448_musig2_psig_t *psig,
    const schnorr448_musig2_pubnonce_t *pubnonce,
    const decaf448_pubkey_t *pk,
    const schnorr448_musig2_session_t *session
);

/*
 * Aggregate count partial signatures psigs[] for session into a 112-byte
 * (R || s) Decaf448 Schnorr signature out_sig. Check the result with
 * schnorr448_verify(&session->keyagg_ctx.agg_pubkey, digest, out_sig).
 *
 * Computes s = (sum(psigs[i]) + e * tweak_acc) mod l and copies
 * session->final_nonce to out_sig->bytes[0..55]. Safe if out_sig overlaps
 * psigs[] or session; out_sig is untouched on error.
 *
 * Returns SCHNORR448_OK on success, SCHNORR448_ERR_NULL_PTR if out_sig, psigs,
 * or session is NULL (regardless of count), SCHNORR448_ERR_INVALID_SIGNER_COUNT
 * if count == 0 or exceeds UINT32_MAX, SCHNORR448_ERR_INVALID_CONTEXT if
 * session is invalid, or SCHNORR448_ERR_INVALID_PARTIAL_SIG if any
 * psigs[i] >= l.
 */
int schnorr448_musig2_partial_sig_agg(
    schnorr448_sig_t *out_sig,
    const schnorr448_musig2_psig_t *psigs,
    size_t count,
    const schnorr448_musig2_session_t *session
);

/*
 * Stateless last-signer MuSig2* signing (BIP-0327 DeterministicSign) requiring
 * no persistent secnonce state or RNG.
 *
 * Recomputes the key-aggregation context internally from pubkeys[0..pubkey_count-1]
 * and tweaks[0..tweak_count-1], verifies that derive_pubkey(sk) appears in
 * pubkeys[], and derives (k1, k2) deterministically (or hedged with optional
 * 32-byte aux_rand, where NULL gives the same result as 32 zero bytes) from
 * sk, aggothernonce (co-signers' aggregated nonce, decoded via cpoint_ext so
 * identity components are accepted), agg_pubkey, and digest, writing the
 * signer's public nonce to out_pubnonce and partial signature to out_psig.
 *
 * tweaks may be NULL if and only if tweak_count == 0 (passing tweaks == NULL
 * with tweak_count > 0 fails with SCHNORR448_ERR_NULL_PTR). pubkeys must be
 * non-NULL regardless of pubkey_count.
 *
 * Constant-time with respect to sk, aux_rand, k1, and k2; wipes all staged
 * and internal secret temporaries on both success and error paths. Safe if
 * out_pubnonce or out_psig overlaps any input buffer (outputs remain untouched
 * on error).
 *
 * Returns SCHNORR448_OK on success, SCHNORR448_ERR_NULL_PTR if any required
 * pointer is NULL (aux_rand may be NULL; tweaks may be NULL iff
 * tweak_count == 0), SCHNORR448_ERR_INVALID_SIGNER_COUNT if pubkey_count == 0
 * or exceeds UINT32_MAX, SCHNORR448_ERR_INVALID_TWEAK if tweak_count exceeds
 * UINT32_MAX or any tweak >= l, SCHNORR448_ERR_INVALID_KEY if sk is zero or
 * >= l, any entry in pubkeys[] is non-canonical or identity, or sk's public
 * key does not appear in pubkeys[], SCHNORR448_ERR_INVALID_NONCE if either
 * aggothernonce component is non-canonical, SCHNORR448_ERR_DERIVATION if key
 * aggregation/tweaking cancels to identity or derived k1/k2 equals 0, or
 * SCHNORR448_ERR_VERIFY_FAILED if internal self-verification fails.
 */
int schnorr448_musig2_deterministic_sign(
    schnorr448_musig2_pubnonce_t *out_pubnonce,
    schnorr448_musig2_psig_t *out_psig,
    const decaf448_seckey_t *sk,
    const schnorr448_musig2_aggnonce_t *aggothernonce,
    const decaf448_pubkey_t *pubkeys,
    size_t pubkey_count,
    const decaf448_tweak_t *tweaks,      /* nullable if tweak_count == 0 */
    size_t tweak_count,
    const schnorr448_digest_t *digest,
    const schnorr448_aux_rand_t *aux_rand /* nullable */
);

#ifdef __cplusplus
}
#endif

#endif /* SCHNORR448_H */

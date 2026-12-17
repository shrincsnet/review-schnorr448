# Schnorr448 and decaf448 standards review

13 December 2026

The pinned Decaf448 implementation matched all 16 RFC 9496 generator multiples and rejected all 21 invalid encodings. The Schnorr, MuSig2 and hierarchical key derivation algorithms form a **project-specific Decaf448 profile**. An independent test implementation reproduced the tested bytes. Bitcoin BIPs 340, 327 and 32 specify incompatible wire formats.

**Keep the existing production-use warning.** The evidence covers conformance, functional safeguards and the mathematical bounds below. Vulnerability discovery, instrumented secret-flow analysis, timing measurements and physical side-channel evaluation were outside this review. Constant-time behavior remains unverified. No conclusion about the absence of vulnerabilities follows from the passing tests.

## Scope and method

| Input | Revision or environment |
| --- | --- |
| Parent source before the test and documentation changes | `a971e3b10c7f48ea7ef9fa35a9652b3841d96892` |
| [decaf448.zig](https://github.com/cyphernet-labs/decaf448.zig/tree/af7a0c50c7006fb14a4b2c826fffaf4b6a1127c7) | `af7a0c50c7006fb14a4b2c826fffaf4b6a1127c7`, unchanged git submodule |
| [Bitcoin BIPs](https://github.com/bitcoin/bips/tree/c1adae92e056679a24d0849d46a9909e5f3cbf93) | `c1adae92e056679a24d0849d46a9909e5f3cbf93`, including BIP 327 v1.0.5 |
| Native execution | Apple Silicon macOS, Zig 0.17.1, Rust 1.100.1, Python 3.9.6, Apple Clang 21 |
| Embedded compilation | Thumb, Cortex-M4, freestanding, no hardware execution |

The review compared the Zig group and protocol operations with the cited specifications, then exercised the Zig, linked C and Rust interfaces. The dependency suites ran in their own build and then in the root build. All 44 [Appendix B encodings](../rust/schnorr448/tests/rfc9496.txt) in the Rust fixtures matched the RFC Editor text. The Python reference also reproduced the 16 B.1 multiples.

[The Python reference](../tests/reference.py) starts from the RFC 7748 Edwards base point, doubles it, uses affine addition and encodes points using RFC 9496. It checks the group order and published generator encodings before computing protocol answers. It combines known synthetic scalars before multiplying by the generator, so aggregate answers are independent of the library's point addition and variable-base multiplication. It uses Python integers, `hashlib` and `hmac`, with no Zig or C calls. Its variable-time arithmetic is for public test data only.

## Curve and group conformance

| Reference | Result and evidence |
| --- | --- |
| [RFC 7748 §4.2](https://www.rfc-editor.org/rfc/rfc7748#section-4.2) | The field is $p=2^{448}-2^{224}-1$. The implementation uses the 4-isogenous **edwards448** curve with $a=1$, $d=-39081$. The [field tests](../tests/field.zig) check the RFC base point equation, boundaries and arithmetic across all 448 bit positions. |
| [RFC 9496 §§2, 5.1–5.2](https://www.rfc-editor.org/rfc/rfc9496#section-5.1) | The dependency checks the root constants and all four square-root ratio cases. The additional tests check parity on canonical representatives, both selection results, equality and absolute value. These are functional checks. |
| [RFC 9496 §§5.3.1–5.3.3 and Appendix B](https://www.rfc-editor.org/rfc/rfc9496#appendix-B) | `Element.decode`, `encode` and `eql` use 56-byte canonical little-endian encodings and quotient equality. The generator represents $2B$. B.1 and B.2 passed in Zig and through Rust/C. The [Rust tests](../rust/schnorr448/tests/rfc9496.rs) also check invalid encodings in signature and nonce positions and distinguish an identity group element from a public key. |
| [RFC 9496 §5.3.4](https://www.rfc-editor.org/rfc/rfc9496#section-5.3.4) and [RFC 9380 Appendix C](https://www.rfc-editor.org/rfc/rfc9380#appendix-C) | The dependency explicitly excludes byte-string-to-element derivation. The seven B.3 **outputs** pass decoding and group operations. The input-to-output MAP and hash-to-group operations are outside the API. |
| [RFC 9496 §5.4](https://www.rfc-editor.org/rfc/rfc9496#section-5.4) | Canonical scalars use 56 bytes and satisfy $0 \le s < \ell$. Secret keys additionally exclude zero. All 896 single-bit wide inputs, full-width values and arithmetic across all 446 scalar bit positions were compared with independent integer results. |
| [RFC 9496 §6](https://www.rfc-editor.org/rfc/rfc9496#section-6) | The protocol uses the group API. C and Rust exchange encoded elements. In Zig, treat the fields of the value types as implementation details and use constructors and group operations to preserve the abstraction. |

### Two different operations use 112-byte inputs

Section 5.4 describes how a uniformly distributed **64-byte** integer can be reduced to a scalar. The library uses **112 bytes** for its own wider reduction. Appending 48 zero bytes preserves a 64-byte little-endian integer, which the tests check. Section 5.3.4 uses two 56-byte maps and adds the resulting **points**. The two operations have different outputs. Keep the current scalar transcript for compatibility. Correct the §5.4 attribution in the dependency's README, scalar source and header upstream when updating the pin.

The scope excludes the Montgomery X448 function in [RFC 7748 §5](https://www.rfc-editor.org/rfc/rfc7748#section-5) and Ed448 signatures in [RFC 8032 §5.2](https://www.rfc-editor.org/rfc/rfc8032#section-5.2). Their clamping rules, point encodings and signature or key exchange vectors do not apply to this API.

## Protocol comparison

### Hashing and derivation

[The hash tests](../src/hash.zig) cover [RFC 2104 HMAC](https://www.rfc-editor.org/rfc/rfc2104#section-2) with SHA-256 and all seven [RFC 4231 test cases](https://www.rfc-editor.org/rfc/rfc4231#section-4), including the 128-bit prefix in case 5. The tagged hash follows the BIP 340 double tag-hash prefix. The check using [BIP 340 vector 0](https://github.com/bitcoin/bips/blob/c1adae92e056679a24d0849d46a9909e5f3cbf93/bip-0340/test-vectors.csv) uses its commitment, public key and message as inputs to a separately computed SHA-256 challenge hash. It tests only this shared primitive.

[Hierarchical derivation](../src/bip32.zig) retains the [BIP 32](https://github.com/bitcoin/bips/blob/c1adae92e056679a24d0849d46a9909e5f3cbf93/bip-0032.mediawiki) hardened index bit, big-endian indices, additive tweaks and normal public/private derivation agreement. It uses its own master label, HMAC-SHA256, separate tweak and chain expansions, and 56-byte Decaf keys. BIP 32 specifies HMAC-SHA512, a split result and secp256k1. The 88-byte local key and chain code have no BIP 32 wallet serialization. Treat a derivation failure as an explicit failed index.

### Schnorr

[Signing and verification](../src/schnorr.zig) share the key-prefixed challenge and the equation $sG=R+eP$ with [BIP 340](https://github.com/bitcoin/bips/blob/c1adae92e056679a24d0849d46a9909e5f3cbf93/bip-0340.mediawiki). Here the message is a fixed 32-byte digest, the point is a full Decaf element, the scalar is little-endian and the signature is 112 bytes. BIP 340 uses x-only secp256k1 points and a 64-byte signature. The project uses its own tags, mask and four-block expansion. Omitted auxiliary bytes equal 32 zero bytes.

BIP 340's default signing algorithm includes final verification. This profile returns the encoded single-signer signature directly. BIP 340 also explicitly excludes an infinite reconstructed commitment. Here the stated verifier rule is canonical Decaf decoding of $R$ and the group equation, while signing requires a nonzero nonce. For closer alignment, specify a non-identity commitment rule consistently across parsers and verification, and add a final self-check before returning a signature. Treat any change in accepted signatures as a versioned compatibility decision.

### MuSig2

[The MuSig2 implementation](../src/musig2.zig) adapts [BIP 327](https://github.com/bitcoin/bips/blob/c1adae92e056679a24d0849d46a9909e5f3cbf93/bip-0327.mediawiki). The following distinctions matter to an independent implementer.

| Stage | Shared behavior | Decaf448 profile |
| --- | --- | --- |
| Key aggregation | Ordered list hash, duplicate keys and coefficient one for the second distinct key | 56-byte keys, project-specific tags and scalar expansion, plain additive tweaks only. No x-only parity state. |
| Nonce generation | Two nonzero scalars, signer key binding, optional context and extra input | Masked 56-byte key or 32-byte session randomness, explicit presence flags and fixed digest width. The counter is a big-endian 64-bit value padded to 32 bytes. |
| Nonce aggregation | Reject identity components in individual nonces, allow them in aggregate nonces, substitute $G$ if the effective nonce is the identity | Both point encodings total 112 bytes. The last-signer input also permits aggregate identity components. Omitted auxiliary input still applies the zero-input mask. |
| Signing | Consume secret nonces once and verify the partial equation. Add the accumulated tweak contribution at aggregation. | The session caches coefficients and a challenge. BIP 327's `GetSessionKeyAggCoeff` takes the full list and checks membership. With the cache API, roster and index checks belong to the caller. |

**Build the context locally from the agreed ordered keys and tweaks.** Check the signer's membership and match each public nonce and partial to its participant, including repeated keys. Reconstruct the session from the agreed inputs and digest. Verify the final signature against the intended aggregate key. A higher-level constructor taking the complete lists could perform these checks while retaining the existing cached ABI.

## Security strength and assurance limits

| Quantity | What can be inferred |
| --- | --- |
| Group order | $\ell = 2^{446} - 13818066809895115352007386748515426880336692474882178609894547503885$. Generic classical discrete-log work is of order $\sqrt{\ell}$, about $2^{223}$ group operations. RFC 7748 calls this the approximately 224-bit class. |
| Message digest | A 32-byte SHA-256 prehash has about 128 bits of generic collision resistance and 256 bits of generic preimage resistance. Collision resistance matters when distinct source messages can be chosen. This figure alone gives no signature forgery estimate. |
| Key-list hash | The ordered list digest is 256 bits. The generic collision bound for that digest is also about 128 bits. |
| Seed and expansion | The minimum 16-byte seed can supply at most 128 bits of entropy. Length validation cannot measure entropy. The master pseudorandom key (PRK) is 256 bits. Expanding a deterministic PRK to 896 bits cannot create entropy. Prefer 32 independently random seed bytes and fresh randomness for each randomized nonce invocation. |

For **uniform input to reduction only**, let $N=2^{896}$ and $r=N\bmod\ell$. Exactly $r$ residues have one more preimage than the rest. The total variation distance from uniform is

$$
\frac{r(\ell-r)}{N\ell} \le \frac{\ell}{4N} < 2^{-452}.
$$

The reference checks the inequality with exact integers. The bound concerns reduction of an ideal uniform integer. It says nothing about the actual entropy of the seed, PRK, auxiliary data or message. Avoid assigning the group security level to the complete protocol.

### Constant-time behavior and secret lifecycle

- RFC 9496 §§2.1–2.2 recommend constant-time field sign, equality, selection and absolute value. The dependency's scalar multiplication uses 446 rounds of doubling, addition and selection in the source. The tests check the **outputs** of these operations across all bit positions. They cannot establish equal elapsed time, control flow or memory access in compiled code.
- In Zig 0.17.1, `std.crypto.timing_safe.classify` and `declassify` use Valgrind Memcheck client requests. The native runs here had no active instrumentation. The existing tests labelled “taint” therefore count as functional executions only. No timing, cache, power, electromagnetic or fault-resistance result is claimed.
- Treat lengths, option presence, indices and returned validity outcomes as public. Before relying on constant-time behavior, require independent evidence for the exact CPU, compiler and release configuration. Keep this assurance separate from the functional test result when changing toolchains or targets.
- Tests check caller-visible zeroization, including secret nonce consumption on success and failure. Rust compile-fail tests check that `SecNonce` cannot be cloned or used after a signing attempt. These checks do not establish erasure of every temporary, compiler spill or caller copy.
- Keep nonce state single-use across restarts. For counter mode, reserve and persist a fresh counter atomically before use and prevent rollback. Restrict deterministic last-signer mode to one participant after receipt of the other signers' public nonces. Use hardened derivation across trust boundaries and separately protect secrets held by the application.

## Changes and validation

The changes add tests, build integration and documentation. They preserve the cryptographic algorithms, serialized data, C ABI and submodule pin. The documentation now distinguishes the project's 112-byte expansion from RFC 9496 §5.4 and qualifies the strength and timing claims. The proposed signature and session API changes above remain design decisions.

| Check | Observed result |
| --- | --- |
| Original root Zig suites, Debug | 98/98 executions passed |
| Pinned dependency standalone, Debug | 80/80 executions passed |
| Updated root Zig suites | **194/194** in each of Debug, ReleaseSafe, ReleaseFast and ReleaseSmall |
| [Independent fixtures](../tests/profile.txt) | All 33 regenerated exactly. [Zig and linked C tests](../tests/conformance.zig) checked the profile bytes. |
| Rust workspace | 25/25 with default features and 25/25 without default features, including three documentation tests per run. Clippy passed and Rust documentation built with warnings treated as errors. |
| C headers | Apple Clang syntax checks with strict warnings passed for C99, C11 and C++17. |
| Cortex-M4 | Both libraries cross-compiled in ReleaseFast and ReleaseSmall. |

The Zig total includes 44 protocol, 56 C ABI, two dual-library, nine public conformance, three field, 36 dependency core and 44 dependency C ABI executions. Both C ABI suites also run their respective core tests. The total counts executions and gives no line or branch coverage percentage.

The fixed profile vectors cover both ends of the hardened and normal child index ranges, minimum and maximum signing scalars, omitted and supplied auxiliary data, repeated participants, tweak accumulation with modular wraparound, public child derivation, randomized nonces with and without a supplied key, a 64-bit counter and a deterministic last signer. Intermediate assertions cover the list hash, aggregate keys, nonce pairs, nonce coefficient, final commitment, challenge, each partial and final signature.

### Reproduce from a checkout with the pinned submodule initialized

```sh
python3 tests/reference.py
for mode in Debug ReleaseSafe ReleaseFast ReleaseSmall
do
    zig build test -Doptimize="$mode" --summary all || exit 1
done
cargo test --workspace --locked
cargo test --workspace --locked --no-default-features
cargo clippy --workspace --locked --all-targets
for mode in ReleaseFast ReleaseSmall
do
    zig build check-embedded -Doptimize="$mode" || exit 1
    zig build --build-file deps/decaf448.zig/build.zig check-embedded -Doptimize="$mode" || exit 1
done
```

`zig build test-conformance` runs the two new standalone suites and the dependency tests. The complete `test` step also runs the hash and other protocol suites. Zig can report previously executed suites as cached. The Python command checks fixtures without overwriting them. Use `python3 tests/reference.py --write` only to regenerate the fixtures for an intentional profile revision and review the byte changes.

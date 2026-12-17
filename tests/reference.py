"""Generate public conformance fixtures using only Python 3.8+ integer arithmetic.

The fixed inputs below are synthetic. This variable-time reference is for tests
only. It reads no application keys and neither loads nor calls the Zig library.
"""

import argparse
import difflib
import hmac
from functools import lru_cache
from hashlib import sha256
from pathlib import Path

# RFC 7748 section 4.2, edwards448 (the 4-isogenous Edwards curve).
P = 2**448 - 2**224 - 1
D = -39081
L = 2**446 - 0x8335DC163BB124B65129C96FDE933D8D723A70AADC873D6D54A7BB0D
B = (
    224580040295924300187604334099896036246789641632564134246125461686950415467406032909029192869357953282578032075146446173674602635247710,
    298819210078481492676017930443930673437544040154080242095928241372331506189835876003536878655418784733982303233503462500531545062832660,
)


def little(x):
    return x.to_bytes(56, "little")


def add(a, b):
    """Affine Edwards addition, with a single inversion for both denominators."""
    x, y = a
    u, v = b
    t = D * x * y * u * v % P
    inv = pow(1 - t * t, -1, P)
    return ((x * v + u * y) * (1 - t) * inv % P,
            (y * v - x * u) * (1 + t) * inv % P)


def even(x):
    x %= P
    return P - x if x % 2 else x


# RFC 9496 sections 5.1 and 5.3.2, with z = 1.
SQRT = even(pow(-D, (P + 1) // 4, P))
INV_SQRT = pow(SQRT, -1, P)


def encode(point):
    x, y = point
    if x == 0:
        return bytes(56)
    t = x * y % P
    u = (x + t) * (x - t) % P
    inv = pow(u * (1 - D) * x * x, -1, P)
    root = even(pow(inv, (P + 1) // 4, P))
    assert root * root % P == inv
    ratio = even(root * u * SQRT)
    return little(even((1 - D) * root * x * (INV_SQRT * ratio - t)))


# Build powers from 2B, independently of the library's Decaf decoder.
def powers():
    point = add(B, B)
    for _ in range(L.bit_length()):
        yield point
        point = add(point, point)


POWERS = list(powers())


@lru_cache(None)
def public(n):
    assert 0 <= n <= L
    point = (0, 1)
    for bit, power in enumerate(POWERS):
        if n >> bit & 1:
            point = add(point, power)
    return encode(point)


def check_parameters():
    x, y = B
    assert (x*x + y*y - 1 - D*x*x*y*y) % P == 0
    assert L == 2**446 - 13818066809895115352007386748515426880336692474882178609894547503885
    assert L.bit_length() == 446 and P.bit_length() == 448
    assert public(L) == bytes(56)
    assert public(1) == bytes.fromhex("66" * 28 + "33" * 28)
    assert public(2) == bytes.fromhex(
        "c898eb4f87f97c564c6fd61fc7e49689314a1f818ec85eeb3bd5514a"
        "c816d38778f69ef347a89fca817e66defdedce178c7cc709b2116e75"
    )
    # Exact statistical distance of reduction, for a uniform 112-byte input.
    size = 1 << (112 * 8)
    r = size % L
    assert 0 < (r * (L - r) << 452) < size * L


def tagged(domain, data):
    prefix = sha256(b"decaf448/" + domain).digest() * 2
    return sha256(prefix + data).digest()


def expand(domain, data, count):
    return b"".join(tagged(domain, data + bytes([i])) for i in range(count))


def scalar(domain, data):
    return int.from_bytes(expand(domain, data, 4)[:112], "little") % L


def masked(domain, key, aux):
    mask = expand(domain, aux, 2)[:56]
    return bytes(x ^ y for x, y in zip(little(key), mask))


def challenge(r, pk, digest):
    return scalar(b"schnorr/challenge", r + pk + digest)


def signature(key, digest, aux):
    pk = public(key)
    t = masked(b"schnorr/aux", key, aux)
    k = scalar(b"schnorr/nonce", t + pk + digest)
    assert k != 0
    r = public(k)
    e = challenge(r, pk, digest)
    return r + little((k + e * key) % L)


def derive(prk):
    wide = b"".join(hmac.digest(prk, b"decaf448/bip32/tweak" + bytes([i]), "sha256")
                    for i in range(1, 5))
    chain = hmac.digest(prk, b"decaf448/bip32/chain\x01", "sha256")
    return int.from_bytes(wide[:112], "little") % L, chain


def child(chain, prefix_and_key, index):
    return derive(hmac.digest(chain, prefix_and_key + index.to_bytes(4, "big"), "sha256"))


def single_signer():
    key, chain = derive(hmac.digest(b"decaf448/bip32/master", bytes(range(16)), "sha256"))
    yield "master", little(key) + chain
    for i, index in enumerate([0x80000000, 0xffffffff, 0, 0x7fffffff]):
        data = b"\0" + little(key) if index >> 31 else b"\1" + public(key)
        tweak, chain = child(chain, data, index)
        key = (key + tweak) % L
        assert key
        yield f"child{i}", little(key) + chain

    for name, sk, digest, aux in [
        ("one", 1, bytes(32), bytes(32)),
        ("maximum", L - 1, bytes(range(32)), bytes(range(32, 64))),
        ("derived", key, bytes([0xa5]) * 32, bytes([0x5a]) * 32),
    ]:
        yield name + "_pk", public(sk)
        yield name + "_sig", signature(sk, digest, aux)


def nonce_pair(domain, data):
    k = tuple(scalar(domain, data + bytes([i])) for i in (0, 1))
    assert all(k)
    return k


def nonces(rand, pk, sk=None, agg=None, digest=None, extra=b""):
    def optional(data):
        return b"\0" if data is None else b"\1" + data

    seed = rand if sk is None else masked(b"musig2/aux", sk, rand)
    data = (bytes([len(seed)]) + seed + pk + optional(agg) + optional(digest)
            + len(extra).to_bytes(4, "big") + extra)
    return nonce_pair(b"musig2/nonce", data)


def aggregate_keys(keys):
    pks = [public(x) for x in keys]
    second = next((pk for pk in pks if pk != pks[0]), bytes(56))
    h = tagged(b"musig2/keyagg-list", b"".join(pks))
    coeffs = [1 if pk == second else scalar(b"musig2/keyagg-coeff", h + pk) for pk in pks]
    # All test scalars are known. Combine them modulo L before multiplying by
    # the generator, independently of the library's variable-base operations.
    total = sum(a * x for a, x in zip(coeffs, keys)) % L
    return total, h, coeffs


def sum_nonces(pairs):
    return tuple(sum(column) % L for column in zip(*pairs))


def encode_pair(pair):
    return public(pair[0]) + public(pair[1])


def musig():
    keys = (3, 3, 1 << 445, 11)
    pks = [public(x) for x in keys]
    digest = bytes(range(32))
    yield "equal_keys", public(aggregate_keys((3, 3, 3))[0])
    yield "repeated_second", public(aggregate_keys((3, 11, 11))[0])
    q, list_hash, coeffs = aggregate_keys(keys)
    yield "keys_hash", list_hash
    yield "untweaked", public(q)

    # The two plain tweaks wrap modulo L. The third is a watch-only child.
    t = (L - 1 + 8) % L
    tweak, cc = child(b"\x5a" * 32, b"\1" + public((q + t) % L), 0x01020304)
    yield "child_tweak", little(tweak)
    yield "child_chain", cc
    t = (t + tweak) % L
    agg = public((q + t) % L)
    yield "aggregate", agg
    yield "tweak_sum", little(t)

    # No optional inputs, full optional inputs, counter, then last signer.
    pairs = [
        nonces(bytes(range(32)), pks[0]),
        nonces(bytes(range(32, 64)), pks[1], keys[1], agg, digest, bytes(range(256)) + b"\0"),
        nonces((0x0102030405060708).to_bytes(32, "big"), pks[2], keys[2], agg, digest, b"ctx\0"),
    ]
    other = encode_pair(sum_nonces(pairs))
    yield "others", other
    last = masked(b"musig2/aux", keys[3], bytes(32)) + other + agg + digest
    pairs.append(nonce_pair(b"musig2/deterministic-nonce", last))
    for i, pair in enumerate(pairs):
        yield f"pubnonce{i}", encode_pair(pair)

    k1, k2 = sum_nonces(pairs)
    aggnonce = encode_pair((k1, k2))
    b = scalar(b"musig2/noncecoef", aggnonce + agg + digest)
    r = public((k1 + b * k2) % L or 1)
    e = challenge(r, agg, digest)
    yield "aggnonce", aggnonce
    yield "nonce_coeff", little(b)
    yield "final_nonce", r
    yield "challenge", little(e)

    parts = [(u + b * v + e * a * x) % L for (u, v), a, x in zip(pairs, coeffs, keys)]
    for i, s in enumerate(parts):
        yield f"partial{i}", little(s)
    yield "aggregate_sig", r + little((sum(parts) + e * t) % L)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="replace the checked-in fixtures")
    args = parser.parse_args()
    if not __debug__:
        parser.error("the parameter checks require Python assertions")
    check_parameters()
    vectors = [*single_signer(), *musig()]
    assert len(dict(vectors)) == len(vectors)
    output = "".join(f"{name} {value.hex()}\n" for name, value in vectors)
    path = Path(__file__).with_name("profile.txt")
    if args.write:
        path.write_text(output, encoding="ascii")
    checked_in = path.read_text(encoding="ascii")
    if checked_in != output:
        diff = difflib.unified_diff(checked_in.splitlines(True), output.splitlines(True),
                                    fromfile=path.name, tofile="reference")
        raise SystemExit("".join(diff))
    print(f"Verified curve parameters, reduction bound and {len(vectors)} profile fixtures.")


if __name__ == "__main__":
    main()

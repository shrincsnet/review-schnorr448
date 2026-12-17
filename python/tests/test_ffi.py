"""Raw FFI unit & integration tests ported from ``rust/schnorr448-ffi/src/lib.rs``."""

from __future__ import annotations

import ctypes
import os
from pathlib import Path
import subprocess
import sys
import unittest

import schnorr448
import schnorr448._ffi as ffi


def _u8_buf(data: bytes) -> ctypes.Array[ctypes.c_uint8]:
    return (ctypes.c_uint8 * len(data)).from_buffer_copy(data)


class TestSchnorr448Ffi(unittest.TestCase):
    def test_c_abi_layouts_and_constants_match_headers(self) -> None:
        self.assertNotIn("ffi", schnorr448.__all__)
        self.assertNotIn("_ffi", schnorr448.__all__)
        self.assertNotIn("_build", schnorr448.__all__)
        self.assertFalse(hasattr(schnorr448, "ffi"))

        self.assertEqual(ffi.DECAF448_SCALAR_LEN, 56)
        self.assertEqual(ffi.DECAF448_WIDE_SCALAR_LEN, 112)
        self.assertEqual(ffi.DECAF448_ELEMENT_LEN, 56)
        self.assertEqual(ffi.DECAF448_PUBKEY_LEN, 56)
        self.assertEqual(ffi.SCHNORR448_SIG_LEN, 112)
        self.assertEqual(ffi.SCHNORR448_DIGEST_LEN, 32)
        self.assertEqual(ffi.SCHNORR448_AUX_RAND_LEN, 32)
        self.assertEqual(ffi.SCHNORR448_CHAINCODE_LEN, 32)
        self.assertEqual(ffi.SCHNORR448_HARDENED_BIT, 0x8000_0000)

        self.assertEqual(ffi.SCHNORR448_MUSIG2_SESSION_RAND_LEN, 32)
        self.assertEqual(ffi.SCHNORR448_MUSIG2_SECNONCE_LEN, 168)
        self.assertEqual(ffi.SCHNORR448_MUSIG2_PUBNONCE_LEN, 112)
        self.assertEqual(ffi.SCHNORR448_MUSIG2_AGGNONCE_LEN, 112)
        self.assertEqual(ffi.SCHNORR448_MUSIG2_PSIG_LEN, 56)
        self.assertEqual(ffi.SCHNORR448_MUSIG2_KEYAGG_CTX_LEN, 200)
        self.assertEqual(ffi.SCHNORR448_MUSIG2_SESSION_LEN, 368)

        self.assertEqual(ffi.DECAF448_OK, 0)
        self.assertEqual(ffi.DECAF448_ERR_NULL_PTR, -1)
        self.assertEqual(ffi.DECAF448_ERR_INVALID_SCALAR, -2)
        self.assertEqual(ffi.DECAF448_ERR_INVALID_ELEMENT, -3)
        self.assertEqual(ffi.DECAF448_ERR_INVALID_KEY, -4)
        self.assertEqual(ffi.DECAF448_ERR_INVALID_TWEAK, -5)
        self.assertEqual(ffi.DECAF448_ERR_NOT_EQUAL, -6)

        self.assertEqual(ffi.SCHNORR448_OK, 0)
        self.assertEqual(ffi.SCHNORR448_ERR_NULL_PTR, -1)
        self.assertEqual(ffi.SCHNORR448_ERR_INVALID_KEY, -4)
        self.assertEqual(ffi.SCHNORR448_ERR_INVALID_TWEAK, -5)
        self.assertEqual(ffi.SCHNORR448_ERR_INVALID_SIG, -100)
        self.assertEqual(ffi.SCHNORR448_ERR_VERIFY_FAILED, -101)
        self.assertEqual(ffi.SCHNORR448_ERR_INVALID_SEED, -102)
        self.assertEqual(ffi.SCHNORR448_ERR_HARDENED_PUB, -103)
        self.assertEqual(ffi.SCHNORR448_ERR_DERIVATION, -104)
        self.assertEqual(ffi.SCHNORR448_ERR_INVALID_SIGNER_COUNT, -105)
        self.assertEqual(ffi.SCHNORR448_ERR_INVALID_NONCE, -106)
        self.assertEqual(ffi.SCHNORR448_ERR_INVALID_CONTEXT, -107)
        self.assertEqual(ffi.SCHNORR448_ERR_INVALID_PARTIAL_SIG, -108)
        self.assertEqual(ffi.SCHNORR448_ERR_INVALID_EXTRA_IN, -109)

        self.assertEqual(ctypes.sizeof(ffi.schnorr448_xprv_t), 88)
        self.assertEqual(ffi.schnorr448_xprv_t.seckey.offset, 0)
        self.assertEqual(ffi.schnorr448_xprv_t.chain_code.offset, 56)

        self.assertEqual(ctypes.sizeof(ffi.schnorr448_xpub_t), 88)
        self.assertEqual(ffi.schnorr448_xpub_t.pubkey.offset, 0)
        self.assertEqual(ffi.schnorr448_xpub_t.chain_code.offset, 56)

        self.assertEqual(ctypes.sizeof(ffi.schnorr448_musig2_secnonce_t), 168)
        self.assertEqual(ffi.schnorr448_musig2_secnonce_t.k1.offset, 0)
        self.assertEqual(ffi.schnorr448_musig2_secnonce_t.k2.offset, 56)
        self.assertEqual(ffi.schnorr448_musig2_secnonce_t.pk.offset, 112)

        self.assertEqual(ctypes.sizeof(ffi.schnorr448_musig2_keyagg_ctx_t), 200)
        self.assertEqual(ffi.schnorr448_musig2_keyagg_ctx_t.agg_pubkey.offset, 0)
        self.assertEqual(ffi.schnorr448_musig2_keyagg_ctx_t.tweak_acc.offset, 56)
        self.assertEqual(ffi.schnorr448_musig2_keyagg_ctx_t.keyagg_list_hash.offset, 112)
        self.assertEqual(ffi.schnorr448_musig2_keyagg_ctx_t.second_key.offset, 144)

        self.assertEqual(ctypes.sizeof(ffi.schnorr448_musig2_session_t), 368)
        self.assertEqual(ffi.schnorr448_musig2_session_t.keyagg_ctx.offset, 0)
        self.assertEqual(ffi.schnorr448_musig2_session_t.nonce_coeff.offset, 200)
        self.assertEqual(ffi.schnorr448_musig2_session_t.final_nonce.offset, 256)
        self.assertEqual(ffi.schnorr448_musig2_session_t.challenge.offset, 312)

    def test_ffi_null_guards_and_dual_library_end_to_end(self) -> None:
        seed = b"decaf448-rust-ffi-dual-library-seed-0123456789"
        seed_buf = _u8_buf(seed)
        master = ffi.schnorr448_xprv_t()

        self.assertEqual(
            ffi.schnorr448_bip32_master_from_seed(None, seed_buf, len(seed)),
            ffi.SCHNORR448_ERR_NULL_PTR,
        )
        self.assertEqual(
            ffi.schnorr448_bip32_master_from_seed(ctypes.byref(master), None, 0),
            ffi.SCHNORR448_ERR_NULL_PTR,
        )
        self.assertEqual(
            ffi.schnorr448_bip32_master_from_seed(ctypes.byref(master), seed_buf, 15),
            ffi.SCHNORR448_ERR_INVALID_SEED,
        )
        self.assertEqual(
            ffi.schnorr448_bip32_master_from_seed(ctypes.byref(master), seed_buf, len(seed)),
            ffi.SCHNORR448_OK,
        )
        self.assertEqual(
            ffi.decaf448_seckey_validate(ctypes.byref(master.seckey)),
            ffi.DECAF448_OK,
        )

        # In-place hardened derivation m / 44' followed by non-hardened / 7.
        acct = ffi.schnorr448_xprv_t.from_buffer_copy(master)
        self.assertEqual(
            ffi.schnorr448_bip32_derive_xprv(
                ctypes.byref(acct), ctypes.byref(acct), ffi.SCHNORR448_HARDENED_BIT | 44
            ),
            ffi.SCHNORR448_OK,
        )
        acct_xpub = ffi.schnorr448_xpub_t()
        self.assertEqual(
            ffi.schnorr448_bip32_xpub_from_xprv(ctypes.byref(acct_xpub), ctypes.byref(acct)),
            ffi.SCHNORR448_OK,
        )
        self.assertEqual(
            ffi.decaf448_pubkey_validate(ctypes.byref(acct_xpub.pubkey)),
            ffi.DECAF448_OK,
        )
        self.assertEqual(
            ffi.schnorr448_bip32_derive_xpub(
                ctypes.byref(acct_xpub), ctypes.byref(acct_xpub), ffi.SCHNORR448_HARDENED_BIT
            ),
            ffi.SCHNORR448_ERR_HARDENED_PUB,
        )

        child_xprv = ffi.schnorr448_xprv_t.from_buffer_copy(acct)
        child_xpub = ffi.schnorr448_xpub_t.from_buffer_copy(acct_xpub)
        self.assertEqual(
            ffi.schnorr448_bip32_derive_xprv(
                ctypes.byref(child_xprv), ctypes.byref(child_xprv), 7
            ),
            ffi.SCHNORR448_OK,
        )
        self.assertEqual(
            ffi.schnorr448_bip32_derive_xpub(
                ctypes.byref(child_xpub), ctypes.byref(child_xpub), 7
            ),
            ffi.SCHNORR448_OK,
        )

        direct_pk = ffi.decaf448_pubkey_t()
        self.assertEqual(
            ffi.decaf448_pubkey_from_seckey(
                ctypes.byref(direct_pk), ctypes.byref(child_xprv.seckey)
            ),
            ffi.DECAF448_OK,
        )
        self.assertEqual(bytes(direct_pk.bytes), bytes(child_xpub.pubkey.bytes))
        self.assertEqual(
            bytes(child_xprv.chain_code.bytes), bytes(child_xpub.chain_code.bytes)
        )

        digest = ffi.schnorr448_digest_t.from_buffer_copy(bytes([0x42]) * 32)
        zero_aux = ffi.schnorr448_aux_rand_t.from_buffer_copy(bytes([0x00]) * 32)
        aux = ffi.schnorr448_aux_rand_t.from_buffer_copy(bytes([0xA5]) * 32)
        sig_null = ffi.schnorr448_sig_t()
        sig_zero = ffi.schnorr448_sig_t()
        sig_hedged = ffi.schnorr448_sig_t()

        self.assertEqual(
            ffi.schnorr448_sign(
                ctypes.byref(sig_null),
                ctypes.byref(child_xprv.seckey),
                ctypes.byref(digest),
                None,
            ),
            ffi.SCHNORR448_OK,
        )
        self.assertEqual(
            ffi.schnorr448_sign(
                ctypes.byref(sig_zero),
                ctypes.byref(child_xprv.seckey),
                ctypes.byref(digest),
                ctypes.byref(zero_aux),
            ),
            ffi.SCHNORR448_OK,
        )
        self.assertEqual(
            ffi.schnorr448_sign(
                ctypes.byref(sig_hedged),
                ctypes.byref(child_xprv.seckey),
                ctypes.byref(digest),
                ctypes.byref(aux),
            ),
            ffi.SCHNORR448_OK,
        )
        self.assertEqual(bytes(sig_null.bytes), bytes(sig_zero.bytes))
        self.assertNotEqual(bytes(sig_null.bytes), bytes(sig_hedged.bytes))

        self.assertEqual(
            ffi.schnorr448_verify(
                ctypes.byref(child_xpub.pubkey),
                ctypes.byref(digest),
                ctypes.byref(sig_null),
            ),
            ffi.SCHNORR448_OK,
        )
        self.assertEqual(
            ffi.schnorr448_verify(
                ctypes.byref(child_xpub.pubkey),
                ctypes.byref(digest),
                ctypes.byref(sig_hedged),
            ),
            ffi.SCHNORR448_OK,
        )

        ffi.decaf448_zeroize(ctypes.byref(master), ctypes.sizeof(ffi.schnorr448_xprv_t))
        ffi.decaf448_zeroize(ctypes.byref(acct), ctypes.sizeof(ffi.schnorr448_xprv_t))
        ffi.decaf448_zeroize(ctypes.byref(child_xprv), ctypes.sizeof(ffi.schnorr448_xprv_t))
        ffi.decaf448_zeroize(None, 0)
        ffi.decaf448_zeroize(None, 56)
        self.assertEqual(bytes(master.seckey.bytes), bytes(56))
        self.assertEqual(bytes(master.chain_code.bytes), bytes(32))

        # Also verify SCHNORR448_LIB_DIR prebuilt resolution path in subprocess.
        decaf_path, proto_path = ffi.resolve_shared_libraries()
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        src_dir = str(Path(__file__).resolve().parents[1] / "src")
        existing_pypath = env.get("PYTHONPATH")
        env["PYTHONPATH"] = (
            f"{src_dir}{os.pathsep}{existing_pypath}" if existing_pypath else src_dir
        )
        env["SCHNORR448_LIB_DIR"] = str(proto_path.parent)
        env["DECAF448_LIB_DIR"] = str(decaf_path.parent)
        proc = subprocess.run(
            [sys.executable, "-c", "import schnorr448._ffi as f; assert f.SCHNORR448_OK == 0"],
            env=env,
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)

    def test_ffi_matches_independent_python_oracle_vector(self) -> None:
        seed = bytes(range(32))
        seed_buf = _u8_buf(seed)

        expected_sk = bytes.fromhex(
            "690daa824dd6feec608b2c83bdadefc0999b06404e277dbe40779049b3f1e373"
            "5f922bef6e4042d7971eaf875f6941afdd179151c6738925"
        )
        expected_pk = bytes.fromhex(
            "2cae703a07e5630f22ea37dfc7faf0198cdb88c6e780a088b47b173dbef35546"
            "1ec210a275b7e4739a66c3ec41e7a89ee77879e7feca17c5"
        )
        expected_cc = bytes.fromhex(
            "54f4dfd4ea5b8fb1af315694ed01a41ebb14760e1cc748a73197b385ab061c65"
        )
        digest = ffi.schnorr448_digest_t.from_buffer_copy(
            bytes.fromhex(
                "6a946b351b37bd7b8ca6800318de5ae6a5a21372fc93c83814b38467590fbff8"
            )
        )
        expected_sig_hedged = bytes.fromhex(
            "7eef5118ce5fabfbdb190620de236b4f5a4b8dc0119020ae929696caad127c6e"
            "973062ffb1f7bdbf4e357ea40bf8b884603e5f071215eeb0669dd619ce8179a9"
            "b638c7f7c5942be857348eb1e7a0bbdf28bf8823647763bf98a01ea7ecbe5580"
            "6a8236791fbeee2defd0f8b44934111a"
        )

        xprv = ffi.schnorr448_xprv_t()
        self.assertEqual(
            ffi.schnorr448_bip32_master_from_seed(ctypes.byref(xprv), seed_buf, len(seed)),
            ffi.SCHNORR448_OK,
        )
        self.assertEqual(
            ffi.schnorr448_bip32_derive_xprv(
                ctypes.byref(xprv), ctypes.byref(xprv), ffi.SCHNORR448_HARDENED_BIT | 44
            ),
            ffi.SCHNORR448_OK,
        )
        self.assertEqual(
            ffi.schnorr448_bip32_derive_xprv(ctypes.byref(xprv), ctypes.byref(xprv), 7),
            ffi.SCHNORR448_OK,
        )
        xpub = ffi.schnorr448_xpub_t()
        self.assertEqual(
            ffi.schnorr448_bip32_xpub_from_xprv(ctypes.byref(xpub), ctypes.byref(xprv)),
            ffi.SCHNORR448_OK,
        )

        self.assertEqual(bytes(xprv.seckey.bytes), expected_sk)
        self.assertEqual(bytes(xprv.chain_code.bytes), expected_cc)
        self.assertEqual(bytes(xpub.pubkey.bytes), expected_pk)
        self.assertEqual(bytes(xpub.chain_code.bytes), expected_cc)

        aux = ffi.schnorr448_aux_rand_t.from_buffer_copy(bytes([0xA5]) * 32)
        sig = ffi.schnorr448_sig_t()
        self.assertEqual(
            ffi.schnorr448_sign(
                ctypes.byref(sig),
                ctypes.byref(xprv.seckey),
                ctypes.byref(digest),
                ctypes.byref(aux),
            ),
            ffi.SCHNORR448_OK,
        )
        self.assertEqual(bytes(sig.bytes), expected_sig_hedged)
        self.assertEqual(
            ffi.schnorr448_verify(
                ctypes.byref(xpub.pubkey), ctypes.byref(digest), ctypes.byref(sig)
            ),
            ffi.SCHNORR448_OK,
        )
        ffi.decaf448_zeroize(ctypes.byref(xprv), ctypes.sizeof(ffi.schnorr448_xprv_t))

    def test_ffi_musig2_and_bip32_tweak_end_to_end_and_null_guards(self) -> None:
        seeds = [
            b"schnorr448-ffi-musig2-signer-0-001",
            b"schnorr448-ffi-musig2-signer-1-002",
            b"schnorr448-ffi-musig2-signer-2-003",
        ]

        sks = (ffi.decaf448_seckey_t * 3)()
        pks = (ffi.decaf448_pubkey_t * 3)()
        for i in range(3):
            xprv = ffi.schnorr448_xprv_t()
            seed_buf = _u8_buf(seeds[i])
            self.assertEqual(
                ffi.schnorr448_bip32_master_from_seed(
                    ctypes.byref(xprv), seed_buf, len(seeds[i])
                ),
                ffi.SCHNORR448_OK,
            )
            sks[i] = ffi.decaf448_seckey_t.from_buffer_copy(xprv.seckey)
            self.assertEqual(
                ffi.decaf448_pubkey_from_seckey(
                    ctypes.byref(pks[i]), ctypes.byref(sks[i])
                ),
                ffi.DECAF448_OK,
            )
            ffi.decaf448_zeroize(ctypes.byref(xprv), ctypes.sizeof(ffi.schnorr448_xprv_t))

        # Null & count guards.
        self.assertEqual(
            ffi.schnorr448_musig2_key_sort(None, 0),
            ffi.SCHNORR448_ERR_NULL_PTR,
        )
        self.assertEqual(
            ffi.schnorr448_musig2_key_sort(pks, 0),
            ffi.SCHNORR448_ERR_INVALID_SIGNER_COUNT,
        )

        sorted_pks = (ffi.decaf448_pubkey_t * 3).from_buffer_copy(pks)
        self.assertEqual(
            ffi.schnorr448_musig2_key_sort(sorted_pks, 3),
            ffi.SCHNORR448_OK,
        )

        sorted_sks = (ffi.decaf448_seckey_t * 3)()
        for i in range(3):
            for j in range(3):
                if bytes(sorted_pks[i].bytes) == bytes(pks[j].bytes):
                    sorted_sks[i] = ffi.decaf448_seckey_t.from_buffer_copy(sks[j])
                    break

        ctx = ffi.schnorr448_musig2_keyagg_ctx_t()
        self.assertEqual(
            ffi.schnorr448_musig2_key_agg(ctypes.byref(ctx), None, 0),
            ffi.SCHNORR448_ERR_NULL_PTR,
        )
        self.assertEqual(
            ffi.schnorr448_musig2_key_agg(ctypes.byref(ctx), sorted_pks, 3),
            ffi.SCHNORR448_OK,
        )

        # Derive non-hardened BIP-32 child with tweak and apply in-place.
        agg_xpub = ffi.schnorr448_xpub_t(
            pubkey=ffi.decaf448_pubkey_t.from_buffer_copy(ctx.agg_pubkey),
            chain_code=ffi.schnorr448_chaincode_t.from_buffer_copy(bytes([0x5A]) * 32),
        )
        tw = ffi.decaf448_tweak_t()
        self.assertEqual(
            ffi.schnorr448_bip32_derive_xpub_tweak(
                ctypes.byref(agg_xpub), ctypes.byref(tw), ctypes.byref(agg_xpub), 11
            ),
            ffi.SCHNORR448_OK,
        )
        self.assertEqual(
            ffi.schnorr448_musig2_apply_tweak(
                ctypes.byref(ctx), ctypes.byref(ctx), ctypes.byref(tw)
            ),
            ffi.SCHNORR448_OK,
        )
        self.assertEqual(bytes(ctx.agg_pubkey.bytes), bytes(agg_xpub.pubkey.bytes))

        digest = ffi.schnorr448_digest_t.from_buffer_copy(bytes([0x7E]) * 32)
        rand0 = ffi.schnorr448_musig2_session_rand_t.from_buffer_copy(bytes([0x11]) * 32)
        aux2 = ffi.schnorr448_aux_rand_t.from_buffer_copy(bytes([0x33]) * 32)

        sn0 = ffi.schnorr448_musig2_secnonce_t()
        pn0 = ffi.schnorr448_musig2_pubnonce_t()
        self.assertEqual(
            ffi.schnorr448_musig2_nonce_gen(
                ctypes.byref(sn0),
                ctypes.byref(pn0),
                ctypes.byref(rand0),
                ctypes.byref(sorted_sks[0]),
                ctypes.byref(sorted_pks[0]),
                ctypes.byref(ctx.agg_pubkey),
                ctypes.byref(digest),
                None,
                1,
            ),
            ffi.SCHNORR448_ERR_NULL_PTR,
        )
        extra_buf = _u8_buf(b"ffi-extra")
        self.assertEqual(
            ffi.schnorr448_musig2_nonce_gen(
                ctypes.byref(sn0),
                ctypes.byref(pn0),
                ctypes.byref(rand0),
                ctypes.byref(sorted_sks[0]),
                ctypes.byref(sorted_pks[0]),
                ctypes.byref(ctx.agg_pubkey),
                ctypes.byref(digest),
                extra_buf,
                9,
            ),
            ffi.SCHNORR448_OK,
        )

        sn1 = ffi.schnorr448_musig2_secnonce_t()
        pn1 = ffi.schnorr448_musig2_pubnonce_t()
        self.assertEqual(
            ffi.schnorr448_musig2_counter_nonce_gen(
                ctypes.byref(sn1),
                ctypes.byref(pn1),
                42,
                ctypes.byref(sorted_sks[1]),
                ctypes.byref(sorted_pks[1]),
                ctypes.byref(ctx.agg_pubkey),
                ctypes.byref(digest),
                None,
                0,
            ),
            ffi.SCHNORR448_OK,
        )

        other_pns = (ffi.schnorr448_musig2_pubnonce_t * 2)(
            ffi.schnorr448_musig2_pubnonce_t.from_buffer_copy(pn0),
            ffi.schnorr448_musig2_pubnonce_t.from_buffer_copy(pn1),
        )
        agg_other = ffi.schnorr448_musig2_aggnonce_t()
        self.assertEqual(
            ffi.schnorr448_musig2_nonce_agg(ctypes.byref(agg_other), other_pns, 2),
            ffi.SCHNORR448_OK,
        )

        pn2 = ffi.schnorr448_musig2_pubnonce_t()
        psig2 = ffi.schnorr448_musig2_psig_t()
        tweaks_arr = (ffi.decaf448_tweak_t * 1)(
            ffi.decaf448_tweak_t.from_buffer_copy(tw)
        )
        self.assertEqual(
            ffi.schnorr448_musig2_deterministic_sign(
                ctypes.byref(pn2),
                ctypes.byref(psig2),
                ctypes.byref(sorted_sks[2]),
                ctypes.byref(agg_other),
                sorted_pks,
                3,
                None,
                1,
                ctypes.byref(digest),
                ctypes.byref(aux2),
            ),
            ffi.SCHNORR448_ERR_NULL_PTR,
        )
        self.assertEqual(
            ffi.schnorr448_musig2_deterministic_sign(
                ctypes.byref(pn2),
                ctypes.byref(psig2),
                ctypes.byref(sorted_sks[2]),
                ctypes.byref(agg_other),
                sorted_pks,
                3,
                tweaks_arr,
                1,
                ctypes.byref(digest),
                ctypes.byref(aux2),
            ),
            ffi.SCHNORR448_OK,
        )

        all_pns = (ffi.schnorr448_musig2_pubnonce_t * 3)(
            ffi.schnorr448_musig2_pubnonce_t.from_buffer_copy(pn0),
            ffi.schnorr448_musig2_pubnonce_t.from_buffer_copy(pn1),
            ffi.schnorr448_musig2_pubnonce_t.from_buffer_copy(pn2),
        )
        aggnonce = ffi.schnorr448_musig2_aggnonce_t()
        self.assertEqual(
            ffi.schnorr448_musig2_nonce_agg(ctypes.byref(aggnonce), all_pns, 3),
            ffi.SCHNORR448_OK,
        )

        session = ffi.schnorr448_musig2_session_t()
        self.assertEqual(
            ffi.schnorr448_musig2_session_init(
                ctypes.byref(session),
                ctypes.byref(ctx),
                ctypes.byref(aggnonce),
                ctypes.byref(digest),
            ),
            ffi.SCHNORR448_OK,
        )

        # Unconditional secnonce wipe even on NULL required pointer.
        sn_wipe = ffi.schnorr448_musig2_secnonce_t.from_buffer_copy(sn0)
        self.assertEqual(
            ffi.schnorr448_musig2_partial_sign(
                None,
                ctypes.byref(sn_wipe),
                ctypes.byref(sorted_sks[0]),
                ctypes.byref(session),
            ),
            ffi.SCHNORR448_ERR_NULL_PTR,
        )
        self.assertEqual(bytes(sn_wipe.k1.bytes), bytes(56))
        self.assertEqual(bytes(sn_wipe.k2.bytes), bytes(56))
        self.assertEqual(bytes(sn_wipe.pk.bytes), bytes(56))

        psig0 = ffi.schnorr448_musig2_psig_t()
        psig1 = ffi.schnorr448_musig2_psig_t()
        self.assertEqual(
            ffi.schnorr448_musig2_partial_sign(
                ctypes.byref(psig0),
                ctypes.byref(sn0),
                ctypes.byref(sorted_sks[0]),
                ctypes.byref(session),
            ),
            ffi.SCHNORR448_OK,
        )
        # Reuse must fail with INVALID_NONCE.
        self.assertEqual(
            ffi.schnorr448_musig2_partial_sign(
                ctypes.byref(psig0),
                ctypes.byref(sn0),
                ctypes.byref(sorted_sks[0]),
                ctypes.byref(session),
            ),
            ffi.SCHNORR448_ERR_INVALID_NONCE,
        )
        self.assertEqual(
            ffi.schnorr448_musig2_partial_sign(
                ctypes.byref(psig1),
                ctypes.byref(sn1),
                ctypes.byref(sorted_sks[1]),
                ctypes.byref(session),
            ),
            ffi.SCHNORR448_OK,
        )

        self.assertEqual(
            ffi.schnorr448_musig2_partial_verify(
                ctypes.byref(psig0),
                ctypes.byref(pn0),
                ctypes.byref(sorted_pks[0]),
                ctypes.byref(session),
            ),
            ffi.SCHNORR448_OK,
        )
        self.assertEqual(
            ffi.schnorr448_musig2_partial_verify(
                ctypes.byref(psig1),
                ctypes.byref(pn1),
                ctypes.byref(sorted_pks[1]),
                ctypes.byref(session),
            ),
            ffi.SCHNORR448_OK,
        )
        self.assertEqual(
            ffi.schnorr448_musig2_partial_verify(
                ctypes.byref(psig2),
                ctypes.byref(pn2),
                ctypes.byref(sorted_pks[2]),
                ctypes.byref(session),
            ),
            ffi.SCHNORR448_OK,
        )

        psigs = (ffi.schnorr448_musig2_psig_t * 3)(
            ffi.schnorr448_musig2_psig_t.from_buffer_copy(psig0),
            ffi.schnorr448_musig2_psig_t.from_buffer_copy(psig1),
            ffi.schnorr448_musig2_psig_t.from_buffer_copy(psig2),
        )
        agg_sig = ffi.schnorr448_sig_t()
        self.assertEqual(
            ffi.schnorr448_musig2_partial_sig_agg(
                ctypes.byref(agg_sig), psigs, 3, ctypes.byref(session)
            ),
            ffi.SCHNORR448_OK,
        )
        self.assertEqual(
            ffi.schnorr448_verify(
                ctypes.byref(agg_xpub.pubkey),
                ctypes.byref(digest),
                ctypes.byref(agg_sig),
            ),
            ffi.SCHNORR448_OK,
        )

        ffi.decaf448_zeroize(ctypes.byref(sks), ctypes.sizeof(sks))
        ffi.decaf448_zeroize(ctypes.byref(sorted_sks), ctypes.sizeof(sorted_sks))


if __name__ == "__main__":
    unittest.main()

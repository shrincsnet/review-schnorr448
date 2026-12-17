import Foundation
import _CSchnorr448
import Testing

@Suite("C ABI Layout & Parity Tests")
struct CAbiTests {
    private func decodeHex(_ hex: String) -> [UInt8] {
        let chars = Array(hex.utf8).filter { $0 != UInt8(ascii: " ") && $0 != UInt8(ascii: "\n") }
        #expect(chars.count % 2 == 0)
        var out = [UInt8]()
        out.reserveCapacity(chars.count / 2)
        for i in stride(from: 0, to: chars.count, by: 2) {
            let pair = String(decoding: chars[i..<(i + 2)], as: UTF8.self)
            out.append(UInt8(pair, radix: 16)!)
        }
        return out
    }

    private func loadBytes<T>(_ value: T) -> [UInt8] {
        withUnsafeBytes(of: value) { Array($0) }
    }

    private func storeBytes<T>(_ bytes: [UInt8], into value: inout T) {
        #expect(bytes.count == MemoryLayout<T>.size)
        withUnsafeMutableBytes(of: &value) { dst in
            bytes.withUnsafeBytes { src in
                _ = memcpy(dst.baseAddress!, src.baseAddress!, bytes.count)
            }
        }
    }

    @Test("C ABI layouts and constants match headers")
    func cAbiLayoutsAndConstantsMatchHeaders() {
        #expect(DECAF448_SCALAR_LEN == 56)
        #expect(DECAF448_WIDE_SCALAR_LEN == 112)
        #expect(DECAF448_ELEMENT_LEN == 56)
        #expect(DECAF448_PUBKEY_LEN == 56)
        #expect(SCHNORR448_SIG_LEN == 112)
        #expect(SCHNORR448_DIGEST_LEN == 32)
        #expect(SCHNORR448_AUX_RAND_LEN == 32)
        #expect(SCHNORR448_CHAINCODE_LEN == 32)
        #expect(UInt32(SCHNORR448_HARDENED_BIT) == 0x8000_0000)

        #expect(SCHNORR448_MUSIG2_SESSION_RAND_LEN == 32)
        #expect(SCHNORR448_MUSIG2_SECNONCE_LEN == 168)
        #expect(SCHNORR448_MUSIG2_PUBNONCE_LEN == 112)
        #expect(SCHNORR448_MUSIG2_AGGNONCE_LEN == 112)
        #expect(SCHNORR448_MUSIG2_PSIG_LEN == 56)
        #expect(SCHNORR448_MUSIG2_KEYAGG_CTX_LEN == 200)
        #expect(SCHNORR448_MUSIG2_SESSION_LEN == 368)

        #expect(DECAF448_OK.rawValue == 0)
        #expect(DECAF448_ERR_NULL_PTR.rawValue == -1)
        #expect(DECAF448_ERR_INVALID_SCALAR.rawValue == -2)
        #expect(DECAF448_ERR_INVALID_ELEMENT.rawValue == -3)
        #expect(DECAF448_ERR_INVALID_KEY.rawValue == -4)
        #expect(DECAF448_ERR_INVALID_TWEAK.rawValue == -5)
        #expect(DECAF448_ERR_NOT_EQUAL.rawValue == -6)

        #expect(SCHNORR448_OK.rawValue == 0)
        #expect(SCHNORR448_ERR_NULL_PTR.rawValue == -1)
        #expect(SCHNORR448_ERR_INVALID_KEY.rawValue == -4)
        #expect(SCHNORR448_ERR_INVALID_TWEAK.rawValue == -5)
        #expect(SCHNORR448_ERR_INVALID_SIG.rawValue == -100)
        #expect(SCHNORR448_ERR_VERIFY_FAILED.rawValue == -101)
        #expect(SCHNORR448_ERR_INVALID_SEED.rawValue == -102)
        #expect(SCHNORR448_ERR_HARDENED_PUB.rawValue == -103)
        #expect(SCHNORR448_ERR_DERIVATION.rawValue == -104)
        #expect(SCHNORR448_ERR_INVALID_SIGNER_COUNT.rawValue == -105)
        #expect(SCHNORR448_ERR_INVALID_NONCE.rawValue == -106)
        #expect(SCHNORR448_ERR_INVALID_CONTEXT.rawValue == -107)
        #expect(SCHNORR448_ERR_INVALID_PARTIAL_SIG.rawValue == -108)
        #expect(SCHNORR448_ERR_INVALID_EXTRA_IN.rawValue == -109)

        #expect(MemoryLayout<schnorr448_xprv_t>.size == 88)
        #expect(MemoryLayout<schnorr448_xprv_t>.offset(of: \.seckey) == 0)
        #expect(MemoryLayout<schnorr448_xprv_t>.offset(of: \.chain_code) == 56)

        #expect(MemoryLayout<schnorr448_xpub_t>.size == 88)
        #expect(MemoryLayout<schnorr448_xpub_t>.offset(of: \.pubkey) == 0)
        #expect(MemoryLayout<schnorr448_xpub_t>.offset(of: \.chain_code) == 56)

        #expect(MemoryLayout<schnorr448_musig2_secnonce_t>.size == 168)
        #expect(MemoryLayout<schnorr448_musig2_secnonce_t>.offset(of: \.k1) == 0)
        #expect(MemoryLayout<schnorr448_musig2_secnonce_t>.offset(of: \.k2) == 56)
        #expect(MemoryLayout<schnorr448_musig2_secnonce_t>.offset(of: \.pk) == 112)

        #expect(MemoryLayout<schnorr448_musig2_keyagg_ctx_t>.size == 200)
        #expect(MemoryLayout<schnorr448_musig2_keyagg_ctx_t>.offset(of: \.agg_pubkey) == 0)
        #expect(MemoryLayout<schnorr448_musig2_keyagg_ctx_t>.offset(of: \.tweak_acc) == 56)
        #expect(MemoryLayout<schnorr448_musig2_keyagg_ctx_t>.offset(of: \.keyagg_list_hash) == 112)
        #expect(MemoryLayout<schnorr448_musig2_keyagg_ctx_t>.offset(of: \.second_key) == 144)

        #expect(MemoryLayout<schnorr448_musig2_session_t>.size == 368)
        #expect(MemoryLayout<schnorr448_musig2_session_t>.offset(of: \.keyagg_ctx) == 0)
        #expect(MemoryLayout<schnorr448_musig2_session_t>.offset(of: \.nonce_coeff) == 200)
        #expect(MemoryLayout<schnorr448_musig2_session_t>.offset(of: \.final_nonce) == 256)
        #expect(MemoryLayout<schnorr448_musig2_session_t>.offset(of: \.challenge) == 312)
    }

    @Test("FFI null guards and dual-library end-to-end")
    func ffiNullGuardsAndDualLibraryEndToEnd() {
        let seed = Array("decaf448-rust-ffi-dual-library-seed-0123456789".utf8)
        var master = schnorr448_xprv_t()

        seed.withUnsafeBufferPointer { seedBuf in
            #expect(schnorr448_bip32_master_from_seed(nil, seedBuf.baseAddress, seedBuf.count) == SCHNORR448_ERR_NULL_PTR.rawValue)
            #expect(schnorr448_bip32_master_from_seed(&master, nil, 0) == SCHNORR448_ERR_NULL_PTR.rawValue)
            #expect(schnorr448_bip32_master_from_seed(&master, seedBuf.baseAddress, 15) == SCHNORR448_ERR_INVALID_SEED.rawValue)
            #expect(schnorr448_bip32_master_from_seed(&master, seedBuf.baseAddress, seedBuf.count) == SCHNORR448_OK.rawValue)
        }
        #expect(decaf448_seckey_validate(&master.seckey) == DECAF448_OK.rawValue)

        let acctPtr = UnsafeMutablePointer<schnorr448_xprv_t>.allocate(capacity: 1)
        acctPtr.initialize(to: master)
        defer {
            decaf448_zeroize(acctPtr, MemoryLayout<schnorr448_xprv_t>.size)
            acctPtr.deallocate()
        }
        #expect(schnorr448_bip32_derive_xprv(acctPtr, acctPtr, UInt32(SCHNORR448_HARDENED_BIT) | 44) == SCHNORR448_OK.rawValue)

        let acctXpubPtr = UnsafeMutablePointer<schnorr448_xpub_t>.allocate(capacity: 1)
        acctXpubPtr.initialize(to: schnorr448_xpub_t())
        defer { acctXpubPtr.deallocate() }
        #expect(schnorr448_bip32_xpub_from_xprv(acctXpubPtr, acctPtr) == SCHNORR448_OK.rawValue)
        #expect(decaf448_pubkey_validate(&acctXpubPtr.pointee.pubkey) == DECAF448_OK.rawValue)
        #expect(schnorr448_bip32_derive_xpub(acctXpubPtr, acctXpubPtr, UInt32(SCHNORR448_HARDENED_BIT)) == SCHNORR448_ERR_HARDENED_PUB.rawValue)

        var childXprv = acctPtr.pointee
        var childXpub = acctXpubPtr.pointee
        #expect(schnorr448_bip32_derive_xprv(&childXprv, acctPtr, 7) == SCHNORR448_OK.rawValue)
        #expect(schnorr448_bip32_derive_xpub(&childXpub, acctXpubPtr, 7) == SCHNORR448_OK.rawValue)

        var directPk = decaf448_pubkey_t()
        #expect(decaf448_pubkey_from_seckey(&directPk, &childXprv.seckey) == DECAF448_OK.rawValue)
        #expect(loadBytes(directPk) == loadBytes(childXpub.pubkey))
        #expect(loadBytes(childXprv.chain_code) == loadBytes(childXpub.chain_code))

        var digest = schnorr448_digest_t()
        storeBytes([UInt8](repeating: 0x42, count: 32), into: &digest)
        var zeroAux = schnorr448_aux_rand_t()
        var aux = schnorr448_aux_rand_t()
        storeBytes([UInt8](repeating: 0xA5, count: 32), into: &aux)

        var sigNull = schnorr448_sig_t()
        var sigZero = schnorr448_sig_t()
        var sigHedged = schnorr448_sig_t()
        #expect(schnorr448_sign(&sigNull, &childXprv.seckey, &digest, nil) == SCHNORR448_OK.rawValue)
        #expect(schnorr448_sign(&sigZero, &childXprv.seckey, &digest, &zeroAux) == SCHNORR448_OK.rawValue)
        #expect(schnorr448_sign(&sigHedged, &childXprv.seckey, &digest, &aux) == SCHNORR448_OK.rawValue)
        #expect(loadBytes(sigNull) == loadBytes(sigZero))
        #expect(loadBytes(sigNull) != loadBytes(sigHedged))
        #expect(schnorr448_verify(&childXpub.pubkey, &digest, &sigNull) == SCHNORR448_OK.rawValue)
        #expect(schnorr448_verify(&childXpub.pubkey, &digest, &sigHedged) == SCHNORR448_OK.rawValue)

        withUnsafeMutableBytes(of: &master) { decaf448_zeroize($0.baseAddress, $0.count) }
        withUnsafeMutableBytes(of: &childXprv) { decaf448_zeroize($0.baseAddress, $0.count) }
        decaf448_zeroize(nil, 0)
        decaf448_zeroize(nil, 56)
        #expect(loadBytes(master) == [UInt8](repeating: 0, count: 88))
    }

    @Test("FFI matches independent Python oracle vector")
    func ffiMatchesIndependentPythonOracleVector() {
        let seed = (0..<32).map(UInt8.init)
        let expectedSk = decodeHex("690daa824dd6feec608b2c83bdadefc0999b06404e277dbe40779049b3f1e3735f922bef6e4042d7971eaf875f6941afdd179151c6738925")
        let expectedPk = decodeHex("2cae703a07e5630f22ea37dfc7faf0198cdb88c6e780a088b47b173dbef355461ec210a275b7e4739a66c3ec41e7a89ee77879e7feca17c5")
        let expectedCc = decodeHex("54f4dfd4ea5b8fb1af315694ed01a41ebb14760e1cc748a73197b385ab061c65")
        let expectedSig = decodeHex("7eef5118ce5fabfbdb190620de236b4f5a4b8dc0119020ae929696caad127c6e973062ffb1f7bdbf4e357ea40bf8b884603e5f071215eeb0669dd619ce8179a9b638c7f7c5942be857348eb1e7a0bbdf28bf8823647763bf98a01ea7ecbe55806a8236791fbeee2defd0f8b44934111a")

        var digest = schnorr448_digest_t()
        storeBytes(decodeHex("6a946b351b37bd7b8ca6800318de5ae6a5a21372fc93c83814b38467590fbff8"), into: &digest)

        let xprvPtr = UnsafeMutablePointer<schnorr448_xprv_t>.allocate(capacity: 1)
        xprvPtr.initialize(to: schnorr448_xprv_t())
        defer {
            decaf448_zeroize(xprvPtr, MemoryLayout<schnorr448_xprv_t>.size)
            xprvPtr.deallocate()
        }
        seed.withUnsafeBufferPointer { buf in
            #expect(schnorr448_bip32_master_from_seed(xprvPtr, buf.baseAddress, buf.count) == SCHNORR448_OK.rawValue)
        }
        #expect(schnorr448_bip32_derive_xprv(xprvPtr, xprvPtr, UInt32(SCHNORR448_HARDENED_BIT) | 44) == SCHNORR448_OK.rawValue)
        #expect(schnorr448_bip32_derive_xprv(xprvPtr, xprvPtr, 7) == SCHNORR448_OK.rawValue)

        var xpub = schnorr448_xpub_t()
        #expect(schnorr448_bip32_xpub_from_xprv(&xpub, xprvPtr) == SCHNORR448_OK.rawValue)
        #expect(loadBytes(xprvPtr.pointee.seckey) == expectedSk)
        #expect(loadBytes(xprvPtr.pointee.chain_code) == expectedCc)
        #expect(loadBytes(xpub.pubkey) == expectedPk)
        #expect(loadBytes(xpub.chain_code) == expectedCc)

        var aux = schnorr448_aux_rand_t()
        storeBytes([UInt8](repeating: 0xA5, count: 32), into: &aux)
        var sig = schnorr448_sig_t()
        #expect(schnorr448_sign(&sig, &xprvPtr.pointee.seckey, &digest, &aux) == SCHNORR448_OK.rawValue)
        #expect(loadBytes(sig) == expectedSig)
        #expect(schnorr448_verify(&xpub.pubkey, &digest, &sig) == SCHNORR448_OK.rawValue)
    }

    @Test("FFI MuSig2* and BIP-32 tweak end-to-end and null guards")
    func ffiMuSig2AndBip32TweakEndToEndAndNullGuards() {
        let seeds = [
            Array("schnorr448-ffi-musig2-signer-0-001".utf8),
            Array("schnorr448-ffi-musig2-signer-1-002".utf8),
            Array("schnorr448-ffi-musig2-signer-2-003".utf8),
        ]

        var sks = [decaf448_seckey_t](repeating: decaf448_seckey_t(), count: 3)
        var pks = [decaf448_pubkey_t](repeating: decaf448_pubkey_t(), count: 3)
        for i in 0..<3 {
            var xprv = schnorr448_xprv_t()
            seeds[i].withUnsafeBufferPointer { buf in
                #expect(schnorr448_bip32_master_from_seed(&xprv, buf.baseAddress, buf.count) == SCHNORR448_OK.rawValue)
            }
            sks[i] = xprv.seckey
            #expect(decaf448_pubkey_from_seckey(&pks[i], &sks[i]) == DECAF448_OK.rawValue)
            withUnsafeMutableBytes(of: &xprv) { decaf448_zeroize($0.baseAddress, $0.count) }
        }

        #expect(schnorr448_musig2_key_sort(nil, 0) == SCHNORR448_ERR_NULL_PTR.rawValue)
        pks.withUnsafeMutableBufferPointer { buf in
            #expect(schnorr448_musig2_key_sort(buf.baseAddress, 0) == SCHNORR448_ERR_INVALID_SIGNER_COUNT.rawValue)
        }

        var sortedPks = pks
        sortedPks.withUnsafeMutableBufferPointer { buf in
            #expect(schnorr448_musig2_key_sort(buf.baseAddress, 3) == SCHNORR448_OK.rawValue)
        }

        var sortedSks = [decaf448_seckey_t](repeating: decaf448_seckey_t(), count: 3)
        for i in 0..<3 {
            for j in 0..<3 where loadBytes(sortedPks[i]) == loadBytes(pks[j]) {
                sortedSks[i] = sks[j]
                break
            }
        }

        let ctxPtr = UnsafeMutablePointer<schnorr448_musig2_keyagg_ctx_t>.allocate(capacity: 1)
        ctxPtr.initialize(to: schnorr448_musig2_keyagg_ctx_t())
        defer { ctxPtr.deallocate() }

        #expect(schnorr448_musig2_key_agg(ctxPtr, nil, 0) == SCHNORR448_ERR_NULL_PTR.rawValue)
        sortedPks.withUnsafeBufferPointer { buf in
            #expect(schnorr448_musig2_key_agg(ctxPtr, buf.baseAddress, 3) == SCHNORR448_OK.rawValue)
        }

        let aggXpubPtr = UnsafeMutablePointer<schnorr448_xpub_t>.allocate(capacity: 1)
        var cc5a = schnorr448_chaincode_t()
        storeBytes([UInt8](repeating: 0x5A, count: 32), into: &cc5a)
        aggXpubPtr.initialize(to: schnorr448_xpub_t(pubkey: ctxPtr.pointee.agg_pubkey, chain_code: cc5a))
        defer { aggXpubPtr.deallocate() }

        var tw = decaf448_tweak_t()
        #expect(schnorr448_bip32_derive_xpub_tweak(aggXpubPtr, &tw, aggXpubPtr, 11) == SCHNORR448_OK.rawValue)
        #expect(schnorr448_musig2_apply_tweak(ctxPtr, ctxPtr, &tw) == SCHNORR448_OK.rawValue)
        #expect(loadBytes(ctxPtr.pointee.agg_pubkey) == loadBytes(aggXpubPtr.pointee.pubkey))

        var digest = schnorr448_digest_t()
        storeBytes([UInt8](repeating: 0x7E, count: 32), into: &digest)
        var rand0 = schnorr448_musig2_session_rand_t()
        storeBytes([UInt8](repeating: 0x11, count: 32), into: &rand0)
        var aux2 = schnorr448_aux_rand_t()
        storeBytes([UInt8](repeating: 0x33, count: 32), into: &aux2)

        var sn0 = schnorr448_musig2_secnonce_t()
        var pn0 = schnorr448_musig2_pubnonce_t()
        #expect(schnorr448_musig2_nonce_gen(&sn0, &pn0, &rand0, &sortedSks[0], &sortedPks[0], &ctxPtr.pointee.agg_pubkey, &digest, nil, 1) == SCHNORR448_ERR_NULL_PTR.rawValue)
        let extra = Array("ffi-extra".utf8)
        extra.withUnsafeBufferPointer { buf in
            #expect(schnorr448_musig2_nonce_gen(&sn0, &pn0, &rand0, &sortedSks[0], &sortedPks[0], &ctxPtr.pointee.agg_pubkey, &digest, buf.baseAddress, buf.count) == SCHNORR448_OK.rawValue)
        }

        var sn1 = schnorr448_musig2_secnonce_t()
        var pn1 = schnorr448_musig2_pubnonce_t()
        #expect(schnorr448_musig2_counter_nonce_gen(&sn1, &pn1, 42, &sortedSks[1], &sortedPks[1], &ctxPtr.pointee.agg_pubkey, &digest, nil, 0) == SCHNORR448_OK.rawValue)

        let otherPns = [pn0, pn1]
        var aggOther = schnorr448_musig2_aggnonce_t()
        otherPns.withUnsafeBufferPointer { buf in
            #expect(schnorr448_musig2_nonce_agg(&aggOther, buf.baseAddress, 2) == SCHNORR448_OK.rawValue)
        }

        var pn2 = schnorr448_musig2_pubnonce_t()
        var psig2 = schnorr448_musig2_psig_t()
        let tweaks = [tw]
        #expect(sortedPks.withUnsafeBufferPointer { pksBuf in
            schnorr448_musig2_deterministic_sign(&pn2, &psig2, &sortedSks[2], &aggOther, pksBuf.baseAddress, pksBuf.count, nil, 1, &digest, &aux2)
        } == SCHNORR448_ERR_NULL_PTR.rawValue)
        #expect(sortedPks.withUnsafeBufferPointer { pksBuf in
            tweaks.withUnsafeBufferPointer { twBuf in
                schnorr448_musig2_deterministic_sign(&pn2, &psig2, &sortedSks[2], &aggOther, pksBuf.baseAddress, pksBuf.count, twBuf.baseAddress, twBuf.count, &digest, &aux2)
            }
        } == SCHNORR448_OK.rawValue)

        let allPns = [pn0, pn1, pn2]
        var aggnonce = schnorr448_musig2_aggnonce_t()
        allPns.withUnsafeBufferPointer { buf in
            #expect(schnorr448_musig2_nonce_agg(&aggnonce, buf.baseAddress, 3) == SCHNORR448_OK.rawValue)
        }

        var session = schnorr448_musig2_session_t()
        #expect(schnorr448_musig2_session_init(&session, ctxPtr, &aggnonce, &digest) == SCHNORR448_OK.rawValue)

        var snWipe = sn0
        #expect(schnorr448_musig2_partial_sign(nil, &snWipe, &sortedSks[0], &session) == SCHNORR448_ERR_NULL_PTR.rawValue)
        #expect(loadBytes(snWipe) == [UInt8](repeating: 0, count: 168))

        var psig0 = schnorr448_musig2_psig_t()
        var psig1 = schnorr448_musig2_psig_t()
        #expect(schnorr448_musig2_partial_sign(&psig0, &sn0, &sortedSks[0], &session) == SCHNORR448_OK.rawValue)
        #expect(schnorr448_musig2_partial_sign(&psig0, &sn0, &sortedSks[0], &session) == SCHNORR448_ERR_INVALID_NONCE.rawValue)
        #expect(schnorr448_musig2_partial_sign(&psig1, &sn1, &sortedSks[1], &session) == SCHNORR448_OK.rawValue)

        #expect(schnorr448_musig2_partial_verify(&psig0, &pn0, &sortedPks[0], &session) == SCHNORR448_OK.rawValue)
        #expect(schnorr448_musig2_partial_verify(&psig1, &pn1, &sortedPks[1], &session) == SCHNORR448_OK.rawValue)
        #expect(schnorr448_musig2_partial_verify(&psig2, &pn2, &sortedPks[2], &session) == SCHNORR448_OK.rawValue)

        let psigs = [psig0, psig1, psig2]
        var aggSig = schnorr448_sig_t()
        psigs.withUnsafeBufferPointer { buf in
            #expect(schnorr448_musig2_partial_sig_agg(&aggSig, buf.baseAddress, 3, &session) == SCHNORR448_OK.rawValue)
        }
        #expect(schnorr448_verify(&aggXpubPtr.pointee.pubkey, &digest, &aggSig) == SCHNORR448_OK.rawValue)
    }
}

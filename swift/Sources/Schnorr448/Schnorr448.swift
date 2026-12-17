internal import _CSchnorr448

/// ABI layout verification mirroring `src/c_api.zig` and `rust/schnorr448-ffi/src/lib.rs`.
internal enum ABILayoutCheck {
    static let verified: Bool = {
        precondition(MemoryLayout<decaf448_scalar_t>.size == 56 && MemoryLayout<decaf448_scalar_t>.alignment == 1)
        precondition(MemoryLayout<decaf448_wide_scalar_t>.size == 112 && MemoryLayout<decaf448_wide_scalar_t>.alignment == 1)
        precondition(MemoryLayout<decaf448_element_t>.size == 56 && MemoryLayout<decaf448_element_t>.alignment == 1)
        precondition(MemoryLayout<decaf448_seckey_t>.size == 56 && MemoryLayout<decaf448_seckey_t>.alignment == 1)
        precondition(MemoryLayout<decaf448_pubkey_t>.size == 56 && MemoryLayout<decaf448_pubkey_t>.alignment == 1)
        precondition(MemoryLayout<decaf448_tweak_t>.size == 56 && MemoryLayout<decaf448_tweak_t>.alignment == 1)
        precondition(MemoryLayout<schnorr448_sig_t>.size == 112 && MemoryLayout<schnorr448_sig_t>.alignment == 1)
        precondition(MemoryLayout<schnorr448_digest_t>.size == 32 && MemoryLayout<schnorr448_digest_t>.alignment == 1)
        precondition(MemoryLayout<schnorr448_aux_rand_t>.size == 32 && MemoryLayout<schnorr448_aux_rand_t>.alignment == 1)
        precondition(MemoryLayout<schnorr448_chaincode_t>.size == 32 && MemoryLayout<schnorr448_chaincode_t>.alignment == 1)
        precondition(MemoryLayout<schnorr448_xprv_t>.size == 88 && MemoryLayout<schnorr448_xprv_t>.alignment == 1)
        precondition(MemoryLayout<schnorr448_xpub_t>.size == 88 && MemoryLayout<schnorr448_xpub_t>.alignment == 1)
        precondition(MemoryLayout<schnorr448_musig2_session_rand_t>.size == 32 && MemoryLayout<schnorr448_musig2_session_rand_t>.alignment == 1)
        precondition(MemoryLayout<schnorr448_musig2_pubnonce_t>.size == 112 && MemoryLayout<schnorr448_musig2_pubnonce_t>.alignment == 1)
        precondition(MemoryLayout<schnorr448_musig2_aggnonce_t>.size == 112 && MemoryLayout<schnorr448_musig2_aggnonce_t>.alignment == 1)
        precondition(MemoryLayout<schnorr448_musig2_psig_t>.size == 56 && MemoryLayout<schnorr448_musig2_psig_t>.alignment == 1)
        precondition(MemoryLayout<schnorr448_musig2_secnonce_t>.size == 168 && MemoryLayout<schnorr448_musig2_secnonce_t>.alignment == 1)
        precondition(MemoryLayout<schnorr448_musig2_keyagg_ctx_t>.size == 200 && MemoryLayout<schnorr448_musig2_keyagg_ctx_t>.alignment == 1)
        precondition(MemoryLayout<schnorr448_musig2_session_t>.size == 368 && MemoryLayout<schnorr448_musig2_session_t>.alignment == 1)
        return true
    }()
}

import Foundation
import Schnorr448
import Testing

@Suite("MuSig2* Multi-Signature Tests")
struct MuSig2Tests {
    private func makeSigners(count: Int, tag: UInt8) throws -> [(SecretKey, PublicKey)] {
        try (0..<count).map { i in
            let seed = (0..<32).map { j in
                (UInt8(truncatingIfNeeded: j) &* 37)
                    &+ (UInt8(truncatingIfNeeded: i) &* 13)
                    &+ tag
            }
            let sk = try ExtendedSecretKey.masterFromSeed(seed).secretKey
            return (sk, sk.publicKey)
        }
    }

    private func fillPattern(count: Int, mul: UInt8, bias: UInt8) -> [UInt8] {
        (0..<count).map { i in (UInt8(truncatingIfNeeded: i) &* mul) &+ bias }
    }

    private func runStandardSession(
        signers: [(SecretKey, PublicKey)],
        context: KeyAggContext,
        digest: [UInt8],
        sessionTag: UInt8
    ) throws -> Signature {
        precondition(signers.count <= 5)
        var sn0: SecNonce? = nil
        var sn1: SecNonce? = nil
        var sn2: SecNonce? = nil
        var sn3: SecNonce? = nil
        var sn4: SecNonce? = nil
        var pubNonces: [PubNonce] = []
        for (i, (sk, pk)) in signers.enumerated() {
            let rand = fillPattern(count: 32, mul: 23 &+ UInt8(truncatingIfNeeded: i), bias: sessionTag)
            let pair = try nonceGen(
                sessionRand: rand,
                publicKey: pk,
                options: NonceGenOptions(
                    secretKey: sk,
                    aggPubkey: context.aggregatePublicKey,
                    digest: digest,
                    extraIn: [sessionTag, UInt8(truncatingIfNeeded: i)]
                )
            )
            pubNonces.append(pair.pubNonce)
            let sn = pair.secNonce
            switch i {
            case 0: sn0 = consume sn
            case 1: sn1 = consume sn
            case 2: sn2 = consume sn
            case 3: sn3 = consume sn
            case 4: sn4 = consume sn
            default: fatalError("unexpected signer index")
            }
        }

        let aggnonce = try nonceAgg(pubNonces)
        let session = try Session(context: context, aggNonce: aggnonce, digest: digest)

        var psigs: [PartialSignature] = []
        for i in signers.indices {
            let sn: SecNonce
            switch i {
            case 0: sn = sn0.take()!
            case 1: sn = sn1.take()!
            case 2: sn = sn2.take()!
            case 3: sn = sn3.take()!
            case 4: sn = sn4.take()!
            default: fatalError("unexpected signer index")
            }
            let (sk, pk) = signers[i]
            let pn = pubNonces[i]
            let psig = try session.partialSign(sn, secretKey: sk)
            try session.partialVerify(partialSig: psig, pubNonce: pn, publicKey: pk)
            psigs.append(psig)
        }

        let sig = try session.aggregatePartialSigs(psigs)
        try verify(publicKey: context.aggregatePublicKey, digest: digest, signature: sig)
        return sig
    }

    @Test("MuSig2* n-of-n flows and key sorting")
    func muSig2NOfNFlowsAndKeySorting() throws {
        let digest = fillPattern(count: 32, mul: 41, bias: 7)
        for n in [1, 2, 3, 5] {
            var signers = try makeSigners(count: n, tag: UInt8(n * 11))
            var pks = signers.map(\.1)
            try sortPubkeys(&pks)
            for i in 0..<(pks.count - 1) {
                #expect(!(pks[i + 1] < pks[i]))
            }

            signers.sort { $0.1 < $1.1 }
            let ctx = try keyAgg(pks)
            _ = try runStandardSession(signers: signers, context: ctx, digest: digest, sessionTag: UInt8(n))

            var revPks = Array(pks.reversed())
            if n >= 2 {
                let ctxRev = try keyAgg(revPks)
                #expect(ctx.aggregatePublicKey != ctxRev.aggregatePublicKey)
            }
            try sortPubkeys(&revPks)
            #expect(try keyAgg(revPks) == ctx)
        }
    }

    @Test("MuSig2* BIP-32 watch-only aggregate key tweaking")
    func muSig2Bip32WatchOnlyAggregateKeyTweaking() throws {
        var signers = try makeSigners(count: 3, tag: 0x31)
        signers.sort { $0.1 < $1.1 }
        let pks = signers.map(\.1)

        let ctx0 = try KeyAggContext.aggregate(pks)
        #expect(ctx0.tweakAcc == .zero)

        let sharedCc = try ChainCode(bytes: fillPattern(count: 32, mul: 53, bias: 19))
        let xpub0 = ExtendedPublicKey(publicKey: ctx0.aggregatePublicKey, chainCode: sharedCc)

        #expect(throws: Schnorr448Error.hardenedPublicDerivation) { try xpub0.deriveChildWithTweak(hardenedBit) }
        #expect(throws: Schnorr448Error.hardenedPublicDerivation) { try deriveChildPublicWithTweak(xpub0, index: try ChildIndex.hardened(0)) }

        var curXpub = xpub0
        var curCtx = ctx0
        var levelXpubs: [ExtendedPublicKey] = []
        for idx: UInt32 in [0, 7, 42] {
            let plainChild = try curXpub.deriveChild(idx)
            let (childXpub, tweak) = try deriveChildPublicWithTweak(curXpub, index: idx)
            #expect(plainChild == childXpub)
            #expect(try curXpub.publicKey.tweakAdd(tweak) == childXpub.publicKey)

            curCtx = try curCtx.applyTweak(tweak)
            #expect(curCtx.aggregatePublicKey == childXpub.publicKey)
            curXpub = childXpub
            levelXpubs.append(curXpub)
        }

        let digest = fillPattern(count: 32, mul: 73, bias: 5)
        let sig = try runStandardSession(signers: signers, context: curCtx, digest: digest, sessionTag: 0x99)

        try curXpub.verify(digest: digest, signature: sig)
        #expect(throws: Schnorr448Error.verificationFailed) { try xpub0.verify(digest: digest, signature: sig) }
        #expect(throws: Schnorr448Error.verificationFailed) { try levelXpubs[0].verify(digest: digest, signature: sig) }
        #expect(throws: Schnorr448Error.verificationFailed) { try levelXpubs[1].verify(digest: digest, signature: sig) }
        let sibling = try levelXpubs[1].deriveChild(43)
        #expect(throws: Schnorr448Error.verificationFailed) { try sibling.verify(digest: digest, signature: sig) }
    }

    @Test("MuSig2* duplicate public keys tweaked and untweaked")
    func muSig2DuplicatePublicKeysTweakedAndUntweaked() throws {
        let base = try makeSigners(count: 2, tag: 0x61)
        let digest = fillPattern(count: 32, mul: 29, bias: 3)
        let tweak = try Tweak.fromWideBytes(fillPattern(count: 112, mul: 67, bias: 17))

        let cases: [[(SecretKey, PublicKey)]] = [
            [base[0], base[0], base[1]],
            [base[0], base[1], base[1]],
            [base[0], base[0]],
        ]
        for (idx, signers) in cases.enumerated() {
            let pks = signers.map(\.1)
            let ctx = try KeyAggContext.aggregate(pks)
            _ = try runStandardSession(signers: signers, context: ctx, digest: digest, sessionTag: UInt8(idx + 1))

            let tweaked = try ctx.applyTweak(tweak)
            _ = try runStandardSession(signers: signers, context: tweaked, digest: digest, sessionTag: UInt8(idx + 10))
        }
    }

    @Test("MuSig2* counterNonceGen and deterministicSign")
    func muSig2CounterNonceGenAndDeterministicSign() throws {
        var signers = try makeSigners(count: 3, tag: 0x77)
        signers.sort { $0.1 < $1.1 }
        let pks = signers.map(\.1)
        let ctx = try KeyAggContext.aggregate(pks)
        let digest = fillPattern(count: 32, mul: 83, bias: 11)

        let ctr: UInt64 = 0x0102_0304_0506_0708
        var expectedRand = [UInt8](repeating: 0, count: 32)
        withUnsafeBytes(of: ctr.bigEndian) { buf in
            expectedRand.replaceSubrange(24..<32, with: buf)
        }

        let ctrPair = try counterNonceGen(
            counter: ctr,
            secretKey: signers[0].0,
            publicKey: signers[0].1,
            aggPubkey: ctx.aggregatePublicKey,
            digest: digest,
            extraIn: Array("ctr".utf8)
        )
        #expect(ctrPair.secNonce.publicKey == signers[0].1)
        #expect(ctrPair.secNonce.debugDescription == "SecNonce([REDACTED])")

        let refPair = try nonceGen(
            sessionRand: expectedRand,
            publicKey: signers[0].1,
            options: NonceGenOptions(
                secretKey: signers[0].0,
                aggPubkey: ctx.aggregatePublicKey,
                digest: digest,
                extraIn: Array("ctr".utf8)
            )
        )
        #expect(ctrPair.pubNonce == refPair.pubNonce)
        _ = consume refPair

        let pair1 = try counterNonceGen(
            counter: ctr + 1,
            secretKey: signers[1].0,
            publicKey: signers[1].1,
            aggPubkey: ctx.aggregatePublicKey,
            digest: digest,
            extraIn: nil
        )
        #expect(ctrPair.pubNonce != pair1.pubNonce)

        let aggOther = try nonceAgg([ctrPair.pubNonce, pair1.pubNonce])
        let (pn2Null, psig2Null) = try deterministicSign(
            secretKey: signers[2].0,
            aggOtherNonce: aggOther,
            pubkeys: pks,
            digest: digest
        )
        let (pn2Zero, psig2Zero) = try deterministicSign(
            secretKey: signers[2].0,
            aggOtherNonce: aggOther,
            pubkeys: pks,
            tweaks: [],
            digest: digest,
            auxRand: [UInt8](repeating: 0, count: 32)
        )
        #expect(pn2Null == pn2Zero)
        #expect(psig2Null == psig2Zero)

        let aux = fillPattern(count: 32, mul: 59, bias: 9)
        let (pn2Hedged, psig2Hedged) = try deterministicSign(
            secretKey: signers[2].0,
            aggOtherNonce: aggOther,
            pubkeys: pks,
            digest: digest,
            auxRand: aux
        )
        #expect(pn2Null != pn2Hedged)

        #expect(throws: Schnorr448Error.invalidSignerCount) {
            _ = try deterministicSign(
                secretKey: signers[2].0,
                aggOtherNonce: aggOther,
                pubkeys: [],
                digest: digest
            )
        }
        #expect(throws: Schnorr448Error.invalidSecretKey) {
            _ = try deterministicSign(
                secretKey: signers[2].0,
                aggOtherNonce: aggOther,
                pubkeys: Array(pks.prefix(2)),
                digest: digest
            )
        }

        let pn0 = ctrPair.pubNonce
        let pn1 = pair1.pubNonce
        let aggnonce = try nonceAgg([pn0, pn1, pn2Hedged])
        let session = try ctx.startSession(aggNonce: aggnonce, digest: digest)
        let psig0 = try session.partialSign(ctrPair.secNonce, secretKey: signers[0].0)
        let psig1 = try session.partialSign(pair1.secNonce, secretKey: signers[1].0)

        try session.partialVerify(partialSig: psig0, pubNonce: pn0, publicKey: signers[0].1)
        try session.partialVerify(partialSig: psig1, pubNonce: pn1, publicKey: signers[1].1)
        try session.partialVerify(partialSig: psig2Hedged, pubNonce: pn2Hedged, publicKey: signers[2].1)

        let sig = try session.aggregatePartialSigs([psig0, psig1, psig2Hedged])
        try verify(publicKey: ctx.aggregatePublicKey, digest: digest, signature: sig)

        let tw = try Tweak.fromWideBytes(fillPattern(count: 112, mul: 43, bias: 7))
        let singleCtx = try KeyAggContext.aggregate([signers[0].1]).applyTweak(tw)
        let idAgg = try AggNonce(bytes: [UInt8](repeating: 0, count: aggNonceLength))
        let (pnSingle, psigSingle) = try deterministicSign(
            secretKey: signers[0].0,
            aggOtherNonce: idAgg,
            pubkeys: [signers[0].1],
            tweaks: [tw],
            digest: digest
        )
        let singleAgg = try nonceAgg([pnSingle])
        let singleSession = try singleCtx.startSession(aggNonce: singleAgg, digest: digest)
        try singleSession.partialVerify(partialSig: psigSingle, pubNonce: pnSingle, publicKey: signers[0].1)
        let singleSig = try singleSession.aggregatePartialSigs([psigSingle])
        try verify(publicKey: singleCtx.aggregatePublicKey, digest: digest, signature: singleSig)
    }

    @Test("MuSig2* identifiable aborts, key binding, and infinity fallback")
    func muSig2IdentifiableAbortsKeyBindingAndInfinityFallback() throws {
        let signers = try makeSigners(count: 2, tag: 0x45)
        let pks = [signers[0].1, signers[1].1]
        let ctx = try KeyAggContext.aggregate(pks)
        let digest = fillPattern(count: 32, mul: 97, bias: 1)

        let pair0 = try nonceGen(sessionRand: [UInt8](repeating: 0x10, count: 32), publicKey: pks[0])
        let pair1 = try nonceGen(sessionRand: [UInt8](repeating: 0x20, count: 32), publicKey: pks[1])
        let pn0 = pair0.pubNonce
        let pn1 = pair1.pubNonce
        let aggnonce = try nonceAgg([pn0, pn1])
        let session = try ctx.startSession(aggNonce: aggnonce, digest: digest)

        #expect(throws: Schnorr448Error.invalidNonce) {
            let wrongPair = try nonceGen(sessionRand: [UInt8](repeating: 0x30, count: 32), publicKey: pks[0])
            _ = try session.partialSign(wrongPair.secNonce, secretKey: signers[1].0)
        }

        let psig0 = try session.partialSign(pair0.secNonce, secretKey: signers[0].0)
        let psig1 = try session.partialSign(pair1.secNonce, secretKey: signers[1].0)

        let badS = (try Scalar(bytes: psig0.bytes) + .one).bytes
        let badPsig0 = try PartialSignature(bytes: badS)
        #expect(throws: Schnorr448Error.verificationFailed) { try session.partialVerify(partialSig: badPsig0, pubNonce: pn0, publicKey: pks[0]) }
        #expect(throws: Schnorr448Error.verificationFailed) { try session.partialVerify(partialSig: psig0, pubNonce: pn1, publicKey: pks[0]) }
        #expect(throws: Schnorr448Error.verificationFailed) { try session.partialVerify(partialSig: psig0, pubNonce: pn0, publicKey: pks[1]) }
        try session.partialVerify(partialSig: psig1, pubNonce: pn1, publicKey: pks[1])

        let otherSession = try ctx.startSession(aggNonce: aggnonce, digest: [UInt8](repeating: 0xEE, count: 32))
        #expect(throws: Schnorr448Error.verificationFailed) { try otherSession.partialVerify(partialSig: psig0, pubNonce: pn0, publicKey: pks[0]) }

        let r1 = try Element(bytes: Array(pn0.bytes[0..<56]))
        let r2 = try Element(bytes: Array(pn0.bytes[56..<112]))
        let negPn0 = try PubNonce(bytes: (-r1).bytes + (-r2).bytes)
        let cancelledAgg = try nonceAgg([pn0, negPn0])
        #expect(cancelledAgg.bytes == [UInt8](repeating: 0, count: aggNonceLength))
        let infSession = try ctx.startSession(aggNonce: cancelledAgg, digest: digest)
        #expect(infSession.finalNonce.bytes == Element.generator.bytes)
    }

    @Test("MuSig2* validation, serialization, and edge cases")
    func muSig2ValidationSerializationAndEdgeCases() throws {
        let signers = try makeSigners(count: 2, tag: 0x88)
        let pks = [signers[0].1, signers[1].1]
        let ctx = try KeyAggContext.aggregate(pks)

        var emptyPks: [PublicKey] = []
        #expect(throws: Schnorr448Error.invalidSignerCount) { try sortPubkeys(&emptyPks) }
        #expect(throws: Schnorr448Error.invalidSignerCount) { try keyAgg([]) }
        #expect(throws: Schnorr448Error.invalidSignerCount) { try nonceAgg([]) }

        let idAgg = try AggNonce(bytes: [UInt8](repeating: 0, count: aggNonceLength))
        let session = try ctx.startSession(aggNonce: idAgg, digest: [UInt8](repeating: 0x12, count: 32))
        #expect(throws: Schnorr448Error.invalidSignerCount) { try session.aggregatePartialSigs([]) }

        #expect(throws: Schnorr448Error.invalidNonce) { try PubNonce(bytes: [UInt8](repeating: 0, count: pubNonceLength)) }
        _ = try AggNonce(bytes: [UInt8](repeating: 0, count: aggNonceLength))
        #expect(throws: Schnorr448Error.invalidNonce) { try AggNonce(bytes: [UInt8](repeating: 0xFF, count: aggNonceLength)) }
        #expect(throws: Schnorr448Error.invalidPartialSig) { try PartialSignature(bytes: [UInt8](repeating: 0xFF, count: partialSigLength)) }

        let singleCtx = try KeyAggContext.aggregate([signers[0].1])
        var ctxBytes = singleCtx.bytes
        ctxBytes.replaceSubrange(0..<56, with: signers[0].1.bytes)
        let customCtx = try KeyAggContext(bytes: ctxBytes)
        let cancelTweak = Tweak(scalar: -signers[0].0.toScalar())
        #expect(throws: Schnorr448Error.derivationFailed) { try customCtx.applyTweak(cancelTweak) }

        let roundtrip = try KeyAggContext(bytes: ctx.bytes)
        #expect(roundtrip == ctx)

        var badCtxBytes = ctx.bytes
        badCtxBytes.replaceSubrange(0..<56, with: [UInt8](repeating: 0, count: 56))
        #expect(throws: Schnorr448Error.invalidContext) { try KeyAggContext(bytes: badCtxBytes) }

        var badSecondBytes = ctx.bytes
        badSecondBytes.replaceSubrange(144..<200, with: [UInt8](repeating: 0xFF, count: 56))
        #expect(throws: Schnorr448Error.invalidContext) { try KeyAggContext(bytes: badSecondBytes) }

        #expect(throws: Schnorr448Error.invalidLength(expected: keyAggContextLength, actual: 10)) {
            try KeyAggContext(bytes: [UInt8](repeating: 0, count: 10))
        }

        let pair = try nonceGen(sessionRand: [UInt8](repeating: 0x44, count: 32), publicKey: pks[0])
        let pn = pair.pubNonce
        #expect(try PubNonce(hex: pn.description) == pn)
        let an = try nonceAgg([pn])
        #expect(try AggNonce(hex: an.description) == an)
        let ses = try ctx.startSession(aggNonce: an, digest: [UInt8](repeating: 0x99, count: 32))
        let psig = try ses.partialSign(pair.secNonce, secretKey: signers[0].0)
        #expect(try PartialSignature(hex: psig.description) == psig)
    }
}

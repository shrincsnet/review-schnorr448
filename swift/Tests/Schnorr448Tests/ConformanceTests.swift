import Foundation
import Schnorr448
import Testing

@Suite("Independent Profile Conformance Tests")
struct ConformanceTests {
    private static let fixtures: [String: [UInt8]] = {
        let testFile = URL(fileURLWithPath: #filePath)
        let localFixturesURL = testFile
            .deletingLastPathComponent()
            .appendingPathComponent("Fixtures")
            .appendingPathComponent("profile.txt")
        let profileURL: URL
        if FileManager.default.fileExists(atPath: localFixturesURL.path) {
            profileURL = localFixturesURL
        } else {
            let repoRoot = testFile
                .deletingLastPathComponent()
                .deletingLastPathComponent()
                .deletingLastPathComponent()
                .deletingLastPathComponent()
            profileURL = repoRoot.appendingPathComponent("tests").appendingPathComponent("profile.txt")
        }
        let content = try! String(contentsOf: profileURL, encoding: .utf8)
        var dict: [String: [UInt8]] = [:]
        for line in content.split(separator: "\n") {
            let parts = line.split(separator: " ", maxSplits: 1)
            guard parts.count == 2 else { continue }
            let hex = parts[1]
            var bytes = [UInt8]()
            bytes.reserveCapacity(hex.count / 2)
            var idx = hex.startIndex
            while idx < hex.endIndex {
                let next = hex.index(idx, offsetBy: 2)
                bytes.append(UInt8(hex[idx..<next], radix: 16)!)
                idx = next
            }
            dict[String(parts[0])] = bytes
        }
        return dict
    }()

    private func fixture(_ name: String, length: Int) -> [UInt8] {
        let bytes = Self.fixtures[name]!
        #expect(bytes.count == length)
        return bytes
    }

    private func sequence(length: Int, start: UInt8) -> [UInt8] {
        (0..<length).map { start &+ UInt8(truncatingIfNeeded: $0) }
    }

    private func leScalar(_ small: UInt8) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: 56)
        out[0] = small
        return out
    }

    @Test("Profile master and both endpoints of each child index range")
    func profileMasterAndChildIndexEndpoints() throws {
        var node = try masterFromSeed(sequence(length: 16, start: 0))
        #expect(node.bytes == fixture("master", length: 88))

        let path: [UInt32] = [0x8000_0000, 0xffff_ffff, 0, 0x7fff_ffff]
        for (i, index) in path.enumerated() {
            let parent = toExtendedPublic(node)
            node = try deriveChildSecret(node, index: index)
            #expect(node.bytes == fixture("child\(i)", length: 88))
            if index < hardenedBit {
                let child = try deriveChildPublic(parent, index: index)
                #expect(toExtendedPublic(node) == child)
            } else {
                #expect(throws: Schnorr448Error.hardenedPublicDerivation) {
                    try deriveChildPublic(parent, index: index)
                }
            }
        }
        #expect(toExtendedPublic(node).publicKeyBytes == fixture("derived_pk", length: 56))
    }

    @Test("Schnorr profile known answers")
    func schnorrProfileKnownAnswers() throws {
        let orderMinus1: [UInt8] = [
            0xf2, 0x44, 0x58, 0xab, 0x92, 0xc2, 0x78, 0x23,
            0x55, 0x8f, 0xc5, 0x8d, 0x72, 0xc2, 0x6c, 0x21,
            0x90, 0x36, 0xd6, 0xae, 0x49, 0xdb, 0x4e, 0xc4,
            0xe9, 0x23, 0xca, 0x7c, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x3f,
        ]
        let child3Sk = Array(fixture("child3", length: 88)[0..<56])

        let cases: [(String, [UInt8], [UInt8], [UInt8]?)] = [
            ("one", leScalar(1), [UInt8](repeating: 0, count: 32), nil),
            ("one", leScalar(1), [UInt8](repeating: 0, count: 32), [UInt8](repeating: 0, count: 32)),
            ("maximum", orderMinus1, sequence(length: 32, start: 0), sequence(length: 32, start: 32)),
            ("derived", child3Sk, [UInt8](repeating: 0xa5, count: 32), [UInt8](repeating: 0x5a, count: 32)),
        ]

        for (name, skBytes, digest, aux) in cases {
            let sk = try SecretKey(bytes: skBytes)
            let expectedPk = fixture("\(name)_pk", length: 56)
            let expectedSig = fixture("\(name)_sig", length: 112)
            #expect(sk.publicKey.bytes == expectedPk)
            let sig = try sign(secretKey: sk, digest: digest, auxRand: aux)
            #expect(sig.bytes == expectedSig)
            try verify(publicKey: sk.publicKey, digest: digest, signature: sig)
        }
    }

    @Test("MuSig2* profile four signers, three tweaks, and all nonce modes")
    func muSig2ProfileFourSignersThreeTweaksAndAllNonceModes() throws {
        var sk2Bytes = [UInt8](repeating: 0, count: 56)
        sk2Bytes[55] = 0x20 // 1 << 445
        let sks = [
            try SecretKey(bytes: leScalar(3)),
            try SecretKey(bytes: leScalar(3)),
            try SecretKey(bytes: sk2Bytes),
            try SecretKey(bytes: leScalar(11)),
        ]
        let keys = sks.map(\.publicKey)

        let allEqual = try keyAgg([keys[0], keys[0], keys[0]])
        #expect(allEqual.secondKeyBytes == [UInt8](repeating: 0, count: 56))
        #expect(allEqual.aggregatePublicKey.bytes == fixture("equal_keys", length: 56))

        let repeated = try keyAgg([keys[0], keys[3], keys[3]])
        #expect(repeated.secondKeyBytes == keys[3].bytes)
        #expect(repeated.aggregatePublicKey.bytes == fixture("repeated_second", length: 56))

        var ctx = try keyAgg(keys)
        #expect(ctx.secondKeyBytes == keys[2].bytes)
        #expect(ctx.keyaggListHash == fixture("keys_hash", length: 32))
        #expect(ctx.aggregatePublicKey.bytes == fixture("untweaked", length: 56))

        let orderMinus1 = Tweak(scalar: -.one)
        ctx = try ctx.applyTweak(orderMinus1)
        ctx = try ctx.applyTweak(try Tweak(bytes: leScalar(8)))
        #expect(ctx.tweakAcc.bytes == leScalar(7))

        let aggXpub = ExtendedPublicKey(
            publicKey: ctx.aggregatePublicKey,
            chainCode: try ChainCode(bytes: [UInt8](repeating: 0x5a, count: 32))
        )
        let (childXpub, childTweak) = try deriveChildPublicWithTweak(aggXpub, index: UInt32(0x0102_0304))
        #expect(childTweak.bytes == fixture("child_tweak", length: 56))
        #expect(childXpub.chainCode.bytes == fixture("child_chain", length: 32))

        ctx = try ctx.applyTweak(childTweak)
        #expect(ctx.tweakAcc.bytes == fixture("tweak_sum", length: 56))
        #expect(ctx.aggregatePublicKey.bytes == fixture("aggregate", length: 56))
        #expect(childXpub.publicKey == ctx.aggregatePublicKey)

        let digest = sequence(length: 32, start: 0)
        let extra257 = sequence(length: 257, start: 0)

        let p0 = try nonceGen(sessionRand: sequence(length: 32, start: 0), publicKey: keys[0])
        let p1 = try nonceGen(
            sessionRand: sequence(length: 32, start: 32),
            publicKey: keys[1],
            options: NonceGenOptions(
                secretKey: sks[1],
                aggPubkey: ctx.aggregatePublicKey,
                digest: digest,
                extraIn: extra257
            )
        )
        let p2 = try counterNonceGen(
            counter: 0x0102_0304_0506_0708,
            secretKey: sks[2],
            publicKey: keys[2],
            aggPubkey: ctx.aggregatePublicKey,
            digest: digest,
            extraIn: Array("ctx\0".utf8)
        )

        let pn0 = p0.pubNonce
        let pn1 = p1.pubNonce
        let pn2 = p2.pubNonce

        let others = try nonceAgg([pn0, pn1, pn2])
        #expect(others.bytes == fixture("others", length: 112))

        let tweaks = [orderMinus1, try Tweak(bytes: leScalar(8)), childTweak]
        let (pn3, part3) = try deterministicSign(
            secretKey: sks[3],
            aggOtherNonce: others,
            pubkeys: keys,
            tweaks: tweaks,
            digest: digest
        )
        let nonces = [pn0, pn1, pn2, pn3]
        for i in 0..<4 {
            #expect(nonces[i].bytes == fixture("pubnonce\(i)", length: 112))
        }

        let agg = try nonceAgg(nonces)
        #expect(agg.bytes == fixture("aggnonce", length: 112))

        let session = try Session(context: ctx, aggNonce: agg, digest: digest)
        #expect(session.nonceCoeffBytes == fixture("nonce_coeff", length: 56))
        #expect(session.finalNonce.bytes == fixture("final_nonce", length: 56))
        #expect(session.challengeBytes == fixture("challenge", length: 56))

        let parts = [
            try session.partialSign(p0.secNonce, secretKey: sks[0]),
            try session.partialSign(p1.secNonce, secretKey: sks[1]),
            try session.partialSign(p2.secNonce, secretKey: sks[2]),
            part3,
        ]
        for i in 0..<4 {
            #expect(parts[i].bytes == fixture("partial\(i)", length: 56))
            try session.partialVerify(partialSig: parts[i], pubNonce: nonces[i], publicKey: keys[i])
        }

        let sig = try session.aggregatePartialSigs(parts)
        #expect(sig.bytes == fixture("aggregate_sig", length: 112))
        try verify(publicKey: ctx.aggregatePublicKey, digest: digest, signature: sig)
    }
}

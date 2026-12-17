import Foundation
import Schnorr448
import Testing

@Suite("Schnorr & BIP-32 Tests")
struct SchnorrBip32Tests {
    private func decodeHex(_ hex: String) -> [UInt8] {
        let clean = hex.filter { !$0.isWhitespace }
        #expect(clean.count % 2 == 0)
        var out = [UInt8]()
        out.reserveCapacity(clean.count / 2)
        var idx = clean.startIndex
        while idx < clean.endIndex {
            let next = clean.index(idx, offsetBy: 2)
            out.append(UInt8(clean[idx..<next], radix: 16)!)
            idx = next
        }
        return out
    }

    private func fillPattern(count: Int, mul: UInt8, bias: UInt8) -> [UInt8] {
        (0..<count).map { i in (UInt8(truncatingIfNeeded: i) &* mul) &+ bias }
    }

    private func deterministicSkBytes(mulStep: Int, addBias: Int, msb: UInt8) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: 56)
        for i in 0..<55 {
            out[i] = UInt8(truncatingIfNeeded: i * mulStep + addBias)
        }
        out[55] = msb
        return out
    }

    private func addBytes56(_ a: [UInt8], _ b: [UInt8]) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: 56)
        var carry: UInt16 = 0
        for i in 0..<56 {
            let sum = UInt16(a[i]) + UInt16(b[i]) + carry
            out[i] = UInt8(truncatingIfNeeded: sum)
            carry = sum >> 8
        }
        #expect(carry == 0)
        return out
    }

    private func scalarLMinus1() -> [UInt8] {
        decodeHex("f24458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f")
    }

    private func scalarL() -> [UInt8] {
        decodeHex("f34458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f")
    }

    private func scalarLPlus1() -> [UInt8] {
        decodeHex("f44458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f")
    }

    private func scalarPow446() -> [UInt8] {
        decodeHex("00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000040")
    }

    private func fieldP() -> [UInt8] {
        decodeHex("ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff feffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff")
    }

    private func fieldPPlus1() -> [UInt8] {
        decodeHex("00000000 00000000 00000000 00000000 00000000 00000000 00000000 ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff")
    }

    private func invalidElemNonCanonical() -> [UInt8] {
        decodeHex("8e24f838 059ee9fe f1e20912 6defe53d cd74ef9b 6304601c 6966099e ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff")
    }

    private func invalidElemNegativeLsb() -> [UInt8] {
        decodeHex("15141bd2 121837ef 71a0016b d11be757 507221c2 6542244f 23806f3f d3496b7d 4c368262 76f3bf5d eea2c60c 4fa4cec6 9946876d a497e795")
    }

    private func invalidElemNonSquare() -> [UInt8] {
        decodeHex("58ad4871 5c9a1025 69b68b88 362a4b06 45781f5a 19eb7e59 c6a4686f d0f0750f f42e3d7a f1ab38c2 9d69b670 f3125891 9c9fdbf6 093d06c0")
    }

    @Test("Matches independent Python BIP-32 & Schnorr oracle")
    func matchesIndependentPythonOracle() throws {
        let seed = (0..<32).map(UInt8.init)
        let master = try Xprv.masterFromSeed(seed)
        let child = try master.derivePath("m/44'/7")
        let childXpub = child.toExtendedPublic()

        let expectedSk = decodeHex("690daa824dd6feec608b2c83bdadefc0999b06404e277dbe40779049b3f1e3735f922bef6e4042d7971eaf875f6941afdd179151c6738925")
        let expectedPk = decodeHex("2cae703a07e5630f22ea37dfc7faf0198cdb88c6e780a088b47b173dbef355461ec210a275b7e4739a66c3ec41e7a89ee77879e7feca17c5")
        let expectedCc = decodeHex("54f4dfd4ea5b8fb1af315694ed01a41ebb14760e1cc748a73197b385ab061c65")
        let digest = decodeHex("6a946b351b37bd7b8ca6800318de5ae6a5a21372fc93c83814b38467590fbff8")
        let expectedSigHedged = decodeHex("7eef5118ce5fabfbdb190620de236b4f5a4b8dc0119020ae929696caad127c6e973062ffb1f7bdbf4e357ea40bf8b884603e5f071215eeb0669dd619ce8179a9b638c7f7c5942be857348eb1e7a0bbdf28bf8823647763bf98a01ea7ecbe55806a8236791fbeee2defd0f8b44934111a")
        let expectedSigDet = decodeHex("d4d610a8f24f02cc78acf029128a09ee1422f9d1d3a2b6590c66557cb3691510ca552332fb9b5162b7c16741f8854f6964aed4e41d98e2a42f76a6e7daf15ce151d888afd304d78bc110e2eef0831765685b495505db2a542507d273dc7358ed7592a071ae280213a6adc2bf86e24300")

        #expect(child.secretKeyBytes == expectedSk)
        #expect(child.chainCode.bytes == expectedCc)
        #expect(childXpub.publicKeyBytes == expectedPk)
        #expect(childXpub.chainCode.bytes == expectedCc)

        let sigHedged = try child.signHedged(digest: digest, auxRand: [UInt8](repeating: 0xA5, count: 32))
        let sigDet = try child.signDeterministic(digest: digest)
        let sigZeroAux = try child.signHedged(digest: digest, auxRand: [UInt8](repeating: 0x00, count: 32))

        #expect(sigHedged.bytes == expectedSigHedged)
        #expect(sigDet.bytes == expectedSigDet)
        #expect(sigDet == sigZeroAux)

        try childXpub.verify(digest: digest, signature: sigHedged)
        try childXpub.verify(digest: digest, signature: sigDet)
    }

    @Test("Schnorr determinism, hedging, and keypair roundtrip")
    func schnorrDeterminismHedgingAndKeypairRoundtrip() throws {
        let sk = try SecretKey(bytes: deterministicSkBytes(mulStep: 37, addBias: 13, msb: 0x2a))
        let kp = Keypair(secretKey: sk)
        #expect(kp.secretKey == sk)
        #expect(kp.publicKey == sk.publicKey)

        let digest = fillPattern(count: 32, mul: 29, bias: 7)
        let auxA = fillPattern(count: 32, mul: 17, bias: 5)
        let auxB = fillPattern(count: 32, mul: 89, bias: 23)

        let sDet1 = try sign(secretKey: sk, digest: digest)
        let sDet2 = try kp.signDeterministic(digest: digest)
        let sZero = try kp.signHedged(digest: digest, auxRand: [UInt8](repeating: 0, count: 32))
        #expect(sDet1 == sDet2)
        #expect(sDet1 == sZero)

        let sA1 = try kp.signHedged(digest: digest, auxRand: auxA)
        let sA2 = try sk.sign(digest: digest, auxRand: Optional(auxA))
        let sB = try kp.signHedged(digest: digest, auxRand: auxB)
        #expect(sA1 == sA2)
        #expect(sDet1 != sA1)
        #expect(sDet1 != sB)
        #expect(sA1 != sB)
        #expect(sA1.rBytes != sB.rBytes)

        for sig in [sDet1, sA1, sB] {
            try kp.verify(digest: digest, signature: sig)
            try verify(publicKey: kp.publicKey, digest: digest, signature: sig)
            try verifyRaw(publicKeyBytes: kp.publicKey.bytes, digest: digest, signatureBytes: sig.bytes)
        }
    }

    @Test("Schnorr boundary keys, malleability, and bit flips")
    func schnorrBoundaryKeysMalleabilityAndBitFlips() throws {
        let digest = fillPattern(count: 32, mul: 41, bias: 9)
        let aux = fillPattern(count: 32, mul: 53, bias: 11)

        for badSk in [[UInt8](repeating: 0, count: 56), scalarL(), scalarLPlus1(), scalarPow446(), [UInt8](repeating: 0xFF, count: 56)] {
            #expect(throws: Schnorr448Error.invalidSecretKey) { try SecretKey(bytes: badSk) }
        }

        var oneBytes = [UInt8](repeating: 0, count: 56)
        oneBytes[0] = 1
        for extreme in [oneBytes, scalarLMinus1()] {
            let sk = try SecretKey(bytes: extreme)
            let pk = sk.publicKey
            try pk.verify(digest: digest, signature: try sk.signDeterministic(digest: digest))
            try pk.verify(digest: digest, signature: try sk.signHedged(digest: digest, auxRand: aux))
        }

        let sk = try SecretKey(bytes: deterministicSkBytes(mulStep: 71, addBias: 19, msb: 0x2e))
        let pk = sk.publicKey
        let otherPk = try SecretKey(bytes: deterministicSkBytes(mulStep: 89, addBias: 47, msb: 0x2c)).publicKey
        let sig = try sk.signHedged(digest: digest, auxRand: aux)

        var genNegLsb = Element.generator.bytes
        genNegLsb[0] |= 1
        for badPk in [[UInt8](repeating: 0, count: 56), fieldP(), fieldPPlus1(), [UInt8](repeating: 0xFF, count: 56), invalidElemNonCanonical(), invalidElemNegativeLsb(), genNegLsb, invalidElemNonSquare()] {
            #expect(throws: Schnorr448Error.invalidPublicKey) { try PublicKey(bytes: badPk) }
            #expect(throws: Schnorr448Error.invalidPublicKey) { try verifyRaw(publicKeyBytes: badPk, digest: digest, signatureBytes: sig.bytes) }
        }

        var rNegLsb = sig.rBytes
        rNegLsb[0] |= 1
        for badR in [fieldP(), fieldPPlus1(), [UInt8](repeating: 0xFF, count: 56), invalidElemNonCanonical(), invalidElemNegativeLsb(), rNegLsb, invalidElemNonSquare()] {
            #expect(throws: Schnorr448Error.invalidSignature) { try Signature(r: badR, s: sig.sBytes) }
            #expect(throws: Schnorr448Error.invalidSignature) { try verifyRaw(publicKeyBytes: pk.bytes, digest: digest, signatureBytes: badR + sig.sBytes) }
        }

        let sPlusL = addBytes56(sig.sBytes, scalarL())
        for badS in [scalarL(), scalarLPlus1(), sPlusL, scalarPow446(), [UInt8](repeating: 0xFF, count: 56)] {
            #expect(throws: Schnorr448Error.invalidSignature) { try Signature(r: sig.rBytes, s: badS) }
            #expect(throws: Schnorr448Error.invalidSignature) { try verifyRaw(publicKeyBytes: pk.bytes, digest: digest, signatureBytes: sig.rBytes + badS) }
        }

        let negSSig = try Signature(r: sig.rBytes, s: (-sig.sScalar).bytes)
        #expect(throws: Schnorr448Error.verificationFailed) { try pk.verify(digest: digest, signature: negSSig) }
        #expect(throws: Schnorr448Error.verificationFailed) { try otherPk.verify(digest: digest, signature: sig) }

        for i in 0..<56 {
            var flippedPk = pk.bytes
            flippedPk[i] ^= UInt8(1) << (i & 7)
            let expected: Schnorr448Error = (try? PublicKey(bytes: flippedPk)) != nil ? .verificationFailed : .invalidPublicKey
            #expect(throws: expected) { try verifyRaw(publicKeyBytes: flippedPk, digest: digest, signatureBytes: sig.bytes) }
        }
        for i in 0..<32 {
            var flippedDigest = digest
            flippedDigest[i] ^= UInt8(1) << (i & 7)
            #expect(throws: Schnorr448Error.verificationFailed) { try pk.verify(digest: flippedDigest, signature: sig) }
        }
        for i in 0..<112 {
            var flippedSig = sig.bytes
            flippedSig[i] ^= UInt8(1) << (i & 7)
            let expected: Schnorr448Error = (try? Signature(bytes: flippedSig)) != nil ? .verificationFailed : .invalidSignature
            #expect(throws: expected) { try verifyRaw(publicKeyBytes: pk.bytes, digest: digest, signatureBytes: flippedSig) }
        }
    }

    @Test("BIP-32 seed bounds, ChildIndex parsing, and homomorphism")
    func bip32SeedBoundsChildIndexParsingAndHomomorphism() throws {
        let seed = fillPattern(count: 128, mul: 67, bias: 13)
        for shortLen in [0, 1, 15] {
            #expect(throws: Schnorr448Error.invalidSeed) { try masterFromSeed(Array(seed.prefix(shortLen))) }
        }

        let m16 = try masterFromSeed(Array(seed.prefix(16)))
        let m32 = try masterFromSeed(Array(seed.prefix(32)))
        let m64 = try masterFromSeed(Array(seed.prefix(64)))
        let m128 = try masterFromSeed(seed)
        #expect(m16 != m32)
        #expect(m32 != m64)
        #expect(m64 != m128)

        #expect(throws: Schnorr448Error.invalidChildIndex) { try ChildIndex.normal(hardenedBit) }
        #expect(throws: Schnorr448Error.invalidChildIndex) { try ChildIndex.hardened(hardenedBit) }

        let h44 = try ChildIndex.hardened(44)
        #expect(h44.isHardened)
        #expect(!h44.isNormal)
        #expect(h44.index == 44)
        #expect(h44.rawValue == (hardenedBit | 44))
        #expect(h44.description == "44'")
        #expect(try ChildIndex(parsing: "44'") == h44)
        #expect(try ChildIndex(parsing: "44h") == h44)
        #expect(try ChildIndex(parsing: "44H") == h44)

        let n7 = try ChildIndex.normal(7)
        #expect(n7.isNormal)
        #expect(!n7.isHardened)
        #expect(n7.index == 7)
        #expect(n7.description == "7")
        #expect(try ChildIndex(parsing: "7") == n7)

        for bad in ["", "'", "h", "+7", "-1", "2147483648", "2147483648'", "44x"] {
            #expect(throws: Schnorr448Error.invalidChildIndex) { try ChildIndex(parsing: bad) }
        }

        let acctXprv = try m64.derivePath("m/44'/0'/0'")
        let acctXprvIter = try m64.derivePath([hardenedBit | 44, hardenedBit, hardenedBit])
        #expect(acctXprv == acctXprvIter)
        #expect(try m64.derivePath("m") == m64)

        let acctXpub: Xpub = toExtendedPublic(acctXprv)
        #expect(try acctXpub.derivePath("M") == acctXpub)
        #expect(throws: Schnorr448Error.hardenedPublicDerivation) { try deriveChildPublic(acctXpub, index: hardenedBit) }
        #expect(throws: Schnorr448Error.hardenedPublicDerivation) { try acctXpub.derivePath("0'/7") }

        for badPath in ["", "m/", "M/", "m//0", "0/7/", "/0/7"] {
            #expect(throws: Schnorr448Error.invalidChildIndex) { try acctXprv.derivePath(badPath) }
            #expect(throws: Schnorr448Error.invalidChildIndex) { try acctXpub.derivePath(badPath) }
        }

        let leafXprv1 = try acctXprv.derivePath("0/7/42")
        let leafXprv2 = try m64.derivePath("m/44'/0'/0'/0/7/42")
        let leafXpub1 = try acctXpub.derivePath("0/7/42")
        let leafXpub2 = try acctXpub.derivePath("M/0/7/42")
        let leafXpub3 = try acctXpub.derivePath([UInt32(0), 7, 42])

        #expect(leafXprv1 == leafXprv2)
        #expect(leafXprv1.toExtendedPublic() == leafXpub1)
        #expect(leafXpub1 == leafXpub2)
        #expect(leafXpub1 == leafXpub3)

        let maxNorm = hardenedBit - 1
        let maxPrv = try deriveChildSecret(acctXprv, index: maxNorm)
        let maxPub = try deriveChildPublic(acctXpub, index: maxNorm)
        #expect(maxPrv.toExtendedPublic() == maxPub)
    }

    @Test("Homomorphic tweaking and cancellation")
    func homomorphicTweakingAndCancellation() throws {
        let sk = try SecretKey(bytes: deterministicSkBytes(mulStep: 43, addBias: 17, msb: 0x2d))
        let pk = sk.publicKey

        let zeroTweak = Tweak.zero
        #expect(try sk.tweakAdd(zeroTweak) == sk)
        #expect(try pk.tweakAdd(zeroTweak) == pk)

        let tweak = try Tweak.fromWideBytes(fillPattern(count: 112, mul: 73, bias: 19))
        let tweakedSk = try sk.tweakAdd(tweak)
        let tweakedPk = try pk.tweakAdd(tweak)
        #expect(tweakedSk.publicKey == tweakedPk)

        let digest = fillPattern(count: 32, mul: 19, bias: 3)
        let sig = try tweakedSk.signDeterministic(digest: digest)
        try tweakedPk.verify(digest: digest, signature: sig)

        let cancelTweak = Tweak(scalar: -sk.toScalar())
        #expect(throws: Schnorr448Error.derivationFailed) { try sk.tweakAdd(cancelTweak) }
        #expect(throws: Schnorr448Error.derivationFailed) { try pk.tweakAdd(cancelTweak) }
        #expect(throws: Schnorr448Error.invalidTweak) { try Tweak(bytes: scalarL()) }
    }

    @Test("Decaf448 scalar and element group laws")
    func decaf448ScalarAndElementGroupLaws() throws {
        let a = try Scalar.fromWideBytes(fillPattern(count: 112, mul: 31, bias: 7))
        let b = try Scalar.fromWideBytes(fillPattern(count: 112, mul: 59, bias: 13))
        let g = Element.generator
        let id = Element.identity

        #expect(id.isIdentity)
        #expect(!g.isIdentity)
        #expect(throws: Schnorr448Error.invalidPublicKey) { try PublicKey(element: id) }
        _ = try PublicKey(element: g)

        #expect(Element.scalarMulBase(.zero) == id)
        #expect(Element.scalarMulBase(.one) == g)

        let ag = Element.scalarMulBase(a)
        let bg = Element.scalarMulBase(b)
        #expect(Element.scalarMulBase(a + b) == (ag + bg))
        #expect(Element.scalarMulBase(a - b) == (ag - bg))
        #expect(Element.scalarMulBase(-a) == -ag)
        #expect(Element.scalarMulBase(a * b) == (bg * a))

        let lm1 = try Scalar(bytes: scalarLMinus1())
        #expect((lm1 + .one).isZero)
    }

    @Test("Serialization, hex formatting, and secret redaction")
    func serializationHexFormattingAndSecretRedaction() throws {
        let seed = fillPattern(count: 32, mul: 97, bias: 29)
        let xprv = try ExtendedSecretKey.masterFromSeed(seed)
        let xpub = xprv.toExtendedPublic()
        let sk = xprv.secretKey
        let pk = xpub.publicKey
        let cc = xpub.chainCode
        let kp = sk.keypair
        let sig = try sk.signDeterministic(digest: [UInt8](repeating: 0x55, count: 32))
        let tweak = Tweak(scalar: .one)

        for dbg in [
            String(reflecting: sk),
            String(reflecting: xprv),
            String(reflecting: kp),
            String(reflecting: tweak),
            String(reflecting: sk.toScalar()),
        ] {
            #expect(dbg.contains("[REDACTED]"))
        }

        let pkHex = pk.description
        let pkUpper = pk.hexString(uppercase: true)
        #expect(pkHex.count == publicKeyLength * 2)
        #expect(try PublicKey(hex: pkHex) == pk)
        #expect(try PublicKey(hex: pkUpper) == pk)

        let sigHex = sig.description
        let sigUpper = sig.hexString(uppercase: true)
        #expect(sigHex.count == signatureLength * 2)
        #expect(try Signature(hex: sigHex) == sig)
        #expect(try Signature(hex: sigUpper) == sig)

        #expect(try ChainCode(hex: cc.description) == cc)
        #expect(try ExtendedPublicKey(hex: xpub.description) == xpub)
        #expect(try ExtendedPublicKey(hex: xpub.hexString(uppercase: true)) == xpub)

        #expect(try SecretKey(bytes: sk.bytes) == sk)
        #expect(try ExtendedSecretKey(bytes: xprv.bytes) == xprv)
        #expect(try ExtendedPublicKey(bytes: xpub.bytes) == xpub)
        #expect(try Signature(bytes: sig.bytes) == sig)

        #expect(throws: Schnorr448Error.invalidLength(expected: secretKeyLength, actual: 55)) { try SecretKey(bytes: [UInt8](repeating: 1, count: 55)) }
        #expect(throws: Schnorr448Error.invalidLength(expected: publicKeyLength, actual: 57)) { try PublicKey(bytes: [UInt8](repeating: 1, count: 57)) }
        #expect(throws: Schnorr448Error.invalidLength(expected: signatureLength, actual: 111)) { try Signature(bytes: [UInt8](repeating: 0, count: 111)) }
        #expect(throws: Schnorr448Error.invalidLength(expected: tweakLength, actual: 10)) { try Tweak(bytes: [UInt8](repeating: 0, count: 10)) }
        #expect(throws: Schnorr448Error.invalidHex) { try PublicKey(hex: "deadbeef") }
        #expect(throws: Schnorr448Error.invalidHex) { try SecretKey(hex: String(repeating: "zz", count: secretKeyLength)) }

        var secretBuf = [UInt8](repeating: 0xAA, count: 64)
        zeroize(&secretBuf)
        #expect(secretBuf == [UInt8](repeating: 0, count: 64))
        var emptyBuf: [UInt8] = []
        zeroize(&emptyBuf)
    }
}

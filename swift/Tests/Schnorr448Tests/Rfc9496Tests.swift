import Foundation
import Schnorr448
import Testing

@Suite("RFC 9496 Appendix B Tests")
struct Rfc9496Tests {
    private func rfcVectors(section: String, expectedCount: Int) throws -> [[UInt8]] {
        let testFile = URL(fileURLWithPath: #filePath)
        let localFixturesURL = testFile
            .deletingLastPathComponent()
            .appendingPathComponent("Fixtures")
            .appendingPathComponent("rfc9496.txt")
        let vectorsURL: URL
        if FileManager.default.fileExists(atPath: localFixturesURL.path) {
            vectorsURL = localFixturesURL
        } else {
            let repoRoot = testFile
                .deletingLastPathComponent()
                .deletingLastPathComponent()
                .deletingLastPathComponent()
                .deletingLastPathComponent()
            vectorsURL = repoRoot
                .appendingPathComponent("rust")
                .appendingPathComponent("schnorr448")
                .appendingPathComponent("tests")
                .appendingPathComponent("rfc9496.txt")
        }

        let content = try String(contentsOf: vectorsURL, encoding: .utf8)
        var rows: [[UInt8]] = []
        for line in content.split(separator: "\n") {
            let parts = line.split(separator: " ", maxSplits: 1)
            guard parts.count == 2, parts[0] == section else { continue }
            let hex = parts[1]
            #expect(hex.count == 112)
            var bytes = [UInt8]()
            bytes.reserveCapacity(56)
            var idx = hex.startIndex
            while idx < hex.endIndex {
                let next = hex.index(idx, offsetBy: 2)
                bytes.append(UInt8(hex[idx..<next], radix: 16)!)
                idx = next
            }
            rows.append(bytes)
        }
        #expect(rows.count == expectedCount)
        return rows
    }

    private func nonceEncodings(point: [UInt8]) -> [[UInt8]] {
        let g = Element.generator.bytes
        return [point + g, g + point]
    }

    @Test("B.1 multiples of generator and identity rules")
    func b1MultiplesOfGeneratorAndIdentityRules() throws {
        let g = Element.generator
        var sum = Element.identity
        for (i, bytes) in try rfcVectors(section: "B.1", expectedCount: 16).enumerated() {
            let point = try Element(bytes: bytes)
            var scalarBytes = [UInt8](repeating: 0, count: 56)
            scalarBytes[0] = UInt8(i)
            let multiple = Element.scalarMulBase(try Scalar(bytes: scalarBytes))
            #expect(point == sum)
            #expect(multiple.bytes == bytes)
            #expect(point.isIdentity == (i == 0))

            if i == 0 {
                #expect(throws: Schnorr448Error.invalidPublicKey) {
                    try PublicKey(bytes: bytes)
                }
            } else {
                #expect(try PublicKey(bytes: bytes).bytes == bytes)
            }

            for pair in nonceEncodings(point: bytes) {
                #expect(try AggNonce(bytes: pair).bytes == pair)
                if i == 0 {
                    #expect(throws: Schnorr448Error.invalidNonce) {
                        try PubNonce(bytes: pair)
                    }
                } else {
                    #expect(try PubNonce(bytes: pair).bytes == pair)
                }
            }
            sum = sum + g
        }
    }

    @Test("B.2 invalid encodings in each protocol role")
    func b2InvalidEncodingsInEachProtocolRole() throws {
        for bad in try rfcVectors(section: "B.2", expectedCount: 21) {
            #expect(throws: Schnorr448Error.invalidElement) { try Element(bytes: bad) }
            #expect(throws: Schnorr448Error.invalidPublicKey) { try PublicKey(bytes: bad) }
            #expect(throws: Schnorr448Error.invalidSignature) {
                try Signature(r: bad, s: [UInt8](repeating: 0, count: 56))
            }
            for pair in nonceEncodings(point: bad) {
                #expect(throws: Schnorr448Error.invalidNonce) { try PubNonce(bytes: pair) }
                #expect(throws: Schnorr448Error.invalidNonce) { try AggNonce(bytes: pair) }
            }
        }
    }

    @Test("B.3 encoded outputs round-trip through group operations")
    func b3EncodedOutputsRoundTripThroughGroupOperations() throws {
        let g = Element.generator
        for bytes in try rfcVectors(section: "B.3", expectedCount: 7) {
            let point = try Element(bytes: bytes)
            #expect(((point + g) - g).bytes == bytes)
            #expect((point * Scalar.one).bytes == bytes)
            #expect(try PublicKey(bytes: bytes).bytes == bytes)
        }
    }

    @Test("Decaf requires exactly 56 bytes")
    func decafRequiresExactly56Bytes() {
        for length in [0, 32, 55, 57, 112] {
            let input = [UInt8](repeating: 0, count: length)
            let expected = Schnorr448Error.invalidLength(expected: 56, actual: length)
            #expect(throws: expected) { try Element(bytes: input) }
            #expect(throws: expected) { try Scalar(bytes: input) }
            #expect(throws: expected) { try PublicKey(bytes: input) }
        }
    }
}

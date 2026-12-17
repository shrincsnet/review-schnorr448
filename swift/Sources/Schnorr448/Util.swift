internal import _CSchnorr448
import Foundation

/// Securely overwrites `bytes` with zeros using `decaf448_zeroize`, resisting dead-store elimination.
public func zeroize(_ bytes: inout [UInt8]) {
    guard !bytes.isEmpty else { return }
    bytes.withUnsafeMutableBytes { buf in
        decaf448_zeroize(buf.baseAddress, buf.count)
    }
}

/// Securely overwrites `data` with zeros using `decaf448_zeroize`, resisting dead-store elimination.
public func zeroize(_ data: inout Data) {
    guard !data.isEmpty else { return }
    data.withUnsafeMutableBytes { buf in
        decaf448_zeroize(buf.baseAddress, buf.count)
    }
}

/// Heap-allocated immutable C struct box that unconditionally wipes its contents via
/// `decaf448_zeroize` on `deinit` and avoids secret stack copies when Swift value types move.
internal final class SecretBox<T>: @unchecked Sendable {
    internal let pointer: UnsafeMutablePointer<T>

    internal init<E: Error>(_ body: (UnsafeMutablePointer<T>) throws(E) -> Void) throws(E) {
        let ptr = UnsafeMutablePointer<T>.allocate(capacity: 1)
        let rawBuf = UnsafeMutableRawPointer(ptr)
        memset(rawBuf, 0, MemoryLayout<T>.size)
        do {
            try body(ptr)
            self.pointer = ptr
        } catch {
            decaf448_zeroize(rawBuf, MemoryLayout<T>.size)
            ptr.deallocate()
            throw error
        }
    }

    deinit {
        decaf448_zeroize(UnsafeMutableRawPointer(pointer), MemoryLayout<T>.size)
        pointer.deinitialize(count: 1)
        pointer.deallocate()
    }

    internal func toBytes() -> [UInt8] {
        let raw = UnsafeRawBufferPointer(start: UnsafeRawPointer(pointer), count: MemoryLayout<T>.size)
        return Array(raw)
    }
}

@inline(__always)
internal func constantTimeEqual(_ a: UnsafeRawBufferPointer, _ b: UnsafeRawBufferPointer) -> Bool {
    guard a.count == b.count else { return false }
    var diff: UInt8 = 0
    for i in 0..<a.count {
        diff |= a[i] ^ b[i]
    }
    return diff == 0
}

@inline(__always)
internal func constantTimeEqualBytes<T>(_ a: SecretBox<T>, _ b: SecretBox<T>) -> Bool {
    let bufA = UnsafeRawBufferPointer(start: UnsafeRawPointer(a.pointer), count: MemoryLayout<T>.size)
    let bufB = UnsafeRawBufferPointer(start: UnsafeRawPointer(b.pointer), count: MemoryLayout<T>.size)
    return constantTimeEqual(bufA, bufB)
}

@inline(__always)
internal func cStructToBytes<T>(_ value: T) -> [UInt8] {
    withUnsafeBytes(of: value) { Array($0) }
}

@inline(__always)
internal func bytesToCStruct<T>(_ bytes: some ContiguousBytes, expectedLength: Int, into type: T.Type = T.self) throws(Schnorr448Error) -> T {
    precondition(MemoryLayout<T>.size == expectedLength)
    var actualCount = 0
    var out: T?
    bytes.withUnsafeBytes { raw in
        actualCount = raw.count
        guard raw.count == expectedLength else { return }
        let ptr = UnsafeMutableRawPointer.allocate(byteCount: expectedLength, alignment: MemoryLayout<T>.alignment)
        defer {
            decaf448_zeroize(ptr, expectedLength)
            ptr.deallocate()
        }
        if let base = raw.baseAddress {
            memcpy(ptr, base, expectedLength)
        }
        out = ptr.assumingMemoryBound(to: T.self).pointee
    }
    guard let result = out else {
        throw .invalidLength(expected: expectedLength, actual: actualCount)
    }
    return result
}

private let hexLowerTable: [UInt8] = Array("0123456789abcdef".utf8)
private let hexUpperTable: [UInt8] = Array("0123456789ABCDEF".utf8)

internal func encodeHex(_ bytes: some Sequence<UInt8>, uppercase: Bool = false) -> String {
    let table = uppercase ? hexUpperTable : hexLowerTable
    var chars: [UInt8] = []
    for b in bytes {
        chars.append(table[Int(b >> 4)])
        chars.append(table[Int(b & 0x0f)])
    }
    return String(decoding: chars, as: UTF8.self)
}

@inline(__always)
private func decodeNibble(_ ascii: UInt8) -> UInt8? {
    switch ascii {
    case UInt8(ascii: "0")...UInt8(ascii: "9"):
        return ascii - UInt8(ascii: "0")
    case UInt8(ascii: "a")...UInt8(ascii: "f"):
        return ascii - UInt8(ascii: "a") + 10
    case UInt8(ascii: "A")...UInt8(ascii: "F"):
        return ascii - UInt8(ascii: "A") + 10
    default:
        return nil
    }
}

internal func decodeHex(_ hex: String, expectedByteLength: Int, wipeOnError: Bool) throws(Schnorr448Error) -> [UInt8] {
    let utf8 = Array(hex.utf8)
    guard utf8.count == expectedByteLength * 2 else {
        throw .invalidHex
    }
    var out = [UInt8](repeating: 0, count: expectedByteLength)
    for i in 0..<expectedByteLength {
        guard let hi = decodeNibble(utf8[2 * i]),
              let lo = decodeNibble(utf8[2 * i + 1])
        else {
            if wipeOnError {
                zeroize(&out)
            }
            throw .invalidHex
        }
        out[i] = (hi << 4) | lo
    }
    return out
}

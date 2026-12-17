internal import _CSchnorr448
import Foundation

/// Canonical encoded Decaf448 scalar length in bytes (`56`).
public let scalarLength: Int = Int(DECAF448_SCALAR_LEN)

/// Wide scalar input length in this library (`112` bytes).
public let wideScalarLength: Int = Int(DECAF448_WIDE_SCALAR_LEN)

/// Canonical encoded RFC 9496 Decaf448 group element length in bytes (`56`).
public let elementLength: Int = Int(DECAF448_ELEMENT_LEN)

/// Canonical scalar in `Z_l` (`[0, l - 1]`), where
/// `l = 2^446 - 13818066809895115352007386748515426880336692474882178609894547503885`.
///
/// Underlying bytes are stored in a zeroizing heap box (`decaf448_zeroize` on `deinit`),
/// compared in constant time, and redacted in `debugDescription`.
public struct Scalar: Equatable, Sendable, CustomDebugStringConvertible {
    internal let box: SecretBox<decaf448_scalar_t>

    internal init(box: SecretBox<decaf448_scalar_t>) {
        self.box = box
    }

    /// Returns the additive identity scalar `0`.
    public static var zero: Scalar {
        let box = SecretBox<decaf448_scalar_t> { ptr in
            memset(UnsafeMutableRawPointer(ptr), 0, scalarLength)
        }
        return Scalar(box: box)
    }

    /// Returns the multiplicative identity scalar `1`.
    public static var one: Scalar {
        let box = SecretBox<decaf448_scalar_t> { ptr in
            memset(UnsafeMutableRawPointer(ptr), 0, scalarLength)
            UnsafeMutableRawPointer(ptr).storeBytes(of: UInt8(1), as: UInt8.self)
        }
        return Scalar(box: box)
    }

    /// Parses a canonical 56-byte little-endian scalar strictly in `[0, l - 1]`.
    public init(bytes: some ContiguousBytes) throws(Schnorr448Error) {
        var actualCount = 0
        var lengthOk = false
        let box = try SecretBox<decaf448_scalar_t> { (dst) throws(Schnorr448Error) in
            bytes.withUnsafeBytes { raw in
                actualCount = raw.count
                guard raw.count == scalarLength else { return }
                lengthOk = true
                if let base = raw.baseAddress {
                    memcpy(UnsafeMutableRawPointer(dst), base, scalarLength)
                }
            }
            guard lengthOk else {
                throw .invalidLength(expected: scalarLength, actual: actualCount)
            }
            if decaf448_scalar_validate(dst) != DECAF448_OK.rawValue {
                throw .invalidScalar
            }
        }
        self.box = box
    }

    /// Parses a canonical 56-byte little-endian scalar from a 112-character hex string.
    public init(hex: String) throws(Schnorr448Error) {
        var decoded = try decodeHex(hex, expectedByteLength: scalarLength, wipeOnError: true)
        defer { zeroize(&decoded) }
        try self.init(bytes: decoded)
    }

    /// Reduces a 112-byte little-endian integer modulo `l`.
    public static func fromWideBytes(_ wide: some ContiguousBytes) throws(Schnorr448Error) -> Scalar {
        var actualCount = 0
        var lengthOk = false
        let box = try SecretBox<decaf448_scalar_t> { (outPtr) throws(Schnorr448Error) in
            var rawWide = decaf448_wide_scalar_t()
            defer {
                withUnsafeMutableBytes(of: &rawWide) { buf in
                    decaf448_zeroize(buf.baseAddress, buf.count)
                }
            }
            wide.withUnsafeBytes { src in
                actualCount = src.count
                guard src.count == wideScalarLength else { return }
                lengthOk = true
                withUnsafeMutableBytes(of: &rawWide) { dst in
                    if let srcBase = src.baseAddress, let dstBase = dst.baseAddress {
                        memcpy(dstBase, srcBase, wideScalarLength)
                    }
                }
            }
            guard lengthOk else {
                throw .invalidLength(expected: wideScalarLength, actual: actualCount)
            }
            let rc = decaf448_scalar_reduce_wide(outPtr, &rawWide)
            assert(rc == DECAF448_OK.rawValue)
        }
        return Scalar(box: box)
    }

    /// Returns `true` if this scalar equals `0` (evaluated in constant time).
    public var isZero: Bool {
        self == .zero
    }

    /// Returns a copy of the canonical 56-byte little-endian scalar encoding.
    public var bytes: [UInt8] {
        box.toBytes()
    }

    /// Computes `(self + rhs) mod l` in constant time.
    public func adding(_ rhs: Scalar) -> Scalar {
        let out = SecretBox<decaf448_scalar_t> { dst in
            let rc = decaf448_scalar_add(dst, self.box.pointer, rhs.box.pointer)
            assert(rc == DECAF448_OK.rawValue)
        }
        return Scalar(box: out)
    }

    /// Computes `(self - rhs) mod l` in constant time.
    public func subtracting(_ rhs: Scalar) -> Scalar {
        let out = SecretBox<decaf448_scalar_t> { dst in
            let rc = decaf448_scalar_sub(dst, self.box.pointer, rhs.box.pointer)
            assert(rc == DECAF448_OK.rawValue)
        }
        return Scalar(box: out)
    }

    /// Computes `(self * rhs) mod l` in constant time.
    public func multiplied(by rhs: Scalar) -> Scalar {
        let out = SecretBox<decaf448_scalar_t> { dst in
            let rc = decaf448_scalar_mul(dst, self.box.pointer, rhs.box.pointer)
            assert(rc == DECAF448_OK.rawValue)
        }
        return Scalar(box: out)
    }

    /// Computes `(-self) mod l` in constant time.
    public func negated() -> Scalar {
        let out = SecretBox<decaf448_scalar_t> { dst in
            let rc = decaf448_scalar_neg(dst, self.box.pointer)
            assert(rc == DECAF448_OK.rawValue)
        }
        return Scalar(box: out)
    }

    public static func == (lhs: Scalar, rhs: Scalar) -> Bool {
        constantTimeEqualBytes(lhs.box, rhs.box)
    }

    public static func + (lhs: Scalar, rhs: Scalar) -> Scalar {
        lhs.adding(rhs)
    }

    public static func - (lhs: Scalar, rhs: Scalar) -> Scalar {
        lhs.subtracting(rhs)
    }

    public static func * (lhs: Scalar, rhs: Scalar) -> Scalar {
        lhs.multiplied(by: rhs)
    }

    public static prefix func - (operand: Scalar) -> Scalar {
        operand.negated()
    }

    public var debugDescription: String {
        "Scalar([REDACTED])"
    }
}

/// Canonical 56-byte RFC 9496 Decaf448 prime-order group element.
public struct Element: Equatable, Hashable, Comparable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    internal var raw: decaf448_element_t

    internal init(raw: decaf448_element_t) {
        self.raw = raw
    }

    /// Returns the group identity element (`00..00`).
    public static var identity: Element {
        var out = decaf448_element_t()
        let rc = decaf448_element_identity(&out)
        assert(rc == DECAF448_OK.rawValue)
        return Element(raw: out)
    }

    /// Returns the RFC 9496 Section 5 Decaf448 base generator `G`.
    public static var generator: Element {
        var out = decaf448_element_t()
        let rc = decaf448_element_generator(&out)
        assert(rc == DECAF448_OK.rawValue)
        return Element(raw: out)
    }

    /// Validates and constructs a canonical Decaf448 element from 56 bytes.
    public init(bytes: some ContiguousBytes) throws(Schnorr448Error) {
        var elem = try bytesToCStruct(bytes, expectedLength: elementLength, into: decaf448_element_t.self)
        if decaf448_element_validate(&elem) != DECAF448_OK.rawValue {
            throw .invalidElement
        }
        self.raw = elem
    }

    /// Validates and constructs a canonical Decaf448 element from a 112-character hex string.
    public init(hex: String) throws(Schnorr448Error) {
        let decoded = try decodeHex(hex, expectedByteLength: elementLength, wipeOnError: false)
        try self.init(bytes: decoded)
    }

    /// Returns `true` if `self` is the group identity element.
    public var isIdentity: Bool {
        self == .identity
    }

    /// Returns the canonical 56-byte RFC 9496 encoding.
    public var bytes: [UInt8] {
        cStructToBytes(raw)
    }

    /// Formats the canonical encoding as lowercase (or uppercase) hexadecimal.
    public func hexString(uppercase: Bool = false) -> String {
        encodeHex(bytes, uppercase: uppercase)
    }

    /// Computes `scalar * G` in constant time with respect to `scalar`.
    public static func scalarMulBase(_ scalar: Scalar) -> Element {
        var out = decaf448_element_t()
        let rc = decaf448_element_scalarmul_base(&out, scalar.box.pointer)
        assert(rc == DECAF448_OK.rawValue)
        return Element(raw: out)
    }

    /// Computes `scalar * self` in constant time with respect to `scalar`.
    public func scalarMul(_ scalar: Scalar) -> Element {
        var a = raw
        var out = decaf448_element_t()
        let rc = decaf448_element_scalarmul(&out, &a, scalar.box.pointer)
        assert(rc == DECAF448_OK.rawValue)
        return Element(raw: out)
    }

    /// Computes `self + rhs` in the Decaf448 group.
    public func adding(_ rhs: Element) -> Element {
        var a = raw
        var b = rhs.raw
        var out = decaf448_element_t()
        let rc = decaf448_element_add(&out, &a, &b)
        assert(rc == DECAF448_OK.rawValue)
        return Element(raw: out)
    }

    /// Computes `self - rhs` in the Decaf448 group.
    public func subtracting(_ rhs: Element) -> Element {
        var a = raw
        var b = rhs.raw
        var out = decaf448_element_t()
        let rc = decaf448_element_sub(&out, &a, &b)
        assert(rc == DECAF448_OK.rawValue)
        return Element(raw: out)
    }

    /// Computes `-self` in the Decaf448 group.
    public func negated() -> Element {
        var a = raw
        var out = decaf448_element_t()
        let rc = decaf448_element_neg(&out, &a)
        assert(rc == DECAF448_OK.rawValue)
        return Element(raw: out)
    }

    public static func == (lhs: Element, rhs: Element) -> Bool {
        var a = lhs.raw
        var b = rhs.raw
        return decaf448_element_equal(&a, &b) == DECAF448_OK.rawValue
    }

    public static func < (lhs: Element, rhs: Element) -> Bool {
        lhs.bytes.lexicographicallyPrecedes(rhs.bytes)
    }

    public func hash(into hasher: inout Hasher) {
        withUnsafeBytes(of: raw) { hasher.combine(bytes: $0) }
    }

    public static func + (lhs: Element, rhs: Element) -> Element {
        lhs.adding(rhs)
    }

    public static func - (lhs: Element, rhs: Element) -> Element {
        lhs.subtracting(rhs)
    }

    public static prefix func - (operand: Element) -> Element {
        operand.negated()
    }

    public static func * (lhs: Element, rhs: Scalar) -> Element {
        lhs.scalarMul(rhs)
    }

    public var description: String {
        hexString(uppercase: false)
    }

    public var debugDescription: String {
        "Element(\(description))"
    }
}

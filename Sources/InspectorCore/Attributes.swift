import Cryptoki
import Foundation

struct Attribute {
    let type: CK_ATTRIBUTE_TYPE
    let bytes: [UInt8]

    static func flag(_ type: CK_ATTRIBUTE_TYPE, _ enabled: Bool = true) -> Self {
        Self(type: type, bytes: [enabled ? CK_BBOOL(CK_TRUE) : CK_BBOOL(CK_FALSE)])
    }

    static func number(_ type: CK_ATTRIBUTE_TYPE, _ value: CK_ULONG) -> Self {
        Self(type: type, bytes: withUnsafeBytes(of: value) { Array($0) })
    }

    static func text(_ type: CK_ATTRIBUTE_TYPE, _ value: String) -> Self {
        Self(type: type, bytes: Array(value.utf8))
    }
}

func withTemplate<T>(_ attributes: [Attribute], _ body: (CK_ATTRIBUTE_PTR?, UInt) throws -> T) rethrows -> T {
    let sizes = attributes.map { max(MemoryLayout<UInt>.alignment, ($0.bytes.count + 7) & ~7) }
    let byteCount = sizes.reduce(0, +)
    let storage = UnsafeMutableRawPointer.allocate(byteCount: max(1, byteCount), alignment: MemoryLayout<UInt>.alignment)
    defer {
        inspector_clear_bytes(storage, byteCount)
        storage.deallocate()
    }
    var offset = 0
    var template: [CK_ATTRIBUTE] = []
    for (attribute, size) in zip(attributes, sizes) {
        let value = storage.advanced(by: offset)
        attribute.bytes.withUnsafeBytes {
            if let source = $0.baseAddress { value.copyMemory(from: source, byteCount: $0.count) }
        }
        template.append(CK_ATTRIBUTE(type: attribute.type, pValue: value, ulValueLen: UInt(attribute.bytes.count)))
        offset += size
    }
    return try template.withUnsafeMutableBufferPointer { try body($0.baseAddress, UInt($0.count)) }
}

func objectIdentifier(_ hex: String) throws -> [UInt8] {
    let text = hex.trimmingCharacters(in: .whitespacesAndNewlines)
    let digits = Array(text.utf8)
    guard digits.count.isMultiple(of: 2), digits.count <= 64 else { throw HSMError.invalidID }
    return try stride(from: 0, to: digits.count, by: 2).map { offset in
        let pair = String(decoding: digits[offset..<(offset + 2)], as: UTF8.self)
        guard let byte = UInt8(pair, radix: 16), pair.first != "+" else { throw HSMError.invalidID }
        return byte
    }
}

func hexID(_ bytes: [UInt8]) -> String {
    bytes.map { String(format: "%02X", $0) }.joined()
}

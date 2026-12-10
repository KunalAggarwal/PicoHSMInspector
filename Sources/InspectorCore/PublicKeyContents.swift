import Foundation

public struct PublicKeyContents: Equatable, Sendable {
    public struct Field: Identifiable, Equatable, Sendable {
        public let name: String
        public let value: String

        public var id: String { name }
    }

    enum Parameters {
        case rsa(modulus: [UInt8]?, exponent: [UInt8]?)
        case ellipticCurve(curve: [UInt8]?, encodedPoint: [UInt8]?)
        case none
    }

    public let fields: [Field]
    public let pem: String?
    let subjectPublicKeyInfo: [UInt8]?

    init?(subjectPublicKeyInfo: [UInt8]?, parameters: Parameters) {
        var fields: [Field] = []
        var spki = subjectPublicKeyInfo.flatMap { DER.isPublicKeyInfo($0) ? $0 : nil }
        switch parameters {
        case let .rsa(modulus, exponent):
            let modulus = modulus.map { $0.drop(while: { $0 == 0 }) }
            let exponent = exponent.map { $0.drop(while: { $0 == 0 }) }
            if let modulus, let first = modulus.first {
                let bitCount = modulus.count * 8 - first.leadingZeroBitCount
                fields.append(Field(name: "Key size", value: "\(bitCount) bits"))
                fields.append(Field(name: "RSA modulus (hex)", value: Self.hex(modulus)))
            }
            if let exponent, !exponent.isEmpty {
                if exponent.count <= MemoryLayout<UInt64>.size {
                    let decimal = exponent.reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
                    fields.append(Field(name: "RSA public exponent", value: String(decimal)))
                } else {
                    fields.append(Field(name: "RSA public exponent (hex)", value: Self.hex(exponent)))
                }
            }
            if spki == nil, let modulus, !modulus.isEmpty, let exponent, !exponent.isEmpty {
                spki = DER.rsaPublicKeyInfo(modulus: modulus, exponent: exponent)
            }
        case let .ellipticCurve(curve, encodedPoint):
            if let curve, !curve.isEmpty {
                let hex = Self.hex(curve[...])
                fields.append(Field(name: "Curve parameters", value: Self.curveNames[hex] ?? hex))
            }
            if let encodedPoint, !encodedPoint.isEmpty {
                var remaining = encodedPoint[...]
                let octets = DER.read(tag: 0x04, from: &remaining)
                let point = remaining.isEmpty ? octets ?? encodedPoint[...] : encodedPoint[...]
                fields.append(Field(name: "Public point (hex)", value: Self.hex(point)))
                if spki == nil, let curve {
                    spki = DER.ecPublicKeyInfo(parameters: curve, point: Array(point))
                }
            }
        case .none:
            break
        }
        guard spki != nil || !fields.isEmpty else { return nil }
        self.fields = fields
        self.subjectPublicKeyInfo = spki
        self.pem = spki.map {
            PEM.encode(Data($0), label: "PUBLIC KEY")
        }
    }

    private static func hex(_ bytes: ArraySlice<UInt8>) -> String {
        bytes.enumerated().map { offset, byte in
            let separator = offset > 0 && offset.isMultiple(of: 28) ? "\n" : ""
            return separator + String(format: "%02X", byte)
        }.joined()
    }

    private static let curveNames = [
        "06082A8648CE3D030107": "P-256 (secp256r1)",
        "06052B81040022": "P-384 (secp384r1)",
        "06052B81040023": "P-521 (secp521r1)",
        "06052B8104000A": "secp256k1",
        "06032B6570": "Ed25519",
        "06032B6571": "Ed448",
        "06032B656E": "X25519",
        "06032B656F": "X448"
    ]
}

enum DER {
    static func readEncoded(tag: UInt8, from bytes: inout ArraySlice<UInt8>) -> [UInt8]? {
        let original = bytes
        guard read(tag: tag, from: &bytes) != nil else { return nil }
        return Array(original.prefix(original.count - bytes.count))
    }
    static func isPublicKeyInfo(_ bytes: [UInt8]) -> Bool {
        var input = bytes[...]
        guard var sequence = read(tag: 0x30, from: &input), input.isEmpty,
              var algorithm = read(tag: 0x30, from: &sequence),
              let oid = read(tag: 0x06, from: &algorithm), !oid.isEmpty,
              let publicKey = read(tag: 0x03, from: &sequence), sequence.isEmpty,
              publicKey.count > 1, let padding = publicKey.first, padding <= 7 else { return false }
        return true
    }

    static func read(tag: UInt8, from bytes: inout ArraySlice<UInt8>) -> ArraySlice<UInt8>? {
        guard bytes.popFirst() == tag, let lengthPrefix = bytes.popFirst() else { return nil }
        var count = Int(lengthPrefix)
        if lengthPrefix >= 0x80 {
            let width = Int(lengthPrefix & 0x7F)
            guard (1...2).contains(width), bytes.count >= width, bytes.first != 0 else { return nil }
            count = bytes.prefix(width).reduce(0) { ($0 << 8) | Int($1) }
            bytes = bytes.dropFirst(width)
            guard count >= 128 else { return nil }
        }
        guard count <= bytes.count else { return nil }
        let value = bytes.prefix(count)
        bytes = bytes.dropFirst(count)
        return value
    }

    static func rsaPublicKeyInfo(modulus: ArraySlice<UInt8>, exponent: ArraySlice<UInt8>) -> [UInt8] {
        // rsaEncryption with NULL parameters, followed by an RSAPublicKey bit string.
        let rsaAlgorithm: [UInt8] = [0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7,
                                     0x0D, 0x01, 0x01, 0x01, 0x05, 0x00]
        let key = element(tag: 0x30, contents: positiveInteger(modulus) + positiveInteger(exponent))
        return element(tag: 0x30, contents: rsaAlgorithm + element(tag: 0x03, contents: [0] + key))
    }

    static func ecPublicKeyInfo(parameters: [UInt8], point: [UInt8]) -> [UInt8]? {
        var oid = parameters[...]
        guard let value = read(tag: 0x06, from: &oid), !value.isEmpty, oid.isEmpty, !point.isEmpty else { return nil }
        let algorithm: [UInt8]
        if parameters.count == 5, parameters[2...3] == [0x2B, 0x65], (110...113).contains(parameters[4]) {
            algorithm = parameters
        } else {
            guard [0x02, 0x03, 0x04].contains(point[0]) else { return nil }
            algorithm = [0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01] + parameters
        }
        return element(tag: 0x30, contents: element(tag: 0x30, contents: algorithm) +
                       element(tag: 0x03, contents: [0] + point))
    }

    static func positiveInteger(_ bytes: ArraySlice<UInt8>) -> [UInt8] {
        let prefix: [UInt8] = (bytes.first ?? 0) >= 0x80 ? [0] : []
        return element(tag: 0x02, contents: prefix + Array(bytes))
    }

    static func element(tag: UInt8, contents: [UInt8]) -> [UInt8] {
        let size = contents.count
        let length: [UInt8]
        switch size {
        case 0..<128: length = [UInt8(size)]
        case 128..<256: length = [0x81, UInt8(size)]
        default: length = [0x82, UInt8(size >> 8), UInt8(truncatingIfNeeded: size)]
        }
        return [tag] + length + contents
    }
}

enum PEM {
    static func encode(_ data: Data, label: String) -> String {
        let base64 = data.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        return "-----BEGIN \(label)-----\n\(base64)\n-----END \(label)-----\n"
    }

    static func decode(_ data: Data, label: String) -> Data? {
        let text = String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        let start = "-----BEGIN \(label)-----"
        let end = "-----END \(label)-----"
        guard text.hasPrefix(start), text.hasSuffix(end) else { return nil }
        let base64 = text.dropFirst(start.count).dropLast(end.count).filter { !$0.isWhitespace }
        return Data(base64Encoded: String(base64))
    }
}

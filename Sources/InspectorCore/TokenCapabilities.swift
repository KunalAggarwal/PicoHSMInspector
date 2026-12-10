import Cryptoki
import Foundation

public enum KeyType: String, CaseIterable, Identifiable, Sendable {
    case rsa2048 = "RSA 2048"
    case rsa3072 = "RSA 3072"
    case rsa4096 = "RSA 4096"
    case p256 = "EC P-256 (secp256r1)"
    case p384 = "EC P-384 (secp384r1)"
    case p521 = "EC P-521 (secp521r1)"
    case secp256k1 = "EC secp256k1"
    case brainpool256 = "EC brainpoolP256r1"
    case brainpool384 = "EC brainpoolP384r1"
    case brainpool512 = "EC brainpoolP512r1"
    case ed25519 = "Ed25519"
    case ed448 = "Ed448"
    case x25519 = "X25519"
    case x448 = "X448"
    case aes128 = "AES 128"
    case aes192 = "AES 192"
    case aes256 = "AES 256"
    case hmac256 = "HMAC secret · 256 bits"
    case hmac384 = "HMAC secret · 384 bits"
    case hmac512 = "HMAC secret · 512 bits"
    case rsa1024 = "RSA 1024 (legacy)"
    case p192 = "EC P-192 (legacy)"
    case secp192k1 = "EC secp192k1 (legacy)"

    public var id: Self { self }

    var descriptor: KeyDescriptor {
        switch self {
        case .rsa1024: .rsa(1024)
        case .rsa2048: .rsa(2048)
        case .rsa3072: .rsa(3072)
        case .rsa4096: .rsa(4096)
        case .p192: .ec(192, [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x01])
        case .p256: .ec(256, [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07])
        case .p384: .ec(384, [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22])
        case .p521: .ec(521, [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x23])
        case .secp192k1: .ec(192, [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x1F])
        case .secp256k1: .ec(256, [0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x0A])
        case .brainpool256: .brainpool(256, 7)
        case .brainpool384: .brainpool(384, 11)
        case .brainpool512: .brainpool(512, 13)
        case .ed25519: .rfc8410(255, 112, type: CKK_EC_EDWARDS, mechanism: CKM_EC_EDWARDS_KEY_PAIR_GEN)
        case .ed448: .rfc8410(448, 113, type: CKK_EC_EDWARDS, mechanism: CKM_EC_EDWARDS_KEY_PAIR_GEN)
        case .x25519: .rfc8410(255, 110, type: CKK_EC_MONTGOMERY, mechanism: CKM_EC_MONTGOMERY_KEY_PAIR_GEN)
        case .x448: .rfc8410(448, 111, type: CKK_EC_MONTGOMERY, mechanism: CKM_EC_MONTGOMERY_KEY_PAIR_GEN)
        case .aes128: .secret(16, type: CKK_AES, mechanism: CKM_AES_KEY_GEN)
        case .aes192: .secret(24, type: CKK_AES, mechanism: CKM_AES_KEY_GEN)
        case .aes256: .secret(32, type: CKK_AES, mechanism: CKM_AES_KEY_GEN)
        case .hmac256: .secret(32, type: CKK_GENERIC_SECRET, mechanism: CKM_GENERIC_SECRET_KEY_GEN)
        case .hmac384: .secret(48, type: CKK_GENERIC_SECRET, mechanism: CKM_GENERIC_SECRET_KEY_GEN)
        case .hmac512: .secret(64, type: CKK_GENERIC_SECRET, mechanism: CKM_GENERIC_SECRET_KEY_GEN)
        }
    }
}

struct KeyDescriptor {
    let size: UInt
    let type: CK_KEY_TYPE
    let mechanism: CK_MECHANISM_TYPE
    let curve: [UInt8]?
    let isPair: Bool

    static func rsa(_ bits: UInt) -> Self {
        Self(size: bits, type: CKK_RSA, mechanism: CKM_RSA_PKCS_KEY_PAIR_GEN, curve: nil, isPair: true)
    }

    static func ec(_ bits: UInt, _ curve: [UInt8]) -> Self {
        Self(size: bits, type: CKK_EC, mechanism: CKM_EC_KEY_PAIR_GEN, curve: curve, isPair: true)
    }

    static func brainpool(_ bits: UInt, _ suffix: UInt8) -> Self {
        .ec(bits, [0x06, 0x09, 0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, suffix])
    }

    static func rfc8410(_ bits: UInt, _ suffix: UInt8, type: CK_KEY_TYPE, mechanism: CK_MECHANISM_TYPE) -> Self {
        Self(size: bits, type: type, mechanism: mechanism, curve: [0x06, 0x03, 0x2B, 0x65, suffix], isPair: true)
    }

    static func secret(_ bytes: UInt, type: CK_KEY_TYPE, mechanism: CK_MECHANISM_TYPE) -> Self {
        Self(size: bytes, type: type, mechanism: mechanism, curve: nil, isPair: false)
    }
}

public enum SignatureAlgorithm: String, CaseIterable, Identifiable, Sendable {
    case rsa256 = "RSA PKCS #1 v1.5 · SHA-256"
    case rsa384 = "RSA PKCS #1 v1.5 · SHA-384"
    case rsa512 = "RSA PKCS #1 v1.5 · SHA-512"
    case pss256 = "RSA-PSS · SHA-256"
    case pss384 = "RSA-PSS · SHA-384"
    case pss512 = "RSA-PSS · SHA-512"
    case ec256 = "ECDSA · SHA-256"
    case ec384 = "ECDSA · SHA-384"
    case ec512 = "ECDSA · SHA-512"
    case eddsa = "EdDSA"
    case hmac256 = "HMAC-SHA-256"
    case hmac384 = "HMAC-SHA-384"
    case hmac512 = "HMAC-SHA-512"
    case cmac = "AES-CMAC"

    public var id: Self { self }

    var mechanism: CK_MECHANISM_TYPE {
        switch self {
        case .rsa256, .rsa384, .rsa512: CKM_RSA_PKCS
        case .pss256, .pss384, .pss512: CKM_RSA_PKCS_PSS
        case .ec256, .ec384, .ec512: CKM_ECDSA
        case .eddsa: CKM_EDDSA
        case .hmac256: CKM_SHA256_HMAC
        case .hmac384: CKM_SHA384_HMAC
        case .hmac512: CKM_SHA512_HMAC
        case .cmac: CKM_AES_CMAC
        }
    }

    func allows(_ key: CK_KEY_TYPE) -> Bool {
        switch mechanism {
        case CKM_RSA_PKCS, CKM_RSA_PKCS_PSS: key == CKK_RSA
        case CKM_ECDSA: key == CKK_EC
        case CKM_EDDSA: key == CKK_EC_EDWARDS
        case CKM_AES_CMAC: key == CKK_AES
        case CKM_SHA256_HMAC: key == CKK_GENERIC_SECRET || key == CKK_SHA256_HMAC
        case CKM_SHA384_HMAC: key == CKK_GENERIC_SECRET || key == CKK_SHA384_HMAC
        case CKM_SHA512_HMAC: key == CKK_GENERIC_SECRET || key == CKK_SHA512_HMAC
        default: false
        }
    }

    public var supportsCertificateRequest: Bool {
        [CKM_RSA_PKCS, CKM_ECDSA, CKM_EDDSA].contains(mechanism)
    }
}

public struct TokenCapabilities: Sendable {
    struct Mechanism: Sendable {
        let minimum: UInt
        let maximum: UInt
        let flags: UInt
    }

    let mechanisms: [UInt: Mechanism]
    public let writable: Bool

    public static let empty = Self(mechanisms: [:], writable: false)

    func allows(_ mechanism: CK_MECHANISM_TYPE, flag: CK_FLAGS) -> Bool {
        guard let info = mechanisms[mechanism] else { return false }
        return info.flags & flag != 0
    }

    public var keyTypes: [KeyType] {
        guard writable else { return [] }
        return KeyType.allCases.filter { choice in
            let key = choice.descriptor
            guard let info = mechanisms[key.mechanism],
                  info.flags & (key.isPair ? CKF_GENERATE_KEY_PAIR : CKF_GENERATE) != 0 else { return false }
            return key.size >= info.minimum && (info.maximum == 0 || key.size <= info.maximum)
        }
    }

    public func signingAlgorithms(for entry: InventoryEntry) -> [SignatureAlgorithm] {
        guard [.privateKey, .secretKey].contains(entry.kind),
              let key = entry.keyType, entry.canSign != false else { return [] }
        return SignatureAlgorithm.allCases.filter { $0.allows(key) && allows($0.mechanism, flag: CKF_SIGN) }
    }

    public func verificationAlgorithms(for entry: InventoryEntry) -> [SignatureAlgorithm] {
        guard entry.kind == .publicKey, let key = entry.keyType else { return [] }
        return SignatureAlgorithm.allCases.filter { $0.allows(key) && allows($0.mechanism, flag: CKF_VERIFY) }
    }
}

extension Module {
    func capabilities(at slot: CK_SLOT_ID) throws -> TokenCapabilities {
        guard let list = api.C_GetMechanismList, let info = api.C_GetMechanismInfo else { return .empty }
        var token = CK_TOKEN_INFO()
        try check(api.C_GetTokenInfo(slot, &token), "Checking token capabilities")
        var count: UInt = 0
        try check(list(slot, nil, &count), "Listing cryptographic mechanisms")
        guard count <= 4096 else { throw InspectorError.invalidResponse }
        var ids = [CK_MECHANISM_TYPE](repeating: 0, count: Int(count))
        if count > 0 {
            try check(ids.withUnsafeMutableBufferPointer { list(slot, $0.baseAddress, &count) },
                      "Reading supported mechanisms")
        }
        guard count <= ids.count else { throw InspectorError.invalidResponse }
        var mechanisms: [UInt: TokenCapabilities.Mechanism] = [:]
        for id in ids.prefix(Int(count)) {
            var description = CK_MECHANISM_INFO()
            let result = info(slot, id, &description)
            if result == CKR_MECHANISM_INVALID { continue }
            try check(result, "Reading mechanism capabilities")
            mechanisms[id] = .init(minimum: description.ulMinKeySize, maximum: description.ulMaxKeySize,
                                   flags: description.flags)
        }
        return TokenCapabilities(mechanisms: mechanisms, writable: token.flags & CKF_WRITE_PROTECTED == 0)
    }
}

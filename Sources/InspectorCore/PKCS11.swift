import Cryptoki
import Darwin
import Foundation

public enum ObjectKind: String, CaseIterable, Sendable {
    case certificate = "Certificate"
    case publicKey = "Public key"
    case privateKey = "Private key"
    case secretKey = "Secret key"
    case data = "Data object"

    init?(objectClass: UInt) {
        switch objectClass {
        case CKO_CERTIFICATE: self = .certificate
        case CKO_PUBLIC_KEY: self = .publicKey
        case CKO_PRIVATE_KEY: self = .privateKey
        case CKO_SECRET_KEY: self = .secretKey
        case CKO_DATA: self = .data
        default: return nil
        }
    }
}

public struct InventoryEntry: Identifiable, Sendable {
    public let id: UInt
    public let kind: ObjectKind
    public let label: String
    public let objectID: String
    public let algorithm: String
    public let publicKey: PublicKeyContents?
    let keyType: CK_KEY_TYPE?
    let canSign: Bool?
    let destroyable: Bool?
    let uniqueID: [UInt8]?
    let dataObject: DataObjectIdentity?

    public func publicKeyDetails(in entries: [InventoryEntry]) -> PublicKeyContents? {
        if kind == .publicKey { return publicKey }
        guard kind == .privateKey, !objectID.isEmpty, !algorithm.isEmpty else { return nil }
        let matches = entries.filter {
            $0.kind == .publicKey && $0.objectID == objectID && $0.algorithm == algorithm
        }
        guard matches.count == 1 else { return nil }
        return matches[0].publicKey
    }
}

public struct Inventory: Sendable {
    public let token: Token
    public let entries: [InventoryEntry]
    public let capabilities: TokenCapabilities
}

// Created anew for each submission, used only on the device queue, then scrubbed.
public final class PINInput: @unchecked Sendable {
    private var bytes: [UInt8]

    public init(_ value: String) { bytes = Array(value.utf8) }

    func consume<T>(_ use: (UnsafeMutablePointer<UInt8>?, UInt) throws -> T) rethrows -> T {
        defer { clear() }
        return try bytes.withUnsafeMutableBufferPointer { try use($0.baseAddress, UInt($0.count)) }
    }

    public func clear() {
        bytes.withUnsafeMutableBytes { inspector_clear_bytes($0.baseAddress, $0.count) }
        bytes.removeAll()
    }

    deinit { clear() }
}

public enum InspectorError: LocalizedError, Sendable {
    case openSCMissing
    case moduleUnavailable
    case deviceChanged
    case pinStatusChanged(PINState)
    case wrongPIN(PINState?)
    case lockedPIN
    case invalidPINLength
    case pinUnavailable(String)
    case operation(String, UInt)
    case invalidResponse

    public var errorDescription: String? {
        switch self {
        case .openSCMissing: "OpenSC is required to read the HSM inventory."
        case .moduleUnavailable: "The OpenSC PKCS#11 module could not be loaded."
        case .deviceChanged: "The selected token changed or was disconnected. Select it again before entering a PIN."
        case .pinStatusChanged(let state): state.message ?? "The PIN status changed. Check it before trying again."
        case .wrongPIN(let state): ["Incorrect user PIN.", state?.message].compactMap { $0 }.joined(separator: " ")
        case .lockedPIN: "The user PIN is locked."
        case .invalidPINLength: "The PIN length is outside the range reported by this token."
        case .pinUnavailable(let message): message
        case .operation(let operation, let code): String(format: "%@ failed (PKCS#11 0x%lX).", operation, code)
        case .invalidResponse: "OpenSC returned an invalid response."
        }
    }
}

public struct OpenSC: Sendable {
    public static let installedPaths = [
        "/Library/OpenSC/lib/opensc-pkcs11.so",
        "/opt/homebrew/opt/opensc/lib/pkcs11/opensc-pkcs11.so",
        "/usr/local/opt/opensc/lib/pkcs11/opensc-pkcs11.so"
    ]

    public static var bundledModule: String? {
        Bundle.main.privateFrameworksURL?.appendingPathComponent("opensc-pkcs11.so").path
    }

    private let paths: [String]

    public init(paths: [String]? = nil) {
        if let paths {
            self.paths = paths
        } else if let bundled = Self.bundledModule {
            self.paths = [bundled] + Self.installedPaths
        } else {
            self.paths = Self.installedPaths
        }
    }

    public func tokens() throws -> [Token] {
        try withModule { try $0.tokens() }
    }

    public func readInventory(
        token selected: Token,
        pin: PINInput? = nil,
        connectionIsCurrent: () -> Bool
    ) throws -> Inventory {
        try withSession(token: selected, pin: pin, writing: false, connectionIsCurrent: connectionIsCurrent) {
            module, token, session in
            let entries = try module.entries(in: session)
            let capabilities = try module.capabilities(at: token.slot)
            let current = try module.token(at: token.slot)
            guard current.identity == token.identity, connectionIsCurrent() else {
                throw InspectorError.deviceChanged
            }
            return Inventory(token: current, entries: entries, capabilities: capabilities)
        }
    }

    func withSession<T>(token selected: Token, pin: PINInput?, writing: Bool,
                        connectionIsCurrent: () -> Bool,
                        _ operation: (Module, Token, CK_SESSION_HANDLE) throws -> T) throws -> T {
        defer { pin?.clear() }
        guard connectionIsCurrent() else { throw InspectorError.deviceChanged }
        return try withModule { module in
            guard let token = TokenMatching.revalidate(selected, in: try module.tokens()),
                  connectionIsCurrent() else { throw InspectorError.deviceChanged }
            var session: CK_SESSION_HANDLE = 0
            let flags = CKF_SERIAL_SESSION | (writing ? CKF_RW_SESSION : 0)
            try check(module.api.C_OpenSession(token.slot, flags, nil, nil, &session), "Opening token session")
            defer { _ = module.api.C_CloseSession(session) }
            var loggedIn = false
            defer {
                if loggedIn { _ = module.api.C_Logout(session) }
            }

            if let pin {
                let current = try module.token(at: token.slot)
                guard current.identity == token.identity, connectionIsCurrent() else {
                    throw InspectorError.deviceChanged
                }
                guard current.pinState.permitsEntry else {
                    if current.pinState.locked { throw InspectorError.lockedPIN }
                    throw InspectorError.pinUnavailable(current.pinState.message ?? "PIN entry is unavailable.")
                }
                guard current.pinState.retrySeverity <= selected.pinState.retrySeverity else {
                    throw InspectorError.pinStatusChanged(current.pinState)
                }
                let result = pin.consume { bytes, count in
                    guard count > 0, count >= current.pinMin, count <= current.pinMax else {
                        return CKR_PIN_LEN_RANGE
                    }
                    return module.api.C_Login(session, CKU_USER, bytes, count)
                }
                switch result {
                case CKR_OK: loggedIn = true
                case CKR_PIN_INCORRECT:
                    let state = try? module.token(at: token.slot).pinState
                    throw InspectorError.wrongPIN(state)
                case CKR_PIN_LOCKED: throw InspectorError.lockedPIN
                case CKR_PIN_LEN_RANGE: throw InspectorError.invalidPINLength
                default: try check(result, "User PIN verification")
                }
            }

            guard connectionIsCurrent() else { throw InspectorError.deviceChanged }
            return try operation(module, token, session)
        }
    }

    private func withModule<T>(_ operation: (Module) throws -> T) throws -> T {
        let available = paths.filter { FileManager.default.fileExists(atPath: $0) }
        guard !available.isEmpty else { throw InspectorError.openSCMissing }
        for path in available {
            guard let handle = dlopen(path, RTLD_NOW | RTLD_LOCAL | RTLD_FIRST) else { continue }
            defer { dlclose(handle) }
            var functions: CK_FUNCTION_LIST_PTR?
            guard inspector_load_functions(handle, &functions) == CKR_OK, let functions else { continue }
            let module = Module(api: functions.pointee)
            try check(module.api.C_Initialize(nil), "Starting OpenSC")
            defer { _ = module.api.C_Finalize(nil) }
            return try operation(module)
        }
        throw InspectorError.moduleUnavailable
    }
}

func check(_ result: CK_RV, _ operation: String) throws {
    switch result {
    case CKR_OK: return
    case CKR_DEVICE_REMOVED, CKR_TOKEN_NOT_PRESENT, CKR_SLOT_ID_INVALID, CKR_SESSION_HANDLE_INVALID:
        throw InspectorError.deviceChanged
    default: throw InspectorError.operation(operation, result)
    }
}

struct Module {
    let api: CK_FUNCTION_LIST

    func tokens() throws -> [Token] {
        for _ in 0..<3 {
            var count: CK_ULONG = 0
            try check(api.C_GetSlotList(CK_BBOOL(CK_TRUE), nil, &count), "Finding OpenSC tokens")
            guard count != 0 else { return [] }
            guard count <= 4096 else { throw InspectorError.invalidResponse }
            var slots = [CK_SLOT_ID](repeating: 0, count: Int(count))
            let result = slots.withUnsafeMutableBufferPointer {
                api.C_GetSlotList(CK_BBOOL(CK_TRUE), $0.baseAddress, &count)
            }
            if result == CKR_BUFFER_TOO_SMALL { continue }
            try check(result, "Reading OpenSC slots")
            guard count <= slots.count else { throw InspectorError.invalidResponse }
            return try slots.prefix(Int(count)).compactMap { slot in
                do {
                    return try token(at: slot)
                } catch InspectorError.deviceChanged {
                    return nil
                } catch InspectorError.operation(_, CKR_TOKEN_NOT_RECOGNIZED) {
                    return nil
                }
            }
        }
        throw InspectorError.invalidResponse
    }

    func token(at slot: CK_SLOT_ID) throws -> Token {
        var reader = CK_SLOT_INFO()
        var info = CK_TOKEN_INFO()
        try check(api.C_GetSlotInfo(slot, &reader), "Reading slot details")
        try check(api.C_GetTokenInfo(slot, &info), "Reading token details")
        let identity = TokenIdentity(
            reader: text(reader.slotDescription), label: text(info.label), serial: text(info.serialNumber),
            manufacturer: text(info.manufacturerID), model: text(info.model)
        )
        let flags = info.flags
        let pinState = PINState(
            initialized: flags & CKF_USER_PIN_INITIALIZED != 0,
            locked: flags & CKF_USER_PIN_LOCKED != 0,
            finalTry: flags & CKF_USER_PIN_FINAL_TRY != 0,
            countLow: flags & CKF_USER_PIN_COUNT_LOW != 0,
            changeRequired: flags & CKF_USER_PIN_TO_BE_CHANGED != 0,
            externalEntry: flags & CKF_PROTECTED_AUTHENTICATION_PATH != 0
        )
        let version = info.firmwareVersion
        let firmware = (version.major, version.minor) == (0, 0) ? "" : "\(version.major).\(version.minor)"
        return Token(slot: slot, identity: identity, firmware: firmware, pinState: pinState,
                     pinMin: info.ulMinPinLen == UInt.max ? 0 : info.ulMinPinLen, pinMax: info.ulMaxPinLen)
    }

    func entries(in session: CK_SESSION_HANDLE) throws -> [InventoryEntry] {
        let objects = try storedObjects(in: session)
        return try objects.compactMap { handle -> InventoryEntry? in
            guard let objectClass = try scalar(CKA_CLASS, of: handle, in: session),
                  let kind = ObjectKind(objectClass: objectClass) else { return nil }
            let label = try attribute(CKA_LABEL, of: handle, in: session) ?? []
            let idAttribute = kind == .data ? CKA_OBJECT_ID : CKA_ID
            let objectID = try attribute(idAttribute, of: handle, in: session) ?? []
            let algorithm: String
            var keyType: CK_KEY_TYPE?
            var canSign: Bool?
            var publicKey: PublicKeyContents?
            var destroyable: Bool?
            var uniqueID: [UInt8]?
            var dataObject: DataObjectIdentity?
            switch kind {
            case .certificate:
                algorithm = try scalar(CKA_CERTIFICATE_TYPE, of: handle, in: session) == CKC_X_509 ? "X.509" : ""
            case .publicKey, .privateKey, .secretKey:
                let type = try scalar(CKA_KEY_TYPE, of: handle, in: session)
                keyType = type
                algorithm = type.map(keyName) ?? ""
                if kind == .publicKey {
                    publicKey = try publicKeyContents(type: type, of: handle, in: session)
                } else {
                    canSign = try optionalAttribute(CKA_SIGN, of: handle, in: session)?.first.map { $0 != 0 }
                    destroyable = try optionalAttribute(CKA_DESTROYABLE, of: handle, in: session)?.first.map { $0 != 0 }
                    uniqueID = try optionalAttribute(CKA_UNIQUE_ID, of: handle, in: session)
                }
            case .data:
                algorithm = ""
                dataObject = try dataObjectIdentity(of: handle, label: label, objectID: objectID, in: session)
                destroyable = try optionalAttribute(CKA_DESTROYABLE, of: handle, in: session)?.first.map { $0 != 0 }
            }
            return InventoryEntry(id: handle, kind: kind, label: text(label),
                                  objectID: objectID.map { String(format: "%02X", $0) }.joined(),
                                  algorithm: algorithm, publicKey: publicKey, keyType: keyType, canSign: canSign,
                                  destroyable: destroyable, uniqueID: uniqueID, dataObject: dataObject)
        }
        .sorted { ($0.kind.rawValue, $0.label, $0.objectID, $0.id) <
                  ($1.kind.rawValue, $1.label, $1.objectID, $1.id) }
    }

    // Called only for CKO_PUBLIC_KEY. Reading these attributes while the inventory
    // session is open avoids prompting for the PIN again when details are opened.
    private func publicKeyContents(type: CK_KEY_TYPE?, of handle: CK_OBJECT_HANDLE,
                                   in session: CK_SESSION_HANDLE) throws -> PublicKeyContents? {
        func read(_ type: CK_ATTRIBUTE_TYPE) throws -> [UInt8]? {
            try optionalAttribute(type, of: handle, in: session)
        }

        let parameters: PublicKeyContents.Parameters
        switch type {
        case CKK_RSA:
            parameters = try .rsa(modulus: read(CKA_MODULUS), exponent: read(CKA_PUBLIC_EXPONENT))
        case CKK_EC, CKK_EC_EDWARDS, CKK_EC_MONTGOMERY:
            parameters = try .ellipticCurve(curve: read(CKA_EC_PARAMS), encodedPoint: read(CKA_EC_POINT))
        default:
            parameters = .none
        }
        return try PublicKeyContents(subjectPublicKeyInfo: read(CKA_PUBLIC_KEY_INFO), parameters: parameters)
    }

    func optionalAttribute(_ type: CK_ATTRIBUTE_TYPE, of handle: CK_OBJECT_HANDLE,
                           in session: CK_SESSION_HANDLE) throws -> [UInt8]? {
        do {
            return try attribute(type, of: handle, in: session)
        } catch InspectorError.operation {
            // Some middleware reports an error when an individual field is unavailable.
            return nil
        }
    }

    func storedObjects(in session: CK_SESSION_HANDLE, matching filters: [Attribute] = []) throws -> [CK_OBJECT_HANDLE] {
        let start = withTemplate([.flag(CKA_TOKEN)] + filters) {
            api.C_FindObjectsInit(session, $0, $1)
        }
        try check(start, "Starting inventory scan")
        var finished = false
        defer {
            if !finished { _ = api.C_FindObjectsFinal(session) }
        }
        var objects: [CK_OBJECT_HANDLE] = []
        var buffer = [CK_OBJECT_HANDLE](repeating: 0, count: 32)
        while true {
            var count: CK_ULONG = 0
            let result = buffer.withUnsafeMutableBufferPointer {
                api.C_FindObjects(session, $0.baseAddress, UInt($0.count), &count)
            }
            try check(result, "Enumerating stored objects")
            guard count <= buffer.count, objects.count + Int(count) <= 16_384 else {
                throw InspectorError.invalidResponse
            }
            if count == 0 { break }
            objects.append(contentsOf: buffer.prefix(Int(count)))
        }
        let result = api.C_FindObjectsFinal(session)
        finished = true
        try check(result, "Closing inventory scan")
        return objects
    }

    func scalar(_ type: CK_ATTRIBUTE_TYPE, of handle: CK_OBJECT_HANDLE,
                        in session: CK_SESSION_HANDLE) throws -> UInt? {
        guard let bytes = try attribute(type, of: handle, in: session),
              bytes.count == MemoryLayout<UInt>.size else { return nil }
        return bytes.withUnsafeBytes { $0.loadUnaligned(as: UInt.self) }
    }

    func attribute(_ type: CK_ATTRIBUTE_TYPE, of handle: CK_OBJECT_HANDLE,
                   in session: CK_SESSION_HANDLE, maximumLength: Int = 4096) throws -> [UInt8]? {
        var attribute = CK_ATTRIBUTE(type: type, pValue: nil, ulValueLen: 0)
        let sizeResult = api.C_GetAttributeValue(session, handle, &attribute, 1)
        guard try available(sizeResult, attribute, maximumLength: maximumLength) else { return nil }
        guard attribute.ulValueLen != 0 else { return [] }
        var bytes = [UInt8](repeating: 0, count: Int(attribute.ulValueLen))
        let result = bytes.withUnsafeMutableBytes {
            attribute.pValue = $0.baseAddress
            return api.C_GetAttributeValue(session, handle, &attribute, 1)
        }
        guard try available(result, attribute, maximumLength: maximumLength), attribute.ulValueLen <= bytes.count else { return nil }
        return Array(bytes.prefix(Int(attribute.ulValueLen)))
    }

    private func available(_ result: CK_RV, _ attribute: CK_ATTRIBUTE, maximumLength: Int) throws -> Bool {
        switch result {
        case CKR_ATTRIBUTE_TYPE_INVALID, CKR_ATTRIBUTE_SENSITIVE, CKR_BUFFER_TOO_SMALL:
            return false
        default:
            try check(result, "Reading object metadata")
            return attribute.ulValueLen <= maximumLength
        }
    }

    private func text<T>(_ field: T) -> String {
        withUnsafeBytes(of: field) { text(Array($0)) }
    }

    private func text(_ bytes: [UInt8]) -> String {
        String(decoding: bytes.prefix { $0 != 0 }, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
    }

    func keyName(_ type: UInt) -> String {
        switch type {
        case CKK_RSA: "RSA"
        case CKK_DSA: "DSA"
        case CKK_DH: "DH"
        case CKK_EC: "EC"
        case CKK_EC_EDWARDS: "Edwards curve"
        case CKK_EC_MONTGOMERY: "Montgomery curve"
        case CKK_AES: "AES"
        case CKK_DES: "DES"
        case CKK_DES2, CKK_DES3: "Triple DES"
        case CKK_GENERIC_SECRET: "Generic secret"
        case CKK_SHA_1_HMAC: "HMAC-SHA1"
        case CKK_SHA224_HMAC: "HMAC-SHA224"
        case CKK_SHA256_HMAC: "HMAC-SHA256"
        case CKK_SHA384_HMAC: "HMAC-SHA384"
        case CKK_SHA512_HMAC: "HMAC-SHA512"
        case CKK_CHACHA20: "ChaCha20"
        default: String(format: "PKCS#11 0x%lX", type)
        }
    }
}

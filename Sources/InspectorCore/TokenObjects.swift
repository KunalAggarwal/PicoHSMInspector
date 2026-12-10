import Cryptoki
import Foundation
import Security

public enum HSMError: LocalizedError, Sendable {
    case unsupported
    case invalidLabel
    case invalidID
    case duplicateID
    case duplicateDataLabel
    case keyUnavailable
    case certificateMismatch
    case invalidCertificate
    case missingPublicKey
    case invalidCommonName
    case inputTooLarge(Int)
    case inputChanged
    case invalidSignature
    case perUsePINRequired
    case keyPairConfirmationFailed

    public var errorDescription: String? {
        switch self {
        case .unsupported: "The connected PKCS#11 module does not support this operation."
        case .invalidLabel: "Enter a label of 1 to 64 UTF-8 bytes."
        case .invalidID: "Enter an even number of hexadecimal digits, up to 64."
        case .duplicateID: "An object already uses that ID. Choose another ID."
        case .duplicateDataLabel: "A data object already uses that label. Choose another label."
        case .keyUnavailable: "The selected key could not be uniquely identified. Refresh the inventory."
        case .certificateMismatch: "The certificate’s public key differs from the key with that object ID."
        case .invalidCertificate: "Choose a single X.509 certificate in PEM or DER format."
        case .missingPublicKey: "A unique matching public key is required for this operation."
        case .invalidCommonName: "Enter a certificate common name of 1 to 64 UTF-8 bytes."
        case .inputTooLarge(let bytes): "The maximum input for this operation is \(ByteCountFormatter.string(fromByteCount: Int64(bytes), countStyle: .file))."
        case .inputChanged: "The file changed while it was being read. Choose it again when it is ready."
        case .invalidSignature: "The signature has an invalid format for this key and algorithm."
        case .perUsePINRequired: "This key requires a separate per-use authentication flow."
        case .keyPairConfirmationFailed:
            "The Pico HSM could not generate the key pair (PKCS#11 0x5). If its LED signals during key generation, press and release BOOTSEL. Refresh the inventory before retrying."
        }
    }
}

public enum TokenObjectSource: Sendable {
    case certificate(URL)
    case data(MessageSource, isPrivate: Bool)
}

public struct TokenChange: Sendable {
    public let label: String
    public let objectID: String?
}

extension OpenSC {
    public func createKey(token: Token, pin: PINInput, type: KeyType, label: String, objectID: String,
                          onGenerating: ((BOOTSELConfirmation) -> Void)? = nil,
                          connectionIsCurrent: () -> Bool) throws -> TokenChange {
        defer { pin.clear() }
        let name = try normalizedLabel(label)
        let requestedID = try objectIdentifier(objectID)
        guard connectionIsCurrent() else { throw InspectorError.deviceChanged }
        // The Pico HSM can require BOOTSEL when it uses its device key to attest a new key pair.
        let confirmation: BOOTSELConfirmation = type.descriptor.isPair && onGenerating != nil
            ? .read(from: token.identity) : .unknown
        return try withSession(token: token, pin: pin, writing: true, connectionIsCurrent: connectionIsCurrent) {
            module, current, session in
            let capabilities = try module.capabilities(at: current.slot)
            guard capabilities.keyTypes.contains(type) else { throw HSMError.unsupported }
            let id = try module.availableID(requestedID, in: session)
            guard connectionIsCurrent() else { throw InspectorError.deviceChanged }
            if type.descriptor.isPair { onGenerating?(confirmation) }
            do {
                try module.generateKey(type.descriptor, label: name, id: id, capabilities: capabilities, in: session)
            } catch InspectorError.operation(_, let code)
                        where code == CKR_GENERAL_ERROR && type.descriptor.isPair &&
                        current.identity.isPicoReader && confirmation != .notRequired {
                throw HSMError.keyPairConfirmationFailed
            }
            return TokenChange(label: name, objectID: hexID(id))
        }
    }

    public func addObject(token: Token, pin: PINInput, source: TokenObjectSource, label: String, objectID: String,
                          connectionIsCurrent: () -> Bool) throws -> TokenChange {
        defer { pin.clear() }
        let name = try normalizedLabel(label)
        let requestedID = try objectIdentifier(objectID)
        let object: PendingObject
        switch source {
        case .certificate(let url):
            let bytes = try MessageSource.file(url).bytes(upTo: 32_768)
            object = .certificate(try CertificateDocument(bytes))
        case .data(let source, let isPrivate):
            object = .data(try source.bytes(upTo: 4096), isPrivate)
        }
        return try withSession(token: token, pin: pin, writing: true, connectionIsCurrent: connectionIsCurrent) {
            module, _, session in
            guard let create = module.api.C_CreateObject else { throw HSMError.unsupported }
            var template: [Attribute] = [.flag(CKA_TOKEN), .text(CKA_LABEL, name)]
            let id: [UInt8]?
            switch object {
            case .certificate(let certificate):
                let certificateID = try module.certificateID(requestedID, document: certificate, in: session)
                id = certificateID
                template += [
                    .number(CKA_CLASS, CKO_CERTIFICATE), .number(CKA_CERTIFICATE_TYPE, CKC_X_509),
                    .flag(CKA_PRIVATE, false), .init(type: CKA_ID, bytes: certificateID),
                    .init(type: CKA_VALUE, bytes: certificate.der),
                    .init(type: CKA_ISSUER, bytes: certificate.issuer),
                    .init(type: CKA_SUBJECT, bytes: certificate.subject),
                    .init(type: CKA_SERIAL_NUMBER, bytes: certificate.serial)
                ]
            case .data(let bytes, let isPrivate):
                id = nil
                guard try module.storedObjects(in: session, matching: [
                    .number(CKA_CLASS, CKO_DATA), .text(CKA_LABEL, name)
                ]).isEmpty else { throw HSMError.duplicateDataLabel }
                template += [.number(CKA_CLASS, CKO_DATA), .flag(CKA_PRIVATE, isPrivate),
                             .init(type: CKA_VALUE, bytes: Array(bytes))]
            }
            guard connectionIsCurrent() else { throw InspectorError.deviceChanged }
            var handle: CK_OBJECT_HANDLE = 0
            try check(withTemplate(template) { create(session, $0, $1, &handle) }, "Storing the object")
            return TokenChange(label: name, objectID: id.map(hexID))
        }
    }
}

private enum PendingObject {
    case certificate(CertificateDocument)
    case data(Data, Bool)
}

func normalizedLabel(_ label: String) throws -> String {
    let name = label.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !name.isEmpty, name.utf8.count <= 64, !name.contains("\0") else { throw HSMError.invalidLabel }
    return name
}

extension Module {
    func availableID(_ requested: [UInt8], in session: CK_SESSION_HANDLE) throws -> [UInt8] {
        if !requested.isEmpty {
            guard try storedObjects(in: session, matching: [.init(type: CKA_ID, bytes: requested)]).isEmpty else {
                throw HSMError.duplicateID
            }
            return requested
        }
        var random = SystemRandomNumberGenerator()
        for _ in 0..<8 {
            let id = (0..<8).map { _ in UInt8.random(in: 0...255, using: &random) }
            if try storedObjects(in: session, matching: [.init(type: CKA_ID, bytes: id)]).isEmpty { return id }
        }
        throw HSMError.duplicateID
    }

    func generateKey(_ key: KeyDescriptor, label: String, id: [UInt8], capabilities: TokenCapabilities,
                     in session: CK_SESSION_HANDLE) throws {
        var mechanism = CK_MECHANISM(mechanism: key.mechanism, pParameter: nil, ulParameterLen: 0)
        let common: [Attribute] = [
            .flag(CKA_TOKEN), .text(CKA_LABEL, label), .init(type: CKA_ID, bytes: id), .number(CKA_KEY_TYPE, key.type)
        ]
        let protected: [Attribute] = [.flag(CKA_PRIVATE), .flag(CKA_SENSITIVE), .flag(CKA_EXTRACTABLE, false)]
        if let generate = api.C_GenerateKeyPair, key.isPair {
            var publicAttributes = common + [.number(CKA_CLASS, CKO_PUBLIC_KEY)]
            var privateAttributes = common + [.number(CKA_CLASS, CKO_PRIVATE_KEY)] + protected
            if let curve = key.curve {
                publicAttributes.append(.init(type: CKA_EC_PARAMS, bytes: curve))
            } else {
                publicAttributes += [.number(CKA_MODULUS_BITS, key.size),
                                     .init(type: CKA_PUBLIC_EXPONENT, bytes: [1, 0, 1])]
                if capabilities.allows(CKM_RSA_PKCS, flag: CKF_DECRYPT) ||
                    capabilities.allows(CKM_RSA_PKCS_OAEP, flag: CKF_DECRYPT) {
                    publicAttributes.append(.flag(CKA_ENCRYPT))
                    privateAttributes.append(.flag(CKA_DECRYPT))
                }
            }
            if SignatureAlgorithm.allCases.contains(where: { $0.allows(key.type) &&
                capabilities.allows($0.mechanism, flag: CKF_SIGN) }) {
                publicAttributes.append(.flag(CKA_VERIFY))
                privateAttributes.append(.flag(CKA_SIGN))
            }
            if [CKK_EC, CKK_EC_MONTGOMERY].contains(key.type),
               capabilities.allows(CKM_ECDH1_DERIVE, flag: CKF_DERIVE) {
                privateAttributes.append(.flag(CKA_DERIVE))
            }
            var publicKey: CK_OBJECT_HANDLE = 0
            var privateKey: CK_OBJECT_HANDLE = 0
            let result = withTemplate(publicAttributes) { pub, publicCount in
                withTemplate(privateAttributes) { priv, privateCount in
                    generate(session, &mechanism, pub, publicCount, priv, privateCount, &publicKey, &privateKey)
                }
            }
            try check(result, "Generating the key pair")
        } else if let generate = api.C_GenerateKey, !key.isPair {
            var template = common + protected + [.number(CKA_CLASS, CKO_SECRET_KEY), .number(CKA_VALUE_LEN, key.size)]
            if key.type == CKK_AES {
                template += [.flag(CKA_ENCRYPT), .flag(CKA_DECRYPT)]
            }
            if SignatureAlgorithm.allCases.contains(where: { $0.allows(key.type) &&
                capabilities.allows($0.mechanism, flag: CKF_SIGN) }) {
                template += [.flag(CKA_SIGN), .flag(CKA_VERIFY)]
            }
            var handle: CK_OBJECT_HANDLE = 0
            try check(withTemplate(template) { generate(session, &mechanism, $0, $1, &handle) },
                      "Generating the secret key")
        } else {
            throw HSMError.unsupported
        }
    }

    fileprivate func certificateID(_ requested: [UInt8], document: CertificateDocument,
                                  in session: CK_SESSION_HANDLE) throws -> [UInt8] {
        let inventory = try entries(in: session)
        let selectedID = requested.isEmpty ? nil : hexID(requested)
        let publicKeys = inventory.filter { $0.kind == .publicKey && !$0.objectID.isEmpty }
        let matching = publicKeys.filter { $0.publicKey?.subjectPublicKeyInfo == document.publicKey }
        let matchingIDs = Set(matching.map(\.objectID))
        let chosen = selectedID ?? (matchingIDs.count == 1 ? matchingIDs.first : nil)
        guard let chosen else { return try availableID([], in: session) }
        if inventory.contains(where: { $0.kind == .certificate && $0.objectID == chosen }) {
            throw HSMError.duplicateID
        }
        let keysWithID = publicKeys.filter { $0.objectID == chosen }
        if keysWithID.isEmpty { return try availableID(requested, in: session) }
        guard keysWithID.count == 1, matchingIDs.contains(chosen) else { throw HSMError.certificateMismatch }
        return try objectIdentifier(chosen)
    }
}

private struct CertificateDocument {
    let der: [UInt8]
    let serial: [UInt8]
    let issuer: [UInt8]
    let subject: [UInt8]
    let publicKey: [UInt8]

    init(_ input: Data) throws {
        let decoded = PEM.decode(input, label: "CERTIFICATE") ?? input
        guard SecCertificateCreateWithData(nil, decoded as CFData) != nil else { throw HSMError.invalidCertificate }
        der = Array(decoded)
        var outer = der[...]
        guard var certificate = DER.read(tag: 0x30, from: &outer), outer.isEmpty,
              var fields = DER.read(tag: 0x30, from: &certificate) else { throw HSMError.invalidCertificate }
        if fields.first == 0xA0 { _ = DER.read(tag: 0xA0, from: &fields) }
        guard let serial = DER.readEncoded(tag: 0x02, from: &fields),
              DER.read(tag: 0x30, from: &fields) != nil,
              let issuer = DER.readEncoded(tag: 0x30, from: &fields),
              DER.read(tag: 0x30, from: &fields) != nil,
              let subject = DER.readEncoded(tag: 0x30, from: &fields),
              let publicKey = DER.readEncoded(tag: 0x30, from: &fields) else { throw HSMError.invalidCertificate }
        self.serial = serial
        self.issuer = issuer
        self.subject = subject
        self.publicKey = publicKey
    }
}

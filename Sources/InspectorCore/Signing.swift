import CryptoKit
import Cryptoki
import Darwin
import Foundation

public enum MessageSource: Sendable {
    case text(String)
    case file(URL)

    func bytes(upTo limit: Int) throws -> Data {
        var output = Data()
        try read { chunk in
            guard chunk.count <= limit - output.count else { throw HSMError.inputTooLarge(limit) }
            output.append(chunk)
        }
        return output
    }

    func digest<H: HashFunction>(_ type: H.Type) throws -> Data {
        var hash = H()
        try read { hash.update(data: $0) }
        return Data(hash.finalize())
    }

    private func read(_ body: (Data) throws -> Void) throws {
        switch self {
        case .text(let text):
            try body(Data(text.utf8))
        case .file(let url):
            guard try url.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true else {
                throw CocoaError(.fileReadUnknown)
            }
            let file = try FileHandle(forReadingFrom: url)
            defer { try? file.close() }
            var before = stat()
            guard fstat(file.fileDescriptor, &before) == 0, before.st_mode & S_IFMT == S_IFREG else {
                throw CocoaError(.fileReadUnknown)
            }
            var bytesRead: Int64 = 0
            while let chunk = try file.read(upToCount: 1_048_576), !chunk.isEmpty {
                bytesRead += Int64(chunk.count)
                try body(chunk)
            }
            var after = stat()
            guard stat(url.path, &after) == 0, before.st_dev == after.st_dev, before.st_ino == after.st_ino,
                  bytesRead == before.st_size, before.st_size == after.st_size,
                  before.st_mtimespec.tv_sec == after.st_mtimespec.tv_sec,
                  before.st_mtimespec.tv_nsec == after.st_mtimespec.tv_nsec else {
                throw HSMError.inputChanged
            }
        }
    }
}

public enum SigningInput: Sendable {
    case message(MessageSource)
    case certificateRequest(commonName: String)
}

public struct SigningOutput: Sendable {
    public let data: Data
    public let copyText: String
    public let pathExtension: String
}

public enum BOOTSELConfirmation: Equatable, Sendable {
    case required
    case notRequired
    case unknown

    // Bit in the high byte of the Pico HSM device options.
    static let optionMask: UInt8 = 0x01

    init(selectReply: CardReply) {
        var response = selectReply.data[...]
        guard selectReply.status == 0x9000,
              var fields = DER.read(tag: 0x62, from: &response), response.isEmpty else {
            self = .unknown
            return
        }
        while let tag = fields.first, let value = DER.read(tag: tag, from: &fields) {
            if tag == 0x85, value.count == 5, value[value.startIndex + 2] == 0xFF {
                // The SELECT response returns the Pico HSM device options in big-endian order.
                self = value[value.startIndex] & Self.optionMask != 0 ? .required : .notRequired
                return
            }
        }
        self = .unknown
    }

    static func read(from identity: TokenIdentity) -> Self {
        guard identity.isHSM, !identity.reader.isEmpty else { return .unknown }
        return (try? PCSCConnection.withCard(reader: identity.reader, exclusive: false) { transmit in
            try Self(selectReply: transmit(SetupProtocol.select))
        }) ?? .unknown
    }
}

extension OpenSC {
    public func sign(token: Token, pin: PINInput, key: InventoryEntry, algorithm: SignatureAlgorithm,
                     input: SigningInput, onSigning: ((BOOTSELConfirmation) -> Void)? = nil,
                     connectionIsCurrent: () -> Bool) throws -> SigningOutput {
        defer { pin.clear() }
        // Read the file and hash it before opening the authenticated session.
        let prepared: Data?
        let commonName: [UInt8]?
        switch input {
        case .message(let source):
            prepared = try algorithm.prepare(source)
            commonName = nil
        case .certificateRequest(let name):
            let name = name.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !name.isEmpty, name.utf8.count <= 64, !name.contains("\0") else {
                throw HSMError.invalidCommonName
            }
            guard algorithm.supportsCertificateRequest else { throw HSMError.unsupported }
            prepared = nil
            commonName = Array(name.utf8)
        }

        guard connectionIsCurrent() else { throw InspectorError.deviceChanged }
        // Read the policy before opening a PKCS#11 session so PC/SC never interrupts a login.
        let confirmation: BOOTSELConfirmation = onSigning == nil ? .unknown : .read(from: token.identity)
        return try withSession(token: token, pin: pin, writing: false, connectionIsCurrent: connectionIsCurrent) {
            module, current, session in
            let capabilities = try module.capabilities(at: current.slot)
            guard capabilities.signingAlgorithms(for: key).contains(algorithm) else { throw HSMError.unsupported }
            let handle = try module.resolveKey(key, in: session)
            if try module.optionalAttribute(CKA_ALWAYS_AUTHENTICATE, of: handle, in: session)?.first == 1 {
                throw HSMError.perUsePINRequired
            }
            var signatureInput = prepared
            var requestBody: [UInt8]?
            var requestAlgorithm: [UInt8]?
            if let commonName {
                let entries = try module.entries(in: session)
                guard let spki = key.publicKeyDetails(in: entries)?.subjectPublicKeyInfo else {
                    throw HSMError.missingPublicKey
                }
                let body = CSR.requestInfo(commonName: commonName, subjectPublicKeyInfo: spki)
                requestBody = body
                requestAlgorithm = try algorithm.requestAlgorithm(publicKey: spki)
                signatureInput = algorithm.prepare(Data(body))
            }
            guard let signatureInput, connectionIsCurrent() else { throw InspectorError.deviceChanged }
            let signature = try module.sign(signatureInput, using: algorithm, key: handle, in: session) {
                guard connectionIsCurrent() else { throw InspectorError.deviceChanged }
                onSigning?(confirmation)
            }
            guard connectionIsCurrent() else { throw InspectorError.deviceChanged }
            if let body = requestBody, let identifier = requestAlgorithm {
                let request = CSR.assemble(body, algorithm: identifier, signature: signature)
                let pem = PEM.encode(request, label: "CERTIFICATE REQUEST")
                return SigningOutput(data: Data(pem.utf8), copyText: pem, pathExtension: "csr")
            }
            return SigningOutput(data: signature, copyText: signature.base64EncodedString(), pathExtension: "sig")
        }
    }

    public func verify(token: Token, pin: PINInput? = nil, key: InventoryEntry, algorithm: SignatureAlgorithm, message: MessageSource,
                       signatureFile: URL, connectionIsCurrent: () -> Bool) throws -> Bool {
        defer { pin?.clear() }
        let signature = try MessageSource.file(signatureFile).bytes(upTo: 4096)
        return try verify(token: token, pin: pin, key: key, algorithm: algorithm, message: message,
                          signature: signature, connectionIsCurrent: connectionIsCurrent)
    }

    public func verify(token: Token, pin: PINInput? = nil, key: InventoryEntry, algorithm: SignatureAlgorithm, message: MessageSource,
                       signature: Data, connectionIsCurrent: () -> Bool) throws -> Bool {
        defer { pin?.clear() }
        guard !signature.isEmpty, signature.count <= 4096 else { throw HSMError.invalidSignature }
        let message = try algorithm.prepare(message)
        return try withSession(token: token, pin: pin, writing: false, connectionIsCurrent: connectionIsCurrent) {
            module, current, session in
            guard try module.capabilities(at: current.slot).verificationAlgorithms(for: key).contains(algorithm) else {
                throw HSMError.unsupported
            }
            let handle = try module.resolveKey(key, in: session)
            let signature = try module.verificationSignature(signature, algorithm: algorithm, key: handle, in: session)
            guard connectionIsCurrent() else { throw InspectorError.deviceChanged }
            let valid = try module.verify(message, signature: signature, using: algorithm, key: handle, in: session)
            guard connectionIsCurrent() else { throw InspectorError.deviceChanged }
            return valid
        }
    }
}

extension SignatureAlgorithm {
    private enum Hash {
        case sha256, sha384, sha512

        var length: UInt {
            switch self {
            case .sha256: 32
            case .sha384: 48
            case .sha512: 64
            }
        }

        var mechanism: UInt {
            switch self {
            case .sha256: CKM_SHA256
            case .sha384: CKM_SHA384
            case .sha512: CKM_SHA512
            }
        }

        var mask: UInt {
            switch self {
            case .sha256: CKG_MGF1_SHA256
            case .sha384: CKG_MGF1_SHA384
            case .sha512: CKG_MGF1_SHA512
            }
        }

        var digestInfo: [UInt8] {
            let oidByte: UInt8
            switch self {
            case .sha256: oidByte = 1
            case .sha384: oidByte = 2
            case .sha512: oidByte = 3
            }
            return [0x30, UInt8(17 + length), 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
                    0x65, 0x03, 0x04, 0x02, oidByte, 0x05, 0x00, 0x04, UInt8(length)]
        }
    }

    private var hash: Hash? {
        switch self {
        case .ec256, .rsa256, .pss256: .sha256
        case .ec384, .rsa384, .pss384: .sha384
        case .ec512, .rsa512, .pss512: .sha512
        default: nil
        }
    }

    func prepare(_ source: MessageSource) throws -> Data {
        guard let hash else { return try source.bytes(upTo: 16 * 1024 * 1024) }
        let bytes: Data
        switch hash {
        case .sha256: bytes = try source.digest(SHA256.self)
        case .sha384: bytes = try source.digest(SHA384.self)
        case .sha512: bytes = try source.digest(SHA512.self)
        }
        return mechanism == CKM_RSA_PKCS ? Data(hash.digestInfo) + bytes : bytes
    }

    func prepare(_ data: Data) -> Data {
        guard let hash else { return data }
        let bytes: Data
        switch hash {
        case .sha256: bytes = Data(SHA256.hash(data: data))
        case .sha384: bytes = Data(SHA384.hash(data: data))
        case .sha512: bytes = Data(SHA512.hash(data: data))
        }
        return mechanism == CKM_RSA_PKCS ? Data(hash.digestInfo) + bytes : bytes
    }

    func withMechanism<T>(_ body: (UnsafeMutablePointer<CK_MECHANISM>) -> T) -> T {
        var value = CK_MECHANISM(mechanism: mechanism, pParameter: nil, ulParameterLen: 0)
        if mechanism == CKM_RSA_PKCS_PSS, let hash {
            var params = CK_RSA_PKCS_PSS_PARAMS(hashAlg: hash.mechanism, mgf: hash.mask, sLen: hash.length)
            return withUnsafeMutablePointer(to: &params) { pointer in
                value.pParameter = UnsafeMutableRawPointer(pointer)
                value.ulParameterLen = UInt(MemoryLayout<CK_RSA_PKCS_PSS_PARAMS>.size)
                return body(&value)
            }
        }
        return body(&value)
    }

    fileprivate func requestAlgorithm(publicKey: [UInt8]) throws -> [UInt8] {
        if mechanism == CKM_EDDSA {
            var input = publicKey[...]
            guard var sequence = DER.read(tag: 0x30, from: &input),
                  let identifier = DER.readEncoded(tag: 0x30, from: &sequence),
                  [[0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70],
                   [0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x71]].contains(identifier) else {
                throw HSMError.unsupported
            }
            return identifier
        }
        switch self {
        case .rsa256, .rsa384, .rsa512:
            let last: UInt8 = self == .rsa256 ? 11 : self == .rsa384 ? 12 : 13
            return [0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, last, 0x05, 0x00]
        case .ec256, .ec384, .ec512:
            let last: UInt8 = self == .ec256 ? 2 : self == .ec384 ? 3 : 4
            return [0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, last]
        default:
            throw HSMError.unsupported
        }
    }
}

extension Module {
    func resolveKey(_ entry: InventoryEntry, in session: CK_SESSION_HANDLE) throws -> CK_OBJECT_HANDLE {
        let objectClass: CK_OBJECT_CLASS
        switch entry.kind {
        case .privateKey: objectClass = CKO_PRIVATE_KEY
        case .publicKey: objectClass = CKO_PUBLIC_KEY
        case .secretKey: objectClass = CKO_SECRET_KEY
        default: throw HSMError.keyUnavailable
        }
        let id = try objectIdentifier(entry.objectID)
        var template = [Attribute.number(CKA_CLASS, objectClass)]
        if !id.isEmpty {
            template.append(.init(type: CKA_ID, bytes: id))
        } else if !entry.label.isEmpty {
            template.append(.text(CKA_LABEL, entry.label))
        } else {
            throw HSMError.keyUnavailable
        }
        let candidates = try storedObjects(in: session, matching: template)
        guard candidates.count == 1, let handle = candidates.first,
              try scalar(CKA_KEY_TYPE, of: handle, in: session) == entry.keyType else {
            throw HSMError.keyUnavailable
        }
        return handle
    }

    func sign(_ input: Data, using algorithm: SignatureAlgorithm, key: CK_OBJECT_HANDLE,
              in session: CK_SESSION_HANDLE, onSigning: () throws -> Void) throws -> Data {
        guard let start = api.C_SignInit, let sign = api.C_Sign else { throw HSMError.unsupported }
        try check(algorithm.withMechanism { start(session, $0, key) }, "Starting signature")
        var data = input.isEmpty ? [UInt8(0)] : Array(input)
        var result = [UInt8](repeating: 0, count: 4096)
        var count = UInt(result.count)
        try onSigning()
        try check(data.withUnsafeMutableBufferPointer { bytes in
            result.withUnsafeMutableBufferPointer {
                sign(session, bytes.baseAddress, UInt(input.count), $0.baseAddress, &count)
            }
        }, "Signing on the token")
        guard count > 0, count <= result.count else { throw InspectorError.invalidResponse }
        let signature = result.prefix(Int(count))
        if algorithm.mechanism == CKM_ECDSA {
            guard signature.count.isMultiple(of: 2) else { throw HSMError.invalidSignature }
            let middle = signature.count / 2
            let r = signature.prefix(middle).drop(while: { $0 == 0 })
            let s = signature.suffix(middle).drop(while: { $0 == 0 })
            guard !r.isEmpty, !s.isEmpty else { throw HSMError.invalidSignature }
            return Data(DER.element(tag: 0x30, contents: DER.positiveInteger(r) + DER.positiveInteger(s)))
        }
        return Data(signature)
    }

    func verificationSignature(_ signature: Data, algorithm: SignatureAlgorithm, key: CK_OBJECT_HANDLE,
                               in session: CK_SESSION_HANDLE) throws -> Data {
        guard algorithm.mechanism == CKM_ECDSA else { return signature }
        let curve = try attribute(CKA_EC_PARAMS, of: key, in: session)
        if let curve, let descriptor = KeyType.allCases.map(\.descriptor).first(where: { $0.curve == curve }) {
            return try Self.rawECDSA(signature, width: Int(descriptor.size + 7) / 8)
        }
        guard let point = try attribute(CKA_EC_POINT, of: key, in: session) else { throw HSMError.unsupported }
        var input = point[...]
        guard let value = DER.read(tag: 4, from: &input), input.isEmpty,
              value.first == 4, value.count > 1, (value.count - 1).isMultiple(of: 2) else {
            throw HSMError.unsupported
        }
        return try Self.rawECDSA(signature, width: (value.count - 1) / 2)
    }

    private static func rawECDSA(_ signature: Data, width: Int) throws -> Data {
        var input = Array(signature)[...]
        guard var ints = DER.read(tag: 0x30, from: &input), input.isEmpty,
              let first = DER.read(tag: 2, from: &ints), let second = DER.read(tag: 2, from: &ints),
              ints.isEmpty else { throw HSMError.invalidSignature }
        var raw = Data()
        for integer in [first, second] {
            guard let first = integer.first, first < 128 else { throw HSMError.invalidSignature }
            let unsigned = integer.drop(while: { $0 == 0 })
            guard !unsigned.isEmpty, unsigned.count <= width, integer.count - unsigned.count <= 1,
                  integer.first != 0 || unsigned.first.map({ $0 >= 128 }) == true else {
                throw HSMError.invalidSignature
            }
            raw.append(contentsOf: repeatElement(0, count: width - unsigned.count))
            raw.append(contentsOf: unsigned)
        }
        return raw
    }

    func verify(_ input: Data, signature: Data, using algorithm: SignatureAlgorithm,
                key: CK_OBJECT_HANDLE, in session: CK_SESSION_HANDLE) throws -> Bool {
        guard let start = api.C_VerifyInit, let verify = api.C_Verify else { throw HSMError.unsupported }
        try check(algorithm.withMechanism { start(session, $0, key) }, "Starting verification")
        var data = input.isEmpty ? [UInt8(0)] : Array(input)
        var bytes = Array(signature)
        let result = data.withUnsafeMutableBufferPointer { inputBuffer in
            bytes.withUnsafeMutableBufferPointer {
                verify(session, inputBuffer.baseAddress, UInt(input.count), $0.baseAddress, UInt($0.count))
            }
        }
        if result == CKR_SIGNATURE_INVALID || result == CKR_SIGNATURE_LEN_RANGE { return false }
        try check(result, "Verifying the signature")
        return true
    }
}

private enum CSR {
    static func requestInfo(commonName: [UInt8], subjectPublicKeyInfo: [UInt8]) -> [UInt8] {
        let value = DER.element(tag: 0x0C, contents: commonName)
        let attribute = DER.element(tag: 0x30, contents: [0x06, 0x03, 0x55, 0x04, 0x03] + value)
        let name = DER.element(tag: 0x30, contents: DER.element(tag: 0x31, contents: attribute))
        return DER.element(tag: 0x30, contents: [0x02, 0x01, 0x00] + name + subjectPublicKeyInfo + [0xA0, 0x00])
    }

    static func assemble(_ request: [UInt8], algorithm: [UInt8], signature: Data) -> Data {
        let bits = DER.element(tag: 0x03, contents: [0] + signature)
        return Data(DER.element(tag: 0x30, contents: request + algorithm + bits))
    }
}

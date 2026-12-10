import Foundation
import XCTest
@testable import InspectorCore

final class ManagementTests: XCTestCase {
    func testBOOTSELConfirmationFromSelectResponse() {
        func reply(_ options: [UInt8]) -> CardReply {
            CardReply(data: DER.element(tag: 0x62, contents: [
                0x81, 0x02, 0x00, 0x00
            ] + DER.element(tag: 0x85, contents: options)), status: 0x9000)
        }
        XCTAssertEqual(BOOTSELConfirmation(selectReply: reply([0x01, 0x01, 0xFF, 6, 6])), .required)
        XCTAssertEqual(BOOTSELConfirmation(selectReply: reply([0x00, 0x01, 0xFF, 6, 6])), .notRequired)
        XCTAssertEqual(BOOTSELConfirmation(selectReply: reply([0x00, 0x01])), .unknown)
        XCTAssertEqual(BOOTSELConfirmation(selectReply: reply([0x01, 0x01, 0x00, 6, 6])), .unknown)
    }

    func testLiveBOOTSELConfirmationWithoutPIN() throws {
        guard ProcessInfo.processInfo.environment["PICO_LIVE_BOOTSEL_CHECK"] == "1" else {
            throw XCTSkip("Set PICO_LIVE_BOOTSEL_CHECK=1 with a Pico HSM configured for BOOTSEL confirmation.")
        }
        let tokens = try OpenSC().tokens().filter { $0.identity.isHSM }
        XCTAssertEqual(tokens.count, 1)
        let token = try XCTUnwrap(tokens.first)
        XCTAssertEqual(BOOTSELConfirmation.read(from: token.identity), .required)
    }

    func testWithDisposableToken() throws {
        guard let module = ProcessInfo.processInfo.environment["PICO_TEST_PKCS11_MODULE"],
              ProcessInfo.processInfo.environment["SOFTHSM2_CONF"] != nil else {
            throw XCTSkip("Set PICO_TEST_PKCS11_MODULE and SOFTHSM2_CONF for a disposable SoftHSM token.")
        }
        let service = OpenSC(paths: [module])
        let token = try XCTUnwrap(service.tokens().first { $0.identity.label == "Inspector disposable test" })
        let suffix = UUID().uuidString.prefix(8)
        let firstInventory = try service.readInventory(token: token) { true }
        XCTAssertTrue(firstInventory.capabilities.keyTypes.contains(.rsa2048))
        XCTAssertTrue(firstInventory.capabilities.keyTypes.contains(.p256))

        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let file = root.appendingPathComponent("message")
        try Data(repeating: 0x4D, count: 1_049_600).write(to: file)
        let message = MessageSource.file(file)

        for (type, algorithm) in [(KeyType.rsa2048, SignatureAlgorithm.rsa256), (.p256, .ec256)] {
            var generationNotifications: [BOOTSELConfirmation] = []
            let change = try service.createKey(token: token, pin: PINInput("123456"), type: type,
                                               label: "\(type.rawValue) \(suffix)", objectID: "",
                                               onGenerating: { generationNotifications.append($0) }) { true }
            XCTAssertEqual(generationNotifications, [.unknown])
            let id = try XCTUnwrap(change.objectID)
            XCTAssertThrowsError(try service.createKey(token: token, pin: PINInput("123456"), type: type,
                                                       label: "Duplicate", objectID: id) { true }) {
                guard case HSMError.duplicateID = $0 else { return XCTFail("\($0)") }
            }
            let inventory = try service.readInventory(token: token, pin: PINInput("123456")) { true }
            let privateKey = try XCTUnwrap(inventory.entries.first { $0.kind == .privateKey && $0.objectID == id })
            let publicKey = try XCTUnwrap(inventory.entries.first { $0.kind == .publicKey && $0.objectID == id })
            XCTAssertTrue(inventory.capabilities.signingAlgorithms(for: privateKey).contains(algorithm))
            var notifications: [BOOTSELConfirmation] = []
            let signature = try service.sign(token: token, pin: PINInput("123456"), key: privateKey,
                                             algorithm: algorithm, input: .message(message),
                                             onSigning: { notifications.append($0) }) { true }
            XCTAssertEqual(notifications, [.unknown])
            XCTAssertTrue(try service.verify(token: token, key: publicKey, algorithm: algorithm,
                                             message: message, signature: signature.data) { true })
            XCTAssertFalse(try service.verify(token: token, key: publicKey, algorithm: algorithm,
                                              message: .text("different input"), signature: signature.data) { true })
            let keyFile = root.appendingPathComponent("public.pem")
            let signatureFile = root.appendingPathComponent("message.sig")
            try Data(XCTUnwrap(publicKey.publicKey?.pem).utf8).write(to: keyFile)
            try signature.data.write(to: signatureFile)
            try openssl(["dgst", "-sha256", "-verify", keyFile.path, "-signature", signatureFile.path, file.path])
            if type == .rsa2048 {
                let pss = try service.sign(token: token, pin: PINInput("123456"), key: privateKey,
                                           algorithm: .pss256, input: .message(.text("PSS verification"))) { true }
                XCTAssertTrue(try service.verify(token: token, key: publicKey, algorithm: .pss256,
                                                 message: .text("PSS verification"), signature: pss.data) { true })
            }
            let csr = try service.sign(token: token, pin: PINInput("123456"), key: privateKey,
                                       algorithm: algorithm, input: .certificateRequest(commonName: "test.invalid")) { true }
            let csrFile = root.appendingPathComponent("request.csr")
            try csr.data.write(to: csrFile)
            try openssl(["req", "-in", csrFile.path, "-verify", "-noout"])
        }

        for (type, algorithm) in [(KeyType.aes256, SignatureAlgorithm.cmac), (.hmac256, .hmac256)] {
            guard firstInventory.capabilities.keyTypes.contains(type) else { continue }
            let change = try service.createKey(token: token, pin: PINInput("123456"), type: type,
                                               label: "\(type.rawValue) \(suffix)", objectID: "") { true }
            let inventory = try service.readInventory(token: token, pin: PINInput("123456")) { true }
            let key = try XCTUnwrap(inventory.entries.first { $0.kind == .secretKey && $0.objectID == change.objectID })
            guard inventory.capabilities.signingAlgorithms(for: key).contains(algorithm) else { continue }
            let output = try service.sign(token: token, pin: PINInput("123456"), key: key,
                                          algorithm: algorithm, input: .message(.text("Test message"))) { true }
            XCTAssertEqual(output.data.count, type == .aes256 ? 16 : 32)
        }

        if firstInventory.capabilities.keyTypes.contains(.ed25519) {
            let change = try service.createKey(token: token, pin: PINInput("123456"), type: .ed25519,
                                               label: "Ed25519 \(suffix)", objectID: "") { true }
            let inventory = try service.readInventory(token: token, pin: PINInput("123456")) { true }
            let privateKey = try XCTUnwrap(inventory.entries.first { $0.kind == .privateKey && $0.objectID == change.objectID })
            let publicKey = try XCTUnwrap(inventory.entries.first { $0.kind == .publicKey && $0.objectID == change.objectID })
            let source = MessageSource.text("Ed25519 test message")
            let signature = try service.sign(token: token, pin: PINInput("123456"), key: privateKey,
                                             algorithm: .eddsa, input: .message(source)) { true }
            XCTAssertEqual(signature.data.count, 64)
            XCTAssertTrue(try service.verify(token: token, key: publicKey, algorithm: .eddsa,
                                             message: source, signature: signature.data) { true })
        }

        let label = "Test Data \(suffix)"
        _ = try service.addObject(token: token, pin: PINInput("123456"), source: .data(.text("hello"), isPrivate: true),
                                  label: label, objectID: "") { true }
        XCTAssertThrowsError(try service.addObject(token: token, pin: PINInput("123456"),
                                                   source: .data(.text("duplicate"), isPrivate: true),
                                                   label: label, objectID: "") { true }) {
            guard case HSMError.duplicateDataLabel = $0 else { return XCTFail("\($0)") }
        }
        let publicLabel = "Binary Data \(suffix)"
        let binary = Data([0x00, 0x01, 0xFE, 0xFF])
        let binaryFile = root.appendingPathComponent("binary-data")
        try binary.write(to: binaryFile)
        _ = try service.addObject(token: token, pin: PINInput("123456"),
                                  source: .data(.file(binaryFile), isPrivate: false), label: publicLabel, objectID: "") { true }
        let publicInventory = try service.readInventory(token: token) { true }
        XCTAssertFalse(publicInventory.entries.contains { $0.kind == .data && $0.label == label })
        let publicData = try XCTUnwrap(publicInventory.entries.first { $0.kind == .data && $0.label == publicLabel })
        XCTAssertFalse(publicData.dataContentsRequirePIN)
        XCTAssertEqual(try service.readDataObject(token: token, entry: publicData) { true }, binary)

        let certFile = root.appendingPathComponent("cert.pem")
        let caKeyFile = root.appendingPathComponent("temporary-software-key.pem")
        try openssl(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=test.invalid", "-days", "1",
                     "-keyout", caKeyFile.path, "-out", certFile.path])
        let cert = try service.addObject(token: token, pin: PINInput("123456"), source: .certificate(certFile),
                                         label: "Test Certificate \(suffix)", objectID: "") { true }
        let refreshed = try service.readInventory(token: token, pin: PINInput("123456")) { true }
        let protectedData = try XCTUnwrap(refreshed.entries.first { $0.kind == .data && $0.label == label })
        XCTAssertTrue(protectedData.dataContentsRequirePIN)
        XCTAssertThrowsError(try service.readDataObject(token: token, entry: protectedData) { true }) {
            guard case DataObjectError.authenticationRequired = $0 else { return XCTFail("\($0)") }
        }
        XCTAssertEqual(try service.readDataObject(token: token, pin: PINInput("123456"), entry: protectedData) { true },
                       Data("hello".utf8))
        XCTAssertTrue(refreshed.entries.contains { $0.kind == .certificate && $0.objectID == cert.objectID })

        let sameLabel = "Deletion test \(suffix)"
        let selected = try service.createKey(token: token, pin: PINInput("123456"), type: .p256,
                                             label: sameLabel, objectID: "") { true }
        let neighbor = try service.createKey(token: token, pin: PINInput("123456"), type: .p256,
                                             label: sameLabel, objectID: "") { true }
        let afterGeneration = try service.readInventory(token: token, pin: PINInput("123456")) { true }
        let entry = try XCTUnwrap(afterGeneration.entries.first { $0.kind == .privateKey && $0.objectID == selected.objectID })
        let target = try XCTUnwrap(KeyDeletion(entry: entry, inventory: afterGeneration.entries))
        try service.deleteKey(token: token, pin: PINInput("123456"), confirmed: target) { true }
        let afterDeletion = try service.readInventory(token: token, pin: PINInput("123456")) { true }
        XCTAssertFalse(afterDeletion.entries.contains { $0.kind == .privateKey && $0.objectID == selected.objectID })
        XCTAssertTrue(afterDeletion.entries.contains { $0.kind == .privateKey && $0.objectID == neighbor.objectID })
        XCTAssertTrue(afterDeletion.entries.contains { $0.kind == .certificate && $0.objectID == cert.objectID })
        XCTAssertTrue(afterDeletion.entries.contains { $0.kind == .data && $0.label == label })
        XCTAssertThrowsError(try service.deleteKey(token: token, pin: PINInput("123456"), confirmed: target) { true }) {
            guard case KeyDeletionError.keyChanged = $0 else { return XCTFail("\($0)") }
        }

        try service.deleteDataObject(token: token, pin: PINInput("123456"), confirmed: protectedData) { true }
        let afterDataDeletion = try service.readInventory(token: token, pin: PINInput("123456")) { true }
        XCTAssertFalse(afterDataDeletion.entries.contains { $0.kind == .data && $0.label == label })
        XCTAssertEqual(try service.readDataObject(token: token, entry: publicData) { true }, binary)
        XCTAssertTrue(afterDataDeletion.entries.contains { $0.kind == .privateKey && $0.objectID == neighbor.objectID })
        XCTAssertThrowsError(try service.deleteDataObject(token: token, pin: PINInput("123456"),
                                                          confirmed: protectedData) { true }) {
            guard case DataObjectError.unavailable = $0 else { return XCTFail("\($0)") }
        }
        try service.deleteDataObject(token: token, pin: PINInput("123456"), confirmed: publicData) { true }
        let afterPublicDeletion = try service.readInventory(token: token) { true }
        XCTAssertFalse(afterPublicDeletion.entries.contains { $0.kind == .data && $0.label == publicLabel })

        let keyToRename = try XCTUnwrap(afterDataDeletion.entries.first { $0.kind == .privateKey && $0.objectID == neighbor.objectID })
        let renamedLabel = "Persistent signing key \(suffix)"
        try service.renameKey(token: token, pin: PINInput("123456"), entry: keyToRename, name: renamedLabel) { true }
        let afterRename = try service.readInventory(token: token, pin: PINInput("123456")) { true }
        XCTAssertEqual(afterRename.entries.first { $0.kind == .privateKey && $0.objectID == neighbor.objectID }?.label, renamedLabel)
        XCTAssertThrowsError(try service.renameKey(token: token, pin: PINInput("123456"), entry: keyToRename, name: "Stale") { true })

        if let secret = afterDeletion.entries.first(where: { $0.kind == .secretKey && $0.label.hasSuffix(suffix) }) {
            let target = try XCTUnwrap(KeyDeletion(entry: secret, inventory: afterDeletion.entries))
            try service.deleteKey(token: token, pin: PINInput("123456"), confirmed: target) { true }
            let inventory = try service.readInventory(token: token, pin: PINInput("123456")) { true }
            XCTAssertFalse(inventory.entries.contains { $0.kind == .secretKey && $0.objectID == secret.objectID })
        }
    }

    private func openssl(_ arguments: [String]) throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
        process.arguments = arguments
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
        process.waitUntilExit()
        XCTAssertEqual(process.terminationStatus, 0, "OpenSSL \(arguments.first ?? "")")
    }
}

import Foundation
import XCTest
@testable import InspectorCore

final class InspectorTests: XCTestCase {
    func testFirmwareFamiliesAndSharedLegacyID() {
        XCTAssertEqual(device(vendor: 0x2E8A, product: 0x10FD).family, .hsm)
        XCTAssertEqual(device(vendor: 0x2E8A, product: 0x10FE).family, .fido)
        XCTAssertEqual(device(vendor: 0x2E8A, product: 0x10FF).family, .openPGP)
        XCTAssertEqual(device(vendor: 0xFEFF, product: 0xFCFD).family, .legacy)
        XCTAssertNil(DeviceFamily(vendor: 0x2E8A, product: 0x0004, productName: "RP2 Boot"))
    }

    func testAutomaticMatchingRequiresUniqueEvidence() {
        let pico = device()
        let otherPico = device(id: 2, serial: "different")
        let match = token()
        let unrelated = token(slot: 2, reader: "Other reader", label: "PIV")
        let otherHSM = token(slot: 3, reader: "Other reader", label: "SmartCard-HSM")
        XCTAssertEqual(TokenMatching.automatic(for: pico, devices: [pico], tokens: [match, unrelated]), match)
        XCTAssertNil(TokenMatching.automatic(for: pico, devices: [pico], tokens: [match, otherHSM]))
        XCTAssertNil(TokenMatching.automatic(for: pico, devices: [pico, otherPico], tokens: [match]))
        let serialMatch = token(slot: 4, serial: pico.serial.lowercased())
        XCTAssertEqual(TokenMatching.automatic(for: pico, devices: [pico, otherPico], tokens: [serialMatch]), serialMatch)
        XCTAssertNil(TokenMatching.revalidate(match, in: [match, token(slot: 2)]))
        XCTAssertNil(TokenMatching.revalidate(match, in: [otherHSM]))
        let legacy = device(vendor: 0xFEFF, product: 0xFCFD)
        XCTAssertEqual(TokenMatching.candidates(for: legacy, tokens: [match, unrelated]), [match])
    }

    func testMissingOpenSCIsDistinctFromEmptyInventory() {
        XCTAssertThrowsError(try OpenSC(paths: []).tokens()) { error in
            guard case InspectorError.openSCMissing = error else { return XCTFail("\(error)") }
        }
    }

    func testReadOnlyInventoryAndPINScenarios() throws {
        let module = try makeFixture()
        defer { try? FileManager.default.removeItem(at: module.deletingLastPathComponent()) }
        let openSC = OpenSC(paths: [module.path])
        let token = try XCTUnwrap(openSC.tokens().first)
        XCTAssertEqual(token.firmware, "6.6")
        XCTAssertEqual(token.identity.serial, "TEST-TOKEN")

        let visible = try openSC.readInventory(token: token) { true }
        XCTAssertEqual(Set(visible.entries.map(\.kind)), [.certificate, .publicKey])
        XCTAssertTrue(visible.entries.allSatisfy { $0.objectID == "012A" })
        let publicEntry = try XCTUnwrap(visible.entries.first { $0.kind == .publicKey })
        let publicKey = try XCTUnwrap(publicEntry.publicKey)
        XCTAssertEqual(publicKey.fields.map(\.value), ["24 bits", "A102CB", "65537"])
        XCTAssertEqual(publicKey.pem, """
            -----BEGIN PUBLIC KEY-----
            MB8wDQYJKoZIhvcNAQEBBQADDgAwCwIEAKECywIDAQAB
            -----END PUBLIC KEY-----\n
            """)

        let protected = try openSC.readInventory(token: token, pin: PINInput("123456")) { true }
        XCTAssertEqual(Set(protected.entries.map(\.kind)), Set(ObjectKind.allCases))
        XCTAssertEqual(protected.entries.first { $0.kind == .secretKey }?.algorithm, "AES")
        XCTAssertEqual(protected.entries.first { $0.kind == .privateKey }?.algorithm, "RSA")
        let privateEntry = try XCTUnwrap(protected.entries.first { $0.kind == .privateKey })
        XCTAssertNil(privateEntry.publicKey)
        XCTAssertNil(privateEntry.publicKeyDetails(in: [privateEntry]))
        XCTAssertNil(privateEntry.publicKeyDetails(in: [privateEntry, publicEntry, publicEntry]))
        XCTAssertEqual(privateEntry.publicKeyDetails(in: protected.entries), publicKey)
        let publicAgain = try openSC.readInventory(token: token) { true }
        XCTAssertEqual(publicAgain.entries.count, 2)

        XCTAssertThrowsError(try openSC.readInventory(token: token, pin: PINInput("000000")) { true }) { error in
            guard case InspectorError.wrongPIN(let state) = error else { return XCTFail("\(error)") }
            XCTAssertEqual(state?.finalTry, true)
        }
        XCTAssertThrowsError(try openSC.readInventory(token: token, pin: PINInput("654321")) { true }) { error in
            guard case InspectorError.lockedPIN = error else { return XCTFail("\(error)") }
        }

        var presenceChecks = 0
        XCTAssertThrowsError(try openSC.readInventory(token: token, pin: PINInput("000000")) {
            presenceChecks += 1
            return presenceChecks < 3
        }) { error in
            guard case InspectorError.deviceChanged = error else { return XCTFail("\(error)") }
        }
        XCTAssertEqual(presenceChecks, 3)

        presenceChecks = 0
        XCTAssertThrowsError(try openSC.readInventory(token: token) {
            presenceChecks += 1
            return presenceChecks < 3
        }) { error in
            guard case InspectorError.deviceChanged = error else { return XCTFail("\(error)") }
        }
    }

    func testLivePicoWithoutPIN() throws {
        guard ProcessInfo.processInfo.environment["PICO_LIVE_CHECK"] == "1" else {
            throw XCTSkip("Set PICO_LIVE_CHECK=1 with a Pico HSM connected to run the live check.")
        }
        let devices = USBRegistry.devices()
        let pico = try XCTUnwrap(devices.first { $0.family == .hsm || $0.family == .legacy })
        let openSC = OpenSC()
        let tokens = try openSC.tokens()
        let hint = tokens.count == 1 ? tokens.first : nil
        if hint?.pinState.initialized != true,
           (try? PicoTokenSetup.inspect(device: pico, devices: devices, token: hint)) != nil {
            throw XCTSkip("The connected Pico HSM needs setup. Run the live setup check for blank tokens.")
        }
        let token = try XCTUnwrap(TokenMatching.automatic(for: pico, devices: devices, tokens: tokens))
        let snapshot = try openSC.readInventory(token: token) { USBRegistry.devices() == devices }
        XCTAssertTrue(snapshot.token.identity.isHSM)
        XCTAssertEqual(snapshot.token.identity, token.identity)
        print("Live Pico HSM: \(snapshot.token.firmware), \(snapshot.entries.count) PIN-free inventory entries")
        let publicEntries = snapshot.entries.filter { $0.kind == .publicKey }
        if !publicEntries.isEmpty {
            for entry in publicEntries {
                let pem = try XCTUnwrap(entry.publicKey?.pem)
                XCTAssertTrue(pem.hasPrefix("-----BEGIN PUBLIC KEY-----\n"))
                if ["RSA", "EC"].contains(entry.algorithm) {
                    XCTAssertFalse(entry.publicKey?.fields.isEmpty ?? true)
                }
            }
            print("Verified \(publicEntries.count) public keys with no PIN submission")
        }
    }

    private func device(id: UInt64 = 1, vendor: UInt16 = 0x2E8A, product: UInt16 = 0x10FD,
                        serial: String = "USB-1234") -> USBDevice {
        USBDevice(id: id, vendor: vendor, product: product, productName: "Pico Key",
                  manufacturer: "", serial: serial)!
    }

    private func token(slot: UInt = 1, reader: String = "Pol Henarejos Pico Key",
                       label: String = "Pico-HSM", serial: String = "TOKEN-1234") -> Token {
        let identity = TokenIdentity(reader: reader, label: label, serial: serial, manufacturer: "", model: "")
        return Token(slot: slot, identity: identity, firmware: "6.6", pinState: PINState(initialized: true),
                     pinMin: 6, pinMax: 15)
    }

    private func makeFixture() throws -> URL {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let module = directory.appendingPathComponent("MockPKCS11.dylib")
        let clang = Process()
        clang.executableURL = URL(fileURLWithPath: "/usr/bin/xcrun")
        clang.arguments = [
            "clang", "-dynamiclib", "-I", root.appendingPathComponent("Sources/Cryptoki/include").path,
            root.appendingPathComponent("Tests/Fixtures/MockPKCS11.c").path, "-o", module.path
        ]
        do {
            try clang.run()
            clang.waitUntilExit()
            guard clang.terminationStatus == 0 else { throw InspectorError.moduleUnavailable }
            return module
        } catch {
            try? FileManager.default.removeItem(at: directory)
            throw error
        }
    }
}

import XCTest
@testable import InspectorCore

final class TokenSetupTests: XCTestCase {
    func testFactorySetupWritesBothPINsOnceAndChecksStatus() throws {
        let card = TestCard()
        let setup = SetupProtocol(transmit: card.send)
        XCTAssertEqual(try setup.eligibleMode(), .newToken)
        try setup.apply(mode: .newToken, officerPIN: PINInput("0123456789aBcDeF"), userPIN: PINInput("testPIN")) { true }
        XCTAssertEqual(card.writes, [[
            0x80, 0x50, 0x00, 0x00, 26,
            0x80, 0x02, 0x01, 0x01, 0x81, 0x07
        ] + Array("testPIN".utf8) + [
            0x82, 0x08, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x91, 0x01, 0x03
        ]])
        XCTAssertTrue(try setup.reportsBOOTSELConfirmation())
        XCTAssertNil(try setup.eligibleMode())
    }

    func testInitializationIsUnconfirmedIfFirmwareIgnoresBOOTSELSetting() {
        let card = TestCard()
        card.ignoresOptions = true
        let setup = SetupProtocol(transmit: card.send)
        XCTAssertThrowsError(try setup.apply(mode: .newToken, officerPIN: PINInput("0123456789ABCDEF"),
                                             userPIN: PINInput("123456")) { true }) {
            guard case PicoSetupError.outcomeUnknown = $0 else { return XCTFail("\($0)") }
        }
        XCTAssertEqual(card.writes.count, 1)
    }

    func testConfiguredAndNonemptyTokensCannotBeInitialized() throws {
        let card = TestCard()
        let setup = SetupProtocol(transmit: card.send)
        card.userStatus = 0x63C3
        card.officerStatus = 0x63CF
        XCTAssertNil(try setup.eligibleMode())
        XCTAssertThrowsError(try setup.apply(mode: .newToken, officerPIN: PINInput("0123456789ABCDEF"),
                                             userPIN: PINInput("123456")) { true })
        XCTAssertTrue(card.writes.isEmpty)

        card.userStatus = 0x6A88
        card.officerStatus = 0x6A88
        card.objects.append(contentsOf: [0xCC, 0x01])
        XCTAssertThrowsError(try setup.eligibleMode()) {
            guard case PicoSetupError.existingObjects = $0 else { return XCTFail("\($0)") }
        }
        XCTAssertThrowsError(try setup.apply(mode: .newToken, officerPIN: PINInput("0123456789ABCDEF"),
                                             userPIN: PINInput("123456")) { true })
        XCTAssertTrue(card.writes.isEmpty)
    }

    func testPartialSetupUsesPINOnlyAndDetectsRetryChanges() throws {
        let card = TestCard()
        card.options = [0x01, 0x01]
        card.officerStatus = 0x63C2
        let setup = SetupProtocol(transmit: card.send)
        let initial = try XCTUnwrap(setup.eligibleMode())
        XCTAssertEqual(initial, .userPIN(officerAttempts: 2))

        card.officerStatus = 0x63C1
        XCTAssertThrowsError(try setup.apply(mode: initial, officerPIN: PINInput("0123456789ABCDEF"),
                                             userPIN: PINInput("123456")) { true }) {
            guard case PicoSetupError.stateChanged = $0 else { return XCTFail("\($0)") }
        }
        XCTAssertTrue(card.writes.isEmpty)

        let current = try XCTUnwrap(setup.eligibleMode())
        try setup.apply(mode: current, officerPIN: PINInput("0123456789ABCDEF"), userPIN: PINInput("654321")) { true }
        XCTAssertEqual(card.writes, [[
            0x00, 0x2C, 0x00, 0x81, 14, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF
        ] + Array("654321".utf8)])
        XCTAssertTrue(try setup.reportsBOOTSELConfirmation())
    }

    func testIncorrectOfficerPINAndUncertainWriteAreNeverRetried() throws {
        let card = TestCard()
        card.officerStatus = 0x63C2
        card.writeStatus = 0x63C1
        let setup = SetupProtocol(transmit: card.send)
        XCTAssertThrowsError(try setup.apply(mode: .userPIN(officerAttempts: 2),
                                             officerPIN: PINInput("0123456789ABCDEF"),
                                             userPIN: PINInput("123456")) { true }) {
            guard case PicoSetupError.officerPINIncorrect(1) = $0 else { return XCTFail("\($0)") }
        }
        XCTAssertEqual(card.writes.count, 1)
        XCTAssertEqual(card.userStatus, 0x6A88)

        card.writes.removeAll()
        card.officerStatus = 0x6A88
        card.failWrite = true
        XCTAssertThrowsError(try setup.apply(mode: .newToken, officerPIN: PINInput("0123456789ABCDEF"),
                                             userPIN: PINInput("123456")) { true }) {
            guard case PicoSetupError.outcomeUnknown = $0 else { return XCTFail("\($0)") }
        }
        XCTAssertEqual(card.writes.count, 1)
    }

    func testChangedConnectionPreventsWriting() {
        let card = TestCard()
        let setup = SetupProtocol(transmit: card.send)
        var checks = 0
        XCTAssertThrowsError(try setup.apply(mode: .newToken, officerPIN: PINInput("0123456789ABCDEF"),
                                             userPIN: PINInput("123456")) {
            checks += 1
            return checks == 1
        })
        XCTAssertTrue(card.writes.isEmpty)
    }

    func testLiveSetupStatusWithoutWriting() throws {
        guard ProcessInfo.processInfo.environment["PICO_LIVE_SETUP_CHECK"] == "1" else {
            throw XCTSkip("Set PICO_LIVE_SETUP_CHECK=1 with a Pico HSM connected.")
        }
        let devices = USBRegistry.devices()
        let pico = try XCTUnwrap(devices.first { $0.family == .hsm })
        let tokens = try OpenSC().tokens()
        let hint = tokens.count == 1 ? tokens.first : TokenMatching.automatic(for: pico, devices: devices, tokens: tokens)
        let setup = try PicoTokenSetup.inspect(device: pico, devices: devices, token: hint)
        print(setup.map { "Live Pico HSM setup action: \($0.mode.title)" } ?? "Live Pico HSM: no setup action required")
        if hint?.pinState.initialized == false { XCTAssertNotNil(setup) }
    }

    func testReinitializationRequiresAuthenticationAndChecksWipe() throws {
        let card = TestCard()
        card.userStatus = 0x63C3
        card.officerStatus = 0x63CF
        card.objects.append(contentsOf: [0xCC, 0x01, 0xCD, 0x02])
        let setup = SetupProtocol(transmit: card.send)
        let user = try XCTUnwrap(try setup.resetAuthorizations().first { $0.credential == .user })

        card.verifyStatus = 0x63C2
        XCTAssertThrowsError(try setup.reset(confirmed: user, currentPIN: PINInput("123456"),
            officerPIN: PINInput("0123456789ABCDEF"), userPIN: PINInput("654321")) { true }) {
            guard case PicoSetupError.resetAuthenticationFailed(2) = $0 else { return XCTFail("\($0)") }
        }
        XCTAssertEqual(card.authentications.count, 1)
        XCTAssertTrue(card.writes.isEmpty)

        card.verifyStatus = 0x9000
        card.wipeObjects = true
        let officer = try XCTUnwrap(try setup.resetAuthorizations().first { $0.credential == .officer })
        try setup.reset(confirmed: officer, currentPIN: PINInput("FEDCBA9876543210"),
            officerPIN: PINInput("0123456789ABCDEF"), userPIN: PINInput("654321")) { true }
        XCTAssertEqual(card.authentications.last, [0x00, 0x20, 0x00, 0x88, 8, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10])
        XCTAssertEqual(card.writes.count, 1)
        XCTAssertEqual(card.writes.first?[1], 0x50)
        XCTAssertEqual(card.options, [0x01, 0x01])
        XCTAssertTrue(try setup.reportsBOOTSELConfirmation())
        XCTAssertEqual(card.objects, [0xC4, 0x00, 0xCC, 0x00])
    }

    func testResetIsUnconfirmedIfTheTokenLeavesBOOTSELDisabled() throws {
        let card = TestCard()
        card.userStatus = 0x63C3
        card.officerStatus = 0x63CF
        card.ignoresOptions = true
        let setup = SetupProtocol(transmit: card.send)
        let user = try XCTUnwrap(try setup.resetAuthorizations().first)
        XCTAssertThrowsError(try setup.reset(confirmed: user, currentPIN: PINInput("123456"),
                                             officerPIN: PINInput("0123456789ABCDEF"), userPIN: PINInput("654321")) { true }) {
            guard case PicoSetupError.resetOutcomeUnknown = $0 else { return XCTFail("\($0)") }
        }
        XCTAssertEqual(card.writes.count, 1)
    }

    func testIncompleteWipeIsUnconfirmedAndIsNeverRetried() throws {
        let card = TestCard()
        card.userStatus = 0x63C3
        card.officerStatus = 0x63CF
        card.objects.append(contentsOf: [0xCC, 0x01])
        let setup = SetupProtocol(transmit: card.send)
        let user = try XCTUnwrap(try setup.resetAuthorizations().first)
        XCTAssertThrowsError(try setup.reset(confirmed: user, currentPIN: PINInput("123456"),
                                             officerPIN: PINInput("0123456789ABCDEF"), userPIN: PINInput("654321")) { true }) {
            guard case PicoSetupError.resetOutcomeUnknown = $0 else { return XCTFail("\($0)") }
        }
        XCTAssertEqual(card.writes.count, 1)
    }

    func testLiveResetInspectionWithoutWriting() throws {
        guard ProcessInfo.processInfo.environment["PICO_LIVE_RESET_CHECK"] == "1" else {
            throw XCTSkip("Set PICO_LIVE_RESET_CHECK=1 with an initialized Pico HSM connected.")
        }
        let devices = USBRegistry.devices()
        let pico = try XCTUnwrap(devices.first { $0.family == .hsm })
        let token = try XCTUnwrap(TokenMatching.automatic(for: pico, devices: devices, tokens: try OpenSC().tokens()))
        let reset = try PicoTokenReset.inspect(device: pico, devices: devices, token: token)
        XCTAssertTrue(reset.authorizations.contains { $0.credential == .user })
        print("Live reset inspection verified without sending either PIN or an erase command")
    }
}

private final class TestCard {
    var userStatus: UInt16 = 0x6A88
    var officerStatus: UInt16 = 0x6A88
    var objects: [UInt8] = [0xC4, 0x00, 0xCC, 0x00]
    var writeStatus: UInt16 = 0x9000
    var failWrite = false
    var options: [UInt8] = [0x00, 0x01]
    var ignoresOptions = false
    var writes: [[UInt8]] = []
    var authentications: [[UInt8]] = []
    var verifyStatus: UInt16 = 0x9000
    var wipeObjects = false

    func send(_ request: [UInt8]) throws -> CardReply {
        switch request[1] {
        case 0xA4: return CardReply(data: [0x62, 0x07, 0x85, 0x05] + options + [0xFF, 0x06, 0x06], status: 0x9000)
        case 0x20:
            if request.count > 4 {
                authentications.append(request)
                if (0x63C0...0x63CF).contains(verifyStatus) {
                    if request[3] == 0x81 { userStatus = verifyStatus }
                    else { officerStatus = verifyStatus }
                }
                return CardReply(data: [], status: verifyStatus)
            }
            return CardReply(data: [], status: request[3] == 0x81 ? userStatus : officerStatus)
        case 0x58: return CardReply(data: objects, status: 0x9000)
        case 0x50, 0x2C:
            writes.append(request)
            if failWrite { throw InspectorError.deviceChanged }
            if writeStatus == 0x9000 {
                userStatus = 0x63C3
                officerStatus = 0x63CF
                if request[1] == 0x50 {
                    if !ignoresOptions { options = Array(request[7...8]) }
                    if wipeObjects { objects = [0xC4, 0x00, 0xCC, 0x00] }
                }
            }
            return CardReply(data: [], status: writeStatus)
        default: throw PicoSetupError.statusUnavailable
        }
    }
}

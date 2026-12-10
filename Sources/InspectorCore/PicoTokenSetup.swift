import Cryptoki
import Foundation

public struct PicoTokenSetup: Equatable, Sendable {
    public enum Mode: Equatable, Sendable {
        case newToken
        case userPIN(officerAttempts: Int?)

        public var isNewToken: Bool {
            if case .newToken = self { return true }
            return false
        }

        public var title: String { isNewToken ? "Initialize New Token" : "Set User PIN" }

        var officerAttempts: Int? {
            if case .userPIN(let attempts) = self { return attempts }
            return nil
        }
    }

    public let mode: Mode
    public let reader: String
    public let device: USBDevice

    public static func inspect(device: USBDevice, devices: [USBDevice], token: Token?) throws -> Self? {
        guard devices.contains(device), device.family == .hsm ||
                (device.family == .legacy && token?.identity.isHSM == true) else { return nil }
        let readers = try PCSCConnection.readers()
        guard let reader = readerForSetup(device: device, devices: devices, token: token, readers: readers) else {
            if readers.isEmpty { return nil }
            throw PicoSetupError.readerMatch
        }

        return try PCSCConnection.withCard(reader: reader, exclusive: false) { transmit in
            try withoutActuallyEscaping(transmit) { send in
                guard let mode = try SetupProtocol(transmit: send).eligibleMode() else { return nil }
                return Self(mode: mode, reader: reader, device: device)
            }
        }
    }

    static func readerForSetup(device: USBDevice, devices: [USBDevice], token: Token?, readers: [String]) -> String? {
        // A matched OpenSC token supplies the PC/SC reader name. For a blank card
        // without such a token, bind only a single Pico HSM to a single Pico reader.
        if let token, token.identity.isHSM, !token.identity.reader.isEmpty,
           readers.filter({ $0 == token.identity.reader }).count == 1 {
            let matchingUSBSerial = !device.serial.isEmpty &&
                device.serial.caseInsensitiveCompare(token.identity.serial) == .orderedSame &&
                devices.filter { $0.serial.caseInsensitiveCompare(device.serial) == .orderedSame }.count == 1
            if matchingUSBSerial || (devices.count == 1 && token.identity.isPicoReader) {
                return token.identity.reader
            }
        }
        guard device.family == .hsm, devices.count == 1, readers.count == 1,
              let reader = readers.first, reader.count < 64,
              ["pico key", "picokey", "pico hsm", "pico-hsm"].contains(where: { reader.lowercased().contains($0) }) else {
            return nil
        }
        return reader
    }

    public func apply(officerPIN: PINInput, userPIN: PINInput, connectionIsCurrent: () -> Bool) throws {
        defer {
            officerPIN.clear()
            userPIN.clear()
        }
        guard connectionIsCurrent() else { throw InspectorError.deviceChanged }
        try PCSCConnection.withCard(reader: reader, exclusive: true) { transmit in
            try withoutActuallyEscaping(transmit) { send in
                try SetupProtocol(transmit: send).apply(mode: mode, officerPIN: officerPIN,
                                                        userPIN: userPIN, connectionIsCurrent: connectionIsCurrent)
            }
        }
    }

    public static func validOfficerPIN(_ input: String) -> Bool {
        input.utf8.count == 16 && input.utf8.allSatisfy { hexDigit($0) != nil }
    }

    public static func validUserPIN(_ input: String) -> Bool {
        (6...15).contains(input.utf8.count) && input.utf8.allSatisfy { (0x20...0x7E).contains($0) }
    }
}

public enum PicoSetupError: LocalizedError, Sendable {
    case readerMatch
    case smartCardUnavailable(UInt32)
    case statusUnavailable
    case stateChanged
    case existingObjects
    case officerPINLocked
    case officerPINIncorrect(Int)
    case invalidCredential
    case cardRejected(UInt16)
    case outcomeUnknown
    case resetAuthenticationFailed(Int?)
    case resetUnavailable
    case resetOutcomeUnknown

    public var errorDescription: String? {
        switch self {
        case .readerMatch: "Could not identify a single Pico HSM reader for setup. Disconnect the other Pico Keys, then refresh."
        case .smartCardUnavailable(let code): String(format: "Could not access the smart-card reader (PC/SC 0x%08X).", code)
        case .statusUnavailable: "The Pico HSM’s setup status could not be verified."
        case .stateChanged: "The token’s setup status changed. Refresh before continuing."
        case .existingObjects: "The token contains stored objects. New-token initialization is unavailable."
        case .officerPINLocked: "The Security Officer PIN is locked."
        case .officerPINIncorrect(let attempts):
            "Incorrect Security Officer PIN. Attempts remaining: \(attempts)."
        case .invalidCredential: "Use 16 hexadecimal characters for the Security Officer PIN and 6–15 ASCII characters for the user PIN."
        case .cardRejected(let status): String(format: "The Pico HSM rejected setup (card status %04X). Refresh before trying again.", status)
        case .outcomeUnknown: "Setup could not be verified. Refresh the device before trying again."
        case .resetAuthenticationFailed(let attempts):
            attempts.map { "The current PIN was rejected. Attempts remaining: \($0)." }
                ?? "The Pico HSM rejected the current PIN or its authentication method."
        case .resetUnavailable: "A configured user or Security Officer PIN is required to reinitialize this token."
        case .resetOutcomeUnknown: "Reinitialization could not be verified. Refresh the device before taking another action."
        }
    }
}

struct CardReply {
    let data: [UInt8]
    let status: UInt16
}

struct SetupProtocol {
    // SmartCard-HSM AID and setup commands documented by the Pico HSM firmware
    // and the OpenSC SmartCard-HSM driver.
    private static let aid: [UInt8] = [0xE8, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x81, 0xC3, 0x1F, 0x02, 0x01]
    static let select = [0x00, 0xA4, 0x04, 0x00, UInt8(aid.count)] + aid + [0x00]
    private static let builtInObjects: Set<UInt16> = [0x0000, 0xC400, 0xCC00]

    let transmit: ([UInt8]) throws -> CardReply

    func eligibleMode() throws -> PicoTokenSetup.Mode? {
        guard try transmit(Self.select).status == 0x9000 else { throw PicoSetupError.statusUnavailable }
        // VERIFY without data queries status and does not spend a PIN attempt.
        let user = try pinStatus(0x81)
        guard user == 0x6A88 else { return nil }
        let officer = try pinStatus(0x88)
        switch officer {
        case 0x6A88:
            guard try hasOnlyDeviceObjects() else { throw PicoSetupError.existingObjects }
            return .newToken
        case 0x9000:
            return .userPIN(officerAttempts: nil)
        case 0x63C1...0x63CF:
            return .userPIN(officerAttempts: Int(officer & 0xF))
        case 0x6983, 0x63C0:
            throw PicoSetupError.officerPINLocked
        default:
            throw PicoSetupError.statusUnavailable
        }
    }

    func apply(mode approved: PicoTokenSetup.Mode, officerPIN: PINInput, userPIN: PINInput,
               connectionIsCurrent: () -> Bool) throws {
        defer {
            officerPIN.clear()
            userPIN.clear()
        }
        guard connectionIsCurrent(),
              let current = try eligibleMode(),
              current.isNewToken == approved.isNewToken,
              (current.officerAttempts ?? 15) >= (approved.officerAttempts ?? 15),
              connectionIsCurrent() else { throw PicoSetupError.stateChanged }

        let result = try writeCredentials(officerPIN: officerPIN, userPIN: userPIN,
                                          initializing: current.isNewToken,
                                          connectionIsCurrent: connectionIsCurrent) {}
        switch result {
        case 0x9000: break
        case 0x63C1...0x63CF where !current.isNewToken:
            throw PicoSetupError.officerPINIncorrect(Int(result & 0xF))
        case 0x63C0, 0x6983: throw PicoSetupError.officerPINLocked
        default: throw PicoSetupError.cardRejected(result)
        }

        guard connectionIsCurrent(),
              let user = try? pinStatus(0x81), Self.isSet(user),
              let officer = try? pinStatus(0x88), Self.isSet(officer),
              !current.isNewToken || (try? reportsBOOTSELConfirmation()) == true else {
            throw PicoSetupError.outcomeUnknown
        }
    }

    func reportsBOOTSELConfirmation() throws -> Bool {
        try BOOTSELConfirmation(selectReply: transmit(Self.select)) == .required
    }

    func writeCredentials(officerPIN: PINInput, userPIN: PINInput, initializing: Bool,
                          uncertain: PicoSetupError = .outcomeUnknown,
                          connectionIsCurrent: () -> Bool, authorize: () throws -> Void) throws -> UInt16 {
        try officerPIN.consume { officerBytes, officerLength in
            try userPIN.consume { userBytes, userLength in
                let officerHex = UnsafeBufferPointer(start: officerBytes, count: Int(officerLength))
                let user = UnsafeBufferPointer(start: userBytes, count: Int(userLength))
                guard officerHex.count == 16,
                      (6...15).contains(user.count), user.allSatisfy({ (0x20...0x7E).contains($0) }) else {
                    throw PicoSetupError.invalidCredential
                }
                var packedOfficer = [UInt8](repeating: 0, count: 8)
                defer { packedOfficer.clearSecretBytes() }
                for index in packedOfficer.indices {
                    guard let high = hexDigit(officerHex[index * 2]), let low = hexDigit(officerHex[index * 2 + 1]) else {
                        throw PicoSetupError.invalidCredential
                    }
                    packedOfficer[index] = (high << 4) | low
                }

                var command: [UInt8]
                if initializing {
                    // Require BOOTSEL confirmation, allow user PIN reset via SO PIN, and set three user PIN tries.
                    command = [0x80, 0x50, 0x00, 0x00, UInt8(19 + user.count), 0x80, 0x02,
                               BOOTSELConfirmation.optionMask, 0x01,
                               0x81, UInt8(user.count)]
                    command.reserveCapacity(24 + user.count)
                    command.append(contentsOf: user)
                    command.append(contentsOf: [0x82, 0x08])
                    command.append(contentsOf: packedOfficer)
                    command.append(contentsOf: [0x91, 0x01, 0x03])
                } else {
                    command = [0x00, 0x2C, 0x00, 0x81, UInt8(8 + user.count)]
                    command.reserveCapacity(13 + user.count)
                    command.append(contentsOf: packedOfficer)
                    command.append(contentsOf: user)
                }
                defer { command.clearSecretBytes() }
                guard connectionIsCurrent() else { throw InspectorError.deviceChanged }
                try authorize()
                guard connectionIsCurrent() else { throw InspectorError.deviceChanged }
                do {
                    return try transmit(command).status
                } catch {
                    throw uncertain
                }
            }
        }

    }

    func hasOnlyDeviceObjects() throws -> Bool {
        let list = try transmit([0x80, 0x58, 0x00, 0x00, 0x00])
        guard list.status == 0x9000, list.data.count.isMultiple(of: 2) else {
            throw PicoSetupError.statusUnavailable
        }
        return stride(from: 0, to: list.data.count, by: 2).allSatisfy {
            Self.builtInObjects.contains((UInt16(list.data[$0]) << 8) | UInt16(list.data[$0 + 1]))
        }
    }

    func pinStatus(_ reference: UInt8) throws -> UInt16 {
        try transmit([0x00, 0x20, 0x00, reference]).status
    }

    static func isSet(_ status: UInt16) -> Bool {
        status == 0x9000 || (0x63C1...0x63CF).contains(status)
    }
}

enum PCSCConnection {
    static func readers() throws -> [String] {
        var buffer = [CChar](repeating: 0, count: 8192)
        var length = UInt32(buffer.count)
        let result = buffer.withUnsafeMutableBufferPointer { inspector_list_readers($0.baseAddress, &length) }
        if UInt32(bitPattern: result) == 0x8010002E { return [] }
        try check(result)
        guard length <= buffer.count else { throw PicoSetupError.statusUnavailable }
        return buffer.prefix(Int(length)).split(separator: 0)
            .map { String(decoding: $0.map { UInt8(bitPattern: $0) }, as: UTF8.self) }
    }

    static func withCard<T>(reader: String, exclusive: Bool,
                            _ body: (([UInt8]) throws -> CardReply) throws -> T) throws -> T {
        var card = InspectorCard()
        try check(reader.withCString { inspector_open_card($0, exclusive ? 1 : 0, &card) })
        var reset = false
        defer { inspector_close_card(&card, reset ? 1 : 0) }
        return try body { command in
            if exclusive, command.count > 4, [0x20, 0x50, 0x2C].contains(command[1]) { reset = true }
            var response = [UInt8](repeating: 0, count: 65_538)
            var length = UInt32(response.count)
            let result = command.withUnsafeBufferPointer { request in
                response.withUnsafeMutableBufferPointer {
                    inspector_transmit(&card, request.baseAddress, UInt32(request.count), $0.baseAddress, &length)
                }
            }
            try check(result)
            let end = Int(length)
            guard end >= 2, end <= response.count else { throw PicoSetupError.statusUnavailable }
            let status = (UInt16(response[end - 2]) << 8) | UInt16(response[end - 1])
            return CardReply(data: Array(response.prefix(end - 2)), status: status)
        }
    }

    private static func check(_ result: Int32) throws {
        guard result == 0 else { throw PicoSetupError.smartCardUnavailable(UInt32(bitPattern: result)) }
    }
}

func hexDigit(_ byte: UInt8) -> UInt8? {
    switch byte {
    case 48...57: byte - 48
    case 65...70: byte - 55
    case 97...102: byte - 87
    default: nil
    }
}

extension Array where Element == UInt8 {
    mutating func clearSecretBytes() {
        withUnsafeMutableBytes { inspector_clear_bytes($0.baseAddress, $0.count) }
    }
}

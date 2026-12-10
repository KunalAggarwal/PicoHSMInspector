import Foundation

public struct PicoTokenReset: Equatable, Sendable {
    public enum Credential: String, CaseIterable, Identifiable, Sendable {
        case user = "User PIN"
        case officer = "Security Officer PIN"

        public var id: Self { self }
        fileprivate var reference: UInt8 { self == .user ? 0x81 : 0x88 }

        public func accepts(_ value: String) -> Bool {
            if self == .officer { return PicoTokenSetup.validOfficerPIN(value) }
            return (6...16).contains(value.utf8.count) && value.utf8.allSatisfy { (0x20...0x7E).contains($0) }
        }
    }

    public struct Authorization: Equatable, Sendable {
        public let credential: Credential
        public let attempts: Int?
    }

    public let device: USBDevice
    public let reader: String
    public let authorizations: [Authorization]

    public static func inspect(device: USBDevice, devices: [USBDevice], token: Token?) throws -> Self {
        guard devices.contains(device), device.family == .hsm ||
                (device.family == .legacy && token?.identity.isHSM == true) else { throw PicoSetupError.readerMatch }
        let readers = try PCSCConnection.readers()
        guard let reader = PicoTokenSetup.readerForSetup(device: device, devices: devices, token: token, readers: readers) else {
            throw PicoSetupError.readerMatch
        }
        return try PCSCConnection.withCard(reader: reader, exclusive: false) { transmit in
            try withoutActuallyEscaping(transmit) { send in
                let options = try SetupProtocol(transmit: send).resetAuthorizations()
                guard !options.isEmpty else { throw PicoSetupError.resetUnavailable }
                return Self(device: device, reader: reader, authorizations: options)
            }
        }
    }

    public func reinitialize(authorization: Authorization, currentPIN: PINInput, officerPIN: PINInput,
                             userPIN: PINInput, connectionIsCurrent: () -> Bool) throws {
        defer {
            currentPIN.clear()
            officerPIN.clear()
            userPIN.clear()
        }
        guard connectionIsCurrent(), authorizations.contains(authorization) else { throw PicoSetupError.stateChanged }
        try PCSCConnection.withCard(reader: reader, exclusive: true) { transmit in
            try withoutActuallyEscaping(transmit) { send in
                try SetupProtocol(transmit: send).reset(confirmed: authorization, currentPIN: currentPIN,
                    officerPIN: officerPIN, userPIN: userPIN, connectionIsCurrent: connectionIsCurrent)
            }
        }
    }
}

extension SetupProtocol {
    func resetAuthorizations() throws -> [PicoTokenReset.Authorization] {
        guard try transmit(Self.select).status == 0x9000 else { throw PicoSetupError.statusUnavailable }
        return try PicoTokenReset.Credential.allCases.compactMap { credential in
            let status = try pinStatus(credential.reference)
            switch status {
            case 0x9000: return .init(credential: credential, attempts: nil)
            case 0x63C1...0x63CF: return .init(credential: credential, attempts: Int(status & 0xF))
            default: return nil
            }
        }
    }

    func reset(confirmed authorization: PicoTokenReset.Authorization, currentPIN: PINInput,
               officerPIN: PINInput, userPIN: PINInput, connectionIsCurrent: () -> Bool) throws {
        defer {
            currentPIN.clear()
            officerPIN.clear()
            userPIN.clear()
        }
        guard connectionIsCurrent(), try resetAuthorizations().contains(authorization) else {
            throw PicoSetupError.stateChanged
        }

        let result = try writeCredentials(officerPIN: officerPIN, userPIN: userPIN, initializing: true,
                                          uncertain: .resetOutcomeUnknown, connectionIsCurrent: connectionIsCurrent) {
            try authorizeReset(authorization.credential, with: currentPIN)
        }
        // An initialization command may fail after it starts erasing storage.
        guard result == 0x9000, connectionIsCurrent(),
              let user = try? pinStatus(0x81), Self.isSet(user),
              let officer = try? pinStatus(0x88), Self.isSet(officer),
              (try? hasOnlyDeviceObjects()) == true,
              (try? reportsBOOTSELConfirmation()) == true else { throw PicoSetupError.resetOutcomeUnknown }
    }

    private func authorizeReset(_ credential: PicoTokenReset.Credential, with input: PINInput) throws {
        let status = try input.consume { pointer, count in
            let bytes = UnsafeBufferPointer(start: pointer, count: Int(count))
            var command: [UInt8] = [0x00, 0x20, 0x00, credential.reference,
                                    credential == .officer ? 8 : UInt8(clamping: bytes.count)]
            command.reserveCapacity(21)
            defer { command.clearSecretBytes() }
            if credential == .officer {
                guard bytes.count == 16 else { throw PicoSetupError.invalidCredential }
                for index in 0..<8 {
                    guard let high = hexDigit(bytes[index * 2]), let low = hexDigit(bytes[index * 2 + 1]) else {
                        throw PicoSetupError.invalidCredential
                    }
                    command.append((high << 4) | low)
                }
            } else {
                guard (6...16).contains(bytes.count), bytes.allSatisfy({ (0x20...0x7E).contains($0) }) else {
                    throw PicoSetupError.invalidCredential
                }
                command.append(contentsOf: bytes)
            }
            return try transmit(command).status
        }
        switch status {
        case 0x9000: return
        case 0x63C0...0x63CF: throw PicoSetupError.resetAuthenticationFailed(Int(status & 0xF))
        case 0x6983: throw PicoSetupError.resetAuthenticationFailed(0)
        default: throw PicoSetupError.resetAuthenticationFailed(nil)
        }
    }
}

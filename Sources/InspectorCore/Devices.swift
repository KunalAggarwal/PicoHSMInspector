import Foundation

public enum DeviceFamily: String, Sendable {
    case hsm = "Pico HSM"
    case fido = "Pico FIDO"
    case openPGP = "Pico OpenPGP"
    case rp2040Boot = "Pico · BOOTSEL"
    case rp2350Boot = "Pico 2 · BOOTSEL"
    case legacy = "Pico Key · firmware unconfirmed"

    public init?(vendor: UInt16, product: UInt16, productName: String) {
        switch (vendor, product) {
        case (0x2E8A, 0x0003): self = .rp2040Boot
        case (0x2E8A, 0x000F): self = .rp2350Boot
        case (0x2E8A, 0x10FD): self = .hsm
        case (0x2E8A, 0x10FE): self = .fido
        case (0x2E8A, 0x10FF): self = .openPGP
        case (0xFEFF, 0xFCFD): self = .legacy
        default:
            let name = productName.lowercased()
            guard name.contains("pico key") || name.contains("picokey") ||
                    name.contains("pico hsm") || name.contains("pico-hsm") else { return nil }
            self = .legacy
        }
    }

    public var bootChip: PicoChip? {
        switch self {
        case .rp2040Boot: .rp2040
        case .rp2350Boot: .rp2350
        default: nil
        }
    }

    public var canHaveHSM: Bool { self == .hsm || self == .legacy }
}

public struct USBDevice: Identifiable, Equatable, Sendable {
    public let id: UInt64
    public let vendor: UInt16
    public let product: UInt16
    public let productName: String
    public let manufacturer: String
    public let serial: String
    public let location: UInt32?
    public let family: DeviceFamily

    public init?(id: UInt64, vendor: UInt16, product: UInt16, productName: String,
                 manufacturer: String, serial: String, location: UInt32? = nil) {
        guard let family = DeviceFamily(vendor: vendor, product: product, productName: productName)
        else { return nil }
        self.id = id
        self.vendor = vendor
        self.product = product
        self.productName = productName
        self.manufacturer = manufacturer
        self.serial = serial
        self.location = location
        self.family = family
    }

    public var usbID: String { String(format: "%04X:%04X", vendor, product) }
}

public struct TokenIdentity: Hashable, Sendable {
    public let reader: String
    public let label: String
    public let serial: String
    public let manufacturer: String
    public let model: String

    public init(reader: String, label: String, serial: String, manufacturer: String, model: String) {
        self.reader = reader
        self.label = label
        self.serial = serial
        self.manufacturer = manufacturer
        self.model = model
    }

    public var isPicoReader: Bool {
        let name = reader.lowercased()
        return ["pico key", "picokey", "pico hsm", "pico-hsm"].contains { name.contains($0) }
    }

    public var isHSM: Bool {
        let description = [label, model, serial].joined(separator: " ").lowercased()
        return ["pico-hsm", "pico hsm", "picohsm", "smartcard-hsm"].contains { description.contains($0) }
    }
}

public struct PINState: Equatable, Sendable {
    public let initialized: Bool
    public let locked: Bool
    public let finalTry: Bool
    public let countLow: Bool
    public let changeRequired: Bool
    public let externalEntry: Bool

    public init(initialized: Bool, locked: Bool = false, finalTry: Bool = false,
                countLow: Bool = false, changeRequired: Bool = false, externalEntry: Bool = false) {
        self.initialized = initialized
        self.locked = locked
        self.finalTry = finalTry
        self.countLow = countLow
        self.changeRequired = changeRequired
        self.externalEntry = externalEntry
    }

    public var permitsEntry: Bool { initialized && !locked && !changeRequired && !externalEntry }
    public var retrySeverity: Int { finalTry ? 2 : countLow ? 1 : 0 }

    public var message: String? {
        if locked { return "The user PIN is locked." }
        if !initialized { return "The token reports that its user PIN is not initialized." }
        if changeRequired { return "The token requires a PIN change before protected entries can be read." }
        if externalEntry { return "This reader requires PIN entry on the reader itself." }
        if finalTry { return "The token reports one PIN attempt remaining." }
        if countLow { return "The token reports that its remaining PIN attempts are low." }
        return nil
    }
}

public struct Token: Identifiable, Equatable, Sendable {
    public let slot: UInt
    public let identity: TokenIdentity
    public let firmware: String
    public let pinState: PINState
    public let pinMin: UInt
    public let pinMax: UInt

    public init(slot: UInt, identity: TokenIdentity, firmware: String, pinState: PINState,
                pinMin: UInt, pinMax: UInt) {
        self.slot = slot
        self.identity = identity
        self.firmware = firmware
        self.pinState = pinState
        self.pinMin = pinMin
        self.pinMax = pinMax
    }

    public var id: UInt { slot }
    public var displayName: String { identity.label.isEmpty ? "Hardware token" : identity.label }
}

public enum TokenMatching {
    public static func candidates(for device: USBDevice, tokens: [Token]) -> [Token] {
        guard device.family.canHaveHSM else { return [] }
        return tokens.filter {
            if device.family == .legacy { return $0.identity.isHSM }
            return $0.identity.isHSM || $0.identity.isPicoReader || serialMatches(device, $0)
        }
    }

    public static func automatic(for device: USBDevice, devices: [USBDevice], tokens: [Token]) -> Token? {
        let candidates = candidates(for: device, tokens: tokens)
        let serialMatches = candidates.filter { Self.serialMatches(device, $0) }
        if serialMatches.count == 1,
           devices.filter({ Self.serialMatches($0, serialMatches[0]) }).count == 1 {
            return serialMatches[0]
        }
        guard devices.filter({ $0.family.bootChip == nil }).count == 1,
              candidates.count == 1,
              candidates[0].identity.isHSM,
              candidates[0].identity.isPicoReader else { return nil }
        return candidates[0]
    }

    public static func revalidate(_ token: Token, in currentTokens: [Token]) -> Token? {
        let matches = currentTokens.filter { $0.identity == token.identity }
        if matches.count == 1 { return matches[0] }
        return nil
    }

    private static func serialMatches(_ device: USBDevice, _ token: Token) -> Bool {
        let serial = device.serial.trimmingCharacters(in: .whitespacesAndNewlines)
        return !serial.isEmpty && serial.caseInsensitiveCompare(token.identity.serial) == .orderedSame
    }
}

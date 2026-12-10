import CryptoKit
import Foundation

public enum PicoChip: String, Sendable {
    case rp2040 = "RP2040"
    case rp2350 = "RP2350"

    var familyID: UInt32 { self == .rp2040 ? 0xE48BFF56 : 0xE48BFF59 }
    var toolFamily: String { self == .rp2040 ? "rp2040" : "rp2350-arm-s" }
    fileprivate var boardNames: Set<String> { self == .rp2040 ? ["pico", "pico_w"] : ["pico2", "pico2_w"] }
}

public enum FlashError: LocalizedError {
    case missingTool
    case invalidUF2(String)
    case wrongBoard
    case layout
    case connection
    case tool(String, String)
    case reboot(String)

    public var errorDescription: String? {
        switch self {
        case .missingTool: "The bundled picotool executable is missing."
        case .invalidUF2(let reason): "This UF2 cannot be flashed. \(reason)"
        case .wrongBoard: "The image targets a different board or processor. Choose firmware built for this Pico."
        case .layout: "The flash layout could not be verified. This tool supports the PicoKeys partition layout and first installs on unpartitioned Pico 2 boards."
        case .connection: "The selected BOOTSEL device changed, disconnected, or has an ambiguous USB serial. Select the connected device again."
        case .tool(let action, let detail): "\(action) failed. \(detail)"
        case .reboot(let detail): "The firmware was written and verified. Reconnect the Pico normally to start it. \(detail)"
        }
    }
}

struct UF2Image: Sendable {
    static let limit = 4 * 1024 * 1024
    static let flashStart: UInt32 = 0x10000000
    static let maximumEnd: UInt32 = 0x10100000

    let data: Data
    let digest: String
    let chip: PicoChip
    let byteCount: Int

    init(_ data: Data) throws {
        guard !data.isEmpty, data.count <= Self.limit, data.count.isMultiple(of: 512) else {
            throw FlashError.invalidUF2("The image does not contain complete UF2 blocks.")
        }

        var target: PicoChip?
        var addresses: Set<UInt32> = []
        var indices: Set<UInt32> = []
        var expectedCount: UInt32?
        try data.withUnsafeBytes { bytes in
            func word(_ offset: Int) -> UInt32 {
                UInt32(littleEndian: bytes.loadUnaligned(fromByteOffset: offset, as: UInt32.self))
            }
            for offset in stride(from: 0, to: bytes.count, by: 512) {
                guard word(offset) == 0x0A324655, word(offset + 4) == 0x9E5D5157,
                      word(offset + 508) == 0x0AB16F30 else {
                    throw FlashError.invalidUF2("A block has an invalid header.")
                }
                let flags = word(offset + 8)
                let address = word(offset + 12)
                let length = word(offset + 16)
                let index = word(offset + 20)
                let count = word(offset + 24)
                let family = word(offset + 28)

                // Raspberry Pi’s RP2350-E10 padding record is explicitly ignored by the boot ROM.
                if offset == 0, flags == 0xA000, family == 0xE48BFF57, length == 256,
                   address == 0x10FFFF00, word(offset + 288) == 0x9957E304 {
                    target = .rp2350
                    continue
                }
                guard flags == 0x2000, length == 256,
                      let chip = [PicoChip.rp2040, .rp2350].first(where: { $0.familyID == family }),
                      target == nil || target == chip else {
                    throw FlashError.invalidUF2("Use a single-family RP2040 or RP2350 ARM Secure flash image.")
                }
                guard address.isMultiple(of: 256), address >= Self.flashStart,
                      address <= Self.maximumEnd - length else {
                    throw FlashError.invalidUF2("A block writes outside the first MiB of firmware flash.")
                }
                guard index < count, expectedCount == nil || expectedCount == count,
                      addresses.insert(address).inserted, indices.insert(index).inserted else {
                    throw FlashError.invalidUF2("A block repeats or conflicts with another block.")
                }
                target = chip
                expectedCount = count
            }
        }
        guard let target, let expectedCount, addresses.contains(Self.flashStart),
              addresses.count == Int(expectedCount) else {
            throw FlashError.invalidUF2("The firmware image is incomplete.")
        }
        self.data = data
        self.chip = target
        byteCount = addresses.count * 256
        digest = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }
}

public struct ReviewedFirmware: Sendable {
    public let device: USBDevice
    public let fileName: String
    public let boardName: String
    public let programName: String
    public let digest: String
    public let byteCount: Int
    public let isFirstInstall: Bool
    fileprivate let image: UF2Image
    fileprivate let placement: FlashPlacement
}

enum FlashPlacement: Equatable, Sendable {
    case rp2040, picoKeys, firstInstall

    var arguments: [String] {
        switch self {
        case .rp2040: []
        case .picoKeys: ["--partition", "0"]
        case .firstInstall: ["--ignore-partitions"]
        }
    }
}

struct PicotoolInfo {
    let text: String

    func value(_ key: String) -> String? {
        for line in text.split(whereSeparator: \.isNewline) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix(key + ":") {
                return trimmed.dropFirst(key.count + 1).trimmingCharacters(in: .whitespaces)
            }
        }
        return nil
    }

    var hasPicoKeysLayout: Bool {
        let expected = [
            ("0 (A)", "00000000->00100000", "PicoKeys Firmware"),
            ("1 (A ob/ 0)", "00102000->00400000", "PicoKeys Data"),
            ("2 (A ob/ 0)", "00100000->00102000", "PicoKeys Binding"),
        ]
        let rows = text.replacingOccurrences(of: "\r", with: "")
            .components(separatedBy: "\n")
            .map { $0.trimmingCharacters(in: .whitespaces) }
        // Both file metadata and the ROM's live table must identify the exact bounds and owners.
        let partitions = rows.indices.filter { index in
            rows[index].range(of: #"^(?:partition )?[0-9]+\s*\("#, options: .regularExpression) != nil
        }
        guard partitions.count == expected.count else { return false }
        return zip(partitions, expected).allSatisfy { index, part in
            let row = rows[index]
            let normalized = row.replacingOccurrences(of: #"^(?:partition )?([0-9]+)\s*\("#,
                                                       with: "$1 (", options: .regularExpression)
            let continuation = index + 1 < rows.count ? rows[index + 1] : ""
            return normalized.hasPrefix(part.0) && row.contains(part.1)
                && ("\(row) \(continuation)").contains("\"\(part.2)\"")
        }
    }
}

public struct PicoFlasher: Sendable {
    private let executable: URL?
    private let connectedDevices: @Sendable () -> [USBDevice]

    public init(executable: URL? = Bundle.main.url(forAuxiliaryExecutable: "picotool"),
                connectedDevices: @escaping @Sendable () -> [USBDevice] = { USBRegistry.devices() }) {
        self.executable = executable
        self.connectedDevices = connectedDevices
    }

    public func review(_ url: URL, for device: USBDevice) throws -> ReviewedFirmware {
        guard url.pathExtension.lowercased() == "uf2",
              try url.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true else {
            throw FlashError.invalidUF2("Choose a .uf2 file.")
        }
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        let image = try UF2Image(handle.read(upToCount: UF2Image.limit + 1) ?? Data())
        try checkDevice(device, chip: image.chip)
        return try withStagedImage(image) { path in
            let metadata = PicotoolInfo(text: try command(["info", "-a", path], action: "Reading UF2 metadata"))
            guard let board = metadata.value("pico_board"), image.chip.boardNames.contains(board) else {
                throw FlashError.invalidUF2("Use Pico firmware with a Pico SDK board identifier.")
            }
            if image.chip == .rp2350 && !metadata.hasPicoKeysLayout {
                throw FlashError.layout
            }
            let placement = try prepare(device, image: image, board: board)
            return ReviewedFirmware(device: device, fileName: url.lastPathComponent, boardName: board,
                                    programName: metadata.value("name") ?? "Pico firmware",
                                    digest: image.digest, byteCount: image.byteCount,
                                    isFirstInstall: placement == .firstInstall, image: image,
                                    placement: placement)
        }
    }

    public func flash(_ review: ReviewedFirmware) throws {
        // Recheck the connected board and its layout after the user confirms.
        let placement = try prepare(review.device, image: review.image, board: review.boardName)
        guard placement == review.placement else { throw FlashError.connection }
        try withStagedImage(review.image) { path in
            try checkDevice(review.device, chip: review.image.chip)
            let target = arguments(for: review.device)
            _ = try command(["load", "--family", review.image.chip.toolFamily, "--verify"]
                            + placement.arguments + [path] + target,
                            action: "Writing or verifying flash", timeout: 180)
            do {
                try checkDevice(review.device, chip: review.image.chip)
                _ = try command(["reboot", "--application"] + target, action: "Restarting the Pico")
            } catch {
                throw FlashError.reboot(error.localizedDescription)
            }
        }
    }

    private func prepare(_ device: USBDevice, image: UF2Image, board: String) throws -> FlashPlacement {
        try checkDevice(device, chip: image.chip)
        let target = arguments(for: device)
        let info = PicotoolInfo(text: try command(["info", "-a"] + target, action: "Reading the BOOTSEL device"))
        guard info.value("type") == image.chip.rawValue,
              let capacity = info.value("flash size"), capacity.hasSuffix("K"),
              let kibibytes = Int(capacity.dropLast()) else { throw FlashError.layout }
        if let currentBoard = info.value("pico_board"), currentBoard != board { throw FlashError.wrongBoard }
        if image.chip == .rp2040 {
            guard kibibytes >= 2048 else { throw FlashError.layout }
            return .rp2040
        }
        guard kibibytes >= 4096, info.value("secure boot") == "0",
              info.value("default cpu") == "ARM" else { throw FlashError.layout }
        let layout = PicotoolInfo(text: try command(["partition", "info"] + target,
                                                    action: "Checking the Pico 2 partition table"))
        if layout.hasPicoKeysLayout && info.hasPicoKeysLayout { return .picoKeys }
        if layout.text.split(whereSeparator: \.isNewline).contains("there is no partition table") &&
            info.value("pico_board") == nil && info.value("name") == nil &&
            !info.text.contains("binary start:") && !info.text.contains("Metadata Block 1") {
            return .firstInstall
        }
        throw FlashError.layout
    }

    private func checkDevice(_ device: USBDevice, chip: PicoChip) throws {
        guard let connectedChip = device.family.bootChip else { throw FlashError.connection }
        guard connectedChip == chip else { throw FlashError.wrongBoard }
        guard (8...32).contains(device.serial.utf8.count),
              device.serial.utf8.allSatisfy({ hexDigit($0) != nil }) else { throw FlashError.connection }
        let matches = connectedDevices().filter {
            $0.family.bootChip != nil && $0.serial.caseInsensitiveCompare(device.serial) == .orderedSame
        }
        guard matches == [device] else { throw FlashError.connection }
    }

    private func arguments(for device: USBDevice) -> [String] {
        ["--vid", String(device.vendor), "--pid", String(device.product), "--ser", device.serial]
    }

    private func withStagedImage<T>(_ image: UF2Image, _ run: (String) throws -> T) throws -> T {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: folder) }
        let imagePath = folder.appendingPathComponent("firmware.uf2")
        try image.data.write(to: imagePath, options: .withoutOverwriting)
        return try run(imagePath.path)
    }

    private func command(_ arguments: [String], action: String, timeout: TimeInterval = 30) throws -> String {
        guard let executable, FileManager.default.isExecutableFile(atPath: executable.path) else {
            throw FlashError.missingTool
        }
        let process = Process()
        process.executableURL = executable
        process.arguments = arguments
        process.environment = ["LC_ALL": "C", "PATH": "/usr/bin:/bin"]
        process.standardInput = FileHandle.nullDevice
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe
        try process.run()
        let deadline = DispatchWorkItem {
            if process.isRunning { process.terminate() }
        }
        DispatchQueue.global().asyncAfter(deadline: .now() + timeout, execute: deadline)
        let output = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        process.waitUntilExit()
        deadline.cancel()
        guard process.terminationStatus == 0 else {
            let detail = output.split(whereSeparator: \.isNewline).suffix(3).joined(separator: "\n")
            throw FlashError.tool(action, detail.isEmpty ? "picotool stopped unexpectedly." : detail)
        }
        return output
    }
}

extension PicoFlasher {
    public static func enterBOOTSEL(device: USBDevice, devices: [USBDevice], token: Token,
                                   connectionIsCurrent: () -> Bool) throws {
        guard device.family.canHaveHSM, connectionIsCurrent(),
              let reader = PicoTokenSetup.readerForSetup(device: device,
                devices: devices.filter { $0.family.canHaveHSM }, token: token, readers: try PCSCConnection.readers())
        else { throw FlashError.connection }

        try PCSCConnection.withCard(reader: reader, exclusive: true) { transmit in
            let identity = try transmit([0x00, 0xA4, 0x04, 0x00, 0x08,
                                         0xA0, 0x58, 0x3F, 0xC1, 0x9B, 0x7E, 0x4F, 0x21, 0x00])
            let serial = identity.data.dropFirst(4).map { String(format: "%02X", $0) }.joined()
            guard identity.status == 0x9000, identity.data.count == 12,
                  identity.data[0] <= 1, identity.data[1] == 1,
                  device.serial.caseInsensitiveCompare(serial) == .orderedSame, connectionIsCurrent()
            else { throw FlashError.connection }
            do {
                guard try transmit([0x80, 0x1F, 0x01, 0x00]).status == 0x9000 else {
                    throw FlashError.tool("Restarting the Pico", "Use the board’s BOOTSEL button.")
                }
            } catch PicoSetupError.smartCardUnavailable(let code)
                where [0x8010000C, 0x80100016, 0x80100068, 0x80100069].contains(code) {
                // A reset can remove the CCID interface before the final reply arrives.
            }
        }
    }
}

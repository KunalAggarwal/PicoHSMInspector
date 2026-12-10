import XCTest
@testable import InspectorCore

final class FlashTests: XCTestCase {
    private let firmwareLayout = """
        partition 0 (A):        00000000->00100000 S(rw) NSBOOT(rw) NS(rw),
                                 id=0000000000000000, "PicoKeys Firmware", uf2 { 'rp2350-arm-s' }
        partition 1 (A ob/ 0):  00102000->00400000 S(rw) NSBOOT(r) NS(-),
                                 id=0000000000000001, "PicoKeys Data", uf2 { 'data' }
        partition 2 (A ob/ 0):  00100000->00102000 S(r) NSBOOT(w) NS(-),
                                 id=0000000000000002, "PicoKeys Binding", uf2 { 'data' }
        """
    private let romLayout = """
          0(A)       00000000->00100000 S(rw) NSBOOT(rw) NS(rw), id=0000000000000000, "PicoKeys Firmware", uf2 { rp2350-arm-s }
          1(A ob/ 0) 00102000->00400000 S(rw) NSBOOT(r) NS(-), id=0000000000000001, "PicoKeys Data", uf2 { data }
          2(A ob/ 0) 00100000->00102000 S(r) NSBOOT(w) NS(-), id=0000000000000002, "PicoKeys Binding", uf2 { data }
        """

    func testClassifiesBothPicoROMsAndRejectsOutOfRangeUF2() throws {
        XCTAssertEqual(DeviceFamily(vendor: 0x2E8A, product: 3, productName: "")?.bootChip, .rp2040)
        XCTAssertEqual(DeviceFamily(vendor: 0x2E8A, product: 15, productName: "")?.bootChip, .rp2350)
        XCTAssertEqual(try UF2Image(block(chip: .rp2040)).chip, .rp2040)
        XCTAssertEqual(try UF2Image(block(chip: .rp2350)).byteCount, 256)
        XCTAssertThrowsError(try UF2Image(block(chip: .rp2350, address: 0x10100000)))
        XCTAssertThrowsError(try UF2Image(block(chip: .rp2350, index: 1)))
        XCTAssertThrowsError(try UF2Image(block(chip: .rp2350) + block(chip: .rp2040)))
    }

    func testPicoKeysLayoutRequiresExactBoundsAndAllThreeOwners() {
        XCTAssertTrue(PicotoolInfo(text: firmwareLayout).hasPicoKeysLayout)
        XCTAssertTrue(PicotoolInfo(text: romLayout).hasPicoKeysLayout)
        XCTAssertFalse(PicotoolInfo(text: firmwareLayout.replacingOccurrences(
            of: "00102000->00400000", with: "00100000->00400000")).hasPicoKeysLayout)
        XCTAssertFalse(PicotoolInfo(text: romLayout + "\n3(A) 00400000->00500000").hasPicoKeysLayout)
    }

    func testOverwriteUsesReviewedBytesAndTheExplicitFirmwarePartition() throws {
        try exerciseFlash(firstInstall: false)
        try exerciseFlash(firstInstall: true)
    }

    private func exerciseFlash(firstInstall: Bool) throws {
        let board = try XCTUnwrap(USBDevice(id: 1, vendor: 0x2E8A, product: 15,
                                            productName: "RP2350 Boot", manufacturer: "Raspberry Pi",
                                            serial: "0123456789ABCDEF"))
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }

        let uf2 = root.appendingPathComponent("candidate.uf2")
        let original = block(chip: .rp2350)
        try original.write(to: uf2)
        let firmwareInfo = "name: Pico HSM\npico_board: pico2\n" + firmwareLayout
        try firmwareInfo.write(to: root.appendingPathComponent("image-info"), atomically: true, encoding: .utf8)
        let current = firstInstall ? "" : firmwareInfo
        try (current + "\ntype: RP2350\nflash size: 4096K\nsecure boot: 0\ndefault cpu: ARM\n")
            .write(to: root.appendingPathComponent("device-info"), atomically: true, encoding: .utf8)
        try (firstInstall ? "there is no partition table\n" : romLayout)
            .write(to: root.appendingPathComponent("layout"), atomically: true, encoding: .utf8)
        let helper = root.appendingPathComponent("picotool")
        try """
        #!/bin/bash
        root="$(dirname "$0")"
        printf '%s\\n' "$*" >> "$root/arguments"
        case "$1" in
            info)
                if [[ "$3" == --vid ]]; then cat "$root/device-info"; else cat "$root/image-info"; fi ;;
            partition) cat "$root/layout" ;;
            load)
                for argument in "$@"; do
                    if [[ "$argument" == *.uf2 ]]; then cp "$argument" "$root/written.uf2"; fi
                done ;;
            reboot) ;;
            *) exit 2 ;;
        esac
        """.write(to: helper, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: helper.path)
        let flasher = PicoFlasher(executable: helper, connectedDevices: { [board] })
        let review = try flasher.review(uf2, for: board)
        XCTAssertEqual(review.isFirstInstall, firstInstall)
        try Data("changed after review".utf8).write(to: uf2)
        let unattached = PicoFlasher(executable: helper, connectedDevices: { [] })
        XCTAssertThrowsError(try unattached.flash(review))
        XCTAssertFalse(FileManager.default.fileExists(atPath: root.appendingPathComponent("written.uf2").path))

        try flasher.flash(review)
        XCTAssertEqual(try Data(contentsOf: root.appendingPathComponent("written.uf2")), original)
        let commands = try String(contentsOf: root.appendingPathComponent("arguments"), encoding: .utf8)
        XCTAssertEqual(commands.split(separator: "\n").filter { $0.hasPrefix("load ") }.count, 1)
        let mode = firstInstall ? "--ignore-partitions" : "--partition 0"
        XCTAssertTrue(commands.contains("load --family rp2350-arm-s --verify " + mode))
        XCTAssertTrue(commands.contains("reboot --application --vid 11914 --pid 15 --ser 0123456789ABCDEF"))
    }

    func testLiveBundledOpenSCModule() throws {
        let environment = ProcessInfo.processInfo.environment
        guard let path = environment["PICO_TEST_BUNDLED_OPENSC"] else {
            throw XCTSkip("Set PICO_TEST_BUNDLED_OPENSC to the packaged module on a Mac with a Pico HSM attached.")
        }
        let service = OpenSC(paths: [path])
        let token = try XCTUnwrap(service.tokens().first { $0.identity.isHSM })
        XCTAssertEqual(try service.readInventory(token: token) { true }.token.identity, token.identity)
    }

    private func block(chip: PicoChip, address: UInt32 = 0x10000000, index: UInt32 = 0) -> Data {
        let words: [UInt32] = [0x0A324655, 0x9E5D5157, 0x2000, address, 256, index, 1, chip.familyID]
        var data = Data()
        for word in words + Array(repeating: 0, count: 119) + [0x0AB16F30] {
            var littleEndian = word.littleEndian
            data.append(Data(bytes: &littleEndian, count: 4))
        }
        return data
    }
}

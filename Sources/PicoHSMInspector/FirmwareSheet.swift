import AppKit
import InspectorCore
import SwiftUI
import UniformTypeIdentifiers

struct FirmwareSheet: View {
    @ObservedObject var model: InspectorModel
    let initialDevice: USBDevice?
    @Environment(\.dismiss) private var dismiss
    @State private var selectedID: USBDevice.ID?
    @State private var review: ReviewedFirmware?
    @State private var work: Work?
    @State private var error: String?
    @State private var result: String?
    @State private var confirming = false

    private enum Work: String {
        case boot = "Restarting in BOOTSEL…"
        case check = "Checking firmware and device…"
        case flash = "Writing and verifying firmware…"
    }

    private var bootDevices: [USBDevice] { model.devices.filter { $0.family.bootChip != nil } }
    private var device: USBDevice? { bootDevices.first { $0.id == selectedID } }
    private var canRestart: Bool {
        guard let initialDevice else { return false }
        return model.canEnterBOOTSEL(initialDevice)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            Text("Flash Pico Firmware")
                .font(.title2.weight(.semibold))
                .accessibilityAddTraits(.isHeader)

            if let result {
                Label(result, systemImage: "checkmark.circle.fill")
                    .foregroundStyle(.green)
            } else {
                if bootDevices.isEmpty {
                    VStack(alignment: .leading, spacing: 8) {
                        Label("Connect the Pico in BOOTSEL mode", systemImage: "usbcreceptacle")
                            .font(.headline)
                        Text("Unplug the Pico. Hold BOOTSEL while plugging it back in, then release the button.")
                            .foregroundStyle(.secondary)
                        if canRestart {
                            Button("Restart in BOOTSEL") { restart() }
                                .disabled(work != nil)
                        }
                    }
                } else {
                    Picker("BOOTSEL device", selection: Binding(get: { selectedID }, set: { id in
                        selectedID = id
                        review = nil
                        error = nil
                    })) {
                        Text("Choose a board").tag(USBDevice.ID?.none)
                        ForEach(bootDevices) { board in
                            Text("\(board.family.rawValue) · \(board.serial.isEmpty ? "Serial unavailable" : board.serial)")
                                .tag(Optional(board.id))
                        }
                    }
                    .disabled(work != nil)

                    Button(review == nil ? "Choose UF2…" : "Choose Another UF2…") { chooseFile() }
                        .disabled(device == nil || work != nil)

                    if let review {
                        Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 7) {
                            row("File", review.fileName)
                            row("Firmware", review.programName)
                            row("Build target", review.boardName)
                            row("Bytes to write", review.byteCount.formatted())
                            row("SHA-256", review.digest, monospaced: true)
                        }
                        .padding(12)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
                    }
                }
                if let work {
                    HStack {
                        ProgressView().controlSize(.small)
                        Text(work.rawValue)
                    }
                    .foregroundStyle(.secondary)
                }
                if let error {
                    Label(error, systemImage: "exclamationmark.triangle")
                        .foregroundStyle(.orange)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            Divider()
            HStack {
                Spacer()
                Button(result == nil ? "Close" : "Done") { dismiss() }
                    .keyboardShortcut(.cancelAction)
                    .disabled(work != nil)
                if result == nil {
                    Button("Flash Firmware…") { confirming = true }
                        .keyboardShortcut(.defaultAction)
                        .disabled(review?.device != device || review == nil || work != nil)
                }
            }
        }
        .padding(22)
        .frame(width: 565)
        .interactiveDismissDisabled(work != nil)
        .onAppear(perform: syncSelection)
        .onChange(of: model.devices) { syncSelection() }
        .alert("Replace the Pico’s firmware?", isPresented: $confirming, presenting: review) { firmware in
            Button("Cancel", role: .cancel) {}
            Button("Flash Firmware", role: .destructive) { flash(firmware) }
        } message: { firmware in
            Text("Write \(firmware.fileName) (\(firmware.boardName)) to \(firmware.device.serial). Confirm that the image matches your Pico model and keep it connected until verification finishes.")
        }
    }

    private func row(_ name: String, _ value: String, monospaced: Bool = false) -> some View {
        GridRow(alignment: .firstTextBaseline) {
            Text(name).foregroundStyle(.secondary)
            Text(value)
                .font(monospaced ? .caption.monospaced() : .callout)
                .textSelection(.enabled)
        }
    }

    private func syncSelection() {
        if work == .flash || result != nil { return }
        if bootDevices.contains(where: { $0.id == selectedID }) { return }
        if work == .check { return }
        if let initialDevice {
            let matches = bootDevices.filter { candidate in
                candidate.id == initialDevice.id || (!initialDevice.serial.isEmpty &&
                    candidate.serial.caseInsensitiveCompare(initialDevice.serial) == .orderedSame) ||
                    (initialDevice.location != nil && candidate.location == initialDevice.location)
            }
            selectedID = matches.count == 1 ? matches.first?.id : nil
        } else {
            selectedID = bootDevices.count == 1 ? bootDevices.first?.id : nil
        }
        if review?.device.id != selectedID { review = nil }
    }

    private func restart() {
        guard let initialDevice, work == nil else { return }
        work = .boot
        error = nil
        Task {
            defer { work = nil; syncSelection() }
            do { try await model.enterBOOTSEL(initialDevice) }
            catch { self.error = error.localizedDescription }
        }
    }

    private func chooseFile() {
        guard let device, work == nil else { return }
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [UTType(filenameExtension: "uf2") ?? .data]
        guard panel.runModal() == .OK, let url = panel.url else { return }
        work = .check
        review = nil
        error = nil
        Task {
            defer { work = nil; syncSelection() }
            do {
                let checked = try await Task.detached(priority: .userInitiated) {
                    try PicoFlasher().review(url, for: device)
                }.value
                guard self.device == device else { throw FlashError.connection }
                review = checked
            } catch {
                self.error = error.localizedDescription
            }
        }
    }

    private func flash(_ firmware: ReviewedFirmware) {
        guard work == nil, device == firmware.device else { return }
        work = .flash
        error = nil
        Task {
            defer { work = nil; syncSelection() }
            do {
                try await Task.detached(priority: .userInitiated) {
                    try PicoFlasher().flash(firmware)
                }.value
                result = "Firmware verified. The Pico was restarted."
            } catch FlashError.reboot(let detail) {
                result = FlashError.reboot(detail).localizedDescription
            } catch {
                self.error = error.localizedDescription
            }
        }
    }
}

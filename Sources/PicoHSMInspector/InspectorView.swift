import InspectorCore
import SwiftUI

struct InspectorView: View {
    @StateObject private var model = InspectorModel()
    @AppStorage("usbDeviceNames") private var deviceNamesData = Data()
    @State private var sheet: InspectorSheet?
    @State private var firmware: FirmwarePresentation?
    @State private var namingDevice: USBDevice?
    @State private var showsDeviceRename = false
    @State private var deviceName = ""

    var body: some View {
        NavigationSplitView {
            List(selection: Binding(get: { model.selection }, set: { model.select($0) })) {
                Section("USB devices") {
                    ForEach(model.devices) { device in
                        HStack(spacing: 8) {
                            USBTrident()
                                .foregroundStyle(model.selection == device.id ? Color.white : Color.accentColor)
                                .frame(width: 18)
                            VStack(alignment: .leading, spacing: 3) {
                                Text(deviceTitle(device, defaultName: device.family == .legacy ? "Pico Key" : device.family.rawValue))
                                    .lineLimit(1)
                                Text(device.usbID)
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .padding(.vertical, 4)
                        .tag(device.id)
                        .accessibilityElement(children: .combine)
                    }
                    if model.devices.isEmpty {
                        Text("No devices connected")
                            .font(.callout)
                            .foregroundStyle(.secondary)
                            .padding(.vertical, 4)
                    }
                }
            }
            .listStyle(.sidebar)
            .navigationSplitViewColumnWidth(min: 175, ideal: 210, max: 280)
            .navigationTitle("Pico HSM Inspector")
        } detail: {
            Group {
                if let device = model.device {
                    deviceDetails(device)
                } else {
                    ContentUnavailableView(
                        "Connect a Pico Key",
                        systemImage: "usbcreceptacle",
                        description: Text("Plug in your device to inspect it, or connect it in BOOTSEL mode to install firmware.")
                    )
                }
            }
            .navigationTitle("Pico HSM Inspector")
            .toolbar {
                if #available(macOS 26, *) {
                    ToolbarItem(placement: .navigation) { toolbarTitle }
                        .sharedBackgroundVisibility(.hidden)
                    ToolbarSpacer(.flexible, placement: .primaryAction)
                } else {
                    ToolbarItem(placement: .navigation) { toolbarTitle }
                }
                ToolbarItemGroup(placement: .primaryAction) {
                    Button(action: showFirmware) {
                        Label("Flash Firmware", systemImage: "arrow.down.to.line")
                    }
                    .help("Install a UF2 firmware image on a Pico in BOOTSEL mode")
                    .disabled(model.phase == .readingProtected || model.isPerformingAction)
                    if model.phase == .ready {
                        Menu {
                            Button("Generate Key…") { sheet = .operation(.key) }
                                .disabled(model.capabilities.keyTypes.isEmpty)
                            Button("Import Certificate…") { sheet = .operation(.certificate) }
                            Button("Add Data Object…") { sheet = .operation(.data) }
                        } label: {
                            Label("Create", systemImage: "plus")
                        }
                        .disabled(!model.capabilities.writable || model.pinState?.permitsEntry != true || model.isPerformingAction)
                        Button { sheet = .operation(.sign) } label: {
                            Label("Sign", systemImage: "signature")
                        }
                        .disabled(model.isPerformingAction)
                        Button { sheet = .operation(.verify) } label: {
                            Label("Verify", systemImage: "checkmark.seal")
                        }
                        .disabled(model.isPerformingAction)
                    }
                    Button(action: model.refresh) {
                        Label("Refresh", systemImage: "arrow.clockwise")
                    }
                    .keyboardShortcut("r", modifiers: .command)
                    .help("Refresh devices and visible inventory")
                    .disabled(model.phase == .readingProtected || model.isPerformingAction)
                }
            }
        }
        .task { model.start() }
        .onChange(of: model.devices) { sheet = nil }
        .onChange(of: model.selection) { sheet = nil }
        .onChange(of: model.phase) {
            if model.phase != .ready, model.phase != .needsSetup { sheet = nil }
        }
        .sheet(item: $firmware) { presentation in
            FirmwareSheet(model: model, initialDevice: presentation.device)
        }
        .alert("Rename Device", isPresented: $showsDeviceRename, presenting: namingDevice) { device in
            TextField("Device name", text: $deviceName)
            Button("Cancel", role: .cancel) {}
            Button("Save") { saveDeviceName(for: device) }
                .disabled(deviceName.trimmingCharacters(in: .whitespacesAndNewlines).count > 64)
        } message: { _ in
            Text("This name is saved on this Mac. Leave it blank to restore the default name.")
        }
        .sheet(item: $sheet) { sheet in
            switch sheet {
            case .pin:
                if let token = model.token, let pinState = model.pinState {
                    PINSheet(token: token, pinState: pinState) { model.showProtected($0) }
                }
            case .details(let id):
                if let entry = model.entries.first(where: { $0.id == id }) {
                    if entry.kind == .data {
                        DataObjectView(entry: entry, model: model)
                    } else {
                        KeyDetailsView(entry: entry, publicKey: entry.publicKeyDetails(in: model.entries), model: model)
                    }
                }
            case .renameKey(let id):
                if let entry = model.entries.first(where: { $0.id == id }) {
                    KeyRenameView(entry: entry, model: model) { self.sheet = nil }
                }
            case .operation(let operation):
                OperationSheet(operation: operation, model: model)
            case .setup:
                if let setup = model.setup { TokenSetupSheet(setup: setup, model: model) }
            case .reset:
                TokenResetSheet(model: model)
            }
        }
    }

    private func showFirmware() {
        firmware = FirmwarePresentation(device: model.device)
    }

    private var toolbarTitle: some View {
        Text("Pico HSM Inspector")
            .font(.headline)
            .padding(.leading, 12)
    }

    private func deviceDetails(_ device: USBDevice) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 22) {
                deviceHeader(device)
                HStack(alignment: .top, spacing: 12) {
                    usbDetails(device)
                    if device.family.canHaveHSM { tokenDetails }
                }
                Divider()
                if device.family.bootChip != nil {
                    Label("Ready for UF2 firmware", systemImage: "arrow.down.to.line")
                        .font(.headline)
                    Button("Flash Firmware…", action: showFirmware)
                } else {
                    inventoryBody
                }
            }
            .padding(24)
            .frame(maxWidth: 1220)
            .frame(maxWidth: .infinity, alignment: .center)
        }
    }

    private func deviceHeader(_ device: USBDevice) -> some View {
        let defaultName = device.family == .legacy && model.token != nil ? "Pico HSM" : device.family.rawValue
        return HStack(spacing: 14) {
            Image(systemName: device.family.canHaveHSM ? "key.horizontal.fill" : "usbcreceptacle")
                .font(.system(size: 22, weight: .medium))
                .foregroundStyle(Color.accentColor)
                .frame(width: 48, height: 48)
                .background(Color.accentColor.opacity(0.12), in: RoundedRectangle(cornerRadius: 13))
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 9) {
                    Text(deviceTitle(device, defaultName: defaultName))
                        .font(.system(.largeTitle, design: .default, weight: .semibold))
                        .accessibilityAddTraits(.isHeader)
                        .lineLimit(1)
                        .truncationMode(.tail)
                    if let key = namingKey(for: device) {
                        Button("Rename…", systemImage: "pencil") {
                            namingDevice = device
                            deviceName = deviceNames[key] ?? ""
                            showsDeviceRename = true
                        }
                        .controlSize(.small)
                        .accessibilityLabel("Rename device")
                    }
                }
                Label(device.family.bootChip == nil ? "USB connected" : "BOOTSEL mode", systemImage: "circle.fill")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .labelStyle(ConnectionLabelStyle())
            }
            Spacer()
            if model.canReinitialize {
                Button("Reinitialize Token…") { sheet = .reset }
                    .disabled(model.isPerformingAction)
            }
        }
    }

    private var deviceNames: [String: String] {
        (try? JSONDecoder().decode([String: String].self, from: deviceNamesData)) ?? [:]
    }

    private func namingKey(for device: USBDevice) -> String? {
        guard !device.serial.isEmpty else { return nil }
        return "\(device.vendor):\(device.serial.uppercased())"
    }

    private func deviceTitle(_ device: USBDevice, defaultName: String) -> String {
        guard let key = namingKey(for: device), let name = deviceNames[key], !name.isEmpty else { return defaultName }
        return name
    }

    private func saveDeviceName(for device: USBDevice) {
        guard model.device?.id == device.id, let key = namingKey(for: device) else { return }
        let trimmed = deviceName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.count <= 64 else { return }
        var names = deviceNames
        names[key] = trimmed.isEmpty ? nil : trimmed
        if let encoded = try? JSONEncoder().encode(names) { deviceNamesData = encoded }
    }

    private func usbDetails(_ device: USBDevice) -> some View {
        DetailsCard(title: "USB identity") {
            USBTrident()
        } content: {
            DetailLine(name: "Product", value: device.productName)
            DetailLine(name: "Vendor", value: device.manufacturer)
            DetailLine(name: "VID:PID", value: device.usbID, monospaced: true)
            DetailLine(name: "USB serial", value: device.serial, monospaced: true)
        }
    }

    private var tokenDetails: some View {
        DetailsCard(title: "HSM token") {
            Image(systemName: "externaldrive.badge.checkmark")
        } content: {
            if let token = model.token {
                DetailLine(name: "Label", value: token.identity.label)
                DetailLine(name: "Token serial", value: token.identity.serial, monospaced: true)
                DetailLine(name: "Firmware", value: token.firmware, monospaced: true)
                DetailLine(name: "Reader", value: token.identity.reader)
            } else if let setup = model.setup {
                DetailLine(name: "Reader", value: setup.reader)
                DetailLine(name: "Status", value: "Setup required")
            } else {
                Text(tokenStatus)
                    .foregroundStyle(.secondary)
                    .font(.callout)
                    .frame(maxWidth: .infinity, minHeight: 85, alignment: .topLeading)
            }
        }
    }

    private var tokenStatus: String {
        switch model.phase {
        case .connecting: "Connecting through OpenSC…"
        case .chooseReader: "Select the reader for this device below."
        default: "OpenSC token unavailable."
        }
    }

    private var inventoryBody: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .center, spacing: 10) {
                Text("Inventory")
                    .font(.title2.weight(.semibold))
                    .accessibilityAddTraits(.isHeader)
                if model.phase == .ready || model.phase == .readingProtected {
                    Text(model.entries.count.formatted())
                        .font(.callout.monospacedDigit())
                        .foregroundStyle(.secondary)
                        .accessibilityLabel("\(model.entries.count) entries")
                }
                Spacer()
                if model.showingProtected {
                    Button("Hide protected entries", action: model.hideProtected)
                } else if model.phase == .ready, model.pinState?.permitsEntry == true {
                    Button {
                        sheet = .pin
                    } label: {
                        Label("Show protected entries", systemImage: "lock")
                    }
                } else if let setup = model.setup, model.phase == .needsSetup {
                    Button(setup.mode.title + "…") { sheet = .setup }
                        .buttonStyle(.borderedProminent)
                        .disabled(model.isPerformingAction)
                }
            }

            switch model.phase {
            case .idle:
                EmptyView()
            case .unsupported:
                inventoryMessage("HSM inventory is available for Pico HSM firmware.", icon: "info.circle")
            case .needsSetup:
                let isNew = model.setup?.mode.isNewToken == true
                inventoryMessage(isNew ? "This Pico HSM is ready for first-time setup."
                                       : "Set a user PIN using the existing Security Officer PIN.", icon: "key")
            case .connecting:
                HStack(spacing: 9) {
                    ProgressView().controlSize(.small)
                    Text("Reading the HSM…").foregroundStyle(.secondary)
                }
                .padding(14)
            case .unavailable(let message):
                inventoryMessage(message, icon: "exclamationmark.circle")
                if let diagnostic = model.setupDiagnostic {
                    Text(diagnostic).font(.callout).foregroundStyle(.secondary)
                }
                if message == InspectorError.openSCMissing.localizedDescription {
                    Link("OpenSC installation guide", destination: URL(string: "https://github.com/OpenSC/OpenSC/wiki/macOS-Quick-Start")!)
                        .font(.callout)
                }
            case .chooseReader:
                readerChoices
            case .ready, .readingProtected:
                inventoryResults
            }
        }
        .frame(maxWidth: .infinity, alignment: .topLeading)
    }

    private var readerChoices: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Select the OpenSC reader that belongs to this Pico Key. Disconnect other tokens if you’re unsure.")
                .foregroundStyle(.secondary)
                .font(.callout)
            ForEach(model.candidates) { token in
                Button {
                    model.choose(token)
                } label: {
                    HStack {
                        Image(systemName: "smartcard")
                        VStack(alignment: .leading, spacing: 3) {
                            Text(token.displayName).fontWeight(.medium)
                            Text([token.identity.reader, token.identity.serial].filter { !$0.isEmpty }.joined(separator: " · "))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Image(systemName: "chevron.right")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .padding(9)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .background(Color.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
            }
        }
    }

    private var inventoryResults: some View {
        VStack(alignment: .leading, spacing: 10) {
            if model.phase == .readingProtected {
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text("Reading protected entries…").foregroundStyle(.secondary)
                }
                .font(.callout)
            } else if let notice = model.pinNotice ?? model.pinState?.message {
                Label(notice, systemImage: "exclamationmark.triangle")
                    .font(.callout)
                    .foregroundStyle(.orange)
            }
            if let diagnostic = model.setupDiagnostic {
                Text(diagnostic).font(.callout).foregroundStyle(.secondary)
            }
            if model.entries.isEmpty {
                let message = model.showingProtected ? "The token returned no inventory entries."
                    : "No entries are visible without signing in."
                inventoryMessage(message, icon: "tray")
            } else {
                if model.showingProtected {
                    Label("Includes protected entries", systemImage: "lock.open")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                Table(model.entries) {
                    TableColumn("Type") { Text($0.kind.rawValue) }
                        .width(min: 90, ideal: 110)
                    TableColumn("Label") { Text($0.label.isEmpty ? "—" : $0.label) }
                        .width(min: 125, ideal: 210)
                    TableColumn("ID") { Text($0.objectID.isEmpty ? "—" : $0.objectID).monospaced() }
                        .width(min: 100, ideal: 145)
                    TableColumn("Algorithm / format") { Text($0.algorithm.isEmpty ? "—" : $0.algorithm) }
                        .width(min: 115, ideal: 145)
                    TableColumn("Actions") { entry in
                        if [.publicKey, .privateKey, .secretKey, .data].contains(entry.kind) {
                            HStack(spacing: 10) {
                                Button("View") { sheet = .details(entry.id) }
                                    .accessibilityLabel("View \(entry.kind.rawValue.lowercased()) details for \(entry.label.isEmpty ? entry.objectID : entry.label)")
                                    .disabled(model.phase != .ready || model.isPerformingAction)
                                if entry.kind != .data {
                                    Button("Rename…") { sheet = .renameKey(entry.id) }
                                        .accessibilityLabel("Rename \(entry.label.isEmpty ? entry.objectID : entry.label)")
                                        .disabled(!model.canRenameKey(entry))
                                }
                            }
                            .buttonStyle(.borderless)
                        }
                    }
                    .width(125)
                }
                .alternatingRowBackgrounds()
                .frame(minHeight: 170, idealHeight: 250, maxHeight: 340)
            }
        }
    }

    private func inventoryMessage(_ message: String, icon: String) -> some View {
        Label(message, systemImage: icon)
            .font(.callout)
            .foregroundStyle(.secondary)
            .padding(14)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.secondary.opacity(0.06), in: RoundedRectangle(cornerRadius: 9))
    }
}

private struct FirmwarePresentation: Identifiable {
    let id = UUID()
    let device: USBDevice?
}

private enum InspectorSheet: Hashable, Identifiable {
    case pin
    case setup
    case reset
    case details(InventoryEntry.ID)
    case renameKey(InventoryEntry.ID)
    case operation(TokenOperation)

    var id: Self { self }
}

private struct USBTrident: View {
    var body: some View {
        Canvas { context, size in
            context.scaleBy(x: size.width / 16, y: size.height / 16)

            var branches = Path()
            branches.move(to: CGPoint(x: 8, y: 13))
            branches.addLine(to: CGPoint(x: 8, y: 3.5))
            branches.move(to: CGPoint(x: 8, y: 11))
            branches.addLine(to: CGPoint(x: 3.5, y: 8.5))
            branches.addLine(to: CGPoint(x: 3.5, y: 6.5))
            branches.move(to: CGPoint(x: 8, y: 9))
            branches.addLine(to: CGPoint(x: 12.5, y: 6.5))
            branches.addLine(to: CGPoint(x: 12.5, y: 5))
            context.stroke(branches, with: .foreground,
                           style: StrokeStyle(lineWidth: 1.25, lineCap: .round, lineJoin: .round))

            var tips = Path()
            tips.move(to: CGPoint(x: 8, y: 0.8))
            tips.addLine(to: CGPoint(x: 5.9, y: 4.2))
            tips.addLine(to: CGPoint(x: 10.1, y: 4.2))
            tips.closeSubpath()
            tips.addEllipse(in: CGRect(x: 2, y: 4.2, width: 3, height: 3))
            tips.addRect(CGRect(x: 11, y: 2.6, width: 3, height: 3))
            tips.addEllipse(in: CGRect(x: 6.35, y: 12, width: 3.3, height: 3.3))
            context.fill(tips, with: .foreground)
        }
        .frame(width: 14, height: 14)
        .accessibilityHidden(true)
    }
}

private struct DetailsCard<Icon: View, Content: View>: View {
    let title: String
    @ViewBuilder let icon: Icon
    @ViewBuilder let content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Label {
                Text(title)
            } icon: {
                icon
            }
                .font(.callout.weight(.semibold))
                .accessibilityAddTraits(.isHeader)
                .padding(.bottom, 3)
            content
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.secondary.opacity(0.06), in: RoundedRectangle(cornerRadius: 10))
        .overlay { RoundedRectangle(cornerRadius: 10).strokeBorder(Color.secondary.opacity(0.13)) }
    }
}

private struct DetailLine: View {
    let name: String
    let value: String
    var monospaced = false

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 7) {
            Text(name)
                .foregroundStyle(.secondary)
                .frame(width: 80, alignment: .leading)
            Text(value.isEmpty ? "—" : value)
                .font(monospaced ? .callout.monospaced() : .callout)
                .textSelection(.enabled)
        }
        .font(.callout)
        .accessibilityElement(children: .combine)
    }
}

private struct ConnectionLabelStyle: LabelStyle {
    func makeBody(configuration: Configuration) -> some View {
        HStack(spacing: 5) {
            configuration.icon
                .font(.system(size: 6))
                .foregroundStyle(.green)
            configuration.title
        }
    }
}

private struct PINSheet: View {
    let token: Token
    let pinState: PINState
    let submitPIN: (PINInput) -> Void

    @Environment(\.dismiss) private var dismiss
    @FocusState private var pinFocused: Bool
    @State private var pin = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Show protected entries")
                .font(.title2.weight(.semibold))
                .accessibilityAddTraits(.isHeader)
            Text([token.displayName, token.identity.serial].filter { !$0.isEmpty }.joined(separator: " · "))
                .font(.callout)
                .foregroundStyle(.secondary)
            SecureField("User PIN", text: $pin)
                .focused($pinFocused)
            if let message = pinState.message {
                Label(message, systemImage: "exclamationmark.triangle")
                    .font(.callout)
                    .foregroundStyle(.orange)
            }
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button("Show entries") {
                    let input = PINInput(pin)
                    pin = ""
                    dismiss()
                    submitPIN(input)
                }
                .keyboardShortcut(.defaultAction)
                .disabled(pin.isEmpty || !pinState.permitsEntry)
            }
        }
        .padding(22)
        .frame(width: 382)
        .onAppear { pinFocused = true }
        .onDisappear { pin = "" }
    }
}

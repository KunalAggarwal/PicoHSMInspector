import AppKit
import InspectorCore
import SwiftUI


enum TokenOperation: String, Hashable {
    case key = "Generate Key"
    case certificate = "Import Certificate"
    case data = "Add Data Object"
    case sign = "Sign"
    case verify = "Verify Signature"

    var changesInventory: Bool {
        switch self {
        case .key, .certificate, .data: true
        case .sign, .verify: false
        }
    }
}

private enum InputKind: String, CaseIterable {
    case file = "File"
    case text = "Text"
    case csr = "Certificate Request"
}

struct OperationSheet: View {
    let operation: TokenOperation
    @ObservedObject var model: InspectorModel

    @Environment(\.dismiss) private var dismiss
    @State private var keyType: KeyType?
    @State private var keyID: InventoryEntry.ID?
    @State private var algorithm: SignatureAlgorithm?
    @State private var inputKind: InputKind = .file
    @State private var label = ""
    @State private var objectID = ""
    @State private var message = ""
    @State private var commonName = ""
    @State private var sourceFile: URL?
    @State private var signatureFile: URL?
    @State private var signatureText = ""
    @State private var usesSignatureFile = true
    @State private var privateData = true
    @State private var pin = ""
    @State private var result: ResultValue?
    @State private var error: String?
    @State private var activeSubmission: UUID?
    @State private var confirmation: BOOTSELConfirmation?
    @State private var keyGenerationStartedAt: Date?
    @State private var buttonWait: BOOTSELWait = .idle
    @State private var savedAs: String?
    @State private var copied = false

    private var busy: Bool { activeSubmission != nil }

    private var buttonMonitorSubmission: UUID? {
        guard let confirmation, confirmation != .notRequired else { return nil }
        return activeSubmission
    }

    private var usesButtonLED: Bool {
        switch buttonWait {
        case .unavailable, .unsupported: true
        case .idle, .waiting: false
        }
    }

    private enum ResultValue: Sendable {
        case changed(TokenChange)
        case signed(SigningOutput)
        case verified(Bool)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            header
            if busy {
                operationStatus
            }
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: 15) {
                    if let result {
                        resultView(result)
                    } else {
                        form
                            .disabled(busy)
                    }
                    if let error {
                        Label(error, systemImage: "exclamationmark.triangle")
                            .font(.callout)
                            .foregroundStyle(.orange)
                    }
                }
                .padding(22)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .frame(maxHeight: 450)
            Divider()
            footer
        }
        .frame(width: 570)
        .fixedSize(horizontal: false, vertical: true)
        .onAppear(perform: selectDefaults)
        .onChange(of: keyID) { selectDefaults() }
        .onChange(of: inputKind) { selectDefaults() }
        .task(id: buttonMonitorSubmission) {
            guard let submission = buttonMonitorSubmission, let device = model.device, device.family.canHaveHSM else { return }
            await monitorButton(on: device.id, submission: submission)
        }
        .onDisappear {
            pin = ""
            if operation.changesInventory, result != nil { model.refresh() }
        }
    }

    private var header: some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(operation.rawValue)
                .font(.title2.weight(.semibold))
                .accessibilityAddTraits(.isHeader)
            if let token = model.token {
                Text([token.displayName, model.device?.serial ?? ""].filter { !$0.isEmpty }.joined(separator: " · "))
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(22)
    }

    @ViewBuilder
    private var operationStatus: some View {
        if confirmation == .required {
            statusBanner("hand.tap") {
                Text("BOOTSEL confirmation required")
                    .font(.callout.weight(.semibold))
                if case .waiting(let seconds) = buttonWait {
                    Text("\(seconds) s remaining. Press and release BOOTSEL now.")
                        .font(.callout.monospacedDigit())
                        .foregroundStyle(.secondary)
                } else {
                    Text("Press and release BOOTSEL when the Pico signals for confirmation.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                if usesButtonLED { buttonLEDFallback }
            }
        } else if case .waiting(let seconds) = buttonWait {
            statusBanner("hand.tap") {
                Text("Press BOOTSEL").font(.callout.weight(.semibold))
                Text("\(seconds) s remaining. Press and release the button on the Pico.")
                    .font(.callout.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
        } else if let keyGenerationStartedAt {
            statusBanner("key") {
                HStack(spacing: 8) {
                    Text("Generating key pair…").font(.callout.weight(.semibold))
                    Text("Elapsed \(keyGenerationStartedAt, style: .timer)")
                        .font(.callout.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                if usesButtonLED { buttonLEDFallback }
            }
        } else if usesButtonLED {
            statusBanner("lightbulb") { buttonLEDFallback }
        }
    }

    private var buttonLEDFallback: some View {
        Text("The USB timing indicator is unavailable. Follow the Pico’s LED; it stays mostly on with brief blinks while it waits.")
            .font(.callout)
            .foregroundStyle(.secondary)
    }

    private func statusBanner<Content: View>(_ icon: String, @ViewBuilder content: () -> Content) -> some View {
        Label {
            VStack(alignment: .leading, spacing: 4, content: content)
        } icon: {
            Image(systemName: icon)
                .foregroundStyle(Color.accentColor)
        }
        .accessibilityElement(children: .combine)
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.accentColor.opacity(0.10), in: RoundedRectangle(cornerRadius: 8))
        .padding(.horizontal, 22)
        .padding(.bottom, 16)
    }

    private func monitorButton(on deviceID: UInt64, submission: UUID) async {
        while !Task.isCancelled, buttonMonitorSubmission == submission, model.device?.id == deviceID {
            let status = await BOOTSELWait.read(deviceID: deviceID)
            guard !Task.isCancelled, buttonMonitorSubmission == submission, model.device?.id == deviceID else { return }
            buttonWait = status
            if case .unsupported = status { return }
            try? await Task.sleep(for: .milliseconds(200))
        }
    }

    @ViewBuilder
    private var form: some View {
        switch operation {
        case .key:
            Picker("Key type", selection: $keyType) {
                ForEach(model.capabilities.keyTypes) { key in Text(key.rawValue).tag(Optional(key)) }
            }
            TextField("Label", text: $label, prompt: Text("Release signing"))
            idField
            Text("The new key will be stored on this HSM.")
                .font(.callout).foregroundStyle(.secondary)
        case .certificate:
            fileField("Certificate", selection: $sourceFile, hint: "Select a PEM or DER X.509 certificate.")
            TextField("Label", text: $label, prompt: Text("Certificate label"))
            idField
            Text("Leave the ID blank to match an existing public key automatically.")
                .font(.callout).foregroundStyle(.secondary)
        case .data:
            TextField("Label", text: $label, prompt: Text("Data object label"))
            inputPicker
            messageInput
            Toggle("Require sign-in to read this object", isOn: $privateData)
            Text("Data objects can hold up to 4 KB.")
                .font(.callout).foregroundStyle(.secondary)
        case .sign, .verify:
            signingForm
        }
        if needsPIN, hasActionInputs {
            if model.pinState?.permitsEntry == true {
                SecureField("User PIN", text: $pin)
            }
            if let warning = model.pinState?.message {
                Text(warning)
                    .font(.callout)
                    .foregroundStyle(.orange)
            }
        }
    }

    private var idField: some View {
        TextField("Object ID", text: $objectID, prompt: Text("Automatic · optional hex ID"))
    }

    @ViewBuilder
    private var signingForm: some View {
        if eligibleKeys.isEmpty {
            Text(operation == .sign ? "Show protected entries in the inventory to select a signing key."
                                     : "A public key with a supported verification algorithm is required.")
                .foregroundStyle(.secondary)
        } else {
            Picker("Key", selection: $keyID) {
                ForEach(eligibleKeys) { item in
                    let name = item.label.isEmpty ? item.kind.rawValue : item.label
                    Text(item.objectID.isEmpty ? name : "\(name) · \(item.objectID)").tag(Optional(item.id))
                }
            }
            if algorithms.isEmpty {
                Text("This key cannot create a certificate request with the available algorithms.")
                    .font(.callout).foregroundStyle(.secondary)
            } else {
                Picker("Algorithm", selection: $algorithm) {
                    ForEach(algorithms) { option in Text(option.rawValue).tag(Optional(option)) }
                }
            }
            inputPicker
            if inputKind == .csr {
                TextField("Common name", text: $commonName, prompt: Text("example.org"))
            } else {
                messageInput
            }
            if operation == .verify {
                Picker("Signature", selection: $usesSignatureFile) {
                    Text("File").tag(true)
                    Text("Base64").tag(false)
                }
                .pickerStyle(.segmented)
                if usesSignatureFile {
                    fileField("Signature file", selection: $signatureFile, hint: "Choose the detached signature file.")
                } else {
                    TextField("Base64 signature", text: $signatureText, axis: .vertical)
                        .font(.callout.monospaced())
                        .lineLimit(2...4)
                }
            }
        }
    }

    private var inputPicker: some View {
        Picker("Input", selection: $inputKind) {
            Text(InputKind.file.rawValue).tag(InputKind.file)
            Text(InputKind.text.rawValue).tag(InputKind.text)
            if operation == .sign { Text(InputKind.csr.rawValue).tag(InputKind.csr) }
        }
        .pickerStyle(.segmented)
    }

    @ViewBuilder
    private var messageInput: some View {
        if inputKind == .text {
            VStack(alignment: .leading, spacing: 5) {
                Text("UTF-8 text").font(.callout).foregroundStyle(.secondary)
                TextEditor(text: $message)
                    .font(.body.monospaced())
                    .frame(height: 85)
                    .accessibilityLabel("UTF-8 text")
                    .overlay { RoundedRectangle(cornerRadius: 5).strokeBorder(.secondary.opacity(0.25)) }
            }
        } else {
            fileField("File", selection: $sourceFile, hint: "Choose a local file.")
        }
    }

    private func fileField(_ title: String, selection: Binding<URL?>, hint: String) -> some View {
        HStack {
            Text(title)
            Spacer()
            Text(selection.wrappedValue?.lastPathComponent ?? hint)
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .truncationMode(.middle)
            Button("Choose…") { chooseFile(selection) }
                .accessibilityLabel("Choose \(title.lowercased())")
        }
    }

    private func resultView(_ result: ResultValue) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            switch result {
            case .changed(let object):
                Label(operation == .key ? "Key generated on the HSM" : "Object stored on the HSM",
                      systemImage: "checkmark.circle.fill")
                    .foregroundStyle(.green)
                Text(object.label)
                if let id = object.objectID { Text(id).font(.callout.monospaced()).textSelection(.enabled) }
            case .signed(let output):
                Label(output.pathExtension == "csr" ? "Certificate request signed" : "Signature created",
                      systemImage: "checkmark.circle.fill")
                    .foregroundStyle(.green)
                if let savedAs { Text("Saved as \(savedAs)").foregroundStyle(.secondary) }
                Text(output.pathExtension == "csr" ? "PEM" : "Base64")
                    .font(.callout).foregroundStyle(.secondary)
                Text(verbatim: output.copyText)
                    .font(.callout.monospaced())
                    .textSelection(.enabled)
                    .padding(9)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 6))
            case .verified(let valid):
                Label(valid ? "Signature verified" : "Signature does not match this input and key",
                      systemImage: valid ? "checkmark.seal.fill" : "xmark.seal")
                    .foregroundStyle(valid ? .green : .orange)
            }
        }
    }

    private var footer: some View {
        HStack {
            if busy {
                ProgressView().controlSize(.small)
                Text(progressTitle)
                    .font(.callout).foregroundStyle(.secondary)
            }
            if case .signed(let output) = result {
                Button(copied ? "Copied" : "Copy") {
                    NSPasteboard.general.clearContents()
                    copied = NSPasteboard.general.setString(output.copyText, forType: .string)
                }
                Button("Save…") { save(output) }
                    .keyboardShortcut(.defaultAction)
            }
            Spacer()
            if result != nil {
                Button("Done") { dismiss() }
            } else {
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                    .disabled(busy)
                Button(submitTitle) { submit() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(!canSubmit || busy)
            }
        }
        .padding(16)
    }

    private var progressTitle: String {
        switch operation {
        case .key: "Generating key on the HSM…"
        case .sign: confirmation == nil ? "Preparing signature…" : "Signing on the HSM…"
        default: "Working…"
        }
    }

    private var submitTitle: String {
        switch operation {
        case .key: "Generate Key"
        case .certificate: "Import"
        case .data: "Store Data"
        case .sign: inputKind == .csr ? "Sign Request" : "Sign"
        case .verify: "Verify"
        }
    }

    private var eligibleKeys: [InventoryEntry] {
        model.entries.filter { entry in
            if operation == .verify { return !model.capabilities.verificationAlgorithms(for: entry).isEmpty }
            return !model.capabilities.signingAlgorithms(for: entry).isEmpty
        }
    }

    private var selectedKey: InventoryEntry? { eligibleKeys.first { $0.id == keyID } }

    private var algorithms: [SignatureAlgorithm] {
        guard let selectedKey else { return [] }
        if operation == .verify { return model.capabilities.verificationAlgorithms(for: selectedKey) }
        let available = model.capabilities.signingAlgorithms(for: selectedKey)
        return inputKind == .csr ? available.filter(\.supportsCertificateRequest) : available
    }

    private var source: MessageSource? {
        if inputKind == .text {
            return message.isEmpty ? nil : .text(message)
        }
        return sourceFile.map(MessageSource.file)
    }

    private var needsPIN: Bool {
        if operation != .verify { return true }
        return selectedKey.map { !model.isVisibleWithoutPIN($0) } ?? false
    }
    private var hasActionInputs: Bool { operation != .sign || !eligibleKeys.isEmpty }

    private var canSubmit: Bool {
        if needsPIN, (pin.isEmpty || model.pinState?.permitsEntry != true) { return false }
        let hasLabel = !label.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        switch operation {
        case .key: return hasLabel && keyType != nil
        case .certificate: return hasLabel && sourceFile != nil
        case .data: return hasLabel && source != nil
        case .sign:
            let hasInput = inputKind == .csr ?
                !commonName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty : source != nil
            return selectedKey != nil && algorithm != nil && hasInput
        case .verify:
            let hasSignature = usesSignatureFile ? signatureFile != nil : !signatureText.isEmpty
            return selectedKey != nil && algorithm != nil && source != nil && hasSignature
        }
    }

    private func selectDefaults() {
        if keyType == nil { keyType = model.capabilities.keyTypes.first }
        if selectedKey == nil { keyID = eligibleKeys.first?.id }
        if !algorithms.contains(where: { $0 == algorithm }) { algorithm = algorithms.first }
    }

    private func submit() {
        guard canSubmit, !busy else { return }
        let input = needsPIN ? PINInput(pin) : nil
        pin = ""
        error = nil
        let submission = UUID()
        activeSubmission = submission
        confirmation = nil
        buttonWait = .idle
        let keyType = self.keyType
        let label = self.label
        let id = objectID
        let key = selectedKey
        let algorithm = self.algorithm
        let source = self.source
        let objectFile = sourceFile
        let signatureFile = usesSignatureFile ? self.signatureFile : nil
        let signatureText = self.signatureText
        let isPrivate = privateData
        let signingInput: SigningInput? = inputKind == .csr ? .certificateRequest(commonName: commonName) :
            source.map(SigningInput.message)
        let operation = self.operation
        let showConfirmation: @Sendable (BOOTSELConfirmation) -> Void = { status in
            Task { @MainActor in
                guard activeSubmission == submission else { return }
                if operation == .key { keyGenerationStartedAt = Date() }
                confirmation = status
            }
        }
        Task {
            defer {
                activeSubmission = nil
                confirmation = nil
                keyGenerationStartedAt = nil
                buttonWait = .idle
            }
            do {
                result = try await model.run(pin: input) { service, token, pin, connected in
                    switch operation {
                    case .key:
                        guard let pin, let keyType else { throw HSMError.unsupported }
                        return .changed(try service.createKey(token: token, pin: pin, type: keyType,
                                                              label: label, objectID: id, onGenerating: showConfirmation,
                                                              connectionIsCurrent: connected))
                    case .certificate:
                        guard let pin, let objectFile else { throw HSMError.invalidCertificate }
                        return .changed(try service.addObject(token: token, pin: pin, source: .certificate(objectFile),
                                                               label: label, objectID: id, connectionIsCurrent: connected))
                    case .data:
                        guard let pin, let source else { throw HSMError.unsupported }
                        return .changed(try service.addObject(token: token, pin: pin, source: .data(source, isPrivate: isPrivate),
                                                               label: label, objectID: "", connectionIsCurrent: connected))
                    case .sign:
                        guard let pin, let key, let algorithm, let signingInput else { throw HSMError.keyUnavailable }
                        return .signed(try service.sign(token: token, pin: pin, key: key, algorithm: algorithm,
                                                        input: signingInput, onSigning: showConfirmation,
                                                        connectionIsCurrent: connected))
                    case .verify:
                        guard let key, let algorithm, let source else { throw HSMError.invalidSignature }
                        if let signatureFile {
                            return .verified(try service.verify(token: token, pin: pin, key: key, algorithm: algorithm,
                                                                message: source, signatureFile: signatureFile,
                                                                connectionIsCurrent: connected))
                        }
                        guard signatureText.utf8.count <= 8192,
                              let signature = Data(base64Encoded: signatureText.filter { !$0.isWhitespace }) else {
                            throw HSMError.invalidSignature
                        }
                        return .verified(try service.verify(token: token, pin: pin, key: key, algorithm: algorithm,
                                                            message: source, signature: signature, connectionIsCurrent: connected))
                    }
                }
            } catch {
                self.error = error.localizedDescription
            }
        }
    }

    private func chooseFile(_ selection: Binding<URL?>) {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        if panel.runModal() == .OK {
            selection.wrappedValue = panel.url
            if operation == .data || operation == .certificate, label.isEmpty {
                label = panel.url?.deletingPathExtension().lastPathComponent ?? ""
            }
        }
    }

    private func save(_ output: SigningOutput) {
        let panel = NSSavePanel()
        let defaultName = output.pathExtension == "csr" ? "certificate-request" :
            (inputKind == .file ? sourceFile?.lastPathComponent ?? "file" : "message")
        panel.nameFieldStringValue = "\(defaultName).\(output.pathExtension)"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        if let sourceFile, sourceFile.resolvingSymlinksInPath().standardizedFileURL ==
            url.resolvingSymlinksInPath().standardizedFileURL {
            error = "Choose a different path for the signature."
            return
        }
        do {
            try output.data.write(to: url, options: .atomic)
            savedAs = url.lastPathComponent
            error = nil
        } catch {
            self.error = error.localizedDescription
        }
    }
}

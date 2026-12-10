import InspectorCore
import SwiftUI

struct DataObjectView: View {
    let entry: InventoryEntry
    @ObservedObject var model: InspectorModel

    @Environment(\.dismiss) private var dismiss
    @FocusState private var pinFocused: Bool
    @State private var pin = ""
    @State private var contents: Data?
    @State private var error: String?
    @State private var request: Task<Void, Never>?
    @State private var reviewingDeletion = false
    @State private var confirmsDeletion = false
    @State private var needsRefresh = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(reviewingDeletion ? "Delete Data Object" : "Data object contents")
                .font(.title2.weight(.semibold)).accessibilityAddTraits(.isHeader)
            if !entry.label.isEmpty {
                Text(verbatim: entry.label).font(.headline)
            }
            if !entry.objectID.isEmpty {
                Text("Object ID \(entry.objectID)").font(.callout.monospaced()).foregroundStyle(.secondary)
            }
            Divider()
            if reviewingDeletion {
                if request != nil {
                    HStack(spacing: 8) {
                        ProgressView().controlSize(.small)
                        Text("Deleting data object…")
                    }
                } else if !needsRefresh && model.pinState?.permitsEntry == true {
                    Text("Enter the User PIN to delete this data object.").foregroundStyle(.secondary)
                    SecureField("User PIN", text: $pin).focused($pinFocused)
                }
            } else if let contents {
                dataContents(contents)
            } else if request != nil {
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text("Reading contents…")
                }
            } else if entry.dataContentsRequirePIN && model.pinState?.permitsEntry == true {
                SecureField("User PIN", text: $pin).focused($pinFocused)
            }
            if let notice = error ?? (reviewingDeletion || (contents == nil && entry.dataContentsRequirePIN)
                                      ? model.pinState?.message : nil) {
                Label(notice, systemImage: "exclamationmark.triangle").foregroundStyle(.orange)
            }
            controls
        }
        .padding(22)
        .frame(width: 560)
        .interactiveDismissDisabled(reviewingDeletion && request != nil)
        .alert("Permanently delete this data object?", isPresented: $confirmsDeletion) {
            Button("Cancel", role: .cancel) { pin = "" }
            Button("Delete Data Object", role: .destructive, action: deleteObject)
        } message: {
            Text("\(deletionName) will be permanently removed from this token.")
        }
        .onAppear {
            if entry.dataContentsRequirePIN {
                pinFocused = true
            } else {
                read()
            }
        }
        .onChange(of: model.showingProtected) {
            if entry.dataContentsRequirePIN && !model.showingProtected { dismiss() }
        }
        .onDisappear {
            request?.cancel()
            pin = ""
            contents = nil
        }
    }

    private var deletionName: String {
        let name = entry.label.isEmpty ? "The selected data object" : "“\(entry.label)”"
        return entry.objectID.isEmpty ? name : "\(name) (ID \(entry.objectID))"
    }

    private var controls: some View {
        HStack {
            if reviewingDeletion {
                Spacer()
                if needsRefresh {
                    Button("Close and Refresh", action: closeAndRefresh).keyboardShortcut(.defaultAction)
                } else {
                    Button("Back", role: .cancel) {
                        pin = ""
                        error = nil
                        reviewingDeletion = false
                    }
                    .keyboardShortcut(.cancelAction)
                    .disabled(request != nil)
                    Button("Review Deletion…") { confirmsDeletion = true }
                        .keyboardShortcut(.defaultAction)
                        .disabled(request != nil || pin.isEmpty || model.pinState?.permitsEntry != true)
                }
            } else {
                if entry.canDeleteDataObject && model.capabilities.writable {
                    Button("Delete Data Object…", role: .destructive) {
                        pin = ""
                        error = nil
                        reviewingDeletion = true
                        pinFocused = true
                    }
                    .disabled(request != nil || model.isPerformingAction || model.pinState?.permitsEntry != true)
                }
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.cancelAction)
                if contents == nil && request == nil {
                    Button(entry.dataContentsRequirePIN ? "Show contents" : "Retry", action: read)
                        .keyboardShortcut(.defaultAction)
                        .disabled(entry.dataContentsRequirePIN && (pin.isEmpty || model.pinState?.permitsEntry != true))
                }
            }
        }
    }

    @ViewBuilder
    private func dataContents(_ data: Data) -> some View {
        if data.isEmpty {
            Text("This data object is empty.").foregroundStyle(.secondary)
        } else {
            let text = String(data: data, encoding: .utf8).flatMap { value in
                value.unicodeScalars.allSatisfy { scalar in
                    scalar == "\n" || scalar == "\r" || scalar == "\t" || !CharacterSet.controlCharacters.contains(scalar)
                } ? value : nil
            }
            Text("\(data.count) bytes · \(text == nil ? "Hexadecimal" : "UTF-8 text")")
                .font(.callout).foregroundStyle(.secondary)
            ScrollView {
                Text(verbatim: text ?? hex(data))
                    .font(.callout.monospaced())
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(10)
            }
            .frame(height: 255)
            .background(Color.secondary.opacity(0.07), in: RoundedRectangle(cornerRadius: 7))
        }
    }

    private func hex(_ data: Data) -> String {
        stride(from: 0, to: data.count, by: 16).map { offset in
            data[offset..<min(offset + 16, data.count)].map { String(format: "%02X", $0) }.joined(separator: " ")
        }.joined(separator: "\n")
    }

    private func read() {
        guard request == nil, contents == nil else { return }
        guard !entry.dataContentsRequirePIN || (!pin.isEmpty && model.pinState?.permitsEntry == true) else { return }
        let input = entry.dataContentsRequirePIN ? PINInput(pin) : nil
        let selected = entry
        pin = ""
        error = nil
        request = Task {
            defer { request = nil }
            do {
                let value = try await model.run(pin: input) { service, token, pin, connected in
                    try service.readDataObject(token: token, pin: pin, entry: selected, connectionIsCurrent: connected)
                }
                guard !Task.isCancelled else { return }
                contents = value
            } catch {
                guard !Task.isCancelled else { return }
                self.error = error.localizedDescription
            }
        }
    }

    private func deleteObject() {
        guard reviewingDeletion, request == nil, !needsRefresh, !pin.isEmpty,
              model.pinState?.permitsEntry == true else { return }
        let input = PINInput(pin)
        let selected = entry
        pin = ""
        error = nil
        request = Task {
            defer { request = nil }
            do {
                try await model.run(pin: input) { service, token, pin, connected in
                    guard let pin else { throw DataObjectError.deletionProhibited }
                    try service.deleteDataObject(token: token, pin: pin, confirmed: selected, connectionIsCurrent: connected)
                }
                guard !Task.isCancelled else { return }
                contents = nil
                closeAndRefresh()
            } catch {
                guard !Task.isCancelled else { return }
                self.error = error.localizedDescription
                if let failure = error as? DataObjectError {
                    switch failure {
                    case .unavailable, .deletionUnconfirmed: needsRefresh = true
                    default: break
                    }
                }
            }
        }
    }

    private func closeAndRefresh() {
        dismiss()
        model.refresh()
    }
}

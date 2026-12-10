import InspectorCore
import SwiftUI

struct KeyRenameView: View {
    let entry: InventoryEntry
    @ObservedObject var model: InspectorModel
    let back: () -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var name: String
    @State private var pin = ""
    @State private var saving = false
    @State private var error: String?

    init(entry: InventoryEntry, model: InspectorModel, back: @escaping () -> Void) {
        self.entry = entry
        self.model = model
        self.back = back
        _name = State(initialValue: entry.label)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Rename Key").font(.title2.weight(.semibold)).accessibilityAddTraits(.isHeader)
            Text([entry.algorithm, entry.objectID].filter { !$0.isEmpty }.joined(separator: " · "))
                .font(.callout.monospaced()).foregroundStyle(.secondary)
            TextField("Key name", text: $name).disabled(saving)
            SecureField("User PIN", text: $pin).disabled(saving || model.pinState?.permitsEntry != true)
            if let notice = error ?? model.pinState?.message {
                Label(notice, systemImage: "exclamationmark.triangle").foregroundStyle(.orange)
            }
            HStack {
                if saving { ProgressView().controlSize(.small) }
                Spacer()
                Button("Back", role: .cancel, action: back).keyboardShortcut(.cancelAction).disabled(saving)
                Button("Save Name", action: save).keyboardShortcut(.defaultAction).disabled(!canSave)
            }
        }
        .padding(22)
        .frame(width: 470)
        .interactiveDismissDisabled(saving)
        .onDisappear { pin = "" }
    }

    private var canSave: Bool {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        return !saving && !pin.isEmpty && model.pinState?.permitsEntry == true &&
            !trimmed.isEmpty && trimmed.utf8.count <= 64 && trimmed != entry.label
    }

    private func save() {
        guard canSave else { return }
        let input = PINInput(pin)
        let name = name
        let entry = entry
        pin = ""
        error = nil
        saving = true
        Task {
            defer { saving = false }
            do {
                try await model.run(pin: input) { service, token, pin, connected in
                    guard let pin else { throw HSMError.keyUnavailable }
                    try service.renameKey(token: token, pin: pin, entry: entry, name: name, connectionIsCurrent: connected)
                }
                dismiss()
                model.refresh()
            } catch {
                self.error = error.localizedDescription
            }
        }
    }
}

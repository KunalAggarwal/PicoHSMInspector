import InspectorCore
import SwiftUI

struct KeyDeletionView: View {
    let target: KeyDeletion
    @ObservedObject var model: InspectorModel
    let back: () -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var pin = ""
    @State private var confirming = false
    @State private var busy = false
    @State private var deleted = false
    @State private var error: String?
    @State private var refreshRequired = false

    var body: some View {
        VStack(alignment: .leading, spacing: 13) {
            Text("Delete Key").font(.title2.weight(.semibold)).accessibilityAddTraits(.isHeader)
            Text(target.label.isEmpty ? target.kind.rawValue : target.label).font(.headline)
            Text([target.kind.rawValue, target.algorithm, target.objectID, model.device?.serial ?? ""]
                .filter { !$0.isEmpty }.joined(separator: " · "))
                .font(.callout.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
            if deleted {
                Label("Key deleted", systemImage: "checkmark.circle.fill").foregroundStyle(.green)
            } else {
                Text(impact)
                    .foregroundStyle(.secondary)
                if !busy, !refreshRequired, model.pinState?.permitsEntry == true {
                    SecureField("User PIN", text: $pin)
                }
                if let warning = error ?? model.pinState?.message {
                    Label(warning, systemImage: "exclamationmark.triangle").foregroundStyle(.orange)
                }
            }
            HStack {
                if busy {
                    ProgressView().controlSize(.small)
                    Text("Deleting key…").foregroundStyle(.secondary)
                }
                Spacer()
                if deleted || refreshRequired {
                    Button(deleted ? "Done" : "Refresh Device") { dismiss() }
                        .keyboardShortcut(.defaultAction)
                } else {
                    Button("Cancel", role: .cancel, action: back)
                        .keyboardShortcut(.cancelAction)
                        .disabled(busy)
                    Button("Review Deletion…", role: .destructive) { confirming = true }
                        .disabled(pin.isEmpty || busy || model.pinState?.permitsEntry != true)
                }
            }
        }
        .padding(22)
        .frame(width: 490)
        .alert("Permanently delete this key?", isPresented: $confirming) {
            Button("Cancel", role: .cancel) { pin = "" }
            Button("Delete Key", role: .destructive, action: deleteKey)
        } message: {
            Text("\(target.label.isEmpty ? target.kind.rawValue : target.label) · ID \(target.objectID)\n\n\(impact)")
        }
        .onDisappear {
            pin = ""
            if deleted || refreshRequired { model.refresh() }
        }
    }

    private var impact: String {
        let permanent = "The selected key will be permanently deleted from this token."
        if target.kind == .privateKey {
            return permanent + " Its matching public key or linked certificate may disappear from the inventory."
        }
        return permanent
    }

    private func deleteKey() {
        guard !busy, !pin.isEmpty else { return }
        let input = PINInput(pin)
        let target = self.target
        pin = ""
        error = nil
        busy = true
        Task {
            defer { busy = false }
            do {
                try await model.run(pin: input) { openSC, token, pin, connected in
                    guard let pin else { throw HSMError.keyUnavailable }
                    try openSC.deleteKey(token: token, pin: pin, confirmed: target, connectionIsCurrent: connected)
                }
                deleted = true
            } catch {
                self.error = error.localizedDescription
                if error is KeyDeletionError { refreshRequired = true }
            }
        }
    }
}

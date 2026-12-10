import AppKit
import InspectorCore
import SwiftUI

struct KeyDetailsView: View {
    let entry: InventoryEntry
    let publicKey: PublicKeyContents?
    @ObservedObject var model: InspectorModel

    @Environment(\.dismiss) private var dismiss
    @State private var copied = false
    @State private var deletion: KeyDeletion?
    @State private var renaming = false

    var body: some View {
        if let deletion {
            KeyDeletionView(target: deletion, model: model) { self.deletion = nil }
        } else if renaming {
            KeyRenameView(entry: entry, model: model) { renaming = false }
        } else {
            details
        }
    }

    private var details: some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 5) {
                Text(entry.kind.rawValue)
                    .font(.title2.weight(.semibold))
                    .accessibilityAddTraits(.isHeader)
                if !entry.label.isEmpty {
                    Text(verbatim: entry.label)
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }
            }
            .padding(20)

            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    metadata
                    if entry.kind == .privateKey || entry.kind == .secretKey {
                        Label("\(entry.kind.rawValue) material stays on the Pico HSM.", systemImage: "lock")
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    }
                    if let publicKey {
                        publicDetails(publicKey)
                    } else if entry.kind != .secretKey {
                        Text(entry.kind == .privateKey ? "Matching public key unavailable."
                                                       : "Public key contents unavailable from this token.")
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(20)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .frame(height: publicKey == nil ? 160 : 390)

            Divider()

            HStack {
                if model.capabilities.writable, !entry.objectID.isEmpty,
                   entry.kind != .secretKey || model.token?.identity.isHSM != true {
                    Button("Rename Key…", systemImage: "pencil") { renaming = true }
                        .disabled(model.isPerformingAction || model.pinState?.permitsEntry != true)
                }
                if model.capabilities.writable, let target = KeyDeletion(entry: entry, inventory: model.entries) {
                    Button("Delete Key…", role: .destructive) { deletion = target }
                }
                if let pem = publicKey?.pem {
                    Button(copied ? "Copied" : "Copy public key PEM", systemImage: copied ? "checkmark" : "document.on.document") {
                        NSPasteboard.general.clearContents()
                        copied = NSPasteboard.general.setString(pem, forType: .string)
                    }
                }
                Spacer()
                Button("Done") { dismiss() }
                    .keyboardShortcut(.defaultAction)
            }
            .padding(.horizontal, 20)
            .padding(.vertical, 12)
        }
        .frame(width: 640)
        .onExitCommand { dismiss() }
    }

    private var metadata: some View {
        Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 6) {
            metadataRow("Algorithm", value: entry.algorithm)
            metadataRow("Object ID", value: entry.objectID)
        }
    }

    private func metadataRow(_ title: String, value: String) -> some View {
        GridRow {
            Text(title).foregroundStyle(.secondary)
            Text(verbatim: value.isEmpty ? "—" : value)
                .font(.callout.monospaced())
                .textSelection(.enabled)
        }
        .font(.callout)
    }

    private func publicDetails(_ publicKey: PublicKeyContents) -> some View {
        VStack(alignment: .leading, spacing: 11) {
            Divider()
            Text(entry.kind == .privateKey ? "Matching public key" : "Public key contents")
                .font(.headline)
                .accessibilityAddTraits(.isHeader)
            ForEach(publicKey.fields) { field in
                VStack(alignment: .leading, spacing: 4) {
                    Text(field.name)
                        .font(.callout.weight(.medium))
                        .foregroundStyle(.secondary)
                    Text(verbatim: field.value)
                        .font(.callout.monospaced())
                        .textSelection(.enabled)
                }
            }
            if let pem = publicKey.pem {
                Text("PEM")
                    .font(.callout.weight(.medium))
                    .foregroundStyle(.secondary)
                Text(verbatim: pem.trimmingCharacters(in: .newlines))
                    .font(.callout.monospaced())
                    .textSelection(.enabled)
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.secondary.opacity(0.07), in: RoundedRectangle(cornerRadius: 7))
            }
        }
    }
}

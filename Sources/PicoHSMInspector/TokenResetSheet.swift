import InspectorCore
import SwiftUI

struct TokenResetSheet: View {
    @ObservedObject var model: InspectorModel

    @Environment(\.dismiss) private var dismiss
    @State private var target: PicoTokenReset?
    @State private var credential = PicoTokenReset.Credential.user
    @State private var currentPIN = ""
    @State private var officerPIN = ""
    @State private var confirmedOfficerPIN = ""
    @State private var userPIN = ""
    @State private var confirmedUserPIN = ""
    @State private var status = Status.loading
    @State private var confirming = false

    private enum Status: Equatable {
        case loading, editing, working, finished, failed(String)
    }

    private let impact = "Every key, certificate, and data object on this Pico HSM will be permanently erased. Its current PINs will be replaced."

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 5) {
                Text("Reinitialize Token")
                    .font(.title2.weight(.semibold))
                    .accessibilityAddTraits(.isHeader)
                if let device = target?.device ?? model.device {
                    Text([device.productName, device.serial.isEmpty ? device.usbID : device.serial]
                        .filter { !$0.isEmpty }.joined(separator: " · "))
                        .font(.callout).foregroundStyle(.secondary)
                }
            }
            .padding(20)
            Divider()
            VStack(alignment: .leading, spacing: 12) {
                switch status {
                case .loading:
                    progress("Checking token…")
                case .editing:
                    resetFields
                case .working:
                    progress("Reinitializing the Pico HSM…")
                case .finished:
                    Label("Token erased and reinitialized", systemImage: "checkmark.circle.fill")
                        .foregroundStyle(.green)
                case .failed(let error):
                    Label(error, systemImage: "exclamationmark.triangle").foregroundStyle(.orange)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(20)
            Divider()
            footer
        }
        .frame(width: 530)
        .task {
            do {
                let inspected = try await model.inspectReset()
                target = inspected
                if let first = inspected.authorizations.first { credential = first.credential }
                status = .editing
            } catch {
                status = .failed(error.localizedDescription)
            }
        }
        .alert("Erase all objects and reinitialize?", isPresented: $confirming) {
            Button("Cancel", role: .cancel) {}
            Button("Erase and Reinitialize", role: .destructive, action: reinitialize)
        } message: {
            Text(impact)
        }
        .onDisappear {
            clearFields()
            switch status {
            case .finished, .failed: model.refresh()
            case .loading, .editing, .working: break
            }
        }
    }

    private var resetFields: some View {
        VStack(alignment: .leading, spacing: 10) {
            Label(impact, systemImage: "exclamationmark.triangle")
                .foregroundStyle(.orange)
                .fixedSize(horizontal: false, vertical: true)
            Picker("Authenticate with", selection: $credential) {
                ForEach(target?.authorizations.map(\.credential) ?? []) { option in
                    Text(option.rawValue).tag(option)
                }
            }
            .onChange(of: credential) { currentPIN = "" }
            SecureField("Current \(credential.rawValue)", text: $currentPIN)
            if let attempts = authorization?.attempts, attempts <= 3 {
                Text(attempts == 1 ? "The current PIN has one attempt remaining."
                                   : "The current PIN has \(attempts) attempts remaining.")
                    .foregroundStyle(.orange)
            }
            Divider()
            SecureField("New Security Officer PIN", text: $officerPIN)
            SecureField("Confirm new Security Officer PIN", text: $confirmedOfficerPIN)
            Text("Security Officer PIN • 16 hexadecimal characters").foregroundStyle(.secondary)
            SecureField("New user PIN", text: $userPIN)
            SecureField("Confirm new user PIN", text: $confirmedUserPIN)
            Text("User PIN • 6–15 ASCII characters").foregroundStyle(.secondary)
            if (!confirmedUserPIN.isEmpty && userPIN != confirmedUserPIN) ||
                (!confirmedOfficerPIN.isEmpty && officerPIN != confirmedOfficerPIN) {
                Text("Confirm each PIN by entering it again.").foregroundStyle(.orange)
            }
        }
        .font(.callout)
    }

    private var footer: some View {
        HStack {
            Spacer()
            switch status {
            case .editing:
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button("Review Reinitialization…", role: .destructive) { confirming = true }
                    .disabled(!canConfirm)
            case .finished:
                Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
            case .failed:
                Button("Refresh Device") { dismiss() }.keyboardShortcut(.defaultAction)
            case .loading, .working: EmptyView()
            }
        }
        .padding(16)
    }

    private func progress(_ label: String) -> some View {
        HStack {
            ProgressView().controlSize(.small)
            Text(label).foregroundStyle(.secondary)
        }
    }

    private var authorization: PicoTokenReset.Authorization? {
        target?.authorizations.first { $0.credential == credential }
    }

    private var canConfirm: Bool {
        authorization != nil && credential.accepts(currentPIN) &&
            PicoTokenSetup.validOfficerPIN(officerPIN) && officerPIN == confirmedOfficerPIN &&
            PicoTokenSetup.validUserPIN(userPIN) && userPIN == confirmedUserPIN
    }

    private func reinitialize() {
        guard status == .editing, canConfirm, let target, let authorization else { return }
        let current = PINInput(currentPIN)
        let newOfficer = PINInput(officerPIN)
        let newUser = PINInput(userPIN)
        clearFields()
        status = .working
        Task {
            do {
                try await model.reinitialize(target, authorization: authorization, currentPIN: current,
                                             officerPIN: newOfficer, userPIN: newUser)
                status = .finished
            } catch {
                status = .failed(error.localizedDescription)
            }
        }
    }

    private func clearFields() {
        currentPIN = ""
        officerPIN = ""
        confirmedOfficerPIN = ""
        userPIN = ""
        confirmedUserPIN = ""
    }
}

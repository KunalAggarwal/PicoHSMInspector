import InspectorCore
import SwiftUI

struct TokenSetupSheet: View {
    let setup: PicoTokenSetup
    @ObservedObject var model: InspectorModel

    @Environment(\.dismiss) private var dismiss
    @State private var officerPIN = ""
    @State private var confirmedOfficerPIN = ""
    @State private var userPIN = ""
    @State private var confirmedUserPIN = ""
    @State private var status = Status.editing

    private enum Status: Equatable {
        case editing, working, finished, failed(String)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 5) {
                Text(setup.mode.title)
                    .font(.title2.weight(.semibold))
                    .accessibilityAddTraits(.isHeader)
                Text([setup.device.productName, setup.device.serial].filter { !$0.isEmpty }.joined(separator: " · "))
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
            .padding(20)
            Divider()
            VStack(alignment: .leading, spacing: 12) {
                switch status {
                case .editing:
                    fields
                case .working:
                    HStack {
                        ProgressView().controlSize(.small)
                        Text("Configuring the Pico HSM…")
                    }
                case .finished:
                    Label(setup.mode.isNewToken ? "Token initialized" : "User PIN set",
                          systemImage: "checkmark.circle.fill")
                        .foregroundStyle(.green)
                case .failed(let error):
                    Label(error, systemImage: "exclamationmark.triangle")
                        .foregroundStyle(.orange)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(20)
            Divider()
            footer
        }
        .frame(width: 480)
        .onDisappear {
            clearFields()
            switch status {
            case .finished, .failed: model.refresh()
            case .editing, .working: break
            }
        }
    }

    private var fields: some View {
        VStack(alignment: .leading, spacing: 10) {
            if setup.mode.isNewToken {
                Text("Choose a Security Officer PIN for recovery and a user PIN for everyday use.")
                    .foregroundStyle(.secondary)
                SecureField("New Security Officer PIN", text: $officerPIN)
                SecureField("Confirm Security Officer PIN", text: $confirmedOfficerPIN)
            } else {
                SecureField("Existing Security Officer PIN", text: $officerPIN)
            }
            Text("Security Officer PIN • 16 hexadecimal characters")
                .font(.caption)
                .foregroundStyle(.secondary)
            if !confirmedOfficerPIN.isEmpty, officerPIN != confirmedOfficerPIN {
                Text("The Security Officer PINs must match.").font(.caption).foregroundStyle(.orange)
            }
            SecureField("New user PIN", text: $userPIN)
            SecureField("Confirm user PIN", text: $confirmedUserPIN)
            Text("User PIN • 6–15 ASCII characters")
                .font(.caption)
                .foregroundStyle(.secondary)
            if !confirmedUserPIN.isEmpty, userPIN != confirmedUserPIN {
                Text("The user PINs must match.").font(.caption).foregroundStyle(.orange)
            }
            if case .userPIN(let attempts?) = setup.mode, attempts <= 3 {
                Label(attempts == 1 ? "The Security Officer PIN has one attempt remaining."
                                    : "The Security Officer PIN has \(attempts) attempts remaining.",
                      systemImage: "exclamationmark.triangle")
                    .font(.callout)
                    .foregroundStyle(.orange)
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
                Button(setup.mode.title, action: submit)
                    .keyboardShortcut(.defaultAction)
                    .disabled(!canSubmit)
            case .working:
                EmptyView()
            case .finished:
                Button("Done") { dismiss() }
                    .keyboardShortcut(.defaultAction)
            case .failed:
                Button("Refresh Device") { dismiss() }
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(16)
    }

    private var canSubmit: Bool {
        PicoTokenSetup.validOfficerPIN(officerPIN) &&
        PicoTokenSetup.validUserPIN(userPIN) &&
        userPIN == confirmedUserPIN &&
        (!setup.mode.isNewToken || officerPIN == confirmedOfficerPIN)
    }

    private func submit() {
        guard canSubmit, status == .editing else { return }
        let officer = PINInput(officerPIN)
        let user = PINInput(userPIN)
        clearFields()
        status = .working
        Task {
            do {
                try await model.initialize(officerPIN: officer, userPIN: user)
                status = .finished
            } catch {
                status = .failed(error.localizedDescription)
            }
        }
    }

    private func clearFields() {
        officerPIN = ""
        confirmedOfficerPIN = ""
        userPIN = ""
        confirmedUserPIN = ""
    }
}

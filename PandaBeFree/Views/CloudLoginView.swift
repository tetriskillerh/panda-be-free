import Networking
import SwiftUI

@MainActor
@Observable
private final class CloudLoginModel {
    enum Step {
        case credentials
        case verificationCode
        case twoFactorCode
        case connected
    }

    var email = ""
    var password = ""
    var verificationCode = ""
    var step: Step = .credentials
    var isWorking = false
    var errorMessage: String?
    var printers: [BambuCloudPrinter] = []

    private let cloud = BambuCloudService()
    private var session: BambuCloudSession?

    func restoreSession() async {
        do {
            guard let saved = try BambuCloudSessionStore.load() else { return }
            session = saved
            email = saved.email
            try await loadPrinters()
            step = .connected
        } catch {
            // An expired token should not block another login attempt.
            try? BambuCloudSessionStore.clear()
        }
    }

    func login() async {
        await run { [self] in
            let result = try await self.cloud.login(email: self.email, password: self.password)
            self.password = ""
            switch result {
            case let .authenticated(session):
                try BambuCloudSessionStore.save(session)
                self.session = session
                try await self.loadPrinters()
                self.step = .connected
            case .verificationCodeRequired:
                // Bambu's password login response already triggers the email.  The
                // code-mail endpoint is optional and can legitimately return an
                // empty body, so waiting for it here used to keep this form from
                // appearing even though the server had requested a code.
                self.step = .verificationCode
            case .twoFactorCodeRequired:
                self.step = .twoFactorCode
            }
        }
    }

    func submitVerificationCode() async {
        await run { [self] in
            let session = try await self.cloud.completeVerificationCode(self.verificationCode)
            try BambuCloudSessionStore.save(session)
            self.session = session
            try await self.loadPrinters()
            self.step = .connected
        }
    }

    func submitTwoFactorCode() async {
        await run { [self] in
            let session = try await self.cloud.completeTwoFactorCode(self.verificationCode)
            try BambuCloudSessionStore.save(session)
            self.session = session
            try await self.loadPrinters()
            self.step = .connected
        }
    }

    func signOut() {
        try? BambuCloudSessionStore.clear()
        session = nil
        printers = []
        verificationCode = ""
        step = .credentials
    }

    private func loadPrinters() async throws {
        guard let session else { return }
        printers = try await cloud.boundPrinters(for: session)
    }

    private func run(_ operation: @escaping () async throws -> Void) async {
        errorMessage = nil
        isWorking = true
        defer { isWorking = false }
        do { try await operation() }
        catch { errorMessage = error.localizedDescription }
    }
}

struct CloudLoginView: View {
    @State private var model = CloudLoginModel()

    var body: some View {
        Form {
            Section {
                Label("Cloud login is read-only in this beta. It can list your linked printers but cannot control, upload, or start prints.", systemImage: "hand.raised.fill")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }

            switch model.step {
            case .credentials:
                credentialsSection
            case .verificationCode:
                verificationSection(title: "Email verification", detail: "Enter the code Bambu sent to \(model.email).", action: model.submitVerificationCode)
            case .twoFactorCode:
                verificationSection(title: "Two-factor authentication", detail: "Enter your Bambu 2FA code.", action: model.submitTwoFactorCode)
            case .connected:
                connectedSection
            }

            if let error = model.errorMessage {
                Section {
                    Label(error, systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.red)
                }
            }
        }
        .navigationTitle("Bambu Cloud")
        .task { await model.restoreSession() }
    }

    private var credentialsSection: some View {
        Section("Sign in") {
            TextField("Email address", text: $model.email)
                .textInputAutocapitalization(.never)
                .keyboardType(.emailAddress)
                .autocorrectionDisabled()
                .textContentType(.username)
            SecureField("Password", text: $model.password)
                .textContentType(.password)

            Button("Sign in") { Task { await model.login() } }
                .disabled(model.email.isEmpty || model.password.isEmpty || model.isWorking)
        }
    }

    private func verificationSection(title: String, detail: String, action: @escaping () async -> Void) -> some View {
        Section(title) {
            Text(detail).font(.footnote).foregroundStyle(.secondary)
            TextField("Code", text: $model.verificationCode)
                .keyboardType(.numberPad)
                .textContentType(.oneTimeCode)
            Button("Confirm") { Task { await action() } }
                .disabled(model.verificationCode.isEmpty || model.isWorking)
        }
    }

    private var connectedSection: some View {
        Section {
            if model.printers.isEmpty {
                Text("No printers found.").foregroundStyle(.secondary)
            }
            ForEach(model.printers) { printer in
                HStack {
                    Image(systemName: "printer.3d")
                        .foregroundStyle(printer.isOnline ? .green : .secondary)
                    VStack(alignment: .leading) {
                        Text(printer.name)
                        Text(printer.productName).font(.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Text(printer.isOnline ? "Online" : "Offline")
                        .font(.caption)
                        .foregroundStyle(printer.isOnline ? .green : .secondary)
                }
            }

            Button("Sign out", role: .destructive) { model.signOut() }
        } header: {
            Text("Linked printers")
        } footer: {
            Text("The access token is stored only in the iPhone Keychain. Your password is not stored.")
        }
    }
}

#Preview {
    NavigationStack { CloudLoginView() }
}
